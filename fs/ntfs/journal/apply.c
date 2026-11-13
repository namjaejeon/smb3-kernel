// SPDX-License-Identifier: GPL-2.0-or-later
/* Apply redo and undo operations to NTFS metadata during recovery. */

#include <linux/pagemap.h>
#include <linux/rbtree.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#include "../attrib.h"
#include "../inode.h"
#include "../mft.h"
#include "../ntfs.h"
#include "../runlist.h"
#include "replay.h"
#include "stats.h"

static __maybe_unused int ntfs_log_replay_dispatch_result(const struct ntfs_volume *vol,
		const struct ntfs_lfs_record_hdr *hdr, u8 phase, u16 op, int error)
{
	ntfs_log_replay_account(vol, hdr, phase, op,
			error ? NTFS_LOG_REPLAY_FAILED : NTFS_LOG_REPLAY_DISPATCHED,
			error);
	return error;
}

/*
 * struct ntfs_redo_fn_sync - One MFT record whose $FILE_NAME copies are stale
 *
 * @node:     Link in ntfs_redo_env.fn_sync.
 * @mft_no:   MFT record number to refresh after recovery finishes.
 */
struct ntfs_redo_fn_sync {
	struct rb_node node;
	u64 mft_no;
};

/*
 * Return the oldest LSN from which a record covering [@target_vcn,
 * @target_vcn + @lcns_follow) may be missing at home.  Dirty-page entries
 * are tracked per logged cluster range, so one cluster can be covered by
 * several entries.  For example, a bitmap record that straddles a cluster
 * boundary has its own entry next to the single-cluster entries.  Those
 * entries can carry different oldest LSNs after a checkpoint: one is pinned
 * while another is advanced.  Redoing the straddling record rewrites every
 * cluster it covers, so the records after it on each of those clusters must
 * be redone as well.  Use the oldest LSN of every live entry that overlaps
 * the record on a live cluster.
 */
static __maybe_unused u64 ntfs_redo_dirty_range_oldest_lsn(const struct ntfs_redo_env *env,
		const struct ntfs_redo_dirty_page *dirty_page, u32 target_attr,
		u64 target_vcn, u32 lcns_follow)
{
	const struct ntfs_redo_dirty_page *entry;
	u64 oldest_lsn = dirty_page->oldest_lsn;
	u64 end_vcn = target_vcn + lcns_follow;

	list_for_each_entry(entry, &env->dirty_pages, list) {
		u64 vcn, last;

		if (entry == dirty_page || entry->target_attr != target_attr ||
		    entry->oldest_lsn >= oldest_lsn ||
		    entry->vcn >= end_vcn ||
		    entry->vcn + entry->lcns_follow <= target_vcn)
			continue;
		vcn = max(entry->vcn, target_vcn);
		last = min(entry->vcn + entry->lcns_follow, end_vcn);
		for (; vcn < last; vcn++) {
			if (entry->page_lcns[vcn - entry->vcn]) {
				oldest_lsn = entry->oldest_lsn;
				break;
			}
		}
	}

	return oldest_lsn;
}

/* Invalidate cached stream sizes and runlists after metadata replay mutates them. */
static __maybe_unused void ntfs_redo_invalidate_inode(struct inode *vi,
		const struct ntfs_redo_attr_state *state)
{
	struct ntfs_inode *ni;
	unsigned long flags;

	if (!vi || IS_ERR(vi))
		return;

	ni = NTFS_I(vi);

	/*
	 * $MFT's data stream backs every inode mapping on the volume.  Its
	 * runlist and sizes are established at mount from the on-disk base
	 * record and reflect the clusters actually allocated to $MFT.  A redo
	 * record may replay a historical, smaller $MFT size that was later
	 * superseded by growth. Writing that smaller size into the live $MFT
	 * inode would push records that physically exist "beyond the end of the
	 * mft" and make them unreadable for the rest of replay.  Likewise,
	 * tearing down the live $MFT runlist would leave every later MFT-record
	 * write unable to map its record number to a disk cluster
	 * ("$MFT runlist is not present").  Keep this larger mapping during
	 * recovery. Finalization restores the sizes after all undo is complete.
	 */
	if (ni->mft_no == FILE_MFT && !NInoAttr(ni)) {
		write_lock_irqsave(&ni->size_lock, flags);
		if (state->allocated_size > ni->allocated_size)
			ni->allocated_size = state->allocated_size;
		if (state->data_size > ni->data_size)
			ni->data_size = state->data_size;
		if (state->initialized_size > ni->initialized_size)
			ni->initialized_size = state->initialized_size;
		write_unlock_irqrestore(&ni->size_lock, flags);
		if (i_size_read(vi) < ni->data_size)
			i_size_write(vi, ni->data_size);
		return;
	}

	if (NInoNonResident(ni)) {
		down_write(&ni->runlist.lock);
		kvfree(ni->runlist.rl);
		ni->runlist.rl = NULL;
		ni->runlist.count = 0;
		ni->runlist.rl_hint = -1;
		up_write(&ni->runlist.lock);
		NInoClearFullyMapped(ni);
	}

	write_lock_irqsave(&ni->size_lock, flags);
	ni->allocated_size = state->allocated_size;
	ni->data_size = state->data_size;
	ni->initialized_size = state->initialized_size;
	write_unlock_irqrestore(&ni->size_lock, flags);
	i_size_write(vi, state->data_size);
}

/* Translate the log record's VCN + cluster offset pair into a byte address. */
static inline u64 ntfs_redo_stream_base_pos(const struct ntfs_volume *vol,
		const struct ntfs_log_rec_hdr *lrh)
{
	return (le64_to_cpu(lrh->target_vcn) << vol->cluster_size_bits) +
		((u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS);
}

/*
 * Remember an MFT record whose attribute sizes may need a $FILE_NAME refresh.
 *
 * $FILE_NAME keeps a copy of the unnamed $DATA sizes so a directory listing does
 * not have to open every file record.  Windows does not refresh that copy inside
 * the transaction that resizes the attribute. It emits UpdateFileNameAllocation
 * in a later one, typically when the file is closed.  A crash between the two
 * leaves the copy stale, and replaying the log faithfully reproduces that state
 * because the refresh was never logged.  Collect the records here and fix their
 * $FILE_NAME copies once recovery has settled.  A resident update targets the
 * $MFT stream rather than the individual attribute, so conservatively collect
 * all resident resizes.
 */
int ntfs_redo_note_fn_sync(struct ntfs_volume *vol,
		struct ntfs_redo_env *env, const struct ntfs_log_rec_hdr *lrh)
{
	struct ntfs_redo_fn_sync *node;
	struct rb_node **link, *parent = NULL;
	u64 mft_no;

	if (!env || !env->fn_sync)
		return -EINVAL;

	mft_no = ntfs_redo_stream_base_pos(vol, lrh) >> vol->mft_record_size_bits;
	if (mft_no < FILE_first_user)
		return 0;

	link = &env->fn_sync->rb_node;
	while (*link) {
		parent = *link;
		node = rb_entry(parent, struct ntfs_redo_fn_sync, node);
		if (mft_no < node->mft_no)
			link = &parent->rb_left;
		else if (mft_no > node->mft_no)
			link = &parent->rb_right;
		else
			return 0;
	}

	node = kmalloc(sizeof(*node), GFP_NOFS);
	if (!node) {
		ntfs_warning(vol->sb,
			"Failed to queue filename recovery for MFT record %llu.",
			(unsigned long long)mft_no);
		return -ENOMEM;
	}

	node->mft_no = mft_no;
	rb_link_node(&node->node, parent, link);
	rb_insert_color(&node->node, env->fn_sync);
	return 0;
}
