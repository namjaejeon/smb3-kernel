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

/* Forward declaration because both root-side and nonresident helpers reuse it. */
static int ntfs_redo_locate_attr(struct mft_record *mrec,
		const struct ntfs_redo_open_attr *entry, u16 record_off,
		struct attr_record **attr_out);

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
static void ntfs_redo_invalidate_inode(struct inode *vi,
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

/* Refresh any already-instantiated VFS inode that mirrors the replayed stream. */
static int ntfs_redo_refresh_stream(struct ntfs_volume *vol,
		u64 mft_no, const struct mft_record *mrec,
		const struct attr_record *attr,
		const struct ntfs_redo_attr_state *state)
{
	struct ntfs_attr na = { .type = AT_UNUSED };
	struct inode *base_vi;
	struct inode *stream_vi;
	u16 name_off = le16_to_cpu(attr->name_offset);
	u32 attr_len = le32_to_cpu(attr->length);

	if (attr->name_length && (name_off > attr_len ||
	    attr->name_length * sizeof(__le16) > attr_len - name_off))
		return -EINVAL;
	na.mft_no = mrec->base_mft_record ? MREF_LE(mrec->base_mft_record) :
		mft_no;

	/* The logged open attribute is the $MFT container, not this stream. */
	base_vi = ilookup5(vol->sb, na.mft_no, ntfs_test_inode, &na);
	if (!base_vi)
		return 0;

	if (attr->type == AT_DATA && !attr->name_length)
		ntfs_redo_invalidate_inode(base_vi, state);

	na.type = attr->type;
	na.name_len = attr->name_length;
	na.name = na.name_len ? (__le16 *)((u8 *)attr + name_off) : NULL;
	/* New streams will read their final state after recovery has completed. */
	stream_vi = ilookup5(vol->sb, na.mft_no, ntfs_test_inode, &na);
	if (stream_vi) {
		ntfs_redo_invalidate_inode(stream_vi, state);
		iput(stream_vi);
	}
	iput(base_vi);
	return 0;
}

/* Translate the log record's VCN + cluster offset pair into a byte address. */
static inline u64 ntfs_redo_stream_base_pos(const struct ntfs_volume *vol,
		const struct ntfs_log_rec_hdr *lrh)
{
	return (le64_to_cpu(lrh->target_vcn) << vol->cluster_size_bits) +
		((u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS);
}

/* Report how many bytes of real stream data the current log record covers. */
static inline u64 ntfs_redo_stream_covered_bytes(const struct ntfs_volume *vol,
		const struct ntfs_log_rec_hdr *lrh)
{
	u64 covered = (u64)le16_to_cpu(lrh->lcns_follow) << vol->cluster_size_bits;
	u64 cluster_off = (u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS;

	if (cluster_off > covered)
		return 0;

	return covered - cluster_off;
}

/*
 * Use the final dirty-page mapping for nonresident replay I/O.  A later
 * HotFix or DeleteDirtyClusters can replace or revoke the LCN recorded by an
 * earlier operation.  Records without a dirty-page entry use their original
 * mapping.  Do not use the inode runlist here: it may
 * still reflect mapping pairs that are themselves being replayed.
 */
static int ntfs_redo_rw_lcns(struct ntfs_volume *vol,
		const struct ntfs_redo_open_attr *entry,
		const struct ntfs_log_rec_hdr *lrh, u64 offset,
		u8 *buffer, u32 bytes, bool write)
{
	const struct ntfs_redo_dirty_page *dirty_page = NULL;
	u64 cluster_off = (u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS;
	u64 pos = cluster_off + offset;
	u64 first_lcn = pos >> vol->cluster_size_bits;
	u64 last_lcn;
	u64 dpt_index = 0;
	u64 index;
	u32 done = 0;

	if (!bytes || offset > ntfs_redo_stream_covered_bytes(vol, lrh) ||
	    bytes > ntfs_redo_stream_covered_bytes(vol, lrh) - offset) {
		return -EINVAL;
	}
	last_lcn = (pos + bytes - 1) >> vol->cluster_size_bits;
	if (last_lcn >= le16_to_cpu(lrh->lcns_follow))
		return -EINVAL;
	if (entry && entry->env) {
		dirty_page = ntfs_redo_find_dirty_page(entry->env,
				le16_to_cpu(lrh->target_attr),
				le64_to_cpu(lrh->target_vcn),
				le16_to_cpu(lrh->lcns_follow));
		if (dirty_page)
			dpt_index = le64_to_cpu(lrh->target_vcn) - dirty_page->vcn;
	}
	/* Refuse a revoked cluster before a write can partially change a page. */
	for (index = first_lcn; index <= last_lcn; index++) {
		u64 lcn = dirty_page ?
			dirty_page->page_lcns[dpt_index + index] :
			le64_to_cpu(lrh->page_lcns[index]);

		if (dirty_page && !lcn)
			return -EALREADY;
		if (lcn > S64_MAX || lcn >= (u64)vol->nr_clusters)
			return -EINVAL;
	}

	while (done < bytes) {
		u64 lcn_index = pos >> vol->cluster_size_bits;
		u32 lcn_off = pos & vol->cluster_size_mask;
		u32 len = min_t(u32, bytes - done, vol->cluster_size - lcn_off);
		s64 lcn;
		loff_t dev_pos;
		int err;

		lcn = dirty_page ? dirty_page->page_lcns[dpt_index + lcn_index] :
			le64_to_cpu(lrh->page_lcns[lcn_index]);

		dev_pos = NTFS_CLU_TO_B(vol, lcn) + lcn_off;
		if (write) {
			err = ntfs_bdev_write(vol->sb, buffer + done, dev_pos, len);
		} else {
			err = ntfs_bdev_read_cached(vol->sb, buffer + done, dev_pos, len);
		}
		if (err)
			return err;

		done += len;
		pos += len;
	}

	return 0;
}

/* Size the temporary I/O buffer large enough to include the target INDX block. */
static inline u32 ntfs_redo_index_io_bytes(const struct ntfs_redo_open_attr *entry,
		u16 record_off)
{
	return ALIGN(record_off + entry->bytes_per_index, NTFS_BLOCK_SIZE);
}

/*
 * Resize a resident attribute in-place by shifting every following attribute
 * inside the MFT record.
 */
static __maybe_unused int ntfs_redo_resize_resident_attr(struct mft_record *mrec,
		struct attr_record *attr, u32 new_len)
{
	u32 used;
	u32 old_len;
	u32 alloc;
	u32 record_off;
	int delta;

	if (!mrec || !attr)
		return -EINVAL;

	used = le32_to_cpu(mrec->bytes_in_use);
	old_len = le32_to_cpu(attr->length);
	alloc = le32_to_cpu(mrec->bytes_allocated);
	record_off = (u8 *)attr - (u8 *)mrec;
	if (new_len < sizeof(*attr) || record_off > used || used - record_off < old_len)
		return -EINVAL;

	if (new_len > old_len && new_len - old_len > alloc - used)
		return -EINVAL;

	/* Keep all trailing attributes while growing or shrinking this resident value. */
	memmove((u8 *)attr + new_len, (u8 *)attr + old_len,
		used - record_off - old_len);
	delta = (int)new_len - (int)old_len;
	mrec->bytes_in_use = cpu_to_le32(used + delta);
	attr->length = cpu_to_le32(new_len);
	return 0;
}

static struct ntfs_inode *ntfs_redo_get_mft_record_inode(struct ntfs_volume *vol,
		u64 mft_no, struct inode **vi_out);

static void ntfs_redo_put_mft_record_inode(struct ntfs_inode *ni,
		struct inode *vi)
{
	if (vi)
		iput(vi);
	else
		ntfs_clear_extent_inode(ni);
}

/*
 * Commit one MFT record modified by redo or undo.
 *
 * A replay can touch the same records thousands of times, so writing each
 * update synchronously makes mount time proportional to the number of log
 * records.  Records opened through a temporary extent inode are only staged
 * in the $MFT page cache; ntfs_redo_flush_mft() writes them back once when
 * the pass ends.  An inode pinned in icache during mount is written directly
 * because $MFT folio writeback leaves dirty in-core inodes to inode
 * writeback.
 */
static int ntfs_redo_commit_mft_record(struct ntfs_inode *ni,
		struct mft_record *mrec)
{
	int err;

	err = ntfs_prepare_mft_record_write(ni);
	if (err)
		return err;

	mark_mft_record_dirty(ni);
	if (ni->nr_extents >= 0)
		return write_mft_record(ni, mrec, 1);

	mutex_lock(&ni->mrec_lock);
	err = ntfs_stage_mft_record(ni, mrec);
	mutex_unlock(&ni->mrec_lock);
	if (!err)
		NInoClearDirty(ni);
	return err;
}

/* Recompute highest_vcn after mapping-pairs replay changes a nonresident runlist. */
static int ntfs_redo_calc_highest_vcn(const struct attr_record *attr, u64 *highest_vcn)
{
	const u8 *buf;
	const u8 *end;
	u64 vcn;

	if (!attr || !attr->non_resident || !highest_vcn)
		return -EINVAL;

	vcn = le64_to_cpu(attr->data.non_resident.lowest_vcn);
	buf = (const u8 *)attr + le16_to_cpu(attr->data.non_resident.mapping_pairs_offset);
	end = (const u8 *)attr + le32_to_cpu(attr->length);
	if (buf < (const u8 *)attr || buf > end)
		return -EINVAL;

	while (buf < end && *buf) {
		u8 len_len = *buf & 0xf;
		u8 off_len = *buf >> 4;
		s64 run_len = 0;
		u8 i;

		if (!len_len || buf + 1 + len_len + off_len > end)
			return -EINVAL;

		for (i = 0; i < len_len; i++)
			run_len |= (s64)buf[1 + i] << (i * 8);
		if (run_len < 0)
			return -EINVAL;

		vcn += run_len;
		buf += 1 + len_len + off_len;
	}

	if (buf >= end)
		return -EINVAL;

	/* An empty extent ends immediately before its lowest VCN. */
	*highest_vcn = vcn - 1;
	return 0;
}

static int ntfs_redo_record_attr_at(struct mft_record *mrec, u16 record_off,
		bool allow_end, struct attr_record **attr)
{
	struct attr_record *a;
	u32 off;
	u32 used;
	u32 len;

	if (!mrec || !attr)
		return -EINVAL;

	used = le32_to_cpu(mrec->bytes_in_use);
	off = le16_to_cpu(mrec->attrs_offset);
	if (off > record_off || record_off > used ||
	    used - record_off < sizeof_field(struct attr_record, type)) {
		return -EINVAL;
	}

	a = (struct attr_record *)((u8 *)mrec + off);
	while (off < record_off) {
		len = le32_to_cpu(a->length);
		if (a->type == AT_END ||
		    len < (offsetof(struct attr_record, data.resident.reserved) +
			   sizeof(a->data.resident.reserved)) ||
		    len > used - off) {
			return -EINVAL;
		}
		off += len;
		a = (struct attr_record *)((u8 *)mrec + off);
	}
	if (off != record_off || (!allow_end && a->type == AT_END)) {
		return -EINVAL;
	}
	*attr = a;
	return 0;
}

static int ntfs_redo_check_attr_instance(struct mft_record *mrec,
		const struct attr_record *expected, u32 expected_len, bool *found)
{
	struct attr_record *attr;
	u16 instance;
	u32 off;
	u32 used;
	u32 len;

	if (!mrec || !expected || !found)
		return -EINVAL;
	instance = le16_to_cpu(expected->instance);
	*found = false;
	used = le32_to_cpu(mrec->bytes_in_use);
	off = le16_to_cpu(mrec->attrs_offset);
	while (off <= used && used - off >= sizeof(__le32)) {
		attr = (struct attr_record *)((u8 *)mrec + off);
		if (attr->type == AT_END)
			return 0;
		len = le32_to_cpu(attr->length);
		if (len < offsetof(struct attr_record, data.resident.reserved) +
				sizeof(attr->data.resident.reserved) ||
		    len > used - off)
			return -EINVAL;
		if (le16_to_cpu(attr->instance) == instance) {
			if (len != expected_len || memcmp(attr, expected, len))
				return -EEXIST;
			*found = true;
			return 0;
		}
		off += len;
	}
	return -EINVAL;
}

/* Locate an attribute record in an MFT entry and optionally validate its identity. */
static int ntfs_redo_locate_attr(struct mft_record *mrec,
		const struct ntfs_redo_open_attr *entry,
		u16 record_off, struct attr_record **attr)
{
	struct attr_record *a;
	u32 used;
	u32 len;
	u16 name_off;
	int err;

	err = ntfs_redo_record_attr_at(mrec, record_off, false, &a);
	if (err) {
		return err;
	}

	used = le32_to_cpu(mrec->bytes_in_use);
	len = le32_to_cpu(a->length);
	/*
	 * sizeof(struct attr_record) is the maximum template size (it includes
	 * the resident/non-resident union). A valid attribute only needs the
	 * resident header, which is far smaller -- an empty resident attribute
	 * (e.g. an unnamed $DATA placeholder) is just 24 bytes.  Using the full
	 * struct size as the minimum wrongly refuses such attributes, so a
	 * DeleteAttribute targeting one is silently skipped, leaving it behind
	 * and diverging the record.  Require only the resident header.
	 */
	if (len < offsetof(struct attr_record, data.resident.reserved) +
			sizeof(a->data.resident.reserved) ||
	    record_off + len > used) {
		return -EINVAL;
	}

	if (!ntfs_is_file_record(mrec->magic) || a->type == AT_END) {
		return -EINVAL;
	}

	if (entry) {
		if (a->type != entry->type)
			return -EINVAL;

		if (entry->name_len) {
			name_off = le16_to_cpu(a->name_offset);
			if (name_off > len || entry->name_len * sizeof(__le16) > len - name_off) {
				return -EINVAL;
			}
			if (memcmp((u8 *)a + name_off, entry->name,
				    entry->name_len * sizeof(__le16))) {
				return -EINVAL;
			}
		}
	}

	*attr = a;
	return 0;
}

/* Structural replay must also map records with temporarily missing attributes. */
static struct ntfs_inode *ntfs_redo_get_mft_record_inode(struct ntfs_volume *vol,
		u64 mft_no, struct inode **vi_out)
{
	struct ntfs_attr na = {
		.mft_no = mft_no,
		.type = AT_UNUSED,
	};
	struct ntfs_inode *ni;
	struct inode *vi;

	/* Keep the record view of any inode already pinned during mount. */
	vi = ilookup5(vol->sb, mft_no, ntfs_test_inode, &na);
	*vi_out = vi;
	if (vi)
		return NTFS_I(vi);
	ni = ntfs_new_extent_inode(vol->sb, mft_no);
	if (!ni)
		return ERR_PTR(-ENOMEM);
	ni->nr_extents = -1;
	ni->ext.base_ntfs_ino = NTFS_I(vol->mft_ino);
	return ni;
}


/* Replay SetNewAttributeSizes onto a nonresident attribute header in the MFT. */
static __maybe_unused int ntfs_redo_apply_set_new_sizes(struct ntfs_volume *vol,
		const struct ntfs_redo_open_attr *entry,
		const struct ntfs_log_rec_hdr *lrh, u64 replay_lsn, u32 rec_len,
		u16 data_off, u16 data_len)
{
	const struct ntfs_new_attribute_sizes *sizes;
	struct ntfs_inode *ni;
	struct inode *vi;
	struct mft_record *mrec;
	struct attr_record *attr;
	struct ntfs_redo_attr_state state = { };
	u64 mft_pos;
	u64 mft_no;
	u16 record_off = le16_to_cpu(lrh->record_off);
	int err;

	if (data_off > rec_len || data_len > rec_len - data_off ||
	    (data_len != offsetof(struct ntfs_new_attribute_sizes, total_size) &&
	     data_len != sizeof(*sizes))) {
		return -EINVAL;
	}

	sizes = (const void *)((const u8 *)lrh + data_off);
	mft_pos = (le64_to_cpu(lrh->target_vcn) << vol->cluster_size_bits) +
		((u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS);
	mft_no = mft_pos >> vol->mft_record_size_bits;

	ni = ntfs_redo_get_mft_record_inode(vol, mft_no, &vi);
	if (IS_ERR(ni))
		return PTR_ERR(ni);

	mrec = map_mft_record(ni);
	if (IS_ERR(mrec)) {
		err = PTR_ERR(mrec);
		goto out_iput;
	}
	if (replay_lsn && replay_lsn <= le64_to_cpu(mrec->lsn)) {
		err = 0;
		goto out_unmap;
	}
	if (replay_lsn)
		mrec->lsn = cpu_to_le64(replay_lsn);

	/*
	 * The open attribute (entry) is only the dirty-page context here -- for
	 * $MFT it is the unnamed $DATA stream even when the record actually
	 * resizes $BITMAP -- so do not type-check against it.  record_off
	 * alone identifies the target attribute.
	 */
	err = ntfs_redo_locate_attr(mrec, NULL, record_off, &attr);
	if (err) {
		goto out_unmap;
	}

	if (!attr->non_resident) {
		err = -EINVAL;
		goto out_unmap;
	}
	if (data_len == sizeof(*sizes) &&
	    le16_to_cpu(attr->data.non_resident.mapping_pairs_offset) <
		offsetof(struct attr_record, data.non_resident.compressed_size) +
			sizeof(attr->data.non_resident.compressed_size)) {
		err = -EINVAL;
		goto out_unmap;
	}
	if (le64_to_cpu(sizes->valid_size) >
	    le64_to_cpu(sizes->data_size)) {
		err = -EINVAL;
		goto out_unmap;
	}

	attr->data.non_resident.allocated_size = sizes->alloc_size;
	attr->data.non_resident.data_size = sizes->data_size;
	attr->data.non_resident.initialized_size = sizes->valid_size;
	if (data_len >= sizeof(*sizes))
		attr->data.non_resident.compressed_size = sizes->total_size;

	state.allocated_size = le64_to_cpu(attr->data.non_resident.allocated_size);
	state.data_size = le64_to_cpu(attr->data.non_resident.data_size);
	state.initialized_size = le64_to_cpu(attr->data.non_resident.initialized_size);

	err = ntfs_redo_commit_mft_record(ni, mrec);
	if (!err)
		err = ntfs_redo_refresh_stream(vol, mft_no, mrec, attr, &state);
out_unmap:
	unmap_mft_record(ni);
out_iput:
	if (vi)
		iput(vi);
	else
		ntfs_clear_extent_inode(ni);
	return err;
}

/*
 * Mapping pairs precede the matching size update in a growth transaction.
 * Decode a private header with enough allocation for those pairs, and retain
 * any later MFT allocation already read from disk.  Historical redo must not
 * discard the mapping needed to locate subsequent MFT records.
 */
static int ntfs_redo_refresh_mft_runlist(struct ntfs_inode *ni,
		const struct attr_record *attr)
{
	struct ntfs_volume *vol = ni->vol;
	struct attr_record *copy;
	struct runlist_element *source;
	struct runlist_element *merged = NULL;
	u64 highest = le64_to_cpu(attr->data.non_resident.highest_vcn);
	s64 end;
	size_t count;
	size_t head = 0;
	size_t used;
	size_t i;
	int err = 0;

	if (attr->data.non_resident.lowest_vcn ||
	    highest >= (S64_MAX >> vol->cluster_size_bits))
		return -EINVAL;
	copy = kmemdup(attr, le32_to_cpu(attr->length), GFP_NOFS);
	if (!copy)
		return -ENOMEM;
	copy->data.non_resident.allocated_size = cpu_to_le64(max_t(u64,
			le64_to_cpu(copy->data.non_resident.allocated_size),
			(highest + 1) << vol->cluster_size_bits));
	source = ntfs_mapping_pairs_decompress(vol, copy, NULL, &count);
	kfree(copy);
	if (IS_ERR(source))
		return PTR_ERR(source);
	while (head < count - 1 && source[head].lcn >= 0)
		head++;
	if (!head || source[0].vcn ||
	    source[head - 1].vcn + source[head - 1].length != highest + 1) {
		err = -EINVAL;
		goto out_source;
	}
	end = highest + 1;
	down_write(&ni->runlist.lock);
	merged = kvmalloc_array(count + ni->runlist.count,
			sizeof(*merged), GFP_NOFS);
	if (!merged) {
		err = -ENOMEM;
		goto out_unlock;
	}
	memcpy(merged, source, head * sizeof(*merged));
	used = head;
	for (i = 0; i + 1 < ni->runlist.count; i++) {
		struct runlist_element tail = ni->runlist.rl[i];
		s64 tail_end = tail.vcn + tail.length;

		if (tail_end <= end)
			continue;
		if (tail.vcn > end || tail.lcn < 0) {
			err = -EINVAL;
			goto out_unlock;
		}
		tail.lcn += end - tail.vcn;
		tail.length = tail_end - end;
		tail.vcn = end;
		merged[used++] = tail;
		end = tail_end;
	}
	merged[used++] = (struct runlist_element) {
		.vcn = end,
		.lcn = LCN_ENOENT,
	};
	kvfree(ni->runlist.rl);
	ni->runlist.rl = merged;
	ni->runlist.count = used;
	ni->runlist.rl_hint = -1;
	NInoSetFullyMapped(ni);
	merged = NULL;
out_unlock:
	up_write(&ni->runlist.lock);
	kvfree(merged);
out_source:
	kvfree(source);
	return err;
}

/* Replay UpdateMappingPairs by replacing the mapping-pairs array inside the MFT. */
static __maybe_unused int ntfs_redo_apply_mapping_pairs(struct ntfs_volume *vol,
		const struct ntfs_redo_open_attr *entry,
		const struct ntfs_log_rec_hdr *lrh, u64 replay_lsn, u32 rec_len,
		u16 data_off, u16 data_len)
{
	const u8 *data;
	struct ntfs_inode *ni;
	struct inode *vi;
	struct mft_record *mrec;
	struct attr_record *attr;
	struct ntfs_redo_attr_state state = { };
	u64 mft_pos;
	u64 mft_no;
	u64 highest_vcn;
	u32 asize;
	u32 nsize;
	u32 used;
	u16 record_off = le16_to_cpu(lrh->record_off);
	u16 attr_off = le16_to_cpu(lrh->attr_off);
	int err;

	if (data_off > rec_len || data_len > rec_len - data_off)
		return -EINVAL;

	data = (const u8 *)lrh + data_off;
	mft_pos = (le64_to_cpu(lrh->target_vcn) << vol->cluster_size_bits) +
		((u64)le16_to_cpu(lrh->cluster_off) << NTFS_BLOCK_SIZE_BITS);
	mft_no = mft_pos >> vol->mft_record_size_bits;

	ni = ntfs_redo_get_mft_record_inode(vol, mft_no, &vi);
	if (IS_ERR(ni))
		return PTR_ERR(ni);

	mrec = map_mft_record(ni);
	if (IS_ERR(mrec)) {
		err = PTR_ERR(mrec);
		goto out_iput;
	}
	if (replay_lsn && replay_lsn <= le64_to_cpu(mrec->lsn)) {
		err = 0;
		goto out_unmap;
	}
	if (replay_lsn)
		mrec->lsn = cpu_to_le64(replay_lsn);

	/*
	 * As in ntfs_redo_apply_set_new_sizes(), the open attribute is only the
	 * dirty-page context (for $MFT the unnamed $DATA even when the record
	 * updates $BITMAP's mapping pairs), so do not type-check against it.
	 * record_off identifies the target attribute and drives the resize
	 * arithmetic below.
	 */
	err = ntfs_redo_locate_attr(mrec, NULL, record_off, &attr);
	if (err)
		goto out_unmap;

	if (!attr->non_resident) {
		err = -EINVAL;
		goto out_unmap;
	}

	asize = le32_to_cpu(attr->length);
	used = le32_to_cpu(mrec->bytes_in_use);
	if (attr_off < le16_to_cpu(attr->data.non_resident.mapping_pairs_offset) ||
	    attr_off > asize || used < record_off + asize) {
		err = -EINVAL;
		goto out_unmap;
	}

	nsize = ALIGN(attr_off + data_len, 8);
	if (nsize > asize && nsize - asize > le32_to_cpu(mrec->bytes_allocated) - used) {
		err = -EINVAL;
		goto out_unmap;
	}

	/* Grow or shrink the containing attribute so the new mapping-pairs array fits exactly. */
	memmove((u8 *)attr + nsize, (u8 *)attr + asize,
		used - record_off - asize);
	mrec->bytes_in_use = cpu_to_le32(used + nsize - asize);
	attr->length = cpu_to_le32(nsize);
	memcpy((u8 *)attr + attr_off, data, data_len);

	err = ntfs_redo_calc_highest_vcn(attr, &highest_vcn);
	if (err)
		goto out_unmap;

	attr->data.non_resident.highest_vcn = cpu_to_le64(highest_vcn);
	state.allocated_size = le64_to_cpu(attr->data.non_resident.allocated_size);
	state.data_size = le64_to_cpu(attr->data.non_resident.data_size);
	state.initialized_size = le64_to_cpu(attr->data.non_resident.initialized_size);

	err = ntfs_redo_commit_mft_record(ni, mrec);
	if (!err && mft_no == FILE_MFT && attr->type == AT_DATA &&
	    !attr->name_length)
		err = ntfs_redo_refresh_mft_runlist(ni, attr);
	if (!err)
		err = ntfs_redo_refresh_stream(vol, mft_no, mrec, attr, &state);
out_unmap:
	unmap_mft_record(ni);
out_iput:
	if (vi)
		iput(vi);
	else
		ntfs_clear_extent_inode(ni);
	return err;
}

/* Check an old image without reporting stale allocation contents as corruption. */
static bool ntfs_redo_index_mst_valid(const struct index_block *ib, u32 bytes)
{
	const u8 *data = (const u8 *)ib;
	u16 usa_ofs = le16_to_cpu(ib->usa_ofs);
	u16 usa_count = le16_to_cpu(ib->usa_count);
	u16 usn;
	u32 i;

	if (ib->magic != magic_INDX ||
	    !IS_ALIGNED(bytes, NTFS_BLOCK_SIZE) || !IS_ALIGNED(usa_ofs, 2) ||
	    usa_count != 1 + (bytes >> NTFS_BLOCK_SIZE_BITS) ||
	    usa_ofs < sizeof(struct ntfs_record) ||
	    usa_ofs + usa_count * sizeof(__le16) > bytes)
		return false;

	usn = get_unaligned_le16(data + usa_ofs);
	for (i = 1; i < usa_count; i++) {
		if (get_unaligned_le16(data + i * NTFS_BLOCK_SIZE - 2) != usn)
			return false;
	}
	return true;
}

/*
 * Windows can log the complete used portion of a newly allocated INDX block
 * without logging its unused tail.  Treat that as a complete logical image
 * only when the header and all bytes through index_length are present.
 */
static bool ntfs_redo_index_partial_image(const struct index_block *ib,
		u32 data_len, u32 bytes_per_index, u16 record_off)
{
	u32 index_off = offsetof(struct index_block, index);
	u32 allocated;
	u32 used;
	u32 entries;
	u16 usa_ofs;
	u16 usa_count;

	if (record_off || data_len >= bytes_per_index ||
	    data_len < index_off + sizeof(ib->index) ||
	    ib->magic != magic_INDX)
		return false;

	usa_ofs = le16_to_cpu(ib->usa_ofs);
	usa_count = le16_to_cpu(ib->usa_count);
	if (!IS_ALIGNED(bytes_per_index, NTFS_BLOCK_SIZE) ||
	    usa_count != 1 + (bytes_per_index >> NTFS_BLOCK_SIZE_BITS) ||
	    usa_ofs < sizeof(struct ntfs_record) ||
	    usa_ofs + usa_count * sizeof(__le16) > data_len)
		return false;

	allocated = le32_to_cpu(ib->index.allocated_size);
	used = le32_to_cpu(ib->index.index_length);
	entries = le32_to_cpu(ib->index.entries_offset);
	if (allocated > bytes_per_index - index_off || used > allocated ||
	    entries < sizeof(ib->index) || entries > used ||
	    index_off + used > data_len)
		return false;

	return true;
}

/*
 * Replay UpdateNonresidentValue either into a generic stream byte range or,
 * for INDX buffers, through an MST-fixed temporary buffer.
 */
static __maybe_unused int ntfs_redo_apply_nonresident_value(struct ntfs_volume *vol,
		const struct ntfs_redo_open_attr *entry,
		const struct ntfs_log_rec_hdr *lrh, u64 replay_lsn, u32 rec_len,
		u16 data_off, u16 data_len)
{
	const u8 *data;
	u16 record_off = le16_to_cpu(lrh->record_off);
	int err;

	if (!entry) {
		return -EINVAL;
	}

	if (data_off > rec_len || data_len > rec_len - data_off) {
		return -EINVAL;
	}

	data = (const u8 *)lrh + data_off;

	/*
	 * The write uses the reconstructed dirty-page LCNs through
	 * ntfs_redo_rw_lcns(), and bytes_per_index comes from the open
	 * attribute, so no stream inode is needed.  Do not open one: during
	 * replay the target index can be mid-rebuild (its $INDEX_ROOT was just
	 * deleted before the new one is created), which would make
	 * ntfs_index_iget()/ntfs_attr_iget() fail with -ENOENT.
	 */

	if (entry->type == AT_INDEX_ALLOCATION && entry->bytes_per_index) {
		struct index_block *ib;
		u32 bytes = ntfs_redo_index_io_bytes(entry, record_off);
		u8 *buffer;
		bool full_image = data_len == entry->bytes_per_index &&
			data_len >= sizeof(*ib) &&
			((const struct index_block *)data)->magic == magic_INDX;
		bool partial_image = ntfs_redo_index_partial_image(
				(const struct index_block *)data, data_len,
				entry->bytes_per_index, record_off);
		bool logged_image = full_image || partial_image;
		bool valid_image;

		buffer = kmalloc(bytes, GFP_NOFS);
		if (!buffer) {
			err = -ENOMEM;
			goto out_close;
		}

		err = ntfs_redo_rw_lcns(vol, entry, lrh, 0, buffer, bytes, false);
		if (err) {
			kfree(buffer);
			goto out_close;
		}

		ib = (struct index_block *)(buffer + record_off);
		/*
		 * Full images also initialize newly allocated clusters, whose
		 * previous contents need not have valid magic or MST protection.
		 * A partial logged image is accepted only when it contains the whole
		 * used index, so its unused tail can be initialized to zero as well.
		 */
		valid_image = ntfs_redo_index_mst_valid(ib, entry->bytes_per_index);
		if (!logged_image &&
		    (post_read_mst_fixup((struct ntfs_record *)ib,
				entry->bytes_per_index) ||
		     !ntfs_is_indx_recordp(&ib->magic))) {
			err = -EINVAL;
			kfree(buffer);
			goto out_close;
		}
		if (logged_image)
			memset(buffer + record_off, 0, entry->bytes_per_index);
		if (valid_image && replay_lsn &&
		    replay_lsn <= le64_to_cpu(ib->lsn) &&
		    le64_to_cpu(ib->lsn) <= entry->env->layout.current_lsn) {
			err = 0;
			kfree(buffer);
			goto out_close;
		}
		memcpy(buffer + record_off, data, data_len);
		ib = (struct index_block *)(buffer + record_off);
		if (replay_lsn)
			ib->lsn = cpu_to_le64(replay_lsn);
		if (pre_write_mst_fixup((struct ntfs_record *)(buffer + record_off),
			    entry->bytes_per_index)) {
			err = -EINVAL;
			kfree(buffer);
			goto out_close;
		}

		err = ntfs_redo_rw_lcns(vol, entry, lrh, 0, buffer, bytes, true);
		kfree(buffer);
		if (err) {
			goto out_close;
		}
	} else {
		/*
		 * Write through the reconstructed dirty-page mapping instead of
		 * going through the inode, which would merge
		 * the dirty-page-seeded runlist with the attribute's mapping
		 * pairs and can report a false overlap (see ntfs_redo_rw_lcns).
		 */
		err = ntfs_redo_rw_lcns(vol, entry, lrh, record_off, (u8 *)data,
				data_len, true);
		if (err) {
			goto out_close;
		}
	}

	err = 0;
out_close:
	return err == -EALREADY ? 0 : err;
}

/* Zero the exact tail range at the end of an MFT record, matching Win10Action37. */
static __maybe_unused int ntfs_redo_apply_zero_end_of_file_record(struct ntfs_volume *vol,
		const struct ntfs_log_rec_hdr *lrh, u64 replay_lsn, u16 data_len)
{
	struct ntfs_inode *ni;
	struct inode *vi;
	struct mft_record *mrec;
	u64 mft_no;
	u16 zero_off;
	int err;

	if (!data_len)
		return 0;

	mft_no = ntfs_redo_stream_base_pos(vol, lrh) >>
		vol->mft_record_size_bits;
	zero_off = le16_to_cpu(lrh->record_off) + le16_to_cpu(lrh->attr_off);
	/* This operation is only valid when the redo length exactly reaches record end. */
	if (zero_off >= vol->mft_record_size ||
	    data_len != vol->mft_record_size - zero_off)
		return -EINVAL;

	/*
	 * This record can describe a newly-created file whose $DATA attribute
	 * has not yet been replayed.  ntfs_iget() parses the full inode and
	 * fails on that intermediate on-disk state, but this opcode only edits
	 * bytes in the MFT record itself.
	 */
	ni = ntfs_redo_get_mft_record_inode(vol, mft_no, &vi);
	if (IS_ERR(ni))
		return PTR_ERR(ni);

	mrec = map_mft_record(ni);
	if (IS_ERR(mrec)) {
		err = PTR_ERR(mrec);
		goto out_put;
	}
	if (replay_lsn && replay_lsn <= le64_to_cpu(mrec->lsn)) {
		err = 0;
		goto out_unmap;
	}
	if (replay_lsn)
		mrec->lsn = cpu_to_le64(replay_lsn);

	memset((u8 *)mrec + zero_off, 0, data_len);
	err = ntfs_redo_commit_mft_record(ni, mrec);
out_unmap:
	unmap_mft_record(ni);
out_put:
	ntfs_redo_put_mft_record_inode(ni, vi);
	return err;
}


static __maybe_unused int ntfs_redo_apply_mft_record(struct ntfs_volume *vol,
		const struct ntfs_redo_open_attr *entry,
		const struct ntfs_log_rec_hdr *lrh, u16 op, u64 replay_lsn,
		u64 current_lsn, u32 rec_len, u16 data_off, u16 data_len)
{
	const u8 *data;
	const struct attr_record *new_attr;
	struct ntfs_inode *ni;
	struct inode *vi;
	struct mft_record *mrec;
	struct attr_record *attr;
	u64 mft_no;
	u32 used;
	u32 attr_len;
	u32 new_len;
	u16 record_off = le16_to_cpu(lrh->record_off);
	u16 attr_off = le16_to_cpu(lrh->attr_off);
	u16 instance;
	bool not_inline;
	bool attr_exists;
	int err;

	if (data_off > rec_len)
		return -EINVAL;
	/*
	 * A not-inline payload has no data bytes after the header: data_len is
	 * the nominal region size only.  This reaches the MFT-record path solely
	 * for UpdateResidentValue (the dispatcher drops the other not-inline
	 * ops), which zero-fills the region rather than copying.  @data must not
	 * be dereferenced in that case.
	 */
	not_inline = data_len > rec_len - data_off;
	data = not_inline ? NULL : (const u8 *)lrh + data_off;
	mft_no = ntfs_redo_stream_base_pos(vol, lrh) >>
		vol->mft_record_size_bits;

	ni = ntfs_redo_get_mft_record_inode(vol, mft_no, &vi);
	if (IS_ERR(ni))
		return PTR_ERR(ni);

	mrec = map_mft_record(ni);
	if (IS_ERR(mrec)) {
		err = PTR_ERR(mrec);
		/*
		 * Deallocating a record that cannot be mapped is a no-op: a
		 * record with no FILE magic (for example one whose allocating
		 * InitializeFileRecordSegment landed in a torn log tail and was
		 * never made durable) is already not in use, so undoing its
		 * allocation has nothing to do.  Treat it as success so the undo
		 * chain of the incomplete transaction can finish instead of
		 * aborting the whole replay.
		 */
		if (op == DeallocateFileRecordSegment)
			err = 0;
		goto out_iput;
	}

	/*
	 * A record with no FILE magic was never durably initialised -- its
	 * allocating InitializeFileRecordSegment landed in a torn log tail and
	 * was never made durable, so the record is still all zeroes on disk.
	 * Undoing its allocation has nothing to do: it is already free.  During
	 * the undo pass NVolReplaying() is set, so map_mft_record() accepts such
	 * a record leniently (see map_mft_record_folio()) rather than failing,
	 * which means the map-failure no-op above no longer catches this case.
	 * Skip the deallocation here instead of stamping a bogus sequence number
	 * into an otherwise-zero record and writing it back.
	 */
	if (op == DeallocateFileRecordSegment &&
	    !ntfs_is_file_record(mrec->magic)) {
		err = 0;
		goto out_unmap;
	}

	if (op != InitializeFileRecordSegment &&
	    op != DeallocateFileRecordSegment &&
	    ntfs_mft_record_check(vol, mrec, mft_no)) {
		err = -EINVAL;
		goto out_unmap;
	}
	/*
	 * Newly allocated MFT clusters can still contain an earlier volume's
	 * records or arbitrary file data.  Such bytes are not a newer home
	 * image: WAL forbids a valid record LSN beyond the durable log tail.
	 * In particular, do not let their bogus LSN suppress initialization.
	 */
	if (replay_lsn && ntfs_is_file_record(mrec->magic) &&
	    le64_to_cpu(mrec->lsn) <= current_lsn) {
		u64 home_lsn = le64_to_cpu(mrec->lsn);

		/*
		 * CreateAttribute records may be folded into a new record's
		 * initializer without advancing its LSN.  The shared MFT folio
		 * can still contain the earlier, empty image at that same LSN.
		 */
		if (replay_lsn < home_lsn ||
		    (replay_lsn == home_lsn &&
		     (op != InitializeFileRecordSegment ||
		      le16_to_cpu(lrh->undo_op) !=
					DeallocateFileRecordSegment))) {
			err = 0;
			goto out_unmap;
		}
	}

	used = le32_to_cpu(mrec->bytes_in_use);
	switch (op) {
	case InitializeFileRecordSegment:
		if (record_off > vol->mft_record_size ||
		    data_len > vol->mft_record_size - record_off) {
			err = -EINVAL;
			goto out_unmap;
		}
		memcpy((u8 *)mrec + record_off, data, data_len);
		break;

	case DeallocateFileRecordSegment:
		if (!(mrec->flags & MFT_RECORD_IN_USE))
			break;
		mrec->flags &= ~MFT_RECORD_IN_USE;
		le16_add_cpu(&mrec->sequence_number, 1);
		if (!mrec->sequence_number)
			mrec->sequence_number = cpu_to_le16(1);
		break;

	case WriteEndOfFileRecordSegment:
		if (record_off > vol->mft_record_size ||
		    data_len > vol->mft_record_size - record_off) {
			err = -EINVAL;
			goto out_unmap;
		}
		err = ntfs_redo_record_attr_at(mrec, record_off, true, &attr);
		if (err) {
			goto out_unmap;
		}
		memcpy((u8 *)mrec + record_off, data, data_len);
		mrec->bytes_in_use = cpu_to_le32(ALIGN(record_off + data_len, 8));
		break;

	case CreateAttribute:
		if (data_len < offsetof(struct attr_record, data.resident) +
				sizeof(new_attr->data.resident)) {
			err = -EINVAL;
			goto out_unmap;
		}
		new_attr = (const struct attr_record *)data;
		attr_len = le32_to_cpu(new_attr->length);
		err = ntfs_redo_record_attr_at(mrec, record_off, true, &attr);
		if (err) {
			goto out_unmap;
		}
		if (!IS_ALIGNED(attr_len, 8) || attr_len > data_len ||
		    record_off > used || attr_len > vol->mft_record_size - used) {
			err = -EINVAL;
			goto out_unmap;
		}
		if (le16_to_cpu(lrh->redo_op) == DeleteAttribute &&
		    le16_to_cpu(lrh->undo_op) == CreateAttribute) {
			err = ntfs_redo_check_attr_instance(mrec, new_attr, attr_len,
					&attr_exists);
			if (err)
				goto out_unmap;
			if (attr_exists) {
				/* A retried undo must not duplicate the restored attribute. */
				err = 0;
				goto out_unmap;
			}
		}
		memmove((u8 *)mrec + record_off + attr_len,
			(u8 *)mrec + record_off, used - record_off);
		memcpy((u8 *)mrec + record_off, new_attr, attr_len);
		mrec->bytes_in_use = cpu_to_le32(used + attr_len);
		instance = le16_to_cpu(new_attr->instance);
		if (le16_to_cpu(mrec->next_attr_instance) <= instance)
			mrec->next_attr_instance = cpu_to_le16(instance + 1);
		if (!new_attr->non_resident &&
		    new_attr->data.resident.flags & RESIDENT_ATTR_IS_INDEXED)
			le16_add_cpu(&mrec->link_count, 1);
		break;

	case DeleteAttribute:
		/*
		 * For structural MFT-record ops the log record's open attribute
		 * is the $MFT $DATA container that anchors dirty-page tracking,
		 * not the attribute being deleted, so do not type-check against
		 * it -- record_off alone identifies the target attribute.
		 */
		err = ntfs_redo_locate_attr(mrec, NULL, record_off, &attr);
		if (err) {
			/*
			 * No valid attribute at @record_off means the on-disk
			 * record already reflects the deletion (or a later state
			 * that superseded it).  Redo must be idempotent:
			 * re-deleting an already-absent attribute is a no-op,
			 * not a reason to abort the whole replay.
			 */
			if (err == -EINVAL)
				err = 0;
			goto out_unmap;
		}
		attr_len = le32_to_cpu(attr->length);
		if (record_off > used || attr_len > used - record_off) {
			err = -EINVAL;
			goto out_unmap;
		}
		if (!attr->non_resident &&
		    attr->data.resident.flags & RESIDENT_ATTR_IS_INDEXED)
			le16_add_cpu(&mrec->link_count, -1);
		memmove(attr, (u8 *)attr + attr_len,
			used - record_off - attr_len);
		mrec->bytes_in_use = cpu_to_le32(used - attr_len);
		break;

	case UpdateResidentValue:
		/*
		 * As for DeleteAttribute, the open attribute here is the $MFT
		 * $DATA container, not the resident attribute being updated
		 * (which may be $STANDARD_INFORMATION, $FILE_NAME, ...).  Locate
		 * the target by record_off only, without a type check.
		 */
		err = ntfs_redo_locate_attr(mrec, NULL, record_off, &attr);
		if (err) {
			goto out_unmap;
		}
		if (attr->non_resident || attr_off <
		    le16_to_cpu(attr->data.resident.value_offset)) {
			err = -EINVAL;
			goto out_unmap;
		}
		attr_len = le32_to_cpu(attr->length);
		new_len = ALIGN(attr_off + data_len, 8);
		if (le16_to_cpu(lrh->redo_len) == le16_to_cpu(lrh->undo_len)) {
			if (attr_off + data_len > attr_len) {
				err = -EINVAL;
				goto out_unmap;
			}
		} else {
			err = ntfs_attr_record_resize(mrec, attr, new_len);
			if (err) {
				goto out_unmap;
			}
		}
		/*
		 * For a not-inline redo the log holds no data: the attribute was
		 * grown to hold contents that had not been written before the
		 * crash, so the recovered region is zero.  Inline redos copy the
		 * logged bytes as usual.
		 */
		if (not_inline)
			memset((u8 *)attr + attr_off, 0, data_len);
		else
			memmove((u8 *)attr + attr_off, data, data_len);
		/*
		 * Only a resizing update (redo_len != undo_len) changes the
		 * resident value's length.  A pure in-place overwrite
		 * (redo_len == undo_len) must keep value_length: recomputing
		 * it from this write's end offset would truncate the value
		 * whenever the update touches a byte before the end.  A directory
		 * index $BITMAP is updated one byte at a time. If the last such
		 * byte sits before the end, the bitmap would shrink and become
		 * too small for its (larger) index allocation, breaking directory
		 * lookups after replay ("Index bitmap too small ...").
		 */
		if (le16_to_cpu(lrh->redo_len) != le16_to_cpu(lrh->undo_len))
			attr->data.resident.value_length =
				cpu_to_le32(attr_off + data_len -
				    le16_to_cpu(attr->data.resident.value_offset));
		break;

	default:
		err = -EINVAL;
		goto out_unmap;
	}

	if (replay_lsn)
		mrec->lsn = cpu_to_le64(replay_lsn);

	err = ntfs_redo_commit_mft_record(ni, mrec);
out_unmap:
	unmap_mft_record(ni);
out_iput:
	if (vi)
		iput(vi);
	else
		ntfs_clear_extent_inode(ni);
	return err;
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

/* A resized DATA attribute may live in an extent. Filenames belong to its base. */
static struct inode *ntfs_redo_filename_inode(struct ntfs_volume *vol,
		u64 mft_no)
{
	struct ntfs_inode *ni;
	struct mft_record *mrec;
	struct inode *vi;
	__le64 reference = 0;
	bool is_extent = false;
	int err = 0;

	/* Recovery may have rolled back MFT growth that contained this record. */
	if (mft_no >= ((u64)i_size_read(vol->mft_ino) >>
			vol->mft_record_size_bits))
		return ERR_PTR(-ENOENT);

	ni = ntfs_redo_get_mft_record_inode(vol, mft_no, &vi);
	if (IS_ERR(ni))
		return ERR_CAST(ni);
	mrec = map_mft_record(ni);
	if (IS_ERR(mrec)) {
		err = PTR_ERR(mrec);
		goto out_put;
	}
	if (!(mrec->flags & MFT_RECORD_IN_USE) ||
	    (!mrec->base_mft_record && !mrec->link_count)) {
		err = -ENOENT;
	} else {
		is_extent = !!mrec->base_mft_record;
		reference = mrec->base_mft_record ? mrec->base_mft_record :
			MK_LE_MREF(mft_no, le16_to_cpu(mrec->sequence_number));
	}
	unmap_mft_record(ni);
out_put:
	if (vi)
		iput(vi);
	else
		ntfs_clear_extent_inode(ni);
	if (err)
		return ERR_PTR(err);

	/* An extent can outlive its last filename together with its base. */
	if (is_extent) {
		ni = ntfs_redo_get_mft_record_inode(vol, MREF_LE(reference), &vi);
		if (IS_ERR(ni))
			return ERR_CAST(ni);
		mrec = map_mft_record(ni);
		if (IS_ERR(mrec)) {
			err = PTR_ERR(mrec);
		} else {
			if (!(mrec->flags & MFT_RECORD_IN_USE) ||
			    !mrec->link_count)
				err = -ENOENT;
			else if (mrec->base_mft_record ||
				 le16_to_cpu(mrec->sequence_number) !=
					MSEQNO_LE(reference))
				err = -EIO;
			unmap_mft_record(ni);
		}
		if (vi)
			iput(vi);
		else
			ntfs_clear_extent_inode(ni);
		if (err)
			return ERR_PTR(err);
	}

	vi = ntfs_iget(vol->sb, MREF_LE(reference));
	if (IS_ERR(vi))
		return vi;
	if (NTFS_I(vi)->seq_no != MSEQNO_LE(reference)) {
		iput(vi);
		return ERR_PTR(-EIO);
	}
	return vi;
}

/*
 * Refresh the $FILE_NAME size copies of every record collected above.
 *
 * Runs after undo, so the sizes it propagates are the ones recovery settled on
 * rather than an intermediate value redo happened to write.  Failures here only
 * leave the copy stale, which fsck repairs, so none of them abort the mount.
 */
void ntfs_redo_sync_file_names(struct ntfs_volume *vol,
		struct rb_root *fn_sync)
{
	struct ntfs_redo_fn_sync *node;
	struct rb_node *rb;
	struct mft_record *mrec;
	struct ntfs_inode *ni;
	struct inode *vi;

	for (rb = rb_first(fn_sync); rb; rb = rb_next(rb)) {
		node = rb_entry(rb, struct ntfs_redo_fn_sync, node);
		vi = ntfs_redo_filename_inode(vol, node->mft_no);
		if (IS_ERR(vi)) {
			if (PTR_ERR(vi) != -ENOENT)
				ntfs_warning(vol->sb,
					"Failed to resolve filename base for replayed inode %llu (error %ld).",
					(unsigned long long)node->mft_no,
					PTR_ERR(vi));
			continue;
		}
		if (is_bad_inode(vi)) {
			iput(vi);
			continue;
		}

		ni = NTFS_I(vi);
		if (ntfs_inode_sync_filename(ni)) {
			iput(vi);
			continue;
		}

		/*
		 * The index copies were written by the sync above, but the
		 * $FILE_NAME inside this record is only marked dirty.  The mount
		 * has not set SB_ACTIVE yet, so iput() may evict the inode
		 * without writing it. Commit the record here instead.
		 */
		mrec = map_mft_record(ni);
		if (!IS_ERR(mrec)) {
			if (!ntfs_prepare_mft_record_write(ni)) {
				mark_mft_record_dirty(ni);
				write_mft_record(ni, mrec, 1);
			}
			unmap_mft_record(ni);
		}
		iput(vi);
	}
}

void ntfs_redo_free_fn_sync(struct rb_root *fn_sync)
{
	struct ntfs_redo_fn_sync *node;
	struct rb_node *rb;

	while ((rb = rb_first(fn_sync))) {
		node = rb_entry(rb, struct ntfs_redo_fn_sync, node);
		rb_erase(rb, fn_sync);
		kfree(node);
	}
}
