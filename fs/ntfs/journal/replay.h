/* SPDX-License-Identifier: GPL-2.0-or-later */
/* NTFS recovery state shared by the log walker and operation handlers. */
#ifndef _LINUX_NTFS_JOURNAL_REPLAY_H
#define _LINUX_NTFS_JOURNAL_REPLAY_H

#include <linux/list.h>
#include <linux/rbtree.h>

#include "../journal.h"
#include "format.h"

/*
 * struct ntfs_redo_open_attr - In-memory expansion of one open-attribute slot
 *
 * Caches the attribute identity and decoded name information that redo/undo
 * use when locating target attributes inside MFT records.
 *
 * @list:                 Link in env->open_attrs.
 * @offset:               Offset of the original on-disk checkpoint slot.
 * @type:                 NTFS attribute type code.
 * @mref:                 MFT reference of the file owning the attribute.
 * @bytes_per_index:      Index block size for index-related attributes.
 * @is_dirty_pages:       True when this entry refers to the dirty-pages stream.
 * @name:                 Heap-allocated UTF-16 attribute name buffer.
 * @name_len:             Number of UTF-16 code units in @name.
 */
struct ntfs_redo_open_attr {
	struct list_head list;
	struct ntfs_redo_env *env;
	u16 offset;
	__le32 type;
	__le64 mref;
	u32 bytes_per_index;
	bool is_dirty_pages;
	bool expects_name;
	u8 expected_name_len;
	__le16 *name;
	u16 name_len;
};

/*
 * struct ntfs_redo_transaction - In-memory transaction state for replay walks
 *
 * Tracks transaction slots that remain relevant after checkpoint loading so
 * undo can follow the correct chains later.
 *
 * @list:                 Link in env->transactions.
 * @slot:                 Original checkpoint slot number for the transaction.
 * @state:                Current transaction state from enum ntfs_transact_state.
 * @first_lsn:            First LSN belonging to the transaction.
 * @undo_next_lsn:        Next LSN undo should consume for the transaction.
 */
struct ntfs_redo_transaction {
	struct list_head list;
	u32 slot;
	u8 state;
	u64 first_lsn;
	u64 undo_next_lsn;
};

/*
 * struct ntfs_redo_dirty_page - In-memory dirty-page checkpoint/prepass state
 *
 * Tracks the LCN array associated with one dirty-page slot so analysis-like
 * prepass updates such as DeleteDirtyClusters and HotFix can refine the
 * earliest redo LSN before the real redo walk begins.
 *
 * @list:                 Link in env->dirty_pages.
 * @target_attr:          Open-attribute slot referenced by this dirty page.
 * @transfer_len:         Serialized byte span represented by the slot.
 * @lcns_follow:          Number of valid LCNs in @page_lcns.
 * @vcn:                  Starting VCN of the dirty page range.
 * @oldest_lsn:           Earliest LSN still required to refresh this page.
 * @page_lcns:            Current LCNs associated with the dirty pages.
 */
struct ntfs_redo_dirty_page {
	struct list_head list;
	u32 target_attr;
	u32 transfer_len;
	u32 lcns_follow;
	u64 vcn;
	u64 oldest_lsn;
	u64 *page_lcns;
};

/*
 * struct ntfs_redo_attr_state - Cached size state for one target attribute
 *
 * Lets multi-step redo helpers update allocated, logical, and initialized
 * sizes consistently while they replay a record sequence.
 *
 * @allocated_size:       Cached allocated size in bytes.
 * @data_size:            Cached logical size in bytes.
 * @initialized_size:     Cached initialized-data length in bytes.
 */
struct ntfs_redo_attr_state {
	s64 allocated_size;
	s64 data_size;
	s64 initialized_size;
};

/*
 * struct ntfs_redo_env - Shared working set for redo/undo helper routines
 *
 * Owns the decoded log geometry, checkpoint tables rebuilt in memory, and the
 * transaction/open-attribute lists used while walking the log.
 *
 * @ctx:                  Immutable replay context prepared from restart data.
 * @layout:               Decoded $LogFile geometry and replay cursor bounds.
 * @restart:              Checkpoint payload copied out of the restart dump.
 * @oldest_dirty_page_lsn:
 *                        Earliest oldest_lsn among dirty-page slots that are
 *                        still live after checkpoint/bootstrap/prepass.
 * @oldest_transaction_lsn:
 *                        Earliest LSN among active transactions reconstructed
 *                        from the checkpoint table.
 * @dirty_pages_loaded:   True once the checkpoint dirty-page dump has been
 *                        loaded into @dirty_pages for prepass updates.
 * @undo_needed:          True once prepass detects incomplete transactions
 *                        that require the undo walk.
 * @dirty_pages:          In-memory list of checkpoint dirty-page slots.
 * @open_attrs:           In-memory list of reconstructed open-attribute slots.
 * @transactions:         In-memory list of active transactions.
 * @fn_sync:              Caller-owned tree collecting MFT records whose
 *                        $FILE_NAME copies may need a post-recovery refresh.
 */
struct ntfs_redo_env {
	const struct ntfs_log_replay_ctx *ctx;
	struct ntfs_logfile_layout layout;
	struct ntfs_log_checkpoint restart;
	u64 checkpoint_record_lsn;
	u64 oldest_dirty_page_lsn;
	u64 oldest_transaction_lsn;
	bool dirty_pages_loaded;
	bool undo_needed;
	u16 open_attr_entry_size;
	struct list_head dirty_pages;
	struct list_head open_attrs;
	struct list_head transactions;
	struct rb_root *fn_sync;
};

static inline bool ntfs_redo_needs_fn_sync(u16 op,
		const struct ntfs_log_rec_hdr *lrh)
{
	return op == SetNewAttributeSizes ||
		(op == UpdateResidentValue && lrh->redo_len != lrh->undo_len);
}

/* Look up state reconstructed by the recovery passes. */
bool ntfs_redo_dirty_page_is_live(const struct ntfs_redo_dirty_page *entry);
bool ntfs_redo_skip_action(u16 op);
struct ntfs_redo_open_attr *ntfs_redo_find_open_attr(
		const struct ntfs_redo_env *env, u16 offset);
struct ntfs_redo_dirty_page *ntfs_redo_find_dirty_page(
		const struct ntfs_redo_env *env, u32 target_attr, u64 target_vcn,
		u32 lcns_follow);

/* Apply records and refresh changed file names. */
int ntfs_redo_note_fn_sync(struct ntfs_volume *vol,
		struct ntfs_redo_env *env, const struct ntfs_log_rec_hdr *lrh);
void ntfs_redo_sync_file_names(struct ntfs_volume *vol,
		struct rb_root *fn_sync);
void ntfs_redo_free_fn_sync(struct rb_root *fn_sync);
int ntfs_redo_apply_record(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh,
		u32 rec_len);
int ntfs_undo_apply_record(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh,
		u32 rec_len);

#endif /* _LINUX_NTFS_JOURNAL_REPLAY_H */
