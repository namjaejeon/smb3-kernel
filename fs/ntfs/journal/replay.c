// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS journal analysis, redo and undo passes. */

#include <linux/blkdev.h>
#include <linux/pagemap.h>
#include <linux/rbtree.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

#include "../attrib.h"
#include "../inode.h"
#include "../mft.h"
#include "../ntfs.h"
#include "../runlist.h"
#include "replay.h"

/*
 * struct ntfs_log_replay_ctx - Restart-derived state shared across replay passes
 *
 * Stores the minimal checkpoint and dirty-volume state that prepare/analyze
 * decode up front and that redo/undo consume later without reparsing restart
 * pages again.
 *
 * @valid:                True once the restart page has been parsed into this
 *                        context without structural errors.
 * @needs_replay:         True when the restart area says the volume was not
 *                        cleanly unmounted and redo/undo must run.
 * @is_clean:             True when the restart page reports a clean volume or
 *                        when the restart page itself is the CHKD variant.
 * @analysis_ready:       True after the analysis pass has reconstructed the
 *                        checkpoint-derived replay window and table counts.
 * @major_ver:            Major $LogFile version from the restart page.
 * @minor_ver:            Minor $LogFile version from the restart page.
 * @restart_flags:        Restart-area flags such as RESTART_VOLUME_IS_CLEAN.
 * @client_in_use:        Client slot index taken from client_in_use_list.
 * @current_lsn:          Current LSN recorded by the restart page / area.
 * @oldest_lsn:           Oldest LSN the replay code chooses to keep in
 *                        the current run.
 * @checkpoint_lsn:       LSN of the checkpoint record reached through the
 *                        active client record.
 * @oldest_dirty_page_lsn:
 *                        Earliest dirty-page LSN discovered in the checkpoint
 *                        dirty-page table.
 * @transaction_entries:  Number of active entries reconstructed from the
 *                        checkpoint transaction table.
 * @dirty_page_entries:   Number of dirty-page slots seen in the checkpoint
 *                        dirty-page table.
 */
struct ntfs_log_replay_ctx {
	bool valid;
	bool needs_replay;
	bool is_clean;
	bool analysis_ready;
	u16 major_ver;
	u16 minor_ver;
	u16 restart_flags;
	u16 client_in_use;
	u64 current_lsn;
	u64 oldest_lsn;
	u64 checkpoint_lsn;
	u64 oldest_dirty_page_lsn;
	u32 transaction_entries;
	u32 dirty_page_entries;
};

static bool ntfs_checkpoint_dump_ref_valid(__le64 lsn, __le32 len)
{
	return !!le64_to_cpu(lsn) == !!le32_to_cpu(len);
}

static bool ntfs_redo_undo_next_valid(const struct ntfs_logfile_layout *layout,
		u64 current_lsn, u64 next_lsn)
{
	return next_lsn && next_lsn < current_lsn &&
		next_lsn >= layout->oldest_lsn &&
		next_lsn <= layout->current_lsn;
}

typedef int (*ntfs_redo_walk_fn)(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh,
		u32 rec_len);

static inline const struct ntfs_log_batch_commit *
ntfs_log_batch_commit_candidate(const struct ntfs_log_rec_hdr *lrh, u32 bytes)
{
	const struct ntfs_log_batch_commit *commit;
	u16 redo_len;
	u16 off;

	if (!lrh || le16_to_cpu(lrh->redo_op) != Noop ||
	    le16_to_cpu(lrh->undo_op) != Noop ||
	    le16_to_cpu(lrh->target_attr) || le16_to_cpu(lrh->lcns_follow) ||
	    le16_to_cpu(lrh->undo_len))
		return NULL;
	redo_len = le16_to_cpu(lrh->redo_len);
	if (redo_len < sizeof(*commit))
		return NULL;
	off = le16_to_cpu(lrh->redo_off);
	if (off > bytes || redo_len > bytes - off)
		return NULL;
	commit = (const void *)((const u8 *)lrh + off);
	/*
	 * The incomplete on-disk form deliberately retains magic while its
	 * inverse is invalid.  Recovery recognizes it as a hard tail boundary.
	 */
	if (commit->magic != cpu_to_le64(NTFS_LOG_BATCH_COMMIT_MAGIC))
		return NULL;
	return commit;
}

static inline const struct ntfs_log_batch_commit *
ntfs_log_batch_commit_payload(const struct ntfs_log_rec_hdr *lrh, u32 bytes)
{
	const struct ntfs_log_batch_transactions *transactions;
	const struct ntfs_log_batch_commit *commit;
	u32 committed = 0;
	u16 redo_len;
	u16 version;
	u16 flags;
	u64 generation;
	unsigned int i;

	commit = ntfs_log_batch_commit_candidate(lrh, bytes);
	if (!commit)
		return NULL;
	generation = le64_to_cpu(commit->generation);
	version = le16_to_cpu(commit->version);
	flags = le16_to_cpu(commit->flags);
	redo_len = le16_to_cpu(lrh->redo_len);
	if (commit->magic_inv != cpu_to_le64(~NTFS_LOG_BATCH_COMMIT_MAGIC) ||
	    !generation || le64_to_cpu(commit->generation_inv) != ~generation ||
	    !le64_to_cpu(commit->first_lsn) ||
	    !le64_to_cpu(commit->last_lsn) || !commit->record_count)
		return NULL;
	if (version == NTFS_LOG_BATCH_COMMIT_VERSION_V1)
		return !flags && redo_len == sizeof(*commit) ? commit : NULL;
	if (version != NTFS_LOG_BATCH_COMMIT_VERSION ||
	    flags & ~NTFS_LOG_BATCH_COMMIT_RESTART_REQUIRED ||
	    redo_len != sizeof(*commit) + sizeof(*transactions) +
			NTFS_LOG_TRANSACTION_BITMAP_BYTES)
		return NULL;
	transactions = (const void *)(commit + 1);
	if (le16_to_cpu(transactions->bitmap_bytes) !=
			NTFS_LOG_TRANSACTION_BITMAP_BYTES ||
	    le16_to_cpu(transactions->bitmap_bits) !=
			NTFS_LOG_TRANSACTION_SLOT_COUNT)
		return NULL;
	for (i = 0; i < NTFS_LOG_TRANSACTION_BITMAP_BYTES; i++)
		committed += hweight8(transactions->bitmap[i]);
	/* Refuse set bits that do not name a real transaction-table slot. */
	if (NTFS_LOG_TRANSACTION_SLOT_COUNT & 7) {
		u8 valid = (1U << (NTFS_LOG_TRANSACTION_SLOT_COUNT & 7)) - 1;

		if (transactions->bitmap[NTFS_LOG_TRANSACTION_BITMAP_BYTES - 1] &
		    ~valid)
			return NULL;
	}
	if (committed != le32_to_cpu(transactions->committed_count))
		return NULL;
	return commit;
}

static inline bool ntfs_log_batch_commits_transaction(
		const struct ntfs_log_batch_commit *commit, unsigned int index)
{
	const struct ntfs_log_batch_transactions *transactions;

	if (!commit || le16_to_cpu(commit->version) !=
			NTFS_LOG_BATCH_COMMIT_VERSION ||
	    index >= NTFS_LOG_TRANSACTION_SLOT_COUNT)
		return false;
	transactions = (const void *)(commit + 1);
	return transactions->bitmap[index >> 3] & BIT(index & 7);
}

/* Return the byte span occupied by the live portion of a restart table dump. */
static inline u32 ntfs_restart_table_bytes(const struct ntfs_log_restart_table *restart_table)
{
	return (u32)le16_to_cpu(restart_table->used) *
		le16_to_cpu(restart_table->size) + sizeof(*restart_table);
}

static void ntfs_log_dump_lfs_record(const char *tag,
		const struct ntfs_lfs_record_hdr *hdr, u32 payload_len)
{
	pr_err("ntfs: %s: lfs this_lsn=%llu prev_lsn=%llu undo_next=%llu "
	       "data_len=%u payload_len=%u client_seq=%u client_idx=%u "
	       "record_type=0x%x transact_id=0x%x flags=0x%x\n",
	       tag,
	       (unsigned long long)le64_to_cpu(hdr->this_lsn),
	       (unsigned long long)le64_to_cpu(hdr->client_prev_lsn),
	       (unsigned long long)le64_to_cpu(hdr->client_undo_next_lsn),
	       le32_to_cpu(hdr->client_data_len), payload_len,
	       le16_to_cpu(hdr->client_seq), le16_to_cpu(hdr->client_idx),
	       le32_to_cpu(hdr->record_type), le32_to_cpu(hdr->transact_id),
	       le16_to_cpu(hdr->flags));
}

static void ntfs_log_dump_redo_record(const char *tag,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh, u32 rec_len)
{
	pr_err("ntfs: %s: lsn=%llu rec_len=%u redo_op=0x%x undo_op=0x%x "
	       "redo_off=%u redo_len=%u undo_off=%u undo_len=%u "
	       "target_attr=0x%x lcns_follow=%u record_off=%u attr_off=%u "
	       "cluster_off=%u target_vcn=%llu transact_id=0x%x\n",
	       tag, (unsigned long long)le64_to_cpu(hdr->this_lsn), rec_len,
	       le16_to_cpu(lrh->redo_op), le16_to_cpu(lrh->undo_op),
	       le16_to_cpu(lrh->redo_off), le16_to_cpu(lrh->redo_len),
	       le16_to_cpu(lrh->undo_off), le16_to_cpu(lrh->undo_len),
	       le16_to_cpu(lrh->target_attr), le16_to_cpu(lrh->lcns_follow),
	       le16_to_cpu(lrh->record_off), le16_to_cpu(lrh->attr_off),
	       le16_to_cpu(lrh->cluster_off),
	       (unsigned long long)le64_to_cpu(lrh->target_vcn),
	       le32_to_cpu(hdr->transact_id));
}

/*
 * Per-record trace variants used inside the discovery and redo/undo walk loops.
 * These fire once per log record, so they go through ntfs_debug() and compile
 * out entirely unless the driver is built with -DDEBUG. Otherwise they would
 * flood the kernel log during replay of a large journal.
 */
static void ntfs_log_debug_lfs_record(const char *tag,
		const struct ntfs_lfs_record_hdr *hdr, u32 payload_len)
{
	ntfs_debug("%s: lfs this_lsn=%llu prev_lsn=%llu undo_next=%llu "
	       "data_len=%u payload_len=%u client_seq=%u client_idx=%u "
	       "record_type=0x%x transact_id=0x%x flags=0x%x",
	       tag,
	       (unsigned long long)le64_to_cpu(hdr->this_lsn),
	       (unsigned long long)le64_to_cpu(hdr->client_prev_lsn),
	       (unsigned long long)le64_to_cpu(hdr->client_undo_next_lsn),
	       le32_to_cpu(hdr->client_data_len), payload_len,
	       le16_to_cpu(hdr->client_seq), le16_to_cpu(hdr->client_idx),
	       le32_to_cpu(hdr->record_type), le32_to_cpu(hdr->transact_id),
	       le16_to_cpu(hdr->flags));
}

static void ntfs_log_debug_redo_record(const char *tag,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh, u32 rec_len)
{
	ntfs_debug("%s: lsn=%llu rec_len=%u redo_op=0x%x undo_op=0x%x "
	       "redo_off=%u redo_len=%u undo_off=%u undo_len=%u "
	       "target_attr=0x%x lcns_follow=%u record_off=%u attr_off=%u "
	       "cluster_off=%u target_vcn=%llu transact_id=0x%x",
	       tag, (unsigned long long)le64_to_cpu(hdr->this_lsn), rec_len,
	       le16_to_cpu(lrh->redo_op), le16_to_cpu(lrh->undo_op),
	       le16_to_cpu(lrh->redo_off), le16_to_cpu(lrh->redo_len),
	       le16_to_cpu(lrh->undo_off), le16_to_cpu(lrh->undo_len),
	       le16_to_cpu(lrh->target_attr), le16_to_cpu(lrh->lcns_follow),
	       le16_to_cpu(lrh->record_off), le16_to_cpu(lrh->attr_off),
	       le16_to_cpu(lrh->cluster_off),
	       (unsigned long long)le64_to_cpu(lrh->target_vcn),
	       le32_to_cpu(hdr->transact_id));
}

static bool ntfs_log_action_supported(u16 op)
{
	if (ntfs_redo_skip_action(op))
		return true;

	switch (op) {
	case InitializeFileRecordSegment:
	case DeallocateFileRecordSegment:
	case WriteEndOfFileRecordSegment:
	case CreateAttribute:
	case DeleteAttribute:
	case UpdateResidentValue:
	case UpdateNonresidentValue:
	case UpdateMappingPairs:
	case SetNewAttributeSizes:
	case AddIndexEntryRoot:
	case DeleteIndexEntryRoot:
	case AddIndexEntryAllocation:
	case DeleteIndexEntryAllocation:
	case WriteEndOfIndexBuffer:
	case SetIndexEntryVcnRoot:
	case SetIndexEntryVcnAllocation:
	case UpdateFileNameRoot:
	case UpdateFileNameAllocation:
	case SetBitsInNonresidentBitMap:
	case ClearBitsInNonresidentBitMap:
	case UpdateRecordDataRoot:
	case UpdateRecordDataAllocation:
	case ZeroEndOfFileRecord:
		return true;
	default:
		return false;
	}
}

/* Iterate only allocated restart-table entries, skipping free-list bookkeeping. */
static void *ntfs_next_restart_table_entry(const struct ntfs_log_restart_table *restart_table,
		const void *cur)
{
	__le32 *entry;
	u16 rec_size;
	u32 bytes;

	if (!restart_table)
		return NULL;

	rec_size = le16_to_cpu(restart_table->size);
	if (!rec_size)
		return NULL;

	if (!cur) {
		if (!le16_to_cpu(restart_table->total))
			return NULL;
		entry = (__le32 *)((u8 *)restart_table + sizeof(*restart_table));
	} else {
		entry = (__le32 *)((u8 *)cur + rec_size);
	}

	bytes = ntfs_restart_table_bytes(restart_table);
	for (; (u8 *)entry < (u8 *)restart_table + bytes;
	     entry = (__le32 *)((u8 *)entry + rec_size)) {
		if (*entry == RESTART_ENTRY_ALLOCATED_LE)
			return entry;
	}

	return NULL;
}

static int ntfs_redo_discover_current_lsn(struct ntfs_volume *vol,
		struct ntfs_logfile_layout *layout, u64 start_lsn)
{
	struct ntfs_lfs_record_hdr hdr;
	void *payload = NULL;
	u64 saved_current;
	u64 committed_lsn;
	u64 last_lsn = 0;
	u64 previous_lsn = 0;
	u64 next_lsn;
	u64 lsn;
	u64 max_records;
	u64 records = 0;
	u32 payload_len;
	bool marker_protocol = false;
	int err;

	if (!start_lsn)
		return 0;

	saved_current = layout->current_lsn;
	committed_lsn = saved_current;
	layout->current_lsn = U64_MAX;
	max_records = ntfs_log_total_avail(layout) / 8;
	ntfs_debug("ntfs: %s: start_lsn=%llu saved_current=%llu oldest=%llu max_records=%llu\n",
	       __func__, (unsigned long long)start_lsn,
	       (unsigned long long)saved_current,
	       (unsigned long long)layout->oldest_lsn,
	       (unsigned long long)max_records);
	for (lsn = start_lsn; lsn && records++ < max_records; lsn = next_lsn) {
		err = ntfs_log_read_client_record(vol->logfile_ino, layout, lsn,
				&hdr, &payload, &payload_len);
		if (err) {
			ntfs_debug("ntfs: %s: stop/error lsn=%llu last_lsn=%llu saved_current=%llu records=%llu err=%d\n",
			       __func__, (unsigned long long)lsn,
			       (unsigned long long)last_lsn,
			       (unsigned long long)saved_current,
			       (unsigned long long)records, err);
			if (!last_lsn || lsn <= saved_current ||
			    (err != -EINVAL && err != -EOPNOTSUPP))
				goto out_restore;
			break;
		}
		ntfs_log_debug_lfs_record("discover-current-lsn", &hdr, payload_len);
		if (hdr.record_type == LFS_CLIENT_RECORD &&
		    payload_len >= sizeof(struct ntfs_log_rec_hdr)) {
			const struct ntfs_log_rec_hdr *lrh = payload;
			const struct ntfs_log_batch_commit *candidate;
			const struct ntfs_log_batch_commit *commit;

			candidate = ntfs_log_batch_commit_candidate(lrh,
					payload_len);
			commit = ntfs_log_batch_commit_payload(lrh, payload_len);
			if (candidate && (!commit || !previous_lsn ||
			    le64_to_cpu(commit->last_lsn) != previous_lsn ||
			    le64_to_cpu(commit->first_lsn) > previous_lsn)) {
				/* An incomplete or misplaced marker terminates the tail. */
				marker_protocol = true;
				kfree(payload);
				payload = NULL;
				break;
			}
			if (commit) {
				marker_protocol = true;
				/*
				 * This marker was deliberately written without FUA and is
				 * committed only by a restart page covering its LSN.  An
				 * older restart must treat an early/reordered marker write as
				 * an incomplete tail.
				 */
				if ((le16_to_cpu(commit->flags) &
				     NTFS_LOG_BATCH_COMMIT_RESTART_REQUIRED) &&
				    lsn > saved_current) {
					kfree(payload);
					payload = NULL;
					break;
				}
				if (lsn > committed_lsn)
					committed_lsn = lsn;
			}
		}

		last_lsn = lsn;
		previous_lsn = lsn;
		err = ntfs_log_next_lsn(vol->logfile_ino, layout, lsn,
				&hdr, &next_lsn);
		kfree(payload);
		payload = NULL;
		if (err)
			goto out_restore;
	}

	if (records > max_records) {
		err = -EINVAL;
		pr_err("ntfs: %s: record walk exceeded max records=%llu max_records=%llu\n",
		       __func__, (unsigned long long)records,
		       (unsigned long long)max_records);
		goto out_restore;
	}
	/*
	 * Legacy logs have no marker and retain the old complete-record scan.
	 * Once a marker is observed, an otherwise valid but unfenced tail is an
	 * incomplete batch and must not become visible to redo/undo.
	 */
	layout->current_lsn = marker_protocol ? committed_lsn :
		max(saved_current, last_lsn);
	ntfs_debug("ntfs: %s: discovered current_lsn=%llu last_lsn=%llu saved_current=%llu batch_markers=%d\n",
	       __func__, (unsigned long long)layout->current_lsn,
	       (unsigned long long)last_lsn,
	       (unsigned long long)saved_current, marker_protocol);
	return 0;

out_restore:
	kfree(payload);
	layout->current_lsn = saved_current;
	return err;
}

/* Release one reconstructed open-attribute entry. */
static void ntfs_redo_free_open_attr(struct ntfs_redo_open_attr *entry)
{
	kfree(entry->name);
	kfree(entry);
}

/* Drop all reconstructed open-attribute entries at the end of a replay pass. */
static void ntfs_redo_clear_open_attrs(struct ntfs_redo_env *env)
{
	struct ntfs_redo_open_attr *entry;
	struct ntfs_redo_open_attr *next;

	list_for_each_entry_safe(entry, next, &env->open_attrs, list) {
		list_del(&entry->list);
		ntfs_redo_free_open_attr(entry);
	}
}

static void ntfs_redo_free_dirty_page(struct ntfs_redo_dirty_page *entry)
{
	kfree(entry->page_lcns);
	kfree(entry);
}

bool ntfs_redo_dirty_page_is_live(const struct ntfs_redo_dirty_page *entry)
{
	u32 index;

	for (index = 0; index < entry->lcns_follow; index++) {
		if (entry->page_lcns[index])
			return true;
	}

	return false;
}

static void ntfs_redo_recalc_dirty_pages(struct ntfs_redo_env *env)
{
	struct ntfs_redo_dirty_page *entry;

	env->oldest_dirty_page_lsn = 0;
	list_for_each_entry(entry, &env->dirty_pages, list) {
		if (!ntfs_redo_dirty_page_is_live(entry))
			continue;
		if (!env->oldest_dirty_page_lsn ||
		    entry->oldest_lsn < env->oldest_dirty_page_lsn)
			env->oldest_dirty_page_lsn = entry->oldest_lsn;
	}
}

static void ntfs_redo_clear_dirty_pages(struct ntfs_redo_env *env)
{
	struct ntfs_redo_dirty_page *entry;
	struct ntfs_redo_dirty_page *next;

	list_for_each_entry_safe(entry, next, &env->dirty_pages, list) {
		list_del(&entry->list);
		ntfs_redo_free_dirty_page(entry);
	}
	env->oldest_dirty_page_lsn = 0;
	env->dirty_pages_loaded = false;
}

/* Drop all reconstructed transaction-table entries at the end of a replay pass. */
static void ntfs_redo_clear_transactions(struct ntfs_redo_env *env)
{
	struct ntfs_redo_transaction *entry;
	struct ntfs_redo_transaction *next;

	list_for_each_entry_safe(entry, next, &env->transactions, list) {
		list_del(&entry->list);
		kfree(entry);
	}
	env->oldest_transaction_lsn = 0;
	env->undo_needed = false;
}

static void ntfs_redo_recalc_transactions(struct ntfs_redo_env *env)
{
	struct ntfs_redo_transaction *entry;

	env->oldest_transaction_lsn = 0;
	env->undo_needed = false;
	list_for_each_entry(entry, &env->transactions, list) {
		if (entry->first_lsn && (!env->oldest_transaction_lsn ||
		    entry->first_lsn < env->oldest_transaction_lsn))
			env->oldest_transaction_lsn = entry->first_lsn;
		if (entry->state == TransactionActive && entry->undo_next_lsn)
			env->undo_needed = true;
	}
}

static struct ntfs_redo_transaction *ntfs_redo_find_transaction(
		const struct ntfs_redo_env *env, u32 slot)
{
	struct ntfs_redo_transaction *entry;

	list_for_each_entry(entry, &env->transactions, list) {
		if (entry->slot == slot)
			return entry;
	}

	return NULL;
}

static struct ntfs_redo_transaction *ntfs_redo_get_transaction(
		struct ntfs_redo_env *env, u32 slot, u64 first_lsn)
{
	struct ntfs_redo_transaction *entry;

	entry = ntfs_redo_find_transaction(env, slot);
	if (entry)
		return entry;

	entry = kzalloc(sizeof(*entry), GFP_NOFS);
	if (!entry)
		return NULL;

	entry->slot = slot;
	entry->state = TransactionActive;
	entry->first_lsn = first_lsn;
	entry->undo_next_lsn = first_lsn;
	INIT_LIST_HEAD(&entry->list);
	list_add_tail(&entry->list, &env->transactions);
	return entry;
}

/* Materialize one transaction-table slot into an in-memory replay record. */
static int ntfs_redo_add_transaction(struct ntfs_redo_env *env, u32 slot,
		const struct ntfs_transaction_entry *disk)
{
	struct ntfs_redo_transaction *entry;

	entry = kzalloc(sizeof(*entry), GFP_NOFS);
	if (!entry)
		return -ENOMEM;

	entry->slot = slot;
	entry->state = disk->transact_state;
	entry->first_lsn = le64_to_cpu(disk->first_lsn);
	entry->undo_next_lsn = le64_to_cpu(disk->undo_next_lsn);
	INIT_LIST_HEAD(&entry->list);
	list_add_tail(&entry->list, &env->transactions);
	ntfs_redo_recalc_transactions(env);

	return 0;
}

/* Skip actions handled during prepass or intentionally ignored by replay. */
bool ntfs_redo_skip_action(u16 op)
{
	switch (op) {
	case Noop:
	case CompensationLogRecord:
	case DeleteDirtyClusters:
	case HotFix:
	case EndTopLevelAction:
	case PrepareTransaction:
	case CommitTransaction:
	case ForgetTransaction:
	case OpenNonresidentAttribute:
	case OpenAttributeTableDump:
	case AttributeNamesDump:
	case DirtyPageTableDump:
	case TransactionTableDump:
		return true;
	default:
		return false;
	}
}

/* Find the reconstructed open-attribute entry referenced by target_attr. */
struct ntfs_redo_open_attr *ntfs_redo_find_open_attr(
		const struct ntfs_redo_env *env, u16 offset)
{
	struct ntfs_redo_open_attr *entry;

	list_for_each_entry(entry, &env->open_attrs, list) {
		if (entry->offset == offset)
			return entry;
	}

	return NULL;
}

/* Return an existing open-attribute entry or allocate a new one on demand. */
static struct ntfs_redo_open_attr *ntfs_redo_get_open_attr(
		struct ntfs_redo_env *env, u16 offset)
{
	struct ntfs_redo_open_attr *entry;

	entry = ntfs_redo_find_open_attr(env, offset);
	if (entry)
		return entry;

	entry = kzalloc(sizeof(*entry), GFP_NOFS);
	if (!entry)
		return NULL;

	entry->offset = offset;
	entry->env = env;
	INIT_LIST_HEAD(&entry->list);
	list_add_tail(&entry->list, &env->open_attrs);
	return entry;
}

/* Replace the cached attribute name for an open-attribute entry. */
static int ntfs_redo_set_open_attr_name(struct ntfs_redo_open_attr *entry,
		const __le16 *name, u16 name_bytes)
{
	__le16 *new_name;

	if (name_bytes & 1) {
		return -EINVAL;
	}

	if (!name_bytes) {
		kfree(entry->name);
		entry->name = NULL;
		entry->name_len = 0;
		return 0;
	}

	new_name = kmemdup(name, name_bytes, GFP_NOFS);
	if (!new_name) {
		return -ENOMEM;
	}

	kfree(entry->name);
	entry->name = new_name;
	entry->name_len = name_bytes / sizeof(*name);
	return 0;
}

/* Copy one on-disk OPEN_ATTR table slot into the replay environment. */
static int ntfs_redo_apply_open_attr_entry(struct ntfs_redo_env *env, u16 offset,
		const void *disk_entry)
{
	const struct ntfs_open_attr_entry_disk *disk = disk_entry;
	const struct ntfs_open_attr_entry_disk32 *disk32 = disk_entry;
	struct ntfs_redo_open_attr *entry;

	entry = ntfs_redo_get_open_attr(env, offset);
	if (!entry)
		return -ENOMEM;

	if (env->open_attr_entry_size == sizeof(*disk32)) {
		entry->type = disk32->type;
		entry->mref = disk32->mref;
		entry->bytes_per_index = le32_to_cpu(disk32->bytes_per_index);
		entry->is_dirty_pages = disk32->is_dirty_pages;
		entry->expects_name = disk32->is_attr_name;
		entry->expected_name_len = disk32->name_len;
	} else {
		entry->type = disk->type;
		entry->mref = disk->mref;
		entry->bytes_per_index = le32_to_cpu(disk->bytes_per_index);
		entry->is_dirty_pages = disk->is_dirty_pages;
		entry->expects_name = disk->is_attr_name;
		entry->expected_name_len = disk->name_len;
	}

	kfree(entry->name);
	entry->name = NULL;
	entry->name_len = 0;
	return 0;
}

/* Rebuild the in-memory open-attribute table from the checkpoint dump. */
static int ntfs_redo_apply_open_attr_dump(struct ntfs_redo_env *env,
		const void *buf, u32 bytes)
{
	const struct ntfs_log_restart_table *restart_table = buf;
	const void *cur = NULL;

	if (bytes < sizeof(*restart_table) ||
	    !ntfs_log_validate_restart_table(restart_table, bytes) ||
	    ntfs_restart_table_bytes(restart_table) != bytes ||
	    le16_to_cpu(restart_table->size) < env->open_attr_entry_size)
		return -EINVAL;

	/* The checkpoint dump is authoritative, so start from a clean in-memory table. */
	ntfs_redo_clear_open_attrs(env);

	while ((cur = ntfs_next_restart_table_entry(restart_table, cur))) {
		u16 offset = (const u8 *)cur - (const u8 *)restart_table;
		const struct ntfs_open_attr_entry_disk *disk = cur;
		int err;

		err = ntfs_redo_apply_open_attr_entry(env, offset, disk);
		if (err)
			return err;
	}

	return 0;
}

/* Apply the separate attribute-name dump to the already reconstructed entries. */
static int ntfs_redo_apply_attr_names_dump(struct ntfs_redo_env *env,
		const void *buf, u32 bytes)
{
	struct ntfs_redo_open_attr *entry;
	u32 off = 0;

	while (off < bytes) {
		const struct ntfs_attr_name_entry *ane = (const void *)((const u8 *)buf + off);
		u16 offset;
		u16 name_bytes;
		int err;

		if (bytes - off < sizeof(*ane) || !ane->off) {
			if (memchr_inv((const u8 *)buf + off, 0, bytes - off))
				return -EINVAL;
			break;
		}
		offset = le16_to_cpu(ane->off);

		name_bytes = le16_to_cpu(ane->name_bytes);
		off += sizeof(*ane);
		if (!name_bytes || (name_bytes & 1) ||
		    name_bytes > bytes - off ||
		    bytes - off - name_bytes < sizeof(__le16) ||
		    memchr_inv((const u8 *)buf + off + name_bytes, 0,
			    sizeof(__le16)))
			return -EINVAL;

		entry = ntfs_redo_find_open_attr(env, offset);
		if (!entry)
			return -EUCLEAN;
		/* Windows leaves the name fields in the open-attribute entry zero. */
		if (entry->name ||
		    (entry->expects_name &&
		     entry->expected_name_len != name_bytes / sizeof(__le16)))
			return -EINVAL;

		err = ntfs_redo_set_open_attr_name(entry, ane->name, name_bytes);
		if (err)
			return err;

		/*
		 * Each name is followed by a trailing UTF-16 NUL terminator.
		 * Skip it too, otherwise it is misread as the next entry's
		 * zero @off and every name after the first is silently dropped.
		 */
		off += name_bytes;
		off += sizeof(__le16);
	}

	list_for_each_entry(entry, &env->open_attrs, list) {
		if (entry->expects_name &&
		    entry->name_len != entry->expected_name_len)
			return -EINVAL;
	}

	return 0;
}

struct ntfs_redo_dirty_page *ntfs_redo_find_dirty_page(
		const struct ntfs_redo_env *env, u32 target_attr, u64 target_vcn,
		u32 lcns_follow)
{
	struct ntfs_redo_dirty_page *entry;

	list_for_each_entry(entry, &env->dirty_pages, list) {
		if (entry->target_attr != target_attr)
			continue;
		if (target_vcn < entry->vcn)
			continue;
		if (target_vcn - entry->vcn >= entry->lcns_follow)
			continue;
		if (lcns_follow > entry->lcns_follow -
		    (target_vcn - entry->vcn))
			continue;
		return entry;
	}

	return NULL;
}

static int ntfs_redo_track_dirty_page(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh)
{
	struct ntfs_redo_dirty_page *entry;
	const struct ntfs_redo_open_attr *attr;
	u32 target_attr = le16_to_cpu(lrh->target_attr);
	u32 lcns_follow = le16_to_cpu(lrh->lcns_follow);
	u64 target_vcn = le64_to_cpu(lrh->target_vcn);
	u64 lsn = le64_to_cpu(hdr->this_lsn);
	u64 index;
	u32 i;

	if (!lcns_follow)
		return 0;

	entry = ntfs_redo_find_dirty_page(env, target_attr, target_vcn,
			lcns_follow);
	if (!entry) {
		entry = kzalloc_obj(struct ntfs_redo_dirty_page, GFP_NOFS);
		if (!entry)
			return -ENOMEM;

		entry->page_lcns = kcalloc(lcns_follow,
				sizeof(*entry->page_lcns), GFP_NOFS);
		if (!entry->page_lcns) {
			kfree(entry);
			return -ENOMEM;
		}

		entry->target_attr = target_attr;
		entry->transfer_len = lcns_follow << vol->cluster_size_bits;
		entry->lcns_follow = lcns_follow;
		entry->vcn = target_vcn;
		entry->oldest_lsn = lsn;
		INIT_LIST_HEAD(&entry->list);
		list_add_tail(&entry->list, &env->dirty_pages);
	} else if (!ntfs_redo_dirty_page_is_live(entry)) {
		/* A later allocation starts a new lifetime for this page. */
		entry->oldest_lsn = lsn;
	}

	/* Retain initialization and the incremental changes that depend on it. */
	attr = ntfs_redo_find_open_attr(env, target_attr);
	if (le16_to_cpu(lrh->redo_op) == InitializeFileRecordSegment ||
	    (le16_to_cpu(lrh->redo_op) == UpdateNonresidentValue &&
	     le16_to_cpu(lrh->undo_op) == Noop && attr &&
	     attr->type == AT_INDEX_ALLOCATION && attr->bytes_per_index &&
	     le16_to_cpu(lrh->redo_len) == attr->bytes_per_index))
		entry->oldest_lsn = min(entry->oldest_lsn, lsn);

	index = target_vcn - entry->vcn;
	if (index > entry->lcns_follow ||
	    lcns_follow > entry->lcns_follow - index)
		return -EINVAL;

	for (i = 0; i < lcns_follow; i++)
		entry->page_lcns[index + i] = le64_to_cpu(lrh->page_lcns[i]);

	env->dirty_pages_loaded = true;
	ntfs_redo_recalc_dirty_pages(env);
	return 0;
}

static int ntfs_redo_apply_dirty_page_dump(struct ntfs_redo_env *env,
		const void *buf, u32 bytes)
{
	const struct ntfs_log_restart_table *restart_table = buf;
	const void *cur = NULL;
	u16 rec_size;

	if (bytes < sizeof(*restart_table) ||
	    !ntfs_log_validate_restart_table(restart_table, bytes) ||
	    ntfs_restart_table_bytes(restart_table) != bytes)
		return -EINVAL;

	rec_size = le16_to_cpu(restart_table->size);
	if (rec_size < (env->open_attr_entry_size ==
		    sizeof(struct ntfs_open_attr_entry_disk32) ?
		    sizeof(struct ntfs_dirty_page_entry32) :
		    sizeof(struct ntfs_dirty_page_entry)))
		return -EINVAL;

	ntfs_redo_clear_dirty_pages(env);
	INIT_LIST_HEAD(&env->dirty_pages);

	while ((cur = ntfs_next_restart_table_entry(restart_table, cur))) {
		const struct ntfs_dirty_page_entry *disk = cur;
		const struct ntfs_dirty_page_entry32 *disk32 = cur;
		const __le64 *lcns = (const void *)((const u8 *)disk + sizeof(*disk));
		struct ntfs_redo_dirty_page *entry;
		u32 lcns_follow = le32_to_cpu(disk->lcns_follow);
		u32 avail_lcns;
		u32 index;

		if (env->open_attr_entry_size ==
		    sizeof(struct ntfs_open_attr_entry_disk32)) {
			lcns_follow = le32_to_cpu(disk32->lcns_follow);
			avail_lcns = (rec_size - sizeof(*disk32)) / sizeof(*lcns);
		} else {
			avail_lcns = (rec_size - sizeof(*disk)) / sizeof(*lcns);
		}
		if (lcns_follow > avail_lcns)
			return -EINVAL;

		entry = kzalloc(sizeof(*entry), GFP_NOFS);
		if (!entry)
			return -ENOMEM;

		entry->target_attr = le32_to_cpu(disk->target_attr);
		entry->transfer_len = le32_to_cpu(disk->transfer_len);
		entry->lcns_follow = lcns_follow;
		if (env->open_attr_entry_size ==
		    sizeof(struct ntfs_open_attr_entry_disk32)) {
			const __le32 *lcns32 = disk32->page_lcns;

			entry->vcn = le32_to_cpu(disk32->vcn_low) |
				((u64)le32_to_cpu(disk32->vcn_high) << 32);
			entry->oldest_lsn = le32_to_cpu(disk32->oldest_lsn_low) |
				((u64)le32_to_cpu(disk32->oldest_lsn_high) << 32);
			lcns = (const __le64 *)lcns32;
		} else {
			entry->vcn = le64_to_cpu(disk->vcn);
			entry->oldest_lsn = le64_to_cpu(disk->oldest_lsn);
		}
		if (lcns_follow) {
			entry->page_lcns = kcalloc(lcns_follow,
					sizeof(*entry->page_lcns), GFP_NOFS);
			if (!entry->page_lcns) {
				ntfs_redo_free_dirty_page(entry);
				return -ENOMEM;
			}
			for (index = 0; index < lcns_follow; index++) {
				if (env->open_attr_entry_size ==
				    sizeof(struct ntfs_open_attr_entry_disk32)) {
					const __le32 *lcns32 = (const __le32 *)lcns;

					entry->page_lcns[index] =
						le32_to_cpu(lcns32[index * 2]) |
						((u64)le32_to_cpu(lcns32[index * 2 + 1]) << 32);
				} else {
					entry->page_lcns[index] = le64_to_cpu(lcns[index]);
				}
			}
		}

		INIT_LIST_HEAD(&entry->list);
		list_add_tail(&entry->list, &env->dirty_pages);
	}

	env->dirty_pages_loaded = true;
	ntfs_redo_recalc_dirty_pages(env);
	return 0;
}

static int ntfs_redo_load_dirty_page_table(struct ntfs_volume *vol,
		struct ntfs_redo_env *env)
{
	struct ntfs_lfs_record_hdr hdr;
	const void *dump;
	void *payload = NULL;
	u32 dump_len;
	u32 payload_len = 0;
	int err;

	if (!le32_to_cpu(env->restart.dirty_pages_len) ||
	    !le64_to_cpu(env->restart.dirty_pages_table_lsn))
		return 0;
	ntfs_debug("ntfs: %s: read dirty-page table lsn=%llu len=%u\n",
	       __func__,
	       (unsigned long long)le64_to_cpu(env->restart.dirty_pages_table_lsn),
	       le32_to_cpu(env->restart.dirty_pages_len));

	err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout,
			le64_to_cpu(env->restart.dirty_pages_table_lsn),
			&hdr, &payload, &payload_len);
	if (err) {
		return err;
	}

	err = ntfs_log_checkpoint_dump_data(&hdr, payload, payload_len,
			DirtyPageTableDump,
			le32_to_cpu(env->restart.dirty_pages_len),
			&dump, &dump_len);
	if (err) {
		ntfs_log_dump_lfs_record("dirty-page invalid log record lfs", &hdr,
				payload_len);
		goto out;
	}

	err = ntfs_redo_apply_dirty_page_dump(env, dump, dump_len);
out:
	kfree(payload);
	return err;
}

/*
 * OpenNonresidentAttribute records can extend or override checkpoint state, so
 * the prepass consumes them before any redo/undo handler needs stream metadata.
 */
static int ntfs_redo_open_nonresident_attr(struct ntfs_redo_env *env,
		const struct ntfs_log_rec_hdr *lrh, u32 rec_len)
{
	const struct ntfs_open_attr_entry_disk *disk;
	struct ntfs_redo_open_attr *entry;
	u16 offset = le16_to_cpu(lrh->target_attr);
	u16 redo_off = le16_to_cpu(lrh->redo_off);
	u16 undo_off = le16_to_cpu(lrh->undo_off);
	u16 undo_len = le16_to_cpu(lrh->undo_len);
	int err;

	if (redo_off > rec_len || rec_len - redo_off < sizeof(*disk)) {
		return -EINVAL;
	}

	disk = (const void *)((const u8 *)lrh + redo_off);
	err = ntfs_redo_apply_open_attr_entry(env, offset, disk);
	if (err)
		return err;

	entry = ntfs_redo_find_open_attr(env, offset);
	if (!entry) {
		return -EINVAL;
	}

	if (!undo_len)
		return 0;

	if (undo_off > rec_len || undo_len > rec_len - undo_off) {
		return -EINVAL;
	}

	return ntfs_redo_set_open_attr_name(entry,
			(const __le16 *)((const u8 *)lrh + undo_off), undo_len);
}

static int ntfs_redo_track_transaction(struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh)
{
	const struct ntfs_log_batch_commit *batch;
	struct ntfs_redo_transaction *entry;
	struct ntfs_redo_transaction *next;
	u32 slot = le32_to_cpu(hdr->transact_id);
	u64 lsn = le64_to_cpu(hdr->this_lsn);
	u16 op = le16_to_cpu(lrh->redo_op);

	/* A v2 batch bitmap retires committed slots after the durable batch. */
	batch = ntfs_log_batch_commit_payload(lrh,
			le32_to_cpu(hdr->client_data_len));
	if (batch) {
		list_for_each_entry_safe(entry, next, &env->transactions, list) {
			int index = ntfs_log_transaction_slot_index(entry->slot);

			if (le16_to_cpu(batch->version) ==
			    NTFS_LOG_BATCH_COMMIT_VERSION) {
				if (index < 0 ||
				    !ntfs_log_batch_commits_transaction(batch, index))
					continue;
			} else if (entry->state != TransactionCommitted) {
				continue;
			}
			list_del(&entry->list);
			kfree(entry);
		}
		ntfs_redo_recalc_transactions(env);
		return 0;
	}

	entry = ntfs_redo_get_transaction(env, slot, lsn);
	if (!entry)
		return -ENOMEM;

	entry->undo_next_lsn = lsn;
	if (le16_to_cpu(lrh->undo_op) == CompensationLogRecord)
		entry->undo_next_lsn = le64_to_cpu(hdr->client_undo_next_lsn);

	switch (op) {
	case EndTopLevelAction:
		entry->undo_next_lsn = le64_to_cpu(hdr->client_undo_next_lsn);
		break;
	case PrepareTransaction:
		entry->state = TransactionPrepared;
		break;
	case CommitTransaction:
		entry->state = TransactionCommitted;
		break;
	case ForgetTransaction:
		list_del(&entry->list);
		kfree(entry);
		break;
	default:
		break;
	}

	ntfs_redo_recalc_transactions(env);
	return 0;
}

static int ntfs_redo_apply_delete_dirty_clusters(struct ntfs_redo_env *env,
		const struct ntfs_log_rec_hdr *lrh, u32 rec_len)
{
	const struct ntfs_lcn_range *ranges;
	struct ntfs_redo_dirty_page *entry;
	u16 redo_off = le16_to_cpu(lrh->redo_off);
	u16 redo_len = le16_to_cpu(lrh->redo_len);
	u32 range_count;
	u32 range_index;

	if (!env->dirty_pages_loaded)
		return 0;
	if (redo_off > rec_len || redo_len > rec_len - redo_off)
		return -EINVAL;
	if (redo_len % sizeof(*ranges))
		return -EINVAL;

	ranges = (const void *)((const u8 *)lrh + redo_off);
	range_count = redo_len / sizeof(*ranges);
	for (range_index = 0; range_index < range_count; range_index++) {
		u64 lcn = le64_to_cpu(ranges[range_index].lcn);
		u64 len = le64_to_cpu(ranges[range_index].len);
		u64 last_lcn;

		if (!len)
			continue;
		if (lcn > U64_MAX - len + 1)
			return -EINVAL;
		last_lcn = lcn + len - 1;
		list_for_each_entry(entry, &env->dirty_pages, list) {
			u32 index;

			for (index = 0; index < entry->lcns_follow; index++) {
				u64 page_lcn = entry->page_lcns[index];

				if (page_lcn >= lcn && page_lcn <= last_lcn)
					entry->page_lcns[index] = 0;
			}
		}
	}

	ntfs_redo_recalc_dirty_pages(env);
	return 0;
}

static int ntfs_redo_apply_hotfix(struct ntfs_redo_env *env,
		const struct ntfs_log_rec_hdr *lrh)
{
	struct ntfs_redo_dirty_page *entry;
	u32 target_attr = le16_to_cpu(lrh->target_attr);
	u32 lcns_follow = le16_to_cpu(lrh->lcns_follow);
	u64 target_vcn = le64_to_cpu(lrh->target_vcn);
	u64 index;

	if (!env->dirty_pages_loaded || !lcns_follow)
		return 0;

	entry = ntfs_redo_find_dirty_page(env, target_attr, target_vcn,
			lcns_follow);
	if (!entry)
		return 0;

	index = target_vcn - entry->vcn;
	if (index >= entry->lcns_follow)
		return 0;
	if (entry->page_lcns[index])
		entry->page_lcns[index] = le64_to_cpu(lrh->page_lcns[0]);

	return 0;
}

/* Write back the MFT records staged by ntfs_redo_commit_mft_record(). */
static int ntfs_redo_flush_mft(struct ntfs_volume *vol)
{
	int err;

	err = filemap_write_and_wait(vol->mft_ino->i_mapping);
	if (err)
		ntfs_error(vol->sb,
			"Failed to write MFT records after log replay (%d).",
			-err);
	return err;
}

static int ntfs_redo_load_restart(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		struct ntfs_redo_env *env)
{
	const struct restart_area *ra;
	const struct log_client_record *client_array;
	const struct log_client_record *client_record;
	struct ntfs_lfs_record_hdr hdr;
	void *payload = NULL;
	u32 payload_len = 0;
	u16 client_idx;
	u64 lsn;
	int err;

	/* Decode the on-disk log geometry once so every later helper can share it. */
	ra = (const struct restart_area *)((const u8 *)rp +
			le16_to_cpu(rp->restart_area_offset));

	env->layout.page_size = le32_to_cpu(rp->log_page_size);
	if (!is_power_of_2(env->layout.page_size) || env->layout.page_size < NTFS_BLOCK_SIZE) {
		return -EINVAL;
	}

	env->layout.page_mask = env->layout.page_size - 1;
	env->layout.log_size = le64_to_cpu(ra->file_size);
	env->layout.first_page = env->ctx->major_ver >= 2 ?
		0x22ULL * env->layout.page_size : 4ULL * env->layout.page_size;
	env->layout.seq_num_bits = le32_to_cpu(ra->seq_number_bits);
	if (!env->layout.seq_num_bits || env->layout.seq_num_bits >= 64) {
		return -EINVAL;
	}
	env->layout.file_data_bits = 64 - env->layout.seq_num_bits;
	env->layout.record_header_len = le16_to_cpu(ra->log_record_header_length);
	env->layout.data_off = le16_to_cpu(ra->log_page_data_offset);
	/* Prefer the already-parsed current_lsn from analysis when it is available. */
	env->layout.current_lsn = env->ctx->current_lsn ?
		env->ctx->current_lsn : le64_to_cpu(ra->current_lsn);

	if (!env->layout.log_size || env->layout.log_size > i_size_read(vol->logfile_ino) ||
	    env->layout.first_page >= env->layout.log_size ||
	    env->layout.record_header_len < sizeof(struct ntfs_lfs_record_hdr) ||
	    env->layout.data_off >= env->layout.page_size) {
		return -EINVAL;
	}

	client_idx = le16_to_cpu(ra->client_in_use_list);
	if (client_idx == LOGFILE_NO_CLIENT_CPU)
		return 0;

	if (client_idx >= le16_to_cpu(ra->log_clients)) {
		return -EINVAL;
	}

	client_array = (const struct log_client_record *)((const u8 *)ra +
			le16_to_cpu(ra->client_array_offset));
	client_record = client_array + client_idx;
	env->layout.oldest_lsn = le64_to_cpu(client_record->oldest_lsn);
	env->layout.client_seq = le16_to_cpu(client_record->seq_number);
	env->layout.client_idx = client_idx;
	lsn = le64_to_cpu(client_record->client_restart_lsn);
	env->checkpoint_record_lsn = lsn;
	ntfs_debug("ntfs: %s: layout page_size=%u data_off=%u record_header_len=%u log_size=%llu first_page=%llu seq_bits=%u file_data_bits=%u current_lsn=%llu oldest_lsn=%llu client_seq=%u client_idx=%u restart_lsn=%llu\n",
	       __func__, env->layout.page_size, env->layout.data_off,
	       env->layout.record_header_len,
	       (unsigned long long)env->layout.log_size,
	       (unsigned long long)env->layout.first_page,
	       env->layout.seq_num_bits, env->layout.file_data_bits,
	       (unsigned long long)env->layout.current_lsn,
	       (unsigned long long)env->layout.oldest_lsn,
	       env->layout.client_seq, env->layout.client_idx,
	       (unsigned long long)lsn);
	if (!lsn)
		return 0;

	err = ntfs_log_load_tail_copies(vol->logfile_ino, &env->layout);
	if (err)
		return err;

	err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout, lsn,
			&hdr, &payload, &payload_len);
	if (err) {
		return err;
	}

	if ((hdr.record_type != LFS_CLIENT_RECORD &&
	     hdr.record_type != LFS_CLIENT_RESTART) ||
	    payload_len < sizeof(env->restart)) {
		err = -EINVAL;
		ntfs_log_dump_lfs_record("redo-load-restart invalid restart record", &hdr,
				payload_len);
		goto out;
	}

	memcpy(&env->restart, payload, sizeof(env->restart));
	if (!ntfs_checkpoint_dump_ref_valid(
			env->restart.open_attr_table_lsn,
			env->restart.open_attr_len) ||
	    !ntfs_checkpoint_dump_ref_valid(env->restart.attr_names_lsn,
			env->restart.attr_names_len) ||
	    !ntfs_checkpoint_dump_ref_valid(
			env->restart.dirty_pages_table_lsn,
			env->restart.dirty_pages_len) ||
	    !ntfs_checkpoint_dump_ref_valid(env->restart.transact_table_lsn,
			env->restart.transact_table_len)) {
		err = -EINVAL;
		goto out;
	}
	if (le32_to_cpu(env->restart.major_ver) > 1) {
		ntfs_error(vol->sb,
			"LogFile checkpoint table version %u is not supported.",
			le32_to_cpu(env->restart.major_ver));
		err = -EOPNOTSUPP;
		goto out;
	}
	env->open_attr_entry_size = le32_to_cpu(env->restart.major_ver) ?
		sizeof(struct ntfs_open_attr_entry_disk) :
		sizeof(struct ntfs_open_attr_entry_disk32);
	ntfs_debug("ntfs: %s: checkpoint_start=%llu open_attr_lsn=%llu attr_names_lsn=%llu dirty_pages_lsn=%llu transact_lsn=%llu open_attr_len=%u attr_names_len=%u dirty_pages_len=%u transact_len=%u checkpoint_ver=%u.%u\n",
	       __func__,
	       (unsigned long long)le64_to_cpu(env->restart.check_point_start),
	       (unsigned long long)le64_to_cpu(env->restart.open_attr_table_lsn),
	       (unsigned long long)le64_to_cpu(env->restart.attr_names_lsn),
	       (unsigned long long)le64_to_cpu(env->restart.dirty_pages_table_lsn),
	       (unsigned long long)le64_to_cpu(env->restart.transact_table_lsn),
	       le32_to_cpu(env->restart.open_attr_len),
	       le32_to_cpu(env->restart.attr_names_len),
	       le32_to_cpu(env->restart.dirty_pages_len),
	       le32_to_cpu(env->restart.transact_table_len),
	       le32_to_cpu(env->restart.major_ver),
	       le32_to_cpu(env->restart.minor_ver));
	err = ntfs_redo_discover_current_lsn(vol, &env->layout, lsn);
	if (err) {
		goto out;
	}
	/* Keep the durable tail that may be newer than both restart copies. */
	if (env->layout.current_lsn > vol->journal_recovery_lsn)
		vol->journal_recovery_lsn = env->layout.current_lsn;
	err = 0;
out:
	kfree(payload);
	return err;
}

/* Load the checkpoint transaction table so redo can find undo chains later. */
static int ntfs_redo_load_transaction_table(struct ntfs_volume *vol,
		struct ntfs_redo_env *env)
{
	struct ntfs_lfs_record_hdr hdr;
	const struct ntfs_log_restart_table *restart_table;
	const void *cur = NULL;
	const void *dump;
	void *payload = NULL;
	u32 dump_len;
	u32 payload_len = 0;
	int err;

	if (!le32_to_cpu(env->restart.transact_table_len) ||
	    !le64_to_cpu(env->restart.transact_table_lsn))
		return 0;
	ntfs_debug("ntfs: %s: read transaction table lsn=%llu len=%u\n",
	       __func__,
	       (unsigned long long)le64_to_cpu(env->restart.transact_table_lsn),
	       le32_to_cpu(env->restart.transact_table_len));

	err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout,
			le64_to_cpu(env->restart.transact_table_lsn),
			&hdr, &payload, &payload_len);
	if (err) {
		return err;
	}

	err = ntfs_log_checkpoint_dump_data(&hdr, payload, payload_len,
			TransactionTableDump,
			le32_to_cpu(env->restart.transact_table_len),
			&dump, &dump_len);
	if (err) {
		ntfs_log_dump_lfs_record("transaction-table invalid log record lfs", &hdr,
				payload_len);
		goto out;
	}

	restart_table = dump;
	if (dump_len < sizeof(*restart_table)) {
		err = -EINVAL;
		goto out;
	}
	if (!ntfs_log_validate_restart_table(restart_table, dump_len) ||
	    ntfs_restart_table_bytes(restart_table) != dump_len ||
	    le16_to_cpu(restart_table->size) < sizeof(struct ntfs_transaction_entry)) {
		pr_err("ntfs: %s: invalid transaction restart table dump_len=%u table_size=%u table_used=%u table_total=%u\n",
		       __func__, dump_len,
		       le16_to_cpu(restart_table->size),
		       le16_to_cpu(restart_table->used),
		       le16_to_cpu(restart_table->total));
		err = -EINVAL;
		goto out;
	}

	while ((cur = ntfs_next_restart_table_entry(restart_table, cur))) {
		const struct ntfs_transaction_entry *tr = cur;
		u32 slot = (const u8 *)cur - (const u8 *)restart_table;

		err = ntfs_redo_add_transaction(env, slot, tr);
		if (err) {
			goto out;
		}
	}

	err = 0;
out:
	kfree(payload);
	return err;
}

/* Rebuild the checkpoint OPEN_ATTR table and the separate attribute-name dump. */
static int ntfs_redo_bootstrap_open_attrs(struct ntfs_volume *vol,
		struct ntfs_redo_env *env)
{
	struct ntfs_lfs_record_hdr hdr;
	const void *dump;
	void *payload = NULL;
	u32 dump_len;
	u32 payload_len = 0;
	int err;

	if (le32_to_cpu(env->restart.open_attr_len) &&
	    le64_to_cpu(env->restart.open_attr_table_lsn)) {
		ntfs_debug("ntfs: %s: read open-attr table lsn=%llu len=%u\n",
		       __func__,
		       (unsigned long long)le64_to_cpu(env->restart.open_attr_table_lsn),
		       le32_to_cpu(env->restart.open_attr_len));
		err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout,
				le64_to_cpu(env->restart.open_attr_table_lsn),
				&hdr, &payload, &payload_len);
		if (err) {
			return err;
		}

		err = ntfs_log_checkpoint_dump_data(&hdr, payload, payload_len,
				OpenAttributeTableDump,
				le32_to_cpu(env->restart.open_attr_len),
				&dump, &dump_len);
		if (err) {
			ntfs_log_dump_lfs_record("open-attr invalid log record lfs", &hdr,
					payload_len);
			goto out;
		}

		err = ntfs_redo_apply_open_attr_dump(env, dump, dump_len);
		if (err) {
			goto out;
		}

		kfree(payload);
		payload = NULL;
	}

	if (le32_to_cpu(env->restart.attr_names_len) &&
	    le64_to_cpu(env->restart.attr_names_lsn)) {
		ntfs_debug("ntfs: %s: read attr-names table lsn=%llu len=%u\n",
		       __func__,
		       (unsigned long long)le64_to_cpu(env->restart.attr_names_lsn),
		       le32_to_cpu(env->restart.attr_names_len));
		err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout,
				le64_to_cpu(env->restart.attr_names_lsn),
				&hdr, &payload, &payload_len);
		if (err) {
			return err;
		}

		err = ntfs_log_checkpoint_dump_data(&hdr, payload, payload_len,
				AttributeNamesDump,
				le32_to_cpu(env->restart.attr_names_len),
				&dump, &dump_len);
		if (err) {
			ntfs_log_dump_lfs_record("attr-names invalid log record lfs", &hdr,
					payload_len);
			goto out;
		}

		err = ntfs_redo_apply_attr_names_dump(env, dump, dump_len);
		if (err) {
			goto out;
		}
	}

	err = 0;
out:
	kfree(payload);
	return err;
}

/* Walk log records in LSN order and hand each decoded record to the selected pass. */
static int ntfs_redo_walk_log(struct ntfs_volume *vol,
		struct ntfs_redo_env *env, u64 start_lsn,
		ntfs_redo_walk_fn fn)
{
	struct ntfs_lfs_record_hdr hdr;
	struct ntfs_log_rec_hdr *lrh;
	void *payload = NULL;
	u32 payload_len = 0;
	u64 lsn = start_lsn;
	u64 next_lsn;
	int err;

	if (!lsn)
		return 0;

	ntfs_debug("ntfs: %s: start_lsn=%llu current_lsn=%llu oldest_lsn=%llu fn=%ps\n",
	       __func__, (unsigned long long)start_lsn,
	       (unsigned long long)env->layout.current_lsn,
	       (unsigned long long)env->layout.oldest_lsn, fn);
	while (lsn && lsn <= env->layout.current_lsn) {
		err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout, lsn,
				&hdr, &payload, &payload_len);
		if (err) {
			pr_err("ntfs: %s: read client record failed lsn=%llu current_lsn=%llu oldest_lsn=%llu fn=%ps err=%d\n",
			       __func__, (unsigned long long)lsn,
			       (unsigned long long)env->layout.current_lsn,
			       (unsigned long long)env->layout.oldest_lsn, fn, err);
			goto out;
		}
		ntfs_log_debug_lfs_record("redo-walk lfs", &hdr, payload_len);

		if (hdr.record_type == LFS_CLIENT_RECORD) {
			if (payload_len < sizeof(*lrh)) {
				err = -EINVAL;
				ntfs_log_dump_lfs_record("redo-walk short payload", &hdr,
						payload_len);
				goto out;
			}

			lrh = payload;
			if (!ntfs_log_validate_record(lrh, payload_len,
					le32_to_cpu(hdr.transact_id), hdr.flags)) {
				err = -EINVAL;
				ntfs_log_dump_lfs_record("redo-walk invalid log record lfs",
						&hdr, payload_len);
				ntfs_log_dump_redo_record("redo-walk invalid log record",
						&hdr, lrh, payload_len);
				goto out;
			}
			ntfs_log_debug_redo_record("redo-walk record", &hdr, lrh,
					payload_len);

			/* Stop immediately on the first decode/apply failure to avoid replaying on bad state. */
			err = fn(vol, env, &hdr, lrh, payload_len);
			if (err) {
				pr_err("ntfs: %s: walk callback failed lsn=%llu fn=%ps err=%d\n",
				       __func__,
				       (unsigned long long)le64_to_cpu(hdr.this_lsn),
				       fn, err);
				ntfs_log_dump_redo_record("failed replay record",
						&hdr, lrh, payload_len);
				goto out;
			}
		}

		err = ntfs_log_next_lsn(vol->logfile_ino, &env->layout, lsn,
				&hdr, &next_lsn);
		if (err) {
			pr_err("ntfs: %s: next lsn failed lsn=%llu fn=%ps err=%d\n",
			       __func__, (unsigned long long)lsn, fn, err);
			goto out;
		}

		kfree(payload);
		payload = NULL;
		if (!next_lsn)
			break;
		lsn = next_lsn;
	}

	err = 0;
out:
	kfree(payload);
	ntfs_debug("ntfs: %s: done start_lsn=%llu last_lsn=%llu fn=%ps err=%d\n",
	       __func__, (unsigned long long)start_lsn,
	       (unsigned long long)lsn, fn, err);
	return err;
}

/* Prepass rebuilds replay state and collects possible stale filename copies. */
static int ntfs_redo_prepass_record(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh,
		u32 rec_len)
{
	u16 redo_op = le16_to_cpu(lrh->redo_op);
	u16 undo_op = le16_to_cpu(lrh->undo_op);
	int err;

	if (hdr->record_type != LFS_CLIENT_RECORD)
		return 0;
	if (le16_to_cpu(lrh->target_attr) &&
	    (le16_to_cpu(lrh->target_attr) <
		    sizeof(struct ntfs_log_restart_table) ||
	     (le16_to_cpu(lrh->target_attr) -
		    sizeof(struct ntfs_log_restart_table)) %
		    env->open_attr_entry_size)) {
		return -EINVAL;
	}

	/* Stop the whole replay before redo writes anything to disk. */
	if (!ntfs_log_action_supported(redo_op) ||
	    !ntfs_log_action_supported(undo_op)) {
		ntfs_error(vol->sb,
			"LogFile operation redo=0x%x undo=0x%x is not supported.",
			redo_op, undo_op);
		return -EOPNOTSUPP;
	}
	/* Checkpoint dump records do not belong to their carrier slot. */
	if (redo_op == OpenAttributeTableDump ||
	    redo_op == AttributeNamesDump ||
	    redo_op == DirtyPageTableDump ||
	    redo_op == TransactionTableDump)
		return 0;

	/*
	 * The MFT update may already be on disk even when its filename copy is
	 * stale.  Collect it before dirty-page/LSN filtering in the redo pass.
	 */
	if (le16_to_cpu(lrh->lcns_follow) &&
	    ntfs_redo_needs_fn_sync(redo_op, lrh)) {
		err = ntfs_redo_note_fn_sync(vol, env, lrh);
		if (err)
			return err;
	}

	err = ntfs_redo_track_transaction(env, hdr, lrh);
	if (err) {
		return err;
	}

	if (redo_op == OpenNonresidentAttribute)
		return ntfs_redo_open_nonresident_attr(env, lrh, rec_len);
	if (redo_op == DeleteDirtyClusters)
		return ntfs_redo_apply_delete_dirty_clusters(env, lrh, rec_len);
	if (redo_op == HotFix)
		return ntfs_redo_apply_hotfix(env, lrh);

	if (!ntfs_redo_skip_action(redo_op))
		return ntfs_redo_track_dirty_page(vol, env, hdr, lrh);

	return 0;
}

static int ntfs_redo_validate_record(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		const struct ntfs_lfs_record_hdr *hdr,
		const struct ntfs_log_rec_hdr *lrh,
		u32 rec_len)
{
	const struct ntfs_redo_dirty_page *dirty_page;
	u32 lcns_follow = le16_to_cpu(lrh->lcns_follow);
	u64 target_vcn = le64_to_cpu(lrh->target_vcn);
	u64 index;
	u16 redo_op = le16_to_cpu(lrh->redo_op);
	u16 undo_op = le16_to_cpu(lrh->undo_op);

	if (!ntfs_log_action_supported(redo_op) ||
	    !ntfs_log_action_supported(undo_op)) {
		ntfs_error(vol->sb,
			"LogFile operation redo=0x%x undo=0x%x is not supported.",
			redo_op, undo_op);
		return -EOPNOTSUPP;
	}

	if (!lcns_follow || ntfs_redo_skip_action(redo_op))
		return 0;

	dirty_page = ntfs_redo_find_dirty_page(env,
			le16_to_cpu(lrh->target_attr), target_vcn, lcns_follow);
	if (!dirty_page ||
	    le64_to_cpu(hdr->this_lsn) < dirty_page->oldest_lsn)
		return 0;

	index = target_vcn - dirty_page->vcn;
	if (index > dirty_page->lcns_follow ||
	    lcns_follow > dirty_page->lcns_follow - index) {
		return -EINVAL;
	}

	return 0;
}

/* Apply one record from an active transaction's undo-next chain. */
static int ntfs_redo_walk_undo_chain(struct ntfs_volume *vol,
		struct ntfs_redo_env *env,
		struct ntfs_redo_transaction *tr)
{
	struct ntfs_lfs_record_hdr hdr;
	struct ntfs_log_rec_hdr *lrh;
	void *payload = NULL;
	u32 payload_len = 0;
	u64 lsn;
	u64 next_lsn;
	int err;

	if (!tr || tr->state != TransactionActive || !tr->undo_next_lsn)
		return 0;

	ntfs_debug("ntfs: %s: transaction slot=0x%x undo_start_lsn=%llu oldest_lsn=%llu current_lsn=%llu\n",
	       __func__, tr->slot, (unsigned long long)tr->undo_next_lsn,
	       (unsigned long long)env->layout.oldest_lsn,
	       (unsigned long long)env->layout.current_lsn);
	lsn = tr->undo_next_lsn;
	err = ntfs_log_read_client_record(vol->logfile_ino, &env->layout, lsn,
			&hdr, &payload, &payload_len);
	if (err) {
		pr_err("ntfs: %s: read undo record failed slot=0x%x lsn=%llu err=%d\n",
		       __func__, tr->slot, (unsigned long long)lsn, err);
		goto out;
	}
	ntfs_log_debug_lfs_record("undo-walk lfs", &hdr, payload_len);

	if (hdr.record_type != LFS_CLIENT_RECORD ||
	    le32_to_cpu(hdr.transact_id) != tr->slot ||
	    payload_len < sizeof(*lrh)) {
		err = -EINVAL;
		ntfs_log_dump_lfs_record("undo-walk invalid lfs record", &hdr,
				payload_len);
		pr_err("ntfs: %s: expected transaction slot=0x%x payload_len=%u min_payload=%zu\n",
		       __func__, tr->slot, payload_len, sizeof(*lrh));
		goto out;
	}

	lrh = payload;
	if (!ntfs_log_validate_record(lrh, payload_len,
			le32_to_cpu(hdr.transact_id), hdr.flags)) {
		err = -EINVAL;
		ntfs_log_dump_lfs_record("undo-walk invalid log record lfs", &hdr,
				payload_len);
		ntfs_log_dump_redo_record("undo-walk invalid log record", &hdr,
				lrh, payload_len);
		goto out;
	}
	ntfs_log_debug_redo_record("undo-walk record", &hdr, lrh, payload_len);

	next_lsn = le64_to_cpu(hdr.client_undo_next_lsn);
	/* Undo chains must move strictly backwards inside the replay window. */
	if (next_lsn &&
	    !ntfs_redo_undo_next_valid(&env->layout, lsn, next_lsn)) {
		err = -EINVAL;
		pr_err("ntfs: %s: invalid undo next_lsn slot=0x%x lsn=%llu next_lsn=%llu current_lsn=%llu\n",
		       __func__, tr->slot, (unsigned long long)lsn,
		       (unsigned long long)next_lsn,
		       (unsigned long long)env->layout.current_lsn);
		goto out;
	}

	err = ntfs_undo_apply_record(vol, env, &hdr, lrh, payload_len);
	if (err) {
		pr_err("ntfs: %s: undo apply failed slot=0x%x lsn=%llu err=%d\n",
		       __func__, tr->slot, (unsigned long long)lsn, err);
		goto out;
	}

	tr->undo_next_lsn = next_lsn;
	err = 0;
out:
	kfree(payload);
	ntfs_debug("ntfs: %s: done slot=0x%x last_lsn=%llu err=%d\n",
	       __func__, tr ? tr->slot : 0, (unsigned long long)lsn, err);
	return err;
}

/*
 * Interleaved transactions can change the layout of the same record.  Undo
 * their individual chains together, newest LSN first, using a max-heap.
 */
static int ntfs_redo_walk_undo_chains(struct ntfs_volume *vol,
		struct ntfs_redo_env *env)
{
	struct ntfs_redo_transaction **heap;
	struct ntfs_redo_transaction *tr, *tmp;
	size_t count = 0, pos, parent, child;
	u64 max_steps, steps = 0;
	int err = 0;

	list_for_each_entry(tr, &env->transactions, list) {
		if (tr->state == TransactionActive && tr->undo_next_lsn)
			count++;
	}
	if (!count)
		return 0;
	if (env->layout.log_size <= env->layout.first_page)
		return -EINVAL;
	max_steps = (env->layout.log_size - env->layout.first_page) >> 3;
	heap = kcalloc(count, sizeof(*heap), GFP_NOFS);
	if (!heap)
		return -ENOMEM;

	count = 0;
	list_for_each_entry(tr, &env->transactions, list) {
		if (tr->state != TransactionActive || !tr->undo_next_lsn)
			continue;
		pos = count++;
		while (pos) {
			parent = (pos - 1) / 2;
			if (heap[parent]->undo_next_lsn >= tr->undo_next_lsn)
				break;
			heap[pos] = heap[parent];
			pos = parent;
		}
		heap[pos] = tr;
	}
	while (count) {
		if (++steps > max_steps) {
			err = -ELOOP;
			break;
		}
		tr = heap[0];
		err = ntfs_redo_walk_undo_chain(vol, env, tr);
		if (err)
			break;
		if (!tr->undo_next_lsn)
			heap[0] = heap[--count];
		pos = 0;
		while (pos < count / 2) {
			child = pos * 2 + 1;
			if (child + 1 < count &&
			    heap[child + 1]->undo_next_lsn >
					heap[child]->undo_next_lsn)
				child++;
			if (heap[pos]->undo_next_lsn >=
			    heap[child]->undo_next_lsn)
				break;
			tmp = heap[pos];
			heap[pos] = heap[child];
			heap[child] = tmp;
			pos = child;
		}
	}
	kfree(heap);
	return err;
}

/*
 * Pick the LSN at which the prepass should start rebuilding dirty pages and
 * transactions.  The checkpoint's check_point_start normally points there, but
 * a checkpoint written while nothing was dirty (as a real Windows volume
 * routinely produces) leaves it zero.  In that case fall back to the LSN of the
 * checkpoint record itself: every durable record this client still cares about
 * was logged at or after it, so a scan from there sees the whole tail.
 */
static inline u64 ntfs_redo_prepass_start(const struct ntfs_redo_env *env)
{
	u64 lsn = le64_to_cpu(env->restart.check_point_start);

	return lsn ? lsn : env->checkpoint_record_lsn;
}

/*
 * Run the redo pass: reconstruct checkpoint tables, bootstrap stream metadata,
 * pre-scan OpenNonresidentAttribute, then apply records from the earliest
 * dirty-page or transaction LSN forward.
 */
static int ntfs_log_replay_run_redo(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		const struct ntfs_log_replay_ctx *ctx,
		struct rb_root *fn_sync)
{
	struct ntfs_redo_env env;
	u64 redo_start_lsn = 0;
	int err, ferr;

	if (!vol || !rp || !ctx || !ctx->analysis_ready)
		return -EINVAL;

	ntfs_debug("ntfs: %s: begin current_lsn=%llu checkpoint_lsn=%llu oldest_lsn=%llu oldest_dirty_page_lsn=%llu transaction_entries=%u dirty_page_entries=%u\n",
	       __func__, (unsigned long long)ctx->current_lsn,
	       (unsigned long long)ctx->checkpoint_lsn,
	       (unsigned long long)ctx->oldest_lsn,
	       (unsigned long long)ctx->oldest_dirty_page_lsn,
	       ctx->transaction_entries, ctx->dirty_page_entries);
	memset(&env, 0, sizeof(env));
	INIT_LIST_HEAD(&env.dirty_pages);
	INIT_LIST_HEAD(&env.open_attrs);
	INIT_LIST_HEAD(&env.transactions);
	env.ctx = ctx;
	env.fn_sync = fn_sync;

	err = ntfs_redo_load_restart(vol, rp, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_load_transaction_table(vol, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_load_dirty_page_table(vol, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_bootstrap_open_attrs(vol, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_walk_log(vol, &env, ntfs_redo_prepass_start(&env),
			ntfs_redo_prepass_record);
	if (err) {
		goto out;
	}

	/* Redo starts at the earliest metadata that could still be stale after a crash. */
	redo_start_lsn = env.dirty_pages_loaded ?
		env.oldest_dirty_page_lsn : ctx->oldest_dirty_page_lsn;
	if (!redo_start_lsn ||
	    (env.oldest_transaction_lsn && env.oldest_transaction_lsn < redo_start_lsn))
		redo_start_lsn = env.oldest_transaction_lsn;
	if (!redo_start_lsn)
		redo_start_lsn = ntfs_redo_prepass_start(&env);
	ntfs_debug("ntfs: %s: redo_start_lsn=%llu dirty_pages_loaded=%d env_oldest_dirty=%llu env_oldest_transaction=%llu checkpoint_start=%llu\n",
	       __func__, (unsigned long long)redo_start_lsn,
	       env.dirty_pages_loaded,
	       (unsigned long long)env.oldest_dirty_page_lsn,
	       (unsigned long long)env.oldest_transaction_lsn,
	       (unsigned long long)le64_to_cpu(env.restart.check_point_start));

	/* Validate the complete redo window before the first metadata write. */
	err = ntfs_redo_walk_log(vol, &env, redo_start_lsn,
			ntfs_redo_validate_record);
	if (err) {
		goto out;
	}

	/*
	 * The apply pass mutates MFT records that may be momentarily
	 * inconsistent (a half-built file with link_count 0 or no $DATA yet, a
	 * record mid-deletion, ...).  Flag the volume so ntfs_iget() does not
	 * cache such temporarily unavailable inodes or warn about them. They are
	 * re-read cleanly once replay has finished rebuilding the records.
	 */
	NVolSetReplaying(vol);
	err = ntfs_redo_walk_log(vol, &env, redo_start_lsn,
			ntfs_redo_apply_record);
	NVolClearReplaying(vol);
	ferr = ntfs_redo_flush_mft(vol);
	if (!err)
		err = ferr;

	/*
	 * Redo applied its writes through the block-device page cache
	 * (ntfs_bdev_write() -> sb->s_bdev->bd_mapping).  The filesystem's own
	 * data path reads via iomap/submit_bio straight from the device and
	 * bypasses that cache, so the replayed contents of freshly allocated
	 * clusters are invisible to later reads until the block-device cache is
	 * written back.  Flush it now so the on-disk state the driver reads
	 * matches what replay just produced.
	 */
	if (!err) {
		int serr = sync_blockdev(vol->sb->s_bdev);

		if (serr) {
			ntfs_error(vol->sb,
				"Failed to flush device after log replay (%d).",
				-serr);
			err = serr;
		}
	}

out:
	ntfs_redo_clear_dirty_pages(&env);
	ntfs_redo_clear_transactions(&env);
	ntfs_redo_clear_open_attrs(&env);
	ntfs_debug("ntfs: %s: done redo_start_lsn=%llu err=%d\n",
	       __func__, (unsigned long long)redo_start_lsn, err);
	return err;
}

/*
 * Run the undo pass by rebuilding the same checkpoint state and then following
 * the undo chain of every still-active transaction.
 */
static int ntfs_log_replay_run_undo(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		const struct ntfs_log_replay_ctx *ctx,
		struct rb_root *fn_sync)
{
	struct ntfs_redo_env env;
	int err, ferr;

	if (!vol || !rp || !ctx || !ctx->analysis_ready)
		return -EINVAL;

	ntfs_debug("ntfs: %s: begin current_lsn=%llu checkpoint_lsn=%llu oldest_lsn=%llu transaction_entries=%u\n",
	       __func__, (unsigned long long)ctx->current_lsn,
	       (unsigned long long)ctx->checkpoint_lsn,
	       (unsigned long long)ctx->oldest_lsn,
	       ctx->transaction_entries);
	memset(&env, 0, sizeof(env));
	INIT_LIST_HEAD(&env.dirty_pages);
	INIT_LIST_HEAD(&env.open_attrs);
	INIT_LIST_HEAD(&env.transactions);
	env.ctx = ctx;
	env.fn_sync = fn_sync;

	err = ntfs_redo_load_restart(vol, rp, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_load_transaction_table(vol, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_bootstrap_open_attrs(vol, &env);
	if (err) {
		goto out;
	}

	err = ntfs_redo_walk_log(vol, &env, ntfs_redo_prepass_start(&env),
			ntfs_redo_prepass_record);
	if (err) {
		goto out;
	}

	/* Prepass may discover new active transactions or close checkpoint ones. */
	if (!env.undo_needed) {
		err = 0;
		goto out;
	}

	/*
	 * Rolling an incomplete transaction back rewrites MFT records that may
	 * be momentarily inconsistent (an MFT record whose allocating
	 * InitializeFileRecordSegment landed in a torn log tail is still all
	 * zeroes when its DeallocateFileRecordSegment undo runs, a half-built
	 * file, a record mid-deletion, ...).  Flag the volume for the same
	 * reason the redo apply pass does, so ntfs_iget() does not cache such
	 * temporarily unavailable inodes and the driver does not emit
	 * "Marking corrupt inode as bad.  Run chkdsk." for what is a benign
	 * rollback.
	 */
	NVolSetReplaying(vol);
	err = ntfs_redo_walk_undo_chains(vol, &env);
	NVolClearReplaying(vol);
	ferr = ntfs_redo_flush_mft(vol);
	if (!err)
		err = ferr;
	/*
	 * Undo also writes index blocks through the block-device cache.  Flush
	 * those writes before filename recovery reads and updates the same
	 * blocks through the filesystem mapping, or later device writeback can
	 * overwrite the refreshed entries.
	 */
	if (!err) {
		err = sync_blockdev(vol->sb->s_bdev);
		if (err)
			ntfs_error(vol->sb, "Log undo flush failed (%d).", -err);
	}
out:
	ntfs_redo_clear_dirty_pages(&env);
	ntfs_redo_clear_transactions(&env);
	ntfs_redo_clear_open_attrs(&env);
	ntfs_debug("ntfs: %s: done undo_needed=%d err=%d\n",
	       __func__, env.undo_needed, err);
	return err;
}

/*
 * struct ntfs_log_replay_state - Small per-run progress tracker for replay
 *
 * Carries pass completion bits so the top-level driver can enforce the
 * analyze -> redo -> undo sequencing and grow a real finalize stage later.
 *
 * @ctx:                  Replay context shared across all passes in this run.
 * @analysis_done:        True once the checkpoint analysis pass completed.
 * @redo_done:            True once committed log records were replayed.
 * @undo_done:            True once incomplete transactions were rolled back.
 */
struct ntfs_log_replay_state {
	const struct ntfs_log_replay_ctx *ctx;
	bool analysis_done;
	bool redo_done;
	bool undo_done;
};

/*
 * Parse the restart page into the small context that the later passes share.
 * This is deliberately strict because every later offset and LSN trust this
 * decoded state.
 */
static int ntfs_log_replay_parse_restart(const struct restart_page_header *rp,
		const struct restart_area **ra,
		struct ntfs_log_replay_ctx *ctx)
{
	u16 ra_ofs;
	u32 sys_page_size;
	const struct restart_area *checkpoint;

	if (!rp || !ra || !ctx)
		return -EINVAL;

	if (ntfs_is_chkd_record(rp->magic)) {
		ctx->valid = true;
		ctx->is_clean = true;
		ctx->needs_replay = false;
		ctx->major_ver = le16_to_cpu(rp->major_ver);
		ctx->minor_ver = le16_to_cpu(rp->minor_ver);
		ctx->current_lsn = le64_to_cpu(rp->chkdsk_lsn);
		*ra = NULL;
		return 0;
	}

	if (!ntfs_is_rstr_record(rp->magic))
		return -EINVAL;

	sys_page_size = le32_to_cpu(rp->system_page_size);
	ra_ofs = le16_to_cpu(rp->restart_area_offset);

	if (!sys_page_size || ra_ofs >= sys_page_size)
		return -EINVAL;

	if (ra_ofs > sys_page_size - sizeof(*checkpoint))
		return -EINVAL;

	checkpoint = (const struct restart_area *)((const u8 *)rp + ra_ofs);
	*ra = checkpoint;

	ctx->major_ver = le16_to_cpu(rp->major_ver);
	ctx->minor_ver = le16_to_cpu(rp->minor_ver);
	ctx->restart_flags = le16_to_cpu(checkpoint->flags);
	ctx->client_in_use = le16_to_cpu(checkpoint->client_in_use_list);
	ctx->current_lsn = le64_to_cpu(checkpoint->current_lsn);
	ctx->oldest_lsn = 0;
	ctx->valid = true;

	if (checkpoint->client_in_use_list == LOGFILE_NO_CLIENT ||
	    (checkpoint->flags & RESTART_VOLUME_IS_CLEAN)) {
		ctx->is_clean = true;
		ctx->needs_replay = false;
	} else {
		ctx->is_clean = false;
		ctx->needs_replay = true;
	}

	return 0;
}

/*
 * Build the replay context from the restart page and also handle the trivial
 * "no restart page" and "clean volume" cases up front.
 */
static int ntfs_log_replay_prepare(const struct restart_page_header *rp,
		struct ntfs_log_replay_ctx *ctx)
{
	const struct restart_area *ra;

	if (!ctx)
		return -EINVAL;

	memset(ctx, 0, sizeof(*ctx));

	if (!rp) {
		ctx->valid = true;
		ctx->is_clean = true;
		return 0;
	}

	return ntfs_log_replay_parse_restart(rp, &ra, ctx);
}

/*
 * Dirty-page entries tell us the earliest LSN whose contents might still need
 * redo, so keep the minimum oldest_lsn across the table.
 */
static int ntfs_parse_dirty_page_table(struct ntfs_log_restart_table *restart_table,
		u32 checkpoint_major, struct ntfs_log_replay_ctx *ctx)
{
	struct ntfs_dirty_page_entry *dirty_page = NULL;
	u16 rec_size;

	rec_size = le16_to_cpu(restart_table->size);
	if (rec_size < (checkpoint_major ? sizeof(*dirty_page) :
		    sizeof(struct ntfs_dirty_page_entry32)))
		return -EINVAL;

	while ((dirty_page = ntfs_next_restart_table_entry(restart_table, dirty_page))) {
		u64 oldest_lsn;

		if (checkpoint_major) {
			oldest_lsn = le64_to_cpu(dirty_page->oldest_lsn);
		} else {
			struct ntfs_dirty_page_entry32 *dirty_page32 =
				(void *)dirty_page;

			oldest_lsn = le32_to_cpu(dirty_page32->oldest_lsn_low) |
				((u64)le32_to_cpu(dirty_page32->oldest_lsn_high) << 32);
		}

		ctx->dirty_page_entries++;
		if (!ctx->oldest_dirty_page_lsn ||
		    oldest_lsn < ctx->oldest_dirty_page_lsn)
			ctx->oldest_dirty_page_lsn = oldest_lsn;
	}

	return 0;
}

/*
 * Extract the restart table that sits behind a log record header inside one of
 * the checkpoint dump records.
 */
static int ntfs_parse_restart_table_record(
		const struct ntfs_lfs_record_hdr *hdr, const void *payload,
		u32 payload_len, u16 expected_op, u32 expected_len,
		struct ntfs_log_restart_table **table, u32 *table_len)
{
	const void *dump;
	struct ntfs_log_restart_table *restart_table;
	u32 dump_len;
	int err;

	if (!table || !table_len)
		return -EINVAL;

	err = ntfs_log_checkpoint_dump_data(hdr, payload, payload_len,
			expected_op, expected_len, &dump, &dump_len);
	if (err)
		return err;
	restart_table = (struct ntfs_log_restart_table *)dump;
	if (dump_len < sizeof(*restart_table) ||
	    !ntfs_log_validate_restart_table(restart_table, dump_len) ||
	    ntfs_restart_table_bytes(restart_table) != dump_len)
		return -EINVAL;

	*table = restart_table;
	*table_len = dump_len;
	return 0;
}

/*
 * Rebuild the checkpoint-side state that later passes need: checkpoint_lsn,
 * transaction table size, and the oldest dirty-page LSN.
 */
static int ntfs_log_replay_run_analysis(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		struct ntfs_log_replay_ctx *ctx)
{
	const struct restart_area *ra;
	const struct log_client_record *client_array;
	const struct log_client_record *client_record;
	struct ntfs_logfile_layout layout = { };
	struct ntfs_lfs_record_hdr hdr;
	struct ntfs_log_checkpoint *checkpoint;
	struct ntfs_log_restart_table *restart_table;
	void *payload;
	u32 payload_len;
	u32 rt_len;
	u16 client_idx;
	u64 lsn;
	int err;

	if (!vol || !rp || !ctx) {
		return -EINVAL;
	}

	ra = (const struct restart_area *)((const u8 *)rp +
			le16_to_cpu(rp->restart_area_offset));

	layout.page_size = le32_to_cpu(rp->log_page_size);
	if (!is_power_of_2(layout.page_size) || layout.page_size < NTFS_BLOCK_SIZE) {
		return -EINVAL;
	}

	layout.page_mask = layout.page_size - 1;
	layout.log_size = le64_to_cpu(ra->file_size);
	layout.first_page = ctx->major_ver >= 2 ?
		0x22ULL * layout.page_size : 4ULL * layout.page_size;
	layout.seq_num_bits = le32_to_cpu(ra->seq_number_bits);
	if (!layout.seq_num_bits || layout.seq_num_bits >= 64) {
		return -EINVAL;
	}
	layout.file_data_bits = 64 - layout.seq_num_bits;
	layout.record_header_len = le16_to_cpu(ra->log_record_header_length);
	layout.data_off = le16_to_cpu(ra->log_page_data_offset);
	layout.current_lsn = ctx->current_lsn ?
		ctx->current_lsn : le64_to_cpu(ra->current_lsn);
	ntfs_debug("ntfs: %s: layout page_size=%u data_off=%u record_header_len=%u log_size=%llu first_page=%llu seq_bits=%u file_data_bits=%u current_lsn=%llu\n",
	       __func__, layout.page_size, layout.data_off,
	       layout.record_header_len, (unsigned long long)layout.log_size,
	       (unsigned long long)layout.first_page, layout.seq_num_bits,
	       layout.file_data_bits, (unsigned long long)layout.current_lsn);

	if (!layout.log_size || layout.log_size > i_size_read(vol->logfile_ino) ||
	    layout.first_page >= layout.log_size ||
	    layout.record_header_len < sizeof(struct ntfs_lfs_record_hdr) ||
	    layout.data_off >= layout.page_size) {
		return -EINVAL;
	}

	client_array = (const struct log_client_record *)((const u8 *)ra +
			le16_to_cpu(ra->client_array_offset));
	client_idx = le16_to_cpu(ra->client_in_use_list);

	if (client_idx == LOGFILE_NO_CLIENT_CPU)
		return 0;

	if (client_idx >= le16_to_cpu(ra->log_clients)) {
		return -EINVAL;
	}

	client_record = client_array + client_idx;
	layout.oldest_lsn = le64_to_cpu(client_record->oldest_lsn);
	layout.client_seq = le16_to_cpu(client_record->seq_number);
	layout.client_idx = client_idx;
	ctx->oldest_lsn = layout.oldest_lsn;
	lsn = le64_to_cpu(client_record->client_restart_lsn);
	ntfs_debug("ntfs: %s: client_idx=%u client_seq=%u oldest_lsn=%llu client_restart_lsn=%llu\n",
	       __func__, client_idx, layout.client_seq,
	       (unsigned long long)layout.oldest_lsn,
	       (unsigned long long)lsn);
	if (!lsn)
		return 0;


	err = ntfs_log_load_tail_copies(vol->logfile_ino, &layout);
	if (err)
		return err;

	err = ntfs_log_read_client_record(vol->logfile_ino, &layout, lsn, &hdr,
			&payload, &payload_len);
	if (err) {
		ntfs_error(vol->sb,
			"Cannot read LogFile client restart record at LSN 0x%llx (error %d).",
			(unsigned long long)lsn, err);
		return err;
	}

	if ((hdr.record_type != LFS_CLIENT_RECORD &&
	     hdr.record_type != LFS_CLIENT_RESTART) ||
	    payload_len < sizeof(struct ntfs_log_checkpoint)) {
		err = -EINVAL;
		ntfs_log_dump_lfs_record("analysis invalid checkpoint lfs", &hdr,
				payload_len);
		goto out_payload;
	}

	checkpoint = payload;
	ntfs_debug("ntfs: %s: checkpoint_start=%llu open_attr_lsn=%llu attr_names_lsn=%llu dirty_pages_lsn=%llu transact_lsn=%llu open_attr_len=%u attr_names_len=%u dirty_pages_len=%u transact_len=%u checkpoint_ver=%u.%u\n",
	       __func__,
	       (unsigned long long)le64_to_cpu(checkpoint->check_point_start),
	       (unsigned long long)le64_to_cpu(checkpoint->open_attr_table_lsn),
	       (unsigned long long)le64_to_cpu(checkpoint->attr_names_lsn),
	       (unsigned long long)le64_to_cpu(checkpoint->dirty_pages_table_lsn),
	       (unsigned long long)le64_to_cpu(checkpoint->transact_table_lsn),
	       le32_to_cpu(checkpoint->open_attr_len),
	       le32_to_cpu(checkpoint->attr_names_len),
	       le32_to_cpu(checkpoint->dirty_pages_len),
	       le32_to_cpu(checkpoint->transact_table_len),
	       le32_to_cpu(checkpoint->major_ver),
	       le32_to_cpu(checkpoint->minor_ver));
	if (!ntfs_checkpoint_dump_ref_valid(checkpoint->open_attr_table_lsn,
			checkpoint->open_attr_len) ||
	    !ntfs_checkpoint_dump_ref_valid(checkpoint->attr_names_lsn,
			checkpoint->attr_names_len) ||
	    !ntfs_checkpoint_dump_ref_valid(checkpoint->dirty_pages_table_lsn,
			checkpoint->dirty_pages_len) ||
	    !ntfs_checkpoint_dump_ref_valid(checkpoint->transact_table_lsn,
			checkpoint->transact_table_len)) {
		err = -EINVAL;
		goto out_payload;
	}
	if (le32_to_cpu(checkpoint->major_ver) > 1) {
		ntfs_error(vol->sb,
			"LogFile checkpoint table version %u is not supported.",
			le32_to_cpu(checkpoint->major_ver));
		err = -EOPNOTSUPP;
		goto out_payload;
	}
	ctx->checkpoint_lsn = le64_to_cpu(checkpoint->check_point_start);

	/* The transaction table size tells redo/undo how much active state exists. */
	if (le32_to_cpu(checkpoint->transact_table_len)) {
		void *tpayload;
		u32 tpayload_len;

		err = ntfs_log_read_client_record(vol->logfile_ino, &layout,
				le64_to_cpu(checkpoint->transact_table_lsn), &hdr,
				&tpayload, &tpayload_len);
		if (err) {
			goto out_payload;
		}

		err = ntfs_parse_restart_table_record(&hdr, tpayload,
				tpayload_len, TransactionTableDump,
				le32_to_cpu(checkpoint->transact_table_len),
				&restart_table, &rt_len);
		if (!err)
			ctx->transaction_entries = le16_to_cpu(restart_table->total);

		kfree(tpayload);
		if (err) {
			goto out_payload;
		}
	}

	/* The dirty-page table pins the earliest LSN whose data might be stale. */
	if (le32_to_cpu(checkpoint->dirty_pages_len)) {
		void *dpayload;
		u32 dpayload_len;

		err = ntfs_log_read_client_record(vol->logfile_ino, &layout,
				le64_to_cpu(checkpoint->dirty_pages_table_lsn), &hdr,
				&dpayload, &dpayload_len);
		if (err) {
			goto out_payload;
		}

		err = ntfs_parse_restart_table_record(&hdr, dpayload,
				dpayload_len, DirtyPageTableDump,
				le32_to_cpu(checkpoint->dirty_pages_len),
				&restart_table, &rt_len);
		if (!err)
			err = ntfs_parse_dirty_page_table(restart_table,
					le32_to_cpu(checkpoint->major_ver), ctx);

		kfree(dpayload);
		if (err) {
			goto out_payload;
		}
	}

	ctx->analysis_ready = true;
	err = 0;
out_payload:
	kfree(payload);
	ntfs_debug("ntfs: %s: done checkpoint_lsn=%llu oldest_lsn=%llu oldest_dirty_page_lsn=%llu transaction_entries=%u dirty_page_entries=%u err=%d\n",
	       __func__, (unsigned long long)ctx->checkpoint_lsn,
	       (unsigned long long)ctx->oldest_lsn,
	       (unsigned long long)ctx->oldest_dirty_page_lsn,
	       ctx->transaction_entries, ctx->dirty_page_entries, err);
	return err;
}

/*
 * Analysis reconstructs the checkpoint-derived tables that tell redo where to
 * start and whether undo work exists at all.
 */
static int ntfs_log_replay_analyze(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		struct ntfs_log_replay_state *st)
{
	int err;
	struct ntfs_log_replay_ctx *ctx;

	if (!vol || !rp || !st || !st->ctx) {
		return -EINVAL;
	}

	ctx = (struct ntfs_log_replay_ctx *)st->ctx;

	if (!((ctx->major_ver == 1 && ctx->minor_ver <= 1) ||
	      (ctx->major_ver == 2 && ctx->minor_ver == 0))) {
		ntfs_error(vol->sb,
			"LogFile version %u.%u is not supported by fs/ntfs replay path.",
			(unsigned int)ctx->major_ver,
			(unsigned int)ctx->minor_ver);
		return -EOPNOTSUPP;
	}

	err = ntfs_log_replay_run_analysis(vol, rp, ctx);
	if (err) {
		return err;
	}

	st->analysis_done = true;
	return 0;
}

/* Replay committed operations forward once analysis has identified the range. */
static int ntfs_log_replay_redo(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		struct ntfs_log_replay_state *st,
		struct rb_root *fn_sync)
{
	if (!vol || !rp || !st || !st->ctx)
		return -EINVAL;

	return ntfs_log_replay_run_redo(vol, rp, st->ctx, fn_sync);
}

/* Roll back incomplete transactions after redo has restored committed state. */
static int ntfs_log_replay_undo(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		struct ntfs_log_replay_state *st,
		struct rb_root *fn_sync)
{
	int err;

	if (!vol || !rp || !st || !st->ctx)
		return -EINVAL;

	err = ntfs_log_replay_run_undo(vol, rp, st->ctx, fn_sync);
	if (err)
		return err;

	st->undo_done = true;
	return 0;
}

/* Drop historical MFT growth retained to keep redo/undo records accessible. */
static int ntfs_log_replay_finalize_mft(struct ntfs_volume *vol)
{
	struct ntfs_inode *ni = NTFS_I(vol->mft_ino);
	struct ntfs_attr_search_ctx *ctx;
	struct ntfs_redo_attr_state state;
	struct mft_record *mrec;
	const struct attr_record *attr;
	unsigned long flags;
	s64 end_vcn;
	int err;

	mrec = map_mft_record(ni);
	if (IS_ERR(mrec))
		return PTR_ERR(mrec);
	ctx = ntfs_attr_get_search_ctx(ni, mrec);
	if (IS_ERR(ctx)) {
		err = PTR_ERR(ctx);
		goto out_unmap;
	}
	err = ntfs_attr_lookup(AT_DATA, NULL, 0, CASE_SENSITIVE, 0,
			NULL, 0, ctx);
	if (err)
		goto out_ctx;
	attr = ctx->attr;
	if (!attr->non_resident || attr->data.non_resident.lowest_vcn) {
		err = -EINVAL;
		goto out_ctx;
	}
	state.allocated_size = le64_to_cpu(attr->data.non_resident.allocated_size);
	state.data_size = le64_to_cpu(attr->data.non_resident.data_size);
	state.initialized_size = le64_to_cpu(attr->data.non_resident.initialized_size);
	if (state.allocated_size <= 0 || state.initialized_size < 0 ||
	    state.initialized_size > state.data_size ||
	    state.data_size > state.allocated_size ||
	    !IS_ALIGNED(state.allocated_size, vol->cluster_size)) {
		err = -EINVAL;
		goto out_ctx;
	}
	end_vcn = state.allocated_size >> vol->cluster_size_bits;
	down_write(&ni->runlist.lock);
	if (!ni->runlist.rl || !ni->runlist.count ||
	    ni->runlist.rl[ni->runlist.count - 1].vcn < end_vcn)
		err = -EINVAL;
	else
		err = ntfs_rl_truncate_nolock(vol, &ni->runlist, end_vcn);
	ni->runlist.rl_hint = -1;
	up_write(&ni->runlist.lock);
	if (err)
		goto out_ctx;

	write_lock_irqsave(&ni->size_lock, flags);
	ni->allocated_size = state.allocated_size;
	ni->data_size = state.data_size;
	ni->initialized_size = state.initialized_size;
	ni->zeroed_size = state.initialized_size;
	write_unlock_irqrestore(&ni->size_lock, flags);
	i_size_write(vol->mft_ino, state.data_size);
	vol->mft_ino->i_blocks = state.allocated_size >> 9;
out_ctx:
	ntfs_attr_put_search_ctx(ctx);
out_unmap:
	unmap_mft_record(ni);
	return err;
}

/* Verify that recovery reached a complete, writable on-disk state. */
static int ntfs_log_replay_finalize(struct ntfs_volume *vol,
		struct ntfs_log_replay_state *st)
{
	if (!vol || !st || !st->ctx)
		return -EINVAL;
	if (!st->analysis_done || !st->redo_done || !st->undo_done)
		return -EINVAL;

	return ntfs_log_replay_finalize_mft(vol);
}

/*
 * Execute the classic NTFS recovery sequence: analyze the checkpoint state,
 * roll committed metadata forward, and then back incomplete work out.
 */
static int ntfs_log_replay_execute(struct ntfs_volume *vol,
		const struct restart_page_header *rp,
		const struct ntfs_log_replay_ctx *ctx)
{
	struct ntfs_log_replay_state st;
	struct rb_root fn_sync = RB_ROOT;
	int err;

	if (!vol || !rp || !ctx || !ctx->valid)
		return -EINVAL;

	if (!ctx->needs_replay) {
		return 0;
	}

	memset(&st, 0, sizeof(st));
	st.ctx = ctx;

	/* Discover the replay window before touching any on-disk metadata. */
	err = ntfs_log_replay_analyze(vol, rp, &st);
	if (err) {
		ntfs_error(vol->sb,
			"LogFile replay failed in analysis stage (lsn=%llu, error %d).",
			(unsigned long long)ctx->current_lsn, err);
		return err;
	}

	/* Inspect recovery state only if mount has not enabled write access. */
	if (sb_rdonly(vol->sb))
		return 0;

	/* Redo reconstructs the committed metadata state expected after recovery. */
	err = ntfs_log_replay_redo(vol, rp, &st, &fn_sync);
	if (err) {
		ntfs_error(vol->sb,
			"LogFile replay failed in redo stage (lsn=%llu, flags=0x%x).",
			(unsigned long long)ctx->current_lsn,
			(unsigned int)ctx->restart_flags);
		goto out;
	}
	st.redo_done = true;

	/* Undo only visits transactions that analysis/prepass marked as active. */
	err = ntfs_log_replay_undo(vol, rp, &st, &fn_sync);
	if (err) {
		ntfs_error(vol->sb,
			"LogFile replay failed in undo stage (lsn=%llu, flags=0x%x).",
			(unsigned long long)ctx->current_lsn,
			(unsigned int)ctx->restart_flags);
		goto out;
	}

	err = ntfs_log_replay_finalize(vol, &st);
	if (err)
		goto out;

	/*
	 * Only now are the attribute sizes final, so refresh the $FILE_NAME
	 * copies of every record redo or undo resized.
	 */
	ntfs_redo_sync_file_names(vol, &fn_sync);
out:
	ntfs_redo_free_fn_sync(&fn_sync);
	return err;
}

bool ntfs_is_logfile_clean(const struct restart_page_header *rp)
{
	struct ntfs_log_replay_ctx ctx;

	if (ntfs_log_replay_prepare(rp, &ctx))
		return false;

	return ctx.is_clean;
}

int ntfs_replay_logfile(struct ntfs_volume *vol,
		const struct restart_page_header *rp)
{
	struct ntfs_log_replay_ctx ctx;
	int err;

	err = ntfs_log_replay_prepare(rp, &ctx);
	if (err)
		return err;

	return ntfs_log_replay_execute(vol, rp, &ctx);
}
