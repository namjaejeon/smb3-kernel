// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS journal reservations, operation logging, commit and rollback. */

#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/wait_bit.h>

#include "../ntfs.h"
#include "writer.h"

/* Ordinary transactions may never consume the final marker/checkpoint pages. */
#define NTFS_LOG_EMERGENCY_PAGES	2
/*
 * Structural estimates can cover every possible tree split.  Ordinary handles
 * start small. Foreground growth uses shared slack, not a ceiling per handle.
 */
#define NTFS_LOG_INITIAL_TRANSACTION_CREDITS	32
/* Bound the memory retained while committed frees wait for a batch marker. */
#define NTFS_LOG_DEFERRED_MAX_ENTRIES	1024
#define NTFS_LOG_DEFERRED_MAX_BYTES	SZ_4M

static bool journal_mft_fold;
module_param(journal_mft_fold, bool, 0444);
MODULE_PARM_DESC(journal_mft_fold,
	"EXPERIMENTAL MFT folding; may break native NTFS replay");

static u32 ntfs_log_spare_credits(const struct ntfs_log_handle *handle)
{
	u64 required;

	if (!handle)
		return 0;
	/* Reserve the parent's possible CLRs, Commit and Forget. */
	required = (u64)handle->used_credits * 2 + 2;
	return required < handle->reserved_credits ?
		handle->reserved_credits - required : 0;
}

static __maybe_unused void ntfs_log_independent_reservation(
		const struct ntfs_log_handle *parent, bool full_reservation,
		u32 *reserved, u32 *borrowed)
{
	u32 spare = ntfs_log_spare_credits(parent);

	if (!full_reservation)
		*reserved = min(*reserved, max(spare, 4U));
	*borrowed = min(*reserved, spare);
}

static int ntfs_log_reservation_pages(u32 reserved_pages, u32 additional_pages,
		u32 operation_credits, bool writeback, u32 growth_headroom,
		u32 *required_pages)
{
	u32 headroom = NTFS_LOG_EMERGENCY_PAGES;

	/* Growth slack is separate from protected checkpoint/writeback space. */
	if ((!writeback &&
	     (check_add_overflow(headroom, operation_credits, &headroom) ||
	      check_add_overflow(headroom, growth_headroom, &headroom))) ||
	    check_add_overflow(reserved_pages, additional_pages, required_pages) ||
	    check_add_overflow(*required_pages, headroom, required_pages))
		return -EOVERFLOW;
	return 0;
}

static u32 ntfs_log_growth_headroom(const struct ntfs_log_handle *handle,
		u32 pages)
{
	if (handle->writeback)
		return 0;
	return handle->operation_credits - min_t(u64,
			handle->operation_credits,
			(u64)handle->log->growth_credits + pages);
}

/* append_lock must be held. */
static void ntfs_log_charge_growth(struct ntfs_log_handle *handle, u32 pages)
{
	handle->log->growth_credits = min_t(u64, handle->operation_credits,
			(u64)handle->log->growth_credits + pages);
}

int ntfs_log_grow_reservation(struct ntfs_log_handle *handle, u32 grow,
		u32 *growth_headroom)
{
	struct ntfs_log *log = handle->log;
	u32 borrowed = min(grow, ntfs_log_spare_credits(handle->parent));
	u32 added = grow - borrowed;
	u32 required_pages;
	u64 ignored_lsn;
	u64 ignored_next;
	int err;

	*growth_headroom = ntfs_log_growth_headroom(handle, added);
	/* Borrowing already funded credits does not need more ring space. */
	if (added) {
		err = ntfs_log_reservation_pages(log->reserved_pages, added,
				handle->operation_credits, handle->writeback,
				*growth_headroom, &required_pages);
		if (!err)
			err = ntfs_log_reserve_pages(log, required_pages, &ignored_lsn,
					&ignored_next);
		if (err)
			return err;
	}
	if (borrowed)
		handle->parent->reserved_credits -= borrowed;
	ntfs_log_charge_growth(handle, added);
	log->reserved_pages += added;
	handle->reserved_credits += grow;
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RESERVATION_GROW, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RESERVATION_PAGES, added);
	return 0;
}

/*
 * Open-attribute slots are reclaimed by checkpoints once no retained record
 * or dirty page names them.  Start reclaiming once three quarters are in use
 * so that the remaining slots cover transactions already in flight.
 */
static __maybe_unused bool ntfs_log_open_attr_pressure(struct ntfs_log *log)
{
	return READ_ONCE(log->open_attr_count) >
		NTFS_LOG_OPEN_ATTR_SLOTS / 4 * 3;
}

static bool ntfs_log_operation_has_undo(u16 operation)
{
	return operation != Noop && operation != CompensationLogRecord;
}

static void ntfs_log_free_undo_entry(struct ntfs_log_undo_entry *entry)
{
	list_del_init(&entry->list);
	kfree(entry);
}

void ntfs_log_free_home_undo_entry(struct ntfs_log_home_undo *entry)
{
	list_del_init(&entry->list);
	list_del_init(&entry->revoke_list);
	entry->release(entry->data);
	if (!entry->embedded)
		kfree(entry);
}

/* append_lock protects the reservation through active, pending and ready. */
static void ntfs_log_unreserve_deferred(struct ntfs_log *log,
		struct ntfs_log_home_undo *entry)
{
	struct ntfs_log_deferred_queue *queue;

	if (!entry->deferred)
		return;
	queue = &log->deferred[entry->deferred_kind];
	if (WARN_ON_ONCE(!queue->reserved ||
	    queue->units < entry->deferred_units ||
	    queue->bytes < entry->deferred_bytes)) {
		ntfs_log_abort_writer(log, -EUCLEAN);
		return;
	}
	queue->reserved--;
	queue->units -= entry->deferred_units;
	queue->bytes -= entry->deferred_bytes;
	entry->deferred = false;
}

/* CommitTransaction and this handoff share append_lock with batch sealing. */
static void ntfs_log_defer_handle_frees(struct ntfs_log_handle *handle,
		unsigned int slot)
{
	struct ntfs_log_home_undo *entry, *next;
	struct ntfs_log *log = handle->log;

	list_for_each_entry_safe(entry, next, &handle->home_undo_entries, list) {
		struct ntfs_log_deferred_queue *queue;

		if (!entry->deferred)
			continue;
		queue = &log->deferred[entry->deferred_kind];
		entry->deferred_slot = slot;
		entry->deferred_seq = ++log->deferred_seq;
		list_move_tail(&entry->list, &queue->pending);
		queue->queued++;
		queue->queued_units += entry->deferred_units;
		ntfs_log_recording_account(NTFS_LOG_RECORDING_DEFERRED_FREE, 1);
	}
}

void ntfs_log_deferred_work(struct work_struct *work)
{
	struct ntfs_log_deferred_queue *queue =
		container_of(work, struct ntfs_log_deferred_queue, work);
	struct ntfs_log *log = queue->log;

	for (;;) {
		struct ntfs_log_home_undo *entry;
		bool apply;
		int err = 0;

		mutex_lock(&queue->free_count_lock);
		mutex_lock(&log->append_lock);
		if (list_empty(&queue->ready)) {
			mutex_unlock(&log->append_lock);
			mutex_unlock(&queue->free_count_lock);
			break;
		}
		entry = list_first_entry(&queue->ready,
				struct ntfs_log_home_undo, list);
		list_del_init(&entry->list);
		apply = log->running && !log->aborted &&
			!NVolShutdown(log->vol);
		/* Its bitmap page may now change after the marked writeback. */
		if (log->dpt_marking && log->deferred_drained &&
		    entry->deferred_seq <= log->deferred_mark_seq)
			log->dpt_mark_failed = true;
		mutex_unlock(&log->append_lock);

		if (apply)
			err = entry->commit(entry->data);
		mutex_lock(&log->append_lock);
		if (err) {
			ntfs_error(log->vol->sb,
				   "Failed to apply a durable deferred free (error %d).",
				   err);
			ntfs_log_abort_writer(log, err);
		} else if (apply) {
			atomic64_inc(&log->home_generation);
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_DEFERRED_RELEASE, 1);
		}
		if (WARN_ON_ONCE(!queue->queued ||
				 queue->queued_units < entry->deferred_units)) {
			ntfs_log_abort_writer(log, -EUCLEAN);
		} else {
			queue->queued--;
			queue->queued_units -= entry->deferred_units;
		}
		ntfs_log_unreserve_deferred(log, entry);
		mutex_unlock(&log->append_lock);
		mutex_unlock(&queue->free_count_lock);
		ntfs_log_free_home_undo_entry(entry);
	}
}

static __maybe_unused int ntfs_log_restore_home_metadata(struct ntfs_log_handle *handle)
{
	struct ntfs_log_home_undo *entry;
	int err;

	list_for_each_entry_reverse(entry, &handle->home_undo_entries, list) {
		err = entry->restore(entry->data);
		if (err)
			return err;
	}
	return 0;
}

static __maybe_unused int ntfs_log_commit_home_metadata(struct ntfs_log_handle *handle)
{
	struct ntfs_log_home_undo *entry;
	int err;

	list_for_each_entry(entry, &handle->home_undo_entries, list) {
		if (!entry->commit)
			continue;
		err = entry->commit(entry->data);
		if (err)
			return err;
	}
	return 0;
}

static __maybe_unused int ntfs_log_abort_home_metadata(struct ntfs_log_handle *handle)
{
	struct ntfs_log_home_undo *entry;
	int err;

	list_for_each_entry_reverse(entry, &handle->home_undo_entries, list) {
		if (!entry->abort)
			continue;
		err = entry->abort(entry->data);
		if (err)
			return err;
	}
	return 0;
}

static void ntfs_log_free_handle_entries(struct list_head *home_undo_entries,
		struct list_head *undo_entries)
{
	struct ntfs_log_home_undo *home_entry;
	struct ntfs_log_home_undo *home_next;
	struct ntfs_log_undo_entry *entry;
	struct ntfs_log_undo_entry *next;

	list_for_each_entry_safe(home_entry, home_next,
			home_undo_entries, list)
		ntfs_log_free_home_undo_entry(home_entry);
	list_for_each_entry_safe(entry, next, undo_entries, list)
		ntfs_log_free_undo_entry(entry);
}

static __maybe_unused void ntfs_log_free_handle(struct ntfs_log_handle *handle)
{
	LIST_HEAD(home_undo_entries);
	LIST_HEAD(undo_entries);

	list_splice_init(&handle->home_undo_entries, &home_undo_entries);
	list_splice_init(&handle->undo_entries, &undo_entries);
	ntfs_log_free_handle_entries(&home_undo_entries, &undo_entries);
	kfree(handle);
}

static struct ntfs_log_undo_entry *ntfs_log_save_undo(
		const struct ntfs_log_operation_desc *operation, u64 undo_next_lsn)
{
	struct ntfs_log_undo_entry *entry;
	size_t size;
	void *undo_data;

	if (check_mul_overflow((size_t)operation->lcns_follow, sizeof(u64),
			&size) ||
	    check_add_overflow(sizeof(*entry), size, &size) ||
	    check_add_overflow(size, (size_t)operation->undo_len, &size))
		return ERR_PTR(-EOVERFLOW);

	entry = kzalloc(size, GFP_NOFS);
	if (!entry)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&entry->list);
	entry->operation = *operation;
	entry->undo_next_lsn = undo_next_lsn;
	if (operation->lcns_follow) {
		memcpy(entry->page_lcns, operation->page_lcns,
				operation->lcns_follow * sizeof(u64));
		entry->operation.page_lcns = entry->page_lcns;
	}
	undo_data = (u8 *)entry->page_lcns +
			operation->lcns_follow * sizeof(u64);
	if (operation->undo_len) {
		memcpy(undo_data, operation->undo_data, operation->undo_len);
		entry->operation.undo_data = undo_data;
	}
	entry->operation.redo_data = NULL;
	return entry;
}

static int ntfs_log_transaction_id_index(u32 id)
{
	return ntfs_log_transaction_slot_index(id);
}

bool ntfs_log_same_overwrite_target(
		const struct ntfs_log_operation_desc *first,
		const struct ntfs_log_operation_desc *next)
{
	bool bitmap = next->redo_op == SetBitsInNonresidentBitMap ||
		next->redo_op == ClearBitsInNonresidentBitMap;

	if (next->redo_op != next->undo_op &&
	    !(bitmap && ((next->redo_op == SetBitsInNonresidentBitMap &&
		next->undo_op == ClearBitsInNonresidentBitMap) ||
	       (next->redo_op == ClearBitsInNonresidentBitMap &&
		next->undo_op == SetBitsInNonresidentBitMap))))
		return false;
	switch (next->redo_op) {
	case UpdateResidentValue:
	case UpdateNonresidentValue:
	case UpdateMappingPairs:
	case SetNewAttributeSizes:
	case SetIndexEntryVcnRoot:
	case SetIndexEntryVcnAllocation:
	case UpdateFileNameRoot:
	case UpdateFileNameAllocation:
	case UpdateRecordDataRoot:
	case UpdateRecordDataAllocation:
	case UpdateRelativeDataIndex:
	case UpdateRelativeDataAllocation:
	case SetBitsInNonresidentBitMap:
	case ClearBitsInNonresidentBitMap:
		break;
	default:
		return false;
	}
	if (first->redo_op != next->redo_op || first->undo_op != next->undo_op ||
	    first->target_attr != next->target_attr ||
	    first->record_off != next->record_off ||
	    first->attr_off != next->attr_off ||
	    first->cluster_off != next->cluster_off ||
	    first->target_vcn != next->target_vcn ||
	    first->lcns_follow != next->lcns_follow ||
	    first->redo_len != next->redo_len ||
	    !next->redo_len || !next->redo_data)
		return false;
	if (first->lcns_follow &&
	    memcmp(first->page_lcns, next->page_lcns,
		    first->lcns_follow * sizeof(*first->page_lcns)))
		return false;
	/* Bitmap redo describes a mutation, not a replacement byte image. */
	return !bitmap || (first->undo_len == next->undo_len &&
		first->undo_data && next->undo_data &&
		!memcmp(first->undo_data, next->undo_data,
			first->undo_len));
}

/*
 * Return a hash for the containing home-metadata unit, not for the exact log
 * operation.  Every operation on that unit replaces the hash tail and thus
 * acts as an ordering barrier for an earlier, otherwise mergeable overwrite.
 */
u32 ntfs_log_aggregate_unit_hash(
		const struct ntfs_log_operation_desc *operation)
{
	u64 value;
	u32 hash = 2166136261U;

#define NTFS_LOG_AGGREGATE_MIX(v) do { \
	value = (u64)(v); \
	hash = (hash ^ lower_32_bits(value)) * 16777619U; \
	hash = (hash ^ upper_32_bits(value)) * 16777619U; \
} while (0)
	NTFS_LOG_AGGREGATE_MIX(operation->target_attr);
	NTFS_LOG_AGGREGATE_MIX(operation->cluster_off);
	NTFS_LOG_AGGREGATE_MIX(operation->target_vcn);
	/* The first physical LCN disambiguates a reused open-attribute slot. */
	if (operation->lcns_follow)
		NTFS_LOG_AGGREGATE_MIX(operation->page_lcns[0]);
#undef NTFS_LOG_AGGREGATE_MIX
	return hash & (NTFS_LOG_AGGREGATE_HASH_SIZE - 1);
}

bool ntfs_log_same_aggregate_unit(
		const struct ntfs_log_operation_desc *first,
		const struct ntfs_log_operation_desc *next)
{
	/*
	 * target_vcn plus cluster_off identifies the first 512-byte home block.
	 * Conservatively treat different-length records beginning there as one
	 * unit. This prevents a full-image operation from being reordered with a
	 * field update in the same MFT/INDX record or bitmap page.
	 */
	return first->target_attr == next->target_attr &&
		first->target_vcn == next->target_vcn &&
		first->cluster_off == next->cluster_off &&
		first->lcns_follow && next->lcns_follow &&
		first->page_lcns[0] == next->page_lcns[0];
}

static bool ntfs_log_aggregate_trackable(
		const struct ntfs_log_operation_desc *operation)
{
	return operation && operation->target_attr && operation->lcns_follow &&
		operation->page_lcns;
}

static struct ntfs_log_aggregate_record *
ntfs_log_aggregate_alloc(const struct ntfs_log_operation_desc *operation,
		u32 client_data_len, u32 record_header_len, u32 page_capacity)
{
	struct ntfs_log_aggregate_record *record;
	bool bitmap;
	bool initializer;
	bool mergeable;
	size_t bitmap_len = 0;
	size_t image_len = 0;
	size_t size;
	void *bitmap_data;

	if (!ntfs_log_aggregate_trackable(operation))
		return NULL;
	/* Multi-page records remain tracked as ordering barriers. */
	mergeable = ntfs_log_same_overwrite_target(operation, operation);
	if (record_header_len > U32_MAX - client_data_len ||
	    record_header_len + client_data_len > page_capacity) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_FALLBACK, 1);
		mergeable = false;
	}
	/* Bitmap equality needs a private copy of its range descriptor. */
	bitmap = mergeable &&
		(operation->redo_op == SetBitsInNonresidentBitMap ||
		 operation->redo_op == ClearBitsInNonresidentBitMap);
	if (bitmap)
		bitmap_len = operation->undo_len;
	initializer = operation->redo_op == InitializeFileRecordSegment &&
		operation->undo_op == DeallocateFileRecordSegment &&
		operation->redo_data && operation->redo_len;
	if (initializer)
		image_len = operation->redo_len;
	if (check_mul_overflow((size_t)operation->lcns_follow, sizeof(u64),
			&size) ||
	    check_add_overflow(sizeof(*record), size, &size) ||
	    check_add_overflow(size, bitmap_len, &size) ||
	    check_add_overflow(size, image_len, &size))
		return NULL;
	record = kzalloc(size, GFP_NOFS);
	if (!record)
		return NULL;
	INIT_LIST_HEAD(&record->batch_list);
	INIT_LIST_HEAD(&record->handle_list);
	INIT_HLIST_NODE(&record->hash_node);
	record->operation = *operation;
	record->allocation_size = size;
	record->mergeable = mergeable;
	if (operation->lcns_follow) {
		memcpy(record->page_lcns, operation->page_lcns,
				operation->lcns_follow * sizeof(u64));
		record->operation.page_lcns = record->page_lcns;
	}
	/* redo_data is only a non-NULL eligibility flag after append. */
	record->operation.redo_data = record;
	if (bitmap_len) {
		bitmap_data = (u8 *)record->page_lcns +
				operation->lcns_follow * sizeof(u64);
		memcpy(bitmap_data, operation->undo_data, bitmap_len);
		record->operation.undo_data = bitmap_data;
	} else {
		record->operation.undo_data = NULL;
	}
	if (image_len) {
		record->redo_image = (u8 *)record->page_lcns +
				operation->lcns_follow * sizeof(u64) + bitmap_len;
		memcpy(record->redo_image, operation->redo_data, image_len);
	}
	return record;
}

/* append_lock must be held. */
static void ntfs_log_aggregate_add(struct ntfs_log *log,
		struct ntfs_log_handle *handle,
		struct ntfs_log_aggregate_record *record, u64 lsn)
{
	struct ntfs_log_aggregate_record *tail;
	struct hlist_head *bucket;
	u32 hash;

	if (!record)
		return;
	if (!log->aggregate_hash) {
		kfree(record);
		return;
	}
	/*
	 * Aggregation is an optional optimization.  If its bounded shadow-image
	 * budget is exhausted, discard all mutable merge state.  Keeping an old
	 * hash tail while dropping this intervening operation could otherwise
	 * allow a later overwrite to be folded across an ordering barrier.
	 */
	if (log->aggregate_bytes >= log->aggregate_limit ||
	    record->allocation_size >
			log->aggregate_limit - log->aggregate_bytes) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_FALLBACK, 1);
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_MEMORY_RESET, 1);
		ntfs_log_aggregate_reset(log);
		kfree(record);
		return;
	}
	hash = ntfs_log_aggregate_unit_hash(&record->operation);
	bucket = &log->aggregate_hash[hash];
	hlist_for_each_entry(tail, bucket, hash_node) {
		if (ntfs_log_same_aggregate_unit(&tail->operation,
				&record->operation)) {
			hlist_del_init(&tail->hash_node);
			break;
		}
	}
	record->lsn = lsn;
	record->transaction_id = handle->transaction_id;
	hlist_add_head(&record->hash_node, bucket);
	list_add_tail(&record->batch_list, &log->aggregate_records);
	list_add_tail(&record->handle_list, &handle->aggregate_records);
	log->aggregate_bytes += record->allocation_size;
	ntfs_log_recording_account(NTFS_LOG_RECORDING_AGGREGATE_TOUCH, 1);
}

struct ntfs_log_record_location {
	void *page;
	u32 record_off;
	bool protected;
};

/* append_lock must be held. */
static int ntfs_log_find_mutable_record(struct ntfs_log *log, u64 lsn,
		struct ntfs_log_record_location *location)
{
	struct ntfs_log_sealed_page *page;
	u64 byte_off;
	u64 page_off;
	int err;

	err = ntfs_lsn_to_byte_off(&log->layout, lsn, &byte_off);
	if (err)
		return err;
	page_off = byte_off & ~((u64)log->layout.page_mask);
	location->record_off = byte_off & log->layout.page_mask;
	if (log->pending_page && log->pending_page_off == page_off) {
		location->page = log->pending_page;
		location->protected = false;
		return 0;
	}
	list_for_each_entry(page, &log->sealed_pages, list) {
		if (page->file_off == page_off) {
			location->page = page->data;
			location->protected = true;
			return 0;
		}
	}
	return -ENOENT;
}

struct ntfs_log_rec_hdr *ntfs_log_aggregate_record_header(
		struct ntfs_log *log, void *page, u32 record_off,
		const struct ntfs_log_aggregate_record *record)
{
	struct ntfs_lfs_record_hdr *lfs;
	struct ntfs_log_rec_hdr *lrh;
	u32 operation_header_len;
	u32 client_len;
	u16 index;
	u16 redo_off;

	if (record_off < log->layout.data_off ||
	    record_off > log->layout.page_size - sizeof(*lfs))
		return NULL;
	lfs = (void *)((u8 *)page + record_off);
	client_len = le32_to_cpu(lfs->client_data_len);
	if (le64_to_cpu(lfs->this_lsn) != record->lsn ||
	    le32_to_cpu(lfs->transact_id) != record->transaction_id ||
	    lfs->record_type != LFS_CLIENT_RECORD ||
	    (lfs->flags & LOG_RECORD_MULTI_PAGE) ||
	    client_len < sizeof(*lrh) ||
	    client_len > log->layout.page_size - record_off - sizeof(*lfs))
		return NULL;
	lrh = (void *)((u8 *)lfs + sizeof(*lfs));
	operation_header_len = struct_size(lrh, page_lcns,
			max_t(u16, 1, record->operation.lcns_follow));
	redo_off = le16_to_cpu(lrh->redo_off);
	if (le16_to_cpu(lrh->redo_op) != record->operation.redo_op ||
	    le16_to_cpu(lrh->undo_op) != record->operation.undo_op ||
	    le16_to_cpu(lrh->redo_len) != record->operation.redo_len ||
	    le16_to_cpu(lrh->target_attr) != record->operation.target_attr ||
	    le16_to_cpu(lrh->record_off) != record->operation.record_off ||
	    le16_to_cpu(lrh->attr_off) != record->operation.attr_off ||
	    le16_to_cpu(lrh->cluster_off) != record->operation.cluster_off ||
	    le64_to_cpu(lrh->target_vcn) != record->operation.target_vcn ||
	    le16_to_cpu(lrh->lcns_follow) != record->operation.lcns_follow ||
	    operation_header_len > client_len || redo_off > client_len ||
	    record->operation.redo_len > client_len - redo_off)
		return NULL;
	for (index = 0; index < record->operation.lcns_follow; index++)
		if (le64_to_cpu(lrh->page_lcns[index]) !=
		    record->operation.page_lcns[index])
			return NULL;
	return lrh;
}

static int ntfs_log_aggregate_prepare_page(struct ntfs_log *log,
		const struct ntfs_log_record_location *location, void **copy)
{
	*copy = ntfs_log_kvmemdup(location->page, log->layout.page_size,
			GFP_NOFS);
	if (!*copy)
		return -ENOMEM;
	if (location->protected &&
	    post_read_mst_fixup((struct ntfs_record *)*copy,
			log->layout.page_size)) {
		kvfree(*copy);
		*copy = NULL;
		return -EIO;
	}
	return 0;
}

static bool ntfs_log_mft_record_has_boundary(const struct mft_record *mrec,
		u32 record_size, u16 wanted)
{
	u32 offset;
	u32 used;

	if (!mrec || mrec->magic != magic_FILE)
		return false;
	used = le32_to_cpu(mrec->bytes_in_use);
	offset = le16_to_cpu(mrec->attrs_offset);
	if (!IS_ALIGNED(offset, 8) || used > record_size || offset > used ||
	    wanted < offset || wanted > used || !IS_ALIGNED(wanted, 8))
		return false;
	for (;;) {
		const struct attr_record *attr =
				(const void *)((const u8 *)mrec + offset);
		u32 length;

		if (offset == wanted)
			return true;
		/* AT_END is intentionally truncated to its four-byte type. */
		if (offset > used || sizeof(attr->type) > used - offset)
			return false;
		if (attr->type == AT_END)
			return false;
		if (sizeof(attr->type) + sizeof(attr->length) > used - offset)
			return false;
		length = le32_to_cpu(attr->length);
		if (length < offsetof(struct attr_record, data) ||
		    !IS_ALIGNED(length, 8) || length > used - offset)
			return false;
		offset += length;
	}
}

/*
 * Fold attributes created immediately after a brand-new MFT initializer into
 * that initializer's full after-image.  Its DeallocateFileRecordSegment undo
 * already covers every folded attribute.  Requiring the same handle and the
 * global mutable tail avoids reordering any unrelated metadata dependency.
 */
static bool ntfs_log_aggregate_fold_mft_create(struct ntfs_log *log,
		struct ntfs_log_handle *handle,
		const struct ntfs_log_operation_desc *operation,
		u32 client_data_len, u64 *lsn_out)
{
	struct ntfs_log_aggregate_record *record;
	struct ntfs_log_record_location location;
	struct ntfs_log_rec_hdr *lrh;
	struct ntfs_lfs_record_hdr *lfs;
	struct ntfs_record_page_hdr *page;
	struct mft_record *mrec;
	const struct attr_record *new_attr;
	void *page_copy = NULL;
	void *image_copy = NULL;
	u32 attr_len;
	u32 allocated;
	u32 used;
	u16 redo_off;
	u16 instance;
	u32 hash;

	if (!operation || operation->redo_op != CreateAttribute ||
	    operation->undo_op != DeleteAttribute || !operation->redo_data ||
	    operation->redo_len < sizeof(struct attr_record) ||
	    !operation->target_attr || !operation->lcns_follow ||
	    !operation->page_lcns || !log->aggregate_hash)
		return false;
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_MFT_FOLD_ATTEMPT, 1);
	hash = ntfs_log_aggregate_unit_hash(operation);
	hlist_for_each_entry(record, &log->aggregate_hash[hash], hash_node) {
		if (ntfs_log_same_aggregate_unit(&record->operation, operation))
			goto found;
	}
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_MFT_NO_ANCHOR, 1);
	return false;

found:
	if (record->transaction_id != handle->transaction_id ||
	    record->committed || !record->redo_image ||
	    record->operation.redo_op != InitializeFileRecordSegment ||
	    record->operation.undo_op != DeallocateFileRecordSegment ||
	    record->operation.redo_len != log->vol->mft_record_size) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_MFT_NO_ANCHOR, 1);
		return false;
	}
	if (record->lsn != handle->prev_lsn ||
	    record->lsn != log->last_client_lsn) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_MFT_NOT_TAIL, 1);
		return false;
	}
	if (ntfs_log_find_mutable_record(log, record->lsn, &location) ||
	    location.protected || location.page != log->pending_page) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_MFT_IMMUTABLE, 1);
		return false;
	}

	image_copy = kmemdup(record->redo_image,
			record->operation.redo_len, GFP_NOFS);
	if (!image_copy)
		return false;
	mrec = image_copy;
	new_attr = operation->redo_data;
	attr_len = le32_to_cpu(new_attr->length);
	used = le32_to_cpu(mrec->bytes_in_use);
	allocated = min_t(u32, le32_to_cpu(mrec->bytes_allocated),
			record->operation.redo_len);
	if (attr_len != operation->redo_len || !IS_ALIGNED(attr_len, 8) ||
	    !ntfs_log_mft_record_has_boundary(mrec,
		    record->operation.redo_len, operation->record_off) ||
	    operation->record_off > used || used > allocated ||
	    attr_len > allocated - used)
		goto out_invalid;
	memmove((u8 *)mrec + operation->record_off + attr_len,
			(u8 *)mrec + operation->record_off,
			used - operation->record_off);
	memcpy((u8 *)mrec + operation->record_off, new_attr, attr_len);
	mrec->bytes_in_use = cpu_to_le32(used + attr_len);
	instance = le16_to_cpu(new_attr->instance);
	if (le16_to_cpu(mrec->next_attr_instance) <= instance)
		mrec->next_attr_instance = cpu_to_le16(instance + 1);
	if (!new_attr->non_resident &&
	    new_attr->data.resident.flags & RESIDENT_ATTR_IS_INDEXED)
		le16_add_cpu(&mrec->link_count, 1);

	if (ntfs_log_aggregate_prepare_page(log, &location, &page_copy))
		goto out_immutable;
	lrh = ntfs_log_aggregate_record_header(log, page_copy,
			location.record_off, record);
	if (!lrh)
		goto out_invalid;
	lfs = (void *)((u8 *)page_copy + location.record_off);
	redo_off = le16_to_cpu(lrh->redo_off);
	if (redo_off > le32_to_cpu(lfs->client_data_len) ||
	    record->operation.redo_len >
		    le32_to_cpu(lfs->client_data_len) - redo_off)
		goto out_invalid;
	memcpy((u8 *)lrh + redo_off, image_copy,
			record->operation.redo_len);
	page = location.page;
	memcpy(page, page_copy, log->layout.page_size);
	memcpy(record->redo_image, image_copy, record->operation.redo_len);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_ATTEMPT, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_HIT, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_BYTE,
			operation->redo_len);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_AGGREGATE_MFT_FOLD, 1);
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_RECLAIM_BYTE,
			ALIGN(log->layout.record_header_len + client_data_len, 8));
	*lsn_out = record->lsn;
	kvfree(page_copy);
	kfree(image_copy);
	return true;
out_immutable:
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_MFT_IMMUTABLE, 1);
	goto out;
out_invalid:
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_MFT_INVALID, 1);
out:
	kvfree(page_copy);
	kfree(image_copy);
	return false;
}

/* Keep each transaction's before and after images independent. */
static void ntfs_log_aggregate_commit_handle(struct ntfs_log_handle *handle)
{
	struct ntfs_log_aggregate_record *record, *next;

	list_for_each_entry_safe(record, next, &handle->aggregate_records,
				handle_list) {
		record->committed = true;
		list_del_init(&record->handle_list);
	}
}

/* append_lock must be held. Records stay batch-visible but not handle-owned. */
static __maybe_unused void ntfs_log_aggregate_release_handle(struct ntfs_log_handle *handle)
{
	struct ntfs_log_aggregate_record *record;
	struct ntfs_log_aggregate_record *next;

	list_for_each_entry_safe(record, next, &handle->aggregate_records,
			handle_list)
		list_del_init(&record->handle_list);
}

static bool ntfs_log_merge_bitmap_ranges(
		const struct ntfs_log_operation_desc *first,
		const struct ntfs_log_operation_desc *next,
		struct ntfs_bitmap_range *merged)
{
	/* Saved undo entries intentionally do not retain a redo_data pointer. */
	const struct ntfs_bitmap_range *first_range = first->undo_data;
	const struct ntfs_bitmap_range *first_undo = first->undo_data;
	const struct ntfs_bitmap_range *next_range = next->redo_data;
	const struct ntfs_bitmap_range *next_undo = next->undo_data;
	u64 first_start;
	u64 first_end;
	u64 next_start;
	u32 first_bits;
	u32 next_bits;
	u16 index;

	if (!merged ||
	    (next->redo_op != SetBitsInNonresidentBitMap &&
	     next->redo_op != ClearBitsInNonresidentBitMap) ||
	    first->redo_op != next->redo_op || first->undo_op != next->undo_op ||
	    first->target_attr != next->target_attr ||
	    first->target_vcn != next->target_vcn ||
	    first->cluster_off != next->cluster_off ||
	    first->lcns_follow != next->lcns_follow ||
	    !first->lcns_follow || !first->page_lcns || !next->page_lcns ||
	    first->redo_len != sizeof(*first_range) ||
	    first->undo_len != sizeof(*first_range) ||
	    next->redo_len != sizeof(*next_range) ||
	    next->undo_len != sizeof(*next_range) ||
	    !first_range || !first_undo || !next_range || !next_undo ||
	    memcmp(first_range, first_undo, sizeof(*first_range)) ||
	    memcmp(next_range, next_undo, sizeof(*next_range)))
		return false;
	for (index = 0; index < first->lcns_follow; index++)
		if (first->page_lcns[index] != next->page_lcns[index])
			return false;

	if (le32_to_cpu(first_range->bitmap_off) >= 8 ||
	    le32_to_cpu(next_range->bitmap_off) >= 8)
		return false;
	first_bits = le32_to_cpu(first_range->bits);
	next_bits = le32_to_cpu(next_range->bits);
	if (!first_bits || !next_bits)
		return false;
	first_start = ((u64)first->record_off << 3) +
			le32_to_cpu(first_range->bitmap_off);
	next_start = ((u64)next->record_off << 3) +
			le32_to_cpu(next_range->bitmap_off);
	if (check_add_overflow(first_start, (u64)first_bits, &first_end) ||
	    first_end != next_start || first_bits > U32_MAX - next_bits)
		return false;

	merged->bitmap_off = first_range->bitmap_off;
	merged->bits = cpu_to_le32(first_bits + next_bits);
	return true;
}

/* append_lock must be held. Keep the cross-transaction key canonical. */
static void ntfs_log_aggregate_update_bitmap(struct ntfs_log_handle *handle,
		u64 lsn, const struct ntfs_bitmap_range *range)
{
	struct ntfs_log_aggregate_record *record;

	list_for_each_entry(record, &handle->aggregate_records, handle_list) {
		if (record->lsn != lsn)
			continue;
		if (record->operation.undo_data &&
		    record->operation.undo_len == sizeof(*range))
			*(struct ntfs_bitmap_range *)record->operation.undo_data =
					*range;
		return;
	}
}

/*
 * Coalesce only the globally latest, still mutable overwrite record.  This
 * keeps transaction ordering and rollback isolation: the first before
 * image remains in the undo list while only its redo image is replaced.
 * append_lock must be held.
 */
static bool ntfs_log_try_coalesce(struct ntfs_log *log,
		struct ntfs_log_handle *handle,
		const struct ntfs_log_operation_desc *operation,
		u32 new_client_len, u64 *lsn_out)
{
	struct ntfs_log_aggregate_record *aggregate;
	struct ntfs_log_undo_entry *candidate;
	struct ntfs_log_undo_entry *entry = NULL;
	struct ntfs_lfs_record_hdr *hdr;
	struct ntfs_log_rec_hdr *lrh;
	u64 byte_off;
	u64 page_off;
	u32 off;
	u32 client_len;
	struct ntfs_bitmap_range bitmap_range;
	bool bitmap_merge;
	bool exact_merge;
	u16 redo_off;
	u16 undo_off;

	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_ATTEMPT, 1);
	if (list_empty(&handle->undo_entries))
		return false;
	/*
	 * Compile a transaction's write set rather than requiring adjacency in
	 * the global record stream.  Different metadata units commute inside one
	 * atomic transaction.  The first operation on this unit is a hard barrier
	 * unless it is the exact overwrite/range that can absorb this update.
	 */
	list_for_each_entry_reverse(candidate, &handle->undo_entries, list) {
		if (ntfs_log_same_overwrite_target(&candidate->operation,
				operation) ||
		    ntfs_log_merge_bitmap_ranges(&candidate->operation, operation,
				&bitmap_range)) {
			entry = candidate;
			break;
		}
		if (ntfs_log_same_aggregate_unit(&candidate->operation, operation))
			return false;
	}
	if (!entry || !entry->record_lsn || !log->aggregate_hash)
		return false;
	/* Another transaction touching this unit is an ordering barrier. */
	hlist_for_each_entry(aggregate,
			&log->aggregate_hash[ntfs_log_aggregate_unit_hash(operation)],
			hash_node) {
		if (!ntfs_log_same_aggregate_unit(&aggregate->operation, operation))
			continue;
		if (aggregate->lsn != entry->record_lsn)
			return false;
		goto latest_unit_writer;
	}
	return false;

latest_unit_writer:
	exact_merge = ntfs_log_same_overwrite_target(&entry->operation,
			operation);
	bitmap_merge = ntfs_log_merge_bitmap_ranges(&entry->operation,
			operation, &bitmap_range);
	if ((!exact_merge && !bitmap_merge) ||
	    ntfs_lsn_to_byte_off(&log->layout, entry->record_lsn, &byte_off))
		return false;
	page_off = byte_off & ~((u64)log->layout.page_mask);
	off = byte_off & log->layout.page_mask;
	if (!log->pending_page || log->pending_page_off != page_off ||
	    off > log->layout.page_size - sizeof(*hdr))
		return false;
	hdr = (void *)((u8 *)log->pending_page + off);
	if (le64_to_cpu(hdr->this_lsn) != entry->record_lsn ||
	    le32_to_cpu(hdr->transact_id) != handle->transaction_id ||
	    hdr->record_type != LFS_CLIENT_RECORD ||
	    (hdr->flags & LOG_RECORD_MULTI_PAGE) ||
	    le32_to_cpu(hdr->client_data_len) < sizeof(*lrh) ||
	    le32_to_cpu(hdr->client_data_len) >
			log->layout.page_size - off - sizeof(*hdr))
		return false;
	lrh = (void *)((u8 *)hdr + sizeof(*hdr));
	client_len = le32_to_cpu(hdr->client_data_len);
	redo_off = le16_to_cpu(lrh->redo_off);
	undo_off = le16_to_cpu(lrh->undo_off);
	if (le16_to_cpu(lrh->redo_len) != operation->redo_len ||
	    redo_off > client_len || operation->redo_len > client_len - redo_off)
		return false;
	if (bitmap_merge) {
		struct ntfs_bitmap_range *disk_redo;
		struct ntfs_bitmap_range *disk_undo;

		if (le16_to_cpu(lrh->undo_len) != sizeof(bitmap_range) ||
		    undo_off > client_len ||
		    sizeof(bitmap_range) > client_len - undo_off ||
		    !entry->operation.undo_data)
			return false;
		disk_redo = (void *)((u8 *)lrh + redo_off);
		disk_undo = (void *)((u8 *)lrh + undo_off);
		if (memcmp(disk_redo, entry->operation.undo_data,
				sizeof(bitmap_range)) ||
		    memcmp(disk_undo, entry->operation.undo_data,
				sizeof(bitmap_range)))
			return false;
		*disk_redo = bitmap_range;
		*disk_undo = bitmap_range;
		*(struct ntfs_bitmap_range *)entry->operation.undo_data =
				bitmap_range;
		ntfs_log_aggregate_update_bitmap(handle, entry->record_lsn,
				&bitmap_range);
		ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_HIT, 1);
		ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_BYTE,
				operation->redo_len);
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_BITMAP_MERGE, 1);
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_RECLAIM_BYTE,
				ALIGN(log->layout.record_header_len + new_client_len, 8));
		if (entry->record_lsn != handle->prev_lsn)
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_GENERATION_METADATA_COALESCE,
					1);
		*lsn_out = entry->record_lsn;
		return true;
	}

	memcpy((u8 *)lrh + redo_off, operation->redo_data,
			operation->redo_len);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_HIT, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COALESCE_BYTE,
			operation->redo_len);
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_AGGREGATE_RECLAIM_BYTE,
			ALIGN(log->layout.record_header_len + new_client_len, 8));
	if (entry->record_lsn != handle->prev_lsn)
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_GENERATION_METADATA_COALESCE, 1);
	*lsn_out = entry->record_lsn;
	return true;
}

static int __ntfs_log_write_operation(struct ntfs_log_handle *handle,
		const struct ntfs_log_operation_desc *operation,
		u64 undo_next_lsn, bool save_undo, bool wait_durable,
		u64 *lsn_out)
{
	struct ntfs_log_aggregate_record *aggregate_record = NULL;
	struct ntfs_log_undo_entry *undo_entry = NULL;
	struct ntfs_log_payload payload = { };
	struct ntfs_log *log;
	bool packed;
	u64 started;
	u64 lsn;
	int err;

	if (!handle || !operation || !handle->log)
		return -EINVAL;
	log = handle->log;
	if (!handle->active || handle->committed ||
	    handle->aborted || current != handle->owner)
		return -EPERM;
	packed = handle->packed != NULL;
	if (packed && wait_durable)
		return -EINVAL;
	if (operation->target_attr &&
	    (operation->target_attr < sizeof(struct ntfs_log_restart_table) ||
	     (operation->target_attr - sizeof(struct ntfs_log_restart_table)) %
			sizeof(struct ntfs_open_attr_entry_disk)))
		return -EINVAL;

	started = ntfs_log_task_cpu_time();
	err = ntfs_log_build_operation_payload(operation, &payload);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RECORD_BUILD_CPU_NS,
			ntfs_log_task_cpu_time() - started);
	if (err)
		return err;
	aggregate_record = ntfs_log_aggregate_alloc(operation, payload.len,
			log->layout.record_header_len,
			log->layout.page_size - log->layout.data_off);
	if (save_undo && ntfs_log_operation_has_undo(operation->undo_op)) {
		undo_entry = ntfs_log_save_undo(operation, undo_next_lsn);
		if (IS_ERR(undo_entry)) {
			err = PTR_ERR(undo_entry);
			undo_entry = NULL;
			goto out_payload;
		}
	}

	if (packed)
		lockdep_assert_held(&log->append_lock);
	else
		mutex_lock(&log->append_lock);
	if (!log->running || log->aborted) {
		err = -EROFS;
		goto out_unlock;
	}
	started = ntfs_log_task_cpu_time();
	if (journal_mft_fold && !packed && save_undo && undo_entry &&
	    ntfs_log_aggregate_fold_mft_create(log, handle, operation,
		    payload.len, &lsn)) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_LOOKUP_CPU_NS,
				ntfs_log_task_cpu_time() - started);
		mutex_unlock(&log->append_lock);
		if (lsn_out)
			*lsn_out = lsn;
		goto out_entry;
	}
	if (!packed && save_undo && undo_entry &&
	    ntfs_log_try_coalesce(log, handle, operation, payload.len, &lsn)) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_LOOKUP_CPU_NS,
				ntfs_log_task_cpu_time() - started);
		mutex_unlock(&log->append_lock);
		if (lsn_out)
			*lsn_out = lsn;
		goto out_entry;
	}
	ntfs_log_recording_account(NTFS_LOG_RECORDING_AGGREGATE_LOOKUP_CPU_NS,
			ntfs_log_task_cpu_time() - started);
	started = ntfs_log_task_cpu_time();
	err = ntfs_log_append_record(log, handle, 0,
			le32_to_cpu(LFS_CLIENT_RECORD), undo_next_lsn,
			payload.data, payload.len,
			save_undo, &lsn);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RECORD_APPEND_CPU_NS,
			ntfs_log_task_cpu_time() - started);
	if (err)
		goto out_unlock;
	err = ntfs_log_track_dirty_page(log, operation, lsn);
	if (err) {
		ntfs_log_abort_writer(log, err);
		goto out_unlock;
	}
	if (operation->redo_op == DeleteDirtyClusters)
		ntfs_log_revoke_dirty_clusters(log, operation);
	if (operation->target_attr) {
		struct ntfs_log_open_attr *attr;

		attr = ntfs_log_open_attr_by_slot(log, operation->target_attr);
		if (attr)
			attr->last_lsn = lsn;
	}
	/* OOM/overflow in optional tracking must leave no stale ordering tail. */
	if (ntfs_log_aggregate_trackable(operation) && !aggregate_record) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_AGGREGATE_FALLBACK, 1);
		ntfs_log_aggregate_reset(log);
	}
	ntfs_log_recording_account_operation(operation->redo_op, payload.len);
	if (!handle->first_lsn)
		handle->first_lsn = lsn;
	handle->prev_lsn = lsn;
	if (operation->undo_op == CompensationLogRecord)
		handle->undo_next_lsn = undo_next_lsn;
	else if (ntfs_log_operation_has_undo(operation->undo_op))
		handle->undo_next_lsn = lsn;
	if (undo_entry) {
		undo_entry->record_lsn = lsn;
		undo_entry->packed_group = packed ? handle->packed->group : 0;
		undo_entry->packed_page_off = packed ?
				handle->packed->page_off : 0;
		list_add_tail(&undo_entry->list, &handle->undo_entries);
		undo_entry = NULL;
	}
	started = ntfs_log_task_cpu_time();
	ntfs_log_aggregate_add(log, handle, aggregate_record, lsn);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_AGGREGATE_LOOKUP_CPU_NS,
			ntfs_log_task_cpu_time() - started);
	aggregate_record = NULL;
	/* A checkpoint may run before this caller returns from its flush. */
	if (operation->redo_op == CommitTransaction) {
		int index = ntfs_log_transaction_id_index(handle->transaction_id);

		if (WARN_ON_ONCE(index < 0)) {
			err = -EINVAL;
			ntfs_log_abort_writer(log, err);
			goto out_unlock;
		}
		set_bit(index, log->batch_committed_transaction_ids);
		if (handle->queue_deferred_free)
			ntfs_log_defer_handle_frees(handle, index);
		handle->commit_recorded = true;
		ntfs_log_aggregate_commit_handle(handle);
	} else if (operation->redo_op == ForgetTransaction) {
		handle->forget_recorded = true;
		if (handle->commit_recorded) {
			int index = ntfs_log_transaction_id_index(handle->transaction_id);

			if (WARN_ON_ONCE(index < 0)) {
				err = -EINVAL;
				ntfs_log_abort_writer(log, err);
				goto out_unlock;
			}
			/* The slot is reusable once this Forget is durable. */
			set_bit(index, log->retired_transaction_ids);
			set_bit(index, log->batch_forgotten_transaction_ids);
		}
	}
	if (!packed)
		mutex_unlock(&log->append_lock);
	if (wait_durable) {
		err = ntfs_log_flush_group(log, lsn, true, NULL);
		if (err)
			goto out_entry;
	}

	if (lsn_out)
		*lsn_out = lsn;
	goto out_entry;
out_unlock:
	if (!packed)
		mutex_unlock(&log->append_lock);
out_entry:
	kfree(aggregate_record);
	kfree(undo_entry);
out_payload:
	ntfs_log_free_payload(&payload);
	return err;
}

int ntfs_log_write_operation(struct ntfs_log_handle *handle,
		const struct ntfs_log_operation_desc *operation, u64 *lsn_out)
{
	return __ntfs_log_write_operation(handle, operation,
			handle ? handle->undo_next_lsn : 0, true, false, lsn_out);
}

int ntfs_log_revoke_clusters(struct ntfs_log_handle *handle, s64 lcn,
		s64 count)
{
	struct ntfs_lcn_range range;
	struct ntfs_log_operation_desc operation = { };

	if (!handle || !handle->log || lcn < 0 || count <= 0 ||
	    count > handle->log->vol->nr_clusters ||
	    lcn > handle->log->vol->nr_clusters - count)
		return -EINVAL;
	range.lcn = cpu_to_le64(lcn);
	range.len = cpu_to_le64(count);
	operation.redo_op = DeleteDirtyClusters;
	operation.undo_op = Noop;
	operation.redo_data = &range;
	operation.redo_len = sizeof(range);
	return ntfs_log_write_operation(handle, &operation, NULL);
}

static int ntfs_log_register_home_undo_with_callbacks(
		struct ntfs_log_handle *handle, int (*restore)(void *data),
		int (*commit)(void *data), int (*abort)(void *data),
		int (*revoke)(struct ntfs_log_handle *handle, void *data),
		void (*release)(void *data), void *data,
		enum ntfs_log_deferred_kind kind, u64 units, size_t bytes)
{
	struct ntfs_log_home_undo *entry;
	struct ntfs_log_deferred_queue *queue;
	struct ntfs_log *log;

	if (!handle || !handle->log || !restore || !release || !data)
		return -EINVAL;
	if (kind < NTFS_LOG_DEFERRED_KINDS &&
	    (!commit || !units || !bytes ||
	     check_add_overflow(bytes, sizeof(*entry), &bytes)))
		return -EINVAL;
	entry = kmalloc_obj(*entry, GFP_NOFS);
	if (!entry)
		return -ENOMEM;
	*entry = (struct ntfs_log_home_undo) {
		.restore = restore,
		.commit = commit,
		.abort = abort,
		.revoke = revoke,
		.release = release,
		.data = data,
	};
	INIT_LIST_HEAD(&entry->list);
	INIT_LIST_HEAD(&entry->revoke_list);

	/* Registration and teardown must serialize ownership of this list. */
	log = handle->log;
	mutex_lock(&log->append_lock);
	if (!handle->active || handle->committed ||
	    handle->aborted || current != handle->owner) {
		mutex_unlock(&log->append_lock);
		kfree(entry);
		return -EPERM;
	}
	if (kind < NTFS_LOG_DEFERRED_KINDS) {
		queue = &log->deferred[kind];
		if (log->async_commit && !handle->independent &&
		    !handle->force_durable_commit &&
		    !(log->vol->sb->s_flags & (SB_SYNCHRONOUS | SB_DIRSYNC)) &&
		    queue->reserved < NTFS_LOG_DEFERRED_MAX_ENTRIES &&
		    bytes <= NTFS_LOG_DEFERRED_MAX_BYTES - queue->bytes &&
		    units <= U64_MAX - queue->units) {
			entry->deferred = true;
			entry->deferred_kind = kind;
			entry->deferred_units = units;
			entry->deferred_bytes = bytes;
			queue->reserved++;
			queue->units += units;
			queue->bytes += bytes;
			handle->has_deferred_free = true;
		} else {
			handle->force_durable_commit = true;
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_DEFERRED_FALLBACK, 1);
		}
	} else if (commit) {
		handle->force_durable_commit = true;
	}
	list_add_tail(&entry->list, &handle->home_undo_entries);
	if (revoke)
		list_add_tail(&entry->revoke_list, &handle->revoke_entries);
	mutex_unlock(&log->append_lock);
	return 0;
}

int ntfs_log_register_home_undo_with_commit(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*commit)(void *data),
		void (*release)(void *data), void *data)
{
	return ntfs_log_register_home_undo_with_callbacks(handle, restore,
			commit, NULL, NULL, release, data,
			NTFS_LOG_DEFERRED_KINDS, 0, 0);
}

int ntfs_log_register_deferred_free(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*commit)(void *data),
		int (*revoke)(struct ntfs_log_handle *handle, void *data),
		void (*release)(void *data), void *data,
		enum ntfs_log_deferred_kind kind, u64 units, size_t bytes)
{
	if (kind >= NTFS_LOG_DEFERRED_KINDS)
		return -EINVAL;
	return ntfs_log_register_home_undo_with_callbacks(handle, restore,
			commit, NULL, revoke, release, data, kind, units, bytes);
}

int ntfs_log_register_home_undo_with_abort(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*abort)(void *data),
		void (*release)(void *data), void *data)
{
	return ntfs_log_register_home_undo_with_callbacks(handle, restore,
			NULL, abort, NULL, release, data,
			NTFS_LOG_DEFERRED_KINDS, 0, 0);
}

int ntfs_log_register_home_undo(struct ntfs_log_handle *handle,
		int (*restore)(void *data), void (*release)(void *data),
		void *data)
{
	return ntfs_log_register_home_undo_with_callbacks(handle, restore,
			NULL, NULL, NULL, release, data,
			NTFS_LOG_DEFERRED_KINDS, 0, 0);
}

int ntfs_log_register_home_undo_buffer(struct ntfs_log_handle *handle,
		int (*restore)(void *data), void (*release)(void *data),
		const void *data, size_t bytes)
{
	struct ntfs_log_home_undo *entry;
	int err = 0;

	if (!handle || !handle->log || !restore || !release || !data || !bytes)
		return -EINVAL;
	mutex_lock(&handle->log->append_lock);
	if (!handle->active || handle->committed || handle->aborted ||
	    current != handle->owner) {
		err = -EPERM;
		goto out;
	}
	if (bytes > sizeof(handle->home_undo_buffer) ||
	    handle->home_undo_buffer_used) {
		err = -EOPNOTSUPP;
		goto out;
	}
	entry = &handle->buffered_home_undo;
	memcpy(handle->home_undo_buffer, data, bytes);
	*entry = (struct ntfs_log_home_undo) {
		.restore = restore,
		.release = release,
		.data = handle->home_undo_buffer,
		.embedded = true,
	};
	INIT_LIST_HEAD(&entry->list);
	INIT_LIST_HEAD(&entry->revoke_list);
	list_add_tail(&entry->list, &handle->home_undo_entries);
	handle->home_undo_buffer_used = true;
out:
	mutex_unlock(&handle->log->append_lock);
	return err;
}
