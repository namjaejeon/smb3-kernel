// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS restart tables, checkpoints and log space reclamation. */

#include <linux/blkdev.h>
#include <linux/ktime.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/wait_bit.h>
#include <linux/writeback.h>

#include "../ntfs.h"
#include "writer.h"

/* append_lock must be held. */
static bool ntfs_log_has_deferred_free(const struct ntfs_log *log)
{
	unsigned int kind;

	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++)
		if (log->deferred[kind].reserved)
			return true;
	return false;
}

/* append_lock must be held. */
struct ntfs_log_open_attr *ntfs_log_open_attr_by_slot(
		struct ntfs_log *log, u16 slot)
{
	u32 index;

	if (slot < sizeof(struct ntfs_log_restart_table) ||
	    (slot - sizeof(struct ntfs_log_restart_table)) %
	    sizeof(struct ntfs_open_attr_entry_disk))
		return NULL;
	index = ntfs_log_open_attr_index(slot);
	if (index >= NTFS_LOG_OPEN_ATTR_SLOTS)
		return NULL;
	return log->open_attr_slots[index];
}

static void ntfs_log_update_open_attr_end(struct ntfs_log *log)
{
	unsigned long last = find_last_bit(log->open_attr_slot_map,
			NTFS_LOG_OPEN_ATTR_SLOTS);

	log->next_open_attr_slot = last < NTFS_LOG_OPEN_ATTR_SLOTS ?
		ntfs_log_open_attr_slot(last + 1) :
		sizeof(struct ntfs_log_restart_table);
}

void ntfs_log_clear_open_attrs(struct ntfs_log *log)
{
	struct ntfs_log_open_attr *entry;
	struct ntfs_log_open_attr *next;

	list_for_each_entry_safe(entry, next, &log->open_attrs, list) {
		list_del(&entry->list);
		hash_del(&entry->hash_node);
		kfree(entry);
	}
	memset(log->open_attr_slots, 0, sizeof(log->open_attr_slots));
	bitmap_zero(log->open_attr_slot_map, NTFS_LOG_OPEN_ATTR_SLOTS);
	log->open_attr_count = 0;
	log->next_open_attr_slot = sizeof(struct ntfs_log_restart_table);
}

/*
 * Release slots omitted from a durable checkpoint, or keep them when that
 * checkpoint failed.  Exclusive transaction_lock and append_lock must be held.
 */
static void ntfs_log_finish_open_attr_release(struct ntfs_log *log,
		bool release)
{
	struct ntfs_log_open_attr *entry;
	struct ntfs_log_open_attr *next;
	u32 released = 0;

	list_for_each_entry_safe(entry, next, &log->open_attrs, list) {
		u32 index;

		if (!entry->releasing)
			continue;
		entry->releasing = false;
		if (!release)
			continue;
		index = ntfs_log_open_attr_index(entry->slot);
		list_del(&entry->list);
		hash_del(&entry->hash_node);
		log->open_attr_slots[index] = NULL;
		clear_bit(index, log->open_attr_slot_map);
		log->open_attr_count--;
		kfree(entry);
		released++;
	}
	if (released) {
		ntfs_log_update_open_attr_end(log);
		ntfs_log_recording_account(NTFS_LOG_RECORDING_OPEN_ATTR_RELEASES,
				released);
	}
}

void ntfs_log_clear_dirty_pages(struct ntfs_log *log)
{
	struct ntfs_log_dirty_page *entry;
	struct ntfs_log_dirty_page *next;

	list_for_each_entry_safe(entry, next, &log->dirty_pages, list) {
		list_del(&entry->list);
		hash_del(&entry->hash_node);
		kfree(entry);
	}
}

static inline u64 ntfs_log_dirty_page_key(u32 target_attr, u64 vcn)
{
	return (vcn << 16) ^ target_attr;
}

/* append_lock must be held. */
int ntfs_log_track_dirty_page(struct ntfs_log *log,
		const struct ntfs_log_operation_desc *operation, u64 lsn)
{
	struct ntfs_log_dirty_page *entry;
	u64 transfer_len;
	size_t size;
	u64 key;

	if (!operation->lcns_follow)
		return 0;
	key = ntfs_log_dirty_page_key(operation->target_attr,
			operation->target_vcn);
	hash_for_each_possible(log->dirty_page_hash, entry, hash_node, key) {
		if (entry->target_attr != operation->target_attr ||
		    entry->vcn != operation->target_vcn ||
		    entry->lcns_follow != operation->lcns_follow)
			continue;
		memcpy(entry->page_lcns, operation->page_lcns,
				operation->lcns_follow * sizeof(*entry->page_lcns));
		entry->latest_lsn = lsn;
		if (entry->mark_gen != log->dpt_mark_gen) {
			entry->mark_gen = log->dpt_mark_gen;
			entry->post_lsn = lsn;
		}
		return 0;
	}

	transfer_len = (u64)operation->lcns_follow <<
			log->vol->cluster_size_bits;
	if (transfer_len > U32_MAX ||
	    check_mul_overflow((size_t)operation->lcns_follow, sizeof(u64),
		    &size) || check_add_overflow(sizeof(*entry), size, &size))
		return -EOVERFLOW;
	entry = kzalloc(size, GFP_NOFS);
	if (!entry)
		return -ENOMEM;
	entry->target_attr = operation->target_attr;
	entry->transfer_len = transfer_len;
	entry->lcns_follow = operation->lcns_follow;
	entry->vcn = operation->target_vcn;
	entry->oldest_lsn = lsn;
	entry->latest_lsn = lsn;
	entry->post_lsn = lsn;
	entry->mark_gen = log->dpt_mark_gen;
	memcpy(entry->page_lcns, operation->page_lcns,
			operation->lcns_follow * sizeof(*entry->page_lcns));
	INIT_LIST_HEAD(&entry->list);
	list_add_tail(&entry->list, &log->dirty_pages);
	hash_add(log->dirty_page_hash, &entry->hash_node, key);
	log->dirty_page_max_lcns = max(log->dirty_page_max_lcns,
			entry->lcns_follow);
	return 0;
}

/* append_lock must be held. A freed LCN must not remain in a checkpoint DPT. */
void ntfs_log_revoke_dirty_clusters(struct ntfs_log *log,
		const struct ntfs_log_operation_desc *operation)
{
	const struct ntfs_lcn_range *ranges = operation->redo_data;
	struct ntfs_log_dirty_page *entry, *next;
	u32 nr_ranges = operation->redo_len / sizeof(*ranges);
	u32 i;

	list_for_each_entry_safe(entry, next, &log->dirty_pages, list) {
		bool live = false;
		u32 j;

		for (j = 0; j < entry->lcns_follow; j++) {
			u64 lcn = entry->page_lcns[j];

			for (i = 0; lcn && i < nr_ranges; i++) {
				u64 first = le64_to_cpu(ranges[i].lcn);
				u64 len = le64_to_cpu(ranges[i].len);

				if (lcn >= first && lcn - first < len)
					lcn = 0;
			}
			entry->page_lcns[j] = lcn;
			live |= !!lcn;
		}
		if (live)
			continue;
		list_del(&entry->list);
		hash_del(&entry->hash_node);
		kfree(entry);
	}
}

struct ntfs_log_checkpoint_dumps {
	struct ntfs_log_payload open_attrs;
	struct ntfs_log_payload attr_names;
	struct ntfs_log_payload transactions;
	struct ntfs_log_payload dirty_pages;
	u64 open_attrs_lsn;
	u64 attr_names_lsn;
	u64 transactions_lsn;
	u64 dirty_pages_lsn;
	u64 checkpoint_start;
	u64 oldest_lsn;
	u32 open_attr_entries;
	u32 dirty_page_entries;
	u32 transaction_entries;
};

static void ntfs_log_free_checkpoint_dumps(
		struct ntfs_log_checkpoint_dumps *dumps)
{
	ntfs_log_free_payload(&dumps->open_attrs);
	ntfs_log_free_payload(&dumps->attr_names);
	ntfs_log_free_payload(&dumps->transactions);
	ntfs_log_free_payload(&dumps->dirty_pages);
}

/*
 * A full home checkpoint can start after every older record.  Otherwise the
 * dirty-page and transaction dumps already hold the oldest LSN that redo or
 * undo still needs, so committed and forgotten transactions do not pin the
 * restart point.  append_lock must be held.
 */
static void ntfs_log_set_checkpoint_start(struct ntfs_log *log,
		struct ntfs_log_checkpoint_dumps *dumps, bool home_clean)
{
	if (home_clean)
		dumps->checkpoint_start = log->head_lsn;
}

/*
 * Slots being released by this checkpoint become holes on the table's free
 * list.  Exclusive transaction_lock and append_lock must be held.
 */
static int ntfs_log_build_open_attr_dumps(struct ntfs_log *log,
		struct ntfs_log_checkpoint_dumps *dumps)
{
	const u32 first = sizeof(struct ntfs_log_restart_table);
	const u32 stride = sizeof(struct ntfs_open_attr_entry_disk);
	struct ntfs_log_restart_table *table;
	struct ntfs_log_open_attr *entry;
	u32 names_len = 0;
	u32 table_len;
	u32 names_off = 0;
	u32 max_slot = 0;
	u32 prev_free = 0;
	u32 slot;
	u16 total = 0;
	u16 used;
	void *names = NULL;
	void *data;

	list_for_each_entry(entry, &log->open_attrs, list) {
		u32 entry_len;

		if (entry->releasing)
			continue;
		if (total == U16_MAX)
			return -E2BIG;
		if (entry->slot < first || (entry->slot - first) % stride ||
		    entry->slot >= log->next_open_attr_slot ||
		    ntfs_log_open_attr_by_slot(log, entry->slot) != entry)
			return -EUCLEAN;
		max_slot = max_t(u32, max_slot, entry->slot);
		if (entry->name_len &&
		    check_add_overflow((u32)sizeof(struct ntfs_attr_name_entry),
			    (u32)(entry->name_len + 1) * sizeof(__le16),
			    &entry_len))
			return -EOVERFLOW;
		if (entry->name_len &&
		    check_add_overflow(names_len, entry_len, &names_len))
			return -EOVERFLOW;
		total++;
	}
	if (!total)
		return 0;

	used = (max_slot - first) / stride + 1;
	table_len = first + (u32)used * stride;
	if (table_len > U16_MAX)
		return -E2BIG;
	data = kvzalloc(table_len, GFP_NOFS);
	if (!data)
		return -ENOMEM;
	if (names_len) {
		names = kvzalloc(names_len, GFP_NOFS);
		if (!names) {
			kvfree(data);
			return -ENOMEM;
		}
	}

	table = data;
	table->size = cpu_to_le16(stride);
	table->used = cpu_to_le16(used);
	table->total = cpu_to_le16(total);
	table->free_goal = cpu_to_le32(first);
	list_for_each_entry(entry, &log->open_attrs, list) {
		struct ntfs_open_attr_entry_disk *disk;

		if (entry->releasing)
			continue;
		disk = (void *)((u8 *)data + entry->slot);
		disk->next = RESTART_ENTRY_ALLOCATED_LE;
		disk->bytes_per_index = cpu_to_le32(entry->bytes_per_index);
		disk->type = cpu_to_le32(entry->type);
		disk->is_dirty_pages = entry->is_dirty_pages;
		disk->is_attr_name = !!entry->name_len;
		disk->name_len = entry->name_len;
		disk->mref = cpu_to_le64(entry->mref);
		disk->open_record_lsn = cpu_to_le64(entry->open_record_lsn);

		if (entry->name_len) {
			struct ntfs_attr_name_entry *name_entry;
			u16 name_bytes = entry->name_len * sizeof(__le16);

			name_entry = (void *)((u8 *)names + names_off);
			name_entry->off = cpu_to_le16(entry->slot);
			name_entry->name_bytes = cpu_to_le16(name_bytes);
			memcpy(name_entry->name, entry->name, name_bytes);
			names_off += sizeof(*name_entry) + name_bytes +
					sizeof(__le16);
		}
	}
	if (names_off != names_len) {
		kvfree(names);
		kvfree(data);
		return -EUCLEAN;
	}
	for (slot = first; slot <= max_slot; slot += stride) {
		__le32 *next = (void *)((u8 *)data + slot);

		if (*next == RESTART_ENTRY_ALLOCATED_LE)
			continue;
		if (!table->first_free)
			table->first_free = cpu_to_le32(slot);
		if (prev_free)
			*(__le32 *)((u8 *)data + prev_free) = cpu_to_le32(slot);
		prev_free = slot;
	}
	if (prev_free)
		table->last_free = cpu_to_le32(prev_free);

	dumps->open_attrs.data = data;
	dumps->open_attrs.len = table_len;
	dumps->attr_names.data = names;
	dumps->attr_names.len = names_len;
	dumps->open_attr_entries = total;
	return 0;
}

/* append_lock must be held. */
static int ntfs_log_build_transaction_dump(struct ntfs_log *log,
		struct ntfs_log_checkpoint_dumps *dumps)
{
	struct ntfs_log_restart_table *table;
	struct ntfs_log_handle *handle;
	struct ntfs_transaction_entry *disk;
	struct ntfs_log_undo_entry *undo;
	u32 first = sizeof(*table);
	u32 stride = sizeof(*disk);
	u32 max_slot = 0;
	u32 table_len;
	u32 prev_free = 0;
	u32 slot;
	u16 total = 0;
	u16 used;
	void *data;

	list_for_each_entry(handle, &log->active_handles, active_list) {
		if (handle->forget_recorded)
			continue;
		if (total == U16_MAX)
			return -E2BIG;
		if (handle->transaction_id < first ||
		    (handle->transaction_id - first) % stride)
			return -EUCLEAN;
		max_slot = max(max_slot, handle->transaction_id);
		total++;
		if (handle->first_lsn && (!dumps->checkpoint_start ||
		    ntfs_log_lsn_before_eq(&log->layout, handle->first_lsn,
			    dumps->checkpoint_start)))
			dumps->checkpoint_start = handle->first_lsn;
	}
	if (!total)
		return 0;

	used = (max_slot - first) / stride + 1;
	table_len = first + (u32)used * stride;
	if (table_len > U16_MAX)
		return -E2BIG;
	data = kvzalloc(table_len, GFP_NOFS);
	if (!data)
		return -ENOMEM;
	table = data;
	table->size = cpu_to_le16(stride);
	table->used = cpu_to_le16(used);
	table->total = cpu_to_le16(total);
	table->free_goal = cpu_to_le32(first);

	list_for_each_entry(handle, &log->active_handles, active_list) {
		u32 undo_len = 0;
		u32 undo_records = 0;

		if (handle->forget_recorded)
			continue;
		disk = (void *)((u8 *)data + handle->transaction_id);
		disk->next = RESTART_ENTRY_ALLOCATED_LE;
		disk->transact_state = handle->commit_recorded ?
				TransactionCommitted : TransactionActive;
		disk->first_lsn = cpu_to_le64(handle->first_lsn);
		disk->prev_lsn = cpu_to_le64(handle->prev_lsn);
		disk->undo_next_lsn = cpu_to_le64(handle->undo_next_lsn);
		list_for_each_entry(undo, &handle->undo_entries, list) {
			if (check_add_overflow(undo_len,
				    (u32)undo->operation.undo_len, &undo_len)) {
				kvfree(data);
				return -EOVERFLOW;
			}
			undo_records++;
		}
		disk->undo_records = cpu_to_le32(undo_records);
		disk->undo_len = cpu_to_le32(undo_len);
	}

	for (slot = first; slot <= max_slot; slot += stride) {
		__le32 *next = (void *)((u8 *)data + slot);

		if (*next == RESTART_ENTRY_ALLOCATED_LE)
			continue;
		if (!table->first_free)
			table->first_free = cpu_to_le32(slot);
		if (prev_free)
			*(__le32 *)((u8 *)data + prev_free) = cpu_to_le32(slot);
		prev_free = slot;
	}
	if (prev_free)
		table->last_free = cpu_to_le32(prev_free);

	dumps->transactions.data = data;
	dumps->transactions.len = table_len;
	dumps->transaction_entries = total;
	return 0;
}

/* append_lock must be held. */
static int ntfs_log_build_dirty_page_dump(struct ntfs_log *log,
		struct ntfs_log_checkpoint_dumps *dumps)
{
	struct ntfs_log_dirty_page *entry;
	struct ntfs_log_restart_table *table;
	struct ntfs_dirty_page_entry *disk;
	u32 max_lcns = 0;
	u32 table_len;
	u32 stride;
	u16 total = 0;
	void *data;

	list_for_each_entry(entry, &log->dirty_pages, list) {
		if (total == U16_MAX)
			return -E2BIG;
		max_lcns = max_t(u32, max_lcns, entry->lcns_follow);
		total++;
		if (!dumps->checkpoint_start ||
		    ntfs_log_lsn_before_eq(&log->layout, entry->oldest_lsn,
			    dumps->checkpoint_start))
			dumps->checkpoint_start = entry->oldest_lsn;
	}
	if (!total)
		return 0;
	if (check_mul_overflow(max_lcns, (u32)sizeof(__le64), &stride) ||
	    check_add_overflow(stride, (u32)sizeof(*disk), &stride))
		return -EOVERFLOW;
	stride = ALIGN(stride, 8);
	if (stride > U16_MAX ||
	    check_mul_overflow((u32)total, stride, &table_len) ||
	    check_add_overflow(table_len, (u32)sizeof(*table), &table_len))
		return -EOVERFLOW;
	data = kvzalloc(table_len, GFP_NOFS);
	if (!data)
		return -ENOMEM;
	table = data;
	table->size = cpu_to_le16(stride);
	table->used = cpu_to_le16(total);
	table->total = cpu_to_le16(total);
	table->free_goal = cpu_to_le32(sizeof(*table));
	disk = (void *)((u8 *)data + sizeof(*table));
	list_for_each_entry(entry, &log->dirty_pages, list) {
		u16 index;

		disk->next = RESTART_ENTRY_ALLOCATED_LE;
		disk->target_attr = cpu_to_le32(entry->target_attr);
		disk->transfer_len = cpu_to_le32(entry->transfer_len);
		disk->lcns_follow = cpu_to_le32(entry->lcns_follow);
		disk->vcn = cpu_to_le64(entry->vcn);
		disk->oldest_lsn = cpu_to_le64(entry->oldest_lsn);
		for (index = 0; index < entry->lcns_follow; index++)
			disk->page_lcns[index] =
					cpu_to_le64(entry->page_lcns[index]);
		disk = (void *)((u8 *)disk + stride);
	}
	dumps->dirty_pages.data = data;
	dumps->dirty_pages.len = table_len;
	dumps->dirty_page_entries = total;
	return 0;
}

static int ntfs_log_build_checkpoint_dump_payload(u16 operation,
		const struct ntfs_log_payload *dump,
		struct ntfs_log_payload *payload)
{
	struct ntfs_log_rec_hdr *lrh;
	u32 header_len = struct_size(lrh, page_lcns, 1);
	u32 payload_len;
	void *data;

	if (!dump || !dump->data || !dump->len || !payload)
		return -EINVAL;
	if (check_add_overflow(header_len, dump->len, &payload_len) ||
	    check_add_overflow(payload_len, 7U, &payload_len))
		return -EOVERFLOW;
	/* Include padding in the carrier length, not the checkpoint dump size. */
	payload_len &= ~7U;
	data = kvzalloc(payload_len, GFP_NOFS);
	if (!data)
		return -ENOMEM;

	lrh = data;
	lrh->redo_op = cpu_to_le16(operation);
	lrh->undo_op = cpu_to_le16(Noop);
	lrh->redo_off = cpu_to_le16(header_len);
	lrh->redo_len = cpu_to_le16(min_t(u32, dump->len, U16_MAX));
	lrh->undo_off = cpu_to_le16(header_len);
	memcpy((u8 *)data + header_len, dump->data, dump->len);
	payload->data = data;
	payload->len = payload_len;
	return 0;
}

/* append_lock must be held. */
static int ntfs_log_append_checkpoint_dump(struct ntfs_log *log, u16 operation,
		const struct ntfs_log_payload *dump, u64 *lsn)
{
	struct ntfs_log_payload payload = { };
	int err;

	if (!dump->len)
		return 0;
	err = ntfs_log_build_checkpoint_dump_payload(operation, dump, &payload);
	if (err)
		return err;
	err = ntfs_log_append_record(log, NULL,
			sizeof(struct ntfs_log_restart_table),
			le32_to_cpu(LFS_CLIENT_RECORD), 0, payload.data,
			payload.len, false, lsn);
	ntfs_log_free_payload(&payload);
	return err;
}

/* append_lock must be held and all dump buffers must be immutable. */
static int ntfs_log_append_checkpoint_records(struct ntfs_log *log,
		struct ntfs_log_checkpoint_dumps *dumps, u64 *checkpoint_lsn,
		u64 *oldest_lsn)
{
	struct ntfs_log_checkpoint_vista checkpoint = { };
	struct ntfs_log_checkpoint *base = &checkpoint.checkpoint;
	u64 checkpoint_start;
	int err;

	/*
	 * A zero checkpoint start tells native NTFS that there is no log tail
	 * to scan.  Keep the previous restart point when the checkpoint tables
	 * have no older transaction or dirty-page LSN to anchor recovery.
	 */
	checkpoint_start = dumps->checkpoint_start ? dumps->checkpoint_start :
		(log->checkpoint_lsn ? log->checkpoint_lsn : log->head_lsn);
	ntfs_log_build_empty_checkpoint(base);
	log->last_checkpoint_dump_lsn = 0;
	err = ntfs_log_append_checkpoint_dump(log, OpenAttributeTableDump,
			&dumps->open_attrs, &dumps->open_attrs_lsn);
	if (err)
		return err;
	err = ntfs_log_append_checkpoint_dump(log, AttributeNamesDump,
			&dumps->attr_names, &dumps->attr_names_lsn);
	if (err)
		return err;
	err = ntfs_log_append_checkpoint_dump(log, DirtyPageTableDump,
			&dumps->dirty_pages, &dumps->dirty_pages_lsn);
	if (err)
		return err;
	err = ntfs_log_append_checkpoint_dump(log, TransactionTableDump,
			&dumps->transactions, &dumps->transactions_lsn);
	if (err)
		return err;

	base->open_attr_table_lsn = cpu_to_le64(dumps->open_attrs_lsn);
	base->attr_names_lsn = cpu_to_le64(dumps->attr_names_lsn);
	base->dirty_pages_table_lsn =
			cpu_to_le64(dumps->dirty_pages_lsn);
	base->transact_table_lsn = cpu_to_le64(dumps->transactions_lsn);
	base->open_attr_len = cpu_to_le32(dumps->open_attrs.len);
	base->attr_names_len = cpu_to_le32(dumps->attr_names.len);
	base->dirty_pages_len = cpu_to_le32(dumps->dirty_pages.len);
	base->transact_table_len = cpu_to_le32(dumps->transactions.len);
	base->check_point_start = cpu_to_le64(checkpoint_start);
	dumps->oldest_lsn = dumps->open_attrs_lsn ? dumps->open_attrs_lsn :
			dumps->attr_names_lsn;
	if (!dumps->oldest_lsn)
		dumps->oldest_lsn = dumps->dirty_pages_lsn;
	if (!dumps->oldest_lsn)
		dumps->oldest_lsn = dumps->transactions_lsn;
	if (checkpoint_start && (!dumps->oldest_lsn ||
	    ntfs_log_lsn_before_eq(&log->layout, checkpoint_start,
		    dumps->oldest_lsn)))
		dumps->oldest_lsn = checkpoint_start;
	checkpoint.previous_restart_lsn = cpu_to_le64(log->checkpoint_lsn);
	checkpoint.bytes_per_cluster = cpu_to_le32(log->vol->cluster_size);
	checkpoint.oldest_lsn = cpu_to_le64(dumps->oldest_lsn);
	err = ntfs_log_append_record(log, NULL, 0,
			le32_to_cpu(LFS_CLIENT_RESTART), 0,
			&checkpoint, sizeof(checkpoint), false, checkpoint_lsn);
	if (err)
		return err;
	*oldest_lsn = dumps->oldest_lsn ? dumps->oldest_lsn :
			*checkpoint_lsn;
	log->pending_checkpoint_lsn = *checkpoint_lsn;
	log->pending_oldest_lsn = *oldest_lsn;
	log->pending_clean = false;
	return 0;
}

static int ntfs_log_checkpoint_space(struct ntfs_log *log,
		const struct ntfs_log_checkpoint_dumps *dumps)
{
	const struct ntfs_log_payload *payloads[] = {
		&dumps->open_attrs, &dumps->attr_names,
		&dumps->dirty_pages, &dumps->transactions,
	};
	u32 page_capacity = log->layout.page_size - log->layout.data_off;
	u32 operation_header = sizeof(struct ntfs_log_rec_hdr) + sizeof(__le64);
	u32 required_pages;
	u32 credits = 0;
	u64 ignored_lsn;
	u64 ignored_next;
	u32 index;

	for (index = 0; index < ARRAY_SIZE(payloads); index++) {
		u32 record_bytes;

		if (!payloads[index]->len)
			continue;
		if (check_add_overflow(operation_header,
			    payloads[index]->len, &record_bytes) ||
		    check_add_overflow(record_bytes, 7U, &record_bytes))
			return -EOVERFLOW;
		record_bytes &= ~7U;
		if (check_add_overflow(record_bytes,
			    (u32)log->layout.record_header_len, &record_bytes) ||
		    check_add_overflow(credits,
			    DIV_ROUND_UP(record_bytes, page_capacity), &credits))
			return -EOVERFLOW;
	}
	if (check_add_overflow((u32)log->layout.record_header_len,
		    (u32)sizeof(struct ntfs_log_checkpoint_vista), &operation_header) ||
	    check_add_overflow(credits,
		    DIV_ROUND_UP(operation_header, page_capacity), &credits) ||
	    check_add_overflow(log->reserved_pages, credits, &required_pages))
		return -EOVERFLOW;
	return ntfs_log_reserve_pages(log, required_pages, &ignored_lsn,
			&ignored_next);
}

/* Wider deferred ranges pin the whole stream rather than scan its pages. */
#define NTFS_LOG_PIN_RANGE_VCNS	1024

/*
 * Start a dirty-page watermark at the WAL tail that the following writeback
 * pass installs at home.  The exclusive transaction_lock keeps transactions
 * from straddling it.  append_lock must be held.
 */
static void ntfs_log_mark_dirty_pages(struct ntfs_log *log)
{
	log->dpt_mark_gen++;
	log->dpt_marking = true;
	log->dpt_mark_failed = false;
	log->deferred_drained = false;
	log->deferred_mark_seq = log->deferred_seq;
	log->dpt_mark_unranged =
		atomic_read(&log->vol->journal_unranged_defers);
}

/*
 * A deferred free logged before the mark changes its bitmap page only when
 * applied after commit.  Apply those before the writeback pass.  An entry
 * the worker picks up later invalidates the mark.
 */
static void ntfs_log_drain_marked_frees(struct ntfs_log *log)
{
	unsigned int kind;

	mutex_lock(&log->append_lock);
	log->deferred_drained = true;
	mutex_unlock(&log->append_lock);
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++)
		flush_work(&log->deferred[kind].work);
}

/* append_lock must be held. */
static bool ntfs_log_dirty_page_mark_valid(struct ntfs_log *log)
{
	unsigned int kind;

	if (!log->dpt_marking || log->dpt_mark_failed ||
	    !log->deferred_drained ||
	    atomic_read(&log->vol->journal_unranged_defers) !=
			log->dpt_mark_unranged)
		return false;
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[kind];
		struct ntfs_log_home_undo *entry;

		list_for_each_entry(entry, &queue->pending, list)
			if (entry->deferred_seq <= log->deferred_mark_seq)
				return false;
		list_for_each_entry(entry, &queue->ready, list)
			if (entry->deferred_seq <= log->deferred_mark_seq)
				return false;
	}
	return true;
}

/*
 * The marked writeback pass installed every page that was dirty at the mark
 * unless a deferral hook pinned it.  Drop pages not logged since the mark and
 * start the others at their first post-mark record.  Exclusive
 * transaction_lock and append_lock must be held.
 */
static void ntfs_log_prune_dirty_pages(struct ntfs_log *log)
{
	DECLARE_BITMAP(pinned, NTFS_LOG_OPEN_ATTR_SLOTS);
	struct ntfs_log_dirty_page *entry;
	struct ntfs_log_dirty_page *next;
	struct ntfs_log_open_attr *attr;
	u64 gen = log->dpt_mark_gen;
	u32 pruned = 0;
	u32 advanced = 0;
	u32 kept = 0;

	bitmap_zero(pinned, NTFS_LOG_OPEN_ATTR_SLOTS);
	list_for_each_entry(attr, &log->open_attrs, list)
		if (attr->pin_gen == gen)
			__set_bit(ntfs_log_open_attr_index(attr->slot), pinned);
	list_for_each_entry_safe(entry, next, &log->dirty_pages, list) {
		attr = ntfs_log_open_attr_by_slot(log, entry->target_attr);
		if (!attr || entry->pin_gen == gen ||
		    test_bit(ntfs_log_open_attr_index(attr->slot), pinned)) {
			kept++;
			continue;
		}
		if (entry->mark_gen != gen) {
			list_del(&entry->list);
			hash_del(&entry->hash_node);
			kfree(entry);
			pruned++;
			continue;
		}
		if (entry->oldest_lsn != entry->post_lsn) {
			entry->oldest_lsn = entry->post_lsn;
			advanced++;
		}
	}
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_DPT_PRUNED,
			pruned);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_DPT_ADVANCED,
			advanced);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_DPT_PINNED,
			kept);
}

/*
 * Omit slots that neither a dirty page nor a record at or after
 * @checkpoint_start names.  Locks as for ntfs_log_prune_dirty_pages().
 */
static void ntfs_log_select_open_attr_release(struct ntfs_log *log,
		u64 checkpoint_start)
{
	DECLARE_BITMAP(referenced, NTFS_LOG_OPEN_ATTR_SLOTS);
	struct ntfs_log_dirty_page *page;
	struct ntfs_log_open_attr *attr;

	bitmap_zero(referenced, NTFS_LOG_OPEN_ATTR_SLOTS);
	list_for_each_entry(page, &log->dirty_pages, list) {
		attr = ntfs_log_open_attr_by_slot(log, page->target_attr);
		if (attr)
			__set_bit(ntfs_log_open_attr_index(attr->slot),
					referenced);
	}
	list_for_each_entry(attr, &log->open_attrs, list) {
		if (test_bit(ntfs_log_open_attr_index(attr->slot), referenced) ||
		    attr->pin_gen == log->dpt_mark_gen ||
		    ntfs_log_lsn_before_eq(&log->layout, checkpoint_start,
				attr->last_lsn))
			continue;
		attr->releasing = true;
	}
}

/* append_lock must be held. */
static void ntfs_log_pin_dirty_range(struct ntfs_log *log,
		struct ntfs_log_open_attr *attr, loff_t start, loff_t end)
{
	unsigned int bits = log->vol->cluster_size_bits;
	struct ntfs_log_dirty_page *entry;
	u64 first, last, vcn;

	if (start < 0 || end < start) {
		attr->pin_gen = log->dpt_mark_gen;
		return;
	}
	first = (u64)start >> bits;
	last = (u64)end >> bits;
	if (last - first + log->dirty_page_max_lcns > NTFS_LOG_PIN_RANGE_VCNS) {
		attr->pin_gen = log->dpt_mark_gen;
		return;
	}
	/* An entry starting before @start can still span into it. */
	vcn = first > log->dirty_page_max_lcns ?
		first - log->dirty_page_max_lcns : 0;
	for (; vcn <= last; vcn++) {
		hash_for_each_possible(log->dirty_page_hash, entry, hash_node,
				ntfs_log_dirty_page_key(attr->slot, vcn)) {
			if (entry->target_attr == attr->slot &&
			    entry->vcn == vcn &&
			    vcn + entry->lcns_follow > first)
				entry->pin_gen = log->dpt_mark_gen;
		}
	}
}

/**
 * ntfs_log_note_home_deferred - report journaled home data left dirty
 * @vi:		inode whose mapping holds the home data
 * @start:	first byte left dirty
 * @end:	last byte left dirty, inclusive
 *
 * A checkpoint may drop records for pages its writeback pass installed at
 * home.  Writeback that leaves a range dirty while such a pass runs must
 * report it so that the pages keep their records.
 */
void ntfs_log_note_home_deferred(struct inode *vi, loff_t start, loff_t end)
{
	struct ntfs_inode *ni = NTFS_I(vi);
	struct ntfs_volume *vol = ni->vol;
	struct ntfs_log_open_attr *attr;
	struct ntfs_inode *base_ni;
	struct ntfs_log *log;
	u64 mref;
	u32 type;

	/* Callers may hold metadata locks that a journal_lock writer awaits. */
	if (!down_read_trylock(&vol->journal_lock)) {
		atomic_inc(&vol->journal_unranged_defers);
		return;
	}
	log = vol->journal;
	if (!log || !READ_ONCE(log->dpt_marking))
		goto out;
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni) {
		atomic_inc(&vol->journal_unranged_defers);
		goto out;
	}
	mref = MK_MREF(base_ni->mft_no, base_ni->seq_no);
	type = le32_to_cpu(ni->type);
	mutex_lock(&log->append_lock);
	if (log->dpt_marking) {
		hash_for_each_possible(log->open_attr_hash, attr, hash_node,
				ntfs_log_open_attr_key(mref, type)) {
			if (attr->mref != mref || attr->type != type ||
			    attr->name_len != ni->name_len ||
			    (ni->name_len && memcmp(attr->name, ni->name,
				    ni->name_len * sizeof(__le16))))
				continue;
			ntfs_log_pin_dirty_range(log, attr, start, end);
		}
	}
	mutex_unlock(&log->append_lock);
out:
	up_read(&vol->journal_lock);
}

void ntfs_log_note_mft_deferred(struct ntfs_volume *vol, u64 mft_no)
{
	loff_t start = (loff_t)mft_no << vol->mft_record_size_bits;

	ntfs_log_note_home_deferred(vol->mft_ino, start,
			start + vol->mft_record_size - 1);
}

int __ntfs_log_checkpoint(struct ntfs_log *log, bool clean,
		bool allow_stopping, bool *clean_published)
{
	struct ntfs_volume *vol = log->vol;
	struct ntfs_log_checkpoint_dumps dumps = { };
	u64 commit_lsn;
	u64 home_generation;
	u64 writeback_generation;
	u64 writeback_pass_generation;
	u64 oldest_lsn;
	u64 checkpoint_lsn;
	u64 cpu_started;
	bool collect_home = !allow_stopping || clean;
	bool home_clean = false;
	bool mark_valid = false;
	bool publish_clean;
	unsigned int passes = 0;
	int err, mft_err = 0;

	if (clean_published)
		*clean_published = false;
	/* Keep producers out of the checkpoint snapshot and publication. */
	down_write(&log->admission_lock);
	mutex_lock(&log->append_lock);
	if (NVolShutdown(vol)) {
		err = -EIO;
		mutex_unlock(&log->append_lock);
		goto out_checkpoint;
	}
	if (!log->running || log->aborted ||
	    (log->stopping && !allow_stopping)) {
		err = -EROFS;
		mutex_unlock(&log->append_lock);
		goto out_checkpoint;
	}
	mutex_unlock(&log->append_lock);

	/*
	 * Writeback itself records STANDARD_INFORMATION and FILE_NAME changes.
	 * Collect those records without letting each WB_SYNC_ALL callback force its
	 * own log flush.  Once all active writeback transactions have drained,
	 * commit their common tail once, then run writeback again to install the
	 * now-durable metadata at home.  This is the same essential split as a
	 * JBD2 commit followed by checkpoint I/O.
	 *
	 * Drop the admission gate while waiting for writeback: a task holding a
	 * folio may need to begin a transaction before writeback can lock it.
	 * Reacquire the gate before sampling each home generation.  A second
	 * writeback pass can discover another dirty inode, so compare generations
	 * and retry a bounded number of times.  Under sustained writes retain
	 * dirty-page history instead of waiting indefinitely for an empty
	 * checkpoint.
	 */
	writeback_generation = atomic64_read(&log->inode_writeback_generation);
	if (collect_home) {
		WRITE_ONCE(log->checkpoint_collecting, true);
		for (;;) {
			ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_SYNC, 1);
			commit_lsn = ktime_get_ns();
			cpu_started = ntfs_log_task_cpu_time();
			up_write(&log->admission_lock);
			sync_inodes_sb(vol->sb);
			down_write(&log->admission_lock);
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_CHECKPOINT_WRITEBACK_CPU_NS,
					ntfs_log_task_cpu_time() - cpu_started);
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_CHECKPOINT_INODE_SYNC_NS,
					ktime_get_ns() - commit_lsn);
			down_write(&log->transaction_lock);
			if (NVolShutdown(vol)) {
				err = -EIO;
				goto out_transaction;
			}
			home_generation = atomic64_read(&log->home_generation);
			mutex_lock(&log->append_lock);
			/*
			 * A concurrent flush may already have detached the batch.
			 * Wait for its tail as well so the next pass can write
			 * metadata covered by that batch. A restart page also seeds
			 * last_client_lsn, so only use it while a flush is in flight.
			 */
			commit_lsn = log->pending_lsn;
			if (!commit_lsn && log->flush_inflight)
				commit_lsn = log->last_client_lsn;
			if (!log->running || log->aborted ||
			    (log->stopping && !allow_stopping)) {
				err = -EROFS;
				mutex_unlock(&log->append_lock);
				goto out_transaction;
			}
			ntfs_log_mark_dirty_pages(log);
			mutex_unlock(&log->append_lock);
			if (commit_lsn) {
				err = ntfs_log_flush_group(log, commit_lsn, false, NULL);
				if (err)
					goto out_transaction;
			}
			writeback_pass_generation =
				atomic64_read(&log->home_writeback_generation);
			up_write(&log->transaction_lock);

			ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_SYNC, 1);
			commit_lsn = ktime_get_ns();
			cpu_started = ntfs_log_task_cpu_time();
			up_write(&log->admission_lock);
			ntfs_log_drain_marked_frees(log);
			sync_inodes_sb(vol->sb);
			mft_err = filemap_write_and_wait(vol->mft_ino->i_mapping);
			down_write(&log->admission_lock);
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_CHECKPOINT_WRITEBACK_CPU_NS,
					ntfs_log_task_cpu_time() - cpu_started);
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_CHECKPOINT_INODE_SYNC_NS,
					ktime_get_ns() - commit_lsn);
			down_write(&log->transaction_lock);
			/*
			 * sync_inodes_sb() does not report writeback errors.
			 * Shutdown may have prevented bitmap or index pages from
			 * reaching home without changing the generation counters.
			 */
			if (NVolShutdown(vol)) {
				err = -EIO;
				goto out_transaction;
			}
			if (mft_err && mft_err != -EAGAIN && mft_err != -ENOMEM) {
				err = mft_err;
				ntfs_log_abort_writer(log, err);
				goto out_transaction;
			}
			mutex_lock(&log->append_lock);
			home_clean = !mft_err &&
				!mapping_tagged(vol->mft_ino->i_mapping,
						PAGECACHE_TAG_DIRTY) &&
				!mapping_tagged(vol->mft_ino->i_mapping,
						PAGECACHE_TAG_WRITEBACK) &&
				!ntfs_log_has_deferred_free(log) &&
				home_generation ==
				atomic64_read(&log->home_generation) &&
				writeback_pass_generation ==
				atomic64_read(&log->home_writeback_generation);
			mark_valid = !home_clean && !mft_err &&
				ntfs_log_dirty_page_mark_valid(log);
			mutex_unlock(&log->append_lock);
			/* Pruning reclaims the log without waiting for a clean home. */
			if (home_clean || ++passes == 3 || (mark_valid && !clean))
				break;
			up_write(&log->transaction_lock);
			cond_resched();
			mutex_lock(&log->append_lock);
			if (!log->running || log->aborted ||
			    (log->stopping && !allow_stopping)) {
				err = -EROFS;
				mutex_unlock(&log->append_lock);
				goto out_checkpoint;
			}
			mutex_unlock(&log->append_lock);
		}
	} else {
		down_write(&log->transaction_lock);
	}
	WRITE_ONCE(log->checkpoint_collecting, false);
	commit_lsn = ktime_get_ns();
	err = sync_blockdev(vol->sb->s_bdev);
	ntfs_log_recording_account(
			NTFS_LOG_RECORDING_CHECKPOINT_HOME_WRITEBACK_NS,
			ktime_get_ns() - commit_lsn);
	if (NVolShutdown(vol)) {
		err = -EIO;
		goto out_transaction;
	}
	if (!err && collect_home && NVolErrors(vol))
		err = -EIO;
	if (err) {
		ntfs_log_abort_writer(log, err);
		goto out_transaction;
	}
	mutex_lock(&log->append_lock);
	if (!log->running || log->aborted ||
	    (log->stopping && !allow_stopping)) {
		err = -EROFS;
		goto out_unlock;
	}

	/* Only a stable home generation permits an empty, reclaiming checkpoint. */
	if (WARN_ON_ONCE(!list_empty(&log->active_handles))) {
		err = -EUCLEAN;
		goto out_abort;
	}
	if (!home_clean) {
		/* transaction_lock excludes open-attribute and dirty-page updates. */
		mark_valid = !mft_err && ntfs_log_dirty_page_mark_valid(log);
		if (mark_valid)
			ntfs_log_prune_dirty_pages(log);
		else if (log->dpt_marking)
			ntfs_log_recording_account(
				NTFS_LOG_RECORDING_CHECKPOINT_MARK_FAILURES, 1);
		err = ntfs_log_build_dirty_page_dump(log, &dumps);
		if (!err && mark_valid) {
			/* Nothing older than the mark is needed by redo. */
			if (!dumps.checkpoint_start)
				dumps.checkpoint_start = log->head_lsn;
			ntfs_log_select_open_attr_release(log,
					dumps.checkpoint_start);
		}
		if (!err)
			err = ntfs_log_build_open_attr_dumps(log, &dumps);
		if (err)
			goto out_abort;
	}
	log->dpt_marking = false;
	ntfs_log_set_checkpoint_start(log, &dumps, home_clean);
	err = ntfs_log_checkpoint_space(log, &dumps);
	if (err == -ENOSPC)
		goto out_unlock;
	if (err)
		goto out_abort;
	err = ntfs_log_append_checkpoint_records(log, &dumps, &checkpoint_lsn,
			&oldest_lsn);
	if (err)
		goto out_abort;

	/*
	 * sync_blockdev() above submitted and waited for all home writes, but did
	 * not need a separate device-cache flush.  The checkpoint record batch's
	 * global cache flush makes both those home writes and this checkpoint
	 * durable before publish_restart() can expose it.  Keep the previous
	 * restart copy intact until its replacement points at that durable
	 * checkpoint.  Do not delay this batch.
	 */
	publish_clean = clean && home_clean &&
		writeback_generation ==
			atomic64_read(&log->inode_writeback_generation);
	log->pending_clean = publish_clean;
	mutex_unlock(&log->append_lock);
	err = ntfs_log_flush_group(log, checkpoint_lsn, false, NULL);
	mutex_lock(&log->append_lock);
	if (err)
		goto out_abort;
	if (clean_published)
		*clean_published = publish_clean;

	if (home_clean) {
		/* The exclusive transaction lock excludes open-attribute writers. */
		lockdep_assert_held_write(&log->transaction_lock);
		ntfs_log_clear_open_attrs(log);
		ntfs_log_clear_dirty_pages(log);
		log->growth_credits = 0;
	} else {
		ntfs_log_finish_open_attr_release(log, true);
	}
	log->checkpointed_home_generation =
			atomic64_read(&log->home_generation);
	log->checkpointed_generation_valid = true;
	if (collect_home && writeback_generation ==
			atomic64_read(&log->inode_writeback_generation))
		log->checkpointed_inode_writeback_generation =
				writeback_generation;
	log->checkpoint_generation++;
	NVolClearLogFileEmpty(vol);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT, 1);
	err = 0;
	goto out_unlock;

out_abort:
	ntfs_log_abort_writer(log, err);
out_unlock:
	ntfs_log_finish_open_attr_release(log, false);
	mutex_unlock(&log->append_lock);
out_transaction:
	WRITE_ONCE(log->checkpoint_collecting, false);
	up_write(&log->transaction_lock);
out_checkpoint:
	WRITE_ONCE(log->checkpoint_collecting, false);
	mutex_lock(&log->append_lock);
	log->dpt_marking = false;
	mutex_unlock(&log->append_lock);
	up_write(&log->admission_lock);
	ntfs_log_free_checkpoint_dumps(&dumps);
	return err;
}

/*
 * An explicit sync after an unchanged generation needs neither another set of
 * checkpoint records nor a restart-page barrier.  Both locks close the race
 * with foreground and checkpoint-writeback transactions while the generation
 * and pending tail are sampled.
 */
static bool ntfs_log_skip_unchanged_checkpoint(struct ntfs_log *log)
{
	bool skip;

	down_write(&log->admission_lock);
	down_write(&log->transaction_lock);
	mutex_lock(&log->append_lock);
	skip = log->running && !log->aborted && !log->stopping &&
		!NVolErrors(log->vol) &&
		log->checkpointed_generation_valid && !log->pending_lsn &&
		!log->pending_checkpoint_lsn &&
		!ntfs_log_has_deferred_free(log) &&
		list_empty(&log->active_handles) &&
		atomic64_read(&log->inode_writeback_generation) ==
			log->checkpointed_inode_writeback_generation &&
		atomic64_read(&log->home_generation) ==
			log->checkpointed_home_generation;
	mutex_unlock(&log->append_lock);
	up_write(&log->transaction_lock);
	up_write(&log->admission_lock);
	return skip;
}

int ntfs_log_checkpoint_reason(struct ntfs_volume *vol, bool clean,
		enum ntfs_log_recording_stat reason, bool *progress)
{
	struct ntfs_log *log;
	u64 checkpoint_generation;
	u64 oldest_lsn = 0;
	u64 home_generation = 0;
	u32 reserved_pages = 0;
	unsigned int kind;
	unsigned int passes = 0;
	bool skip = false;
	int err;

	if (!vol)
		return -EINVAL;
	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log) {
		err = -EINVAL;
		up_read(&vol->journal_lock);
		return err;
	}
	mutex_lock(&log->append_lock);
	if (log->stopping) {
		mutex_unlock(&log->append_lock);
		up_read(&vol->journal_lock);
		return -EROFS;
	}
	checkpoint_generation = log->checkpoint_generation;
	if (progress) {
		oldest_lsn = log->oldest_lsn;
		home_generation = atomic64_read(&log->home_generation);
		reserved_pages = log->reserved_pages;
	}
	mutex_unlock(&log->append_lock);
	mutex_lock(&log->checkpoint_lock);
	WRITE_ONCE(vol->checkpoint_owner, current);
	up_read(&vol->journal_lock);
	if (!clean && reason == NTFS_LOG_RECORDING_SPACE_CHECKPOINT) {
		mutex_lock(&log->append_lock);
		skip = log->running && !log->aborted && !log->stopping &&
			!NVolShutdown(vol) && !NVolErrors(vol) &&
			!ntfs_log_has_deferred_free(log) &&
			log->checkpoint_generation != checkpoint_generation &&
			(!progress || log->oldest_lsn != oldest_lsn);
		mutex_unlock(&log->append_lock);
	}
	if (!clean && reason == NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT &&
	    ntfs_log_skip_unchanged_checkpoint(log)) {
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT_SKIP, 1);
		skip = true;
	}
	if (skip) {
		if (progress)
			*progress = true;
		ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_SKIP, 1);
		ntfs_log_recording_account(reason, 1);
		WRITE_ONCE(vol->checkpoint_owner, NULL);
		mutex_unlock(&log->checkpoint_lock);
		/* Completed data writes can still be in the device cache. */
		if (reason == NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT)
			return blkdev_issue_flush(vol->sb->s_bdev);
		return 0;
	}
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		err = ntfs_log_drain_deferred_queue(log, kind);
		if (err)
			goto out_unlock;
	}
	for (;;) {
		err = __ntfs_log_checkpoint(log, clean, false, NULL);
		if (err || reason != NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT ||
		    atomic64_read(&log->inode_writeback_generation) ==
				log->checkpointed_inode_writeback_generation)
			break;
		/* Reclaim made space for inode metadata deferred during collection. */
		if (++passes == 3) {
			err = -EAGAIN;
			break;
		}
		cond_resched();
	}
	if (!err && progress) {
		mutex_lock(&log->append_lock);
		*progress = log->oldest_lsn != oldest_lsn ||
			    atomic64_read(&log->home_generation) != home_generation ||
			    log->reserved_pages < reserved_pages;
		mutex_unlock(&log->append_lock);
	}
	if (!err)
		ntfs_log_recording_account(reason, 1);
out_unlock:
	WRITE_ONCE(vol->checkpoint_owner, NULL);
	mutex_unlock(&log->checkpoint_lock);
	ntfs_drain_deferred_evictions(vol);
	return err;
}

int ntfs_log_checkpoint(struct ntfs_volume *vol, bool clean)
{
	return ntfs_log_checkpoint_reason(vol, clean,
			NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT, NULL);
}

void ntfs_log_inode_writeback_deferred(struct ntfs_volume *vol)
{
	down_read(&vol->journal_lock);
	if (vol->journal) {
		atomic64_inc(&vol->journal->inode_writeback_generation);
		atomic64_inc(&vol->journal->home_writeback_generation);
	}
	up_read(&vol->journal_lock);
}

void ntfs_log_end_inode_writeback(struct ntfs_log *log, bool home_deferred)
{
	atomic64_inc(&log->inode_writeback_generation);
	if (home_deferred)
		atomic64_inc(&log->home_writeback_generation);
	up_read(&log->transaction_lock);
}

static int ntfs_log_pin_reclaim(struct ntfs_volume *vol)
{
	struct super_block *sb;

	if (!vol || !vol->sb)
		return -EINVAL;
	sb = vol->sb;
	for (;;) {
		down_read(&sb->s_umount);
		if (READ_ONCE(sb->s_writers.frozen) < SB_FREEZE_PAGEFAULT)
			break;
		up_read(&sb->s_umount);
		/* Thaw needs s_umount exclusive. Wait without the read pin. */
		wait_var_event(&sb->s_writers.frozen,
				READ_ONCE(sb->s_writers.frozen) == SB_UNFROZEN);
	}
	return 0;
}

int ntfs_log_wait_ready(struct ntfs_volume *vol)
{
	struct ntfs_log *log;
	int err;

	err = ntfs_log_pin_reclaim(vol);
	if (err)
		return err;
	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log) {
		err = -EROFS;
		goto out_journal;
	}
	down_read(&log->admission_lock);
	down_read(&log->transaction_lock);
	mutex_lock(&log->append_lock);
	if (NVolShutdown(vol))
		err = -EIO;
	else if (!log->running || log->aborted || log->stopping)
		err = -EROFS;
	else
		err = 0;
	mutex_unlock(&log->append_lock);
	up_read(&log->transaction_lock);
	up_read(&log->admission_lock);
out_journal:
	up_read(&vol->journal_lock);
	up_read(&vol->sb->s_umount);
	return err;
}

int ntfs_log_reclaim_locked(struct ntfs_volume *vol)
{
	return ntfs_log_checkpoint_reason(vol, false,
			NTFS_LOG_RECORDING_SPACE_CHECKPOINT, NULL);
}

static int ntfs_log_reclaim_volume(struct ntfs_volume *vol, bool *progress)
{
	int err;

	err = ntfs_log_pin_reclaim(vol);
	if (err)
		return err;
	err = ntfs_log_checkpoint_reason(vol, false,
			NTFS_LOG_RECORDING_SPACE_CHECKPOINT, progress);
	up_read(&vol->sb->s_umount);
	return err;
}

int ntfs_log_reclaim(struct ntfs_volume *vol)
{
	return ntfs_log_reclaim_volume(vol, NULL);
}

int ntfs_log_reclaim_for_fsync(struct ntfs_volume *vol, bool *progress)
{
	return ntfs_log_reclaim_volume(vol, progress);
}

int ntfs_log_mount_checkpoint(struct ntfs_volume *vol)
{
	const enum ntfs_log_recording_stat combined_stat =
		NTFS_LOG_RECORDING_MOUNT_DIRTY_COMBINED_FLUSH;
	int err;

	err = ntfs_log_checkpoint_reason(vol, false,
					 NTFS_LOG_RECORDING_MOUNT_CHECKPOINT, NULL);
	if (!err)
		ntfs_log_recording_account(combined_stat, 1);
	return err;
}


static int ntfs_log_background_checkpoint(struct ntfs_log *log)
{
	struct ntfs_log_checkpoint_dumps dumps = { };
	u64 checkpoint_lsn = 0;
	u64 oldest_lsn = 0;
	int err;

	mutex_lock(&log->checkpoint_lock);
	mutex_lock(&log->open_attr_lock);
	mutex_lock(&log->append_lock);
	if (!log->running || log->aborted || log->stopping) {
		err = -EROFS;
		goto out_unlock_append;
	}
	if (log->layout.current_lsn == log->checkpoint_lsn &&
	    !log->pending_lsn) {
		err = -EALREADY;
		goto out_unlock_append;
	}
	err = ntfs_log_build_open_attr_dumps(log, &dumps);
	if (err)
		goto out_unlock_append;
	err = ntfs_log_build_transaction_dump(log, &dumps);
	if (err)
		goto out_unlock_append;
	err = ntfs_log_build_dirty_page_dump(log, &dumps);
	if (err)
		goto out_unlock_append;
	err = ntfs_log_checkpoint_space(log, &dumps);
	if (err)
		goto out_unlock_append;
	err = ntfs_log_append_checkpoint_records(log, &dumps,
			&checkpoint_lsn, &oldest_lsn);
	if (err)
		goto out_unlock_append;
	mutex_unlock(&log->append_lock);
	mutex_unlock(&log->open_attr_lock);

	err = ntfs_log_flush_group(log, checkpoint_lsn, false, NULL);
	if (err)
		goto out_checkpoint;
	NVolClearLogFileEmpty(log->vol);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_BACKGROUND_CHECKPOINT, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_OPEN_ATTR,
			dumps.open_attr_entries);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_DIRTY_PAGE,
			dumps.dirty_page_entries);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_TRANSACTION,
			dumps.transaction_entries);
	goto out_checkpoint;

out_unlock_append:
	mutex_unlock(&log->append_lock);
	mutex_unlock(&log->open_attr_lock);
out_checkpoint:
	mutex_unlock(&log->checkpoint_lock);
	ntfs_log_free_checkpoint_dumps(&dumps);
	return err;
}

void ntfs_log_checkpoint_work(struct work_struct *work)
{
	struct ntfs_log *log = container_of(to_delayed_work(work),
			struct ntfs_log, checkpoint_work);
	int err;

	err = ntfs_log_background_checkpoint(log);
	if (err == -ENOSPC || err == -E2BIG || err == -ENOMEM)
		ntfs_log_recording_account(NTFS_LOG_RECORDING_CHECKPOINT_SKIP, 1);
	if (READ_ONCE(log->running) && !READ_ONCE(log->aborted) &&
	    !READ_ONCE(log->stopping))
		queue_delayed_work(system_long_wq, &log->checkpoint_work,
				NTFS_LOG_BACKGROUND_CHECKPOINT_DELAY);
}

void ntfs_log_reclaim_work(struct work_struct *work)
{
	struct ntfs_log *log = container_of(to_delayed_work(work),
			struct ntfs_log, reclaim_work);
	struct ntfs_volume *vol = log->vol;
	int err;

	/* Unmount cancels this work under s_umount. It must not wait for us. */
	if (!down_read_trylock(&vol->sb->s_umount)) {
		mutex_lock(&log->append_lock);
		if (log->running && !log->aborted && !log->stopping)
			queue_delayed_work(system_long_wq, &log->reclaim_work, HZ);
		mutex_unlock(&log->append_lock);
		return;
	}
	err = ntfs_log_checkpoint_reason(vol, false,
			NTFS_LOG_RECORDING_SPACE_CHECKPOINT, NULL);
	up_read(&vol->sb->s_umount);
	if (err && err != -EROFS)
		ntfs_error(vol->sb,
				"Journal space-pressure checkpoint failed (error %d).",
				err);
}
