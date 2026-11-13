// SPDX-License-Identifier: GPL-2.0-or-later
/* Encode NTFS metadata updates as redo and undo operations. */

#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#include "../attrib.h"
#include "../ntfs.h"
#include "writer.h"

static struct ntfs_log_open_attr *ntfs_log_find_open_attr(struct ntfs_log *log,
		u64 mref, u32 type, u32 bytes_per_index, const __le16 *name,
		u8 name_len, bool is_dirty_pages)
{
	struct ntfs_log_open_attr *entry;

	hash_for_each_possible(log->open_attr_hash, entry, hash_node,
			ntfs_log_open_attr_key(mref, type)) {
		if (entry->mref == mref && entry->type == type &&
		    entry->bytes_per_index == bytes_per_index &&
		    entry->name_len == name_len &&
		    entry->is_dirty_pages == is_dirty_pages &&
		    (!name_len || !memcmp(entry->name, name,
				name_len * sizeof(*name))))
			return entry;
	}
	return NULL;
}

static int ntfs_log_open_attribute(struct ntfs_log_handle *handle, u64 mref,
		u32 type, u32 bytes_per_index, const __le16 *name, u8 name_len,
		bool is_dirty_pages, u16 *target_attr)
{
	struct ntfs_log_operation_desc operation = { };
	struct ntfs_open_attr_entry_disk disk = { };
	struct ntfs_log_open_attr *entry;
	struct ntfs_log *log;
	size_t size;
	u64 open_record_lsn;
	unsigned long index;
	u16 slot;
	int err;

	if (!handle || !handle->log || !target_attr || (name_len && !name))
		return -EINVAL;
	log = handle->log;
	if (!handle->active || current != handle->owner)
		return -EPERM;

	mutex_lock(&log->open_attr_lock);
	entry = ntfs_log_find_open_attr(log, mref, type, bytes_per_index,
			name, name_len, is_dirty_pages);
	if (entry) {
		*target_attr = entry->slot;
		err = 0;
		goto out_unlock;
	}

	/* Released slots are reused; the restart table keeps them as holes. */
	index = find_first_zero_bit(log->open_attr_slot_map,
			NTFS_LOG_OPEN_ATTR_SLOTS);
	if (index >= NTFS_LOG_OPEN_ATTR_SLOTS) {
		if (log->vol && log->vol->sb)
			ntfs_error(log->vol->sb, "Journal open attribute table exhausted.");
		err = -ENOSPC;
		goto out_unlock;
	}
	size = struct_size(entry, name, name_len);
	entry = kzalloc(size, GFP_NOFS);
	if (!entry) {
		err = -ENOMEM;
		goto out_unlock;
	}
	entry->mref = mref;
	entry->type = type;
	slot = ntfs_log_open_attr_slot(index);
	entry->bytes_per_index = bytes_per_index;
	entry->slot = slot;
	entry->name_len = name_len;
	entry->is_dirty_pages = is_dirty_pages;
	if (name_len)
		memcpy(entry->name, name, name_len * sizeof(*name));

	disk.next = RESTART_ENTRY_ALLOCATED_LE;
	disk.bytes_per_index = cpu_to_le32(bytes_per_index);
	disk.type = cpu_to_le32(type);
	disk.is_dirty_pages = is_dirty_pages;
	disk.is_attr_name = !!name_len;
	disk.name_len = name_len;
	disk.mref = cpu_to_le64(mref);
	operation.redo_op = OpenNonresidentAttribute;
	operation.undo_op = Noop;
	operation.target_attr = slot;
	operation.undo_data = name;
	operation.undo_len = name_len * sizeof(*name);
	operation.redo_data = &disk;
	operation.redo_len = sizeof(disk);
	err = ntfs_log_write_operation(handle, &operation, &open_record_lsn);
	if (err) {
		kfree(entry);
		goto out_unlock;
	}

	INIT_LIST_HEAD(&entry->list);
	entry->open_record_lsn = open_record_lsn;
	entry->last_lsn = open_record_lsn;
	/* Writeback deferral hooks look entries up under append_lock only. */
	mutex_lock(&log->append_lock);
	list_add_tail(&entry->list, &log->open_attrs);
	hash_add(log->open_attr_hash, &entry->hash_node,
			ntfs_log_open_attr_key(mref, type));
	log->open_attr_slots[index] = entry;
	set_bit(index, log->open_attr_slot_map);
	log->open_attr_count++;
	if (slot >= log->next_open_attr_slot)
		log->next_open_attr_slot = slot +
				sizeof(struct ntfs_open_attr_entry_disk);
	mutex_unlock(&log->append_lock);
	*target_attr = slot;
out_unlock:
	mutex_unlock(&log->open_attr_lock);
	return err;
}

/* A bitmap page can cover at most this many 512-byte NTFS blocks/clusters. */
#define NTFS_LOG_BITMAP_MAX_LCNS \
	DIV_ROUND_UP(PAGE_SIZE + NTFS_BLOCK_SIZE - 1, NTFS_BLOCK_SIZE)
#define NTFS_LOG_NONRESIDENT_CHUNK_SIZE	4096U

static int ntfs_log_stream_lcns_locked(struct ntfs_inode *ni, s64 target_vcn,
				       u16 nr_lcns, u64 *lcns)
{
	u16 i;

	if (!ni || !ni->vol || target_vcn < 0 || !nr_lcns || !lcns)
		return -EINVAL;
	lockdep_assert_held_write(&ni->runlist.lock);
	if (target_vcn > S64_MAX - (s64)nr_lcns + 1)
		return -EOVERFLOW;
	if (ni->vol->nr_clusters <= 0)
		return -EIO;
	for (i = 0; i < nr_lcns; i++) {
		struct runlist_element *rl;
		s64 vcn = target_vcn + i;
		s64 delta;
		s64 lcn;

		rl = ntfs_attr_find_vcn_nolock(ni, vcn, NULL);
		if (IS_ERR(rl))
			return PTR_ERR(rl);
		delta = vcn - rl->vcn;
		if (rl->lcn < 0 || rl->length <= 0 || delta < 0 ||
		    delta >= rl->length ||
		    check_add_overflow(rl->lcn, delta, &lcn) ||
		    lcn >= ni->vol->nr_clusters)
			return -EIO;
		lcns[i] = lcn;
	}
	return 0;
}

static int ntfs_log_stream_lcns(struct ntfs_inode *ni, s64 target_vcn,
				u16 nr_lcns, u64 *lcns)
{
	int err;

	if (!ni)
		return -EINVAL;
	down_write(&ni->runlist.lock);
	err = ntfs_log_stream_lcns_locked(ni, target_vcn, nr_lcns, lcns);
	up_write(&ni->runlist.lock);
	return err;
}

static int __ntfs_log_nonresident_value_update(struct ntfs_log_handle *handle,
		struct inode *vi, u64 byte_pos, const u8 *old_data,
		const u8 *new_data, u32 bytes, u64 *lsn_out)
{
	struct ntfs_inode *base_ni;
	struct ntfs_inode *ni;
	unsigned long flags;
	u64 operation_lsn = 0;
	u16 target_attr;
	s64 allocated_size;
	u32 done = 0;
	int err;

	if (!handle || !vi || (!old_data && !new_data))
		return -EINVAL;
	if (!bytes)
		return 0;
	ni = NTFS_I(vi);
	if (!ni->vol || ni->vol->cluster_size < NTFS_BLOCK_SIZE ||
	    !NInoNonResident(ni) || ni->name_len > U8_MAX ||
	    byte_pos > S64_MAX)
		return -EINVAL;
	read_lock_irqsave(&ni->size_lock, flags);
	allocated_size = ni->allocated_size;
	read_unlock_irqrestore(&ni->size_lock, flags);
	if (allocated_size < 0 || byte_pos > (u64)allocated_size ||
	    bytes > (u64)allocated_size - byte_pos)
		return -EINVAL;
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni)
		return -EINVAL;
	err = ntfs_log_open_attribute(handle,
			MK_MREF(base_ni->mft_no, base_ni->seq_no),
			le32_to_cpu(ni->type), 0, ni->name, ni->name_len, true,
			&target_attr);
	if (err)
		return err;

	while (done < bytes) {
		struct ntfs_log_operation_desc operation = { };
		u64 page_lcns[NTFS_LOG_BITMAP_MAX_LCNS];
		u64 pos = byte_pos + done;
		u64 cluster_byte_off;
		u64 nr_lcns;
		u32 chunk;
		u16 lcns_follow;

		chunk = min_t(u32, bytes - done,
				NTFS_LOG_NONRESIDENT_CHUNK_SIZE -
				(pos & (NTFS_LOG_NONRESIDENT_CHUNK_SIZE - 1)));
		cluster_byte_off = pos & ni->vol->cluster_size_mask;
		if ((cluster_byte_off >> NTFS_BLOCK_SIZE_BITS) > U16_MAX)
			return -E2BIG;
		nr_lcns = DIV_ROUND_UP(cluster_byte_off + chunk,
				ni->vol->cluster_size);
		if (!nr_lcns || nr_lcns > ARRAY_SIZE(page_lcns))
			return -E2BIG;
		lcns_follow = nr_lcns;
		err = ntfs_log_stream_lcns(ni,
				pos >> ni->vol->cluster_size_bits,
				lcns_follow, page_lcns);
		if (err)
			return err;
		operation.redo_op = new_data ? UpdateNonresidentValue : Noop;
		operation.undo_op = old_data ? UpdateNonresidentValue : Noop;
		operation.target_attr = target_attr;
		operation.record_off = cluster_byte_off &
				(NTFS_BLOCK_SIZE - 1);
		operation.cluster_off = cluster_byte_off >>
				NTFS_BLOCK_SIZE_BITS;
		operation.target_vcn = pos >> ni->vol->cluster_size_bits;
		operation.page_lcns = page_lcns;
		operation.lcns_follow = lcns_follow;
		if (new_data) {
			operation.redo_data = new_data + done;
			operation.redo_len = chunk;
		}
		if (old_data) {
			operation.undo_data = old_data + done;
			operation.undo_len = chunk;
		}
		err = ntfs_log_write_operation(handle, &operation,
				&operation_lsn);
		if (err)
			return err;
		done += chunk;
	}
	err = ntfs_log_track_inode(handle, vi, operation_lsn);
	if (!err && lsn_out)
		*lsn_out = operation_lsn;
	return err;
}

int ntfs_log_nonresident_value_update(struct ntfs_log_handle *handle,
		struct inode *vi, u64 byte_pos, const u8 *old_data,
		const u8 *new_data, u32 bytes, u64 *lsn_out)
{
	if (!new_data)
		return -EINVAL;
	return __ntfs_log_nonresident_value_update(handle, vi, byte_pos,
			old_data, new_data, bytes, lsn_out);
}

int ntfs_log_nonresident_value_undo(struct ntfs_log_handle *handle,
		struct inode *vi, u64 byte_pos, const u8 *old_data, u32 bytes)
{
	if (!old_data)
		return -EINVAL;
	return __ntfs_log_nonresident_value_update(handle, vi, byte_pos,
			old_data, NULL, bytes, NULL);
}

/*
 * Log a bitmap mutation as page-bounded SetBits/ClearBits operations.
 *
 * Each operation describes the physical clusters covering the changed bytes.
 * Replay can therefore repair the bitmap even when the owning attribute's
 * mapping-pairs update is itself part of the recovery stream.
 */
int ntfs_log_bitmap_update_credits(s64 start_bit, s64 count)
{
	u64 last_bit;
	u64 pages;

	if (start_bit < 0 || count < 0)
		return -EINVAL;
	if (!count)
		return 0;
	if (check_add_overflow((u64)start_bit, (u64)count - 1, &last_bit))
		return -EOVERFLOW;
	pages = (last_bit >> (PAGE_SHIFT + 3)) -
		((u64)start_bit >> (PAGE_SHIFT + 3)) + 1;
	/* One OpenNonresidentAttribute record plus one record per bitmap page. */
	if (pages >= INT_MAX)
		return -E2BIG;
	return pages + 1;
}

struct ntfs_log_bitmap_operation {
	struct ntfs_log_operation_desc operation;
	struct ntfs_bitmap_range range;
	u64 page_lcns[NTFS_LOG_BITMAP_MAX_LCNS];
};

static u32 ntfs_log_bitmap_records_per_page(
		const struct ntfs_logfile_layout *layout, u32 cluster_size)
{
	u32 max_lcns;
	u32 payload_len;
	u32 record_len;
	u32 capacity;

	if (layout->data_off >= layout->page_size)
		return 0;
	capacity = layout->page_size - layout->data_off;
	max_lcns = NTFS_LOG_BITMAP_MAX_LCNS;
	if (is_power_of_2(cluster_size) &&
	    (IS_ALIGNED(PAGE_SIZE, cluster_size) ||
	     IS_ALIGNED(cluster_size, PAGE_SIZE)))
		max_lcns = max_t(u32, 1, PAGE_SIZE / cluster_size);
	payload_len = ALIGN(sizeof(struct ntfs_log_rec_hdr) +
			max_lcns * sizeof(__le64), 8);
	payload_len = ALIGN(payload_len + sizeof(struct ntfs_bitmap_range), 8) +
			sizeof(struct ntfs_bitmap_range);
	record_len = ALIGN(layout->record_header_len + payload_len, 8);
	if (!record_len || record_len > capacity)
		return 0;
	return capacity / record_len;
}

static bool ntfs_log_bitmap_use_packing(
		const struct ntfs_logfile_layout *layout, u32 cluster_size,
		u64 records)
{
	u32 per_page = ntfs_log_bitmap_records_per_page(layout, cluster_size);

	return per_page && 2 + DIV_ROUND_UP_ULL(records, per_page) < records;
}

int ntfs_log_bitmap_packed_credits(struct ntfs_volume *vol,
		unsigned int records)
{
	struct ntfs_log *log;
	u64 credits;
	u32 per_page;
	int err;

	if (!vol)
		return -EINVAL;
	if (!records)
		return 0;
	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log || !log->running || log->aborted || log->stopping) {
		err = -EROFS;
		goto out;
	}
	per_page = ntfs_log_bitmap_records_per_page(&log->layout,
			vol->cluster_size);
	if (!ntfs_log_bitmap_use_packing(&log->layout, vol->cluster_size,
			records))
		credits = (u64)records + 1;
	else
		/* OpenAttribute, a partial first page, and one CLR spare. */
		credits = 3 + DIV_ROUND_UP_ULL((u64)records, per_page);
	err = credits > INT_MAX ? -E2BIG : credits;
out:
	up_read(&vol->journal_lock);
	return err;
}

static int ntfs_log_prepare_bitmap_operation(struct ntfs_inode *ni, s64 bit,
		u32 bits, u16 target_attr, u8 value,
		struct ntfs_log_bitmap_operation *item)
{
	struct ntfs_log_operation_desc *operation = &item->operation;
	u64 byte_pos = bit >> 3;
	u64 cluster_byte_off = byte_pos & ni->vol->cluster_size_mask;
	u64 nr_lcns;
	u32 bytes;
	int err;

	memset(item, 0, sizeof(*item));
	if ((cluster_byte_off >> NTFS_BLOCK_SIZE_BITS) > U16_MAX)
		return -E2BIG;
	operation->cluster_off = cluster_byte_off >> NTFS_BLOCK_SIZE_BITS;
	bytes = DIV_ROUND_UP((bit & 7) + bits, 8);
	nr_lcns = DIV_ROUND_UP(cluster_byte_off + bytes,
			ni->vol->cluster_size);
	if (!nr_lcns || nr_lcns > ARRAY_SIZE(item->page_lcns))
		return -E2BIG;
	err = ntfs_log_stream_lcns(ni,
			byte_pos >> ni->vol->cluster_size_bits, nr_lcns,
			item->page_lcns);
	if (err)
		return err;

	item->range.bitmap_off = cpu_to_le32(
			((cluster_byte_off & (NTFS_BLOCK_SIZE - 1)) << 3) |
			(bit & 7));
	item->range.bits = cpu_to_le32(bits);
	operation->redo_op = value ? SetBitsInNonresidentBitMap :
			ClearBitsInNonresidentBitMap;
	operation->undo_op = value ? ClearBitsInNonresidentBitMap :
			SetBitsInNonresidentBitMap;
	operation->target_attr = target_attr;
	operation->target_vcn = byte_pos >> ni->vol->cluster_size_bits;
	operation->page_lcns = item->page_lcns;
	operation->lcns_follow = nr_lcns;
	operation->undo_data = &item->range;
	operation->undo_len = sizeof(item->range);
	operation->redo_data = &item->range;
	operation->redo_len = sizeof(item->range);
	return 0;
}

int ntfs_log_bitmap_update(struct ntfs_log_handle *handle, struct inode *vi,
		s64 start_bit, s64 count, u8 value)
{
	struct ntfs_inode *ni;
	struct ntfs_inode *base_ni;
	unsigned long flags;
	u64 last_byte;
	u64 operation_lsn = 0;
	u16 target_attr;
	s64 bitmap_bytes;
	s64 bit;
	s64 remaining;
	int err;

	if (!handle || !vi || start_bit < 0 || count < 0 || value > 1)
		return -EINVAL;
	if (!count)
		return 0;
	if (start_bit > S64_MAX - count)
		return -EOVERFLOW;

	ni = NTFS_I(vi);
	if (!NInoNonResident(ni) || ni->name_len > U8_MAX)
		return -EINVAL;
	if (!ni->vol || ni->vol->cluster_size < NTFS_BLOCK_SIZE)
		return -EINVAL;
	last_byte = ((u64)start_bit + count - 1) >> 3;
	read_lock_irqsave(&ni->size_lock, flags);
	bitmap_bytes = min_t(s64, i_size_read(vi), ni->initialized_size);
	bitmap_bytes = min(bitmap_bytes, ni->allocated_size);
	read_unlock_irqrestore(&ni->size_lock, flags);
	if (bitmap_bytes < 0 || last_byte >= (u64)bitmap_bytes)
		return -EIO;
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni)
		return -EINVAL;

	err = ntfs_log_open_attribute(handle,
			MK_MREF(base_ni->mft_no, base_ni->seq_no),
			le32_to_cpu(ni->type), 0, ni->name, ni->name_len,
			true, &target_attr);
	if (err)
		return err;

	bit = start_bit;
	remaining = count;
	while (remaining) {
		struct ntfs_log_bitmap_operation item;
		u64 page_end_bit;
		u32 bits;

		page_end_bit = ((u64)(bit >> (PAGE_SHIFT + 3)) + 1) <<
			(PAGE_SHIFT + 3);
		bits = min_t(u64, remaining, page_end_bit - bit);
		err = ntfs_log_prepare_bitmap_operation(ni, bit, bits,
				target_attr, value, &item);
		if (err)
			return err;
		err = ntfs_log_write_operation(handle, &item.operation,
				&operation_lsn);
		if (err)
			return err;

		bit += bits;
		remaining -= bits;
	}
	return ntfs_log_track_inode(handle, vi, operation_lsn);
}

int ntfs_log_bitmap_clear_runs(struct ntfs_log_handle *handle,
		struct inode *vi, const struct runlist_element *runs,
		unsigned int nr_runs)
{
	struct ntfs_log_bitmap_operation *items;
	struct ntfs_log_packed_append packed = { };
	struct ntfs_inode *base_ni;
	struct ntfs_inode *ni;
	struct ntfs_log *log;
	unsigned long flags;
	u64 operation_lsn = 0;
	u64 last_byte = 0;
	u64 records = 0;
	s64 bitmap_bytes;
	unsigned int i;
	unsigned int j = 0;
	u16 target_attr;
	int extra;
	int err;

	if (!handle || !handle->log || !vi || !runs || !nr_runs ||
	    current != handle->owner || !handle->active || handle->packed)
		return -EINVAL;
	log = handle->log;
	ni = NTFS_I(vi);
	if (!ni->vol || ni->vol != log->vol ||
	    ni->vol->cluster_size < NTFS_BLOCK_SIZE ||
	    !NInoNonResident(ni) || ni->name_len > U8_MAX)
		return -EINVAL;
	for (i = 0; i < nr_runs; i++) {
		u64 end;

		if (runs[i].lcn < 0 || runs[i].length <= 0 ||
		    runs[i].lcn > S64_MAX - runs[i].length)
			return -EIO;
		end = (u64)runs[i].lcn + runs[i].length - 1;
		last_byte = max(last_byte, end >> 3);
		extra = ntfs_log_bitmap_update_credits(runs[i].lcn,
				runs[i].length);
		if (extra < 0)
			return extra;
		if (check_add_overflow(records, (u64)extra - 1, &records) ||
		    records > INT_MAX)
			return -E2BIG;
	}
	read_lock_irqsave(&ni->size_lock, flags);
	bitmap_bytes = min_t(s64, i_size_read(vi), ni->initialized_size);
	bitmap_bytes = min(bitmap_bytes, ni->allocated_size);
	read_unlock_irqrestore(&ni->size_lock, flags);
	if (bitmap_bytes < 0 || last_byte >= (u64)bitmap_bytes)
		return -EIO;
	if (!ntfs_log_bitmap_use_packing(&log->layout, ni->vol->cluster_size,
			records)) {
		for (i = 0; i < nr_runs; i++) {
			err = ntfs_log_bitmap_update(handle, vi, runs[i].lcn,
					runs[i].length, 0);
			if (err)
				return err;
		}
		return 0;
	}
	items = kvmalloc_array(records, sizeof(*items), GFP_NOFS);
	if (!items)
		return -ENOMEM;
	for (i = 0; i < nr_runs; i++) {
		s64 bit = runs[i].lcn;
		s64 remaining = runs[i].length;

		while (remaining) {
			u64 page_end = ((u64)(bit >> (PAGE_SHIFT + 3)) + 1) <<
					(PAGE_SHIFT + 3);
			u32 bits = min_t(u64, remaining, page_end - bit);

			if (WARN_ON_ONCE(j >= records)) {
				err = -EIO;
				goto out;
			}
			err = ntfs_log_prepare_bitmap_operation(ni, bit, bits,
					0, 0, &items[j++]);
			if (err)
				goto out;
			bit += bits;
			remaining -= bits;
		}
	}
	if (WARN_ON_ONCE(j != records)) {
		err = -EIO;
		goto out;
	}
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni) {
		err = -EINVAL;
		goto out;
	}
	err = ntfs_log_open_attribute(handle,
			MK_MREF(base_ni->mft_no, base_ni->seq_no),
			le32_to_cpu(ni->type), 0, ni->name, ni->name_len,
			true, &target_attr);
	if (err)
		goto out;

	mutex_lock(&log->append_lock);
	if (handle->next_packed_group == U32_MAX) {
		err = -EOVERFLOW;
		goto out_unlock;
	}
	packed.group = ++handle->next_packed_group;
	handle->packed = &packed;
	for (i = 0; i < records; i++) {
		items[i].operation.target_attr = target_attr;
		err = ntfs_log_write_operation(handle, &items[i].operation,
				&operation_lsn);
		if (err)
			break;
	}
	handle->packed = NULL;
out_unlock:
	mutex_unlock(&log->append_lock);
	if (!err)
		err = ntfs_log_track_inode(handle, vi, operation_lsn);
out:
	kvfree(items);
	return err;
}

static int ntfs_log_mft_record_geometry(struct ntfs_volume *vol, u64 mft_no,
		u64 *target_vcn, u16 *cluster_off, u16 *lcns_follow)
{
	u64 byte_pos;
	u64 cluster_byte_off;
	u64 nr_lcns;

	if (!vol || !target_vcn || !cluster_off || !lcns_follow ||
	    check_shl_overflow(mft_no, vol->mft_record_size_bits, &byte_pos))
		return -EOVERFLOW;
	cluster_byte_off = byte_pos & vol->cluster_size_mask;
	if (!IS_ALIGNED(cluster_byte_off, NTFS_BLOCK_SIZE))
		return -EINVAL;
	if ((cluster_byte_off >> NTFS_BLOCK_SIZE_BITS) > U16_MAX)
		return -E2BIG;
	if ((byte_pos >> vol->cluster_size_bits) > S64_MAX)
		return -E2BIG;
	nr_lcns = DIV_ROUND_UP(cluster_byte_off + vol->mft_record_size,
			vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;

	*target_vcn = byte_pos >> vol->cluster_size_bits;
	*cluster_off = cluster_byte_off >> NTFS_BLOCK_SIZE_BITS;
	*lcns_follow = nr_lcns;
	return 0;
}

static int ntfs_log_nonresident_operation_credits(struct ntfs_volume *vol,
		u16 lcns_follow, u16 undo_len, u16 redo_len)
{
	struct ntfs_log *log;
	u32 operation_header;
	u32 undo_off;
	u32 redo_off;
	u32 payload_len;
	u32 record_len;
	u32 page_capacity;
	int credits;

	if (!vol || !lcns_follow)
		return -EROFS;
	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log) {
		credits = -EROFS;
		goto out;
	}
	operation_header = struct_size((struct ntfs_log_rec_hdr *)NULL,
			page_lcns, max_t(u16, 1, lcns_follow));
	undo_off = ALIGN(operation_header, 8);
	if (check_add_overflow(undo_off, (u32)undo_len, &redo_off)) {
		credits = -EOVERFLOW;
		goto out;
	}
	redo_off = ALIGN(redo_off, 8);
	if (check_add_overflow(redo_off, (u32)redo_len, &payload_len) ||
	    undo_off > U16_MAX || redo_off > U16_MAX) {
		credits = -EOVERFLOW;
		goto out;
	}
	if (check_add_overflow(log->layout.record_header_len, payload_len,
			&record_len)) {
		credits = -EOVERFLOW;
		goto out;
	}
	page_capacity = log->layout.page_size - log->layout.data_off;
	/* One OpenNonresidentAttribute record plus the MFT operation pages. */
	credits = 1 + DIV_ROUND_UP(record_len, page_capacity);
out:
	up_read(&vol->journal_lock);
	return credits;
}

int ntfs_log_nonresident_value_update_credits(struct ntfs_volume *vol,
		u32 bytes, bool has_undo)
{
	u64 chunks;
	u64 credits;
	u64 nr_lcns;
	int operation_credits;

	if (!bytes)
		return 0;
	if (!vol || vol->cluster_size < NTFS_BLOCK_SIZE)
		return -EINVAL;
	chunks = DIV_ROUND_UP_ULL((u64)bytes +
			NTFS_LOG_NONRESIDENT_CHUNK_SIZE - 1,
			NTFS_LOG_NONRESIDENT_CHUNK_SIZE);
	nr_lcns = DIV_ROUND_UP_ULL(vol->cluster_size - 1ULL +
			NTFS_LOG_NONRESIDENT_CHUNK_SIZE, vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;
	operation_credits = ntfs_log_nonresident_operation_credits(vol,
			nr_lcns,
			has_undo ? NTFS_LOG_NONRESIDENT_CHUNK_SIZE : 0,
			NTFS_LOG_NONRESIDENT_CHUNK_SIZE);
	if (operation_credits < 0)
		return operation_credits;
	/* The open-attribute record is shared by all chunks. */
	if (check_mul_overflow(chunks, (u64)operation_credits - 1,
			&credits) || check_add_overflow(credits, 1ULL, &credits) ||
	    credits > INT_MAX)
		return -EOVERFLOW;
	return credits;
}

int ntfs_log_nonresident_value_prefix_credits(struct ntfs_volume *vol,
		u32 max_bytes)
{
	u64 chunks;
	u64 credits;
	u64 nr_lcns;
	u32 chunk_size;
	int operation_credits;

	if (!max_bytes)
		return 0;
	if (!vol || vol->cluster_size < NTFS_BLOCK_SIZE)
		return -EINVAL;
	chunk_size = min(max_bytes, NTFS_LOG_NONRESIDENT_CHUNK_SIZE);
	chunks = DIV_ROUND_UP_ULL((u64)max_bytes,
			NTFS_LOG_NONRESIDENT_CHUNK_SIZE);
	nr_lcns = DIV_ROUND_UP_ULL(vol->cluster_size - 1ULL + chunk_size,
			vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;
	operation_credits = ntfs_log_nonresident_operation_credits(vol,
			nr_lcns, chunk_size, chunk_size);
	if (operation_credits < 0)
		return operation_credits;
	if (check_mul_overflow(chunks, (u64)operation_credits - 1,
			&credits) || check_add_overflow(credits, 1ULL, &credits) ||
	    credits > INT_MAX)
		return -EOVERFLOW;
	return credits;
}

static int ntfs_log_mft_operation_credits(struct ntfs_volume *vol,
		u16 undo_len, u16 redo_len)
{
	u64 target_vcn;
	u16 cluster_off;
	u16 lcns_follow;
	int err;

	err = ntfs_log_mft_record_geometry(vol, 0, &target_vcn,
			&cluster_off, &lcns_follow);
	if (err)
		return err;
	return ntfs_log_nonresident_operation_credits(vol, lcns_follow,
			undo_len, redo_len);
}

int ntfs_log_mft_record_credits(struct ntfs_volume *vol)
{
	if (!vol || !vol->journal)
		return -EROFS;
	if (vol->mft_record_size > U16_MAX)
		return -E2BIG;

	return ntfs_log_mft_operation_credits(vol, vol->mft_record_size, 0);
}

int ntfs_log_mft_attribute_credits(struct ntfs_volume *vol, u16 undo_len,
		u16 redo_len)
{
	return ntfs_log_mft_operation_credits(vol, undo_len, redo_len);
}

static int ntfs_log_mft_operation_common(struct ntfs_log_handle *handle,
					 u64 mft_no, u16 record_off, u16 attr_off, u16 redo_op,
					 const void *redo_data, u16 redo_len, u16 undo_op,
					 const void *undo_data, u16 undo_len,
					 bool mft_runlist_locked, u64 *lsn_out)
{
	struct ntfs_log_operation_desc operation = { };
	struct ntfs_volume *vol;
	struct ntfs_inode *mft_ni;
	u64 *page_lcns;
	u64 single_lcn;
	u64 target_vcn;
	u16 target_attr;
	u16 cluster_off;
	u16 lcns_follow;
	int err;

	if (!handle || !handle->log || (redo_len && !redo_data) ||
	    (undo_len && !undo_data))
		return -EINVAL;
	vol = handle->log->vol;
	mft_ni = NTFS_I(vol->mft_ino);
	if (vol->mft_record_size > U16_MAX)
		return -E2BIG;
	if (record_off > vol->mft_record_size ||
	    attr_off > vol->mft_record_size - record_off ||
	    redo_len > vol->mft_record_size - record_off - attr_off ||
	    undo_len > vol->mft_record_size - record_off - attr_off)
		return -EINVAL;
	err = ntfs_log_mft_record_geometry(vol, mft_no, &target_vcn,
			&cluster_off, &lcns_follow);
	if (err)
		return err;

	page_lcns = &single_lcn;
	if (lcns_follow > 1) {
		page_lcns = kmalloc_array(lcns_follow, sizeof(*page_lcns), GFP_NOFS);
		if (!page_lcns)
			return -ENOMEM;
	}
	if (mft_runlist_locked)
		err = ntfs_log_stream_lcns_locked(mft_ni, target_vcn,
						  lcns_follow, page_lcns);
	else
		err = ntfs_log_stream_lcns(mft_ni, target_vcn, lcns_follow,
					   page_lcns);
	if (err)
		goto out;
	err = ntfs_log_open_attribute(handle,
			MK_MREF(mft_ni->mft_no, mft_ni->seq_no),
			le32_to_cpu(AT_DATA), 0, NULL, 0, true, &target_attr);
	if (err)
		goto out;

	operation.redo_op = redo_op;
	operation.undo_op = undo_op;
	operation.target_attr = target_attr;
	operation.record_off = record_off;
	operation.attr_off = attr_off;
	operation.cluster_off = cluster_off;
	operation.target_vcn = target_vcn;
	operation.page_lcns = page_lcns;
	operation.lcns_follow = lcns_follow;
	operation.redo_data = redo_data;
	operation.redo_len = redo_len;
	operation.undo_data = undo_data;
	operation.undo_len = undo_len;
	err = ntfs_log_write_operation(handle, &operation, lsn_out);
	if (!err)
		ntfs_log_handle_touch_mft(handle, mft_no);
out:
	if (page_lcns != &single_lcn)
		kfree(page_lcns);
	return err;
}

static int ntfs_log_mft_operation(struct ntfs_log_handle *handle, u64 mft_no,
				  u16 record_off, u16 attr_off, u16 redo_op, const void *redo_data,
				  u16 redo_len, u16 undo_op, const void *undo_data, u16 undo_len,
				  u64 *lsn_out)
{
	return ntfs_log_mft_operation_common(handle, mft_no, record_off,
			attr_off, redo_op, redo_data, redo_len, undo_op, undo_data,
			undo_len, false, lsn_out);
}

int ntfs_log_mft_record_initialize(struct ntfs_log_handle *handle, u64 mft_no,
		const struct mft_record *record, u64 *lsn_out)
{
	u32 bytes_in_use;
	u32 record_size;

	if (!handle || !handle->log || !record)
		return -EINVAL;
	record_size = handle->log->vol->mft_record_size;
	if (record_size > U16_MAX)
		return -E2BIG;
	/*
	 * InitializeFileRecordSegment carries a complete MFT segment image.
	 * Validate the used attribute area, but preserve the full record size in
	 * the redo payload so replay sees the same image as the home MFT record.
	 */
	bytes_in_use = le32_to_cpu(record->bytes_in_use);
	if (record->magic != magic_FILE || bytes_in_use <
	    le16_to_cpu(record->attrs_offset) + sizeof(__le32) ||
	    bytes_in_use > record_size || !IS_ALIGNED(bytes_in_use, 8))
		return -EINVAL;

	return ntfs_log_mft_operation(handle, mft_no, 0, 0,
			InitializeFileRecordSegment, record, record_size,
			DeallocateFileRecordSegment, NULL, 0, lsn_out);
}

/* Log before and after images of an existing MFT record. */
int ntfs_log_mft_record_update(struct ntfs_log_handle *handle, u64 mft_no,
		const struct mft_record *before, const struct mft_record *after,
		u64 *lsn_out)
{
	u32 bytes;

	if (!handle || !handle->log || !before || !after)
		return -EINVAL;
	bytes = handle->log->vol->mft_record_size;
	if (bytes > U16_MAX)
		return -E2BIG;
	return ntfs_log_mft_operation(handle, mft_no, 0, 0,
			InitializeFileRecordSegment, after, bytes,
			InitializeFileRecordSegment, before, bytes, lsn_out);
}

int ntfs_log_mft_record_deallocate(struct ntfs_log_handle *handle, u64 mft_no,
		const struct mft_record *record, u64 *lsn_out)
{
	if (!handle || !handle->log || !record)
		return -EINVAL;
	if (handle->log->vol->mft_record_size > U16_MAX)
		return -E2BIG;

	return ntfs_log_mft_operation(handle, mft_no, 0, 0,
			DeallocateFileRecordSegment, NULL, 0,
			InitializeFileRecordSegment, record,
			handle->log->vol->mft_record_size, lsn_out);
}

static int ntfs_log_validate_attribute(struct ntfs_volume *vol,
		u16 record_off, const struct attr_record *attr, u16 attr_len)
{
	u16 header_len;

	if (!vol || !attr)
		return -EINVAL;
	header_len = offsetof(struct attr_record, data) +
		(attr->non_resident ? sizeof(attr->data.non_resident) :
		 sizeof(attr->data.resident));
	if (attr_len < header_len || !IS_ALIGNED(attr_len, 8) ||
	    le32_to_cpu(attr->length) != attr_len ||
	    !IS_ALIGNED(record_off, 8) ||
	    record_off > vol->mft_record_size ||
	    attr_len > vol->mft_record_size - record_off)
		return -EINVAL;
	return 0;
}

int ntfs_log_mft_attribute_create(struct ntfs_log_handle *handle, u64 mft_no,
		u16 record_off, const struct attr_record *attr, u16 attr_len,
		u64 *lsn_out)
{
	int err;

	if (!handle || !handle->log)
		return -EINVAL;
	err = ntfs_log_validate_attribute(handle->log->vol, record_off, attr,
			attr_len);
	if (err)
		return err;

	return ntfs_log_mft_operation(handle, mft_no, record_off, 0,
			CreateAttribute, attr, attr_len, DeleteAttribute, NULL, 0,
			lsn_out);
}

int ntfs_log_mft_attribute_delete(struct ntfs_log_handle *handle, u64 mft_no,
		u16 record_off, const struct attr_record *attr, u16 attr_len,
		u64 *lsn_out)
{
	int err;

	if (!handle || !handle->log)
		return -EINVAL;
	err = ntfs_log_validate_attribute(handle->log->vol, record_off, attr,
			attr_len);
	if (err)
		return err;

	return ntfs_log_mft_operation(handle, mft_no, record_off, 0,
			DeleteAttribute, NULL, 0, CreateAttribute, attr, attr_len,
			lsn_out);
}

int ntfs_log_mft_resident_update(struct ntfs_log_handle *handle, u64 mft_no,
		u16 record_off, u16 attr_off, const void *old_data, u16 old_len,
		const void *new_data, u16 new_len, u64 *lsn_out)
{
	/*
	 * Equal lengths describe an in-place overwrite.  Differing lengths
	 * describe a resize whose old/new value ends are attr_off + old/new_len.
	 * Callers must therefore pass the complete changed tail in that case.
	 */
	if (!handle || !handle->log || !IS_ALIGNED(record_off, 8))
		return -EINVAL;

	return ntfs_log_mft_operation(handle, mft_no, record_off, attr_off,
			UpdateResidentValue, new_data, new_len,
			UpdateResidentValue, old_data, old_len, lsn_out);
}

int ntfs_log_mft_mapping_pairs_credits(struct ntfs_volume *vol,
		u16 old_len, u16 new_len)
{
	if (!old_len || !new_len)
		return -EINVAL;
	return ntfs_log_mft_operation_credits(vol, old_len, new_len);
}

static u64 ntfs_log_mapping_pair_unsigned(const u8 *bytes, u8 width)
{
	u64 value = 0;

	while (width)
		value = (value << 8) | bytes[--width];
	return value;
}

static s64 ntfs_log_mapping_pair_signed(const u8 *bytes, u8 width)
{
	u64 value = ntfs_log_mapping_pair_unsigned(bytes, width);

	if (width < sizeof(s64) && (bytes[width - 1] & 0x80))
		value |= U64_MAX << (width * 8);
	return value;
}

static int ntfs_log_validate_mapping_pairs(const void *pairs, u16 len)
{
	const u8 *bytes = pairs;
	s64 current_lcn = 0;
	u64 next_vcn = 0;
	u16 pos = 0;

	if (!pairs || !len)
		return -EINVAL;
	while (pos < len && bytes[pos]) {
		u8 length_bytes = bytes[pos] & 0xf;
		u8 offset_bytes = bytes[pos] >> 4;
		u64 run_length;
		u16 entry_len = 1 + length_bytes + offset_bytes;

		if (!length_bytes || length_bytes > sizeof(u64) ||
		    offset_bytes > sizeof(s64) ||
		    entry_len > len - pos)
			return -EINVAL;
		run_length = ntfs_log_mapping_pair_unsigned(bytes + pos + 1,
				length_bytes);
		if (!run_length || check_add_overflow(next_vcn, run_length,
				&next_vcn) || next_vcn > S64_MAX)
			return -EINVAL;
		if (offset_bytes) {
			s64 delta = ntfs_log_mapping_pair_signed(bytes + pos + 1 +
					length_bytes, offset_bytes);

			if (check_add_overflow(current_lcn, delta, &current_lcn) ||
			    current_lcn < 0)
				return -EINVAL;
		}
		pos += entry_len;
	}
	if (pos == len)
		return -EINVAL;
	return 0;
}

static int ntfs_log_mft_mapping_pairs_common(struct ntfs_log_handle *handle,
					     u64 mft_no, u16 record_off, u16 attr_off,
					     const void *old_pairs, u16 old_len,
					     const void *new_pairs, u16 new_len,
					     bool mft_runlist_locked, u64 *lsn_out)
{
	int err;

	if (!handle || !handle->log || !IS_ALIGNED(record_off, 8) ||
	    !IS_ALIGNED(attr_off, 8) ||
	    attr_off < offsetof(struct attr_record,
			data.non_resident.compressed_size))
		return -EINVAL;
	err = ntfs_log_validate_mapping_pairs(old_pairs, old_len);
	if (err)
		return err;
	err = ntfs_log_validate_mapping_pairs(new_pairs, new_len);
	if (err)
		return err;

	return ntfs_log_mft_operation_common(handle, mft_no, record_off,
			attr_off, UpdateMappingPairs, new_pairs, new_len,
			UpdateMappingPairs, old_pairs, old_len, mft_runlist_locked,
			lsn_out);
}

int ntfs_log_mft_mapping_pairs_update(struct ntfs_log_handle *handle,
				      u64 mft_no, u16 record_off, u16 attr_off,
		const void *old_pairs, u16 old_len,
		const void *new_pairs, u16 new_len, u64 *lsn_out)
{
	return ntfs_log_mft_mapping_pairs_common(handle, mft_no,
			record_off, attr_off, old_pairs, old_len, new_pairs,
			new_len, false, lsn_out);
}

int ntfs_log_mft_mapping_pairs_locked(struct ntfs_log_handle *handle,
				      u64 mft_no, u16 record_off, u16 attr_off,
				      const void *old_pairs, u16 old_len, const void *new_pairs,
				      u16 new_len, u64 *lsn_out)
{
	return ntfs_log_mft_mapping_pairs_common(handle, mft_no,
			record_off, attr_off, old_pairs, old_len, new_pairs,
			new_len, true, lsn_out);
}

int ntfs_log_mft_attribute_sizes_credits(struct ntfs_volume *vol,
		bool has_compressed_size)
{
	u16 len = has_compressed_size ?
		sizeof(struct ntfs_new_attribute_sizes) :
		offsetof(struct ntfs_new_attribute_sizes, total_size);

	return ntfs_log_mft_operation_credits(vol, len, len);
}

static int ntfs_log_validate_attribute_sizes(
		struct ntfs_volume *vol,
		const struct ntfs_new_attribute_sizes *sizes,
		bool has_compressed_size)
{
	if (!vol || !vol->cluster_size || !sizes ||
	    le64_to_cpu(sizes->alloc_size) > S64_MAX ||
	    !IS_ALIGNED(le64_to_cpu(sizes->alloc_size), vol->cluster_size) ||
	    le64_to_cpu(sizes->data_size) > S64_MAX ||
	    (has_compressed_size &&
	     (le64_to_cpu(sizes->total_size) > S64_MAX ||
	      !IS_ALIGNED(le64_to_cpu(sizes->total_size),
		      vol->cluster_size))) ||
	    le64_to_cpu(sizes->valid_size) >
			le64_to_cpu(sizes->data_size))
		return -EINVAL;
	return 0;
}

/* append_lock must be held. Only the unsealed packing page is mutable here. */
static bool ntfs_log_aggregate_coalesce_sizes(
		struct ntfs_log *log, struct ntfs_log_aggregate_record *tail,
		const struct ntfs_log_operation_desc *operation, u64 current_lsn,
		u64 *lsn_out)
{
	struct ntfs_log_handle *active;
	struct ntfs_lfs_record_hdr *lfs;
	struct ntfs_log_rec_hdr *lrh;
	u64 byte_off;
	u64 head_lsn;
	u64 result_lsn;
	u32 client_len;
	u32 header_len;
	u16 redo_off;
	u16 undo_off;
	u16 undo_len;

	if (!tail->committed || !tail->mergeable ||
	    !ntfs_log_same_overwrite_target(&tail->operation, operation))
		return false;
	list_for_each_entry(active, &log->active_handles, active_list)
		if (active->transaction_id == tail->transaction_id)
			return false;
	if (!log->pending_page ||
	    ntfs_lsn_to_byte_off(&log->layout, tail->lsn, &byte_off) ||
	    (byte_off & ~((u64)log->layout.page_mask)) != log->pending_page_off)
		return false;
	lrh = ntfs_log_aggregate_record_header(log, log->pending_page,
			byte_off & log->layout.page_mask, tail);
	if (!lrh)
		return false;
	lfs = (void *)((u8 *)log->pending_page +
			(byte_off & log->layout.page_mask));
	client_len = le32_to_cpu(lfs->client_data_len);
	header_len = struct_size(lrh, page_lcns,
			max_t(u16, 1, operation->lcns_follow));
	redo_off = le16_to_cpu(lrh->redo_off);
	undo_off = le16_to_cpu(lrh->undo_off);
	undo_len = le16_to_cpu(lrh->undo_len);
	if (redo_off < header_len || undo_off < header_len ||
	    undo_len != operation->undo_len || undo_off > client_len ||
	    undo_len > client_len - undo_off ||
	    (redo_off < undo_off + undo_len &&
	     undo_off < redo_off + operation->redo_len) ||
	    memcmp((u8 *)lrh + redo_off, operation->undo_data,
			operation->undo_len))
		return false;

	head_lsn = log->head_lsn;
	result_lsn = tail->lsn;
	if (current_lsn && log->oldest_lsn && head_lsn &&
	    ntfs_log_lsn_before_eq(&log->layout, log->oldest_lsn, current_lsn) &&
	    ntfs_log_lsn_before_eq(&log->layout, current_lsn, head_lsn) &&
	    ntfs_log_lsn_before_eq(&log->layout, tail->lsn, current_lsn))
		result_lsn = current_lsn;
	memcpy((u8 *)lrh + redo_off, operation->redo_data, operation->redo_len);
	*lsn_out = result_lsn;
	return true;
}

/*
 * The two redo records must belong to the same committed transaction and
 * still describe the current MFT image.  Validate both before changing either.
 */
static bool ntfs_log_aggregate_coalesce_mapping_sizes(struct ntfs_log *log,
		struct ntfs_log_aggregate_record *tail,
		const struct ntfs_log_operation_desc *sizes,
		const struct ntfs_log_operation_desc *mapping,
		u64 current_lsn, u64 *lsn_out)
{
	struct ntfs_log_aggregate_record *map_anchor;
	struct ntfs_lfs_record_hdr *lfs;
	struct ntfs_log_rec_hdr *lrh;
	u64 byte_off;
	u32 client_len;
	u32 header_len;
	u16 redo_off;
	u16 undo_off;
	u16 undo_len;

	if (!mapping->undo_data || !mapping->redo_data ||
	    mapping->undo_len != mapping->redo_len ||
	    tail->batch_list.prev == &log->aggregate_records)
		return false;
	map_anchor = list_entry(tail->batch_list.prev,
			struct ntfs_log_aggregate_record, batch_list);
	if (!map_anchor->committed || !map_anchor->mergeable ||
	    map_anchor->transaction_id != tail->transaction_id ||
	    !ntfs_log_same_overwrite_target(&map_anchor->operation, mapping) ||
	    !log->pending_page ||
	    ntfs_lsn_to_byte_off(&log->layout, map_anchor->lsn, &byte_off) ||
	    (byte_off & ~((u64)log->layout.page_mask)) != log->pending_page_off)
		return false;
	lrh = ntfs_log_aggregate_record_header(log, log->pending_page,
			byte_off & log->layout.page_mask, map_anchor);
	if (!lrh)
		return false;
	lfs = (void *)((u8 *)log->pending_page +
			(byte_off & log->layout.page_mask));
	client_len = le32_to_cpu(lfs->client_data_len);
	header_len = struct_size(lrh, page_lcns,
			max_t(u16, 1, mapping->lcns_follow));
	redo_off = le16_to_cpu(lrh->redo_off);
	undo_off = le16_to_cpu(lrh->undo_off);
	undo_len = le16_to_cpu(lrh->undo_len);
	if (redo_off < header_len || undo_off < header_len || !undo_len ||
	    undo_len != map_anchor->operation.undo_len ||
	    undo_off > client_len || undo_len > client_len - undo_off ||
	    (redo_off < undo_off + undo_len &&
	     undo_off < redo_off + mapping->redo_len) ||
	    memcmp((u8 *)lrh + redo_off, mapping->undo_data,
			mapping->undo_len))
		return false;
	if (!ntfs_log_aggregate_coalesce_sizes(log, tail, sizes, current_lsn,
			lsn_out))
		return false;
	memcpy((u8 *)lrh + redo_off, mapping->redo_data, mapping->redo_len);
	return true;
}

static int __ntfs_log_mft_attribute_sizes_coalesce(struct ntfs_log *log, u64 mft_no,
		u16 record_off, const struct ntfs_new_attribute_sizes *old_sizes,
		const struct ntfs_new_attribute_sizes *new_sizes,
		bool has_compressed_size, u64 current_lsn, u64 *lsn_out,
		u16 mapping_off, const void *old_pairs, const void *new_pairs,
		u16 pairs_len)
{
	struct ntfs_log_operation_desc operation = { };
	struct ntfs_log_operation_desc mapping;
	struct ntfs_log_aggregate_record *tail;
	struct ntfs_log_open_attr *entry;
	struct ntfs_volume *vol = log->vol;
	struct ntfs_inode *mft_ni = NTFS_I(vol->mft_ino);
	u64 target_vcn;
	u64 lcn;
	u16 cluster_off;
	u16 lcns_follow;
	u16 len;
	int err = -EAGAIN;

	if (!lsn_out || !IS_ALIGNED(record_off, 8) ||
	    ntfs_log_validate_attribute_sizes(vol, old_sizes, has_compressed_size) ||
	    ntfs_log_validate_attribute_sizes(vol, new_sizes, has_compressed_size))
		return -EAGAIN;
	len = has_compressed_size ? sizeof(*old_sizes) :
		offsetof(struct ntfs_new_attribute_sizes, total_size);
	if (record_off > vol->mft_record_size ||
	    len > vol->mft_record_size - record_off ||
	    ntfs_log_mft_record_geometry(vol, mft_no, &target_vcn,
			&cluster_off, &lcns_follow) || lcns_follow != 1 ||
	    ntfs_log_stream_lcns(mft_ni, target_vcn, 1, &lcn))
		return -EAGAIN;

	mutex_lock(&log->open_attr_lock);
	entry = ntfs_log_find_open_attr(log,
			MK_MREF(mft_ni->mft_no, mft_ni->seq_no),
			le32_to_cpu(AT_DATA), 0, NULL, 0, true);
	if (entry)
		operation.target_attr = entry->slot;
	mutex_unlock(&log->open_attr_lock);
	if (!operation.target_attr)
		return -EAGAIN;

	operation.redo_op = operation.undo_op = SetNewAttributeSizes;
	operation.record_off = record_off;
	operation.cluster_off = cluster_off;
	operation.target_vcn = target_vcn;
	operation.page_lcns = &lcn;
	operation.lcns_follow = 1;
	operation.undo_data = old_sizes;
	operation.undo_len = len;
	operation.redo_data = new_sizes;
	operation.redo_len = len;
	if (old_pairs) {
		mapping = operation;
		mapping.redo_op = mapping.undo_op = UpdateMappingPairs;
		mapping.attr_off = mapping_off;
		mapping.undo_data = old_pairs;
		mapping.undo_len = pairs_len;
		mapping.redo_data = new_pairs;
		mapping.redo_len = pairs_len;
	}
	mutex_lock(&log->append_lock);
	if (NVolShutdown(vol) || !log->running || log->aborted ||
	    log->stopping || !log->pending_lsn || !log->aggregate_hash)
		goto out_unlock;
	hlist_for_each_entry(tail,
			&log->aggregate_hash[ntfs_log_aggregate_unit_hash(&operation)],
			hash_node) {
		if (!ntfs_log_same_aggregate_unit(&tail->operation, &operation))
			continue;
		if (old_pairs ?
		    ntfs_log_aggregate_coalesce_mapping_sizes(log, tail, &operation,
				&mapping, current_lsn, lsn_out) :
		    ntfs_log_aggregate_coalesce_sizes(log, tail, &operation,
				current_lsn, lsn_out)) {
			atomic64_inc(&log->home_generation);
			/* The committed tail becomes durable with this batch. */
			ntfs_log_note_mft_commit(log, mft_no, log->pending_lsn);
			ntfs_log_recording_account(NTFS_LOG_RECORDING_SIZE_COALESCE, 1);
			if (old_pairs)
				ntfs_log_recording_account(
						NTFS_LOG_RECORDING_MAPPING_COALESCE, 1);
			queue_delayed_work(system_long_wq, &log->flush_work,
					log->commit_interval);
			err = 0;
		}
		break;
	}
out_unlock:
	mutex_unlock(&log->append_lock);
	return err;
}

int ntfs_log_mft_attribute_sizes_coalesce(struct ntfs_log *log, u64 mft_no,
		u16 record_off, const struct ntfs_new_attribute_sizes *old_sizes,
		const struct ntfs_new_attribute_sizes *new_sizes,
		bool has_compressed_size, u64 current_lsn, u64 *lsn_out)
{
	return __ntfs_log_mft_attribute_sizes_coalesce(log, mft_no, record_off,
			old_sizes, new_sizes, has_compressed_size, current_lsn,
			lsn_out, 0, NULL, NULL, 0);
}

int ntfs_log_mft_mapping_sizes_coalesce(struct ntfs_log *log, u64 mft_no,
		u16 record_off, u16 mapping_off, const void *old_pairs,
		const void *new_pairs, u16 pairs_len,
		const struct ntfs_new_attribute_sizes *old_sizes,
		const struct ntfs_new_attribute_sizes *new_sizes,
		u64 current_lsn, u64 *lsn_out)
{
	struct ntfs_volume *vol = log->vol;

	if (!IS_ALIGNED(mapping_off, 8) ||
	    mapping_off < offsetof(struct attr_record,
			data.non_resident.compressed_size) + sizeof(__le64) ||
	    record_off > vol->mft_record_size ||
	    mapping_off > vol->mft_record_size - record_off ||
	    pairs_len > vol->mft_record_size - record_off - mapping_off ||
	    ntfs_log_validate_mapping_pairs(old_pairs, pairs_len) ||
	    ntfs_log_validate_mapping_pairs(new_pairs, pairs_len))
		return -EAGAIN;
	return __ntfs_log_mft_attribute_sizes_coalesce(log, mft_no, record_off,
			old_sizes, new_sizes, true, current_lsn, lsn_out,
			mapping_off, old_pairs, new_pairs, pairs_len);
}

static int ntfs_log_mft_attribute_sizes_common(struct ntfs_log_handle *handle,
					       u64 mft_no, u16 record_off,
					       const struct ntfs_new_attribute_sizes *old_sizes,
					       const struct ntfs_new_attribute_sizes *new_sizes,
					       bool has_compressed_size, bool mft_runlist_locked,
					       u64 *lsn_out)
{
	u16 len;
	int err;

	if (!handle || !handle->log || !IS_ALIGNED(record_off, 8))
		return -EINVAL;
	err = ntfs_log_validate_attribute_sizes(handle->log->vol, old_sizes,
			has_compressed_size);
	if (err)
		return err;
	err = ntfs_log_validate_attribute_sizes(handle->log->vol, new_sizes,
			has_compressed_size);
	if (err)
		return err;
	len = has_compressed_size ? sizeof(*old_sizes) :
		offsetof(struct ntfs_new_attribute_sizes, total_size);

	return ntfs_log_mft_operation_common(handle, mft_no, record_off, 0,
			SetNewAttributeSizes, new_sizes, len,
			SetNewAttributeSizes, old_sizes, len,
			mft_runlist_locked, lsn_out);
}

int ntfs_log_mft_attribute_sizes_update(struct ntfs_log_handle *handle,
					u64 mft_no, u16 record_off,
		const struct ntfs_new_attribute_sizes *old_sizes,
		const struct ntfs_new_attribute_sizes *new_sizes,
		bool has_compressed_size, u64 *lsn_out)
{
	return ntfs_log_mft_attribute_sizes_common(handle, mft_no,
			record_off, old_sizes, new_sizes, has_compressed_size,
			false, lsn_out);
}

int ntfs_log_mft_attribute_sizes_locked(struct ntfs_log_handle *handle,
					u64 mft_no, u16 record_off,
					const struct ntfs_new_attribute_sizes *old_sizes,
					const struct ntfs_new_attribute_sizes *new_sizes,
					bool has_compressed_size, u64 *lsn_out)
{
	return ntfs_log_mft_attribute_sizes_common(handle, mft_no,
			record_off, old_sizes, new_sizes, has_compressed_size,
			true, lsn_out);
}

int ntfs_log_index_root_credits(struct ntfs_volume *vol, u16 entry_len)
{
	if (entry_len < sizeof(struct index_entry_header) ||
	    !IS_ALIGNED(entry_len, 8))
		return -EINVAL;
	return ntfs_log_mft_operation_credits(vol, 0, entry_len);
}

static int ntfs_log_validate_index_entry(const struct index_entry *entry,
		u16 entry_len)
{
	u32 minimum_len;

	if (!entry || entry_len < sizeof(struct index_entry_header) ||
	    !IS_ALIGNED(entry_len, 8) || le16_to_cpu(entry->length) != entry_len)
		return -EINVAL;
	minimum_len = sizeof(struct index_entry_header) +
		le16_to_cpu(entry->key_length);
	if (entry->flags & INDEX_ENTRY_NODE)
		minimum_len += sizeof(__le64);
	if (minimum_len > entry_len)
		return -EINVAL;
	return 0;
}

int ntfs_log_index_root_add(struct ntfs_log_handle *handle, u64 mft_no,
		u16 record_off, u16 attr_off, const struct index_entry *entry,
		u16 entry_len, u64 *lsn_out)
{
	int err;

	err = ntfs_log_validate_index_entry(entry, entry_len);
	if (err)
		return err;
	if (!IS_ALIGNED(record_off, 8) || !IS_ALIGNED(attr_off, 8))
		return -EINVAL;

	return ntfs_log_mft_operation(handle, mft_no, record_off, attr_off,
			AddIndexEntryRoot, entry, entry_len,
			DeleteIndexEntryRoot, NULL, 0, lsn_out);
}

int ntfs_log_index_root_delete(struct ntfs_log_handle *handle, u64 mft_no,
		u16 record_off, u16 attr_off, const struct index_entry *entry,
		u16 entry_len, u64 *lsn_out)
{
	int err;

	err = ntfs_log_validate_index_entry(entry, entry_len);
	if (err)
		return err;
	if (!IS_ALIGNED(record_off, 8) || !IS_ALIGNED(attr_off, 8))
		return -EINVAL;

	return ntfs_log_mft_operation(handle, mft_no, record_off, attr_off,
			DeleteIndexEntryRoot, NULL, 0,
			AddIndexEntryRoot, entry, entry_len, lsn_out);
}

static int ntfs_log_index_block_geometry(struct ntfs_volume *vol,
		u32 bytes_per_index, u64 byte_pos, u64 *target_vcn,
		u16 *cluster_off, u16 *record_off, u16 *lcns_follow)
{
	u64 cluster_byte_off;
	u64 nr_lcns;

	if (!vol || !target_vcn || !cluster_off || !record_off ||
	    !lcns_follow || vol->cluster_size < NTFS_BLOCK_SIZE ||
	    bytes_per_index < NTFS_BLOCK_SIZE ||
	    bytes_per_index > U16_MAX ||
	    !is_power_of_2(bytes_per_index) ||
	    !IS_ALIGNED(byte_pos, NTFS_BLOCK_SIZE))
		return -EINVAL;

	cluster_byte_off = byte_pos & vol->cluster_size_mask;
	nr_lcns = DIV_ROUND_UP(cluster_byte_off + bytes_per_index,
			vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX ||
	    (cluster_byte_off >> NTFS_BLOCK_SIZE_BITS) > U16_MAX)
		return -E2BIG;
	if ((byte_pos >> vol->cluster_size_bits) > S64_MAX)
		return -E2BIG;

	*target_vcn = byte_pos >> vol->cluster_size_bits;
	*cluster_off = cluster_byte_off >> NTFS_BLOCK_SIZE_BITS;
	*record_off = cluster_byte_off & (NTFS_BLOCK_SIZE - 1);
	*lcns_follow = nr_lcns;
	return 0;
}

int ntfs_log_index_allocation_credits(struct ntfs_volume *vol,
		u32 bytes_per_index, u16 entry_len)
{
	u64 max_cluster_off;
	u64 nr_lcns;

	if (entry_len < sizeof(struct index_entry_header) ||
	    !IS_ALIGNED(entry_len, 8))
		return -EINVAL;
	if (!vol || !vol->journal)
		return -EROFS;
	if (vol->cluster_size < NTFS_BLOCK_SIZE ||
	    bytes_per_index < NTFS_BLOCK_SIZE ||
	    bytes_per_index > U16_MAX || !is_power_of_2(bytes_per_index))
		return -EOPNOTSUPP;

	max_cluster_off = vol->cluster_size - NTFS_BLOCK_SIZE;
	nr_lcns = DIV_ROUND_UP(max_cluster_off + bytes_per_index,
			vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;
	return ntfs_log_nonresident_operation_credits(vol, nr_lcns, 0,
			entry_len);
}

static int ntfs_log_index_allocation_operation(
		struct ntfs_log_handle *handle, struct inode *vi,
		u32 bytes_per_index, u64 byte_pos, u16 attr_off,
		const struct index_entry *entry, u16 entry_len, bool add,
		u64 *lsn_out)
{
	struct ntfs_log_operation_desc operation = { };
	struct ntfs_inode *base_ni;
	struct ntfs_inode *ni;
	u64 *page_lcns;
	u64 target_vcn;
	u64 operation_lsn;
	u16 target_attr;
	u16 cluster_off;
	u16 record_off;
	u16 lcns_follow;
	int err;

	if (!handle || !handle->log || !vi)
		return -EINVAL;
	err = ntfs_log_validate_index_entry(entry, entry_len);
	if (err)
		return err;
	if (!IS_ALIGNED(attr_off, 8) ||
	    attr_off < offsetof(struct index_block, index) +
			sizeof(struct index_header) ||
	    attr_off > bytes_per_index || entry_len > bytes_per_index - attr_off)
		return -EINVAL;

	ni = NTFS_I(vi);
	if (!NInoNonResident(ni) || ni->type != AT_INDEX_ALLOCATION ||
	    ni->name_len > U8_MAX)
		return -EINVAL;
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni)
		return -EINVAL;
	err = ntfs_log_index_block_geometry(ni->vol, bytes_per_index,
			byte_pos, &target_vcn, &cluster_off, &record_off,
			&lcns_follow);
	if (err)
		return err;

	page_lcns = kmalloc_array(lcns_follow, sizeof(*page_lcns), GFP_NOFS);
	if (!page_lcns)
		return -ENOMEM;
	err = ntfs_log_stream_lcns(ni, target_vcn, lcns_follow, page_lcns);
	if (err)
		goto out;
	err = ntfs_log_open_attribute(handle,
			MK_MREF(base_ni->mft_no, base_ni->seq_no),
			le32_to_cpu(AT_INDEX_ALLOCATION), bytes_per_index,
			ni->name, ni->name_len, true, &target_attr);
	if (err)
		goto out;

	operation.redo_op = add ? AddIndexEntryAllocation :
		DeleteIndexEntryAllocation;
	operation.undo_op = add ? DeleteIndexEntryAllocation :
		AddIndexEntryAllocation;
	operation.target_attr = target_attr;
	operation.record_off = record_off;
	operation.attr_off = attr_off;
	operation.cluster_off = cluster_off;
	operation.target_vcn = target_vcn;
	operation.page_lcns = page_lcns;
	operation.lcns_follow = lcns_follow;
	if (add) {
		operation.redo_data = entry;
		operation.redo_len = entry_len;
	} else {
		operation.undo_data = entry;
		operation.undo_len = entry_len;
	}
	err = ntfs_log_write_operation(handle, &operation, &operation_lsn);
	if (!err)
		err = ntfs_log_track_inode(handle, vi, operation_lsn);
	if (!err && lsn_out)
		*lsn_out = operation_lsn;
out:
	kfree(page_lcns);
	return err;
}

int ntfs_log_index_allocation_add(struct ntfs_log_handle *handle,
		struct inode *vi, u32 bytes_per_index, u64 byte_pos, u16 attr_off,
		const struct index_entry *entry, u16 entry_len, u64 *lsn_out)
{
	return ntfs_log_index_allocation_operation(handle, vi,
			bytes_per_index, byte_pos, attr_off, entry, entry_len, true,
			lsn_out);
}

int ntfs_log_index_allocation_delete(struct ntfs_log_handle *handle,
		struct inode *vi, u32 bytes_per_index, u64 byte_pos, u16 attr_off,
		const struct index_entry *entry, u16 entry_len, u64 *lsn_out)
{
	return ntfs_log_index_allocation_operation(handle, vi,
			bytes_per_index, byte_pos, attr_off, entry, entry_len, false,
			lsn_out);
}

int ntfs_log_index_allocation_initialize_credits(struct ntfs_volume *vol,
		u32 bytes_per_index)
{
	u64 nr_lcns;

	if (!vol || !vol->journal)
		return -EROFS;
	if (vol->cluster_size < NTFS_BLOCK_SIZE ||
	    bytes_per_index < NTFS_BLOCK_SIZE ||
	    bytes_per_index > U16_MAX || !is_power_of_2(bytes_per_index))
		return -EOPNOTSUPP;
	nr_lcns = DIV_ROUND_UP(vol->cluster_size - NTFS_BLOCK_SIZE +
			bytes_per_index, vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;
	return ntfs_log_nonresident_operation_credits(vol, nr_lcns, 0,
			bytes_per_index);
}

int ntfs_log_index_allocation_update_credits(struct ntfs_volume *vol,
		u32 bytes_per_index)
{
	u64 nr_lcns;

	if (!vol || !vol->journal)
		return -EROFS;
	if (vol->cluster_size < NTFS_BLOCK_SIZE ||
	    bytes_per_index < NTFS_BLOCK_SIZE ||
	    bytes_per_index > U16_MAX || !is_power_of_2(bytes_per_index))
		return -EOPNOTSUPP;
	nr_lcns = DIV_ROUND_UP(vol->cluster_size - NTFS_BLOCK_SIZE +
			bytes_per_index, vol->cluster_size);
	if (!nr_lcns || nr_lcns > U16_MAX)
		return -E2BIG;
	return ntfs_log_nonresident_operation_credits(vol, nr_lcns,
			bytes_per_index, bytes_per_index);
}

static int ntfs_log_index_allocation_full_update(
		struct ntfs_log_handle *handle, struct inode *vi,
		u32 bytes_per_index, u64 byte_pos,
		const struct index_block *old_block,
		const struct index_block *new_block, u64 *lsn_out)
{
	struct ntfs_log_operation_desc operation = { };
	struct ntfs_inode *base_ni;
	struct ntfs_inode *ni;
	u64 *page_lcns;
	u64 target_vcn;
	u64 operation_lsn;
	u16 target_attr;
	u16 cluster_off;
	u16 record_off;
	u16 lcns_follow;
	int err;

	if (!handle || !handle->log || !vi || !new_block ||
	    new_block->magic != magic_INDX ||
	    (old_block && old_block->magic != magic_INDX))
		return -EINVAL;
	ni = NTFS_I(vi);
	if (!NInoNonResident(ni) || ni->type != AT_INDEX_ALLOCATION ||
	    ni->name_len > U8_MAX)
		return -EINVAL;
	base_ni = NInoAttr(ni) ? ni->ext.base_ntfs_ino : ni;
	if (!base_ni)
		return -EINVAL;
	err = ntfs_log_index_block_geometry(ni->vol, bytes_per_index,
			byte_pos, &target_vcn, &cluster_off, &record_off,
			&lcns_follow);
	if (err)
		return err;

	page_lcns = kmalloc_array(lcns_follow, sizeof(*page_lcns), GFP_NOFS);
	if (!page_lcns)
		return -ENOMEM;
	err = ntfs_log_stream_lcns(ni, target_vcn, lcns_follow, page_lcns);
	if (err)
		goto out;
	err = ntfs_log_open_attribute(handle,
			MK_MREF(base_ni->mft_no, base_ni->seq_no),
			le32_to_cpu(AT_INDEX_ALLOCATION), bytes_per_index,
			ni->name, ni->name_len, true, &target_attr);
	if (err)
		goto out;

	operation.redo_op = UpdateNonresidentValue;
	operation.undo_op = old_block ? UpdateNonresidentValue : Noop;
	operation.target_attr = target_attr;
	operation.record_off = record_off;
	operation.cluster_off = cluster_off;
	operation.target_vcn = target_vcn;
	operation.page_lcns = page_lcns;
	operation.lcns_follow = lcns_follow;
	operation.redo_data = new_block;
	operation.redo_len = bytes_per_index;
	if (old_block) {
		operation.undo_data = old_block;
		operation.undo_len = bytes_per_index;
	}
	err = ntfs_log_write_operation(handle, &operation, &operation_lsn);
	if (!err)
		err = ntfs_log_track_inode(handle, vi, operation_lsn);
	if (!err && lsn_out)
		*lsn_out = operation_lsn;
out:
	kfree(page_lcns);
	return err;
}

int ntfs_log_index_allocation_initialize(struct ntfs_log_handle *handle,
		struct inode *vi, u32 bytes_per_index, u64 byte_pos,
		const struct index_block *block, u64 *lsn_out)
{
	return ntfs_log_index_allocation_full_update(handle, vi,
			bytes_per_index, byte_pos, NULL, block, lsn_out);
}

int ntfs_log_index_allocation_update(struct ntfs_log_handle *handle,
		struct inode *vi, u32 bytes_per_index, u64 byte_pos,
		const struct index_block *old_block,
		const struct index_block *new_block, u64 *lsn_out)
{
	if (!old_block)
		return -EINVAL;
	return ntfs_log_index_allocation_full_update(handle, vi,
			bytes_per_index, byte_pos, old_block, new_block, lsn_out);
}
