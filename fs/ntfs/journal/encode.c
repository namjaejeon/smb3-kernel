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
