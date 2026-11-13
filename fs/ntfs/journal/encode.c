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

static __maybe_unused int ntfs_log_open_attribute(struct ntfs_log_handle *handle, u64 mref,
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
