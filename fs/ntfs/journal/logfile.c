// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * NTFS $LogFile restart pages and circular log records.
 *
 * Copyright (c) 2002-2007 Anton Altaparmakov
 */

#include <linux/blkdev.h>
#include <linux/log2.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#include "../attrib.h"
#include "../journal.h"
#include "../ntfs.h"
#include "format.h"

#define NTFS_LOG_CLIENT_ARRAY_OFF 0x40

int ntfs_log_init_v1_layout(u64 log_size, u32 page_size,
		struct ntfs_logfile_layout *layout)
{
	u32 usa_count;
	u32 data_off;
	u32 file_bits;

	if (!layout || !is_power_of_2(page_size) ||
	    page_size < NTFS_BLOCK_SIZE || page_size > U16_MAX ||
	    !IS_ALIGNED(log_size, page_size) || log_size > MaxLogFileSize)
		return -EINVAL;

	if (log_size < (u64)(NTFS_LOG_V1_FIRST_PAGE + MinLogRecordPages) *
			page_size)
		return -EINVAL;

	usa_count = 1 + page_size / NTFS_BLOCK_SIZE;
	data_off = ALIGN(sizeof(struct ntfs_record_page_hdr) +
			usa_count * sizeof(__le16), 8);
	if (data_off >= page_size || data_off > U16_MAX)
		return -EINVAL;

	file_bits = fls64(log_size);
	if (!file_bits || file_bits >= 64 || file_bits >= 67)
		return -EINVAL;

	memset(layout, 0, sizeof(*layout));
	layout->system_page_size = page_size;
	layout->page_size = page_size;
	layout->page_mask = page_size - 1;
	layout->log_size = log_size;
	layout->first_page = (u64)NTFS_LOG_V1_FIRST_PAGE * page_size;
	layout->seq_num_bits = 67 - file_bits;
	if (layout->seq_num_bits <= 3 || layout->seq_num_bits >= 64)
		return -EINVAL;
	layout->file_data_bits = 64 - layout->seq_num_bits;
	layout->record_header_len = sizeof(struct ntfs_lfs_record_hdr);
	layout->data_off = data_off;
	layout->client_idx = 0;
	layout->client_seq = 0;
	return 0;
}

int ntfs_log_prepare_record_buffer(
		const struct ntfs_logfile_layout *layout,
		const struct ntfs_log_record_desc *desc, u16 nr_pages,
		void **record_out, u32 *record_bytes_out)
{
	struct ntfs_lfs_record_hdr *hdr;
	const struct ntfs_log_rec_hdr *lrh;
	void *record;
	u32 record_bytes;
	u16 flags = desc->flags;

	if (desc->record_type == le32_to_cpu(LFS_CLIENT_RECORD) &&
	    desc->payload &&
	    desc->payload_len >= sizeof(*lrh)) {
		lrh = desc->payload;
		if (!le16_to_cpu(lrh->redo_len))
			flags |= le16_to_cpu(LOG_RECORD_REDO_NOT_INLINE);
		if (!le16_to_cpu(lrh->undo_len) &&
		    le16_to_cpu(lrh->undo_op) != CompensationLogRecord)
			flags |= le16_to_cpu(LOG_RECORD_UNDO_NOT_INLINE);
	}

	if (check_add_overflow((u32)layout->record_header_len,
			desc->payload_len, &record_bytes))
		return -EOVERFLOW;

	record = kvzalloc(record_bytes, GFP_NOFS);
	if (!record)
		return -ENOMEM;

	hdr = record;
	hdr->this_lsn = cpu_to_le64(desc->this_lsn);
	hdr->client_prev_lsn = cpu_to_le64(desc->client_prev_lsn);
	hdr->client_undo_next_lsn = cpu_to_le64(desc->client_undo_next_lsn);
	hdr->client_data_len = cpu_to_le32(desc->payload_len);
	hdr->client_seq = cpu_to_le16(desc->client_seq);
	hdr->client_idx = cpu_to_le16(desc->client_idx);
	hdr->record_type = cpu_to_le32(desc->record_type);
	hdr->transact_id = cpu_to_le32(desc->transact_id);
	if (nr_pages > 1)
		flags |= le16_to_cpu(LOG_RECORD_MULTI_PAGE);
	hdr->flags = cpu_to_le16(flags);

	if (desc->payload_len)
		memcpy((u8 *)record + layout->record_header_len,
			desc->payload, desc->payload_len);

	*record_out = record;
	*record_bytes_out = record_bytes;
	return 0;
}

int ntfs_log_build_record_pages(const struct ntfs_logfile_layout *layout,
		const struct ntfs_log_record_desc *desc,
		struct ntfs_log_record_pages *pages)
{
	struct ntfs_record_page_hdr *page;
	void *record = NULL;
	void *data;
	u64 byte_off;
	size_t allocation_size;
	u32 record_bytes;
	u32 record_off = 0;
	u32 page_capacity;
	u32 usa_count;
	u32 nr_pages32;
	u16 nr_pages;
	u16 i;
	int err;

	if (!layout || !desc || !pages || !desc->this_lsn ||
	    !desc->payload_len ||
	    (desc->payload_len && !desc->payload) ||
	    layout->record_header_len < sizeof(struct ntfs_lfs_record_hdr) ||
	    layout->data_off < sizeof(struct ntfs_record_page_hdr) ||
	    layout->data_off >= layout->page_size ||
	    !IS_ALIGNED(layout->data_off, 8))
		return -EINVAL;

	err = ntfs_lsn_to_byte_off(layout, desc->this_lsn, &byte_off);
	if (err)
		return err;
	if ((byte_off & layout->page_mask) != layout->data_off ||
	    byte_off < layout->first_page)
		return -EINVAL;

	page_capacity = layout->page_size - layout->data_off;
	if (desc->payload_len > U32_MAX - layout->record_header_len)
		return -EOVERFLOW;
	record_bytes = layout->record_header_len + desc->payload_len;
	nr_pages32 = DIV_ROUND_UP(record_bytes, page_capacity);
	if (!nr_pages32 || nr_pages32 > U16_MAX)
		return -E2BIG;
	nr_pages = nr_pages32;

	usa_count = 1 + layout->page_size / NTFS_BLOCK_SIZE;
	if (sizeof(struct ntfs_record_page_hdr) +
			usa_count * sizeof(__le16) > layout->data_off)
		return -EINVAL;

	if (check_mul_overflow((size_t)nr_pages, (size_t)layout->page_size,
			&allocation_size))
		return -EOVERFLOW;
	data = kvzalloc(allocation_size, GFP_NOFS);
	if (!data)
		return -ENOMEM;

	err = ntfs_log_prepare_record_buffer(layout, desc, nr_pages,
			&record, &record_bytes);
	if (err)
		goto out_data;

	for (i = 0; i < nr_pages; i++) {
		u32 copied = min(record_bytes - record_off, page_capacity);
		u32 next_record_off = ALIGN(layout->data_off + copied, 8);
		bool last = i == nr_pages - 1;
		__le16 *usa;

		page = (struct ntfs_record_page_hdr *)
			((u8 *)data + (size_t)i * layout->page_size);
		page->rhdr.magic = magic_RCRD;
		page->rhdr.usa_ofs = cpu_to_le16(sizeof(*page));
		page->rhdr.usa_count = cpu_to_le16(usa_count);
		page->rhdr.lsn = cpu_to_le64(desc->this_lsn);
		page->rflags = last ? LOG_PAGE_LOG_RECORD_END : 0;
		page->page_count = cpu_to_le16(nr_pages);
		page->page_pos = cpu_to_le16(i + 1);
		page->record_hdr.next_record_off = cpu_to_le16(next_record_off);
		page->record_hdr.last_end_lsn = last ?
			cpu_to_le64(desc->this_lsn) : 0;

		usa = (__le16 *)((u8 *)page + sizeof(*page));
		*usa = cpu_to_le16(1);
		memcpy((u8 *)page + layout->data_off,
			(u8 *)record + record_off, copied);
		record_off += copied;

		err = pre_write_mst_fixup((struct ntfs_record *)page,
				layout->page_size);
		if (err)
			goto out_record;
	}

	kvfree(record);
	pages->data = data;
	pages->nr_pages = nr_pages;
	pages->page_size = layout->page_size;
	return 0;

out_record:
	kvfree(record);
out_data:
	kvfree(data);
	return err;
}

void ntfs_log_free_record_pages(struct ntfs_log_record_pages *pages)
{
	if (!pages)
		return;

	kvfree(pages->data);
	memset(pages, 0, sizeof(*pages));
}

int ntfs_log_build_operation_payload(
		const struct ntfs_log_operation_desc *desc,
		struct ntfs_log_payload *payload)
{
	struct ntfs_log_rec_hdr *lrh;
	void *data;
	u32 header_len;
	u32 undo_off;
	u32 redo_off;
	u32 payload_len;
	u16 inline_undo_len;
	u16 i;

	if (!desc || !payload || desc->redo_op > ZeroEndOfFileRecord ||
	    desc->undo_op > ZeroEndOfFileRecord ||
	    desc->target_vcn > S64_MAX ||
	    (desc->lcns_follow && desc->target_vcn >
		    S64_MAX - desc->lcns_follow + 1) ||
	    (desc->lcns_follow && !desc->page_lcns) ||
	    (desc->undo_op != CompensationLogRecord &&
	     desc->undo_len && !desc->undo_data) ||
	    (desc->redo_len && !desc->redo_data))
		return -EINVAL;
	for (i = 0; i < desc->lcns_follow; i++) {
		if (desc->page_lcns[i] > S64_MAX)
			return -EINVAL;
	}

	header_len = struct_size(lrh, page_lcns,
			max_t(u16, 1, desc->lcns_follow));
	inline_undo_len = desc->undo_op == CompensationLogRecord ?
			0 : desc->undo_len;
	undo_off = ALIGN(header_len, 8);
	if (check_add_overflow(undo_off, (u32)inline_undo_len, &redo_off))
		return -EOVERFLOW;
	redo_off = ALIGN(redo_off, 8);
	if (check_add_overflow(redo_off, (u32)desc->redo_len, &payload_len) ||
	    undo_off > U16_MAX || redo_off > U16_MAX)
		return -EOVERFLOW;

	/* Include quadword padding so native replay can traverse packed records. */
	payload_len = ALIGN(payload_len, 8);
	data = kvzalloc(payload_len, GFP_NOFS);
	if (!data)
		return -ENOMEM;

	lrh = data;
	lrh->redo_op = cpu_to_le16(desc->redo_op);
	lrh->undo_op = cpu_to_le16(desc->undo_op);
	lrh->redo_off = cpu_to_le16(redo_off);
	lrh->redo_len = cpu_to_le16(desc->redo_len);
	lrh->undo_off = cpu_to_le16(undo_off);
	lrh->undo_len = cpu_to_le16(desc->undo_len);
	lrh->target_attr = cpu_to_le16(desc->target_attr);
	lrh->lcns_follow = cpu_to_le16(desc->lcns_follow);
	lrh->record_off = cpu_to_le16(desc->record_off);
	lrh->attr_off = cpu_to_le16(desc->attr_off);
	lrh->cluster_off = cpu_to_le16(desc->cluster_off);
	lrh->target_vcn = cpu_to_le64(desc->target_vcn);
	for (i = 0; i < desc->lcns_follow; i++)
		lrh->page_lcns[i] = cpu_to_le64(desc->page_lcns[i]);

	if (inline_undo_len)
		memcpy((u8 *)data + undo_off, desc->undo_data,
			inline_undo_len);
	if (desc->redo_len)
		memcpy((u8 *)data + redo_off, desc->redo_data,
			desc->redo_len);

	payload->data = data;
	payload->len = payload_len;
	return 0;
}

void ntfs_log_free_payload(struct ntfs_log_payload *payload)
{
	if (!payload)
		return;

	kvfree(payload->data);
	memset(payload, 0, sizeof(*payload));
}

void ntfs_log_build_empty_checkpoint(struct ntfs_log_checkpoint *checkpoint)
{
	if (!checkpoint)
		return;

	memset(checkpoint, 0, sizeof(*checkpoint));
	checkpoint->major_ver = cpu_to_le32(1);
	checkpoint->minor_ver = cpu_to_le32(0);
}

int ntfs_log_build_restart_page_v1(const struct ntfs_logfile_layout *layout,
		u64 current_lsn, u64 client_restart_lsn, u64 oldest_lsn,
		u32 last_lsn_data_length, u32 restart_log_open_count, bool clean,
		void **page_out)
{
	struct restart_page_header *rp;
	struct log_client_record *client;
	struct restart_area *ra;
	void *page;
	u32 usa_count;
	u32 restart_area_off;
	u32 restart_area_len;
	__le16 *usa;
	int err;

	if (!layout || !page_out ||
	    layout->system_page_size < NTFS_BLOCK_SIZE ||
	    !IS_ALIGNED(layout->system_page_size, NTFS_BLOCK_SIZE) ||
	    layout->system_page_size > U16_MAX ||
	    layout->page_size < NTFS_BLOCK_SIZE ||
	    2ULL * layout->system_page_size > layout->first_page ||
	    layout->record_header_len != sizeof(struct ntfs_lfs_record_hdr) ||
	    layout->first_page !=
			(u64)NTFS_LOG_V1_FIRST_PAGE * layout->page_size)
		return -EINVAL;

	usa_count = 1 + layout->system_page_size / NTFS_BLOCK_SIZE;
	restart_area_off = ALIGN(sizeof(*rp) + usa_count * sizeof(__le16), 8);
	restart_area_len = NTFS_LOG_CLIENT_ARRAY_OFF + sizeof(*client);
	if (restart_area_off + restart_area_len > layout->system_page_size ||
	    restart_area_off > U16_MAX || restart_area_len > U16_MAX)
		return -EINVAL;

	page = kvzalloc(layout->system_page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;

	rp = page;
	rp->magic = magic_RSTR;
	rp->usa_ofs = cpu_to_le16(sizeof(*rp));
	rp->usa_count = cpu_to_le16(usa_count);
	rp->system_page_size = cpu_to_le32(layout->system_page_size);
	rp->log_page_size = cpu_to_le32(layout->page_size);
	rp->restart_area_offset = cpu_to_le16(restart_area_off);
	rp->minor_ver = cpu_to_le16(NTFS_LOG_V1_MINOR);
	rp->major_ver = cpu_to_le16(NTFS_LOG_V1_MAJOR);

	usa = (__le16 *)((u8 *)page + sizeof(*rp));
	*usa = cpu_to_le16(1);

	ra = (struct restart_area *)((u8 *)page + restart_area_off);
	ra->current_lsn = cpu_to_le64(current_lsn);
	ra->log_clients = cpu_to_le16(1);
	ra->client_free_list = LOGFILE_NO_CLIENT;
	ra->client_in_use_list = cpu_to_le16(0);
	ra->flags = RESTART_SINGLE_PAGE_IO |
		(clean ? RESTART_VOLUME_IS_CLEAN : 0);
	ra->seq_number_bits = cpu_to_le32(layout->seq_num_bits);
	ra->restart_area_length = cpu_to_le16(restart_area_len);
	ra->client_array_offset = cpu_to_le16(NTFS_LOG_CLIENT_ARRAY_OFF);
	ra->file_size = cpu_to_le64(layout->log_size);
	ra->last_lsn_data_length = cpu_to_le32(last_lsn_data_length);
	ra->log_record_header_length = cpu_to_le16(layout->record_header_len);
	ra->log_page_data_offset = cpu_to_le16(layout->data_off);
	ra->restart_log_open_count = cpu_to_le32(restart_log_open_count);

	client = (struct log_client_record *)((u8 *)ra +
			NTFS_LOG_CLIENT_ARRAY_OFF);
	client->oldest_lsn = cpu_to_le64(oldest_lsn);
	client->client_restart_lsn = cpu_to_le64(client_restart_lsn);
	client->prev_client = LOGFILE_NO_CLIENT;
	client->next_client = LOGFILE_NO_CLIENT;
	client->seq_number = cpu_to_le16(layout->client_seq);
	client->client_name_length = cpu_to_le32(8);
	client->client_name[0] = cpu_to_le16('N');
	client->client_name[1] = cpu_to_le16('T');
	client->client_name[2] = cpu_to_le16('F');
	client->client_name[3] = cpu_to_le16('S');

	err = pre_write_mst_fixup((struct ntfs_record *)page,
			layout->system_page_size);
	if (err) {
		kvfree(page);
		return err;
	}

	*page_out = page;
	return 0;
}

static bool ntfs_log_restart_slot_valid(u32 off, u16 size, u16 used)
{
	if (!off)
		return true;
	if (off < sizeof(struct ntfs_log_restart_table))
		return false;
	off -= sizeof(struct ntfs_log_restart_table);
	return !(off % size) && off / size < used;
}

bool ntfs_log_validate_restart_table(const struct ntfs_log_restart_table *table,
		size_t bytes)
{
	size_t span;
	u16 size;
	u16 used;
	u16 i;

	if (!table || bytes < sizeof(*table))
		return false;
	size = le16_to_cpu(table->size);
	used = le16_to_cpu(table->used);
	span = sizeof(*table) + (size_t)size * used;
	if (size < sizeof(__le32) || span > bytes ||
	    le16_to_cpu(table->total) > used ||
	    !ntfs_log_restart_slot_valid(le32_to_cpu(table->first_free),
			size, used) ||
	    !ntfs_log_restart_slot_valid(le32_to_cpu(table->last_free),
			size, used))
		return false;
	for (i = 0; i < used; i++) {
		u32 next = get_unaligned_le32((const u8 *)table +
				sizeof(*table) + (size_t)i * size);

		if (next != RESTART_ENTRY_ALLOCATED_LE32 &&
		    !ntfs_log_restart_slot_valid(next, size, used))
			return false;
	}
	return true;
}

static inline u32 ntfs_log_rec_length(const struct ntfs_log_rec_hdr *lrh)
{
	u16 lcns = le16_to_cpu(lrh->lcns_follow);

	return struct_size(lrh, page_lcns, max_t(u16, 1, lcns));
}

static bool ntfs_log_target_required(u16 op)
{
	static const u8 required[] = { 0xfc, 0xfb, 0xff, 0x10, 0x06 };

	if (op == UpdateRelativeDataIndex || op == UpdateRelativeDataAllocation)
		return true;
	return op <= UpdateRecordDataAllocation &&
		(required[op >> 3] & (1U << (op & 7)));
}

bool ntfs_log_validate_record(const struct ntfs_log_rec_hdr *lrh, u32 bytes,
		u32 transact_id, __le16 flags)
{
	u16 redo_op;
	u16 undo_op;
	u16 redo_off;
	u16 redo_len;
	u16 undo_off;
	u16 undo_len;
	u16 target_attr;

	if (!lrh || bytes < sizeof(*lrh) ||
	    transact_id < sizeof(struct ntfs_log_restart_table) ||
	    (transact_id - sizeof(struct ntfs_log_restart_table)) %
		    sizeof(struct ntfs_transaction_entry))
		return false;

	redo_op = le16_to_cpu(lrh->redo_op);
	undo_op = le16_to_cpu(lrh->undo_op);
	redo_off = le16_to_cpu(lrh->redo_off);
	redo_len = le16_to_cpu(lrh->redo_len);
	undo_off = le16_to_cpu(lrh->undo_off);
	undo_len = le16_to_cpu(lrh->undo_len);
	target_attr = le16_to_cpu(lrh->target_attr);
	if (redo_op > ZeroEndOfFileRecord || undo_op > ZeroEndOfFileRecord ||
	    !IS_ALIGNED(redo_off, 8) || !IS_ALIGNED(undo_off, 8) ||
	    redo_off > bytes || undo_off > bytes ||
	    (!(flags & LOG_RECORD_REDO_NOT_INLINE) &&
	     redo_op != ZeroEndOfFileRecord && redo_len > bytes - redo_off) ||
	    (!(flags & LOG_RECORD_UNDO_NOT_INLINE) && undo_op != Noop &&
	     undo_op != CompensationLogRecord && undo_len > bytes - undo_off) ||
	    ntfs_log_rec_length(lrh) > bytes)
		return false;
	if (!target_attr)
		return !ntfs_log_target_required(redo_op) &&
			!ntfs_log_target_required(undo_op);
	return target_attr >= sizeof(struct ntfs_log_restart_table);
}

static bool ntfs_log_read_layout_valid(const struct ntfs_logfile_layout *layout)
{
	if (!layout || !is_power_of_2(layout->page_size) ||
	    layout->page_size < NTFS_BLOCK_SIZE ||
	    layout->page_mask != layout->page_size - 1 ||
	    layout->seq_num_bits <= 3 || layout->seq_num_bits >= 64 ||
	    layout->seq_num_bits != 67 - fls64(layout->log_size) ||
	    layout->file_data_bits != 64 - layout->seq_num_bits ||
	    !IS_ALIGNED(layout->first_page, layout->page_size) ||
	    layout->first_page >= layout->log_size ||
	    layout->page_size > layout->log_size - layout->first_page ||
	    layout->data_off < sizeof(struct ntfs_record_page_hdr) ||
	    !IS_ALIGNED(layout->data_off, 8) ||
	    layout->data_off >= layout->page_size ||
	    layout->record_header_len < sizeof(struct ntfs_lfs_record_hdr) ||
	    !IS_ALIGNED(layout->record_header_len, 8) ||
	    layout->record_header_len > layout->page_size - layout->data_off)
		return false;
	return true;
}

static int ntfs_log_read_rcrd(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 page_off, void *page)
{
	struct ntfs_record_page_hdr *hdr = page;
	u32 usa_off, usa_count, usa_end;
	s64 got;

	if (page_off > S64_MAX || page_off > layout->log_size - layout->page_size)
		return -EINVAL;
	got = ntfs_inode_mapping_pread(log_vi, page_off, layout->page_size, page);
	if (got != layout->page_size)
		return got < 0 ? (int)got : -EIO;
	if (!ntfs_is_rcrd_recordp((__le32 *)page))
		return -EINVAL;
	usa_off = le16_to_cpu(hdr->rhdr.usa_ofs);
	usa_count = le16_to_cpu(hdr->rhdr.usa_count);
	usa_end = usa_off + usa_count * sizeof(__le16);
	if (usa_off < sizeof(*hdr) || !IS_ALIGNED(usa_off, sizeof(__le16)) ||
	    usa_count != 1 + layout->page_size / NTFS_BLOCK_SIZE ||
	    usa_end > layout->data_off ||
	    usa_end > NTFS_BLOCK_SIZE - sizeof(__le16) ||
	    post_read_mst_fixup((struct ntfs_record *)page, layout->page_size))
		return -EINVAL;
	return 0;
}

int ntfs_log_load_tail_copies(struct inode *log_vi,
		struct ntfs_logfile_layout *layout)
{
	struct ntfs_record_page_hdr *page;
	unsigned int i;
	int err = 0;

	if (!ntfs_log_read_layout_valid(layout))
		return -EINVAL;
	memset(layout->tail_copies, 0, sizeof(layout->tail_copies));
	if (layout->first_page != NTFS_LOG_V1_FIRST_PAGE * (u64)layout->page_size)
		return 0;

	page = kmalloc(layout->page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;

	/* LFS 1.x keeps two copies of partial pages after the restart pages. */
	for (i = 0; i < NTFS_LOG_V1_TAIL_COPIES; i++) {
		u64 off = (2ULL + i) * layout->page_size;
		u64 file_off, lsn, end_off;
		u16 next_off;

		err = ntfs_log_read_rcrd(log_vi, layout, off, page);
		if (err == -EINVAL) {
			err = 0;
			continue;
		}
		if (err)
			break;

		/* On a tail copy the usual page LSN field holds its ring offset. */
		file_off = le64_to_cpu(page->rhdr.lsn);
		lsn = le64_to_cpu(page->record_hdr.last_end_lsn);
		next_off = le16_to_cpu(page->record_hdr.next_record_off);
		if (file_off < layout->first_page ||
		    file_off > layout->log_size - layout->page_size ||
		    !IS_ALIGNED(file_off, layout->page_size) ||
		    !(page->rflags & LOG_PAGE_LOG_RECORD_END) ||
		    next_off <= layout->data_off || next_off > layout->page_size ||
		    !lsn || lsn < layout->oldest_lsn ||
		    ntfs_lsn_to_byte_off(layout, lsn, &end_off) ||
		    (end_off & ~((u64)layout->page_mask)) != file_off)
			continue;

		layout->tail_copies[i].file_off = file_off;
		layout->tail_copies[i].last_end_lsn = lsn;
	}
	kfree(page);
	return err;
}

static int ntfs_log_read_page(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 page_off, void *buf)
{
	struct ntfs_record_page_hdr *page = buf;
	u64 best_lsn, copy_off = 0;
	unsigned int i;
	int err;

	if (page_off < layout->first_page)
		return -EINVAL;
	err = ntfs_log_read_rcrd(log_vi, layout, page_off, page);
	if (err && err != -EINVAL)
		return err;

	best_lsn = err ? 0 : le64_to_cpu(page->record_hdr.last_end_lsn);
	for (i = 0; i < NTFS_LOG_V1_TAIL_COPIES; i++) {
		const struct ntfs_log_tail_copy *copy = &layout->tail_copies[i];

		if (copy->file_off != page_off || copy->last_end_lsn <= best_lsn)
			continue;
		best_lsn = copy->last_end_lsn;
		copy_off = (2ULL + i) * layout->page_size;
	}
	if (!copy_off)
		return err;

	err = ntfs_log_read_rcrd(log_vi, layout, copy_off, page);
	if (!err)
		page->rhdr.lsn = page->record_hdr.last_end_lsn;
	return err;
}

static int ntfs_log_record_position(const struct ntfs_logfile_layout *layout,
		u64 lsn, u64 *byte_off, u64 *page_off, u32 *off)
{
	int err;

	err = ntfs_lsn_to_byte_off(layout, lsn, byte_off);
	if (err)
		return err;
	*page_off = *byte_off & ~((u64)layout->page_mask);
	*off = *byte_off & layout->page_mask;
	if (*page_off < layout->first_page || *page_off >= layout->log_size ||
	    *off < layout->data_off ||
	    layout->record_header_len > layout->page_size - *off)
		return -EINVAL;
	return 0;
}

static int ntfs_log_read_payload(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 lsn,
		const struct ntfs_lfs_record_hdr *hdr, u64 page_off, u32 off,
		void *payload)
{
	struct ntfs_record_page_hdr *page;
	u8 *dst = payload;
	u32 remaining = le32_to_cpu(hdr->client_data_len);
	int err;

	page = kmalloc(layout->page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;
	off += layout->record_header_len;
	for (;;) {
		u32 len = min(remaining, layout->page_size - off);

		err = ntfs_log_read_page(log_vi, layout, page_off, page);
		if (err)
			break;
		if (lsn > le64_to_cpu(page->rhdr.lsn)) {
			err = -EINVAL;
			break;
		}
		memcpy(dst, (u8 *)page + off, len);
		dst += len;
		remaining -= len;
		if (!remaining) {
			if (!(page->rflags & LOG_PAGE_LOG_RECORD_END) ||
			    lsn > le64_to_cpu(page->record_hdr.last_end_lsn))
				err = -EINVAL;
			break;
		}
		if (!(hdr->flags & LOG_RECORD_MULTI_PAGE) ||
		    page->rhdr.lsn == page->record_hdr.last_end_lsn) {
			err = -EINVAL;
			break;
		}
		page_off = ntfs_next_page_off(layout, page_off);
		off = layout->data_off;
	}
	kfree(page);
	return err;
}

int ntfs_log_read_client_record(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 lsn,
		struct ntfs_lfs_record_hdr *hdr, void **payload, u32 *payload_len)
{
	struct ntfs_record_page_hdr *page;
	u64 byte_off, page_off, record_bytes;
	void *data;
	u32 off, len;
	int err;

	if (!log_vi || !hdr || !payload || !payload_len ||
	    !ntfs_log_read_layout_valid(layout))
		return -EINVAL;
	*payload = NULL;
	*payload_len = 0;
	if (!lsn || lsn < layout->oldest_lsn || lsn > layout->current_lsn)
		return -EINVAL;
	err = ntfs_log_record_position(layout, lsn, &byte_off, &page_off, &off);
	if (err)
		return err;
	page = kmalloc(layout->page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;
	err = ntfs_log_read_page(log_vi, layout, page_off, page);
	if (err)
		goto out_page;
	memcpy(hdr, (u8 *)page + off, sizeof(*hdr));
	if (le64_to_cpu(hdr->this_lsn) != lsn ||
	    le16_to_cpu(hdr->client_seq) != layout->client_seq ||
	    le16_to_cpu(hdr->client_idx) != layout->client_idx) {
		err = -EINVAL;
		goto out_page;
	}
	len = le32_to_cpu(hdr->client_data_len);
	record_bytes = (u64)layout->record_header_len + len;
	if (!len || record_bytes >= ntfs_log_total_avail(layout) ||
	    (!(hdr->flags & LOG_RECORD_MULTI_PAGE) &&
	     record_bytes > layout->page_size - off)) {
		err = -EINVAL;
		goto out_page;
	}
	data = kmalloc(len, GFP_NOFS);
	if (!data) {
		err = -ENOMEM;
		goto out_page;
	}
	err = ntfs_log_read_payload(log_vi, layout, lsn, hdr, page_off, off, data);
	if (err)
		kfree(data);
	else {
		*payload = data;
		*payload_len = len;
	}
out_page:
	kfree(page);
	return err;
}

static void ntfs_log_record_end(const struct ntfs_logfile_layout *layout,
		u64 page_off, u32 off, u32 data_len, u64 *end_page, u64 *end_off)
{
	u64 remaining = (u64)layout->record_header_len + data_len;
	u32 capacity = layout->page_size - off;

	if (remaining > capacity) {
		remaining -= capacity;
		capacity = layout->page_size - layout->data_off;
		do {
			page_off = ntfs_next_page_off(layout, page_off);
			off = layout->data_off;
			if (remaining <= capacity)
				break;
			remaining -= capacity;
		} while (true);
	}
	*end_page = page_off;
	*end_off = page_off + off + remaining;
}

static bool ntfs_log_next_on_page(const struct ntfs_logfile_layout *layout,
				  const struct ntfs_record_page_hdr *page,
				  u32 off, u64 next_lsn)
{
	const struct ntfs_lfs_record_hdr *next;
	u16 end = le16_to_cpu(page->record_hdr.next_record_off);

	if (off > layout->page_size - layout->record_header_len)
		return false;
	if (!(page->rflags & LOG_PAGE_LOG_RECORD_END) || off < end)
		return true;
	if (off > end)
		return false;

	/*
	 * Windows can start a multi-page record at next_record_off, just
	 * after the last record that ends on this page.  Older fs/ntfs
	 * writers also set the page LSN to this slot when it was empty.
	 */
	next = (const void *)page + off;
	return next->this_lsn == page->rhdr.lsn &&
	       le64_to_cpu(next->this_lsn) == next_lsn &&
	       (next->flags & LOG_RECORD_MULTI_PAGE);
}

int ntfs_log_next_lsn(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 lsn,
		const struct ntfs_lfs_record_hdr *hdr, u64 *next_lsn)
{
	struct ntfs_record_page_hdr *page;
	u64 byte_off, page_off, end_page, end_off, next_off, seq;
	u32 off, len;
	int err;

	if (!log_vi || !hdr || !next_lsn ||
	    !ntfs_log_read_layout_valid(layout))
		return -EINVAL;
	*next_lsn = 0;
	if (!lsn || lsn < layout->oldest_lsn || lsn > layout->current_lsn ||
	    le64_to_cpu(hdr->this_lsn) != lsn)
		return -EINVAL;
	err = ntfs_log_record_position(layout, lsn, &byte_off, &page_off, &off);
	if (err)
		return err;
	len = le32_to_cpu(hdr->client_data_len);
	if (!len || (u64)layout->record_header_len + len >=
	    ntfs_log_total_avail(layout))
		return -EINVAL;
	ntfs_log_record_end(layout, page_off, off, len, &end_page, &end_off);
	page = kmalloc(layout->page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;
	err = ntfs_log_read_page(log_vi, layout, end_page, page);
	if (err)
		goto out;
	seq = lsn >> layout->file_data_bits;
	if (end_off <= byte_off)
		seq++;
	next_off = ALIGN(end_off, 8);
	off = next_off - end_page;
	if (lsn == le64_to_cpu(page->rhdr.lsn) ||
	    !ntfs_log_next_on_page(layout, page, off,
				   ntfs_byte_off_to_lsn(layout, next_off, seq))) {
		next_off = ntfs_next_page_off(layout, end_page);
		if (next_off == layout->first_page)
			seq++;
		next_off += layout->data_off;
	}
	if (seq > (U64_MAX >> layout->file_data_bits)) {
		err = -EINVAL;
		goto out;
	}
	*next_lsn = ntfs_byte_off_to_lsn(layout, next_off, seq);
	if (*next_lsn > layout->current_lsn)
		*next_lsn = 0;
	else if (*next_lsn <= lsn || *next_lsn < layout->oldest_lsn) {
		*next_lsn = 0;
		err = -EINVAL;
	}
out:
	kfree(page);
	return err;
}

int ntfs_log_checkpoint_dump_data(const struct ntfs_lfs_record_hdr *hdr,
		const void *payload, u32 payload_len, u16 expected_op,
		u32 expected_len, const void **data, u32 *data_len)
{
	const struct ntfs_log_rec_hdr *lrh = payload;
	u32 redo_off, actual_len;

	if (!hdr || !payload || !data || !data_len ||
	    hdr->record_type != LFS_CLIENT_RECORD ||
	    payload_len < sizeof(*lrh) ||
	    !ntfs_log_validate_record(lrh, payload_len,
		    le32_to_cpu(hdr->transact_id), hdr->flags))
		return -EINVAL;

	redo_off = le16_to_cpu(lrh->redo_off);
	actual_len = payload_len - redo_off;
	/* Older carriers may omit the final quadword padding. */
	if (le16_to_cpu(lrh->redo_op) != expected_op ||
	    le16_to_cpu(lrh->undo_op) != Noop ||
	    le16_to_cpu(lrh->undo_len) ||
	    le16_to_cpu(lrh->lcns_follow) ||
	    actual_len < expected_len ||
	    (actual_len != expected_len &&
	     (!IS_ALIGNED(payload_len, 8) || actual_len - expected_len >= 8)) ||
	    le16_to_cpu(lrh->redo_len) != min_t(u32, expected_len, U16_MAX))
		return -EINVAL;

	*data = (const u8 *)payload + redo_off;
	*data_len = expected_len;
	return 0;
}

/*
 * ntfs_check_restart_page_header - check the page header for consistency
 * @vi:		LogFile inode to which the restart page header belongs
 * @rp:		restart page header to check
 * @pos:	position in @vi at which the restart page header resides
 *
 * Check the restart page header @rp for consistency and return 'true' if it is
 * consistent and 'false' otherwise.
 *
 * This function only needs NTFS_BLOCK_SIZE bytes in @rp, i.e. it does not
 * require the full restart page.
 */
static bool ntfs_check_restart_page_header(struct inode *vi,
		struct restart_page_header *rp, s64 pos)
{
	u32 logfile_system_page_size, logfile_log_page_size;
	u32 ra_ofs, usa_count, usa_ofs, usa_end = 0;
	bool have_usa = true;

	ntfs_debug("Entering.");
	/*
	 * If the system or log page sizes are smaller than the ntfs block size
	 * or either is not a power of 2 we cannot handle this log file.
	 */
	logfile_system_page_size = le32_to_cpu(rp->system_page_size);
	logfile_log_page_size = le32_to_cpu(rp->log_page_size);
	if (logfile_system_page_size < NTFS_BLOCK_SIZE ||
			logfile_log_page_size < NTFS_BLOCK_SIZE ||
			logfile_system_page_size &
			(logfile_system_page_size - 1) ||
			!is_power_of_2(logfile_log_page_size)) {
		ntfs_error(vi->i_sb, "LogFile uses unsupported page size.");
		return false;
	}
	/*
	 * We must be either at !pos (1st restart page) or at pos = system page
	 * size (2nd restart page).
	 */
	if (pos && pos != logfile_system_page_size) {
		ntfs_error(vi->i_sb, "Found restart area in incorrect position in LogFile.");
		return false;
	}
	/* Replay supports the same on-disk log versions as ntfs3. */
	if (!((le16_to_cpu(rp->major_ver) == 1 &&
	       le16_to_cpu(rp->minor_ver) <= 1) ||
	      (le16_to_cpu(rp->major_ver) == 2 &&
	       le16_to_cpu(rp->minor_ver) == 0))) {
		ntfs_error(vi->i_sb,
			"LogFile version %i.%i is not supported.",
			(int)le16_to_cpu(rp->major_ver),
			(int)le16_to_cpu(rp->minor_ver));
		return false;
	}
	/*
	 * If chkdsk has been run the restart page may not be protected by an
	 * update sequence array.
	 */
	if (ntfs_is_chkd_record(rp->magic) && !le16_to_cpu(rp->usa_count)) {
		have_usa = false;
		goto skip_usa_checks;
	}
	/* Verify the size of the update sequence array. */
	usa_count = 1 + (logfile_system_page_size >> NTFS_BLOCK_SIZE_BITS);
	if (usa_count != le16_to_cpu(rp->usa_count)) {
		ntfs_error(vi->i_sb,
			"LogFile restart page specifies inconsistent update sequence array count.");
		return false;
	}
	/* Verify the position of the update sequence array. */
	usa_ofs = le16_to_cpu(rp->usa_ofs);
	usa_end = usa_ofs + usa_count * sizeof(u16);
	if (usa_ofs < sizeof(struct restart_page_header) ||
			usa_end > NTFS_BLOCK_SIZE - sizeof(u16)) {
		ntfs_error(vi->i_sb,
			"LogFile restart page specifies inconsistent update sequence array offset.");
		return false;
	}
skip_usa_checks:
	/*
	 * Verify the position of the restart area.  It must be:
	 *	- aligned to 8-byte boundary,
	 *	- after the update sequence array, and
	 *	- within the system page size.
	 */
	ra_ofs = le16_to_cpu(rp->restart_area_offset);
	if (ra_ofs & 7 || (have_usa ? ra_ofs < usa_end :
			ra_ofs < sizeof(struct restart_page_header)) ||
			ra_ofs > logfile_system_page_size) {
		ntfs_error(vi->i_sb,
			"LogFile restart page specifies inconsistent restart area offset.");
		return false;
	}
	/*
	 * Only restart pages modified by chkdsk are allowed to have chkdsk_lsn
	 * set.
	 */
	if (!ntfs_is_chkd_record(rp->magic) && le64_to_cpu(rp->chkdsk_lsn)) {
		ntfs_error(vi->i_sb,
			"LogFile restart page is not modified by chkdsk but a chkdsk LSN is specified.");
		return false;
	}
	ntfs_debug("Done.");
	return true;
}

/*
 * ntfs_check_restart_area - check the restart area for consistency
 * @vi:		LogFile inode to which the restart page belongs
 * @rp:		restart page whose restart area to check
 *
 * Check the restart area of the restart page @rp for consistency and return
 * 'true' if it is consistent and 'false' otherwise.
 *
 * This function assumes that the restart page header has already been
 * consistency checked.
 *
 * This function only needs NTFS_BLOCK_SIZE bytes in @rp, i.e. it does not
 * require the full restart page.
 */
static bool ntfs_check_restart_area(struct inode *vi, struct restart_page_header *rp)
{
	u64 file_size;
	struct restart_area *ra;
	u32 ra_ofs, ra_len, ca_ofs;
	u8 fs_bits;

	ntfs_debug("Entering.");
	ra_ofs = le16_to_cpu(rp->restart_area_offset);
	ra = (struct restart_area *)((u8 *)rp + ra_ofs);
	/*
	 * Everything before ra->file_size must be before the first word
	 * protected by an update sequence number.  This ensures that it is
	 * safe to access ra->client_array_offset.
	 */
	if (ra_ofs + offsetof(struct restart_area, file_size) >
			NTFS_BLOCK_SIZE - sizeof(u16)) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies inconsistent file offset.");
		return false;
	}
	/*
	 * Now that we can access ra->client_array_offset, make sure everything
	 * up to the log client array is before the first word protected by an
	 * update sequence number.  This ensures we can access all of the
	 * restart area elements safely.  Also, the client array offset must be
	 * aligned to an 8-byte boundary.
	 */
	ca_ofs = le16_to_cpu(ra->client_array_offset);
	if (((ca_ofs + 7) & ~7) != ca_ofs ||
			ra_ofs + ca_ofs > NTFS_BLOCK_SIZE - sizeof(u16)) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies inconsistent client array offset.");
		return false;
	}
	/*
	 * The restart area must end within the system page size both when
	 * calculated manually and as specified by ra->restart_area_length.
	 * Also, the calculated length must not exceed the specified length.
	 */
	ra_len = ca_ofs + le16_to_cpu(ra->log_clients) *
			sizeof(struct log_client_record);
	if (ra_ofs + ra_len > le32_to_cpu(rp->system_page_size) ||
			ra_ofs + le16_to_cpu(ra->restart_area_length) >
			le32_to_cpu(rp->system_page_size) ||
			ra_len > le16_to_cpu(ra->restart_area_length)) {
		ntfs_error(vi->i_sb,
			"LogFile restart area is out of bounds of the system page size specified by the restart page header and/or the specified restart area length is inconsistent.");
		return false;
	}
	/*
	 * The ra->client_free_list and ra->client_in_use_list must be either
	 * LOGFILE_NO_CLIENT or less than ra->log_clients or they are
	 * overflowing the client array.
	 */
	if ((ra->client_free_list != LOGFILE_NO_CLIENT &&
			le16_to_cpu(ra->client_free_list) >=
			le16_to_cpu(ra->log_clients)) ||
			(ra->client_in_use_list != LOGFILE_NO_CLIENT &&
			le16_to_cpu(ra->client_in_use_list) >=
			le16_to_cpu(ra->log_clients))) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies overflowing client free and/or in use lists.");
		return false;
	}
	/*
	 * Check ra->seq_number_bits against ra->file_size for consistency.
	 * We cannot just use ffs() because the file size is not a power of 2.
	 */
	file_size = le64_to_cpu(ra->file_size);
	fs_bits = 0;
	while (file_size) {
		file_size >>= 1;
		fs_bits++;
	}
	if (le32_to_cpu(ra->seq_number_bits) != 67 - fs_bits) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies inconsistent sequence number bits.");
		return false;
	}
	/* The log record header length must be a multiple of 8. */
	if (((le16_to_cpu(ra->log_record_header_length) + 7) & ~7) !=
			le16_to_cpu(ra->log_record_header_length)) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies inconsistent log record header length.");
		return false;
	}
	/* Dito for the log page data offset. */
	if (((le16_to_cpu(ra->log_page_data_offset) + 7) & ~7) !=
			le16_to_cpu(ra->log_page_data_offset)) {
		ntfs_error(vi->i_sb,
			"LogFile restart area specifies inconsistent log page data offset.");
		return false;
	}
	ntfs_debug("Done.");
	return true;
}

/*
 * ntfs_check_log_client_array - check the log client array for consistency
 * @vi:		LogFile inode to which the restart page belongs
 * @rp:		restart page whose log client array to check
 *
 * Check the log client array of the restart page @rp for consistency and
 * return 'true' if it is consistent and 'false' otherwise.
 *
 * This function assumes that the restart page header and the restart area have
 * already been consistency checked.
 *
 * Unlike ntfs_check_restart_page_header() and ntfs_check_restart_area(), this
 * function needs @rp->system_page_size bytes in @rp, i.e. it requires the full
 * restart page and the page must be multi sector transfer deprotected.
 */
static bool ntfs_check_log_client_array(struct inode *vi,
		struct restart_page_header *rp)
{
	struct restart_area *ra;
	struct log_client_record *client_array, *client_record;
	u16 nr_clients, idx;
	bool in_free_list, idx_is_first;

	ntfs_debug("Entering.");
	ra = (struct restart_area *)((u8 *)rp + le16_to_cpu(rp->restart_area_offset));
	client_array = (struct log_client_record *)((u8 *)ra +
			le16_to_cpu(ra->client_array_offset));
	/*
	 * Check the ra->client_free_list first and then check the
	 * ra->client_in_use_list.  Check each of the log client records in
	 * each of the lists and check that the array does not overflow the
	 * ra->log_clients value.  Also keep track of the number of records
	 * visited as there cannot be more than ra->log_clients records and
	 * that way we detect eventual loops in within a list.
	 */
	nr_clients = le16_to_cpu(ra->log_clients);
	idx = le16_to_cpu(ra->client_free_list);
	in_free_list = true;
check_list:
	for (idx_is_first = true; idx != LOGFILE_NO_CLIENT_CPU; nr_clients--,
			idx = le16_to_cpu(client_record->next_client)) {
		if (!nr_clients || idx >= le16_to_cpu(ra->log_clients))
			goto err_out;
		/* Set @client_record to the current log client record. */
		client_record = client_array + idx;
		/* The first log client record must not have a prev_client. */
		if (idx_is_first) {
			if (client_record->prev_client != LOGFILE_NO_CLIENT)
				goto err_out;
			idx_is_first = false;
		}
	}
	/* Switch to and check the in use list if we just did the free list. */
	if (in_free_list) {
		in_free_list = false;
		idx = le16_to_cpu(ra->client_in_use_list);
		goto check_list;
	}
	ntfs_debug("Done.");
	return true;
err_out:
	ntfs_error(vi->i_sb, "LogFile log client array is corrupt.");
	return false;
}

/*
 * ntfs_check_and_load_restart_page - check the restart page for consistency
 * @vi:		LogFile inode to which the restart page belongs
 * @rp:		restart page to check
 * @pos:	position in @vi at which the restart page resides
 * @wrp:	[OUT] copy of the multi sector transfer deprotected restart page
 * @lsn:	[OUT] set to the current logfile lsn on success
 *
 * Check the restart page @rp for consistency and return 0 if it is consistent
 * and -errno otherwise.  The restart page may have been modified by chkdsk in
 * which case its magic is CHKD instead of RSTR.
 *
 * This function only needs NTFS_BLOCK_SIZE bytes in @rp, i.e. it does not
 * require the full restart page.
 *
 * If @wrp is not NULL, on success, *@wrp will point to a buffer containing a
 * copy of the complete multi sector transfer deprotected page.  On failure,
 * *@wrp is undefined.
 *
 * Simillarly, if @lsn is not NULL, on success *@lsn will be set to the current
 * logfile lsn according to this restart page.  On failure, *@lsn is undefined.
 *
 * The following error codes are defined:
 *	-EINVAL	- The restart page is inconsistent.
 *	-ENOMEM	- Not enough memory to load the restart page.
 *	-EIO	- Failed to reading from LogFile.
 */
static int ntfs_check_and_load_restart_page(struct inode *vi,
		struct restart_page_header *rp, s64 pos, struct restart_page_header **wrp,
		s64 *lsn)
{
	struct restart_area *ra;
	struct restart_page_header *trp;
	int size, err;

	ntfs_debug("Entering.");
	/* Check the restart page header for consistency. */
	if (!ntfs_check_restart_page_header(vi, rp, pos)) {
		/* Error output already done inside the function. */
		return -EINVAL;
	}
	/* Check the restart area for consistency. */
	if (!ntfs_check_restart_area(vi, rp)) {
		/* Error output already done inside the function. */
		return -EINVAL;
	}
	ra = (struct restart_area *)((u8 *)rp + le16_to_cpu(rp->restart_area_offset));
	/*
	 * Allocate a buffer to store the whole restart page so we can multi
	 * sector transfer deprotect it.
	 */
	trp = kvzalloc(le32_to_cpu(rp->system_page_size), GFP_NOFS);
	if (!trp) {
		ntfs_error(vi->i_sb, "Failed to allocate memory for LogFile restart page buffer.");
		return -ENOMEM;
	}
	/*
	 * Read the whole of the restart page into the buffer.  If it fits
	 * completely inside @rp, just copy it from there.  Otherwise map all
	 * the required pages and copy the data from them.
	 */
	size = PAGE_SIZE - (pos & ~PAGE_MASK);
	if (size >= le32_to_cpu(rp->system_page_size)) {
		memcpy(trp, rp, le32_to_cpu(rp->system_page_size));
	} else {
		pgoff_t idx;
		struct folio *folio;
		int have_read, to_read;

		/* First copy what we already have in @rp. */
		memcpy(trp, rp, size);
		/* Copy the remaining data one page at a time. */
		have_read = size;
		to_read = le32_to_cpu(rp->system_page_size) - size;
		idx = (pos + size) >> PAGE_SHIFT;
		do {
			folio = ntfs_read_metadata_folio(vi->i_mapping, idx);
			if (IS_ERR(folio)) {
				ntfs_error(vi->i_sb, "Error mapping LogFile page (index %lu).",
						idx);
				err = PTR_ERR(folio);
				if (err != -EIO && err != -ENOMEM)
					err = -EIO;
				goto err_out;
			}
			size = min_t(int, to_read, PAGE_SIZE);
			memcpy((u8 *)trp + have_read, folio_address(folio), size);
			folio_put(folio);
			have_read += size;
			to_read -= size;
			idx++;
		} while (to_read > 0);
	}
	/*
	 * Perform the multi sector transfer deprotection on the buffer if the
	 * restart page is protected.
	 */
	if ((!ntfs_is_chkd_record(trp->magic) || le16_to_cpu(trp->usa_count)) &&
	    post_read_mst_fixup((struct ntfs_record *)trp, le32_to_cpu(rp->system_page_size))) {
		/*
		 * A multi sector transfer error was detected.  We only need to
		 * abort if the restart page contents exceed the multi sector
		 * transfer fixup of the first sector.
		 */
		if (le16_to_cpu(rp->restart_area_offset) +
				le16_to_cpu(ra->restart_area_length) >
				NTFS_BLOCK_SIZE - sizeof(u16)) {
			ntfs_error(vi->i_sb,
				"Multi sector transfer error detected in LogFile restart page.");
			err = -EINVAL;
			goto err_out;
		}
	}
	/*
	 * If the restart page is modified by chkdsk or there are no active
	 * logfile clients, the logfile is consistent.  Otherwise, need to
	 * check the log client records for consistency, too.
	 */
	err = 0;
	if (ntfs_is_rstr_record(rp->magic) &&
			ra->client_in_use_list != LOGFILE_NO_CLIENT) {
		if (!ntfs_check_log_client_array(vi, trp)) {
			err = -EINVAL;
			goto err_out;
		}
	}
	if (lsn) {
		if (ntfs_is_rstr_record(rp->magic))
			*lsn = le64_to_cpu(ra->current_lsn);
		else /* if (ntfs_is_chkd_record(rp->magic)) */
			*lsn = le64_to_cpu(rp->chkdsk_lsn);
	}
	ntfs_debug("Done.");
	if (wrp)
		*wrp = trp;
	else {
err_out:
		kvfree(trp);
	}
	return err;
}

/*
 * ntfs_restart_record_is_durable - is a restart page's checkpoint on disk?
 * @log_vi:	LogFile inode the restart page belongs to
 * @rp:		restart page whose client restart record should be probed
 *
 * A volume can crash after NTFS has written a fresh restart page that points at
 * a new checkpoint but before that checkpoint record (and the log pages leading
 * up to it) have been flushed.  The newer restart page then references a
 * client_restart_lsn that sits past the durable tail of the log, so the record
 * it names simply is not there.  Recovery must fall back to the older restart
 * page in that case, and this probe lets ntfs_check_logfile() detect it: read
 * the client restart record the same way the replay analysis will.
 *
 * Returns true if the record is present (or if there is nothing to replay for
 * this client), false if it is missing/unreadable.  Any failure to build a
 * usable layout is treated as "durable" so this probe never refuses a page the
 * caller would otherwise have accepted.
 */
static bool ntfs_restart_record_is_durable(struct inode *log_vi,
		const struct restart_page_header *rp)
{
	const struct restart_area *ra;
	const struct log_client_record *client_array;
	const struct log_client_record *client_record;
	struct ntfs_logfile_layout layout;
	struct ntfs_lfs_record_hdr hdr;
	void *payload = NULL;
	u32 payload_len = 0;
	u16 client_idx;
	u64 lsn;
	int err;

	if (!log_vi || !rp || !ntfs_is_rstr_record(rp->magic))
		return true;

	memset(&layout, 0, sizeof(layout));
	ra = (const struct restart_area *)((const u8 *)rp +
			le16_to_cpu(rp->restart_area_offset));

	layout.page_size = le32_to_cpu(rp->log_page_size);
	if (!is_power_of_2(layout.page_size) ||
	    layout.page_size < NTFS_BLOCK_SIZE)
		return true;
	layout.page_mask = layout.page_size - 1;
	layout.log_size = le64_to_cpu(ra->file_size);
	layout.first_page = le16_to_cpu(rp->major_ver) >= 2 ?
		0x22ULL * layout.page_size : 4ULL * layout.page_size;
	layout.seq_num_bits = le32_to_cpu(ra->seq_number_bits);
	if (!layout.seq_num_bits || layout.seq_num_bits >= 64)
		return true;
	layout.file_data_bits = 64 - layout.seq_num_bits;
	layout.record_header_len = le16_to_cpu(ra->log_record_header_length);
	layout.data_off = le16_to_cpu(ra->log_page_data_offset);
	layout.current_lsn = le64_to_cpu(ra->current_lsn);

	if (!layout.log_size || layout.log_size > i_size_read(log_vi) ||
	    layout.first_page >= layout.log_size ||
	    layout.record_header_len < sizeof(struct ntfs_lfs_record_hdr) ||
	    layout.data_off >= layout.page_size)
		return true;

	client_array = (const struct log_client_record *)((const u8 *)ra +
			le16_to_cpu(ra->client_array_offset));
	client_idx = le16_to_cpu(ra->client_in_use_list);
	if (client_idx == LOGFILE_NO_CLIENT_CPU)
		return true;
	if (client_idx >= le16_to_cpu(ra->log_clients))
		return true;

	client_record = client_array + client_idx;
	layout.oldest_lsn = le64_to_cpu(client_record->oldest_lsn);
	layout.client_seq = le16_to_cpu(client_record->seq_number);
	layout.client_idx = client_idx;
	lsn = le64_to_cpu(client_record->client_restart_lsn);
	if (!lsn)
		return true;

	err = ntfs_log_load_tail_copies(log_vi, &layout);
	if (err)
		return false;

	err = ntfs_log_read_client_record(log_vi, &layout, lsn, &hdr,
			&payload, &payload_len);
	if (err)
		return false;
	kfree(payload);
	return true;
}

/*
 * ntfs_check_logfile - check the journal for consistency
 * @log_vi:	struct inode of loaded journal LogFile to check
 * @rp:		[OUT] on success this is a copy of the current restart page
 * @restart_pos:	[OUT] offset of the selected restart page, or NULL
 *
 * Check the LogFile journal for consistency and return 'true' if it is
 * consistent and 'false' if not.  On success, the current restart page is
 * returned in *@rp.  Caller must call kvfree(*@rp) when finished with it.
 *
 * At present we only check the two restart pages and ignore the log record
 * pages.
 *
 * Note that the MstProtected flag is not set on the LogFile inode and hence
 * when reading pages they are not deprotected.  This is because we do not know
 * if the LogFile was created on a system with a different page size to ours
 * yet and mst deprotection would fail if our page size is smaller.
 */
bool ntfs_check_logfile(struct inode *log_vi, struct restart_page_header **rp,
		u64 *restart_pos)
{
	s64 size, pos;
	s64 rstr1_lsn, rstr2_lsn;
	u64 selected_pos = 0;
	struct ntfs_volume *vol = NTFS_SB(log_vi->i_sb);
	struct address_space *mapping = log_vi->i_mapping;
	struct folio *folio = NULL;
	u8 *kaddr = NULL, *kbase = NULL;
	struct restart_page_header *rstr1_ph = NULL;
	struct restart_page_header *rstr2_ph = NULL;
	int log_page_size, err;
	bool logfile_is_empty = true;
	u8 log_page_bits;

	ntfs_debug("Entering.");
	/* An empty LogFile must have been clean before it got emptied. */
	if (NVolLogFileEmpty(vol))
		goto is_empty;
	size = i_size_read(log_vi);
	/* Make sure the file doesn't exceed the maximum allowed size. */
	if (size > MaxLogFileSize)
		size = MaxLogFileSize;
	/*
	 * Truncate size to a multiple of the page cache size or the default
	 * log page size if the page cache size is between the default log page
	 * log page size if the page cache size is between the default log page
	 * size and twice that.
	 */
	if (DefaultLogPageSize <= PAGE_SIZE &&
	    DefaultLogPageSize * 2 <= PAGE_SIZE)
		log_page_size = DefaultLogPageSize;
	else
		log_page_size = PAGE_SIZE;
	/*
	 * Use ntfs_ffs() instead of ffs() to enable the compiler to
	 * optimize log_page_size and log_page_bits into constants.
	 */
	log_page_bits = ntfs_ffs(log_page_size) - 1;
	size &= ~(s64)(log_page_size - 1);
	/*
	 * Ensure the log file is big enough to store at least the two restart
	 * pages and the minimum number of log record pages.
	 */
	if (size < log_page_size * 2 || (size - log_page_size * 2) >>
			log_page_bits < MinLogRecordPages) {
		ntfs_error(vol->sb, "LogFile is too small.");
		return false;
	}
	/*
	 * Read through the file looking for a restart page.  Since the restart
	 * page header is at the beginning of a page we only need to search at
	 * what could be the beginning of a page (for each page size) rather
	 * than scanning the whole file byte by byte.  If all potential places
	 * contain empty and uninitialzed records, the log file can be assumed
	 * to be empty.
	 */
	for (pos = 0; pos < size; pos <<= 1) {
		pgoff_t idx = pos >> PAGE_SHIFT;

		if (!folio || folio->index != idx) {
			if (folio) {
				kunmap_local(kbase);
				folio_put(folio);
			}
			folio = ntfs_read_metadata_folio(mapping, idx);
			if (IS_ERR(folio)) {
				ntfs_error(vol->sb, "Error mapping LogFile page (index %lu).",
						idx);
				goto err_out;
			}
			kbase = kmap_local_folio(folio, 0);
		}
		kaddr = kbase + (pos & ~PAGE_MASK);
		/*
		 * A non-empty block means the logfile is not empty while an
		 * empty block after a non-empty block has been encountered
		 * means we are done.
		 */
		if (!ntfs_is_empty_recordp((__le32 *)kaddr))
			logfile_is_empty = false;
		else if (!logfile_is_empty)
			break;
		/*
		 * A log record page means there cannot be a restart page after
		 * this so no need to continue searching.
		 */
		if (ntfs_is_rcrd_recordp((__le32 *)kaddr))
			break;
		/* If not a (modified by chkdsk) restart page, continue. */
		if (!ntfs_is_rstr_recordp((__le32 *)kaddr) &&
				!ntfs_is_chkd_recordp((__le32 *)kaddr)) {
			if (!pos)
				pos = NTFS_BLOCK_SIZE >> 1;
			continue;
		}
		/*
		 * Check the (modified by chkdsk) restart page for consistency
		 * and get a copy of the complete multi sector transfer
		 * deprotected restart page.
		 */
		err = ntfs_check_and_load_restart_page(log_vi,
				(struct restart_page_header *)kaddr, pos,
				!rstr1_ph ? &rstr1_ph : &rstr2_ph,
				!rstr1_ph ? &rstr1_lsn : &rstr2_lsn);
		if (!err) {
			if (!rstr2_ph)
				selected_pos = pos;
			/*
			 * If we have now found the first (modified by chkdsk)
			 * restart page, continue looking for the second one.
			 */
			if (!pos) {
				pos = NTFS_BLOCK_SIZE >> 1;
				continue;
			}
			/*
			 * We have now found the second (modified by chkdsk)
			 * restart page, so we can stop looking.
			 */
			break;
		}
		/*
		 * Error output already done inside the function.  Note, we do
		 * not abort if the restart page was invalid as we might still
		 * find a valid one further in the file.
		 */
		if (err != -EINVAL) {
			kunmap_local(kbase);
			folio_put(folio);
			goto err_out;
		}
		/* Continue looking. */
		if (!pos)
			pos = NTFS_BLOCK_SIZE >> 1;
	}
	if (folio) {
		kunmap_local(kbase);
		folio_put(folio);
	}
	if (logfile_is_empty) {
		NVolSetLogFileEmpty(vol);
is_empty:
		ntfs_debug("Done.  (LogFile is empty.)");
		return true;
	}
	if (!rstr1_ph) {
		ntfs_error(vol->sb,
			"Did not find any restart pages in LogFile and it was not empty.");
		return false;
	}
	/*
	 * If both restart pages were found, use the more recent one -- but only
	 * if its checkpoint actually reached the disk.  A volume that crashed
	 * after the newer restart page was written but before its checkpoint
	 * record was flushed leaves that page referencing an LSN past the
	 * durable tail of the log. Recovery must then fall back to the older
	 * restart page, whose checkpoint is still present.
	 */
	if (rstr2_ph) {
		struct restart_page_header *newer, *older;

		if (rstr2_lsn > rstr1_lsn) {
			newer = rstr2_ph;
			older = rstr1_ph;
		} else {
			newer = rstr1_ph;
			older = rstr2_ph;
		}

		if (!ntfs_restart_record_is_durable(log_vi, newer) &&
		    ntfs_restart_record_is_durable(log_vi, older)) {
			ntfs_debug("More recent restart page is not durable; falling back to the older one.");
			swap(newer, older);
		}
		if (newer == rstr2_ph)
			selected_pos = pos;
		rstr1_ph = newer;
		kvfree(older);
	}
	/* All consistency checks passed. */
	if (restart_pos)
		*restart_pos = selected_pos;
	if (rp)
		*rp = rstr1_ph;
	else
		kvfree(rstr1_ph);
	ntfs_debug("Done.");
	return true;
err_out:
	kvfree(rstr1_ph);
	return false;
}

/*
 * ntfs_empty_logfile - empty the contents of the LogFile journal
 * @log_vi:	struct inode of loaded journal LogFile to empty
 *
 * Empty the contents of the LogFile journal @log_vi and return 'true' on
 * success and 'false' on error.
 *
 * The caller must have checked the journal with ntfs_check_logfile().  A dirty
 * journal may only be discarded at the user's explicit request. In that case
 * the caller must keep the volume dirty so that it is not mistaken for a
 * successfully recovered filesystem.
 */
bool ntfs_empty_logfile(struct inode *log_vi)
{
	s64 vcn, end_vcn;
	struct ntfs_inode *log_ni = NTFS_I(log_vi);
	struct ntfs_volume *vol = log_ni->vol;
	struct super_block *sb = vol->sb;
	struct runlist_element *rl;
	unsigned long flags;
	int err;
	bool should_wait = true;
	char *empty_buf = NULL;
	struct file_ra_state *ra = NULL;

	ntfs_debug("Entering.");
	if (NVolLogFileEmpty(vol)) {
		ntfs_debug("Done.");
		return true;
	}

	/*
	 * We cannot use ntfs_attr_set() because we may be still in the middle
	 * of a mount operation.  Thus we do the emptying by hand by first
	 * zapping the page cache pages for the LogFile/DATA attribute and
	 * then emptying each of the buffers in each of the clusters specified
	 * by the runlist by hand.
	 */
	vcn = 0;
	read_lock_irqsave(&log_ni->size_lock, flags);
	end_vcn = (log_ni->initialized_size + vol->cluster_size_mask) >>
			vol->cluster_size_bits;
	read_unlock_irqrestore(&log_ni->size_lock, flags);
	truncate_inode_pages(log_vi->i_mapping, 0);
	down_write(&log_ni->runlist.lock);
	rl = log_ni->runlist.rl;
	if (unlikely(!rl || vcn < rl->vcn || !rl->length)) {
map_vcn:
		err = ntfs_map_runlist_nolock(log_ni, vcn, NULL);
		if (err) {
			ntfs_error(sb, "Failed to map runlist fragment (error %d).", -err);
			goto err;
		}
		rl = log_ni->runlist.rl;
	}
	/* Seek to the runlist element containing @vcn. */
	while (rl->length && vcn >= rl[1].vcn)
		rl++;

	err = -ENOMEM;
	empty_buf = kvzalloc(vol->cluster_size, GFP_NOFS);
	if (!empty_buf)
		goto err;

	memset(empty_buf, 0xff, vol->cluster_size);

	ra = kzalloc_obj(*ra, GFP_NOFS);
	if (!ra)
		goto err;

	file_ra_state_init(ra, sb->s_bdev->bd_mapping);
	do {
		s64 lcn;
		loff_t start, end;
		s64 len;

		/*
		 * If this run is not mapped map it now and start again as the
		 * runlist will have been updated.
		 */
		lcn = rl->lcn;
		if (unlikely(lcn == LCN_RL_NOT_MAPPED)) {
			vcn = rl->vcn;
			kvfree(empty_buf);
			empty_buf = NULL;
			kfree(ra);
			ra = NULL;
			goto map_vcn;
		}
		/* If this run is not valid abort with an error. */
		if (unlikely(!rl->length || lcn < LCN_HOLE))
			goto rl_err;
		/* Skip holes. */
		if (lcn == LCN_HOLE)
			continue;
		start = NTFS_CLU_TO_B(vol, lcn);
		len = rl->length;
		if (rl[1].vcn > end_vcn)
			len = end_vcn - rl->vcn;
		end = NTFS_CLU_TO_B(vol, lcn + len);

		page_cache_sync_readahead(sb->s_bdev->bd_mapping, ra, NULL,
			start >> PAGE_SHIFT, (end - start) >> PAGE_SHIFT);

		do {
			err = ntfs_bdev_write(sb, empty_buf, start,
						  vol->cluster_size);
			if (err) {
				ntfs_error(sb, "ntfs_dev_write failed, err : %d\n", err);
				goto io_err;
			}

			/*
			 * Submit the buffer and wait for i/o to complete but
			 * only for the first buffer so we do not miss really
			 * serious i/o errors.  Once the first buffer has
			 * completed ignore errors afterwards as we can assume
			 * that if one buffer worked all of them will work.
			 */
			if (should_wait) {
				should_wait = false;
				err = filemap_write_and_wait_range(sb->s_bdev->bd_mapping,
						start, start + vol->cluster_size);
				if (err)
					goto io_err;
			}
			start += vol->cluster_size;
		} while (start < end);
	} while ((++rl)->vcn < end_vcn);
	/*
	 * With clusters smaller than a page, a dirtied block device folio also
	 * holds neighbouring clusters as they were read above.  Write it back
	 * before the volume becomes writable, so that it cannot later overwrite
	 * newer data written to a neighbour through its owner's mapping, and
	 * drop the cached copies of the neighbours, which would then be stale.
	 */
	err = sync_blockdev(sb->s_bdev);
	if (err)
		goto io_err;
	invalidate_bdev(sb->s_bdev);
	up_write(&log_ni->runlist.lock);
	kvfree(empty_buf);
	kfree(ra);
	truncate_inode_pages(log_vi->i_mapping, 0);
	/* Set the flag so we do not have to do it again on remount. */
	NVolSetLogFileEmpty(vol);
	ntfs_debug("Done.");
	return true;
io_err:
	ntfs_error(sb, "Failed to write buffer.  Unmount and run chkdsk.");
	goto dirty_err;
rl_err:
	ntfs_error(sb, "Runlist is corrupt.  Unmount and run chkdsk.");
dirty_err:
	NVolSetErrors(vol);
	err = -EIO;
err:
	kvfree(empty_buf);
	kfree(ra);
	up_write(&log_ni->runlist.lock);
	ntfs_error(sb, "Failed to fill LogFile with 0xff bytes (error %d).",
			-err);
	return false;
}
