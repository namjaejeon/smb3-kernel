// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * NTFS $LogFile recording codec.
 *
 * This file builds canonical version 1.1 restart pages, checkpoint tables,
 * and RCRD images.  It also owns the journal writer
 * lifecycle and the semantic record helpers used by metadata mutation paths.
 */

#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/iomap.h>
#include <linux/log2.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/random.h>
#include <linux/sched/cputime.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/wait_bit.h>
#include <linux/writeback.h>

#include "attrib.h"
#include "logfile_internal.h"
#include "ntfs.h"

#define ntfs_log_kvmemdup kvmemdup

/* Version 1.1 reserves four pages before the circular RCRD area. */
#define NTFS_LOG_V1_MINOR	1
#define NTFS_LOG_V1_MAJOR	1
#define NTFS_LOG_CLIENT_ARRAY_OFF 0x40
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
#define NTFS_LOG_DEFERRED_FLUSH_MS	100

/* Buffered operations finish without imposing an fsync on every syscall. */
static bool journal_async_commit = true;
module_param(journal_async_commit, bool, 0444);
MODULE_PARM_DESC(journal_async_commit,
	"Batch buffered journal commits (default Y; N forces synchronous commits)");

static bool journal_mft_fold;
module_param(journal_mft_fold, bool, 0444);
MODULE_PARM_DESC(journal_mft_fold,
	"EXPERIMENTAL MFT folding; may break native NTFS replay");

/* Match JBD2's default maximum running-transaction age. */
static unsigned int journal_commit_interval = 5;
module_param(journal_commit_interval, uint, 0444);
MODULE_PARM_DESC(journal_commit_interval,
	"Maximum buffered journal commit age in seconds (default 5)");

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

static int ntfs_log_prepare_record_buffer(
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

static struct address_space *ntfs_log_bdev_mapping(struct super_block *sb)
{
	return sb->s_bdev->bd_mapping;
}

/* flush_lock must be held. Only the detached batch writes device pages. */
static void ntfs_log_note_bdev_range(struct ntfs_log *log,
		u64 start, u32 bytes)
{
	u64 end;

	if (!bytes || check_add_overflow(start, (u64)bytes, &end) ||
		!end) {
		log->pending_bdev_range_valid = true;
		log->pending_bdev_range_full = true;
		return;
	}
	if (!log->pending_bdev_range_valid) {
		log->pending_bdev_start = start;
		log->pending_bdev_end = end;
		log->pending_bdev_range_valid = true;
		log->pending_bdev_range_full = false;
		return;
	}
	if (log->pending_bdev_range_full)
		return;
	log->pending_bdev_start = min(log->pending_bdev_start, start);
	log->pending_bdev_end = max(log->pending_bdev_end, end);
}

/*
 * Flush only pages belonging to $LogFile.  The recording path writes log
 * pages through the block-device mapping, so sync_blockdev() is correct but
 * needlessly scans every dirty page on the device (including unrelated home
 * metadata).  The caller still issues the device cache flush separately. This
 * helper only makes the pending log pages reach the request queue.
 *
 * append_lock is not required.  The runlist is protected independently and
 * remains stable for the lifetime of the mounted $LogFile inode.
 */
static int ntfs_log_sync_logfile_pages(struct ntfs_log *log)
{
	struct ntfs_inode *log_ni;
	struct address_space *mapping;
	struct runlist_element *rl;
	struct ntfs_volume *vol;
	int err = 0;

	if (!log || !log->vol || !log->vol->logfile_ino)
		return -EINVAL;
	vol = log->vol;
	log_ni = NTFS_I(vol->logfile_ino);
	mapping = ntfs_log_bdev_mapping(vol->sb);
	if (log->pending_bdev_range_valid &&
	    !log->pending_bdev_range_full) {
		u64 start = log->pending_bdev_start;
		u64 end = log->pending_bdev_end;

		if (end > start)
			err = filemap_write_and_wait_range(mapping, start, end - 1);
		else
			err = -EOVERFLOW;
		if (!err) {
			log->pending_bdev_range_valid = false;
			log->pending_bdev_range_full = false;
		}
		return err;
	}

	down_read(&log_ni->runlist.lock);
	for (rl = log_ni->runlist.rl; rl && rl->length; rl++) {
		u64 start;
		u64 bytes;
		u64 end;

		if (rl->lcn < 0 || rl->length < 0 ||
		    (u64)rl->lcn > (U64_MAX >> vol->cluster_size_bits) ||
		    (u64)rl->length > (U64_MAX >> vol->cluster_size_bits)) {
			err = -EIO;
			break;
		}
		start = (u64)rl->lcn << vol->cluster_size_bits;
		bytes = (u64)rl->length << vol->cluster_size_bits;
		if (!bytes || check_add_overflow(start, bytes, &end) || !end) {
			err = -EOVERFLOW;
			break;
		}
		err = filemap_write_and_wait_range(mapping, start, end - 1);
		if (err)
			break;
	}
	up_read(&log_ni->runlist.lock);
	if (!err) {
		log->pending_bdev_range_valid = false;
		log->pending_bdev_range_full = false;
	}
	return err;
}

static void ntfs_log_abort_writer(struct ntfs_log *log, int err)
{
	if (!log || log->aborted)
		return;

	log->aborted = true;
	log->running = false;
	wake_up_all(&log->durable_wait);
	NVolSetErrors(log->vol);
	NVolSetShutdown(log->vol);
	log->vol->sb->s_flags |= SB_RDONLY;
	ntfs_error(log->vol->sb, "$LogFile writer aborted (error %d).", -err);
}

static bool ntfs_log_lsn_before_eq(const struct ntfs_logfile_layout *layout,
		u64 first_lsn, u64 second_lsn)
{
	u64 sequence_mask;
	u64 first_sequence;
	u64 second_sequence;
	u64 sequence_delta;

	first_sequence = first_lsn >> layout->file_data_bits;
	second_sequence = second_lsn >> layout->file_data_bits;
	if (first_sequence == second_sequence)
		return first_lsn <= second_lsn;
	sequence_mask = (1ULL << layout->seq_num_bits) - 1;
	sequence_delta = (second_sequence - first_sequence) & sequence_mask;
	return sequence_delta && sequence_delta <= sequence_mask / 2;
}

static bool ntfs_log_lsn_reached(const struct ntfs_log *log,
		u64 required_lsn)
{
	u64 durable_lsn = READ_ONCE(log->durable_lsn);

	return !required_lsn || (durable_lsn &&
		ntfs_log_lsn_before_eq(&log->layout, required_lsn,
			durable_lsn));
}

static bool ntfs_log_lsn_in_writer_epoch(struct ntfs_log *log, u64 required_lsn)
{
	u64 head_lsn;
	bool in_epoch;

	mutex_lock(&log->append_lock);
	head_lsn = log->head_lsn;
	in_epoch = log->oldest_lsn && head_lsn &&
		ntfs_log_lsn_before_eq(&log->layout, log->oldest_lsn, required_lsn) &&
		ntfs_log_lsn_before_eq(&log->layout, required_lsn, head_lsn);
	mutex_unlock(&log->append_lock);
	return in_epoch;
}

static int ntfs_log_flush_group(struct ntfs_log *log, u64 required_lsn,
		bool allow_delay, bool *flushed);
static void ntfs_log_aggregate_reset(struct ntfs_log *log);
static void ntfs_log_promote_deferred(struct ntfs_log *log,
		const unsigned long *batch_retired);

/* Capture the tail under append_lock. Never wait while holding that lock. */
static int ntfs_log_flush_volume(struct ntfs_volume *vol, bool *flushed)
{
	struct ntfs_log *log;
	u64 lsn;
	int err = 0;

	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log)
		goto out;
	mutex_lock(&log->append_lock);
	lsn = log->last_client_lsn;
	if (log->aborted)
		err = -EROFS;
	mutex_unlock(&log->append_lock);
	if (!err && lsn)
		err = ntfs_log_flush_group(log, lsn, false, flushed);
out:
	up_read(&vol->journal_lock);
	return err;
}

int ntfs_log_flush(struct ntfs_volume *vol)
{
	return ntfs_log_flush_volume(vol, NULL);
}

/**
 * ntfs_log_fsync - make the log and completed data I/O durable
 * @vol: volume being synchronized
 *
 * A batch flushed by this call includes a device preflush. Another task
 * may have started its preflush before our data I/O completed, so a batch
 * flushed by another task cannot replace this caller's device flush.
 *
 * Return: 0 on success or a negative error.
 */
int ntfs_log_fsync(struct ntfs_volume *vol)
{
	bool flushed = false;
	int err;

	err = ntfs_log_flush_volume(vol, &flushed);
	if (err || flushed)
		return err;
	return blkdev_issue_flush(vol->sb->s_bdev);
}

/**
 * ntfs_log_datasync_flush - flush data I/O covered by durable metadata
 * @vol: volume being synchronized
 *
 * Used by fdatasync when ntfs_log_inode_metadata_durable() found nothing to
 * log.  Only the completed data I/O still needs a device cache flush.
 *
 * Return: 0 on success or a negative error.
 */
int ntfs_log_datasync_flush(struct ntfs_volume *vol)
{
	ntfs_log_recording_account(NTFS_LOG_RECORDING_DATASYNC_FAST_FLUSHES, 1);
	return blkdev_issue_flush(vol->sb->s_bdev);
}

/*
 * Call after data/zero BIO completion, BEFORE appending metadata that exposes
 * it. A batch device preflush makes these writes durable before any such log
 * page can reach disk. No reference to a mutable inode mapping is retained.
 */
int ntfs_log_ordered_data(struct ntfs_log_handle *handle)
{
	struct ntfs_log *log;
	int err = 0;

	if (!handle || !handle->active || current != handle->owner)
		return -EINVAL;
	log = handle->log;
	mutex_lock(&log->append_lock);
	if (log->aborted)
		err = -EROFS;
	else
		log->pending_ordered_data = true;
	mutex_unlock(&log->append_lock);
	return err;
}

struct ntfs_ordered_io {
	struct list_head list;
	struct ntfs_log *log;
	struct completion done;
	atomic_t pending;
	atomic_t error;
	errseq_t wb_err;
};

#define NTFS_ORDERED_IO_POOL_SIZE	8

struct ntfs_ordered_ioend {
	struct work_struct work;
	struct ntfs_ordered_io *ordered;
	struct iomap_ioend *ioend;
	int error;
};

static void ntfs_ordered_io_complete(struct ntfs_ordered_io *ordered)
{
	if (atomic_dec_and_test(&ordered->pending))
		complete(&ordered->done);
}

static void ntfs_ordered_ioend_work(struct work_struct *work)
{
	struct ntfs_ordered_ioend *entry =
		container_of(work, struct ntfs_ordered_ioend, work);
	struct ntfs_ordered_io *ordered = entry->ordered;
	struct ntfs_log *log = ordered->log;
	int error = entry->error;

	if (error) {
		atomic_cmpxchg(&ordered->error, 0, error);
		/*
		 * Prevent a failed newly allocated block from being read after its
		 * folio leaves writeback but before the journal discovers the error.
		 */
		mutex_lock(&log->append_lock);
		ntfs_log_abort_writer(log, error);
		mutex_unlock(&log->append_lock);
	}
	iomap_finish_ioends(entry->ioend, error);
	mempool_free(entry, log->ordered_io_pool);
	ntfs_ordered_io_complete(ordered);
}

static void ntfs_ordered_ioend_end_io(struct bio *bio)
{
	struct iomap_ioend *ioend = iomap_ioend_from_bio(bio);
	struct ntfs_ordered_ioend *entry = ioend->io_private;

	entry->error = blk_status_to_errno(bio->bi_status);
	queue_work(entry->ordered->log->ordered_io_wq, &entry->work);
}

int ntfs_log_ordered_writeback_submit(struct ntfs_ordered_io *ordered,
		struct iomap_writepage_ctx *wpc, int error)
{
	struct iomap_ioend *ioend = wpc->wb_ctx;
	struct ntfs_ordered_ioend *entry;

	if (!ordered)
		return iomap_ioend_writeback_submit(wpc, error);
	if (WARN_ON_ONCE(ioend->io_private || ioend->io_bio.bi_end_io)) {
		error = -EIO;
		goto abort_untracked;
	}
	entry = mempool_alloc(ordered->log->ordered_io_pool, GFP_NOFS);
	if (!entry) {
		error = -ENOMEM;
		goto abort_untracked;
	}
	INIT_WORK(&entry->work, ntfs_ordered_ioend_work);
	entry->ordered = ordered;
	entry->ioend = ioend;
	entry->error = 0;
	atomic_inc(&ordered->pending);
	ioend->io_private = entry;
	ioend->io_bio.bi_end_io = ntfs_ordered_ioend_end_io;
	return iomap_ioend_writeback_submit(wpc, error);

abort_untracked:
	/* No failed new block may become readable after writeback ends. */
	mutex_lock(&ordered->log->append_lock);
	ntfs_log_abort_writer(ordered->log, error);
	mutex_unlock(&ordered->log->append_lock);
	return iomap_ioend_writeback_submit(wpc, error);
}

struct ntfs_ordered_io *ntfs_log_ordered_io_begin(
		struct ntfs_log_handle *handle, struct inode *inode)
{
	struct ntfs_ordered_io *ordered;

	if (!handle || !handle->active || current != handle->owner ||
	    !inode || inode->i_sb != handle->log->vol->sb)
		return ERR_PTR(-EINVAL);
	ordered = kmalloc(sizeof(*ordered), GFP_NOFS);
	if (!ordered)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&ordered->list);
	ordered->log = handle->log;
	init_completion(&ordered->done);
	atomic_set(&ordered->pending, 1);
	atomic_set(&ordered->error, 0);
	ordered->wb_err = filemap_sample_wb_err(inode->i_mapping);
	return ordered;
}

static int ntfs_ordered_io_wait(struct ntfs_ordered_io *ordered)
{
	wait_for_completion(&ordered->done);
	return atomic_read(&ordered->error);
}

static int ntfs_ordered_io_wait_mapping(struct ntfs_ordered_io *ordered,
		struct inode *inode, loff_t start, loff_t end)
{
	int err, wb_err;

	err = filemap_fdatawait_range_keep_errors(inode->i_mapping, start, end);
	wb_err = filemap_check_wb_err(inode->i_mapping, ordered->wb_err);
	return err ? err : wb_err;
}

int ntfs_log_ordered_io_cancel(struct ntfs_ordered_io *ordered,
		struct inode *inode, loff_t start, loff_t end)
{
	int err, wait_err;

	ntfs_ordered_io_complete(ordered);
	err = ntfs_ordered_io_wait_mapping(ordered, inode, start, end);
	wait_err = ntfs_ordered_io_wait(ordered);
	kfree(ordered);
	return err ? err : wait_err;
}

int ntfs_log_ordered_io_submit(struct ntfs_log_handle *handle,
		struct inode *inode, loff_t start, loff_t end,
		struct ntfs_ordered_io *ordered)
{
	struct ntfs_log *log = handle->log;
	int err, wait_err;

	err = filemap_fdatawrite_range(inode->i_mapping, start, end);
	ntfs_ordered_io_complete(ordered);
	if (err) {
		wait_err = ntfs_ordered_io_wait_mapping(ordered, inode, start, end);
		if (wait_err && err == -EAGAIN)
			err = wait_err;
	}
	if (!err) {
		mutex_lock(&log->append_lock);
		if (!log->running || log->aborted)
			err = atomic_read(&ordered->error) ?: -EROFS;
		else {
			list_add_tail(&ordered->list, &log->pending_ordered_io);
			log->pending_ordered_data = true;
		}
		mutex_unlock(&log->append_lock);
	}
	if (err) {
		wait_err = ntfs_ordered_io_wait(ordered);
		kfree(ordered);
		if (wait_err)
			err = wait_err;
	}
	return err;
}

static int ntfs_log_wait_ordered_io(struct list_head *ordered_io)
{
	struct ntfs_ordered_io *ordered, *next;
	int err = 0;

	list_for_each_entry_safe(ordered, next, ordered_io, list) {
		int wait_err = ntfs_ordered_io_wait(ordered);

		if (!err && wait_err)
			err = wait_err;
		list_del(&ordered->list);
		kfree(ordered);
	}
	return err;
}

/*
 * The caller pins the writer with journal_lock or an active transaction.
 */
static int ntfs_log_wait_lsn_pinned(struct ntfs_log *log, u64 required_lsn)
{
	u64 byte_off;
	int err;

	/* LSNs from an older or foreign log epoch impose no writer dependency. */
	if (ntfs_lsn_to_byte_off(&log->layout, required_lsn, &byte_off)) {
		err = 0;
		goto out;
	}
	if (!ntfs_log_lsn_in_writer_epoch(log, required_lsn))
		goto out_success;
	if (!ntfs_log_lsn_reached(log, required_lsn)) {
		ntfs_log_recording_account(NTFS_LOG_RECORDING_LSN_WAIT, 1);
		err = ntfs_log_flush_group(log, required_lsn, true, NULL);
		if (err && !ntfs_log_lsn_reached(log, required_lsn))
			goto out;
	}
	if (ntfs_log_lsn_reached(log, required_lsn))
		goto out_success;
	err = -EROFS;
	goto out;

out_success:
	err = 0;
out:
	return err;
}

int ntfs_log_wait_lsn(struct ntfs_volume *vol, u64 required_lsn)
{
	struct ntfs_log *log;
	int err = 0;

	if (!vol || !required_lsn)
		return 0;
	down_read(&vol->journal_lock);
	log = vol->journal;
	if (log)
		err = ntfs_log_wait_lsn_pinned(log, required_lsn);
	up_read(&vol->journal_lock);
	return err;
}

/*
 * Background home writeback must not turn itself into a journal commit
 * leader.  Leave the home buffer dirty until the periodic/space-pressure
 * worker commits its WAL.  Ordinary synchronous writeback and fsync still
 * request the exact LSN.  A checkpoint, however, deliberately collects all
 * writeback-generated WAL first and commits that generation as one batch.
 */
int ntfs_log_writeback_lsn(struct ntfs_volume *vol, u64 required_lsn,
		bool sync)
{
	struct ntfs_log *log;
	u64 byte_off;
	int err = 0;

	if (!vol || !required_lsn)
		return 0;

	/*
	 * MFT writeback can hold mrec_lock (or the MFT folio) here, while a
	 * transaction holds journal_lock and waits for that metadata.  Defer
	 * rather than wait for a writer of journal_lock under those locks.
	 */
	if (!down_read_trylock(&vol->journal_lock))
		return -EAGAIN;
	log = vol->journal;
	if (!log)
		goto out;
	if (sync && !READ_ONCE(log->checkpoint_collecting)) {
		err = ntfs_log_wait_lsn_pinned(log, required_lsn);
		goto out;
	}
	/* LSNs outside this writer epoch do not pin current home writeback. */
	if (ntfs_lsn_to_byte_off(&log->layout, required_lsn, &byte_off))
		goto out;
	if (!ntfs_log_lsn_in_writer_epoch(log, required_lsn) ||
	    ntfs_log_lsn_reached(log, required_lsn))
		goto out;
	if (READ_ONCE(log->aborted) || !READ_ONCE(log->running)) {
		err = -EROFS;
		goto out;
	}
	ntfs_log_recording_account(NTFS_LOG_RECORDING_WRITEBACK_DEFER, 1);
	/* queue_delayed_work() keeps an already-earlier commit deadline. */
	if (!READ_ONCE(log->stopping))
		queue_delayed_work(system_long_wq, &log->flush_work,
				log->commit_interval);
	err = -EAGAIN;
out:
	up_read(&vol->journal_lock);
	return err;
}

/* Remember an MFT record changed by @handle; called by the handle owner. */
static void ntfs_log_handle_touch_mft(struct ntfs_log_handle *handle,
		u64 mft_no)
{
	u8 i;

	if (handle->touched_mft_overflow)
		return;
	for (i = 0; i < handle->nr_touched_mft; i++)
		if (handle->touched_mft[i] == mft_no)
			return;
	if (handle->nr_touched_mft == NTFS_LOG_HANDLE_TOUCHED_MFT) {
		handle->touched_mft_overflow = true;
		return;
	}
	handle->touched_mft[handle->nr_touched_mft++] = mft_no;
}

static void ntfs_log_raise_lsn(struct ntfs_log *log, u64 *slot, u64 lsn)
{
	if (!*slot || ntfs_log_lsn_before_eq(&log->layout, *slot, lsn))
		*slot = lsn;
}

static u64 *ntfs_log_mft_commit_slot(struct ntfs_log *log, u64 mft_no)
{
	return &log->mft_commit_lsn[mft_no % NTFS_LOG_MFT_COMMIT_SLOTS];
}

static __maybe_unused void ntfs_log_note_mft_commit(struct ntfs_log *log, u64 mft_no,
		u64 lsn)
{
	spin_lock(&log->mft_commit_lock);
	ntfs_log_raise_lsn(log, ntfs_log_mft_commit_slot(log, mft_no), lsn);
	spin_unlock(&log->mft_commit_lock);
}

/* Publish the MFT records of a committed transaction for fdatasync. */
static __maybe_unused void ntfs_log_publish_mft_commit(struct ntfs_log_handle *handle)
{
	struct ntfs_log *log = handle->log;
	u64 lsn = handle->prev_lsn;
	u8 i;

	if (!lsn || (!handle->nr_touched_mft && !handle->touched_mft_overflow))
		return;
	spin_lock(&log->mft_commit_lock);
	if (handle->touched_mft_overflow)
		ntfs_log_raise_lsn(log, &log->mft_commit_overflow_lsn, lsn);
	for (i = 0; i < handle->nr_touched_mft; i++)
		ntfs_log_raise_lsn(log, ntfs_log_mft_commit_slot(log,
				handle->touched_mft[i]), lsn);
	spin_unlock(&log->mft_commit_lock);
}

/**
 * ntfs_log_inode_metadata_durable - check committed MFT changes of an inode
 * @vi:	base inode
 *
 * Return true if every committed journal transaction that changed the base
 * or an extent MFT record of @vi is durable in the log.  Transactions that
 * touched too many records are treated as touching every inode.
 */
bool ntfs_log_inode_metadata_durable(struct inode *vi)
{
	struct ntfs_inode *ni = NTFS_I(vi);
	struct ntfs_volume *vol = ni->vol;
	struct ntfs_log *log;
	bool durable = false;
	u64 lsn;
	int i;

	down_read(&vol->journal_lock);
	log = vol->journal;
	if (!log || log->aborted)
		goto out;
	spin_lock(&log->mft_commit_lock);
	lsn = log->mft_commit_overflow_lsn;
	ntfs_log_raise_lsn(log, &lsn, *ntfs_log_mft_commit_slot(log,
			ni->mft_no));
	spin_unlock(&log->mft_commit_lock);
	mutex_lock(&ni->extent_lock);
	if (ni->nr_extents > 0) {
		spin_lock(&log->mft_commit_lock);
		for (i = 0; i < ni->nr_extents; i++)
			ntfs_log_raise_lsn(log, &lsn,
					*ntfs_log_mft_commit_slot(log,
					ni->ext.extent_ntfs_inos[i]->mft_no));
		spin_unlock(&log->mft_commit_lock);
	}
	mutex_unlock(&ni->extent_lock);
	durable = ntfs_log_lsn_reached(log, lsn);
out:
	up_read(&vol->journal_lock);
	return durable;
}

int ntfs_log_track_inode(struct ntfs_log_handle *handle, struct inode *vi,
		u64 required_lsn)
{
	struct ntfs_inode *ni;
	unsigned long flags;
	u64 current_lsn;

	if (!handle || !handle->active || !vi || !required_lsn)
		return -EINVAL;
	ni = NTFS_I(vi);
	if (!ni->vol || ni->vol != handle->log->vol)
		return -EXDEV;

	/* Attribute inodes share the base inode's MFT number. */
	ntfs_log_handle_touch_mft(handle, ni->mft_no);
	spin_lock_irqsave(&ni->journal_lsn_lock, flags);
	current_lsn = ni->journal_lsn;
	if (!current_lsn || ntfs_log_lsn_before_eq(&handle->log->layout,
			current_lsn, required_lsn))
		ni->journal_lsn = required_lsn;
	spin_unlock_irqrestore(&ni->journal_lsn_lock, flags);
	return 0;
}

int ntfs_log_wait_inode(struct inode *vi)
{
	struct ntfs_inode *ni;
	unsigned long flags;
	u64 required_lsn;

	if (!vi)
		return -EINVAL;
	ni = NTFS_I(vi);
	spin_lock_irqsave(&ni->journal_lsn_lock, flags);
	required_lsn = ni->journal_lsn;
	spin_unlock_irqrestore(&ni->journal_lsn_lock, flags);
	return ntfs_log_wait_lsn(ni->vol, required_lsn);
}

int ntfs_log_writeback_inode(struct inode *vi, bool sync)
{
	struct ntfs_inode *ni;
	unsigned long flags;
	u64 required_lsn;

	if (!vi)
		return -EINVAL;
	ni = NTFS_I(vi);
	spin_lock_irqsave(&ni->journal_lsn_lock, flags);
	required_lsn = ni->journal_lsn;
	spin_unlock_irqrestore(&ni->journal_lsn_lock, flags);
	return ntfs_log_writeback_lsn(ni->vol, required_lsn, sync);
}

static int ntfs_log_resequence_mst(struct ntfs_log *log, void *page,
		u32 page_size)
{
	struct ntfs_log_page_hdr *hdr = page;
	__le16 *usa;
	u16 usa_count = le16_to_cpu(hdr->usa_count);
	u16 usa_ofs = le16_to_cpu(hdr->usa_ofs);
	u16 i;

	if (usa_count != 1 + page_size / NTFS_BLOCK_SIZE ||
	    usa_ofs < sizeof(*hdr) ||
	    usa_ofs + usa_count * sizeof(*usa) > page_size)
		return -EINVAL;

	log->usa_seq++;
	if (!log->usa_seq)
		log->usa_seq++;
	usa = (__le16 *)((u8 *)page + usa_ofs);
	usa[0] = cpu_to_le16(log->usa_seq);
	for (i = 1; i < usa_count; i++)
		*(__le16 *)((u8 *)page + i * NTFS_BLOCK_SIZE - sizeof(__le16)) =
			cpu_to_le16(log->usa_seq);
	return 0;
}

/*
 * Write a fixed nonresident $LogFile range through its runlist.  This avoids
 * the normal attribute writer, and therefore cannot recurse into journaling
 * once metadata hooks are enabled.
 */
static int ntfs_log_raw_write(struct ntfs_log *log, u64 file_off,
		const void *buffer, u32 bytes, bool wait)
{
	struct ntfs_inode *log_ni = NTFS_I(log->vol->logfile_ino);
	struct address_space *bdev_mapping =
		ntfs_log_bdev_mapping(log->vol->sb);
	const u8 *src = buffer;
	u64 end_off;
	u32 done = 0;
	int err = 0;

	if (!bytes || !buffer ||
	    check_add_overflow(file_off, (u64)bytes, &end_off) ||
	    end_off > log->layout.log_size)
		return -EINVAL;

	/* A prior buffered read must not hide the new raw device contents. */
	truncate_inode_pages_range(log->vol->logfile_ino->i_mapping,
			file_off, end_off - 1);

	down_write(&log_ni->runlist.lock);
	while (done < bytes) {
		struct runlist_element *rl;
		u64 pos = file_off + done;
		u64 cluster_off = pos & log->vol->cluster_size_mask;
		s64 vcn = pos >> log->vol->cluster_size_bits;
		s64 run_clusters;
		u64 run_bytes;
		loff_t dev_off;
		u32 len;

		rl = ntfs_attr_find_vcn_nolock(log_ni, vcn, NULL);
		if (IS_ERR(rl)) {
			err = PTR_ERR(rl);
			break;
		}
		if (rl->lcn < 0 || vcn < rl->vcn || vcn >= rl->vcn + rl->length) {
			err = -EIO;
			break;
		}

		run_clusters = rl->length - (vcn - rl->vcn);
		run_bytes = (u64)run_clusters << log->vol->cluster_size_bits;
		if (run_bytes <= cluster_off) {
			err = -EIO;
			break;
		}
		len = min_t(u64, bytes - done, run_bytes - cluster_off);
		dev_off = NTFS_CLU_TO_B(log->vol,
				rl->lcn + vcn - rl->vcn) + cluster_off;

		err = ntfs_bdev_write(log->vol->sb, (void *)(src + done),
				dev_off, len);
		if (err) {
			ntfs_error(log->vol->sb,
				"LogFile raw write failed at byte offset 0x%llx, length 0x%x (error %d).",
				(unsigned long long)dev_off, len, err);
				break;
		}
		if (!wait)
			ntfs_log_note_bdev_range(log, dev_off, len);
		if (wait) {
			err = filemap_write_and_wait_range(bdev_mapping, dev_off,
					dev_off + len - 1);
			if (err) {
				ntfs_error(log->vol->sb,
					"LogFile raw writeback failed at byte offset 0x%llx, length 0x%x (error %d).",
					(unsigned long long)dev_off, len, err);
				break;
			}
		}
		done += len;
	}
	up_write(&log_ni->runlist.lock);

	if (!err)
		truncate_inode_pages_range(log->vol->logfile_ino->i_mapping,
				file_off, end_off - 1);
	return err;
}

/*
 * Publish a restart page as the durable commit block for the checkpoint batch.
 * The final PREFLUSH makes previously submitted checkpoint/home writes stable.
 * FUA then makes the restart page stable in the same block-layer sequence.
 * A private direct-mapped copy is used because bdev_rw_virt() cannot consume a
 * vmalloc address and the block-device page cache must not retain stale data.
 */
static int ntfs_log_raw_write_fua(struct ntfs_volume *vol, u64 log_size,
		u64 file_off, const void *buffer, u32 bytes, bool preflush)
{
	struct ntfs_inode *log_ni = NTFS_I(vol->logfile_ino);
	struct address_space *mapping = ntfs_log_bdev_mapping(vol->sb);
	u8 *data;
	u64 end_off;
	u32 done = 0;
	int err = 0;

	if (!bytes || !buffer || !IS_ALIGNED(bytes, SECTOR_SIZE) ||
	    !IS_ALIGNED(file_off, SECTOR_SIZE) ||
	    check_add_overflow(file_off, (u64)bytes, &end_off) ||
	    end_off > log_size)
		return -EINVAL;
	data = kmemdup(buffer, bytes, GFP_NOFS);
	if (!data)
		return -ENOMEM;

	truncate_inode_pages_range(vol->logfile_ino->i_mapping,
			file_off, end_off - 1);
	down_write(&log_ni->runlist.lock);
	while (done < bytes) {
		struct runlist_element *rl;
		u64 pos = file_off + done;
		u64 cluster_off = pos & vol->cluster_size_mask;
		s64 vcn = pos >> vol->cluster_size_bits;
		s64 run_clusters;
		u64 run_bytes;
		loff_t dev_off;
		u32 len;
		enum req_op op = REQ_OP_WRITE | REQ_META | REQ_SYNC;

		rl = ntfs_attr_find_vcn_nolock(log_ni, vcn, NULL);
		if (IS_ERR(rl)) {
			err = PTR_ERR(rl);
			break;
		}
		if (rl->lcn < 0 || vcn < rl->vcn ||
		    vcn >= rl->vcn + rl->length) {
			err = -EIO;
			break;
		}
		run_clusters = rl->length - (vcn - rl->vcn);
		run_bytes = (u64)run_clusters << vol->cluster_size_bits;
		if (run_bytes <= cluster_off) {
			err = -EIO;
			break;
		}
		len = min_t(u64, bytes - done, run_bytes - cluster_off);
		dev_off = NTFS_CLU_TO_B(vol,
				rl->lcn + vcn - rl->vcn) + cluster_off;
		if (!IS_ALIGNED(dev_off, SECTOR_SIZE) ||
		    !IS_ALIGNED(len, SECTOR_SIZE)) {
			err = -EINVAL;
			break;
		}

		/* Drain and invalidate any older cached restart-page image. */
		err = filemap_write_and_wait_range(mapping, dev_off,
				dev_off + len - 1);
		if (err)
			break;
		err = invalidate_inode_pages2_range(mapping,
				dev_off >> PAGE_SHIFT,
				(dev_off + len - 1) >> PAGE_SHIFT);
		if (err)
			break;

		/* The final extent also makes any earlier extents durable. */
		if (done + len == bytes)
			op |= REQ_FUA | ((preflush || done) ? REQ_PREFLUSH : 0);
		err = bdev_rw_virt(vol->sb->s_bdev,
				dev_off >> SECTOR_SHIFT, data + done, len, op);
		if (err)
			break;
		invalidate_inode_pages2_range(mapping, dev_off >> PAGE_SHIFT,
				(dev_off + len - 1) >> PAGE_SHIFT);
		done += len;
	}
	up_write(&log_ni->runlist.lock);
	truncate_inode_pages_range(vol->logfile_ino->i_mapping,
			file_off, end_off - 1);
	kfree(data);
	return err;
}

static int ntfs_log_advance_lsn(const struct ntfs_logfile_layout *layout,
		u64 lsn, u32 nr_pages, u64 *next_lsn)
{
	u64 byte_off;
	u64 page_off;
	u64 seq;
	u64 seq_mask;
	u32 i;
	int err;

	err = ntfs_lsn_to_byte_off(layout, lsn, &byte_off);
	if (err)
		return err;
	page_off = byte_off & ~((u64)layout->page_mask);
	seq = lsn >> layout->file_data_bits;
	seq_mask = (1ULL << layout->seq_num_bits) - 1;
	for (i = 0; i < nr_pages; i++) {
		u64 old_page = page_off;

		page_off = ntfs_next_page_off(layout, page_off);
		if (page_off == layout->first_page && old_page != page_off) {
			seq = (seq + 1) & seq_mask;
			if (!seq)
				seq = 1;
		}
	}
	*next_lsn = ntfs_byte_off_to_lsn(layout,
			page_off + layout->data_off, seq);
	return 0;
}

/* append_lock must be held. */
static __maybe_unused int ntfs_log_reserve_pages(struct ntfs_log *log, u32 nr_pages,
		u64 *record_lsn, u64 *next_lsn)
{
	const struct ntfs_logfile_layout *layout = &log->layout;
	u64 oldest_off = U64_MAX;
	u64 available = U64_MAX;
	u64 bytes;
	u64 off;
	u64 seq;
	bool advance_sequence;
	int err;

	if (!nr_pages ||
	    nr_pages >= (layout->log_size - layout->first_page) /
			layout->page_size)
		return -ENOSPC;

	if (log->oldest_lsn) {
		err = ntfs_lsn_to_byte_off(layout, log->oldest_lsn,
				&oldest_off);
		if (err)
			return err;
		oldest_off &= ~((u64)layout->page_mask);
	}

	/* Keep the page walker for an unaligned restart-area file size. */
	if (layout->log_size & layout->page_mask) {
		u64 candidate = log->head_lsn;
		u32 i;

		for (i = 0; i < nr_pages; i++) {
			err = ntfs_lsn_to_byte_off(layout, candidate, &off);
			if (err)
				return err;
			if ((off & ~((u64)layout->page_mask)) == oldest_off)
				return -ENOSPC;
			err = ntfs_log_advance_lsn(layout, candidate, 1,
					&candidate);
			if (err)
				return err;
		}
		*record_lsn = log->head_lsn;
		*next_lsn = candidate;
		return 0;
	}

	err = ntfs_lsn_to_byte_off(layout, log->head_lsn, &off);
	if (err)
		return err;
	off &= ~((u64)layout->page_mask);
	bytes = (u64)nr_pages * layout->page_size;
	/*
	 * The reservation spans less than one data ring.  Count the distance
	 * to the oldest page instead of walking the entire reservation under
	 * append_lock.  Its final cursor may equal oldest, but no reserved page
	 * may include it.  A prefix page behind head is never visited on wrap.
	 */
	if (oldest_off != U64_MAX) {
		if (oldest_off >= off)
			available = oldest_off - off;
		else if (oldest_off >= layout->first_page)
			available = layout->log_size - off +
					oldest_off - layout->first_page;
	}
	if (bytes > available)
		return -ENOSPC;

	/* Match advance_lsn when entering first_page from either direction. */
	seq = log->head_lsn >> layout->file_data_bits;
	advance_sequence = off < layout->first_page &&
			bytes >= layout->first_page - off;
	off += bytes;
	if (off >= layout->log_size) {
		off = layout->first_page + off - layout->log_size;
		advance_sequence = true;
	}
	if (advance_sequence) {
		seq = (seq + 1) & ((1ULL << layout->seq_num_bits) - 1);
		if (!seq)
			seq = 1;
	}

	*record_lsn = log->head_lsn;
	*next_lsn = ntfs_byte_off_to_lsn(layout, off + layout->data_off, seq);
	return 0;
}

/* append_lock must be held. No page-cache access or I/O on the append path. */
static int ntfs_log_queue_page(struct ntfs_log *log, u64 file_off,
		const void *data)
{
	struct ntfs_log_sealed_page *page;

	page = kvmalloc(sizeof(*page) + log->layout.page_size, GFP_NOFS);
	if (!page)
		return -ENOMEM;
	page->file_off = file_off;
	memcpy(page->data, data, log->layout.page_size);
	list_add_tail(&page->list, &log->sealed_pages);
	log->sealed_bytes += log->layout.page_size;
	return 0;
}

static void ntfs_log_free_sealed_pages(struct list_head *pages)
{
	struct ntfs_log_sealed_page *page, *next;

	list_for_each_entry_safe(page, next, pages, list) {
		list_del(&page->list);
		kvfree(page);
	}
}

/* append_lock must be held. */
static __maybe_unused int ntfs_log_write_record_pages(struct ntfs_log *log, u64 lsn,
		const struct ntfs_log_record_pages *pages)
{
	u64 page_lsn = lsn;
	u16 i;
	int err;

	for (i = 0; i < pages->nr_pages; i++) {
		u64 file_off;
		void *page = (u8 *)pages->data +
			(size_t)i * pages->page_size;

		err = ntfs_log_resequence_mst(log, page, pages->page_size);
		if (err)
			return err;
		err = ntfs_lsn_to_byte_off(&log->layout, page_lsn, &file_off);
		if (err)
			return err;
		file_off &= ~((u64)log->layout.page_mask);
		err = ntfs_log_queue_page(log, file_off, page);
		if (err)
			return err;
		err = ntfs_log_advance_lsn(&log->layout, page_lsn, 1,
				&page_lsn);
		if (err)
			return err;
	}

	ntfs_log_recording_account(NTFS_LOG_RECORDING_PAGE, pages->nr_pages);
	return 0;
}

/* append_lock must be held and page must still be deprotected. */
static __maybe_unused int ntfs_log_pack_record(struct ntfs_log *log,
		const struct ntfs_log_record_desc *desc, u32 record_off)
{
	struct ntfs_record_page_hdr *page = log->pending_page;
	void *record = NULL;
	u32 next_record_off;
	u32 record_bytes;
	u32 usa_count;
	u64 next_file_off;
	u64 next_lsn;
	u64 sequence;
	__le16 *usa;
	int err;

	if (!page || !IS_ALIGNED(record_off, 8) ||
	    record_off < log->layout.data_off)
		return -EINVAL;

	err = ntfs_log_prepare_record_buffer(&log->layout, desc, 1, &record,
			&record_bytes);
	if (err)
		return err;
	if (record_bytes > log->layout.page_size - record_off) {
		err = -ENOSPC;
		goto out;
	}

	if (!log->pending_page_records) {
		usa_count = 1 + log->layout.page_size / NTFS_BLOCK_SIZE;
		page->rhdr.magic = magic_RCRD;
		page->rhdr.usa_ofs = cpu_to_le16(sizeof(*page));
		page->rhdr.usa_count = cpu_to_le16(usa_count);
		page->page_count = cpu_to_le16(1);
		page->page_pos = cpu_to_le16(1);
		usa = (__le16 *)((u8 *)page + sizeof(*page));
		*usa = cpu_to_le16(1);
	}

	memcpy((u8 *)page + record_off, record, record_bytes);
	next_record_off = ALIGN(record_off + record_bytes, 8);
	next_file_off = log->pending_page_off + next_record_off;
	sequence = desc->this_lsn >> log->layout.file_data_bits;
	if (next_file_off >= log->layout.log_size) {
		next_file_off = log->layout.first_page;
		sequence++;
	}
	next_lsn = ntfs_byte_off_to_lsn(&log->layout, next_file_off,
			sequence);
	/*
	 * LFS stores the next record's LSN at next_record_off while another
	 * record header can fit on this page.  If the remaining space is too
	 * small, the page LSN is instead the LSN of the last record, which is
	 * the sentinel used by the reader to advance to the next page.
	 */
	if (log->layout.page_size - next_record_off <
	    log->layout.record_header_len)
		next_lsn = desc->this_lsn;
	page->rhdr.lsn = cpu_to_le64(next_lsn);
	page->rflags = LOG_PAGE_LOG_RECORD_END;
	page->record_hdr.next_record_off = cpu_to_le16(next_record_off);
	page->record_hdr.last_end_lsn = cpu_to_le64(desc->this_lsn);
	log->pending_page_records++;
	err = 0;
out:
	kvfree(record);
	return err;
}

/* Seal a batch-local page so no durable RCRD page is ever modified again. */
static int ntfs_log_seal_pending_page(struct ntfs_log *log)
{
	struct ntfs_record_page_hdr *rcrd;
	u64 head_off;
	u64 next_lsn;
	void *page;
	int err;

	if (!log->pending_page)
		return 0;
	page = log->pending_page;
	rcrd = page;
	/* The next slot is empty once this page is sealed. */
	rcrd->rhdr.lsn = rcrd->record_hdr.last_end_lsn;
	err = pre_write_mst_fixup((struct ntfs_record *)page,
			log->layout.page_size);
	if (err)
		return err;
	err = ntfs_log_resequence_mst(log, page, log->layout.page_size);
	if (err)
		return err;
	err = ntfs_log_queue_page(log, log->pending_page_off, page);
	if (err)
		return err;

	err = ntfs_lsn_to_byte_off(&log->layout, log->head_lsn, &head_off);
	if (err)
		return err;
	if ((head_off & ~((u64)log->layout.page_mask)) ==
	    log->pending_page_off) {
		err = ntfs_log_advance_lsn(&log->layout, log->head_lsn, 1,
				&next_lsn);
		if (err)
			return err;
		log->head_lsn = next_lsn;
	}

	kvfree(log->pending_page);
	log->pending_page = NULL;
	log->pending_page_off = 0;
	log->pending_page_records = 0;
	ntfs_log_recording_account(NTFS_LOG_RECORDING_PAGE, 1);
	return 0;
}

static int ntfs_log_write_restart_copy(struct ntfs_log *log, u16 slot,
		u64 current_lsn, u64 restart_lsn, u64 oldest_lsn,
		u32 last_lsn_data_length, bool clean, bool flush, bool preflush)
{
	void *page = NULL;
	u64 started;
	int err;

	err = ntfs_log_build_restart_page_v1(&log->layout, current_lsn,
			restart_lsn, oldest_lsn,
			last_lsn_data_length, log->restart_log_open_count, clean,
			&page);
	if (err)
		return err;
	mutex_lock(&log->append_lock);
	err = ntfs_log_resequence_mst(log, page,
			log->layout.system_page_size);
	mutex_unlock(&log->append_lock);
	if (err)
		goto out;

	started = ktime_get_ns();
	if (flush)
		err = ntfs_log_raw_write_fua(log->vol, log->layout.log_size,
				(u64)slot * log->layout.system_page_size,
				page, log->layout.system_page_size, preflush);
	else
		err = ntfs_log_raw_write(log,
				(u64)slot * log->layout.system_page_size,
				page, log->layout.system_page_size, true);
	ntfs_log_recording_account(flush ?
			NTFS_LOG_RECORDING_RESTART_CACHE_FLUSH_NS :
			NTFS_LOG_RECORDING_RESTART_WRITE_NS,
			ktime_get_ns() - started);
	if (!err) {
		ntfs_log_recording_account(NTFS_LOG_RECORDING_RESTART_WRITE, 1);
		if (flush) {
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_RESTART_FLUSH, 1);
		}
	}
out:
	kvfree(page);
	return err;
}

/* flush_lock must be held. Restart-copy I/O must not hold append_lock. */
static int ntfs_log_publish_restart(struct ntfs_log *log, u64 current_lsn,
		u64 restart_lsn, u64 oldest_lsn, u32 last_lsn_data_length,
		bool clean, bool batch_preflushed)
{
	bool refresh_fallback = log->restart_slot_valid &&
		oldest_lsn != log->oldest_lsn;
	u16 slot;
	int err;

	if (!log->restart_slot_valid) {
		u16 durable_slot;

		slot = log->restart_slot;
		err = ntfs_log_write_restart_copy(log, slot, current_lsn,
				restart_lsn, oldest_lsn, last_lsn_data_length,
				clean, true,
				!batch_preflushed);
		if (err)
			return err;
		durable_slot = slot;
		slot ^= 1;
		err = ntfs_log_write_restart_copy(log, slot, current_lsn,
				restart_lsn, oldest_lsn, last_lsn_data_length,
				clean, false, false);
		if (err)
			return err;
		log->restart_slot = durable_slot;
		log->restart_slot_valid = true;
		return 0;
	}
	slot = log->restart_slot ^ 1;
	err = ntfs_log_write_restart_copy(log, slot, current_lsn,
			restart_lsn, oldest_lsn, last_lsn_data_length, clean, true,
			!batch_preflushed);
	if (err)
		return err;

	log->restart_slot = slot;
	/*
	 * Reclaim must not overwrite records referenced by the fallback copy.
	 * Once the new checkpoint and this copy are durable, the previous copy can
	 * be overwritten safely. Its write must reach the device before reclaim,
	 * so recovery cannot observe an old restart record after newer log pages,
	 * but a second cache flush is unnecessary: the first copy remains the
	 * known-durable anchor. Keep restart_slot on that anchor so the next
	 * publication overwrites the unconfirmed copy first.
	 */
	if (refresh_fallback) {
		u16 durable_slot = slot;

		slot ^= 1;
		err = ntfs_log_write_restart_copy(log, slot, current_lsn,
				restart_lsn, oldest_lsn, last_lsn_data_length,
				clean, false, false);
		if (err)
			return err;
		log->restart_slot = durable_slot;
	}
	return 0;
}

/* Keep the newest RCRD pages in the reserved tail-copy area. */
static int ntfs_log_write_tail_copy(struct ntfs_log *log,
		const struct ntfs_log_sealed_page *source, u16 slot)
{
	struct ntfs_record_page_hdr *page;
	void *copy;
	int err;

	if (!source ||
	    log->layout.first_page != 4ULL * log->layout.page_size || slot < 2 ||
	    slot >= NTFS_LOG_V1_FIRST_PAGE)
		return -EINVAL;

	copy = ntfs_log_kvmemdup(source->data, log->layout.page_size, GFP_NOFS);
	if (!copy)
		return -ENOMEM;

	page = copy;
	page->rhdr.lsn = cpu_to_le64(source->file_off);

	mutex_lock(&log->append_lock);
	err = ntfs_log_resequence_mst(log, copy, log->layout.page_size);
	mutex_unlock(&log->append_lock);
	if (err)
		goto out;

	err = ntfs_log_raw_write(log, (u64)slot * log->layout.page_size, copy,
			log->layout.page_size, false);
out:
	kvfree(copy);
	return err;
}

/*
 * Read and deprotect an RCRD page, rejecting malformed MST metadata.  Tail
 * copies are checked again when they are materialized because the reserved
 * copies are the only durable source for some pages at the current log tail.
 */
static int ntfs_log_read_rcrd_page(struct ntfs_log *log, u64 file_off,
		void *page)
{
	struct ntfs_record_page_hdr *hdr = page;
	u32 usa_off, usa_count, usa_end;
	s64 got;

	if (file_off > log->layout.log_size - log->layout.page_size)
		return -EINVAL;
	got = ntfs_inode_mapping_pread(log->vol->logfile_ino, file_off,
			log->layout.page_size, page);
	if (got < 0)
		return got;
	if (got != log->layout.page_size)
		return -EIO;
	if (!ntfs_is_rcrd_recordp((__le32 *)page))
		return -EINVAL;
	usa_off = le16_to_cpu(hdr->rhdr.usa_ofs);
	usa_count = le16_to_cpu(hdr->rhdr.usa_count);
	usa_end = usa_off + usa_count * sizeof(__le16);
	if (usa_off < sizeof(*hdr) || !IS_ALIGNED(usa_off, sizeof(__le16)) ||
	    usa_count != 1 + log->layout.page_size / NTFS_BLOCK_SIZE ||
	    usa_end > log->layout.data_off ||
	    usa_end > NTFS_BLOCK_SIZE - sizeof(__le16) ||
	    post_read_mst_fixup((struct ntfs_record *)page,
			log->layout.page_size))
		return -EINVAL;
	return 0;
}

/*
 * Restore reserved tail copies into their ring locations before the writer
 * reuses those slots.  Process the older copy first when both refer to the
 * same page, and never replace a valid ring page with an older image.
 */
static __maybe_unused int ntfs_log_restore_tail_copies(struct ntfs_log *log)
{
	struct ntfs_record_page_hdr *copy, *ring;
	unsigned int order[NTFS_LOG_V1_TAIL_COPIES] = { 0, 1 };
	unsigned int i;
	int err;

	err = ntfs_log_load_tail_copies(log->vol->logfile_ino, &log->layout);
	if (err || log->layout.first_page !=
	    NTFS_LOG_V1_FIRST_PAGE * (u64)log->layout.page_size)
		return err;
	if (log->layout.tail_copies[0].last_end_lsn &&
	    log->layout.tail_copies[1].last_end_lsn &&
	    !ntfs_log_lsn_before_eq(&log->layout,
		    log->layout.tail_copies[0].last_end_lsn,
		    log->layout.tail_copies[1].last_end_lsn)) {
		order[0] = 1;
		order[1] = 0;
	}

	copy = kmalloc(log->layout.page_size, GFP_NOFS);
	ring = kmalloc(log->layout.page_size, GFP_NOFS);
	if (!copy || !ring) {
		err = -ENOMEM;
		goto out;
	}

	for (i = 0; i < NTFS_LOG_V1_TAIL_COPIES; i++) {
		unsigned int index = order[i];
		const struct ntfs_log_tail_copy *tail =
			&log->layout.tail_copies[index];
		u64 ring_lsn;
		int ring_err;

		if (!tail->last_end_lsn)
			continue;
		err = ntfs_log_read_rcrd_page(log,
				(2ULL + index) * log->layout.page_size, copy);
		if (err == -EINVAL)
			continue;
		if (err)
			goto out;
		if (le64_to_cpu(copy->rhdr.lsn) != tail->file_off ||
		    le64_to_cpu(copy->record_hdr.last_end_lsn) !=
				tail->last_end_lsn ||
		    !(copy->rflags & LOG_PAGE_LOG_RECORD_END))
			continue;

		ring_err = ntfs_log_read_rcrd_page(log, tail->file_off, ring);
		if (ring_err && ring_err != -EINVAL)
			err = ring_err;
		if (err)
			goto out;
		if (!ring_err && (ring->rflags & LOG_PAGE_LOG_RECORD_END)) {
			ring_lsn = le64_to_cpu(ring->record_hdr.last_end_lsn);
			if (ring_lsn && ntfs_log_lsn_before_eq(&log->layout,
					tail->last_end_lsn, ring_lsn))
				continue;
		}

		copy->rhdr.lsn = cpu_to_le64(tail->last_end_lsn);
		mutex_lock(&log->append_lock);
		err = ntfs_log_resequence_mst(log, copy,
				log->layout.page_size);
		mutex_unlock(&log->append_lock);
		if (err)
			goto out;
		err = ntfs_log_raw_write_fua(log->vol, log->layout.log_size,
				tail->file_off, copy, log->layout.page_size, false);
		if (err)
			goto out;
	}
	err = 0;
out:
	kfree(ring);
	kfree(copy);
	return err;
}

/*
 * LFS restart records delimit client-record chains but are not members of
 * those chains. Seed the writer from the durable tail record's type instead
 * of treating the restart area's current_lsn as an unconditional client LSN.
 */
static __maybe_unused int ntfs_log_restore_client_chain(struct ntfs_log *log)
{
	struct ntfs_lfs_record_hdr hdr;
	void *payload = NULL;
	u32 payload_len = 0;
	u64 current_lsn = log->layout.current_lsn;
	int err;

	log->last_client_lsn = 0;
	if (!current_lsn)
		return 0;

	err = ntfs_log_read_client_record(log->vol->logfile_ino,
			&log->layout, current_lsn, &hdr, &payload, &payload_len);
	if (err)
		return err;
	kfree(payload);

	if (le32_to_cpu(hdr.record_type) == le32_to_cpu(LFS_CLIENT_RECORD))
		log->last_client_lsn = current_lsn;
	else if (le32_to_cpu(hdr.record_type) !=
		 le32_to_cpu(LFS_CLIENT_RESTART))
		return -EUCLEAN;

	return 0;
}

/* Called without append_lock so concurrent appenders can join this batch. */
static int ntfs_log_flush_group(struct ntfs_log *log, u64 required_lsn,
			bool allow_delay, bool *flushed)
{
	LIST_HEAD(pages);
	LIST_HEAD(ordered_io);
	DECLARE_BITMAP(batch_committed, NTFS_LOG_TRANSACTION_SLOT_COUNT);
	DECLARE_BITMAP(batch_forgotten, NTFS_LOG_TRANSACTION_SLOT_COUNT);
	struct ntfs_log_sealed_page *page;
	struct ntfs_log_sealed_page *tail_previous = NULL;
	struct ntfs_log_sealed_page *tail_current = NULL;
	u64 started = ktime_get_ns();
	u64 restart_lsn;
	u64 oldest_lsn;
	bool clean;
	bool checkpoint;
	bool ordered;
	u64 pending_lsn;
	u32 pending_records;
	u32 last_data_len;
	u64 phase_started;
	int err = 0;

	mutex_lock(&log->flush_lock);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_FLUSH_LOCK_WAIT_NS,
			ktime_get_ns() - started);
	if (ntfs_log_lsn_reached(log, required_lsn))
		goto out_flush;
	if (allow_delay)
		usleep_range(200, 400);

	mutex_lock(&log->append_lock);
	if (ntfs_log_lsn_reached(log, required_lsn))
		goto out_append;
	if (!log->running || log->aborted) {
		err = -EROFS;
		goto out_append;
	}
	pending_lsn = log->pending_lsn;
	pending_records = log->pending_records;
	if (!pending_lsn || !pending_records ||
	    !ntfs_log_lsn_before_eq(&log->layout, required_lsn, pending_lsn)) {
		err = -EIO;
		goto out_abort;
	}
	checkpoint = log->pending_checkpoint_lsn != 0;
	restart_lsn = log->pending_checkpoint_lsn ?
		log->pending_checkpoint_lsn : log->checkpoint_lsn;
	oldest_lsn = log->pending_checkpoint_lsn ?
		log->pending_oldest_lsn : log->oldest_lsn;
	clean = log->pending_checkpoint_lsn && log->pending_clean;
	ordered = log->pending_ordered_data;
	last_data_len = log->pending_last_data_len;
	/* No merge state may outlive the mutable pages being detached below. */
	ntfs_log_aggregate_reset(log);
	err = ntfs_log_seal_pending_page(log);
	if (err)
		goto out_abort;
	bitmap_copy(batch_committed, log->batch_committed_transaction_ids,
			NTFS_LOG_TRANSACTION_SLOT_COUNT);
	bitmap_copy(batch_forgotten, log->batch_forgotten_transaction_ids,
			NTFS_LOG_TRANSACTION_SLOT_COUNT);
	if (WARN_ON_ONCE(list_empty(&log->sealed_pages) || !last_data_len)) {
		err = -EIO;
		goto out_abort;
	}
	list_for_each_entry(page, &log->sealed_pages, list) {
		tail_previous = tail_current;
		tail_current = page;
	}
	if (WARN_ON_ONCE(!tail_current)) {
		err = -EIO;
		goto out_abort;
	}

	/* Freeze this batch. New appenders cannot modify any of its pages. */
	log->pending_ordered_data = false;
	list_splice_init(&log->pending_ordered_io, &ordered_io);
	log->pending_checkpoint_lsn = 0;
	log->pending_oldest_lsn = 0;
	log->pending_clean = false;
	list_splice_init(&log->sealed_pages, &pages);
	log->sealed_bytes = 0;
	log->pending_lsn = 0;
	log->pending_records = 0;
	log->pending_last_data_len = 0;
	log->flush_inflight = true;
	mutex_unlock(&log->append_lock);

	/* Completed data writes must precede the log records they describe. */
	err = ntfs_log_wait_ordered_io(&ordered_io);
	if (err)
		goto out_io;
	phase_started = ktime_get_ns();
	/*
	 * Readers that ignore batch markers may act on Commit records as soon
	 * as they are stable, so make completed ordered data stable first.
	 */
	if (ordered) {
		err = blkdev_issue_flush(log->vol->sb->s_bdev);
		if (err)
			goto out_io;
	}
	/*
	 * Ordered data is already stable, and home writeback waits for
	 * durable_lsn.  Write the log pages and tail copies through the page
	 * cache, then make the whole generation durable with one device cache
	 * flush: either the restart page's PREFLUSH|FUA or, when no restart
	 * state changes, a plain cache flush.  Replay validates each page, so
	 * an unpublished tail that reaches the media early is either complete
	 * or ignored.
	 */
	list_for_each_entry(page, &pages, list) {
		err = ntfs_log_raw_write(log, page->file_off, page->data,
					log->layout.page_size, false);
		if (err)
			goto out_io;
	}
	if (tail_previous)
		err = ntfs_log_write_tail_copy(log, tail_previous, 2);
	if (!err)
		err = ntfs_log_write_tail_copy(log, tail_current, 3);
	if (!err)
		err = ntfs_log_sync_logfile_pages(log);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_LOG_WRITEBACK_NS,
			ktime_get_ns() - phase_started);
	if (err)
		goto out_io;
	/*
	 * Like Windows LFS, publish the restart area only when its checkpoint
	 * state changes.  Recovery starts at the checkpoint and scans forward
	 * through valid records (using the tail copies for the last pages) to
	 * find the log end, so current_lsn in the restart area is only a lower
	 * bound.  Rewriting it on every flush costs a second cache flush on
	 * devices without FUA support.
	 */
	if (!checkpoint && log->restart_slot_valid &&
	    oldest_lsn == log->oldest_lsn) {
		phase_started = ktime_get_ns();
		err = blkdev_issue_flush(log->vol->sb->s_bdev);
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_RECORD_CACHE_FLUSH_NS,
				ktime_get_ns() - phase_started);
		if (!err)
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_RESTART_SKIPPED, 1);
	} else {
		err = ntfs_log_publish_restart(log, pending_lsn, restart_lsn,
				oldest_lsn, last_data_len, clean, false);
	}
	if (!err && checkpoint)
		ntfs_log_recording_account(
				NTFS_LOG_RECORDING_COMBINED_CHECKPOINT_FLUSH, 1);
	if (!err)
		ntfs_log_recording_account(
			NTFS_LOG_RECORDING_BATCH_COMMITTED_TRANSACTION,
			bitmap_weight(batch_committed,
				NTFS_LOG_TRANSACTION_SLOT_COUNT));
	if (err)
		goto out_io;
	if (ordered)
		ntfs_log_recording_account(NTFS_LOG_RECORDING_ORDERED_FLUSH, 1);
	/* The restart page or cache flush made the generation durable. */
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RECORD_FLUSH, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_FLUSHED_RECORD,
			pending_records);
out_io:
	mutex_lock(&log->append_lock);
	log->flush_inflight = false;
	if (err)
		goto out_abort;
	if (log->aborted) {
		err = -EROFS;
		goto out_append;
	}
	bitmap_andnot(log->batch_committed_transaction_ids,
			log->batch_committed_transaction_ids, batch_committed,
			NTFS_LOG_TRANSACTION_SLOT_COUNT);
	bitmap_andnot(log->batch_forgotten_transaction_ids,
			log->batch_forgotten_transaction_ids, batch_forgotten,
			NTFS_LOG_TRANSACTION_SLOT_COUNT);
	bitmap_andnot(log->retired_transaction_ids,
			log->retired_transaction_ids, batch_forgotten,
			NTFS_LOG_TRANSACTION_SLOT_COUNT);
	WRITE_ONCE(log->checkpoint_lsn, restart_lsn);
	WRITE_ONCE(log->oldest_lsn, oldest_lsn);
	log->layout.oldest_lsn = oldest_lsn;
	log->layout.current_lsn = pending_lsn;
	/* Home writeback may proceed only after replay can discover this LSN. */
	WRITE_ONCE(log->durable_lsn, pending_lsn);
	ntfs_log_promote_deferred(log, batch_committed);
	wake_up_all(&log->durable_wait);
	if (flushed)
		*flushed = true;
	goto out_append;

out_abort:
	ntfs_log_abort_writer(log, err);
out_append:
	mutex_unlock(&log->append_lock);
out_flush:
	ntfs_log_free_sealed_pages(&pages);
	mutex_unlock(&log->flush_lock);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_FLUSH_NS,
			ktime_get_ns() - started);
	return err;
}

/* Wider deferred ranges pin the whole stream rather than scan its pages. */
#define NTFS_LOG_PIN_RANGE_VCNS	1024

#define NTFS_LOG_BACKGROUND_CHECKPOINT_DELAY	(30 * HZ)

/* Only slots in the marker just made durable may release their reservations. */
static void ntfs_log_promote_deferred(struct ntfs_log *log,
		const unsigned long *batch_retired)
{
	unsigned int kind;

	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[kind];
		struct ntfs_log_home_undo *entry, *next;
		bool ready = false;

		list_for_each_entry_safe(entry, next, &queue->pending, list) {
			if (!test_bit(entry->deferred_slot, batch_retired))
				continue;
			list_move_tail(&entry->list, &queue->ready);
			ready = true;
		}
		if (ready)
			queue_work(queue->workqueue, &queue->work);
	}
}

/* append_lock must be held. Active handles lose only optional merge state. */
static void ntfs_log_aggregate_reset(struct ntfs_log *log)
{
	struct ntfs_log_aggregate_record *record;
	struct ntfs_log_aggregate_record *next;

	list_for_each_entry_safe(record, next, &log->aggregate_records,
			batch_list) {
		if (!list_empty(&record->handle_list))
			list_del_init(&record->handle_list);
		if (!hlist_unhashed(&record->hash_node))
			hlist_del_init(&record->hash_node);
		list_del(&record->batch_list);
		kfree(record);
	}
	log->aggregate_bytes = 0;
}
