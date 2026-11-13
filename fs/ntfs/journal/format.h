/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NTFS $LogFile on-disk format and record layout.
 *
 * Copyright (c) 2000-2005 Anton Altaparmakov
 */

#ifndef _LINUX_NTFS_JOURNAL_FORMAT_H
#define _LINUX_NTFS_JOURNAL_FORMAT_H

#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/overflow.h>
#include <linux/types.h>

struct inode;

/*
 * Journal (LogFile) organization:
 *
 * Two restart areas present in the first two pages (restart pages, one restart
 * area in each page).  When the volume is dismounted they should be identical,
 * except for the update sequence array which usually has a different update
 * sequence number.
 *
 * These are followed by log records organized in pages headed by a log record
 * header going up to log file size.  Not all pages contain log records when a
 * volume is first formatted, but as the volume ages, all records will be used.
 * When the log file fills up, the records at the beginning are purged (by
 * modifying the oldest_lsn to a higher value presumably) and writing begins
 * at the beginning of the file.  Effectively, the log file is viewed as a
 * circular entity.
 *
 * The writer uses version 1.1. Recovery can also read version 2.0 logs.
 */

/* Some LogFile related constants. */
#define MaxLogFileSize		0x100000000ULL
#define DefaultLogPageSize	4096
#define MinLogRecordPages	48

/*
 * Log file restart page header (begins the restart area).
 *
 * @magic: The magic is "RSTR".
 * @usa_ofs: See ntfs_record struct definition in layout.h.  When creating,
 *   set this to be immediately after this header structure (without any
 *   alignment).
 * @usa_count: See ntfs_record struct definition in layout.h.
 * @chkdsk_lsn: The last log file sequence number found by chkdsk.  Only
 *   used when the magic is changed to "CHKD".  Otherwise this is zero.
 * @system_page_size: Byte size of system pages when the log file was
 *   created, has to be >= 512 and a power of 2.  Use this to calculate
 *   the required size of the usa (usa_count) and add it to usa_ofs. Then
 *   verify that the result is less than the value of
 *   the restart_area_offset.
 * @log_page_size: Byte size of log file pages, has to be >= 512 and
 *   a power of 2.  The default is 4096 and is used when the system page
 *   size is between 4096 and 8192.  Otherwise this is set to the system
 *   page size instead.
 * @restart_area_offset: Byte offset from the start of this header to
 *   the RESTART_AREA. Value has to be aligned to 8-byte boundary.  When
 *   creating, set this to be after the usa.
 * @minor_ver: Log file minor version.
 * @major_ver: Log file major version.
 */
struct restart_page_header {
	__le32 magic;
	__le16 usa_ofs;
	__le16 usa_count;
	__le64 chkdsk_lsn;
	__le32 system_page_size;
	__le32 log_page_size;
	__le16 restart_area_offset;
	__le16 minor_ver;
	__le16 major_ver;
} __packed;

/*
 * Constant for the log client indices meaning that there are no client records
 * in this particular client array.  Also inside the client records themselves,
 * this means that there are no client records preceding or following this one.
 */
#define LOGFILE_NO_CLIENT	cpu_to_le16(0xffff)
#define LOGFILE_NO_CLIENT_CPU	0xffff

/*
 * These are the so far known RESTART_AREA_* flags (16-bit) which contain
 * information about the log file in which they are present.
 * gcc: Force enum bit width to 16.
 */
enum {
	RESTART_SINGLE_PAGE_IO	= cpu_to_le16(0x0001),
	RESTART_VOLUME_IS_CLEAN	= cpu_to_le16(0x0002),
	RESTART_SPACE_FILLER	= cpu_to_le16(0xffff),
} __packed;

/*
 * Log file restart area record.  The offset of this record is found by adding
 * the offset of the RESTART_PAGE_HEADER to the restart_area_offset value found
 * in it.  See notes at restart_area_offset above.
 *
 * @current_lsn: The current, i.e. last LSN inside the log when
 *   the restart area was last written.  This happens often but what is
 *   the interval?  Is it just fixed time or is it every time a check point
 *   is written or somethine else?  On create set to 0.
 * @log_clients: Number of log client records in the array of log client
 *   records which follows this restart area.  Must be 1.
 * @client_free_list: The index of the first free log client record in
 *   the array of log client records.  LOGFILE_NO_CLIENT means that there
 *   are no free log client records in the array.  If != LOGFILE_NO_CLIENT,
 *   check that log_clients > client_free_list.  On Win2k and presumably
 *   earlier, on a clean volume this is != LOGFILE_NO_CLIENT, and it should
 *   be 0, i.e. the first (and only) client record is free and thus
 *   the logfile is closed and hence clean.  A dirty volume would have left
 *   the logfile open and hence this would be LOGFILE_NO_CLIENT.  On WinXP
 *   and presumably later, the logfile is always open, even on clean
 *   shutdown so this should always be LOGFILE_NO_CLIENT.
 * @client_in_use_list: The index of the first in-use log client record in
 *   the array of log client records.  LOGFILE_NO_CLIENT means that there
 *   are no in-use log client records in the array.
 *   If != LOGFILE_NO_CLIENT check that log_clients > client_in_use_list.
 *   On Win2k and presumably earlier, on a clean volume this is
 *   LOGFILE_NO_CLIENT, i.e. there are no client records in use and thus
 *   the logfile is closed and hence clean.  A dirty volume would have left
 *   the logfile open and hence this would be != LOGFILE_NO_CLIENT, and it
 *   should be 0, i.e. the first (and only) client record is in use.  On
 *   WinXP and presumably later, the logfile is always open, even on clean
 *   shutdown so this should always be 0.
 * @flags: Flags modifying LFS behaviour.  RESTART_SINGLE_PAGE_IO indicates
 *   that log pages are written with single-page I/O.  On WinXP and presumably
 *   later, if the logfile was shutdown cleanly, the second bit,
 *   RESTART_VOLUME_IS_CLEAN, is set.
 *   This bit is cleared when the volume is mounted by WinXP and set when
 *   the volume is dismounted, thus if the logfile is dirty, this bit is
 *   clear.  Thus we don't need to check the Windows version to determine
 *   if the logfile is clean.  Instead if the logfile is closed, we know
 *   it must be clean.  If it is open and this bit is set, we also know
 *   it must be clean.  If on the other hand the logfile is open and this
 *   bit is clear, we can be almost certain that the logfile is dirty.
 * @seq_number_bits: How many bits to use for the sequence number.  This
 *   is calculated as 67 - the number of bits required to store the logfile
 *   size in bytes and this can be used in with the specified file_size as
 *   a consistency check.
 * @restart_area_length: Length of the restart area including the client
 *   array.  Following checks required if version matches.  Otherwise,
 *   skip them.  restart_area_offset + restart_area_length has to be
 *   <= system_page_size.  Also, restart_area_length has to be >=
 *   client_array_offset + (log_clients * sizeof(log client record)).
 * @client_array_offset: Offset from the start of this record to the first
 *   log client record if versions are matched.  When creating, set this
 *   to be after this restart area structure, aligned to 8-bytes boundary.
 *   If the versions do not match, this is ignored and the offset is
 *   assumed to be (sizeof(RESTART_AREA) + 7) &  ~7, i.e. rounded up to
 *   first 8-byte boundary.  Either way, client_array_offset has to be
 *   aligned to an 8-byte boundary.  Also, restart_area_offset +
 *   client_array_offset has to be <= 510.  Finally, client_array_offset +
 *   (log_clients * sizeof(log client record)) has to be <= system_page_size.
 *   On Win2k and presumably earlier, this is 0x30, i.e. immediately
 *   following this record.  On WinXP and presumably later, this is 0x40,
 *   i.e. there are 16 extra bytes between this record and the client
 *   array.  This probably means that the RESTART_AREA record is actually
 *   bigger in WinXP and later.
 * @file_size: Usable byte size of the log file.
 *   If the restart_area_offset + the offset of the file_size are > 510
 *   then corruption has occurred.  This is the very first check when
 *   starting with the restart_area as if it fails it means that some of
 *   the above values will be corrupted by the multi sector transfer
 *   protection.  The file_size has to be rounded down to be a multiple
 *   of the log_page_size in the RESTART_PAGE_HEADER and then it has to be
 *   at least big enough to store the two restart pages and 48 (0x30) log
 *   record pages.
 * @last_lsn_data_length: Length of data of last LSN, not including the log
 *   record header.  On create set to 0.
 * @log_record_header_length: Byte size of the log record header.  If the
 *   version matches then check that the value of log_record_header_length
 *   is a multiple of 8, i.e. (log_record_header_length + 7) & ~7 ==
 *   log_record_header_length.  When creating set it to
 *   sizeof(LOG_RECORD_HEADER), aligned to 8 bytes.
 * @log_page_data_offset: Offset to the start of data in a log record page.
 *   Must be a multiple of 8.  On create set it to immediately after
 *   the update sequence array of the log record page.
 * @restart_log_open_count: A counter that gets incremented every time
 *   the logfile is restarted which happens at mount time when the logfile
 *   is opened. When creating set to a random value.  Win2k sets it to
 *   the low 32 bits of the current system time in NTFS format (see time.h).
 * @reserved: Reserved/alignment to 8-byte boundary.
 */
struct restart_area {
	__le64 current_lsn;
	__le16 log_clients;
	__le16 client_free_list;
	__le16 client_in_use_list;
	__le16 flags;
	__le32 seq_number_bits;
	__le16 restart_area_length;
	__le16 client_array_offset;
	__le64 file_size;
	__le32 last_lsn_data_length;
	__le16 log_record_header_length;
	__le16 log_page_data_offset;
	__le32 restart_log_open_count;
	__le32 reserved;
} __packed;

/*
 * Log client record.  The offset of this record is found by adding the offset
 * of the RESTART_AREA to the client_array_offset value found in it.
 *
 * @oldest_lsn: Oldest LSN needed by this client.  On create set to 0.
 * @client_restart_lsn: LSN at which this client needs to restart
 *   the volume, i.e. the current position within the log file.
 *   At present, if clean this should = current_lsn in restart area but it
 *   probably also = current_lsn when dirty most of the time.
 *   At create set to 0.
 * @prev_client: The offset to the previous log client record in the array
 *   of log client records.  LOGFILE_NO_CLIENT means there is no previous
 *   client record, i.e. this is the first one.  This is always
 *   LOGFILE_NO_CLIENT.
 * @next_client: The offset to the next log client record in the array of
 *   log client records.  LOGFILE_NO_CLIENT means there are no next client
 *   records, i.e. this is the last one.  This is always LOGFILE_NO_CLIENT.
 * @seq_number: On Win2k and presumably earlier, this is set to zero every
 *   time the logfile is restarted and it is incremented when the logfile
 *   is closed at dismount time.  Thus it is 0 when dirty and 1 when clean.
 *   On WinXP and presumably later, this is always 0.
 * @reserved[6]: Reserved/alignment.
 * @client_name_length: Length of client name in bytes.  Should always be 8.
 * @client_name[64]: Name of the client in Unicode. Should always be "NTFS"
 *   with the remaining bytes set to 0.
 */
struct log_client_record {
	__le64 oldest_lsn;
	__le64 client_restart_lsn;
	__le16 prev_client;
	__le16 next_client;
	__le16 seq_number;
	u8 reserved[6];
	__le32 client_name_length;
	__le16 client_name[64];
} __packed;

/* Version 1.1 reserves four pages before the circular RCRD area. */
#define NTFS_LOG_V1_MINOR	1
#define NTFS_LOG_V1_MAJOR	1

#define LFS_CLIENT_RECORD	cpu_to_le32(1)
#define LFS_CLIENT_RESTART	cpu_to_le32(2)

#define LOG_RECORD_MULTI_PAGE	cpu_to_le16(1)
#define LOG_RECORD_REDO_NOT_INLINE cpu_to_le16(2)
#define LOG_RECORD_UNDO_NOT_INLINE cpu_to_le16(4)

#define LOG_PAGE_LOG_RECORD_END	cpu_to_le32(1)

#define RESTART_ENTRY_ALLOCATED_LE32 0xffffffff
#define RESTART_ENTRY_ALLOCATED_LE cpu_to_le32(RESTART_ENTRY_ALLOCATED_LE32)

/* Backwards-skippable Noop payload used as this writer's durable batch fence. */
#define NTFS_LOG_BATCH_COMMIT_MAGIC	0x54494d4d4f435442ULL /* BTCOMMIT */
#define NTFS_LOG_BATCH_COMMIT_VERSION_V1	1
#define NTFS_LOG_BATCH_COMMIT_VERSION		2

/* The marker is committed only by a restart page whose current_lsn covers it. */
#define NTFS_LOG_BATCH_COMMIT_RESTART_REQUIRED	0x0001

enum ntfs_log_operation {
	Noop = 0x00,
	CompensationLogRecord = 0x01,
	InitializeFileRecordSegment = 0x02,
	DeallocateFileRecordSegment = 0x03,
	WriteEndOfFileRecordSegment = 0x04,
	CreateAttribute = 0x05,
	DeleteAttribute = 0x06,
	UpdateResidentValue = 0x07,
	UpdateNonresidentValue = 0x08,
	UpdateMappingPairs = 0x09,
	DeleteDirtyClusters = 0x0A,
	SetNewAttributeSizes = 0x0B,
	AddIndexEntryRoot = 0x0C,
	DeleteIndexEntryRoot = 0x0D,
	AddIndexEntryAllocation = 0x0E,
	DeleteIndexEntryAllocation = 0x0F,
	WriteEndOfIndexBuffer = 0x10,
	SetIndexEntryVcnRoot = 0x11,
	SetIndexEntryVcnAllocation = 0x12,
	UpdateFileNameRoot = 0x13,
	UpdateFileNameAllocation = 0x14,
	SetBitsInNonresidentBitMap = 0x15,
	ClearBitsInNonresidentBitMap = 0x16,
	HotFix = 0x17,
	EndTopLevelAction = 0x18,
	PrepareTransaction = 0x19,
	CommitTransaction = 0x1A,
	ForgetTransaction = 0x1B,
	OpenNonresidentAttribute = 0x1C,
	OpenAttributeTableDump = 0x1D,
	AttributeNamesDump = 0x1E,
	DirtyPageTableDump = 0x1F,
	TransactionTableDump = 0x20,
	UpdateRecordDataRoot = 0x21,
	UpdateRecordDataAllocation = 0x22,
	UpdateRelativeDataIndex = 0x23,
	UpdateRelativeDataAllocation = 0x24,
	ZeroEndOfFileRecord = 0x25,
};

enum ntfs_transact_state {
	TransactionUninitialized = 0,
	TransactionActive,
	TransactionPrepared,
	TransactionCommitted,
};

/* LFS header at the front of every client record. */
struct ntfs_lfs_record_hdr {
	__le64 this_lsn;
	__le64 client_prev_lsn;
	__le64 client_undo_next_lsn;
	__le32 client_data_len;
	__le16 client_seq;
	__le16 client_idx;
	__le32 record_type;
	__le32 transact_id;
	__le16 flags;
	u8 reserved[6];
} __packed;

/* NTFS redo/undo descriptor at the front of a normal client payload. */
struct ntfs_log_rec_hdr {
	__le16 redo_op;
	__le16 undo_op;
	__le16 redo_off;
	__le16 redo_len;
	__le16 undo_off;
	__le16 undo_len;
	__le16 target_attr;
	__le16 lcns_follow;
	__le16 record_off;
	__le16 attr_off;
	__le16 cluster_off;
	__le16 reserved;
	__le64 target_vcn;
	__le64 page_lcns[];
} __packed;

struct ntfs_log_batch_commit {
	__le64 magic;
	__le64 magic_inv;
	__le64 generation;
	__le64 generation_inv;
	__le64 first_lsn;
	__le64 last_lsn;
	__le32 record_count;
	__le16 version;
	__le16 flags;
} __packed;

struct ntfs_log_batch_transactions {
	__le16 bitmap_bytes;
	__le16 bitmap_bits;
	__le32 committed_count;
	u8 bitmap[];
} __packed;

struct ntfs_page_record_hdr {
	__le16 next_record_off;
	u8 reserved[6];
	__le64 last_end_lsn;
} __packed;

struct ntfs_log_page_hdr {
	__le32 magic;
	__le16 usa_ofs;
	__le16 usa_count;
	__le64 lsn;
} __packed;

struct ntfs_record_page_hdr {
	struct ntfs_log_page_hdr rhdr;
	__le32 rflags;
	__le16 page_count;
	__le16 page_pos;
	struct ntfs_page_record_hdr record_hdr;
} __packed;

struct ntfs_log_restart_table {
	__le16 size;
	__le16 used;
	__le16 total;
	__le16 reserved0;
	__le16 reserved1;
	__le16 reserved2;
	__le32 free_goal;
	__le32 first_free;
	__le32 last_free;
} __packed;

struct ntfs_log_checkpoint {
	__le32 major_ver;
	__le32 minor_ver;
	__le64 check_point_start;
	__le64 open_attr_table_lsn;
	__le64 attr_names_lsn;
	__le64 dirty_pages_table_lsn;
	__le64 transact_table_lsn;
	__le32 open_attr_len;
	__le32 attr_names_len;
	__le32 dirty_pages_len;
	__le32 transact_table_len;
} __packed;

/* Vista and later NTFS append this client data to a restart record. */
struct ntfs_log_checkpoint_vista {
	struct ntfs_log_checkpoint checkpoint;
	__le64 usn_journal_delta;
	__le64 previous_restart_lsn;
	__le32 bytes_per_cluster;
	__le32 reserved;
	__le64 usn_journal_mft_ref;
	__le64 reserved2;
	__le64 oldest_lsn;
} __packed;

/* Version 1.1 open-attribute restart-table entry. */
struct ntfs_open_attr_entry_disk {
	__le32 next;
	__le32 bytes_per_index;
	__le32 type;
	u8 is_dirty_pages;
	u8 is_attr_name;
	u8 name_len;
	u8 reserved;
	__le64 mref;
	__le64 open_record_lsn;
	__le64 ptr;
} __packed;

/*
 * struct ntfs_attr_name_entry - Variable-length attribute-name table entry
 *
 * Binds a UTF-16 attribute name blob to an open-attribute entry offset inside
 * the checkpoint dump.
 *
 * @off:                  Offset of the owning open-attribute entry inside the
 *                        serialized open-attribute table.
 * @name_bytes:           Length in bytes of the trailing UTF-16 name buffer.
 * @name:                 Flexible UTF-16 attribute name payload.
 */
struct ntfs_attr_name_entry {
	__le16 off;
	__le16 name_bytes;
	__le16 name[];
} __packed;

/*
 * struct ntfs_dirty_page_entry - One dirty-page slot from the checkpoint dump
 *
 * Records which attribute/page range was dirty and the oldest LSN whose data
 * may still need to be replayed for that page.
 *
 * @next:                 Restart-table link / bookkeeping field for the next
 *                        slot.
 * @target_attr:          Open-attribute table slot for the dirty attribute.
 * @transfer_len:         Length of the dirty range represented by this entry.
 * @lcns_follow:          Number of trailing LCN values that belong to the
 *                        serialized entry.
 * @vcn:                  Starting VCN of the dirty range.
 * @oldest_lsn:           Earliest LSN whose contents may still be needed to
 *                        refresh this page.
 */
struct ntfs_dirty_page_entry {
	__le32 next;
	__le32 target_attr;
	__le32 transfer_len;
	__le32 lcns_follow;
	__le64 vcn;
	__le64 oldest_lsn;
	__le64 page_lcns[];
} __packed;

/* Version 1.1 transaction restart-table entry. */
struct ntfs_transaction_entry {
	__le32 next;
	u8 transact_state;
	u8 reserved[3];
	__le64 first_lsn;
	__le64 prev_lsn;
	__le64 undo_next_lsn;
	__le32 undo_records;
	__le32 undo_len;
} __packed;

/* Payload shared by SetBits/ClearBits recording and replay. */
struct ntfs_bitmap_range {
	__le32 bitmap_off;
	__le32 bits;
} __packed;

struct ntfs_lcn_range {
	__le64 lcn;
	__le64 len;
} __packed;

struct ntfs_open_attr_entry_disk32 {
	__le32 next;
	__le32 ptr;
	__le64 mref;
	__le64 open_record_lsn;
	u8 is_dirty_pages;
	u8 is_attr_name;
	u8 reserved0[2];
	__le32 type;
	u8 name_len;
	u8 reserved1[3];
	__le32 attribute_name;
	__le32 bytes_per_index;
} __packed;

static_assert(sizeof(struct ntfs_open_attr_entry_disk32) == 0x2c);

struct ntfs_dirty_page_entry32 {
	__le32 next;
	__le32 target_attr;
	__le32 transfer_len;
	__le32 lcns_follow;
	__le32 reserved;
	__le32 vcn_low;
	__le32 vcn_high;
	__le32 oldest_lsn_low;
	__le32 oldest_lsn_high;
	__le32 page_lcns[];
} __packed;

static_assert(sizeof(struct ntfs_dirty_page_entry32) == 0x24);

/*
 * struct ntfs_file_name_dup_info - Logged $FILE_NAME duplicate-info subset
 *
 * Matches the timestamp, size, and attribute portion of a FILE_NAME attribute
 * that certain rename/index update records need to copy into directory entries.
 *
 * @creation_time:        File creation timestamp.
 * @last_data_change_time:
 *                        Last data modification timestamp.
 * @last_mft_change_time: Last metadata change timestamp.
 * @last_access_time:     Last access timestamp.
 * @allocated_size:       Allocated size copied into the directory entry.
 * @data_size:            Logical data size copied into the directory entry.
 * @file_attributes:      FILE_ATTR_* bitmask copied into the directory entry.
 * @type.ea.packed_ea_size:
 *                        Packed EA size when the duplicate-info represents EA
 *                        metadata.
 * @type.ea.reserved:     Reserved padding in the EA view.
 * @type.rp.reparse_point_tag:
 *                        Reparse point tag when the duplicate-info describes a
 *                        reparse point entry.
 */
struct ntfs_file_name_dup_info {
	__le64 creation_time;
	__le64 last_data_change_time;
	__le64 last_mft_change_time;
	__le64 last_access_time;
	__le64 allocated_size;
	__le64 data_size;
	__le32 file_attributes;
	union {
		struct {
			__le16 packed_ea_size;
			__le16 reserved;
		} __packed ea;
		struct {
			__le32 reparse_point_tag;
		} __packed rp;
	} __packed type;
} __packed;

static_assert(sizeof(struct ntfs_lfs_record_hdr) == 0x30);
static_assert(sizeof(struct ntfs_log_rec_hdr) == 0x20);
static_assert(sizeof(struct ntfs_record_page_hdr) == 0x28);
static_assert(sizeof(struct ntfs_log_restart_table) == 0x18);
static_assert(sizeof(struct ntfs_log_checkpoint) == 0x40);
static_assert(sizeof(struct ntfs_log_checkpoint_vista) == 0x70);
static_assert(sizeof(struct ntfs_open_attr_entry_disk) == 0x28);
static_assert(sizeof(struct ntfs_transaction_entry) == 0x28);

#define NTFS_LOG_V1_FIRST_PAGE	4
#define NTFS_LOG_V1_TAIL_COPIES	2

struct ntfs_log_tail_copy {
	u64 file_off;
	u64 last_end_lsn;
};

/* Geometry and LSN bounds used by both the replay reader and page writer. */
struct ntfs_logfile_layout {
	u32 system_page_size;
	u32 page_size;
	u32 page_mask;
	u64 log_size;
	u64 first_page;
	u32 seq_num_bits;
	u32 file_data_bits;
	u16 record_header_len;
	u16 data_off;
	u64 current_lsn;
	u64 oldest_lsn;
	u16 client_seq;
	u16 client_idx;
	struct ntfs_log_tail_copy tail_copies[NTFS_LOG_V1_TAIL_COPIES];
};

#define NTFS_LOG_TRANSACTION_SLOT_COUNT \
	DIV_ROUND_UP(U16_MAX - sizeof(struct ntfs_log_restart_table), \
			sizeof(struct ntfs_transaction_entry))
#define NTFS_LOG_TRANSACTION_BITMAP_BYTES \
	DIV_ROUND_UP(NTFS_LOG_TRANSACTION_SLOT_COUNT, 8)

static inline int ntfs_log_transaction_slot_index(u32 id)
{
	const u32 first = sizeof(struct ntfs_log_restart_table);
	const u32 stride = sizeof(struct ntfs_transaction_entry);
	u32 index;

	if (id < first || (id - first) % stride)
		return -EINVAL;
	index = (id - first) / stride;
	return index < NTFS_LOG_TRANSACTION_SLOT_COUNT ? index : -EINVAL;
}

static inline u64 ntfs_log_total_avail(const struct ntfs_logfile_layout *layout)
{
	u64 pages;

	if (layout->log_size <= layout->first_page ||
	    layout->page_size <= layout->data_off)
		return 0;

	pages = (layout->log_size - layout->first_page) / layout->page_size;
	return pages * (layout->page_size - layout->data_off);
}

static inline int ntfs_lsn_to_byte_off(const struct ntfs_logfile_layout *layout,
		u64 lsn, u64 *byte_off)
{
	u64 t;

	if (!layout || !byte_off || !layout->seq_num_bits ||
	    layout->seq_num_bits <= 3 || layout->seq_num_bits >= 64)
		return -EINVAL;

	t = lsn << layout->seq_num_bits;
	t >>= layout->seq_num_bits - 3;
	if (t >= layout->log_size)
		return -EINVAL;

	*byte_off = t;
	return 0;
}

static inline u64 ntfs_next_page_off(const struct ntfs_logfile_layout *layout,
		u64 page_off)
{
	page_off = (page_off & ~((u64)layout->page_mask)) + layout->page_size;
	return page_off >= layout->log_size ? layout->first_page : page_off;
}

static inline u64 ntfs_byte_off_to_lsn(const struct ntfs_logfile_layout *layout,
		u64 byte_off, u64 seq)
{
	return (byte_off >> 3) + (seq << layout->file_data_bits);
}

/* Inputs to the standalone record-page serializer and batch page packer. */
struct ntfs_log_record_desc {
	u64 this_lsn;
	u64 client_prev_lsn;
	u64 client_undo_next_lsn;
	u32 record_type;
	u32 transact_id;
	u16 client_seq;
	u16 client_idx;
	u16 flags;
	const void *payload;
	u32 payload_len;
};

struct ntfs_log_record_pages {
	void *data;
	u16 nr_pages;
	u32 page_size;
};

struct ntfs_log_operation_desc {
	u16 redo_op;
	u16 undo_op;
	u16 target_attr;
	u16 record_off;
	u16 attr_off;
	u16 cluster_off;
	u64 target_vcn;
	const u64 *page_lcns;
	u16 lcns_follow;
	const void *undo_data;
	u16 undo_len;
	const void *redo_data;
	u16 redo_len;
};

struct ntfs_log_payload {
	void *data;
	u32 len;
};

/* Restart pages and circular log records. */
int ntfs_log_init_v1_layout(u64 log_size, u32 page_size,
		struct ntfs_logfile_layout *layout);
int ntfs_log_prepare_record_buffer(
		const struct ntfs_logfile_layout *layout,
		const struct ntfs_log_record_desc *desc, u16 nr_pages,
		void **record_out, u32 *record_bytes_out);
int ntfs_log_build_record_pages(const struct ntfs_logfile_layout *layout,
		const struct ntfs_log_record_desc *desc,
		struct ntfs_log_record_pages *pages);
void ntfs_log_free_record_pages(struct ntfs_log_record_pages *pages);
int ntfs_log_build_operation_payload(
		const struct ntfs_log_operation_desc *desc,
		struct ntfs_log_payload *payload);
void ntfs_log_free_payload(struct ntfs_log_payload *payload);
void ntfs_log_build_empty_checkpoint(struct ntfs_log_checkpoint *checkpoint);
int ntfs_log_build_restart_page_v1(const struct ntfs_logfile_layout *layout,
		u64 current_lsn, u64 client_restart_lsn, u64 oldest_lsn,
		u32 last_lsn_data_length, u32 restart_log_open_count, bool clean,
		void **page_out);
bool ntfs_log_validate_restart_table(const struct ntfs_log_restart_table *table,
		size_t bytes);
bool ntfs_log_validate_record(const struct ntfs_log_rec_hdr *lrh, u32 bytes,
		u32 transact_id, __le16 flags);
int ntfs_log_load_tail_copies(struct inode *log_vi,
		struct ntfs_logfile_layout *layout);
int ntfs_log_read_client_record(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 lsn,
		struct ntfs_lfs_record_hdr *hdr, void **payload, u32 *payload_len);
int ntfs_log_next_lsn(struct inode *log_vi,
		const struct ntfs_logfile_layout *layout, u64 lsn,
		const struct ntfs_lfs_record_hdr *hdr, u64 *next_lsn);
int ntfs_log_checkpoint_dump_data(const struct ntfs_lfs_record_hdr *hdr,
		const void *payload, u32 payload_len, u16 expected_op,
		u32 expected_len, const void **data, u32 *data_len);

#endif /* _LINUX_NTFS_JOURNAL_FORMAT_H */
