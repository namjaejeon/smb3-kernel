/* SPDX-License-Identifier: GPL-2.0-or-later */
/* NTFS journal interface for metadata updates, writeback and recovery. */
#ifndef _LINUX_NTFS_JOURNAL_H
#define _LINUX_NTFS_JOURNAL_H

#include <linux/types.h>

struct attr_record;
struct index_block;
struct index_entry;
struct inode;
struct iomap_writepage_ctx;
struct mft_record;
struct ntfs_log;
struct ntfs_log_handle;
struct ntfs_ordered_io;
struct ntfs_volume;
struct restart_page_header;
struct runlist_element;

/* Journal statistics. */
int ntfs_log_replay_stats_init(void);
void ntfs_log_replay_stats_exit(void);
void ntfs_log_account_metadata_home_flush(u64 nanoseconds);
void ntfs_log_account_unmount_final_flush(u64 nanoseconds);
void ntfs_log_account_lifecycle_fallback_flush(u64 nanoseconds);

/* Mount, recovery and shutdown. */
bool ntfs_check_logfile(struct inode *log_vi,
		struct restart_page_header **rp, u64 *restart_pos);
bool ntfs_empty_logfile(struct inode *log_vi);

/* Order metadata writeback and data I/O against the log. */
int ntfs_log_wait_lsn(struct ntfs_volume *vol, u64 required_lsn);
int ntfs_log_writeback_lsn(struct ntfs_volume *vol, u64 required_lsn,
		bool sync);
int ntfs_log_wait_inode(struct inode *vi);
int ntfs_log_writeback_inode(struct inode *vi, bool sync);
bool ntfs_log_inode_metadata_durable(struct inode *vi);
int ntfs_log_datasync_flush(struct ntfs_volume *vol);
int ntfs_log_fsync(struct ntfs_volume *vol);
int ntfs_log_ordered_data(struct ntfs_log_handle *handle);
struct ntfs_ordered_io *ntfs_log_ordered_io_begin(
		struct ntfs_log_handle *handle, struct inode *inode);
int ntfs_log_ordered_io_submit(struct ntfs_log_handle *handle,
		struct inode *inode, loff_t start, loff_t end,
		struct ntfs_ordered_io *ordered);
int ntfs_log_ordered_io_cancel(struct ntfs_ordered_io *ordered,
		struct inode *inode, loff_t start, loff_t end);
int ntfs_log_ordered_writeback_submit(struct ntfs_ordered_io *ordered,
		struct iomap_writepage_ctx *wpc, int error);

/* The first small undo is copied into the handle and released with it. */
#define NTFS_LOG_HOME_UNDO_BUFFER_BYTES	128

enum ntfs_log_deferred_kind {
	NTFS_LOG_DEFERRED_CLUSTERS,
	NTFS_LOG_DEFERRED_MFT,
	NTFS_LOG_DEFERRED_KINDS,
};

/* MFT records and attributes. */
/* On-disk payload used by SetNewAttributeSizes redo/undo records. */
struct ntfs_new_attribute_sizes {
	__le64 alloc_size;
	__le64 valid_size;
	__le64 data_size;
	__le64 total_size;
} __packed;

#endif /* _LINUX_NTFS_JOURNAL_H */
