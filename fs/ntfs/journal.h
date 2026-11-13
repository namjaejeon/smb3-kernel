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

/* Checkpoints and space reclamation. */
int ntfs_log_mount_checkpoint(struct ntfs_volume *vol);
int ntfs_log_checkpoint(struct ntfs_volume *vol, bool clean);
void ntfs_log_inode_writeback_deferred(struct ntfs_volume *vol);
void ntfs_log_note_home_deferred(struct inode *vi, loff_t start, loff_t end);
void ntfs_log_note_mft_deferred(struct ntfs_volume *vol, u64 mft_no);
/*
 * Space-pressure checkpoint with s_umount pinning and thaw wait. Call without
 * metadata/folio/invalidate/s_umount locks or sb_start_pagefault protection.
 */
int ntfs_log_reclaim(struct ntfs_volume *vol);
/* Report log space or home writeback progress under the same lock rules. */
int ntfs_log_reclaim_for_fsync(struct ntfs_volume *vol, bool *progress);
/* Caller pins s_umount. No metadata/folio/invalidate/pagefault locks. */
int ntfs_log_reclaim_locked(struct ntfs_volume *vol);
/* Wait for checkpoint gates, with the same unlocked/thaw contract as reclaim. */
int ntfs_log_wait_ready(struct ntfs_volume *vol);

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

void ntfs_log_end_inode_writeback(struct ntfs_log *log, bool home_deferred);

/* The first small undo is copied into the handle and released with it. */
#define NTFS_LOG_HOME_UNDO_BUFFER_BYTES	128

int ntfs_log_register_home_undo(struct ntfs_log_handle *handle,
		int (*restore)(void *data), void (*release)(void *data),
		void *data);
int ntfs_log_register_home_undo_buffer(struct ntfs_log_handle *handle,
		int (*restore)(void *data), void (*release)(void *data),
		const void *data, size_t bytes);
int ntfs_log_register_home_undo_with_commit(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*commit)(void *data),
		void (*release)(void *data), void *data);
int ntfs_log_register_home_undo_with_abort(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*abort)(void *data),
		void (*release)(void *data), void *data);

enum ntfs_log_deferred_kind {
	NTFS_LOG_DEFERRED_CLUSTERS,
	NTFS_LOG_DEFERRED_MFT,
	NTFS_LOG_DEFERRED_KINDS,
};
int ntfs_log_register_deferred_free(struct ntfs_log_handle *handle,
		int (*restore)(void *data), int (*commit)(void *data),
		int (*revoke)(struct ntfs_log_handle *handle, void *data),
		void (*release)(void *data), void *data,
		enum ntfs_log_deferred_kind kind, u64 units, size_t bytes);
int ntfs_log_revoke_clusters(struct ntfs_log_handle *handle, s64 lcn,
		s64 count);
/*
 * Wait for durable deferred frees under allocation pressure.  The caller
 * must not hold the corresponding bitmap lock.
 */
int ntfs_log_reclaim_deferred(struct ntfs_volume *vol,
		enum ntfs_log_deferred_kind kind, s64 available, s64 needed,
		bool force);
/* Include committed deferred frees without making their bitmap bits reusable. */
int ntfs_log_get_free_counts(struct ntfs_volume *vol, s64 *clusters,
		s64 *mft_records);

/* MFT records and attributes. */
/* On-disk payload used by SetNewAttributeSizes redo/undo records. */
struct ntfs_new_attribute_sizes {
	__le64 alloc_size;
	__le64 valid_size;
	__le64 data_size;
	__le64 total_size;
} __packed;

#endif /* _LINUX_NTFS_JOURNAL_H */
