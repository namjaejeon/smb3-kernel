// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS journal writer, ordered I/O and group flushes. */

#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/iomap.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/random.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/writeback.h>

#include "../attrib.h"
#include "../ntfs.h"
#include "writer.h"

/* Buffered operations finish without imposing an fsync on every syscall. */
static bool journal_async_commit = true;
module_param(journal_async_commit, bool, 0444);
MODULE_PARM_DESC(journal_async_commit,
	"Batch buffered journal commits (default Y; N forces synchronous commits)");

/* Match JBD2's default maximum running-transaction age. */
static unsigned int journal_commit_interval = 5;
module_param(journal_commit_interval, uint, 0444);
MODULE_PARM_DESC(journal_commit_interval,
	"Maximum buffered journal commit age in seconds (default 5)");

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

void ntfs_log_abort_writer(struct ntfs_log *log, int err)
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

static void ntfs_log_flush_work(struct work_struct *work)
{
	struct ntfs_log *log = container_of(to_delayed_work(work),
			struct ntfs_log, flush_work);

	/* stop cancels this work before detaching the writer. */
	ntfs_log_recording_account(NTFS_LOG_RECORDING_COMMIT_WORKER, 1);
	ntfs_log_flush(log->vol);

	/*
	 * Appenders may create the next batch after flush_group() freezes this
	 * one.  A queue attempt while this callback was running is not a reliable
	 * substitute for self-rearming, so guarantee an age deadline for any tail
	 * that remains after I/O.
	 */
	mutex_lock(&log->append_lock);
	if (log->running && !log->aborted && !log->stopping && log->pending_lsn)
		queue_delayed_work(system_long_wq, &log->flush_work,
				log->commit_interval);
	mutex_unlock(&log->append_lock);
}

static void ntfs_log_deferred_flush_work(struct work_struct *work)
{
	struct ntfs_log *log = container_of(to_delayed_work(work),
			struct ntfs_log, deferred_flush_work);
	unsigned int kind;
	bool pending = false;
	int err;

	err = ntfs_log_flush(log->vol);
	mutex_lock(&log->append_lock);
	if (err && !log->aborted)
		ntfs_log_abort_writer(log, err);
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++)
		pending |= !list_empty(&log->deferred[kind].pending);
	if (log->running && !log->aborted && !log->stopping && pending)
		queue_delayed_work(system_long_wq, &log->deferred_flush_work,
				msecs_to_jiffies(NTFS_LOG_DEFERRED_FLUSH_MS));
	mutex_unlock(&log->append_lock);
}

/* The caller pins log and does not hold the corresponding bitmap lock. */
int ntfs_log_drain_deferred_queue(struct ntfs_log *log,
		enum ntfs_log_deferred_kind kind)
{
	struct ntfs_log_deferred_queue *queue = &log->deferred[kind];
	u64 lsn;
	bool pending;
	int err = 0;

	mutex_lock(&log->append_lock);
	pending = !list_empty(&queue->pending);
	lsn = log->last_client_lsn;
	if (log->aborted)
		err = -EROFS;
	mutex_unlock(&log->append_lock);
	if (!err && pending)
		err = ntfs_log_flush_group(log, lsn, false, NULL);
	if (!err)
		flush_work(&queue->work);
	if (!err && READ_ONCE(log->aborted))
		err = -EROFS;
	return err;
}

static int ntfs_log_pin_deferred(struct ntfs_volume *vol,
		struct ntfs_log **log_out)
{
	struct ntfs_log *log;
	int err = 0;

	down_read(&vol->journal_lock);
	log = vol->journal;
	if (log) {
		mutex_lock(&log->append_lock);
		if (!log->running || log->aborted || log->stopping)
			err = -EROFS;
		else
			atomic_inc(&log->deferred_users);
		mutex_unlock(&log->append_lock);
	}
	up_read(&vol->journal_lock);
	*log_out = err ? NULL : log;
	return err;
}

static void ntfs_log_unpin_deferred(struct ntfs_log *log)
{
	mutex_lock(&log->append_lock);
	if (atomic_dec_and_test(&log->deferred_users))
		wake_up_all(&log->deferred_wait);
	mutex_unlock(&log->append_lock);
}

int ntfs_log_reclaim_deferred(struct ntfs_volume *vol,
		enum ntfs_log_deferred_kind kind, s64 available, s64 needed,
		bool force)
{
	struct ntfs_log_deferred_queue *queue;
	struct ntfs_log *log;
	bool drain = false;
	int err;

	if (!vol || kind >= NTFS_LOG_DEFERRED_KINDS || needed < 0)
		return -EINVAL;
	err = ntfs_log_pin_deferred(vol, &log);
	if (err || !log)
		return err;

	queue = &log->deferred[kind];
	mutex_lock(&log->append_lock);
	if (queue->queued &&
	    (force || available < needed ||
	     (u64)(available - needed) < queue->units))
		drain = true;
	mutex_unlock(&log->append_lock);
	if (drain) {
		ntfs_log_recording_account(NTFS_LOG_RECORDING_DEFERRED_PRESSURE, 1);
		err = ntfs_log_drain_deferred_queue(log, kind);
	}
	ntfs_log_unpin_deferred(log);
	return err;
}

static int ntfs_log_snapshot_free_count(struct ntfs_log *log,
		enum ntfs_log_deferred_kind kind, atomic64_t *counter, s64 *result)
{
	struct ntfs_log_deferred_queue *queue = &log->deferred[kind];
	s64 count;
	int err = 0;

	/*
	 * The worker changes the bitmap counter and removes queued units while
	 * holding free_count_lock, so neither transition is counted twice.
	 */
	mutex_lock(&queue->free_count_lock);
	mutex_lock(&log->append_lock);
	if (log->aborted) {
		err = -EROFS;
	} else if (queue->queued_units > S64_MAX ||
		   check_add_overflow(atomic64_read(counter),
				      (s64)queue->queued_units, &count)) {
		ntfs_error(log->vol->sb, "Invalid deferred free space count.");
		err = -EOVERFLOW;
	} else {
		*result = count;
	}
	mutex_unlock(&log->append_lock);
	mutex_unlock(&queue->free_count_lock);
	return err;
}

int ntfs_log_get_free_counts(struct ntfs_volume *vol, s64 *clusters,
		s64 *mft_records)
{
	struct ntfs_log *log;
	int err;

	if (!vol || !clusters || !mft_records)
		return -EINVAL;
	err = ntfs_log_pin_deferred(vol, &log);
	if (err)
		return err;
	if (!log) {
		*clusters = atomic64_read(&vol->free_clusters);
		*mft_records = atomic64_read(&vol->free_mft_records);
		return 0;
	}
	err = ntfs_log_snapshot_free_count(log, NTFS_LOG_DEFERRED_CLUSTERS,
			&vol->free_clusters, clusters);
	if (!err)
		err = ntfs_log_snapshot_free_count(log, NTFS_LOG_DEFERRED_MFT,
				&vol->free_mft_records, mft_records);
	ntfs_log_unpin_deferred(log);
	return err;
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
int ntfs_log_wait_lsn_pinned(struct ntfs_log *log, u64 required_lsn)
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
void ntfs_log_handle_touch_mft(struct ntfs_log_handle *handle,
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

void ntfs_log_note_mft_commit(struct ntfs_log *log, u64 mft_no,
		u64 lsn)
{
	spin_lock(&log->mft_commit_lock);
	ntfs_log_raise_lsn(log, ntfs_log_mft_commit_slot(log, mft_no), lsn);
	spin_unlock(&log->mft_commit_lock);
}

/* Publish the MFT records of a committed transaction for fdatasync. */
void ntfs_log_publish_mft_commit(struct ntfs_log_handle *handle)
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
int ntfs_log_reserve_pages(struct ntfs_log *log, u32 nr_pages,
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
static int ntfs_log_write_record_pages(struct ntfs_log *log, u64 lsn,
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
static int ntfs_log_pack_record(struct ntfs_log *log,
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
int ntfs_log_seal_pending_page(struct ntfs_log *log)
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

static int ntfs_log_record_reservation(u32 used, u32 pages, bool save_undo,
		u16 redo_op, u32 *needed)
{
	u32 terminal_pages = 2;

	if (redo_op == CommitTransaction)
		terminal_pages = 1;
	else if (redo_op == ForgetTransaction)
		terminal_pages = 0;

	if (check_add_overflow(used, pages, needed) ||
	    (save_undo && check_mul_overflow(*needed, 2U, needed)) ||
	    check_add_overflow(*needed, terminal_pages, needed))
		return -EOVERFLOW;
	return 0;
}

static bool ntfs_log_forward_fits(const struct ntfs_log_handle *handle,
		u32 pages)
{
	u32 limit = handle->bounded_credits ?: handle->operation_credits;

	return pages <= limit && handle->used_credits <= limit - pages;
}

/* append_lock must be held. */
int ntfs_log_append_record(struct ntfs_log *log,
		struct ntfs_log_handle *handle, u32 transaction_id, u32 record_type,
		u64 undo_next_lsn, void *payload, u32 payload_len,
		bool save_undo, u64 *record_lsn)
{
	struct ntfs_log_record_pages pages = { };
	struct ntfs_log_record_desc desc = { };
	u32 page_capacity = log->layout.page_size - log->layout.data_off;
	u32 record_bytes;
	u32 nr_pages32;
	u32 charged_pages;
	u64 byte_off;
	u64 sequence;
	u64 next_lsn;
	u64 lsn;
	u16 redo_op = Noop;
	int err;

	if (!payload || !payload_len ||
	    check_add_overflow((u32)log->layout.record_header_len,
			payload_len, &record_bytes))
		return -EINVAL;
	nr_pages32 = DIV_ROUND_UP(record_bytes, page_capacity);
	if (!nr_pages32 || nr_pages32 > U16_MAX)
		return -E2BIG;
	if (record_type == le32_to_cpu(LFS_CLIENT_RECORD) &&
	    payload_len >= sizeof(struct ntfs_log_rec_hdr))
		redo_op = le16_to_cpu(((struct ntfs_log_rec_hdr *)payload)->redo_op);
	charged_pages = nr_pages32;
	if (handle && handle->packed) {
		struct ntfs_log_packed_append *packed = handle->packed;

		if (nr_pages32 != 1)
			return -E2BIG;
		err = ntfs_lsn_to_byte_off(&log->layout, log->head_lsn,
				&byte_off);
		if (err)
			return err;
		if (packed->started && log->pending_page &&
		    packed->page_off == log->pending_page_off &&
		    (byte_off & ~((u64)log->layout.page_mask)) ==
			    packed->page_off &&
		    record_bytes <= log->layout.page_size -
			    (byte_off & log->layout.page_mask))
			charged_pages = 0;
		else if (!packed->started && save_undo)
			/* The first CLR page may already contain other records. */
			charged_pages++;
	}
	if (handle) {
		u32 growth_headroom = 0;
		u32 needed;
		int reserve_err;

		if (save_undo && !ntfs_log_forward_fits(handle, charged_pages)) {
			if (log->vol && log->vol->sb)
				ntfs_error(log->vol->sb,
					"Journal transaction exceeded physical credit limit (record pages %u, used %u, limit %u, error -ENOSPC).",
					nr_pages32, handle->used_credits,
					handle->bounded_credits ?:
						handle->operation_credits);
			return -ENOSPC;
		}

		/*
		 * Keep room for CLRs and the terminal records. The batch marker
		 * uses emergency ring space.
		 */
		reserve_err = ntfs_log_record_reservation(handle->used_credits,
				charged_pages, save_undo, redo_op, &needed);
		if (reserve_err || needed > handle->reserved_credits) {
			if (!reserve_err)
				reserve_err = ntfs_log_grow_reservation(handle,
						needed - handle->reserved_credits,
						&growth_headroom);
			if (reserve_err) {
				ntfs_log_recording_account(
					NTFS_LOG_RECORDING_RESERVATION_FAILURE, 1);
				if (reserve_err == -ENOSPC)
					ntfs_log_request_checkpoint(log);
				if (reserve_err == -ENOSPC && handle->nowait) {
					reserve_err = -EAGAIN;
					ntfs_log_recording_account(
						NTFS_LOG_RECORDING_LOCKED_BEGIN_DEFER, 1);
				}
				if (reserve_err != -EAGAIN && log->vol && log->vol->sb)
					ntfs_error(log->vol->sb,
						"Journal transaction reservation growth failed (txid %u, caller %pS, credit limit %u, checkpoint headroom %u, growth headroom %u, growth credits %u, record pages %u, used %u, reserved %u, log reserved %u, head LSN 0x%llx, oldest LSN 0x%llx, error %d).",
						handle->transaction_id, (void *)handle->caller_ip,
						handle->operation_credits,
						handle->writeback ? 0 : handle->operation_credits,
						growth_headroom, log->growth_credits,
						nr_pages32,
						handle->used_credits, handle->reserved_credits,
						log->reserved_pages,
						(unsigned long long)log->head_lsn,
						(unsigned long long)log->oldest_lsn, reserve_err);
				return reserve_err;
			}
		}
	}
	/* Multi-page records start on a fresh page and keep the old serializer. */
	if (nr_pages32 > 1) {
		err = ntfs_log_seal_pending_page(log);
		if (err)
			goto out_abort;
	} else if (log->pending_page) {
		err = ntfs_lsn_to_byte_off(&log->layout, log->head_lsn,
				&byte_off);
		if (err)
			goto out_abort;
		if ((byte_off & ~((u64)log->layout.page_mask)) !=
		    log->pending_page_off ||
		    record_bytes > log->layout.page_size -
			    (byte_off & log->layout.page_mask)) {
			err = ntfs_log_seal_pending_page(log);
			if (err)
				goto out_abort;
		}
	}

	err = ntfs_log_reserve_pages(log, nr_pages32, &lsn, &next_lsn);
	if (err) {
		if (err == -ENOSPC && log->vol && log->vol->sb)
			ntfs_error(log->vol->sb,
				"Journal record ring reservation failed (record pages %u, reserved pages %u, head LSN 0x%llx, oldest LSN 0x%llx, error %d).",
				nr_pages32, log->reserved_pages,
				(unsigned long long)log->head_lsn,
				(unsigned long long)log->oldest_lsn, err);
		return err;
	}
	if (record_type == le32_to_cpu(LFS_CLIENT_RECORD) &&
	    payload_len >= sizeof(struct ntfs_log_rec_hdr)) {
		struct ntfs_log_rec_hdr *lrh = payload;
		u16 redo_off = le16_to_cpu(lrh->redo_off);

		if (le16_to_cpu(lrh->redo_op) == OpenNonresidentAttribute &&
		    redo_off <= payload_len &&
		    sizeof(struct ntfs_open_attr_entry_disk) <=
			    payload_len - redo_off) {
			struct ntfs_open_attr_entry_disk *disk;

			disk = (void *)((u8 *)payload + redo_off);
			disk->open_record_lsn = cpu_to_le64(lsn);
		}
	}

	desc.this_lsn = lsn;
	/* Transaction and checkpoint records each have their own LSN chain. */
	if (record_type == le32_to_cpu(LFS_CLIENT_RECORD)) {
		desc.client_prev_lsn = handle ? handle->prev_lsn :
			log->last_checkpoint_dump_lsn;
	} else {
		desc.client_prev_lsn = 0;
	}
	desc.client_undo_next_lsn = undo_next_lsn;
	desc.record_type = record_type;
	desc.transact_id = handle ? handle->transaction_id : transaction_id;
	desc.client_seq = log->layout.client_seq;
	desc.client_idx = log->layout.client_idx;
	desc.payload = payload;
	desc.payload_len = payload_len;

	if (nr_pages32 > 1) {
		err = ntfs_log_build_record_pages(&log->layout, &desc, &pages);
		if (err)
			return err;
	} else {
		bool packed = log->pending_page_records != 0;

		err = ntfs_lsn_to_byte_off(&log->layout, lsn, &byte_off);
		if (err)
			return err;
		if (!log->pending_page) {
			log->pending_page = kvzalloc(log->layout.page_size,
					GFP_NOFS);
			if (!log->pending_page)
				return -ENOMEM;
			log->pending_page_off = byte_off &
					~((u64)log->layout.page_mask);
		}
		err = ntfs_log_pack_record(log, &desc,
				byte_off & log->layout.page_mask);
		if (err)
			return err;
		if (packed)
			ntfs_log_recording_account(
					NTFS_LOG_RECORDING_PACKED_RECORD, 1);
	}

	/* Consume the reservation before I/O. An uncertain tail aborts writer. */
	if (handle) {
		if (charged_pages > handle->reserved_credits ||
		    handle->used_credits >
			    handle->reserved_credits - charged_pages ||
		    log->reserved_pages < charged_pages) {
			if (log->vol && log->vol->sb)
				ntfs_error(log->vol->sb,
					"Journal reservation accounting underflow (record pages %u, used %u, handle reserved %u, log reserved %u, error -ENOSPC).",
					nr_pages32, handle->used_credits,
					handle->reserved_credits, log->reserved_pages);
			ntfs_log_free_record_pages(&pages);
			return -ENOSPC;
		}
		handle->used_credits += charged_pages;
		log->reserved_pages -= charged_pages;
		if (handle->packed) {
			handle->packed->page_off = log->pending_page_off;
			handle->packed->started = true;
		}
	}
	if (nr_pages32 > 1) {
		log->head_lsn = next_lsn;
		err = ntfs_log_write_record_pages(log, lsn, &pages);
		ntfs_log_free_record_pages(&pages);
		if (err)
			goto out_abort;
	} else {
		sequence = lsn >> log->layout.file_data_bits;
		byte_off += ALIGN(record_bytes, 8);
		if ((byte_off & log->layout.page_mask) == 0 ||
		    byte_off >= log->layout.log_size) {
			err = ntfs_log_advance_lsn(&log->layout, lsn, 1,
					&log->head_lsn);
			if (err)
				goto out_abort;
		} else {
			log->head_lsn = ntfs_byte_off_to_lsn(&log->layout,
					byte_off, sequence);
		}
	}

	if (record_type == le32_to_cpu(LFS_CLIENT_RECORD)) {
		log->last_client_lsn = lsn;
		if (!handle)
			log->last_checkpoint_dump_lsn = lsn;
	} else if (record_type == le32_to_cpu(LFS_CLIENT_RESTART)) {
		log->last_client_lsn = 0;
		log->last_checkpoint_dump_lsn = 0;
	}
	log->pending_lsn = lsn;
	log->pending_records++;
	log->pending_last_data_len = payload_len;
	if (log->flush_inflight)
		ntfs_log_recording_account(NTFS_LOG_RECORDING_APPEND_DURING_FLUSH, 1);
	/*
	 * Bound journal staging memory without forcing an early commit merely
	 * because this is a small on-disk ring.  Ring reservations independently
	 * trigger a synchronous checkpoint before overwrite, while the periodic
	 * worker supplies the age bound.  Keeping these policies separate avoids
	 * a commit every quarter-ring on the common 1.3MiB $LogFile.
	 */
	if (log->async_commit && log->running && !log->stopping &&
	    log->sealed_bytes >= log->staging_limit)
		mod_delayed_work(system_long_wq, &log->flush_work, 0);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RECORD, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_BYTE, record_bytes);
	*record_lsn = lsn;
	return 0;

out_abort:
	ntfs_log_abort_writer(log, err);
	return err;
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
static int ntfs_log_restore_tail_copies(struct ntfs_log *log)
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
static int ntfs_log_restore_client_chain(struct ntfs_log *log)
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
void ntfs_log_aggregate_reset(struct ntfs_log *log)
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

/* Called without append_lock so concurrent appenders can join this batch. */
int ntfs_log_flush_group(struct ntfs_log *log, u64 required_lsn,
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

/* Quick formats leave old record LSNs behind in unallocated clusters. */
static u64 ntfs_log_fresh_lsn(const struct ntfs_logfile_layout *layout)
{
	/* Match LFS initialization: leave the first two sequence values unused. */
	u64 seq = 2;

	return ntfs_byte_off_to_lsn(layout,
			layout->first_page + layout->data_off, seq);
}

static int ntfs_log_layout_from_restart(struct ntfs_volume *vol,
		const struct restart_page_header *rp, struct ntfs_log *log)
{
	const struct log_client_record *clients;
	const struct log_client_record *client;
	const struct restart_area *ra;
	struct ntfs_logfile_layout *layout = &log->layout;
	u64 current_lsn;
	u64 current_off;
	u64 next_off;
	u64 seq;
	u16 client_idx;
	int err;

	if (!ntfs_is_rstr_record(rp->magic) ||
	    le16_to_cpu(rp->major_ver) != NTFS_LOG_V1_MAJOR ||
	    le16_to_cpu(rp->minor_ver) != NTFS_LOG_V1_MINOR)
		return -EOPNOTSUPP;

	ra = (const struct restart_area *)((const u8 *)rp +
			le16_to_cpu(rp->restart_area_offset));
	memset(layout, 0, sizeof(*layout));
	layout->system_page_size = le32_to_cpu(rp->system_page_size);
	layout->page_size = le32_to_cpu(rp->log_page_size);
	layout->page_mask = layout->page_size - 1;
	layout->log_size = le64_to_cpu(ra->file_size);
	layout->first_page = (u64)NTFS_LOG_V1_FIRST_PAGE * layout->page_size;
	layout->seq_num_bits = le32_to_cpu(ra->seq_number_bits);
	layout->file_data_bits = 64 - layout->seq_num_bits;
	layout->record_header_len = le16_to_cpu(ra->log_record_header_length);
	layout->data_off = le16_to_cpu(ra->log_page_data_offset);
	layout->current_lsn = le64_to_cpu(ra->current_lsn);

	if (!is_power_of_2(layout->system_page_size) ||
	    layout->system_page_size < NTFS_BLOCK_SIZE ||
	    layout->system_page_size > U16_MAX ||
	    !is_power_of_2(layout->page_size) ||
	    layout->page_size < NTFS_BLOCK_SIZE ||
	    layout->page_size > U16_MAX ||
	    layout->log_size > i_size_read(vol->logfile_ino) ||
	    layout->first_page >= layout->log_size ||
	    layout->seq_num_bits <= 3 || layout->seq_num_bits >= 64 ||
	    layout->record_header_len != sizeof(struct ntfs_lfs_record_hdr) ||
	    layout->data_off >= layout->page_size ||
	    !IS_ALIGNED(layout->data_off, 8))
		return -EINVAL;

	clients = (const struct log_client_record *)((const u8 *)ra +
			le16_to_cpu(ra->client_array_offset));
	client_idx = le16_to_cpu(ra->client_in_use_list);
	if (client_idx == LOGFILE_NO_CLIENT_CPU)
		client_idx = 0;
	if (client_idx >= le16_to_cpu(ra->log_clients))
		return -EINVAL;
	client = clients + client_idx;
	layout->client_idx = client_idx;
	layout->client_seq = le16_to_cpu(client->seq_number);
	log->usa_seq = le16_to_cpu(*(__le16 *)((const u8 *)rp +
			le16_to_cpu(rp->usa_ofs)));
	layout->oldest_lsn = le64_to_cpu(client->oldest_lsn);
	log->oldest_lsn = layout->oldest_lsn;
	log->checkpoint_lsn = le64_to_cpu(client->client_restart_lsn);
	if (vol->journal_recovery_lsn) {
		u64 recovery_off;

		if (vol->journal_recovery_lsn < layout->current_lsn ||
		    ntfs_lsn_to_byte_off(layout, vol->journal_recovery_lsn,
			    &recovery_off))
			return -EUCLEAN;
		layout->current_lsn = vol->journal_recovery_lsn;
	}
	log->last_client_lsn = layout->current_lsn;
	log->restart_log_open_count =
		le32_to_cpu(ra->restart_log_open_count) + 1;

	current_lsn = layout->current_lsn;
	if (!current_lsn) {
		log->head_lsn = ntfs_log_fresh_lsn(layout);
		return 0;
	}

	err = ntfs_lsn_to_byte_off(layout, current_lsn, &current_off);
	if (err)
		return err;
	next_off = ntfs_next_page_off(layout, current_off);
	seq = current_lsn >> layout->file_data_bits;
	if (next_off == layout->first_page)
		seq = (seq + 1) & ((1ULL << layout->seq_num_bits) - 1);
	if (!seq)
		seq = 1;
	log->head_lsn = ntfs_byte_off_to_lsn(layout,
			next_off + layout->data_off, seq);
	if (!log->oldest_lsn)
		log->oldest_lsn = current_lsn;
	return 0;
}

static void ntfs_log_destroy_deferred_workqueues(struct ntfs_log *log)
{
	unsigned int kind;

	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[kind];

		if (queue->workqueue) {
			destroy_workqueue(queue->workqueue);
			queue->workqueue = NULL;
		}
	}
}

static int ntfs_log_alloc_deferred_workqueues(struct ntfs_log *log)
{
	unsigned int kind;

	/*
	 * Reclaim-capable writeback can drain these queues.  Keep the bitmap
	 * kinds and ordered I/O separate so unrelated work cannot occupy their
	 * reclaim rescuers.
	 */
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[kind];

		queue->workqueue = alloc_workqueue("ntfs-free-%u",
				WQ_UNBOUND | WQ_MEM_RECLAIM, 0, kind);
		if (!queue->workqueue) {
			ntfs_log_destroy_deferred_workqueues(log);
			return -ENOMEM;
		}
	}
	return 0;
}

int ntfs_log_start(struct ntfs_volume *vol,
		const struct restart_page_header *rp)
{
	struct ntfs_log *log;
	u64 log_size;
	u32 i;
	int err;


	if (!vol || !vol->logfile_ino)
		return -EINVAL;
	down_read(&vol->journal_lock);
	if (vol->journal)
		err = -EINVAL;
	else
		err = 0;
	up_read(&vol->journal_lock);
	if (err)
		return err;

	log = kvzalloc_obj(*log, GFP_NOFS);
	if (!log)
		return -ENOMEM;
	log->retired_transaction_ids = bitmap_zalloc(
			NTFS_LOG_TRANSACTION_SLOT_COUNT, GFP_NOFS);
	if (!log->retired_transaction_ids) {
		kvfree(log);
		return -ENOMEM;
	}
	log->batch_committed_transaction_ids = bitmap_zalloc(
			NTFS_LOG_TRANSACTION_SLOT_COUNT, GFP_NOFS);
	if (!log->batch_committed_transaction_ids) {
		bitmap_free(log->retired_transaction_ids);
		kvfree(log);
		return -ENOMEM;
	}
	log->batch_forgotten_transaction_ids = bitmap_zalloc(
			NTFS_LOG_TRANSACTION_SLOT_COUNT, GFP_NOFS);
	if (!log->batch_forgotten_transaction_ids) {
		bitmap_free(log->batch_committed_transaction_ids);
		bitmap_free(log->retired_transaction_ids);
		kvfree(log);
		return -ENOMEM;
	}
	log->aggregate_hash = kcalloc(NTFS_LOG_AGGREGATE_HASH_SIZE,
			sizeof(*log->aggregate_hash), GFP_NOFS);
	if (!log->aggregate_hash) {
		bitmap_free(log->batch_forgotten_transaction_ids);
		bitmap_free(log->batch_committed_transaction_ids);
		bitmap_free(log->retired_transaction_ids);
		kvfree(log);
		return -ENOMEM;
	}
	log->vol = vol;
	init_rwsem(&log->transaction_lock);
	init_rwsem(&log->admission_lock);
	mutex_init(&log->append_lock);
	mutex_init(&log->flush_lock);
	mutex_init(&log->open_attr_lock);
	mutex_init(&log->checkpoint_lock);
	spin_lock_init(&log->mft_commit_lock);
	INIT_DELAYED_WORK(&log->checkpoint_work, ntfs_log_checkpoint_work);
	INIT_DELAYED_WORK(&log->reclaim_work, ntfs_log_reclaim_work);
	INIT_DELAYED_WORK(&log->flush_work, ntfs_log_flush_work);
	INIT_DELAYED_WORK(&log->deferred_flush_work,
			ntfs_log_deferred_flush_work);
	for (i = 0; i < NTFS_LOG_DEFERRED_KINDS; i++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[i];

		INIT_LIST_HEAD(&queue->pending);
		INIT_LIST_HEAD(&queue->ready);
		INIT_WORK(&queue->work, ntfs_log_deferred_work);
		mutex_init(&queue->free_count_lock);
		queue->log = log;
	}
	atomic_set(&log->deferred_users, 0);
	init_waitqueue_head(&log->deferred_wait);
	log->async_commit = journal_async_commit;
	log->commit_interval = clamp_t(unsigned int,
			journal_commit_interval, 1, 3600) * HZ;
	init_waitqueue_head(&log->durable_wait);
	atomic64_set(&log->home_generation, 0);
	atomic64_set(&log->inode_writeback_generation, 0);
	atomic64_set(&log->home_writeback_generation, 0);
	INIT_LIST_HEAD(&log->open_attrs);
	INIT_LIST_HEAD(&log->active_handles);
	INIT_LIST_HEAD(&log->dirty_pages);
	hash_init(log->open_attr_hash);
	hash_init(log->dirty_page_hash);
	INIT_LIST_HEAD(&log->sealed_pages);
	INIT_LIST_HEAD(&log->aggregate_records);
	err = ntfs_log_alloc_deferred_workqueues(log);
	if (err)
		goto out_free;
	INIT_LIST_HEAD(&log->pending_ordered_io);
	log->ordered_io_wq = alloc_workqueue("ntfs-ordered",
			WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!log->ordered_io_wq) {
		err = -ENOMEM;
		goto out_free;
	}
	log->ordered_io_pool = mempool_create_kmalloc_pool(
			NTFS_ORDERED_IO_POOL_SIZE,
			sizeof(struct ntfs_ordered_ioend));
	if (!log->ordered_io_pool) {
		err = -ENOMEM;
		goto out_free;
	}
	for (i = 0; i < NTFS_LOG_AGGREGATE_HASH_SIZE; i++)
		INIT_HLIST_HEAD(&log->aggregate_hash[i]);
	log->next_open_attr_slot = sizeof(struct ntfs_log_restart_table);
	log->next_transaction_id = sizeof(struct ntfs_log_restart_table);

	if (rp) {
		err = ntfs_log_layout_from_restart(vol, rp, log);
	} else {
		log_size = round_down((u64)i_size_read(vol->logfile_ino),
				(u64)DefaultLogPageSize);
		err = ntfs_log_init_v1_layout(log_size, DefaultLogPageSize,
				&log->layout);
		if (!err) {
			log->head_lsn = ntfs_log_fresh_lsn(&log->layout);
			log->restart_log_open_count = get_random_u32() + 1;
		}
	}
	if (err)
		goto out_free;
	if (rp) {
		err = ntfs_log_restore_tail_copies(log);
		if (err)
			goto out_free;
		err = ntfs_log_restore_client_chain(log);
		if (err)
			goto out_free;
	}
	/*
	 * The size trigger controls memory/I/O batch size, not durability age.
	 * queue_delayed_work() below still keeps the first transaction's
	 * fixed commit deadline.  Large logs can therefore amortize barriers
	 * without extending the default five-second exposure window.
	 */
	log->staging_limit = clamp_t(u64, log->layout.log_size >> 4,
			SZ_1M, SZ_8M);
	log->aggregate_limit = clamp_t(u64,
			ntfs_log_total_avail(&log->layout) >> 3,
			SZ_1M, SZ_8M);

	log->running = true;
	down_write(&vol->journal_lock);
	if (vol->journal) {
		up_write(&vol->journal_lock);
		err = -EBUSY;
		goto out_free;
	}
	vol->journal = log;
	up_write(&vol->journal_lock);
	vol->journal_recovery_lsn = 0;
	queue_delayed_work(system_long_wq, &log->checkpoint_work,
			NTFS_LOG_BACKGROUND_CHECKPOINT_DELAY);
	return 0;

out_free:
	if (log->ordered_io_wq)
		destroy_workqueue(log->ordered_io_wq);
	if (log->ordered_io_pool)
		mempool_destroy(log->ordered_io_pool);
	ntfs_log_destroy_deferred_workqueues(log);
	ntfs_log_aggregate_reset(log);
	ntfs_log_free_sealed_pages(&log->sealed_pages);
	kvfree(log->pending_page);
	kfree(log->aggregate_hash);
	bitmap_free(log->batch_forgotten_transaction_ids);
	bitmap_free(log->batch_committed_transaction_ids);
	bitmap_free(log->retired_transaction_ids);
	kvfree(log);
	return err;
}

static int ntfs_log_finish_clean_checkpoint(struct ntfs_log *log,
		bool *checkpointed)
{
	unsigned int attempts;

	for (attempts = 0; attempts < 3; attempts++) {
		u64 oldest_lsn = READ_ONCE(log->oldest_lsn);
		bool clean_published;
		unsigned int kind;
		int err;

		for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
			err = ntfs_log_drain_deferred_queue(log, kind);
			if (err)
				return err;
		}
		err = __ntfs_log_checkpoint(log, true, true, &clean_published);
		if (err)
			return err;
		*checkpointed = true;
		if (clean_published)
			return 0;
		if (oldest_lsn == READ_ONCE(log->oldest_lsn))
			break;
	}
	return -EAGAIN;
}

static int __ntfs_log_stop(struct ntfs_volume *vol, bool clean, bool clear_dirty)
{
	const enum ntfs_log_recording_stat clean_flush_stat =
		NTFS_LOG_RECORDING_UNMOUNT_CLEAN_COMBINED_FLUSH;
	struct ntfs_log *log;
	unsigned int kind;
	bool checkpointed = false;
	int checkpoint_err = 0;
	int drain_err = 0;
	int err = 0;

	if (!vol)
		return 0;
	down_write(&vol->journal_lock);
	log = vol->journal;
	if (!log) {
		up_write(&vol->journal_lock);
		return 0;
	}
	mutex_lock(&log->append_lock);
	log->stopping = true;
	mutex_unlock(&log->append_lock);
	up_write(&vol->journal_lock);

	/* No new external drainer can pin the writer after stopping is set. */
	wait_event(log->deferred_wait, !atomic_read(&log->deferred_users));
	/* Pair with the final drainer's wakeup before freeing the writer. */
	mutex_lock(&log->append_lock);
	mutex_unlock(&log->append_lock);
	cancel_delayed_work_sync(&log->checkpoint_work);
	cancel_delayed_work_sync(&log->reclaim_work);
	cancel_delayed_work_sync(&log->flush_work);
	cancel_delayed_work_sync(&log->deferred_flush_work);
	/* Transactions admitted before stopping can still enqueue their frees. */
	down_write(&log->transaction_lock);
	up_write(&log->transaction_lock);
	mutex_lock(&log->checkpoint_lock);
	if (log->running && !log->aborted && !NVolShutdown(vol)) {
		for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
			drain_err = ntfs_log_drain_deferred_queue(log, kind);
			if (drain_err)
				break;
		}
		/*
		 * Clear the volume dirty bit before collecting the clean
		 * generation.  Its MFT home write is submitted by the checkpoint
		 * passes and the restart PREFLUSH makes it durable before the clean
		 * restart page.  A failed clean publication restores the dirty bit.
		 */
		if (!drain_err && clear_dirty)
			err = ntfs_sync_volume_dirty_state(vol);
		if (drain_err) {
			err = drain_err;
		} else if (!err && clean) {
			checkpoint_err = ntfs_log_finish_clean_checkpoint(log,
					&checkpointed);
		} else {
			checkpoint_err = __ntfs_log_checkpoint(log, false, true,
					NULL);
			checkpointed = !checkpoint_err;
		}
		if (!err)
			err = checkpoint_err;
	} else if (log->aborted || NVolShutdown(vol)) {
		err = -EROFS;
	}
	if (checkpointed) {
		ntfs_log_recording_account(NTFS_LOG_RECORDING_UNMOUNT_CHECKPOINT,
					   1);
		if (clear_dirty && !err)
			ntfs_log_recording_account(clean_flush_stat, 1);
	}
	if (clear_dirty && err) {
		int dirty_err = ntfs_set_volume_flags(vol, VOLUME_IS_DIRTY);

		if (dirty_err)
			err = dirty_err;
	}

	/* The detached log can now be drained even when the writer aborted. */
	down_write(&log->transaction_lock);
	mutex_lock(&log->flush_lock);
	mutex_lock(&log->append_lock);
	log->running = false;
	ntfs_log_aggregate_reset(log);
	mutex_unlock(&log->append_lock);
	mutex_unlock(&log->flush_lock);
	wake_up_all(&log->durable_wait);
	up_write(&log->transaction_lock);

	/*
	 * Checkpoint entry takes journal_lock before checkpoint_lock.  Drop the
	 * latter before detaching the drained writer to keep that order.
	 */
	mutex_unlock(&log->checkpoint_lock);
	/* No handle or LSN waiter can need this writer after the drain. */
	down_write(&vol->journal_lock);
	if (vol->journal == log)
		vol->journal = NULL;
	up_write(&vol->journal_lock);
	for (kind = 0; kind < NTFS_LOG_DEFERRED_KINDS; kind++) {
		struct ntfs_log_deferred_queue *queue = &log->deferred[kind];
		struct ntfs_log_home_undo *entry, *next;

		cancel_work_sync(&queue->work);
		list_for_each_entry_safe(entry, next, &queue->pending, list)
			ntfs_log_free_home_undo_entry(entry);
		list_for_each_entry_safe(entry, next, &queue->ready, list)
			ntfs_log_free_home_undo_entry(entry);
	}
	ntfs_log_destroy_deferred_workqueues(log);
	ntfs_log_clear_open_attrs(log);
	ntfs_log_clear_dirty_pages(log);
	{
		int ordered_err = ntfs_log_wait_ordered_io(
				&log->pending_ordered_io);

		if (!err)
			err = ordered_err;
		destroy_workqueue(log->ordered_io_wq);
		mempool_destroy(log->ordered_io_pool);
	}
	ntfs_log_free_sealed_pages(&log->sealed_pages);
	kvfree(log->pending_page);
	kfree(log->aggregate_hash);
	bitmap_free(log->batch_forgotten_transaction_ids);
	bitmap_free(log->batch_committed_transaction_ids);
	bitmap_free(log->retired_transaction_ids);
	kvfree(log);
	return err;
}

int ntfs_log_stop(struct ntfs_volume *vol, bool clean)
{
	return __ntfs_log_stop(vol, clean, clean);
}

/* Close the recovered log client while preserving the on-disk format. */
static int ntfs_log_close_replayed_client(struct ntfs_volume *vol,
		struct restart_page_header *rp, u64 restart_pos)
{
	struct restart_area *ra;
	struct log_client_record *clients, *client;
	u32 page_size = le32_to_cpu(rp->system_page_size);
	u16 client_idx, free_idx;
	u64 log_size;
	int err;

	ra = (void *)((u8 *)rp + le16_to_cpu(rp->restart_area_offset));
	log_size = le64_to_cpu(ra->file_size);
	clients = (void *)((u8 *)ra + le16_to_cpu(ra->client_array_offset));
	client_idx = le16_to_cpu(ra->client_in_use_list);
	if (client_idx >= le16_to_cpu(ra->log_clients))
		return -EINVAL;
	client = &clients[client_idx];
	if (client->next_client != LOGFILE_NO_CLIENT)
		return -EOPNOTSUPP;
	free_idx = le16_to_cpu(ra->client_free_list);
	if (free_idx != LOGFILE_NO_CLIENT_CPU)
		clients[free_idx].prev_client = ra->client_in_use_list;
	client->next_client = ra->client_free_list;
	client->client_restart_lsn = 0;
	client->oldest_lsn = 0;
	ra->client_free_list = ra->client_in_use_list;
	ra->client_in_use_list = LOGFILE_NO_CLIENT;
	ra->flags |= RESTART_VOLUME_IS_CLEAN;
	ra->current_lsn = cpu_to_le64(max(le64_to_cpu(ra->current_lsn),
					 vol->journal_recovery_lsn));
	ra->last_lsn_data_length = 0;
	err = pre_write_mst_fixup((struct ntfs_record *)rp, page_size);
	if (err)
		return err;

	/* Keep the selected restart page until the other copy is durable. */
	err = ntfs_log_raw_write_fua(vol, log_size, page_size - restart_pos,
				     rp, page_size, true);
	if (err)
		return err;
	return ntfs_log_raw_write_fua(vol, log_size, restart_pos, rp, page_size,
				     false);
}

int ntfs_log_finish_replay(struct ntfs_volume *vol,
			   struct restart_page_header *rp, u64 restart_pos)
{
	int err;

	/* The caller persisted the dirty flag. Orphan cleanup has not run. */
	if (le16_to_cpu(rp->major_ver) != NTFS_LOG_V1_MAJOR ||
	    le16_to_cpu(rp->minor_ver) != NTFS_LOG_V1_MINOR)
		return ntfs_log_close_replayed_client(vol, rp, restart_pos);

	err = ntfs_log_start(vol, rp);
	if (err)
		return err;
	return __ntfs_log_stop(vol, true, false);
}
