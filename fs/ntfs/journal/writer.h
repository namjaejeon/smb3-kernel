/* SPDX-License-Identifier: GPL-2.0-or-later */
/* State shared by the NTFS journal writer, transactions and checkpoints. */
#ifndef _LINUX_NTFS_JOURNAL_WRITER_H
#define _LINUX_NTFS_JOURNAL_WRITER_H

#include <linux/bitmap.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/mempool.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "../journal.h"
#include "format.h"
#include "stats.h"

#define ntfs_log_kvmemdup kvmemdup

#define NTFS_LOG_DEFERRED_FLUSH_MS	100
#define NTFS_LOG_BACKGROUND_CHECKPOINT_DELAY	(30 * HZ)

struct ntfs_log_open_attr {
	struct list_head list;
	struct hlist_node hash_node;
	u64 mref;
	u32 type;
	u32 bytes_per_index;
	u64 open_record_lsn;
	/* Newest record naming this slot. */
	u64 last_lsn;
	/* Checkpoint writeback deferred the whole stream in this generation. */
	u64 pin_gen;
	u16 slot;
	u8 name_len;
	bool is_dirty_pages;
	/* Omitted from the checkpoint being written; freed once it is durable. */
	bool releasing;
	__le16 name[];
};

#define NTFS_LOG_OPEN_ATTR_SLOTS \
	((U16_MAX - sizeof(struct ntfs_log_restart_table)) / \
	 sizeof(struct ntfs_open_attr_entry_disk))

struct ntfs_log_home_undo {
	struct list_head list;
	struct list_head revoke_list;
	int (*restore)(void *data);
	int (*commit)(void *data);
	int (*abort)(void *data);
	int (*revoke)(struct ntfs_log_handle *handle, void *data);
	void (*release)(void *data);
	void *data;
	u64 deferred_units;
	size_t deferred_bytes;
	u32 deferred_slot;
	/* Queue order, compared with a checkpoint's dirty-page watermark. */
	u64 deferred_seq;
	enum ntfs_log_deferred_kind deferred_kind;
	bool deferred;
	bool embedded;
};

struct ntfs_log_deferred_queue {
	struct list_head pending;
	struct list_head ready;
	struct work_struct work;
	struct workqueue_struct *workqueue;
	struct ntfs_log *log;
	struct mutex free_count_lock;
	u64 units;
	/* Committed pending, ready, and in-flight units. Protected by append_lock. */
	u64 queued_units;
	size_t bytes;
	unsigned int reserved;
	unsigned int queued;
};

struct ntfs_log_undo_entry {
	struct list_head list;
	struct ntfs_log_operation_desc operation;
	u64 undo_next_lsn;
	u64 record_lsn;
	u64 packed_page_off;
	u32 packed_group;
	u64 page_lcns[];
};

struct ntfs_log_packed_append {
	u64 page_off;
	u32 group;
	bool started;
};

#define NTFS_LOG_AGGREGATE_HASH_BITS	8
#define NTFS_LOG_AGGREGATE_HASH_SIZE	(1U << NTFS_LOG_AGGREGATE_HASH_BITS)

/* Per-transaction and per-volume tracking of changed MFT records. */
#define NTFS_LOG_HANDLE_TOUCHED_MFT	8
#define NTFS_LOG_MFT_COMMIT_SLOTS	512

/*
 * One overwrite-like operation that is still mutable in the current flush
 * batch.  The hash contains only the newest record for each exact target.
 * @previous links the target's append order and @anchor names the record whose
 * redo image represents all already-merged successors.
 */
struct ntfs_log_aggregate_record {
	struct list_head batch_list;
	struct list_head handle_list;
	struct hlist_node hash_node;
	struct ntfs_log_operation_desc operation;
	void *redo_image;
	size_t allocation_size;
	u64 lsn;
	u32 transaction_id;
	bool committed;
	bool mergeable;
	u64 page_lcns[];
};

#define NTFS_LOG_OPEN_ATTR_HASH_BITS	8
#define NTFS_LOG_DIRTY_PAGE_HASH_BITS	10

struct ntfs_log_dirty_page {
	struct list_head list;
	struct hlist_node hash_node;
	u32 target_attr;
	u32 transfer_len;
	u16 lcns_follow;
	u64 vcn;
	u64 oldest_lsn;
	u64 latest_lsn;
	/* First LSN logged for this page after watermark @mark_gen. */
	u64 post_lsn;
	u64 mark_gen;
	/* Checkpoint writeback deferred this page in generation @pin_gen. */
	u64 pin_gen;
	u64 page_lcns[];
};

struct ntfs_log_handle {
	struct ntfs_log *log;
	struct ntfs_log_handle *parent;
	struct task_struct *owner;
	struct list_head active_list;
	struct list_head undo_entries;
	struct list_head home_undo_entries;
	struct list_head aggregate_records;
	u64 first_lsn;
	u64 prev_lsn;
	u64 undo_next_lsn;
	unsigned long caller_ip;
	u32 transaction_id;
	u32 operation_credits;
	u32 bounded_credits;
	u32 reserved_credits;
	u32 used_credits;
	u32 next_packed_group;
	struct ntfs_log_packed_append *packed;
	bool active;
	bool admitted;
	bool independent;
	bool writeback;
	bool nowait;
	bool committed;
	bool force_durable_commit;
	bool has_deferred_free;
	bool queue_deferred_free;
	/* Checkpoint-visible state, changed with the corresponding append. */
	bool commit_recorded;
	bool forget_recorded;
	bool aborted;
	struct list_head revoke_entries;
	struct ntfs_log_home_undo buffered_home_undo;
	u64 home_undo_buffer[NTFS_LOG_HOME_UNDO_BUFFER_BYTES / sizeof(u64)];
	bool home_undo_buffer_used;
	/* MFT records changed by this transaction, published on commit. */
	u64 touched_mft[NTFS_LOG_HANDLE_TOUCHED_MFT];
	u8 nr_touched_mft;
	bool touched_mft_overflow;
};

/* Immutable, MST-protected page owned by append or by one flush batch. */
struct ntfs_log_sealed_page {
	struct list_head list;
	u64 file_off;
	u8 data[];
};

/* Per-volume state for the journal writer. */
struct ntfs_log {
	struct ntfs_volume *vol;
	struct rw_semaphore transaction_lock;
	/* Quiesce foreground producers while checkpoint writeback still logs. */
	struct rw_semaphore admission_lock;
	struct mutex append_lock;
	struct mutex flush_lock;
	struct mutex open_attr_lock;
	struct mutex checkpoint_lock;
	struct delayed_work checkpoint_work;
	struct delayed_work reclaim_work;
	struct delayed_work flush_work;
	struct delayed_work deferred_flush_work;
	struct ntfs_log_deferred_queue deferred[NTFS_LOG_DEFERRED_KINDS];
	atomic_t deferred_users;
	wait_queue_head_t deferred_wait;
	wait_queue_head_t durable_wait;
	/* Changes whenever a transaction can leave home metadata dirty. */
	atomic64_t home_generation;
	u64 checkpointed_home_generation;
	bool checkpointed_generation_valid;
	/* Inode or metadata-page writeback deferred during a checkpoint pass. */
	atomic64_t inode_writeback_generation;
	/* Deferred writeback of an existing journaled home image. */
	atomic64_t home_writeback_generation;
	u64 checkpointed_inode_writeback_generation;
	/* Successful full checkpoints, sampled and advanced under append_lock. */
	u64 checkpoint_generation;
	struct ntfs_logfile_layout layout;
	u64 head_lsn;
	u64 durable_lsn;
	u64 pending_lsn;
	u64 oldest_lsn;
	u64 checkpoint_lsn;
	/* Checkpoint appended but not yet published in a restart copy. */
	u64 pending_checkpoint_lsn;
	u64 pending_oldest_lsn;
	bool pending_clean;
	bool pending_ordered_data;
	struct list_head pending_ordered_io;
	struct workqueue_struct *ordered_io_wq;
	mempool_t *ordered_io_pool;
	bool flush_inflight;
	u64 last_client_lsn;
	u64 last_checkpoint_dump_lsn;
	u32 restart_log_open_count;
	u16 restart_slot;
	u16 usa_seq;
	/* One past the highest allocated open-attribute slot. */
	u16 next_open_attr_slot;
	u16 open_attr_count;
	u32 next_transaction_id;
	u32 reserved_pages;
	/* Shared slack spent. Fully charged when no ordinary begin funded it. */
	u32 growth_credits;
	u32 pending_records;
	u32 pending_last_data_len;
	/* Forgotten slots stay reserved until their Forget record is durable. */
	unsigned long *retired_transaction_ids;
	/* Commit IDs in the next flush batch, cleared after it is durable. */
	unsigned long *batch_committed_transaction_ids;
	/* Forget IDs in the next flush batch, released after it is durable. */
	unsigned long *batch_forgotten_transaction_ids;
	struct list_head sealed_pages;
	struct list_head aggregate_records;
	struct hlist_head *aggregate_hash;
	/*
	 * Highest LSN that commits a change to any MFT record hashed to a
	 * slot.  Collisions only make fdatasync flush more than needed.
	 */
	spinlock_t mft_commit_lock;
	u64 mft_commit_lsn[NTFS_LOG_MFT_COMMIT_SLOTS];
	/* Commit LSN of transactions that touched too many records. */
	u64 mft_commit_overflow_lsn;
	size_t aggregate_bytes;
	size_t aggregate_limit;
	u64 sealed_bytes;
	u64 staging_limit;
	void *pending_page;
	u64 pending_page_off;
	u32 pending_page_records;
	u64 pending_bdev_start;
	u64 pending_bdev_end;
	bool pending_bdev_range_valid;
	bool pending_bdev_range_full;
	struct list_head open_attrs;
	struct list_head active_handles;
	struct list_head dirty_pages;
	/* Lookup indexes for open_attrs and dirty_pages; the lists keep order. */
	DECLARE_HASHTABLE(open_attr_hash, NTFS_LOG_OPEN_ATTR_HASH_BITS);
	DECLARE_HASHTABLE(dirty_page_hash, NTFS_LOG_DIRTY_PAGE_HASH_BITS);
	/*
	 * Slot lookup for open_attrs.  Changes need open_attr_lock and
	 * append_lock, or exclusive transaction_lock and append_lock.
	 */
	struct ntfs_log_open_attr *open_attr_slots[NTFS_LOG_OPEN_ATTR_SLOTS];
	DECLARE_BITMAP(open_attr_slot_map, NTFS_LOG_OPEN_ATTR_SLOTS);
	u16 dirty_page_max_lcns;
	/*
	 * Dirty-page watermark of a checkpoint writeback pass.  Every page dirty
	 * at the mark is either written home by that pass or pinned by a
	 * deferral hook, so unpinned entries can drop records older than the
	 * mark.  Protected by append_lock.
	 */
	u64 dpt_mark_gen;
	u64 deferred_seq;
	u64 deferred_mark_seq;
	int dpt_mark_unranged;
	bool dpt_marking;
	bool dpt_mark_failed;
	bool deferred_drained;
	bool running;
	bool aborted;
	bool stopping;
	bool restart_slot_valid;
	bool async_commit;
	/* Checkpoint is collecting WAL before its batched home-data pass. */
	bool checkpoint_collecting;
	unsigned long commit_interval;
};

static inline bool ntfs_log_lsn_before_eq(const struct ntfs_logfile_layout *layout,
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

static inline u32 ntfs_log_open_attr_index(u16 slot)
{
	return (slot - sizeof(struct ntfs_log_restart_table)) /
		sizeof(struct ntfs_open_attr_entry_disk);
}

static inline u16 ntfs_log_open_attr_slot(u32 index)
{
	return sizeof(struct ntfs_log_restart_table) +
		index * sizeof(struct ntfs_open_attr_entry_disk);
}

static inline u64 ntfs_log_open_attr_key(u64 mref, u32 type)
{
	return mref ^ ((u64)type << 40);
}

/* append_lock must be held. Never run home writeback under a caller's locks. */
static inline void ntfs_log_request_checkpoint(struct ntfs_log *log)
{
	if (log->running && !log->aborted && !log->stopping)
		mod_delayed_work(system_long_wq, &log->reclaim_work, 0);
}

/* Writer and durability tracking. */
void ntfs_log_abort_writer(struct ntfs_log *log, int err);
int ntfs_log_flush(struct ntfs_volume *vol);
int ntfs_log_drain_deferred_queue(struct ntfs_log *log,
		enum ntfs_log_deferred_kind kind);
int ntfs_log_wait_lsn_pinned(struct ntfs_log *log, u64 required_lsn);
void ntfs_log_handle_touch_mft(struct ntfs_log_handle *handle,
		u64 mft_no);
void ntfs_log_note_mft_commit(struct ntfs_log *log, u64 mft_no,
		u64 lsn);
void ntfs_log_publish_mft_commit(struct ntfs_log_handle *handle);
int ntfs_log_track_inode(struct ntfs_log_handle *handle, struct inode *vi,
		u64 required_lsn);
int ntfs_log_reserve_pages(struct ntfs_log *log, u32 nr_pages,
		u64 *record_lsn, u64 *next_lsn);
int ntfs_log_seal_pending_page(struct ntfs_log *log);
int ntfs_log_append_record(struct ntfs_log *log,
		struct ntfs_log_handle *handle, u32 transaction_id, u32 record_type,
		u64 undo_next_lsn, void *payload, u32 payload_len,
		bool save_undo, u64 *record_lsn);
void ntfs_log_aggregate_reset(struct ntfs_log *log);
int ntfs_log_flush_group(struct ntfs_log *log, u64 required_lsn,
		bool allow_delay, bool *flushed);

/* Transaction reservations and logging. */
int ntfs_log_grow_reservation(struct ntfs_log_handle *handle, u32 grow,
		u32 *growth_headroom);
void ntfs_log_free_home_undo_entry(struct ntfs_log_home_undo *entry);
void ntfs_log_deferred_work(struct work_struct *work);
bool ntfs_log_same_overwrite_target(
		const struct ntfs_log_operation_desc *first,
		const struct ntfs_log_operation_desc *next);
u32 ntfs_log_aggregate_unit_hash(
		const struct ntfs_log_operation_desc *operation);
bool ntfs_log_same_aggregate_unit(
		const struct ntfs_log_operation_desc *first,
		const struct ntfs_log_operation_desc *next);
struct ntfs_log_rec_hdr *ntfs_log_aggregate_record_header(
		struct ntfs_log *log, void *page, u32 record_off,
		const struct ntfs_log_aggregate_record *record);
int ntfs_log_write_operation(struct ntfs_log_handle *handle,
		const struct ntfs_log_operation_desc *operation, u64 *lsn_out);

/* Checkpoint state and work items. */
struct ntfs_log_open_attr *ntfs_log_open_attr_by_slot(
		struct ntfs_log *log, u16 slot);
void ntfs_log_clear_open_attrs(struct ntfs_log *log);
void ntfs_log_clear_dirty_pages(struct ntfs_log *log);
int ntfs_log_track_dirty_page(struct ntfs_log *log,
		const struct ntfs_log_operation_desc *operation, u64 lsn);
void ntfs_log_revoke_dirty_clusters(struct ntfs_log *log,
		const struct ntfs_log_operation_desc *operation);
int __ntfs_log_checkpoint(struct ntfs_log *log, bool clean,
		bool allow_stopping, bool *clean_published);
int ntfs_log_checkpoint_reason(struct ntfs_volume *vol, bool clean,
		enum ntfs_log_recording_stat reason, bool *progress);
void ntfs_log_checkpoint_work(struct work_struct *work);
void ntfs_log_reclaim_work(struct work_struct *work);

#endif /* _LINUX_NTFS_JOURNAL_WRITER_H */
