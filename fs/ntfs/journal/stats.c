// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS journal statistics and replay tracepoints. */

#include <linux/debugfs.h>
#include <linux/module.h>
#include <linux/seq_file.h>

#include "../journal.h"
#include "../ntfs.h"
#include "format.h"
#include "stats.h"

#define CREATE_TRACE_POINTS
#include "trace.h"

#define NTFS_LOG_REPLAY_OPCODE_COUNT (ZeroEndOfFileRecord + 1)

static atomic64_t ntfs_log_replay_stats[NTFS_LOG_REPLAY_PHASE_COUNT]
	[NTFS_LOG_REPLAY_OPCODE_COUNT][NTFS_LOG_REPLAY_OUTCOME_COUNT];
static atomic64_t ntfs_log_recording_stats[NTFS_LOG_RECORDING_STAT_COUNT];
DEFINE_STATIC_KEY_FALSE(ntfs_log_recording_stats_key);
/* Keep the profiling mode fixed while an operation's timers are running. */
static bool journal_stats;
module_param(journal_stats, bool, 0444);
MODULE_PARM_DESC(journal_stats,
	"Collect journal counters and CPU timings (default N)");
static atomic64_t ntfs_log_recording_operation_count[
		NTFS_LOG_REPLAY_OPCODE_COUNT];
static atomic64_t ntfs_log_recording_operation_bytes[
		NTFS_LOG_REPLAY_OPCODE_COUNT];
static struct dentry *ntfs_log_replay_debugfs_dir;

static const char * const ntfs_log_recording_stat_names[] = {
	[NTFS_LOG_RECORDING_BEGIN] = "transactions_begin",
	[NTFS_LOG_RECORDING_COMMIT] = "transactions_commit",
	[NTFS_LOG_RECORDING_ABORT] = "transactions_abort",
	[NTFS_LOG_RECORDING_RECORD] = "records",
	[NTFS_LOG_RECORDING_PAGE] = "record_pages",
	[NTFS_LOG_RECORDING_PACKED_RECORD] = "packed_records",
	[NTFS_LOG_RECORDING_BYTE] = "record_bytes",
	[NTFS_LOG_RECORDING_RECORD_FLUSH] = "record_flushes",
	[NTFS_LOG_RECORDING_FLUSHED_RECORD] = "records_flushed",
	[NTFS_LOG_RECORDING_RESTART_WRITE] = "restart_writes",
	[NTFS_LOG_RECORDING_RESTART_FLUSH] = "restart_flushes",
	[NTFS_LOG_RECORDING_CHECKPOINT] = "checkpoints",
	[NTFS_LOG_RECORDING_BACKGROUND_CHECKPOINT] = "background_checkpoints",
	[NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT] = "explicit_checkpoints",
	[NTFS_LOG_RECORDING_SPACE_CHECKPOINT] = "space_pressure_checkpoints",
	[NTFS_LOG_RECORDING_MOUNT_CHECKPOINT] = "mount_checkpoints",
	[NTFS_LOG_RECORDING_UNMOUNT_CHECKPOINT] = "unmount_checkpoints",
	[NTFS_LOG_RECORDING_MOUNT_DIRTY_COMBINED_FLUSH] =
			"mount_dirty_combined_flushes",
	[NTFS_LOG_RECORDING_UNMOUNT_CLEAN_COMBINED_FLUSH] =
			"unmount_clean_combined_flushes",
	[NTFS_LOG_RECORDING_UNMOUNT_FINAL_FLUSH] =
			"unmount_final_flushes",
	[NTFS_LOG_RECORDING_UNMOUNT_FINAL_FLUSH_NS] =
			"unmount_final_flush_nanoseconds",
	[NTFS_LOG_RECORDING_LIFECYCLE_FALLBACK_FLUSH] =
			"lifecycle_fallback_flushes",
	[NTFS_LOG_RECORDING_LIFECYCLE_FALLBACK_FLUSH_NS] =
			"lifecycle_fallback_flush_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_SKIP] = "checkpoint_skips",
	[NTFS_LOG_RECORDING_EXPLICIT_CHECKPOINT_SKIP] =
			"explicit_checkpoint_skips",
	[NTFS_LOG_RECORDING_CHECKPOINT_OPEN_ATTR] = "checkpoint_open_attrs",
	[NTFS_LOG_RECORDING_CHECKPOINT_DIRTY_PAGE] = "checkpoint_dirty_pages",
	[NTFS_LOG_RECORDING_CHECKPOINT_TRANSACTION] =
			"checkpoint_transactions",
	[NTFS_LOG_RECORDING_LSN_WAIT] = "lsn_waits",
	[NTFS_LOG_RECORDING_RESERVATION_GROW] = "reservation_grows",
	[NTFS_LOG_RECORDING_RESERVATION_PAGES] = "reservation_growth_pages",
	[NTFS_LOG_RECORDING_RESERVATION_FAILURE] =
			"reservation_growth_failures",
	[NTFS_LOG_RECORDING_EMPTY_COMMIT] = "empty_commits",
	[NTFS_LOG_RECORDING_FLUSH_NS] = "flush_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_SYNC] = "checkpoint_sync_passes",
	[NTFS_LOG_RECORDING_ORDERED_FLUSH] = "ordered_data_flushes",
	[NTFS_LOG_RECORDING_RESTART_SKIPPED] = "restart_writes_skipped",
	[NTFS_LOG_RECORDING_APPEND_DURING_FLUSH] = "appends_during_flush",
	[NTFS_LOG_RECORDING_WRITEBACK_DEFER] = "writeback_deferrals",
	[NTFS_LOG_RECORDING_LOCKED_BEGIN_DEFER] = "locked_begin_deferrals",
	[NTFS_LOG_RECORDING_COMMIT_WORKER] = "commit_worker_flushes",
	[NTFS_LOG_RECORDING_FLUSH_LOCK_WAIT_NS] =
			"flush_lock_wait_nanoseconds",
	[NTFS_LOG_RECORDING_ORDERED_FLUSH_NS] =
			"ordered_flush_nanoseconds",
	[NTFS_LOG_RECORDING_LOG_WRITEBACK_NS] =
			"log_writeback_nanoseconds",
	[NTFS_LOG_RECORDING_RECORD_CACHE_FLUSH_NS] =
			"record_cache_flush_nanoseconds",
	[NTFS_LOG_RECORDING_RESTART_WRITE_NS] =
			"restart_write_nanoseconds",
	[NTFS_LOG_RECORDING_RESTART_CACHE_FLUSH_NS] =
			"restart_cache_flush_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_INODE_SYNC_NS] =
			"checkpoint_inode_sync_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_HOME_WRITEBACK_NS] =
			"checkpoint_home_writeback_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_HOME_FLUSH_NS] =
			"checkpoint_home_flush_nanoseconds",
	[NTFS_LOG_RECORDING_BATCH_MARKER] = "batch_commit_markers",
	[NTFS_LOG_RECORDING_BATCH_MARKER_FLUSH_NS] =
			"batch_marker_flush_nanoseconds",
	[NTFS_LOG_RECORDING_BATCH_MARKER_WRITE_NS] =
			"batch_marker_write_nanoseconds",
	[NTFS_LOG_RECORDING_COMBINED_CHECKPOINT_FLUSH] =
			"combined_checkpoint_flushes",
	[NTFS_LOG_RECORDING_GENERATION_COMMIT] = "generation_commits",
	[NTFS_LOG_RECORDING_COMMIT_RECORD_ELIDED] =
			"commit_records_elided",
	[NTFS_LOG_RECORDING_BATCH_COMMITTED_TRANSACTION] =
			"batch_committed_transactions",
	[NTFS_LOG_RECORDING_GENERATION_METADATA_COALESCE] =
			"generation_metadata_coalesces",
	[NTFS_LOG_RECORDING_FORGET_ELIDED] = "forget_records_elided",
	[NTFS_LOG_RECORDING_COALESCE_ATTEMPT] =
			"metadata_coalesce_attempts",
	[NTFS_LOG_RECORDING_COALESCE_HIT] = "metadata_coalesce_hits",
	[NTFS_LOG_RECORDING_COALESCE_BYTE] = "metadata_coalesced_bytes",
	[NTFS_LOG_RECORDING_METADATA_HOME_FLUSH] = "metadata_home_flushes",
	[NTFS_LOG_RECORDING_METADATA_HOME_FLUSH_NS] =
			"metadata_home_flush_nanoseconds",
	[NTFS_LOG_RECORDING_AGGREGATE_TOUCH] = "aggregate_touches",
	[NTFS_LOG_RECORDING_AGGREGATE_UNIQUE] = "aggregate_unique_records",
	[NTFS_LOG_RECORDING_AGGREGATE_MERGE] = "aggregate_merged_records",
	[NTFS_LOG_RECORDING_AGGREGATE_BYTE] = "aggregate_merged_bytes",
	[NTFS_LOG_RECORDING_AGGREGATE_RECLAIM_BYTE] =
			"aggregate_reclaimed_bytes",
	[NTFS_LOG_RECORDING_ELIDED_RECORD] = "records_elided",
	[NTFS_LOG_RECORDING_ELIDED_TRANSACTION] = "transactions_elided",
	[NTFS_LOG_RECORDING_SIZE_COALESCE] = "size_updates_precoalesced",
	[NTFS_LOG_RECORDING_MAPPING_COALESCE] = "mapping_updates_precoalesced",
	[NTFS_LOG_RECORDING_ID_PRESSURE_FLUSH] = "id_pressure_flushes",
	[NTFS_LOG_RECORDING_AGGREGATE_BITMAP_MERGE] =
			"aggregate_bitmap_merges",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_FOLD_ATTEMPT] =
			"aggregate_mft_fold_attempts",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_FOLD] =
			"aggregate_mft_folds",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_NO_ANCHOR] =
			"aggregate_mft_no_anchor",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_NOT_TAIL] =
			"aggregate_mft_not_tail",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_IMMUTABLE] =
			"aggregate_mft_immutable",
	[NTFS_LOG_RECORDING_AGGREGATE_MFT_INVALID] =
			"aggregate_mft_invalid",
	[NTFS_LOG_RECORDING_AGGREGATE_MEMORY_RESET] =
			"aggregate_memory_resets",
	[NTFS_LOG_RECORDING_AGGREGATE_FALLBACK] = "aggregate_fallback_records",
	[NTFS_LOG_RECORDING_GENERATION_COMPILE_ATTEMPT] =
			"generation_compile_attempts",
	[NTFS_LOG_RECORDING_GENERATION_COMPILE] =
			"generation_compiled_records",
	[NTFS_LOG_RECORDING_GENERATION_COMPILE_BYTE] =
			"generation_compiled_bytes",
	[NTFS_LOG_RECORDING_TRANSACTION_BEGIN_CPU_NS] =
			"transaction_begin_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_TRANSACTION_COMMIT_CPU_NS] =
			"transaction_commit_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_RECORD_BUILD_CPU_NS] =
			"record_build_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_RECORD_APPEND_CPU_NS] =
			"record_append_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_AGGREGATE_LOOKUP_CPU_NS] =
			"aggregate_lookup_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_GENERATION_COMPILE_CPU_NS] =
			"generation_compile_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_CHECKPOINT_WRITEBACK_CPU_NS] =
			"checkpoint_writeback_cpu_nanoseconds",
	[NTFS_LOG_RECORDING_DEFERRED_FREE] = "deferred_frees",
	[NTFS_LOG_RECORDING_DEFERRED_RELEASE] = "deferred_releases",
	[NTFS_LOG_RECORDING_DEFERRED_FALLBACK] = "deferred_fallbacks",
	[NTFS_LOG_RECORDING_DEFERRED_PRESSURE] = "deferred_pressure_drains",
	[NTFS_LOG_RECORDING_CHECKPOINT_DPT_PRUNED] = "checkpoint_dpt_pruned",
	[NTFS_LOG_RECORDING_CHECKPOINT_DPT_ADVANCED] = "checkpoint_dpt_advanced",
	[NTFS_LOG_RECORDING_CHECKPOINT_DPT_PINNED] = "checkpoint_dpt_pinned",
	[NTFS_LOG_RECORDING_CHECKPOINT_MARK_FAILURES] =
			"checkpoint_mark_failures",
	[NTFS_LOG_RECORDING_OPEN_ATTR_RELEASES] = "open_attr_releases",
	[NTFS_LOG_RECORDING_DATASYNC_FAST_FLUSHES] = "datasync_fast_flushes",
};

static const char * const ntfs_log_operation_names[NTFS_LOG_REPLAY_OPCODE_COUNT] = {
	[Noop] = "Noop",
	[CompensationLogRecord] = "CompensationLogRecord",
	[InitializeFileRecordSegment] = "InitializeFileRecordSegment",
	[DeallocateFileRecordSegment] = "DeallocateFileRecordSegment",
	[WriteEndOfFileRecordSegment] = "WriteEndOfFileRecordSegment",
	[CreateAttribute] = "CreateAttribute",
	[DeleteAttribute] = "DeleteAttribute",
	[UpdateResidentValue] = "UpdateResidentValue",
	[UpdateNonresidentValue] = "UpdateNonresidentValue",
	[UpdateMappingPairs] = "UpdateMappingPairs",
	[DeleteDirtyClusters] = "DeleteDirtyClusters",
	[SetNewAttributeSizes] = "SetNewAttributeSizes",
	[AddIndexEntryRoot] = "AddIndexEntryRoot",
	[DeleteIndexEntryRoot] = "DeleteIndexEntryRoot",
	[AddIndexEntryAllocation] = "AddIndexEntryAllocation",
	[DeleteIndexEntryAllocation] = "DeleteIndexEntryAllocation",
	[WriteEndOfIndexBuffer] = "WriteEndOfIndexBuffer",
	[SetIndexEntryVcnRoot] = "SetIndexEntryVcnRoot",
	[SetIndexEntryVcnAllocation] = "SetIndexEntryVcnAllocation",
	[UpdateFileNameRoot] = "UpdateFileNameRoot",
	[UpdateFileNameAllocation] = "UpdateFileNameAllocation",
	[SetBitsInNonresidentBitMap] = "SetBitsInNonresidentBitMap",
	[ClearBitsInNonresidentBitMap] = "ClearBitsInNonresidentBitMap",
	[HotFix] = "HotFix",
	[EndTopLevelAction] = "EndTopLevelAction",
	[PrepareTransaction] = "PrepareTransaction",
	[CommitTransaction] = "CommitTransaction",
	[ForgetTransaction] = "ForgetTransaction",
	[OpenNonresidentAttribute] = "OpenNonresidentAttribute",
	[OpenAttributeTableDump] = "OpenAttributeTableDump",
	[AttributeNamesDump] = "AttributeNamesDump",
	[DirtyPageTableDump] = "DirtyPageTableDump",
	[TransactionTableDump] = "TransactionTableDump",
	[UpdateRecordDataRoot] = "UpdateRecordDataRoot",
	[UpdateRecordDataAllocation] = "UpdateRecordDataAllocation",
	[UpdateRelativeDataIndex] = "UpdateRelativeDataIndex",
	[UpdateRelativeDataAllocation] = "UpdateRelativeDataAllocation",
	[ZeroEndOfFileRecord] = "ZeroEndOfFileRecord",
};

static const char * const ntfs_log_replay_phase_names[] = {
	[NTFS_LOG_REPLAY_REDO] = "redo",
	[NTFS_LOG_REPLAY_UNDO] = "undo",
};

static void ntfs_log_replay_reset_stats(void)
{
	u16 op;
	u8 phase;
	u8 outcome;

	for (phase = 0; phase < NTFS_LOG_REPLAY_PHASE_COUNT; phase++)
		for (op = 0; op < NTFS_LOG_REPLAY_OPCODE_COUNT; op++)
			for (outcome = 0; outcome < NTFS_LOG_REPLAY_OUTCOME_COUNT;
			     outcome++)
				atomic64_set(&ntfs_log_replay_stats[phase][op][outcome], 0);
}

static void ntfs_log_recording_reset_stats(void)
{
	u16 operation;
	u8 stat;

	for (stat = 0; stat < NTFS_LOG_RECORDING_STAT_COUNT; stat++)
		atomic64_set(&ntfs_log_recording_stats[stat], 0);
	for (operation = 0; operation < NTFS_LOG_REPLAY_OPCODE_COUNT;
	     operation++) {
		atomic64_set(&ntfs_log_recording_operation_count[operation], 0);
		atomic64_set(&ntfs_log_recording_operation_bytes[operation], 0);
	}
}

void __ntfs_log_recording_account(enum ntfs_log_recording_stat stat, u64 count)
{
	if (stat < NTFS_LOG_RECORDING_STAT_COUNT)
		atomic64_add(count, &ntfs_log_recording_stats[stat]);
}

void __ntfs_log_recording_account_operation(u16 operation, u32 bytes)
{
	if (operation >= NTFS_LOG_REPLAY_OPCODE_COUNT)
		return;
	atomic64_inc(&ntfs_log_recording_operation_count[operation]);
	atomic64_add(bytes, &ntfs_log_recording_operation_bytes[operation]);
}

void ntfs_log_account_metadata_home_flush(u64 nanoseconds)
{
	ntfs_log_recording_account(NTFS_LOG_RECORDING_METADATA_HOME_FLUSH, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_METADATA_HOME_FLUSH_NS,
			nanoseconds);
}

void ntfs_log_account_unmount_final_flush(u64 nanoseconds)
{
	ntfs_log_recording_account(NTFS_LOG_RECORDING_UNMOUNT_FINAL_FLUSH, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_UNMOUNT_FINAL_FLUSH_NS,
				   nanoseconds);
}

void ntfs_log_account_lifecycle_fallback_flush(u64 nanoseconds)
{
	ntfs_log_recording_account(NTFS_LOG_RECORDING_LIFECYCLE_FALLBACK_FLUSH,
				   1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_LIFECYCLE_FALLBACK_FLUSH_NS,
				   nanoseconds);
}

static int ntfs_log_recording_stats_show(struct seq_file *m, void *unused)
{
	u16 operation;
	u8 stat;

	seq_puts(m, "# write 'reset' to this file to clear all counters\n");
	seq_printf(m, "# journal_stats=%c (reload with journal_stats=Y to profile)\n",
		   journal_stats ? 'Y' : 'N');
	for (stat = 0; stat < NTFS_LOG_RECORDING_STAT_COUNT; stat++)
		seq_printf(m, "%-24s %lld\n",
				ntfs_log_recording_stat_names[stat],
				atomic64_read(&ntfs_log_recording_stats[stat]));
	for (operation = 0; operation < NTFS_LOG_REPLAY_OPCODE_COUNT;
	     operation++) {
		s64 count = atomic64_read(
				&ntfs_log_recording_operation_count[operation]);

		if (!count)
			continue;
		seq_printf(m, "record_op_%-14s %lld %lld\n",
				ntfs_log_operation_names[operation], count,
				atomic64_read(
				&ntfs_log_recording_operation_bytes[operation]));
	}
	return 0;
}

static int ntfs_log_recording_stats_open(struct inode *inode,
		struct file *file)
{
	return single_open(file, ntfs_log_recording_stats_show,
			inode->i_private);
}

static ssize_t ntfs_log_recording_stats_write(struct file *file,
		const char __user *buf, size_t count, loff_t *ppos)
{
	char command[16];
	size_t len = min(count, sizeof(command) - 1);

	if (copy_from_user(command, buf, len))
		return -EFAULT;
	command[len] = '\0';
	if (!sysfs_streq(command, "reset"))
		return -EINVAL;
	ntfs_log_recording_reset_stats();
	return count;
}

static const struct file_operations ntfs_log_recording_stats_fops = {
	.owner = THIS_MODULE,
	.open = ntfs_log_recording_stats_open,
	.read = seq_read,
	.write = ntfs_log_recording_stats_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static int ntfs_log_replay_stats_show(struct seq_file *m, void *unused)
{
	u16 op;
	u8 phase;

	seq_puts(m, "# write 'reset' to this file to clear all counters\n");
	seq_puts(m, "# phase opcode name seen dispatched skip_action skip_no_lcns skip_dirty_page skip_old_lsn failed\n");
	for (phase = 0; phase < NTFS_LOG_REPLAY_PHASE_COUNT; phase++) {
		for (op = 0; op < NTFS_LOG_REPLAY_OPCODE_COUNT; op++) {
			seq_printf(m, "%s 0x%02x %-34s %lld %lld %lld %lld %lld %lld %lld\n",
				   ntfs_log_replay_phase_names[phase], op,
				   ntfs_log_operation_names[op],
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_SEEN]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_DISPATCHED]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_SKIP_ACTION]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_SKIP_NO_LCNS]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_SKIP_DIRTY_PAGE]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_SKIP_OLD_LSN]),
				   atomic64_read(&ntfs_log_replay_stats[phase][op]
					   [NTFS_LOG_REPLAY_FAILED]));
		}
	}
	return 0;
}

static int ntfs_log_replay_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, ntfs_log_replay_stats_show, inode->i_private);
}

static ssize_t ntfs_log_replay_stats_write(struct file *file,
		const char __user *buf, size_t count, loff_t *ppos)
{
	char command[16];
	size_t len = min(count, sizeof(command) - 1);

	if (copy_from_user(command, buf, len))
		return -EFAULT;
	command[len] = '\0';
	if (!sysfs_streq(command, "reset"))
		return -EINVAL;

	ntfs_log_replay_reset_stats();
	return count;
}

static const struct file_operations ntfs_log_replay_stats_fops = {
	.owner = THIS_MODULE,
	.open = ntfs_log_replay_stats_open,
	.read = seq_read,
	.write = ntfs_log_replay_stats_write,
	.llseek = seq_lseek,
	.release = single_release,
};

int ntfs_log_replay_stats_init(void)
{
	struct dentry *file;

	if (journal_stats)
		static_branch_enable(&ntfs_log_recording_stats_key);
	ntfs_log_replay_reset_stats();
	ntfs_log_recording_reset_stats();
	ntfs_log_replay_debugfs_dir = debugfs_create_dir("ntfs", NULL);
	if (IS_ERR(ntfs_log_replay_debugfs_dir)) {
		ntfs_log_replay_debugfs_dir = NULL;
		return 0;
	}

	file = debugfs_create_file("log_replay_stats", 0600,
			ntfs_log_replay_debugfs_dir, NULL,
			&ntfs_log_replay_stats_fops);
	if (IS_ERR_OR_NULL(file)) {
		debugfs_remove_recursive(ntfs_log_replay_debugfs_dir);
		ntfs_log_replay_debugfs_dir = NULL;
		return 0;
	}
	file = debugfs_create_file("log_recording_stats", 0600,
			ntfs_log_replay_debugfs_dir, NULL,
			&ntfs_log_recording_stats_fops);
	if (IS_ERR_OR_NULL(file)) {
		debugfs_remove_recursive(ntfs_log_replay_debugfs_dir);
		ntfs_log_replay_debugfs_dir = NULL;
		return 0;
	}
	return 0;
}

void ntfs_log_replay_stats_exit(void)
{
	debugfs_remove_recursive(ntfs_log_replay_debugfs_dir);
	ntfs_log_replay_debugfs_dir = NULL;
}

void ntfs_log_replay_account(const struct ntfs_volume *vol,
		const struct ntfs_lfs_record_hdr *hdr, u8 phase, u16 op,
		u8 outcome, int error)
{
	const char *device = vol && vol->sb ? vol->sb->s_id : "unknown";
	u64 lsn = hdr ? le64_to_cpu(hdr->this_lsn) : 0;
	u32 transaction_id = hdr ? le32_to_cpu(hdr->transact_id) : 0;

	if (phase < NTFS_LOG_REPLAY_PHASE_COUNT &&
	    op < NTFS_LOG_REPLAY_OPCODE_COUNT &&
	    outcome < NTFS_LOG_REPLAY_OUTCOME_COUNT)
		atomic64_inc(&ntfs_log_replay_stats[phase][op][outcome]);

	trace_ntfs_log_replay_record(device, phase, op, lsn, transaction_id,
			outcome, error);
}
