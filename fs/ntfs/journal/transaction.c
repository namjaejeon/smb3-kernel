// SPDX-License-Identifier: GPL-2.0-or-later
/* NTFS journal reservations, operation logging, commit and rollback. */

#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/wait_bit.h>

#include "../ntfs.h"
#include "writer.h"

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

static u32 ntfs_log_spare_credits(const struct ntfs_log_handle *handle)
{
	u64 required;

	if (!handle)
		return 0;
	/* Reserve the parent's possible CLRs, Commit and Forget. */
	required = (u64)handle->used_credits * 2 + 2;
	return required < handle->reserved_credits ?
		handle->reserved_credits - required : 0;
}

static __maybe_unused void ntfs_log_independent_reservation(
		const struct ntfs_log_handle *parent, bool full_reservation,
		u32 *reserved, u32 *borrowed)
{
	u32 spare = ntfs_log_spare_credits(parent);

	if (!full_reservation)
		*reserved = min(*reserved, max(spare, 4U));
	*borrowed = min(*reserved, spare);
}

static int ntfs_log_reservation_pages(u32 reserved_pages, u32 additional_pages,
		u32 operation_credits, bool writeback, u32 growth_headroom,
		u32 *required_pages)
{
	u32 headroom = NTFS_LOG_EMERGENCY_PAGES;

	/* Growth slack is separate from protected checkpoint/writeback space. */
	if ((!writeback &&
	     (check_add_overflow(headroom, operation_credits, &headroom) ||
	      check_add_overflow(headroom, growth_headroom, &headroom))) ||
	    check_add_overflow(reserved_pages, additional_pages, required_pages) ||
	    check_add_overflow(*required_pages, headroom, required_pages))
		return -EOVERFLOW;
	return 0;
}

static u32 ntfs_log_growth_headroom(const struct ntfs_log_handle *handle,
		u32 pages)
{
	if (handle->writeback)
		return 0;
	return handle->operation_credits - min_t(u64,
			handle->operation_credits,
			(u64)handle->log->growth_credits + pages);
}

/* append_lock must be held. */
static void ntfs_log_charge_growth(struct ntfs_log_handle *handle, u32 pages)
{
	handle->log->growth_credits = min_t(u64, handle->operation_credits,
			(u64)handle->log->growth_credits + pages);
}

int ntfs_log_grow_reservation(struct ntfs_log_handle *handle, u32 grow,
		u32 *growth_headroom)
{
	struct ntfs_log *log = handle->log;
	u32 borrowed = min(grow, ntfs_log_spare_credits(handle->parent));
	u32 added = grow - borrowed;
	u32 required_pages;
	u64 ignored_lsn;
	u64 ignored_next;
	int err;

	*growth_headroom = ntfs_log_growth_headroom(handle, added);
	/* Borrowing already funded credits does not need more ring space. */
	if (added) {
		err = ntfs_log_reservation_pages(log->reserved_pages, added,
				handle->operation_credits, handle->writeback,
				*growth_headroom, &required_pages);
		if (!err)
			err = ntfs_log_reserve_pages(log, required_pages, &ignored_lsn,
					&ignored_next);
		if (err)
			return err;
	}
	if (borrowed)
		handle->parent->reserved_credits -= borrowed;
	ntfs_log_charge_growth(handle, added);
	log->reserved_pages += added;
	handle->reserved_credits += grow;
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RESERVATION_GROW, 1);
	ntfs_log_recording_account(NTFS_LOG_RECORDING_RESERVATION_PAGES, added);
	return 0;
}

/*
 * Open-attribute slots are reclaimed by checkpoints once no retained record
 * or dirty page names them.  Start reclaiming once three quarters are in use
 * so that the remaining slots cover transactions already in flight.
 */
static __maybe_unused bool ntfs_log_open_attr_pressure(struct ntfs_log *log)
{
	return READ_ONCE(log->open_attr_count) >
		NTFS_LOG_OPEN_ATTR_SLOTS / 4 * 3;
}
