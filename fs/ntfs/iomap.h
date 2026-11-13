/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (c) 2025 LG Electronics Co., Ltd.
 */

#ifndef _LINUX_NTFS_IOMAP_H
#define _LINUX_NTFS_IOMAP_H

#include <linux/pagemap.h>
#include <linux/iomap.h>

#include "volume.h"
#include "inode.h"

bool ntfs_iomap_can_share_delalloc(struct ntfs_inode *ni);
s64 ntfs_delalloc_metadata_clusters(struct ntfs_inode *ni, unsigned int runs, s64 clusters);
void ntfs_maybe_writeback_delalloc(struct ntfs_volume *vol);
DECLARE_IOMAP_ITER_NEXT(ntfs_read_iomap_next);
DECLARE_IOMAP_ITER_NEXT(ntfs_seek_iomap_next);
DECLARE_IOMAP_ITER_NEXT(ntfs_page_mkwrite_iomap_next);
DECLARE_IOMAP_ITER_NEXT(ntfs_dio_iomap_next);
extern const struct iomap_writeback_ops ntfs_writeback_ops;
extern const struct iomap_write_ops ntfs_iomap_folio_ops;
ssize_t ntfs_file_buffered_write(struct kiocb *iocb, struct iov_iter *from);
extern int ntfs_dio_zero_range(struct inode *inode, loff_t offset, loff_t length);
#endif /* _LINUX_NTFS_IOMAP_H */
