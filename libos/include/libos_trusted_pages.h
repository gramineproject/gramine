/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2026 xnetsc */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_vma.h"

/*
 * Per-page manifest loading for trusted files (patch package iteration 3; see the
 * `Per-page manifest loading iteration` section of the patch package documentation).
 *
 * The signer generates one merged page list for all trusted files (16 bytes per
 * 4KB page: the first 128 bits of the page's SHA-256), emitted as the binary
 * `<app>.pagelist` file next to the manifest; the manifest anchors it with one root
 * hash (`sgx.page_list_sha256`) and locates each file's segment in it with the
 * entry's `page_offset` and `page_count` keys. The PAL loads the list at startup,
 * the LibOS verifies it in full against the root hash before any trusted file is
 * served, and it stays resident for the process's whole lifetime. A listed file is
 * served page by page: a page enters memory only when first touched, is hashed at
 * entry and compared with the list (direct index: the inode's segment base plus
 * the page number), and once resident is never unloaded. The runtime builds no
 * hash table of its own and pre-reads nothing of such a file.
 *
 * The whole mechanism is gated on the PAL reporting lazy-page fill support
 * (`PalLazyPageFillSupported`, SGX with EDMM), the same capability gate as the LibOS
 * page cache: with the gate off, listed files take the pristine paths (whole-file
 * check at inode setup, chunk-table reads, emulated mmap), byte for byte.
 */

/* Whether per-page manifest loading is active on this PAL. */
bool trusted_pagelist_supported(void);

/* Whether the inode's data carries a page list to serve the file by (set up at inode
 * creation when the file's manifest entry has a list and the gate above is on).
 * Implemented by the chroot filesystem, which owns the inode data. */
bool chroot_inode_uses_pagelist(struct libos_inode* inode);

/* The inode's page list and its entry count (NULL and 0 when the inode does not use
 * a page list). Implemented by the chroot filesystem. */
const struct trusted_chunk_hash* chroot_inode_page_hashes(struct libos_inode* inode,
                                                          size_t* out_count);

/*
 * Demand-fill replacement for `generic_emulated_mmap`, for list-covered trusted
 * files only: allocates the range lazily and reads nothing; pages are committed by
 * the PAL on first access and filled by `trusted_page_fill_page`. The reported valid
 * size is the whole range; end of file is enforced per page at fill time.
 */
int trusted_page_mmap(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                      uint64_t offset, size_t* out_valid_size);

/*
 * msync for a trusted-page mapping: a trusted file is immutable, so there is never
 * anything to write back. Returns -EACCES for a shared mapping, which is the result
 * the pristine path produces for the same call (its write-back attempt is refused by
 * the trusted-file write check).
 */
int trusted_page_msync(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                       uint64_t offset);

/*
 * Produce the contents of the page at `page_addr` (page-aligned) of the mapping
 * described by `vma_info` in the PAL-owned bounce page at `fill_addr`, verifying
 * them against the page list; the PAL then publishes them into `page_addr`.
 * Called from the PAL lazy-page fill upcall. The file page is read into a local
 * bounce buffer and verified there, and only the verified bytes are copied into
 * the PAL's bounce page; the faulting page itself is neither read nor written by
 * the fill. When `page_was_present` is set, the PAL committed nothing for this
 * fault (the page was already present with its verified contents in place), the
 * function returns 0 without touching anything, and `fill_addr` is 0. Returns 0
 * on success, or a negative error to fail the fault: a page that does not verify
 * (hash mismatch, page index outside the list, short read) fails here, and the
 * caller chain turns the failed fault into a memory fault for the accessing
 * thread.
 */
int trusted_page_fill_page(struct libos_handle* file, struct libos_vma_info* vma_info,
                           uintptr_t page_addr, uintptr_t fill_addr, bool page_was_present);

/* Drop the filled-page records for `vma_info`'s file in [`begin`, `end`): the range
 * is being unmapped, so the recorded residences are about to stop existing. */
void trusted_page_unmap_range(struct libos_vma_info* vma_info, uintptr_t begin, uintptr_t end);

/* Whether the faulting address `addr` in the trusted-page mapping `vma_info` lies on
 * a page that starts at or beyond the current end of the file (used to answer SIGBUS,
 * like on Linux, instead of SIGSEGV for out-of-file faults). */
bool trusted_page_addr_beyond_eof(struct libos_handle* file, struct libos_vma_info* vma_info,
                                  uintptr_t addr);
