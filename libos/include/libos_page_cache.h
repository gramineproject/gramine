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
 * LibOS page cache for encrypted files: the piece that makes mmap on the encrypted
 * filesystem behave like mmap on Linux.
 *
 * On Linux, a file mapping is the page cache: pages fault in on first access, stores
 * through a mapping and through the read/write syscalls see each other immediately, and
 * dirty pages are written back on msync or under memory pressure. Gramine's emulated
 * mmap instead copies the whole file into a private memory range at mmap time, which
 * diverges from that behavior (see the `Page-cache iteration` section of the patch
 * package documentation for the measured gap list).
 *
 * This cache is the single authority on the content and state of a mapped encrypted
 * file page. A page is in exactly one of these states:
 *
 * - ABSENT: never filled; a fault reads the backing (the protected file),
 * - RESIDENT_CLEAN: present in enclave memory, content equals the backing,
 * - RESIDENT_DIRTY: present in enclave memory, newer than the backing; must be written
 *   back before eviction,
 * - EVICTED: uncommitted, content lives only in the backing; a new fault on it must
 *   refill from the backing, never hand out a zero page.
 *
 * Residence is demand-driven: on a fault the SGX PAL calls back into
 * `page_cache_fill_page` (via the PAL lazy-page fill upcall) to produce the page's
 * real contents in a bounce page, and publishes them into the faulting page
 * atomically. Resident pages are capped (`libos.page_cache_pages`
 * manifest key) and evicted least-recently-used first; eviction is an uncommit, using
 * the PAL's EDMM page removal.
 *
 * The whole mechanism is gated on the PAL reporting lazy-page fill support (SGX
 * with EDMM, see `PalLazyPageFillSupported`): with the gate off, no VMA is ever
 * marked cache-managed and every caller falls back to the pristine emulated paths,
 * so SGX1 and direct-mode behavior is bit-identical to the unpatched tree.
 */

/* Whether the page cache is active (the PAL supports lazy-page fill and a non-zero
 * page cap is configured). */
bool page_cache_enabled(void);

/*
 * Produce the contents of the page at `page_addr` (page-aligned) of the file mapping
 * described by `vma_info` in the PAL-owned bounce page at `fill_addr`; the PAL then
 * publishes them into `page_addr`. Called from the PAL lazy-page fill upcall.
 * Returns 0 on success, or a negative error to fail the fault (in particular when
 * the page lies beyond the current end of file, which the caller chain turns into
 * SIGBUS, like Linux). When `page_was_present` is set, the PAL committed nothing
 * for this fault (the page was already present with the cache's contents in place),
 * so only the cache bookkeeping runs and `fill_addr` is 0.
 */
int page_cache_fill_page(struct libos_handle* file, struct libos_vma_info* vma_info,
                         uintptr_t page_addr, uintptr_t fill_addr, bool page_was_present);

/*
 * Cache-backed replacements for `generic_emulated_mmap`/`generic_emulated_msync`,
 * for use by the encrypted filesystem only. `page_cache_mmap` allocates the range
 * lazily and reads nothing; `page_cache_msync` writes back the dirty resident pages
 * in the range (never past the current end of file: like Linux, stores beyond EOF
 * live only in the mapping and are discarded, they do not extend the file).
 */
int page_cache_mmap(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                    uint64_t offset, size_t* out_valid_size);
int page_cache_msync(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                     uint64_t offset);

/* The protection the resident cache page at `addr` currently stands under, in PAL
 * terms: a write-protected entry's page stands read-only (its write-back tracking
 * state), any other resident page stands at the protection of the mapping that
 * filled it. Returns 0 and stores the protection, or a negative errno when the
 * page cannot be vouched for (an evicted entry does not count: its page is
 * uncommitted and its content lives only in the backing). Where no entry covers
 * the address at all, the vouch falls to the page's content, checked against the
 * backing for the file page (`file`, `page_index`) the calling record maps there:
 * the unmap path frees a range's entries before its pages and seals a range it
 * does not free, so a published page can outlive its entry; on a byte-for-byte
 * match the entry is registered as a fill would leave it and the protection is
 * the calling record's (`prot`, `map_flags`). The caller must be able to read
 * the standing page (the inproc fault hook enables the pool key around the
 * call). */
int page_cache_resident_prot(uintptr_t addr, struct libos_handle* file, uint64_t page_index,
                             int prot, int map_flags, pal_prot_flags_t* out_prot);

/* Drop all cache entries for pages of `vma_info`'s file in [`begin`, `end`): the range
 * is being unmapped, so the recorded residences are about to stop existing. Dirty
 * shared pages must already have been written back by the caller's msync pass. */
void page_cache_evict_range(struct libos_inode* inode, uintptr_t begin, uintptr_t end);
void page_cache_unmap_range(struct libos_vma_info* vma_info, uintptr_t begin, uintptr_t end);

/*
 * React to a size change of `inode` (write or truncate, via
 * `refresh_mappings_on_file`): pages that start at or beyond `new_file_size` are
 * discarded (resident ones uncommitted without write-back, like a Linux truncate),
 * and the resident partial page at the boundary, if any, has its tail past
 * `new_file_size` zeroed. Extension needs no action: fills consult the current size.
 */
void page_cache_refresh_inode(struct libos_inode* inode, size_t new_file_size);

/*
 * Coherence hooks for the encrypted filesystem's syscall path. After a successful
 * read of `count` bytes at `pos` into `buf`, overlay the parts covered by resident
 * pages (they may hold newer, not yet written-back mapping stores). After a
 * successful write of `count` bytes at `pos` from `buf`, update the resident pages
 * covering the range, so stores through either path are visible through the other.
 * Both are no-ops when the inode has no cache entries.
 */
void page_cache_sync_after_read(struct libos_handle* hdl, void* buf, size_t count,
                                file_off_t pos);
void page_cache_update_after_write(struct libos_handle* hdl, const void* buf, size_t count,
                                   file_off_t pos);

/* Whether the faulting address `addr` in the cache-managed mapping `vma_info` lies on
 * a page that starts at or beyond the current end of the backing file (used to answer
 * SIGBUS, like Linux, instead of SIGSEGV for out-of-file faults). */
bool page_cache_addr_beyond_eof(struct libos_handle* file, struct libos_vma_info* vma_info,
                                uintptr_t addr);
