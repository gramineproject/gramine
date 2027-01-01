/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University
 * Copyright (C) 2020 Invisible Things Lab
 */

/*
 * Definitions of types and functions for VMA bookkeeping.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "api.h"
#include "libos_defs.h"
#include "libos_handle.h"
#include "libos_types.h"
#include "linux_abi/memory.h"
#include "pal.h"

#define VMA_COMMENT_LEN 16

/* Public version of libos_vma, used when we want to copy out the VMA and use it without holding
 * the VMA list lock. */
struct libos_vma_info {
    void* addr;
    size_t length;
    size_t valid_length; // memory accesses beyond valid_length result in SIGBUS/EFAULT
    int prot;  // memory protection flags: PROT_*
    int flags; // MAP_* and VMA_*
    struct libos_handle* file;
    uint64_t file_offset;
    /* the mapping is demand-filled per page against a trusted file's manifest page
     * list (see `libos_trusted_pages.h`); set internally at mmap time, never by
     * user input (a bool, not a VMA_* flag bit: the flag word has no free bit that
     * is not a MAP_* value) */
    bool trusted_page;
    /* For a trusted-page mapping created by the ELF loader: the end of the segment's
     * file-backed part. The fill zeroes the rest of the page containing this address
     * (the loader cannot zero the tail itself, see `execute_loadcmd`). 0 if unset. */
    uintptr_t trusted_data_end;
    char comment[VMA_COMMENT_LEN];
};

/* vma is kept for bookkeeping, but the memory is not actually allocated */
#define VMA_UNMAPPED 0x10000000
/* vma is used internally */
#define VMA_INTERNAL 0x20000000
/* vma is backed by a file and has been protected as writable, so it has to be checkpointed during
 * migration */
#define VMA_TAINTED 0x40000000
/* vma is a lazily allocated, page-cache-managed file mapping (see `libos_page_cache.h`);
 * set internally by the page cache, never by user input */
#define VMA_PAGECACHE 0x80000000

int init_vma(void);

/*
 * Bookkeeping a removal of mapped memory. On success returns a temporary VMA pointer in
 * `tmp_vma_ptr`, which must be subsequently freed by calling `bkeep_remove_tmp_vma` - but this
 * should be done only *AFTER* the memory deallocation itself. For example:
 *
 * void* tmp_vma = NULL;
 * if (bkeep_munmap(ptr, len, is_internal, &tmp_vma) < 0) {
 *     handle_errors();
 * }
 * if (PalVirtualMemoryFree(ptr, len) < 0) {
 *     handle_errors();
 * }
 * bkeep_remove_tmp_vma(tmp_vma);
 *
 * Such a way of freeing is needed, so that no other thread will map the same memory in the window
 * between `bkeep_munmap` and `PalVirtualMemoryFree`.
 * `bkeep_convert_tmp_vma_to_user` can be called instead of `bkeep_remove_tmp_vma` to convert
 * the VMA to unmapped user VMA, instead of removing it. See `MMAP_FIXED` implementation for example
 * usage.
 */
int bkeep_munmap(void* addr, size_t length, bool is_internal, void** tmp_vma_ptr);
void bkeep_remove_tmp_vma(void* vma);
void bkeep_convert_tmp_vma_to_user(void* vma);

/* Bookkeeping a change to memory protections. */
int bkeep_mprotect(void* addr, size_t length, int prot, bool is_internal);

/*
 * Bookkeeping an allocation of memory at a fixed address. `flags` must contain either MAP_FIXED or
 * MAP_FIXED_NOREPLACE - the former forces bookkeeping and removes any overlapping VMAs, the latter
 * atomically checks for overlaps and fails if one is found.
 */
int bkeep_mmap_fixed(void* addr, size_t length, int prot, int flags, struct libos_handle* file,
                     uint64_t offset, const char* comment);

/*
 * Bookkeeping an allocation of memory at any address in the range [`bottom_addr`, `top_addr`).
 * The search is top-down, starting from `top_addr` - `length` and returning the first unoccupied
 * area capable of fitting the requested size.
 * Start of bookkept range is returned in `*ret_val_ptr`.
 */
int bkeep_mmap_any_in_range(void* bottom_addr, void* top_addr, size_t length, int prot, int flags,
                            struct libos_handle* file, uint64_t offset, const char* comment,
                            void** ret_val_ptr);

/* Shorthand for `bkeep_mmap_any_in_range` with the range
 * [`g_pal_public_state->memory_address_start`, `g_pal_public_state->memory_address_end`). */
int bkeep_mmap_any(size_t length, int prot, int flags, struct libos_handle* file, uint64_t offset,
                   const char* comment, void** ret_val_ptr);

/* First tries to bookkeep in [`g_pal_public_state->memory_address_start`, `aslr_addr_top`) range
 * and if it fails calls `bkeep_mmap_any`. `aslr_addr_top` is a value randomized on each program
 * run. */
int bkeep_mmap_any_aslr(size_t length, int prot, int flags, struct libos_handle* file,
                        uint64_t offset, const char* comment, void** ret_val_ptr);

/* Looks up VMA that starts at `begin_addr` and if found, updates `vma->valid_length`. */
int bkeep_vma_update_valid_length(void* begin_addr, size_t valid_length);

/* Marks the VMA starting at `begin_addr` as page-cache-managed (`VMA_PAGECACHE`). */
int bkeep_vma_mark_pagecache(void* begin_addr);

/* Marks the VMA starting at `begin_addr` as a trusted-page mapping (`trusted_page`). */
int bkeep_vma_mark_trustedpage(void* begin_addr);
/* Records the segment data end on the trusted-page VMA starting at `begin_addr`
 * (used by the ELF loader). Returns -ENOENT if that VMA is not a trusted-page
 * mapping. */
int bkeep_vma_set_trusted_data_end(void* begin_addr, uintptr_t data_end);

/* Looking up VMA that contains `addr`. If one is found, returns its description in `vma_info`.
 * This function increases ref-count of `vma_info->file` by one (if it is not NULL). */
int lookup_vma(void* addr, struct libos_vma_info* vma_info);

/* Returns true if the whole range [`addr`, `addr` + `length`) is mapped as user memory and allows
 * for `prot` type of access. */
bool is_in_adjacent_user_vmas(const void* addr, size_t length, int prot);
bool is_in_adjacent_user_vmas_full_range(const void* addr, size_t length, int prot);

/*
 * Dumps all non-internal and mapped VMAs.
 * On success returns 0 and puts the pointer to result array into `*vma_infos` and its length into
 * `*count`. On error returns negated error code.
 * The returned array can be subsequently freed by `free_vma_info_array`.
 */
int dump_all_vmas(bool include_unmapped, struct libos_vma_info** out_infos, size_t* out_count);
/* Same as `dump_all_vmas`, but dumps only the records owned by
 * `proc` (patch 0005: with several processes' records in the tree,
 * `execve`'s teardown must be scoped to the exec'ing process). */
int dump_all_vmas_for_process(struct libos_process* proc, bool include_unmapped,
                              struct libos_vma_info** out_infos, size_t* out_count);
/*
 * Same as `dump_all_vmas`, but dumps only in `[begin; end)` range.
 */
int dump_vmas_in_range(uintptr_t begin, uintptr_t end, bool include_unmapped,
                       struct libos_vma_info** out_infos, size_t* out_count);
void free_vma_info_array(struct libos_vma_info* vma_infos, size_t count);

/* Implementation of madvise(MADV_DONTNEED) syscall */
int madvise_dontneed_range(uintptr_t begin, uintptr_t end);

/* Call `msync` for file mappings in given range (should be page-aligned) */
int msync_range(uintptr_t begin, uintptr_t end);

/* Call `msync` for file mappings of `hdl` */
int msync_handle(struct libos_handle* hdl);

/* Refresh page protections and optionally reload file contents of file mappings of `hdl`. Reloading
 * of file contents is performed by reading data from `hdl` and only on MAP_SHARED mappings.
 * The reload covers only the file range [`reload_begin`, `reload_end`) (the range the
 * triggering write changed); the range is ignored when `reload_file_contents` is false. */
void refresh_mappings_on_file(struct libos_handle* hdl, size_t new_file_size,
                              bool reload_file_contents, uint64_t reload_begin,
                              uint64_t reload_end);

void debug_print_all_vmas(void);

/* In-enclave multi-process support (patch 0005). `struct libos_process` is defined in
 * `libos_process.h`. */
struct libos_process;

/* Marks the VMA starting at `begin_addr` as an explicitly shared in-enclave mapping. */
int bkeep_vma_set_inproc_shared(void* begin_addr);

/* Allocates a fresh range for the active process, releasing parked processes'
 * ranges on demand where the allocation collides with one (in-enclave
 * multi-process mode only; a plain `PalVirtualMemoryAlloc` otherwise). Used at
 * the fresh-allocation sites whose range the bookkeeping has already proven
 * free in the active process's tree. */
int inproc_pal_alloc(void* addr, size_t size, pal_prot_flags_t prot);
/* Slot-form fork (patch 0005): builds `child`'s VMA records as
 * `parent`'s records shifted by `delta` (the child's span base minus
 * the parent's) and inserts them into the VMA tree directly, sharing
 * frames copy-on-write. Every writable page of the copy is given a
 * private frame with its in-span pointer values translated by
 * `delta` (the value scan in `inproc_slot_scan_fixup_page`), and
 * the read-only pages' pointer words are carried by the relocation
 * pass over the loaded objects' tables. */
int vma_inproc_clone_vmas_slot(struct libos_process* parent, struct libos_process* child,
                               uintptr_t delta, uintptr_t parent_tls);
/* Removes all of the process's VMA records from the global tree and frees
 * their window pages; shared-zone pages are freed only when their last registry
 * reference drops. Used on process exit. */
void vma_inproc_remove_all(struct libos_process* proc);

/* Returns the peak amount of memory usage */
size_t get_peak_memory_usage(void);

/* Returns total memory usage */
size_t get_total_memory_usage(void);
