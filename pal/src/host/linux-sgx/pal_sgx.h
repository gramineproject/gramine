/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2024 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 *                    Kailun Qin <kailun.qin@intel.com>
 */

#include "pal.h"
#include "sgx_arch.h"

static inline uint64_t PAL_TO_SGX_PROT(pal_prot_flags_t pal_prot) {
    return (pal_prot & PAL_PROT_READ ? SGX_SECINFO_FLAGS_R : 0)
           | (pal_prot & PAL_PROT_WRITE ? SGX_SECINFO_FLAGS_W : 0)
           | (pal_prot & PAL_PROT_EXEC ? SGX_SECINFO_FLAGS_X : 0);
}

typedef struct {
    /* bitvector to store the lazy commit status of enclave pages:
     * `1` -- a lazily-committed page (i.e., an uncommitted page of `PAL_PROT_LAZYALLOC`);
     * `0` -- a page of nonexistent VMAs or a committed page */
    uint8_t* is_lazily_committed;

    /* bitvector to store the commit status of enclave pages added through the
     * EDMM commit callbacks (patch 0005):
     * `1` -- a page committed through `sgx_edmm_add_pages_callback` or published
     *        by an accept-copy and not removed since;
     * `0` -- any other page (never committed through the callbacks, or removed).
     * The lazy bitvector cannot express this state (`0` there means both
     * "committed" and "never touched"), and `_PalVirtualMemoryAlloc` needs it
     * to answer PAL_ERROR_STREAMEXIST for an already-committed range, the
     * contract the direct PAL implements with MAP_FIXED_NOREPLACE. Pages
     * committed at enclave load (the PAL/LibOS images, TCS pages) are not
     * tracked: no allocation path re-allocates them. */
    uint8_t* is_committed;

    uintptr_t enclave_base_address; /* base address of the enclave memory space */
    size_t enclave_pages;           /* number of pages in the enclave memory space */

    /* meta bitvector to store the allocation status of the enclave pages used by the
     * `is_lazily_committed` bitvector:
     * `1` -- a page of the bitvector is allocated
     * `0` -- a page of the bitvector is unallocated */
    uint8_t* is_bitvector_page_allocated;

    /* meta bitvector to store the allocation status of the enclave pages used by
     * the `is_committed` bitvector; same encoding as
     * `is_bitvector_page_allocated`. */
    uint8_t* is_committed_bitvector_page_allocated;
} enclave_lazy_commit_page_tracker_t;

extern enclave_lazy_commit_page_tracker_t* g_enclave_lazy_commit_page_tracker;

void init_enclave_lazy_commit_page_tracker(uintptr_t enclave_base_address, size_t enclave_pages);
bool sgx_edmm_range_has_committed_pages(uintptr_t addr, size_t page_count);
bool sgx_edmm_range_has_lazy_pages(uintptr_t addr, size_t page_count);
void set_enclave_lazy_commit_pages(uintptr_t start_addr, size_t page_count);
void unset_enclave_lazy_commit_pages(uintptr_t start_addr, size_t page_count);
void get_lazy_commit_pages_bitvector_slice(uintptr_t start_addr, size_t page_count,
                                           uint8_t* bitvector);
int uncommit_pages(uintptr_t start_addr, size_t page_count);
int uncommit_then_lazy_realloc_pages(uintptr_t start_addr, size_t page_count);
int mark_lazy_pages_committed(uintptr_t start_addr, size_t page_count);
int mark_lazy_pages_uncommitted(uintptr_t start_addr, size_t page_count);
int sgx_edmm_accept_copy_page(uintptr_t addr, uintptr_t src_addr, pal_prot_flags_t prot);
int sgx_edmm_register_birth_range(uint64_t addr, uint64_t size, int key);
void sgx_edmm_apply_birth_key(uint64_t addr, size_t count);
int sgx_edmm_retag_pages(uint64_t addr, size_t count, int key);
int maybe_commit_pages(uintptr_t start_addr, size_t page_count, pal_prot_flags_t prot);
int commit_lazy_alloc_pages(uintptr_t start_addr, size_t page_count, pal_prot_flags_t prot);
int set_committed_pages_permissions(uintptr_t start_addr, size_t page_count, pal_prot_flags_t prot);
