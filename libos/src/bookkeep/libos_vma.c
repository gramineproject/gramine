/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University
 * Copyright (C) 2020 Invisible Things Lab
 * Copyright (C) 2024 Intel Corporation
 *                    Kailun Qin <kailun.qin@intel.com>
 */

#include <stddef.h> /* needed by <linux/signal.h> for size_t */

#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>

#include "api.h"
#include "assert.h"
#include "avl_tree.h"
#include "libos_checkpoint.h"
#include "libos_defs.h"
#include "libos_flags_conv.h"
#include "libos_handle.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_page_cache.h"
#include "libos_trusted_pages.h"
#include "libos_tcb.h"
#include "libos_utils.h"
#include "libos_vma.h"
#include "linux_abi/memory.h"
#include "spinlock.h"

/* The amount of total memory usage, all accesses must be protected by `vma_tree_lock`. */
static size_t g_total_memory_size = 0;
/* The peak amount of total memory usage, all accesses must use atomics, writes must also hold
 * `vma_tree_lock`. */
static size_t g_peak_total_memory_size = 0;

/* Filter flags that will be saved in `struct libos_vma`. For example there is no need for saving
 * MAP_FIXED or unsupported flags. */
static int filter_saved_flags(int flags) {
    return flags & (MAP_SHARED | MAP_SHARED_VALIDATE | MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN
                    | MAP_HUGETLB | MAP_HUGE_2MB | MAP_HUGE_1GB | MAP_STACK | MAP_NORESERVE
                    | VMA_UNMAPPED | VMA_INTERNAL | VMA_TAINTED | VMA_PAGECACHE);
}

/* TODO: split flags into internal (Gramine) and Linux; also to consider: completely remove Linux
 * flags - we only need MAP_SHARED/MAP_PRIVATE and possibly MAP_STACK/MAP_GROWSDOWN */
struct libos_vma {
    uintptr_t begin;
    uintptr_t end;
    uintptr_t valid_end; // memory accesses beyond valid_end result in SIGBUS/EFAULT
    int prot;
    int flags;
    struct libos_handle* file;
    uint64_t offset; // offset inside `file`, where `begin` starts
    bool trusted_page; // demand-filled against a trusted file's manifest page list
    uintptr_t trusted_data_end; // segment data end recorded by the ELF loader, 0 if unset
    union {
        /* If this `vma` is used, it is included in `vma_tree` using this node. */
        struct avl_tree_node tree_node;
        /* Otherwise it might be cached in per thread vma cache, or might be on a temporary list
         * of to-be-freed vmas (used by _vma_bkeep_remove). Such lists use the field below. */
        struct libos_vma* next_free;
    };
    char comment[VMA_COMMENT_LEN];
};

static void copy_comment(struct libos_vma* vma, const char* comment) {
    size_t size = MIN(sizeof(vma->comment), strlen(comment) + 1);
    memcpy(vma->comment, comment, size);
    vma->comment[sizeof(vma->comment) - 1] = '\0';
}

static void copy_vma(struct libos_vma* old_vma, struct libos_vma* new_vma) {
    new_vma->begin     = old_vma->begin;
    new_vma->end       = old_vma->end;
    new_vma->valid_end = old_vma->valid_end;
    new_vma->prot      = old_vma->prot;
    new_vma->flags     = old_vma->flags;

    new_vma->file = old_vma->file;
    if (new_vma->file) {
        if (new_vma->file->inode)
            (void)__atomic_add_fetch(&new_vma->file->inode->num_mmapped, 1, __ATOMIC_RELAXED);
        get_handle(new_vma->file);
    }
    new_vma->offset          = old_vma->offset;
    new_vma->trusted_page    = old_vma->trusted_page;
    new_vma->trusted_data_end = old_vma->trusted_data_end;
    copy_comment(new_vma, old_vma->comment);
}

static bool vma_tree_cmp(struct avl_tree_node* node_a, struct avl_tree_node* node_b) {
    struct libos_vma* a = container_of(node_a, struct libos_vma, tree_node);
    struct libos_vma* b = container_of(node_b, struct libos_vma, tree_node);

    return a->end <= b->end;
}

static bool is_addr_in_vma(uintptr_t addr, struct libos_vma* vma) {
    return vma->begin <= addr && addr < vma->end;
}

/* Returns whether `addr` is smaller or inside a vma (`node`). */
static bool cmp_addr_to_vma(void* addr, struct avl_tree_node* node) {
    struct libos_vma* vma = container_of(node, struct libos_vma, tree_node);

    return (uintptr_t)addr < vma->end;
}

/*
 * "vma_tree" holds all vmas with the assumption that no 2 overlap (though they could be adjacent).
 * Currently we do not merge similar adjacent vmas - if we ever start doing it, this code needs
 * to be revisited as there might be some optimizations that would break due to it.
 */
static struct avl_tree vma_tree = {.cmp = vma_tree_cmp};
static spinlock_t vma_tree_lock = INIT_SPINLOCK_UNLOCKED;

static void total_memory_size_add(size_t length) {
    assert(spinlock_is_locked(&vma_tree_lock));

    g_total_memory_size += length;

    /* We can read `g_peak_total_memory_size` non atomically, because writes are protected by
     * `vma_tree_lock`, which we hold. Store needs to be atomic to synchronize with readers. */
    if (g_peak_total_memory_size < g_total_memory_size) {
        __atomic_store_n(&g_peak_total_memory_size, g_total_memory_size, __ATOMIC_RELAXED);
    }
}

static void total_memory_size_sub(size_t length) {
    assert(spinlock_is_locked(&vma_tree_lock));
    assert(g_total_memory_size >= length);

    g_total_memory_size -= length;
}

static struct libos_vma* node2vma(struct avl_tree_node* node) {
    if (!node) {
        return NULL;
    }
    return container_of(node, struct libos_vma, tree_node);
}

static struct libos_vma* _get_next_vma(struct libos_vma* vma) {
    assert(spinlock_is_locked(&vma_tree_lock));
    return node2vma(avl_tree_next(&vma->tree_node));
}

static struct libos_vma* _get_prev_vma(struct libos_vma* vma) {
    assert(spinlock_is_locked(&vma_tree_lock));
    return node2vma(avl_tree_prev(&vma->tree_node));
}

static struct libos_vma* _get_last_vma(void) {
    assert(spinlock_is_locked(&vma_tree_lock));
    return node2vma(avl_tree_last(&vma_tree));
}

static struct libos_vma* _get_first_vma(void) {
    assert(spinlock_is_locked(&vma_tree_lock));
    return node2vma(avl_tree_first(&vma_tree));
}

/* Returns the vma that contains `addr`. If there is no such vma, returns the closest vma with
 * higher address. */
static struct libos_vma* _lookup_vma(uintptr_t addr) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct avl_tree_node* node = avl_tree_lower_bound_fn(&vma_tree, (void*)addr, cmp_addr_to_vma);
    if (!node) {
        return NULL;
    }
    return container_of(node, struct libos_vma, tree_node);
}

typedef bool (*traverse_visitor)(struct libos_vma* vma, void* visitor_arg);

/*
 * Walks through all VMAs which contain at least one byte from the [begin, end) range.
 *
 * `visitor` returns whether to continue iteration. It must be as simple as possible, because
 * it's called with the VMA lock held.
 *
 * Returns whether the traversed range was continuously covered by VMAs (takes into account
 * `vma->valid_end` if asked by the caller). This is useful:
 *
 *   - For emulating errors in memory management syscalls. To avoid memory faults during deep copy
 *     of user-supplied buffers in syscalls (e.g., in case of SGX OCALLs), callers must set
 *     `use_only_valid_part = true`. This deviates slightly from Linux behavior: e.g., on
 *     `write(partially-valid-vma)` Linux does not return -EFAULT but instead uses the buffer until
 *     the first invalid address. This behavior is too cumbersome to implement in Gramine + SGX,
 *     thus on `write(partially-valid-vma)` Gramine immediately returns -EFAULT.
 *
 *   - For deciding whether to return ENOMEM in madvise(MADV_DONTNEED). E.g., on
 *     `madvise(partially-valid-vma, MADV_DONTNEED)` Linux returns success (even though there is a
 *     part that is invalid). Callers must set `use_only_valid_part = false` to comply with this
 *     Linux behavior.
 */
// TODO: Probably other VMA functions could make use of this helper.
static bool _traverse_vmas_in_range(uintptr_t begin, uintptr_t end, bool use_only_valid_part,
                                    traverse_visitor visitor, void* visitor_arg) {
    assert(spinlock_is_locked(&vma_tree_lock));
    assert(begin <= end);

    if (begin == end)
        return true;

    struct libos_vma* vma = _lookup_vma(begin);
    if (!vma || end <= vma->begin)
        return false;

    struct libos_vma* prev = NULL;
    bool is_continuous = vma->begin <= begin;

    while (1) {
        if (!visitor(vma, visitor_arg))
            break;

        prev = vma;
        vma = _get_next_vma(vma);
        if (!vma || end <= vma->begin) {
            uintptr_t prev_end = use_only_valid_part ? prev->valid_end : prev->end;
            is_continuous &= end <= prev_end;
            break;
        }

        uintptr_t prev_end = use_only_valid_part ? prev->valid_end : prev->end;
        is_continuous &= prev_end == vma->begin;
    }

    return is_continuous;
}

static void split_vma(struct libos_vma* old_vma, struct libos_vma* new_vma, uintptr_t addr) {
    assert(old_vma->begin < addr && addr < old_vma->end);

    copy_vma(old_vma, new_vma);
    new_vma->begin = addr;
    if (new_vma->file) {
        new_vma->offset += new_vma->begin - old_vma->begin;
        if (new_vma->valid_end < new_vma->begin) {
            new_vma->valid_end = new_vma->begin;
        }
    }

    old_vma->end = addr;
    if (old_vma->valid_end > old_vma->end) {
        old_vma->valid_end = old_vma->end;
    }

    assert(old_vma->begin <= old_vma->valid_end && old_vma->valid_end <= old_vma->end);
    assert(new_vma->begin <= new_vma->valid_end && new_vma->valid_end <= new_vma->end);
}

/*
 * This function might need a preallocated vma in `new_vma_ptr`, because it might need to split
 * an existing vma into two parts. If the vma is provided and this function happens to use it,
 * `*new_vma_ptr` will be set to NULL.
 * It returns a list of vmas that need to be freed in `vmas_to_free`.
 * Range [begin, end) can consist of multiple vmas even with holes in between, but they all must be
 * either internal or non-internal.
 */
static int _vma_bkeep_remove(uintptr_t begin, uintptr_t end, bool is_internal,
                             struct libos_vma** new_vma_ptr, struct libos_vma** vmas_to_free) {
    assert(spinlock_is_locked(&vma_tree_lock));
    assert(!new_vma_ptr || *new_vma_ptr);
    assert(IS_ALLOC_ALIGNED_PTR(begin) && IS_ALLOC_ALIGNED_PTR(end));

    struct libos_vma* vma = _lookup_vma(begin);
    if (!vma) {
        return 0;
    }

    struct libos_vma* first_vma = vma;

    while (vma && vma->begin < end) {
        if (!!(vma->flags & VMA_INTERNAL) != is_internal) {
            if (is_internal) {
                log_warning("LibOS tried to free a user vma!");
            } else {
                log_warning("user app tried to free an internal vma!");
            }
            return -EACCES;
        }

        vma = _get_next_vma(vma);
    }

    vma = first_vma;

    if (vma->begin < begin) {
        if (end < vma->end) {
            if (!new_vma_ptr) {
                log_warning("need an additional vma to free this range!");
                return -ENOMEM;
            }
            struct libos_vma* new_vma = *new_vma_ptr;
            *new_vma_ptr = NULL;

            split_vma(vma, new_vma, end);
            vma->end = begin;
            if (vma->valid_end > vma->end) {
                vma->valid_end = vma->end;
            }

            avl_tree_insert(&vma_tree, &new_vma->tree_node);
            total_memory_size_sub(end - begin);

            return 0;
        }

        total_memory_size_sub(vma->end - begin);
        vma->end = begin;
        if (vma->valid_end > vma->end) {
            vma->valid_end = vma->end;
        }

        vma = _get_next_vma(vma);
        if (!vma) {
            return 0;
        }
    }

    while (vma->end <= end) {
        /* We need to search for the next node before deletion. */
        struct libos_vma* next = _get_next_vma(vma);

        avl_tree_delete(&vma_tree, &vma->tree_node);
        total_memory_size_sub(vma->end - vma->begin);

        vma->next_free = NULL;
        *vmas_to_free = vma;
        vmas_to_free = &vma->next_free;

        if (!next) {
            return 0;
        }
        vma = next;
    }

    if (vma->begin < end) {
        if (vma->file) {
            vma->offset += end - vma->begin;
        }
        total_memory_size_sub(end - vma->begin);
        vma->begin = end;
        if (vma->valid_end < vma->begin) {
            vma->valid_end = vma->begin;
        }
    }

    return 0;
}

static void free_vmas_freelist(struct libos_vma* vma);

/* This function uses at most 1 vma (in `bkeep_mmap_any`). `alloc_vma` depends on this behavior. */
static void* _vma_malloc(size_t size) {
    void* addr = NULL;
    size = ALLOC_ALIGN_UP(size);

    if (bkeep_mmap_any(size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | VMA_INTERNAL,
                       NULL, 0, "vma", &addr) < 0) {
        return NULL;
    }

    int ret = PalVirtualMemoryAlloc(addr, size, PAL_PROT_WRITE | PAL_PROT_READ);
    if (ret < 0) {
        struct libos_vma* vmas_to_free = NULL;

        spinlock_lock(&vma_tree_lock);
        /* Since we are freeing a range we just created, additional vma is not needed. */
        ret = _vma_bkeep_remove((uintptr_t)addr, (uintptr_t)addr + size, /*is_internal=*/true, NULL,
                                &vmas_to_free);
        spinlock_unlock(&vma_tree_lock);
        if (ret < 0) {
            log_error("Removing a vma we just created failed: %s", unix_strerror(ret));
            BUG();
        }

        free_vmas_freelist(vmas_to_free);
        return NULL;
    }

    return addr;
}

/* We never free `vma_mgr`. */
static void _vma_free(void* ptr, size_t size) {
    __UNUSED(ptr);
    __UNUSED(size);
    BUG();
}

#undef system_malloc
#undef system_free
#define system_malloc _vma_malloc
#define system_free   _vma_free
#define OBJ_TYPE      struct libos_vma
#include "memmgr.h"

static struct libos_lock vma_mgr_lock;
static MEM_MGR vma_mgr = NULL;

/*
 * We use a following per-thread caching mechanism of VMAs:
 * Each thread has a singly linked list of free VMAs, with maximal length of 3.
 * Allocation first checks if there is a cached VMA, deallocation adds it to cache, unless it is
 * full (3 entries already present).
 * Note that 3 is configurable number as long as it is a power of 2 minus 1 and `struct libos_vma`
 * alignment is not less that it. This is needed for storing the list length in lower bits of
 * the pointer (small optimization not to add more fields to TCB - can be removed if the max list
 * size needs to be increased or any supported architecture does not allow for it).
 */
#ifndef __x86_64__
/* If this optimization will work on the architecture you port Gramine to, add it to the check
 * above. */
#error "This optimization requires specific representation of pointers."
#endif

#define VMA_CACHE_SIZE 3ull
static_assert((VMA_CACHE_SIZE & (VMA_CACHE_SIZE + 1)) == 0,
              "VMA_CACHE_SIZE must be a power of 2 minus 1!");

static struct libos_vma* cache2ptr(void* vma) {
    static_assert(
        alignof(struct libos_vma) >= VMA_CACHE_SIZE + 1,
        "We need some lower bits of pointers to `struct libos_vma` for this optimization!");
    return (struct libos_vma*)((uintptr_t)vma & ~VMA_CACHE_SIZE);
}

static void* create_cache_ptr(struct libos_vma* vma, size_t size) {
    assert(size <= VMA_CACHE_SIZE);
    return (void*)((uintptr_t)vma | size);
}

static size_t cache2size(void* vma) {
    return (size_t)((uintptr_t)vma & VMA_CACHE_SIZE);
}

static struct libos_vma* get_from_thread_vma_cache(void) {
    struct libos_vma* vma = cache2ptr(LIBOS_TCB_GET(vma_cache));
    if (!vma) {
        return NULL;
    }
    LIBOS_TCB_SET(vma_cache, vma->next_free);
    return vma;
}

static bool add_to_thread_vma_cache(struct libos_vma* vma) {
    assert(cache2size(vma) == 0);
    void* ptr = LIBOS_TCB_GET(vma_cache);
    size_t size = cache2size(ptr);

    if (size >= VMA_CACHE_SIZE) {
        return false;
    }

    vma->next_free = ptr;
    LIBOS_TCB_SET(vma_cache, create_cache_ptr(vma, size + 1));
    return true;
}

static void remove_from_thread_vma_cache(struct libos_vma* to_remove) {
    assert(to_remove);

    struct libos_vma* first_vma = cache2ptr(LIBOS_TCB_GET(vma_cache));

    if (first_vma == to_remove) {
        LIBOS_TCB_SET(vma_cache, first_vma->next_free);
        return;
    }

    struct libos_vma* vma = first_vma;
    bool found = false;
    while (vma) {
        struct libos_vma* next = cache2ptr(vma->next_free);
        if (next == to_remove) {
            found = true;
            break;
        }
        vma = next;
    }
    if (!found) {
        return;
    }

    LIBOS_TCB_SET(vma_cache, create_cache_ptr(first_vma, cache2size(first_vma) - 1));
    vma = first_vma;
    while (vma) {
        struct libos_vma* next = cache2ptr(vma->next_free);
        if (next == to_remove) {
            vma->next_free = next->next_free;
            return;
        }
        vma->next_free = create_cache_ptr(next, cache2size(vma->next_free) - 1);
        vma = next;
    }
}

static struct libos_vma* alloc_vma(void) {
    struct libos_vma* vma = get_from_thread_vma_cache();
    if (vma) {
        goto out;
    }

    lock(&vma_mgr_lock);
    vma = get_mem_obj_from_mgr(vma_mgr);
    if (!vma) {
        /* `enlarge_mem_mgr` below will call _vma_malloc, which uses at most 1 vma - so we
         * temporarily provide it. */
        struct libos_vma tmp_vma = {0};
        /* vma cache is empty, as we checked it before. */
        if (!add_to_thread_vma_cache(&tmp_vma)) {
            log_error("Failed to add tmp vma to cache!");
            BUG();
        }
        if (!enlarge_mem_mgr(vma_mgr, size_align_up(DEFAULT_VMA_COUNT))) {
            remove_from_thread_vma_cache(&tmp_vma);
            goto out_unlock;
        }

        struct libos_vma* vma_migrate = get_mem_obj_from_mgr(vma_mgr);
        if (!vma_migrate) {
            log_error("Failed to allocate a vma right after enlarge_mem_mgr!");
            BUG();
        }

        spinlock_lock(&vma_tree_lock);
        /* Currently `tmp_vma` is always used (added to `vma_tree`), but this assumption could
         * easily be changed (e.g. if we implement VMAs merging).*/
        struct avl_tree_node* node = &tmp_vma.tree_node;
        if (node->parent || vma_tree.root == node) {
            /* `tmp_vma` is in `vma_tree`, we need to migrate it. */
            copy_vma(&tmp_vma, vma_migrate);
            avl_tree_swap_node(&vma_tree, node, &vma_migrate->tree_node);
            vma_migrate = NULL;
        }
        spinlock_unlock(&vma_tree_lock);

        if (vma_migrate) {
            free_mem_obj_to_mgr(vma_mgr, vma_migrate);
        }
        remove_from_thread_vma_cache(&tmp_vma);

        vma = get_mem_obj_from_mgr(vma_mgr);
    }

out_unlock:
    unlock(&vma_mgr_lock);
out:
    if (vma) {
        memset(vma, 0, sizeof(*vma));
    }
    return vma;
}

static void free_vma(struct libos_vma* vma) {
    if (vma->file) {
        if (vma->file->inode) {
            uint64_t old_num_mmapped = __atomic_fetch_sub(&vma->file->inode->num_mmapped, 1,
                                                          __ATOMIC_RELAXED);
            assert(old_num_mmapped > 0);
            (void)old_num_mmapped;
        }
        put_handle(vma->file);
    }

    if (add_to_thread_vma_cache(vma)) {
        return;
    }

    lock(&vma_mgr_lock);
    free_mem_obj_to_mgr(vma_mgr, vma);
    unlock(&vma_mgr_lock);
}

static void free_vmas_freelist(struct libos_vma* vma) {
    while (vma) {
        struct libos_vma* next = vma->next_free;
        free_vma(vma);
        vma = next;
    }
}

static int _bkeep_initial_vma(struct libos_vma* new_vma) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct libos_vma* tmp_vma = _lookup_vma(new_vma->begin);
    if (tmp_vma && tmp_vma->begin < new_vma->end) {
        return -EEXIST;
    } else {
        avl_tree_insert(&vma_tree, &new_vma->tree_node);
        total_memory_size_add(new_vma->end - new_vma->begin);

        return 0;
    }
}

static int pal_mem_bkeep_alloc(size_t size, uintptr_t* out_addr);
static int pal_mem_bkeep_free(uintptr_t addr, size_t size);
static int pal_mem_bkeep_get_vma_info(uintptr_t addr, pal_prot_flags_t* out_prot_flags);
static int pal_mem_bkeep_fill_lazy_page(uintptr_t addr, uintptr_t fill_addr,
                                        bool page_was_present);

#define ASLR_BITS 12
/* This variable is written to only once, during initialization, so it does not need to
 * be atomic. */
static void* g_aslr_addr_top = NULL;

int init_vma(void) {
    PalSetMemoryBookkeepingUpcalls(pal_mem_bkeep_alloc, pal_mem_bkeep_free,
                                   pal_mem_bkeep_get_vma_info);
    PalSetLazyPageFillUpcall(pal_mem_bkeep_fill_lazy_page);

    size_t initial_ranges_count = 0;
    for (size_t i = 0; i < g_pal_public_state->initial_mem_ranges_len; i++) {
        if (!g_pal_public_state->initial_mem_ranges[i].is_free) {
            initial_ranges_count++;
        }
    }

    struct libos_vma init_vmas[1 + initial_ranges_count];

    init_vmas[0].begin = 0; // vma for creation of memory manager

    size_t idx = 0;
    for (size_t i = 0; i < g_pal_public_state->initial_mem_ranges_len; i++) {
        if (g_pal_public_state->initial_mem_ranges[i].is_free) {
            continue;
        }

        init_vmas[1 + idx].begin     = g_pal_public_state->initial_mem_ranges[i].start;
        init_vmas[1 + idx].end       = g_pal_public_state->initial_mem_ranges[i].end;
        init_vmas[1 + idx].valid_end = g_pal_public_state->initial_mem_ranges[i].end;

        init_vmas[1 + idx].prot   = PAL_PROT_TO_LINUX(g_pal_public_state->initial_mem_ranges[i].prot);
        init_vmas[1 + idx].flags  = MAP_PRIVATE | MAP_ANONYMOUS | VMA_INTERNAL;
        init_vmas[1 + idx].file   = NULL;
        init_vmas[1 + idx].offset = 0;
        copy_comment(&init_vmas[1 + idx], g_pal_public_state->initial_mem_ranges[i].comment);

        assert(IS_ALLOC_ALIGNED(init_vmas[1 + idx].begin)
               && IS_ALLOC_ALIGNED(init_vmas[1 + idx].end));
        idx++;
    }
    assert(1 + idx == ARRAY_SIZE(init_vmas));

    spinlock_lock(&vma_tree_lock);
    int ret = 0;
    /* First of init_vmas is reserved for later usage. */
    for (size_t i = 1; i < ARRAY_SIZE(init_vmas); i++) {
        assert(init_vmas[i].begin <= init_vmas[i].end);
        /* Skip empty areas. */
        if (init_vmas[i].begin == init_vmas[i].end) {
            log_debug("Skipping bookkeeping of empty region at 0x%lx (comment: \"%s\")",
                      init_vmas[i].begin, init_vmas[i].comment);
            continue;
        }
        if (!IS_ALLOC_ALIGNED(init_vmas[i].begin) || !IS_ALLOC_ALIGNED(init_vmas[i].end)) {
            log_error("Unaligned VMA region: 0x%lx-0x%lx (%s)", init_vmas[i].begin,
                      init_vmas[i].end, init_vmas[i].comment);
            ret = -EINVAL;
            break;
        }
        ret = _bkeep_initial_vma(&init_vmas[i]);
        if (ret < 0) {
            log_error("Failed to bookkeep initial VMA region 0x%lx-0x%lx (%s)",
                      init_vmas[i].begin, init_vmas[i].end, init_vmas[i].comment);
            break;
        }
        log_debug("Initial VMA region 0x%lx-0x%lx (%s) bookkeeped", init_vmas[i].begin,
                  init_vmas[i].end, init_vmas[i].comment);
    }
    spinlock_unlock(&vma_tree_lock);
    /* From now on if we return with an error we might leave a structure local to this function in
     * vma_tree. We do not bother with removing them - this is initialization of VMA subsystem, if
     * it fails the whole application startup fails and we should never call any of functions in
     * this file. */
    if (ret < 0) {
        return ret;
    }

    g_aslr_addr_top = g_pal_public_state->memory_address_end;

    if (!g_pal_public_state->disable_aslr) {
        /* Inspired by: https://elixir.bootlin.com/linux/v5.6.3/source/arch/x86/mm/mmap.c#L80 */
        size_t gap_max_size = (g_pal_public_state->memory_address_end
                               - g_pal_public_state->memory_address_start) / 6 * 5;
        /* We do address space randomization only if we have at least ASLR_BITS to randomize. */
        if (gap_max_size / ALLOC_ALIGNMENT >= (1ul << ASLR_BITS)) {
            size_t gap = 0;

            int ret = PalRandomBitsRead(&gap, sizeof(gap));
            if (ret < 0) {
                return pal_to_unix_errno(ret);
            }

            /* Resulting distribution is not ideal, but it should not be an issue here. */
            gap = ALLOC_ALIGN_DOWN(gap % gap_max_size);
            g_aslr_addr_top = (char*)g_aslr_addr_top - gap;

            log_debug("ASLR top address adjusted to %p", g_aslr_addr_top);
        } else {
            log_warning("Not enough space to make meaningful address space randomization.");
        }
    }

    /* We need 1 vma to create the memmgr. */
    if (!add_to_thread_vma_cache(&init_vmas[0])) {
        log_error("Failed to add tmp vma to cache!");
        BUG();
    }
    vma_mgr = create_mem_mgr(DEFAULT_VMA_COUNT);
    if (!vma_mgr) {
        log_error("Failed to create VMA memory manager!");
        return -ENOMEM;
    }

    if (!create_lock(&vma_mgr_lock)) {
        return -ENOMEM;
    }

    /* Now we need to migrate temporary initial vmas. */
    struct libos_vma* vmas_to_migrate_to[ARRAY_SIZE(init_vmas)];
    for (size_t i = 0; i < ARRAY_SIZE(vmas_to_migrate_to); i++) {
        vmas_to_migrate_to[i] = alloc_vma();
        if (!vmas_to_migrate_to[i]) {
            return -ENOMEM;
        }
    }

    spinlock_lock(&vma_tree_lock);
    for (size_t i = 0; i < ARRAY_SIZE(init_vmas); i++) {
        /* Skip empty areas. */
        if (init_vmas[i].begin == init_vmas[i].end) {
            continue;
        }
        copy_vma(&init_vmas[i], vmas_to_migrate_to[i]);
        avl_tree_swap_node(&vma_tree, &init_vmas[i].tree_node, &vmas_to_migrate_to[i]->tree_node);
        vmas_to_migrate_to[i] = NULL;
    }
    spinlock_unlock(&vma_tree_lock);

    for (size_t i = 0; i < ARRAY_SIZE(vmas_to_migrate_to); i++) {
        if (vmas_to_migrate_to[i]) {
            free_vma(vmas_to_migrate_to[i]);
        }
    }

    return 0;
}

static void _add_unmapped_vma(uintptr_t begin, uintptr_t end, struct libos_vma* vma) {
    assert(spinlock_is_locked(&vma_tree_lock));

    vma->begin     = begin;
    vma->end       = end;
    vma->valid_end = end;

    vma->prot   = PROT_NONE;
    vma->flags  = VMA_INTERNAL | VMA_UNMAPPED;
    vma->file   = NULL;
    vma->offset = 0;
    copy_comment(vma, "");

    avl_tree_insert(&vma_tree, &vma->tree_node);
    total_memory_size_add(vma->end - vma->begin);
}

// TODO change so that vma1 is provided by caller
int bkeep_munmap(void* addr, size_t length, bool is_internal, void** tmp_vma_ptr) {
    assert(tmp_vma_ptr);

    if (!length || !IS_ALLOC_ALIGNED(length) || !IS_ALLOC_ALIGNED_PTR(addr)) {
        return -EINVAL;
    }

    struct libos_vma* vma1 = alloc_vma();
    if (!vma1) {
        return -ENOMEM;
    }
    /* Unmapping may succeed even without this vma, so if this allocation fails we move on. */
    struct libos_vma* vma2 = alloc_vma();

    struct libos_vma* vmas_to_free = NULL;

    spinlock_lock(&vma_tree_lock);
    int ret = _vma_bkeep_remove((uintptr_t)addr, (uintptr_t)addr + length, is_internal,
                                vma2 ? &vma2 : NULL, &vmas_to_free);
    if (ret >= 0) {
        _add_unmapped_vma((uintptr_t)addr, (uintptr_t)addr + length, vma1);
        *tmp_vma_ptr = (void*)vma1;
        vma1 = NULL;
    }
    spinlock_unlock(&vma_tree_lock);

    free_vmas_freelist(vmas_to_free);
    if (vma1) {
        free_vma(vma1);
    }
    if (vma2) {
        free_vma(vma2);
    }

    /*
     * TODO: We call `remove_r_debug()` on the assumption that `addr` might be the beginning of a
     * loaded ELF object. However, `remove_r_debug()` assumes that `addr` is the load base, while
     * the first mapping of an ELF object might begin later than its load base.
     */
    remove_r_debug(addr);
    return ret;
}

void bkeep_remove_tmp_vma(void* _vma) {
    struct libos_vma* vma = (struct libos_vma*)_vma;

    assert(vma->flags == (VMA_INTERNAL | VMA_UNMAPPED));

    spinlock_lock(&vma_tree_lock);
    avl_tree_delete(&vma_tree, &vma->tree_node);
    total_memory_size_sub(vma->end - vma->begin);
    spinlock_unlock(&vma_tree_lock);

    free_vma(vma);
}

void bkeep_convert_tmp_vma_to_user(void* _vma) {
    struct libos_vma* vma = (struct libos_vma*)_vma;

    spinlock_lock(&vma_tree_lock);
    assert(vma->flags == (VMA_INTERNAL | VMA_UNMAPPED));
    vma->flags &= ~VMA_INTERNAL;
    spinlock_unlock(&vma_tree_lock);
}

static bool is_file_prot_matching(struct libos_handle* file_hdl, int prot) {
    return !(prot & PROT_WRITE) || (file_hdl->flags & O_RDWR);
}

int bkeep_mmap_fixed(void* addr, size_t length, int prot, int flags, struct libos_handle* file,
                     uint64_t offset, const char* comment) {
    assert(flags & (MAP_FIXED | MAP_FIXED_NOREPLACE));

    if (!length || !IS_ALLOC_ALIGNED(length) || !IS_ALLOC_ALIGNED_PTR(addr)) {
        return -EINVAL;
    }

    struct libos_vma* new_vma = alloc_vma();
    if (!new_vma) {
        return -ENOMEM;
    }
    /* Unmapping may succeed even without this vma, so if this allocation fails we move on. */
    struct libos_vma* vma1 = alloc_vma();

    new_vma->begin = (uintptr_t)addr;
    new_vma->end   = new_vma->begin + length;

    /* valid_end is potentially incorrect now (if there is a file-backed mapping with a part that
     * exceeds the file); it should be updated in the mmap syscall (for file-backed mappings) */
    new_vma->valid_end = new_vma->begin + length;

    new_vma->prot  = prot;
    new_vma->flags = filter_saved_flags(flags) | ((file && (prot & PROT_WRITE)) ? VMA_TAINTED : 0);
    new_vma->file  = file;
    if (new_vma->file) {
        get_handle(new_vma->file);
        if (new_vma->file->inode)
            (void)__atomic_add_fetch(&new_vma->file->inode->num_mmapped, 1, __ATOMIC_RELAXED);
    }
    new_vma->offset = file ? offset : 0;
    copy_comment(new_vma, comment ?: "");

    struct libos_vma* vmas_to_free = NULL;

    spinlock_lock(&vma_tree_lock);
    int ret = 0;
    if (flags & MAP_FIXED_NOREPLACE) {
        struct libos_vma* tmp_vma = _lookup_vma(new_vma->begin);
        if (tmp_vma && tmp_vma->begin < new_vma->end) {
            ret = -EEXIST;
        }
    } else {
        ret = _vma_bkeep_remove(new_vma->begin, new_vma->end, !!(flags & VMA_INTERNAL),
                                vma1 ? &vma1 : NULL, &vmas_to_free);
    }
    if (ret >= 0) {
        avl_tree_insert(&vma_tree, &new_vma->tree_node);
        total_memory_size_add(new_vma->end - new_vma->begin);
    }
    spinlock_unlock(&vma_tree_lock);

    free_vmas_freelist(vmas_to_free);
    if (vma1) {
        free_vma(vma1);
    }

    if (ret < 0) {
        free_vma(new_vma);
    }
    return ret;
}

static void vma_update_prot(struct libos_vma* vma, int prot) {
    vma->prot = prot & (PROT_NONE | PROT_READ | PROT_WRITE | PROT_EXEC);
    if (vma->file && (prot & PROT_WRITE)) {
        vma->flags |= VMA_TAINTED;
    }
}

static int _vma_bkeep_change(uintptr_t begin, uintptr_t end, int prot, bool is_internal,
                             struct libos_vma** new_vma_ptr1, struct libos_vma** new_vma_ptr2) {
    assert(spinlock_is_locked(&vma_tree_lock));
    assert(IS_ALLOC_ALIGNED_PTR(begin) && IS_ALLOC_ALIGNED_PTR(end));
    assert(begin < end);

    struct libos_vma* vma = _lookup_vma(begin);
    if (!vma) {
        return -ENOMEM;
    }

    struct libos_vma* prev = NULL;
    struct libos_vma* first_vma = vma;

    if (begin < vma->begin) {
        return -ENOMEM;
    }

    bool is_continuous = true;

    while (1) {
        if (!!(vma->flags & VMA_INTERNAL) != is_internal) {
            return -EACCES;
        }
        if (prot & PROT_GROWSDOWN) {
            if (!(vma->flags & MAP_GROWSDOWN)) {
                return -EINVAL;
            }
        }
        if (vma->file && (vma->flags & MAP_SHARED)) {
            if (!is_file_prot_matching(vma->file, prot)) {
                return -EACCES;
            }
        }

        if (end <= vma->end) {
            break;
        }

        prev = vma;

        vma = _get_next_vma(vma);
        if (!vma) {
            is_continuous = false;
            break;
        }

        is_continuous &= prev->end == vma->begin;
    }

    if (!is_continuous) {
        /* When Linux fails with such an error, it still changes permissions of the first
         * continuous fragment, but we just return an error. */
        return -ENOMEM;
    }

    vma = first_vma;

    /* For PROT_GROWSDOWN we just pretend that `vma->begin == begin`. */
    if (vma->begin < begin && !(prot & PROT_GROWSDOWN)) {
        struct libos_vma* new_vma1 = *new_vma_ptr1;
        *new_vma_ptr1 = NULL;

        split_vma(vma, new_vma1, begin);
        vma_update_prot(new_vma1, prot);

        struct libos_vma* next = _get_next_vma(vma);

        avl_tree_insert(&vma_tree, &new_vma1->tree_node);

        if (end < new_vma1->end) {
            struct libos_vma* new_vma2 = *new_vma_ptr2;
            *new_vma_ptr2 = NULL;

            split_vma(new_vma1, new_vma2, end);
            vma_update_prot(new_vma2, vma->prot);

            avl_tree_insert(&vma_tree, &new_vma2->tree_node);

            return 0;
        }

        /* Error checking at the begining ensures we always have the next node. */
        assert(next);
        vma = next;
    }

    while (vma->end <= end) {
        vma_update_prot(vma, prot);

#ifdef DEBUG
        struct libos_vma* prev = vma;
#endif
        vma = _get_next_vma(vma);
        if (!vma) {
            /* We've reached the very last vma. */
            assert(prev->end == end);
            return 0;
        }
    }

    if (end <= vma->begin) {
        return 0;
    }

    struct libos_vma* new_vma2 = *new_vma_ptr2;
    *new_vma_ptr2 = NULL;

    split_vma(vma, new_vma2, end);
    vma_update_prot(vma, prot);

    avl_tree_insert(&vma_tree, &new_vma2->tree_node);

    return 0;
}

int bkeep_mprotect(void* addr, size_t length, int prot, bool is_internal) {
    if (!length || !IS_ALLOC_ALIGNED(length) || !IS_ALLOC_ALIGNED_PTR(addr)) {
        return -EINVAL;
    }

    struct libos_vma* vma1 = alloc_vma();
    if (!vma1) {
        return -ENOMEM;
    }
    struct libos_vma* vma2 = alloc_vma();
    if (!vma2) {
        free_vma(vma1);
        return -ENOMEM;
    }

    spinlock_lock(&vma_tree_lock);
    int ret = _vma_bkeep_change((uintptr_t)addr, (uintptr_t)addr + length, prot, is_internal, &vma1,
                                &vma2);
    spinlock_unlock(&vma_tree_lock);

    if (vma1) {
        free_vma(vma1);
    }
    if (vma2) {
        free_vma(vma2);
    }

    return ret;
}

/* TODO consider:
 * maybe it's worth to keep another tree, complementary to `vma_tree`, that would hold free areas.
 * It would give O(logn) unmapped lookup, which now is O(n) in the worst case, but it would also
 * double the memory usage of this subsystem and add some complexity.
 * Another idea is to merge adjacent vmas, that are not backed by any file and have the same prot
 * and flags (the question is whether that happens often). */
/* This function allocates at most 1 vma. If in the future it uses more, `_vma_malloc` should be
 * updated as well. */
int bkeep_mmap_any_in_range(void* _bottom_addr, void* _top_addr, size_t length, int prot, int flags,
                            struct libos_handle* file, uint64_t offset, const char* comment,
                            void** ret_val_ptr) {
    assert(_bottom_addr < _top_addr);
    assert((g_pal_public_state->memory_address_start <= _bottom_addr
               && _top_addr <= g_pal_public_state->memory_address_end)
           || (g_pal_public_state->shared_address_start <= _bottom_addr
               && _top_addr <= g_pal_public_state->shared_address_end));

    if (!length || !IS_ALLOC_ALIGNED(length)) {
        return -EINVAL;
    }
    if (!IS_ALLOC_ALIGNED_PTR(_bottom_addr) || !IS_ALLOC_ALIGNED_PTR(_top_addr)) {
        return -EINVAL;
    }

    uintptr_t top_addr    = (uintptr_t)_top_addr;
    uintptr_t bottom_addr = (uintptr_t)_bottom_addr;
    int ret = 0;
    uintptr_t ret_val = 0;

    if (!g_received_user_memory && flags & VMA_INTERNAL) {
        /* Early LibOS init code must allocate memory only in
         * `[early_libos_mem_range_start; early_libos_mem_range_end)` range, not to overlap memory
         * that will be restored during checkpointing. */
        if (top_addr <= g_pal_public_state->early_libos_mem_range_start
                || g_pal_public_state->early_libos_mem_range_end <= bottom_addr) {
            /* Ranges do not overlap. */
            return -ENOMEM;
        }
        bottom_addr = MAX(bottom_addr, g_pal_public_state->early_libos_mem_range_start);
        top_addr = MIN(top_addr, g_pal_public_state->early_libos_mem_range_end);
        assert(bottom_addr < top_addr);
    }

#ifdef MAP_32BIT /* x86_64-specific */
    if (flags & MAP_32BIT) {
        /* Only consider first 2 gigabytes. */
        top_addr = MIN(top_addr, 1ul << 31);
        if (bottom_addr >= top_addr) {
            return -ENOMEM;
        }
    }
#endif

    struct libos_vma* new_vma = alloc_vma();
    if (!new_vma) {
        return -ENOMEM;
    }
    new_vma->prot  = prot;
    new_vma->flags = filter_saved_flags(flags) | ((file && (prot & PROT_WRITE)) ? VMA_TAINTED : 0);
    new_vma->file  = file;
    if (new_vma->file) {
        get_handle(new_vma->file);
        if (new_vma->file->inode)
            (void)__atomic_add_fetch(&new_vma->file->inode->num_mmapped, 1, __ATOMIC_RELAXED);
    }
    new_vma->offset = file ? offset : 0;
    copy_comment(new_vma, comment ?: "");

    spinlock_lock(&vma_tree_lock);

    struct libos_vma* vma = _lookup_vma(top_addr);
    uintptr_t max_addr;
    if (!vma) {
        vma = _get_last_vma();
        max_addr = top_addr;
    } else {
        max_addr = MIN(top_addr, vma->begin);
        vma = _get_prev_vma(vma);
    }
    assert(!vma || vma->end <= max_addr);

    while (vma && bottom_addr <= vma->end) {
        assert(vma->end <= max_addr);
        if (max_addr - vma->end >= length) {
            goto out_found;
        }

        max_addr = vma->begin;
        vma = _get_prev_vma(vma);
    }

    if (!(bottom_addr <= max_addr && max_addr - bottom_addr >= length)) {
        ret = -ENOMEM;
        goto out;
    }

out_found:
    new_vma->end   = max_addr;
    new_vma->begin = new_vma->end - length;

    /* valid_end is potentially incorrect now (if there is a file-backed mapping with a part that
     * exceeds the file); it should be updated in the mmap syscall (for file-backed mappings) */
    new_vma->valid_end = max_addr;

    avl_tree_insert(&vma_tree, &new_vma->tree_node);
    total_memory_size_add(new_vma->end - new_vma->begin);

    ret_val = new_vma->begin;
    new_vma = NULL;

out:
    spinlock_unlock(&vma_tree_lock);
    if (new_vma) {
        free_vma(new_vma);
    }
    if (ret >= 0) {
        *ret_val_ptr = (void*)ret_val;
    }
    return ret;
}

int bkeep_mmap_any(size_t length, int prot, int flags, struct libos_handle* file, uint64_t offset,
                   const char* comment, void** ret_val_ptr) {
    return bkeep_mmap_any_in_range(g_pal_public_state->memory_address_start,
                                   g_pal_public_state->memory_address_end,
                                   length, prot, flags, file, offset, comment, ret_val_ptr);
}

int bkeep_mmap_any_aslr(size_t length, int prot, int flags, struct libos_handle* file,
                        uint64_t offset, const char* comment, void** ret_val_ptr) {
    int ret;
    ret = bkeep_mmap_any_in_range(g_pal_public_state->memory_address_start, g_aslr_addr_top, length,
                                  prot, flags, file, offset, comment, ret_val_ptr);
    if (ret >= 0) {
        return ret;
    }

    return bkeep_mmap_any(length, prot, flags, file, offset, comment, ret_val_ptr);
}

int bkeep_vma_update_valid_length(void* begin_addr, size_t valid_length) {
    int ret;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)begin_addr);
    if (!vma || !is_addr_in_vma((uintptr_t)begin_addr, vma)) {
        ret = -ENOENT;
        goto out;
    }

    if (vma->begin != (uintptr_t)begin_addr || valid_length > vma->end - vma->begin) {
        ret = -EINVAL;
        goto out;
    }

    vma->valid_end = vma->begin + valid_length;
    ret = 0;
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

int bkeep_vma_mark_pagecache(void* begin_addr) {
    int ret;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)begin_addr);
    if (!vma || vma->begin != (uintptr_t)begin_addr) {
        ret = -ENOENT;
        goto out;
    }

    vma->flags |= VMA_PAGECACHE;
    ret = 0;
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

int bkeep_vma_mark_trustedpage(void* begin_addr) {
    int ret;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)begin_addr);
    if (!vma || vma->begin != (uintptr_t)begin_addr) {
        ret = -ENOENT;
        goto out;
    }

    vma->trusted_page = true;
    ret = 0;
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

int bkeep_vma_set_trusted_data_end(void* begin_addr, uintptr_t data_end) {
    int ret;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)begin_addr);
    if (!vma || vma->begin != (uintptr_t)begin_addr || !vma->trusted_page) {
        ret = -ENOENT;
        goto out;
    }

    vma->trusted_data_end = data_end;
    ret = 0;
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

static int pal_mem_bkeep_alloc(size_t size, uintptr_t* out_addr) {
    void* addr;
    int ret = bkeep_mmap_any(size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | VMA_INTERNAL, /*file=*/NULL,
                             /*offset=*/0, "pal internal memory", &addr);
    if (ret < 0) {
        return ret;
    }
    *out_addr = (uintptr_t)addr;
    return 0;
}

static int pal_mem_bkeep_free(uintptr_t addr, size_t size) {
    void* tmp_vma;
    int ret = bkeep_munmap((void*)addr, size, /*is_internal=*/true, &tmp_vma);
    if (ret < 0) {
        return ret;
    }
    /* Remove the temporary VMA immediately - PAL already freed the memory. */
    bkeep_remove_tmp_vma(tmp_vma);
    return 0;
}

static int pal_mem_bkeep_get_vma_info(uintptr_t addr, pal_prot_flags_t* out_prot_flags) {
    struct libos_vma_info vma_info;
    int ret = lookup_vma((void*)addr, &vma_info);
    if (ret < 0)
        return ret;

    if (addr >= (uintptr_t)vma_info.addr + vma_info.valid_length) {
        ret = -EACCES;
        goto out;
    }

    *out_prot_flags = LINUX_PROT_TO_PAL(vma_info.prot, vma_info.flags);
    if (vma_info.flags & VMA_PAGECACHE) {
        /* Page-cache-managed mapping: the PAL must invoke the fill upcall so the
         * page gets the backing file's contents before it is published. */
        *out_prot_flags |= PAL_PROT_FILL_ON_FAULT;
    }
    if (vma_info.trusted_page) {
        /* Trusted-page mapping: same fill handshake, against the file's manifest
         * page list. */
        *out_prot_flags |= PAL_PROT_FILL_ON_FAULT;
    }

    ret = 0;
out:
    if (vma_info.file) {
        put_handle(vma_info.file);
    }

    return ret;
}

static int pal_mem_bkeep_fill_lazy_page(uintptr_t addr, uintptr_t fill_addr,
                                        bool page_was_present) {
    struct libos_vma_info vma_info = {0};
    int ret = lookup_vma((void*)addr, &vma_info);
    if (ret < 0)
        return ret;

    if (vma_info.file && vma_info.trusted_page) {
        ret = trusted_page_fill_page(vma_info.file, &vma_info,
                                     (uintptr_t)ALLOC_ALIGN_DOWN_PTR(addr), fill_addr,
                                     page_was_present);
        goto out;
    }

    if (!vma_info.file || !(vma_info.flags & VMA_PAGECACHE)) {
        /* Not a cache-managed page; the PAL calls us only for VMAs reported with
         * PAL_PROT_FILL_ON_FAULT, so this is not expected, but there is nothing to
         * fill in that case. */
        ret = 0;
        goto out;
    }

    ret = page_cache_fill_page(vma_info.file, &vma_info, (uintptr_t)ALLOC_ALIGN_DOWN_PTR(addr),
                               fill_addr, page_was_present);
out:
    if (vma_info.file) {
        put_handle(vma_info.file);
    }
    return ret;
}

static void dump_vma(struct libos_vma_info* vma_info, struct libos_vma* vma) {
    vma_info->addr         = (void*)vma->begin;
    vma_info->length       = vma->end - vma->begin;
    vma_info->valid_length = vma->valid_end - vma->begin;
    vma_info->prot         = vma->prot;
    vma_info->flags        = vma->flags;
    vma_info->file_offset  = vma->offset;
    vma_info->file         = vma->file;
    vma_info->trusted_page = vma->trusted_page;
    vma_info->trusted_data_end = vma->trusted_data_end;
    if (vma_info->file) {
        get_handle(vma_info->file);
    }
    static_assert(sizeof(vma_info->comment) == sizeof(vma->comment), "Comments sizes do not match");
    memcpy(vma_info->comment, vma->comment, sizeof(vma_info->comment));
}

int lookup_vma(void* addr, struct libos_vma_info* vma_info) {
    assert(vma_info);
    int ret = 0;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)addr);
    if (!vma || !is_addr_in_vma((uintptr_t)addr, vma)) {
        ret = -ENOENT;
        goto out;
    }

    dump_vma(vma_info, vma);

out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

struct adj_visitor_ctx {
    int prot;
    bool is_ok;
};

static bool adj_visitor(struct libos_vma* vma, void* visitor_arg) {
    struct adj_visitor_ctx* ctx = visitor_arg;
    bool is_ok = !(vma->flags & (VMA_INTERNAL | VMA_UNMAPPED));
    is_ok &= (vma->prot & ctx->prot) == ctx->prot;
    ctx->is_ok &= is_ok;
    return is_ok;
}

bool is_in_adjacent_user_vmas(const void* addr, size_t length, int prot) {
    uintptr_t begin = (uintptr_t)addr;
    uintptr_t end = begin + length;
    assert(begin <= end);

    struct adj_visitor_ctx ctx = {
        .prot = prot,
        .is_ok = true,
    };

    spinlock_lock(&vma_tree_lock);
    bool is_continuous = _traverse_vmas_in_range(begin, end, /*use_only_valid_part=*/true,
                                                 adj_visitor, &ctx);
    spinlock_unlock(&vma_tree_lock);

    return is_continuous && ctx.is_ok;
}

/* Same as `is_in_adjacent_user_vmas`, but the whole extent of each VMA counts as
 * covering the range, including a part past the VMA's current valid end (e.g. pages
 * of a file mapping that are past the file's current end of file after a truncate).
 * For callers whose Linux counterpart validates the range against the mappings
 * themselves, not against the current file size (msync). */
bool is_in_adjacent_user_vmas_full_range(const void* addr, size_t length, int prot) {
    uintptr_t begin = (uintptr_t)addr;
    uintptr_t end = begin + length;
    assert(begin <= end);

    struct adj_visitor_ctx ctx = {
        .prot = prot,
        .is_ok = true,
    };

    spinlock_lock(&vma_tree_lock);
    bool is_continuous = _traverse_vmas_in_range(begin, end, /*use_only_valid_part=*/false,
                                                 adj_visitor, &ctx);
    spinlock_unlock(&vma_tree_lock);

    return is_continuous && ctx.is_ok;
}

static size_t dump_vmas_with_buf(struct libos_vma_info* infos, size_t max_count,
                                 uintptr_t begin, uintptr_t end,
                                 bool (*vma_filter)(struct libos_vma* vma, void* arg), void* arg) {
    size_t size = 0;
    struct libos_vma_info* vma_info = infos;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma;

    for (vma = _lookup_vma(begin); vma && vma->begin < end; vma = _get_next_vma(vma)) {
        if (!vma_filter(vma, arg))
            continue;
        if (size < max_count) {
            dump_vma(vma_info, vma);
            vma_info++;
        }
        size++;
    }

    spinlock_unlock(&vma_tree_lock);

    return size;
}

static int dump_vmas(struct libos_vma_info** out_infos, size_t* out_count,
                     uintptr_t begin, uintptr_t end,
                     bool (*vma_filter)(struct libos_vma* vma, void* arg), void* arg) {
    size_t count = DEFAULT_VMA_COUNT;

    while (true) {
        struct libos_vma_info* vmas = calloc(count, sizeof(*vmas));
        if (!vmas) {
            return -ENOMEM;
        }

        size_t needed_count = dump_vmas_with_buf(vmas, count, begin, end, vma_filter, arg);
        if (needed_count <= count) {
            *out_infos = vmas;
            *out_count = needed_count;
            return 0;
        }

        free_vma_info_array(vmas, count);
        count = needed_count;
    }
}

static bool vma_filter_all(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));
    __UNUSED(arg);

    return !(vma->flags & VMA_INTERNAL);
}

static bool vma_filter_exclude_unmapped(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));
    __UNUSED(arg);

    return !(vma->flags & (VMA_INTERNAL | VMA_UNMAPPED));
}

int dump_vmas_in_range(uintptr_t begin, uintptr_t end, bool include_unmapped,
                       struct libos_vma_info** out_infos, size_t* out_count) {
    return dump_vmas(out_infos, out_count, begin, end,
                     include_unmapped ? vma_filter_all : vma_filter_exclude_unmapped,
                     /*arg=*/NULL);
}

int dump_all_vmas(bool include_unmapped, struct libos_vma_info** out_infos, size_t* out_count) {
    return dump_vmas_in_range(/*begin=*/0, /*end=*/UINTPTR_MAX, include_unmapped, out_infos,
                              out_count);
}

void free_vma_info_array(struct libos_vma_info* vma_infos, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (vma_infos[i].file) {
            put_handle(vma_infos[i].file);
        }
    }

    free(vma_infos);
}

struct madvise_dontneed_ctx {
    uintptr_t begin;
    uintptr_t end;
#ifndef LINUX_KERNEL_SGX_EDMM_DATA_RACES_PATCHED
    uint8_t* bitvector;
#endif
    int error;
};

static bool madvise_dontneed_visitor(struct libos_vma* vma, void* visitor_arg) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct madvise_dontneed_ctx* ctx = (struct madvise_dontneed_ctx*)visitor_arg;

    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL)) {
        ctx->error = -EINVAL;
        return false;
    }

    if (vma->file) {
        if (vma->flags & VMA_TAINTED) {
            /* Resetting writable file-backed mappings is not yet implemented. */
            ctx->error = -ENOSYS;
            return false;
        }
        /* MADV_DONTNEED resets file-based mappings to the original state, which is a no-op for
         * non-tainted mappings. */
        return true;
    }

/* There is a data race in the SGX driver where two enclave threads may try to add and remove the
 * same enclave page simultaneously (e.g., if both lazy allocation and `MADV_DONTNEED` semantics are
 * supported), see below for details:
 * https://lore.kernel.org/lkml/20240429104330.3636113-3-dmitrii.kuvaiskii@intel.com.
 *
 * TODO: remove this once the Linux kernel is patched. */
#ifdef LINUX_KERNEL_SGX_EDMM_DATA_RACES_PATCHED
    uintptr_t start = MAX(ctx->begin, vma->begin);
    uintptr_t end = MIN(ctx->end, vma->valid_end);
    int ret = PalFreeThenLazyReallocCommittedPages((void*)start, end - start);
    if (ret < 0) {
        ctx->error = pal_to_unix_errno(ret);
        return false;
    }
#else
    uintptr_t zero_start = MAX(ctx->begin, vma->begin);
    uintptr_t zero_end = MIN(ctx->end, vma->valid_end);

    pal_prot_flags_t pal_prot = LINUX_PROT_TO_PAL(vma->prot, vma->flags);
    pal_prot_flags_t pal_prot_writable = pal_prot | PAL_PROT_WRITE;

    if (pal_prot != pal_prot_writable) {
        /* make the area writable so that it can be memset-to-zero */
        int ret = PalVirtualMemoryProtect((void*)zero_start, zero_end - zero_start,
                                          pal_prot_writable);
        if (ret < 0) {
            ctx->error = pal_to_unix_errno(ret);
            return false;
        }
    }

    if (vma->flags & MAP_NORESERVE) {
        /* Lazy allocation of pages, zeroize only the committed pages. Note that the uncommitted
         * pages have to be skipped to avoid deadlocks. This is because we're holding the
         * non-reentrant/recursive `vma_tree_lock` when we're in this visitor callback (which is
         * invoked during VMA traversing). And if we hit page faults on accessing the uncommitted
         * pages, our lazy allocation logic would also try to acquire the same lock for VMA lookup
         * in g_mem_bkeep_get_vma_info_upcall (see `pal_mem_bkeep_get_vma_info()` for details). */
        memset(ctx->bitvector, 0, UDIV_ROUND_UP((ctx->end - ctx->begin) / PAGE_SIZE, 8));

        PalGetLazyCommitPages(zero_start, zero_end - zero_start, ctx->bitvector);

        size_t zero_pages = (zero_end - zero_start) / PAGE_SIZE;
        for (size_t bit_idx = 0; bit_idx < zero_pages; bit_idx++) {
            size_t byte_idx = bit_idx / 8;
            size_t bit_position = bit_idx % 8;

            uint8_t byte = (ctx->bitvector)[byte_idx];
            if (!(byte & (1 << bit_position)))
                memset((void*)(zero_start + bit_idx * PAGE_SIZE), 0, PAGE_SIZE);
        }
    } else {
        memset((void*)zero_start, 0, zero_end - zero_start);
    }

    if (pal_prot != pal_prot_writable) {
        /* the area was made writable above; restore the original permissions */
        int ret = PalVirtualMemoryProtect((void*)zero_start, zero_end - zero_start, pal_prot);
        if (ret < 0) {
            log_error("restoring original permissions failed: %s", pal_strerror(ret));
            BUG();
        }
    }
#endif
    return true;
}

int madvise_dontneed_range(uintptr_t begin, uintptr_t end) {
    assert(IS_ALLOC_ALIGNED(begin));
    assert(IS_ALLOC_ALIGNED(end));

#ifdef LINUX_KERNEL_SGX_EDMM_DATA_RACES_PATCHED
    struct madvise_dontneed_ctx ctx = {
        .begin = begin,
        .end = end,
        .error = 0,
    };

    spinlock_lock(&vma_tree_lock);
    bool is_continuous = _traverse_vmas_in_range(begin, end, /*use_only_valid_part=*/false,
                                                 madvise_dontneed_visitor, &ctx);
    spinlock_unlock(&vma_tree_lock);

    if (!is_continuous)
        return -ENOMEM;
    return ctx.error;
#else
    /* allocate the bitvector for committed pages info outside the VMA traversing to avoid
     * recursively holding `vma_tree_lock` */
    size_t bitvector_size = UDIV_ROUND_UP((end - begin) / PAGE_SIZE, 8);
    uint8_t* bitvector = calloc(1, bitvector_size);
    if (!bitvector)
        return -ENOMEM;

    struct madvise_dontneed_ctx ctx = {
        .begin = begin,
        .end = end,
        .bitvector = bitvector,
        .error = 0,
    };

    spinlock_lock(&vma_tree_lock);
    bool is_continuous = _traverse_vmas_in_range(begin, end, /*use_only_valid_part=*/false,
                                                 madvise_dontneed_visitor, &ctx);
    spinlock_unlock(&vma_tree_lock);

    if (!is_continuous)
        ctx.error = -ENOMEM;
    free(bitvector);
    return ctx.error;
#endif
}

static bool vma_filter_needs_reload(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct libos_handle* hdl = arg;
    assert(hdl && hdl->inode); /* guaranteed to have inode because invoked from `write` callback */

    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL | VMA_PAGECACHE | MAP_ANONYMOUS | MAP_PRIVATE))
        return false;

    if (vma->trusted_page)
        return false;

    assert(vma->file); /* check above filtered out non-file-backed mappings */

    if (!vma->file->inode || vma->file->inode != hdl->inode)
        return false;

    if (!vma->file->fs || !vma->file->fs->fs_ops || !vma->file->fs->fs_ops->read)
        return false;

    if (!(vma->file->acc_mode & MAY_READ))
        return false;

    return true;
}

static int reload_vma(struct libos_vma_info* vma_info, uint64_t reload_begin,
                      uint64_t reload_end) {
    int ret;
    struct libos_handle* file = vma_info->file;
    assert(file && file->fs && file->fs->fs_ops && file->fs->fs_ops->read);

    /* NOTE: Unfortunately there's a data race here: the memory can be unmapped, or remapped, by
     * another thread by the time we get to `read`. */

    /* Only the intersection of the VMA's valid part with the range the write
     * changed is reloaded. Reloading the whole mapping on every write would keep
     * every page of the mapping almost permanently under re-copy under write
     * traffic, so a concurrent reader of the mapping would routinely catch pages
     * mid-copy (torn between the old and the new contents); on Linux a page is
     * under copy only while its own write is being published. */
    uint64_t vma_file_begin = vma_info->file_offset;
    uint64_t vma_file_end = vma_file_begin + vma_info->valid_length;
    uint64_t copy_begin = MAX(vma_file_begin, reload_begin);
    uint64_t copy_end = MIN(vma_file_end, reload_end);
    if (copy_begin >= copy_end)
        return 0;

    uintptr_t read_begin = (uintptr_t)vma_info->addr + (copy_begin - vma_file_begin);
    uintptr_t read_end = (uintptr_t)vma_info->addr + (copy_end - vma_file_begin);
    /* The protection change operates on whole pages; the copy itself is exact. */
    uintptr_t prot_begin = ALLOC_ALIGN_DOWN(read_begin);
    uintptr_t prot_end = ALLOC_ALIGN_UP(read_end);

    file_off_t pos = (file_off_t)copy_begin;
    pal_prot_flags_t pal_prot = LINUX_PROT_TO_PAL(vma_info->prot, vma_info->flags);
    pal_prot_flags_t pal_prot_writable = pal_prot | PAL_PROT_WRITE;

    /* The file contents are not read into the mapping directly. A read through
     * the filesystem layers (decryption included) is slow, and while it runs
     * into the mapping, a concurrent reader of the mapping samples the page
     * mid-copy: part old contents, part new. Instead, each page slice is first
     * read into a bounce buffer, where the slow read is invisible to mapping
     * readers (they keep seeing the previous, whole contents), and then
     * published into the mapping with a single memory copy. A page is then
     * under copy only for the duration of one memory copy of at most a page,
     * the same exposure as a Linux write publishing into the page cache; in
     * particular, a reader that verifies a whole page twice in a row cannot
     * find it torn both times, because its own first verification pass over
     * the page takes longer than the copy that publishes it. */
    uint8_t* bounce = malloc(PAGE_SIZE);
    if (!bounce)
        return -ENOMEM;

    if (pal_prot != pal_prot_writable) {
        /* make the area writable so that it can be reloaded */
        ret = PalVirtualMemoryProtect((void*)prot_begin, prot_end - prot_begin,
                                      pal_prot_writable);
        if (ret < 0) {
            free(bounce);
            return pal_to_unix_errno(ret);
        }
    }

    ret = 0;
    uintptr_t cur = read_begin;
    while (cur < read_end) {
        uintptr_t slice_end = MIN(read_end, ALLOC_ALIGN_UP(cur + 1));
        size_t slice_size = slice_end - cur;
        size_t got = 0;
        while (got < slice_size) {
            ssize_t count = file->fs->fs_ops->read(file, bounce + got, slice_size - got,
                                                   &pos);
            if (count < 0) {
                if (count == -EINTR || count == -EAGAIN) {
                    continue;
                }
                ret = count;
                goto out;
            } else if (count == 0) {
                /* it's possible that the underlying file contents do not cover the whole
                 * VMA region */
                break;
            }
            assert((size_t)count <= slice_size - got);
            got += count;
        }

        /* Publish this slice in a single copy (see the comment above). */
        memcpy((void*)cur, bounce, got);
        if (got < slice_size)
            break;
        cur = slice_end;
    }

out:
    free(bounce);
    if (pal_prot != pal_prot_writable) {
        /* the area was made writable above; restore the original permissions */
        int protect_ret = PalVirtualMemoryProtect((void*)prot_begin, prot_end - prot_begin,
                                                  pal_prot);
        if (protect_ret < 0) {
            log_error("restore original permissions failed: %s", pal_strerror(protect_ret));
            BUG();
        }
    }

    return ret;
}

/* This helper function is to reload the VMA contents of a given file handle on `write`.
 *
 * NOTE: the `write` callback can be invoked from multiple paths (syscalls like `munmap()`,
 * `mmap(MAP_FIXED_NOREPLACE)` and `msync()`) via the `msync` callback, so blindly reloading the VMA
 * contents on e.g. `munmap()` can be inefficient (but unmapping file-backed memory regions
 * shouldn't be a frequent operation). */
static int reload_mmaped_from_file_handle(struct libos_handle* hdl, uint64_t reload_begin,
                                          uint64_t reload_end) {
    struct libos_vma_info* vma_infos;
    size_t count;

    int ret = dump_vmas(&vma_infos, &count, /*begin=*/0, /*end=*/UINTPTR_MAX,
                        vma_filter_needs_reload, hdl);
    if (ret < 0)
        return ret;

    for (size_t i = 0; i < count; i++) {
        ret = reload_vma(&vma_infos[i], reload_begin, reload_end);
        if (ret < 0)
            goto out;
    }

    ret = 0;
out:
    free_vma_info_array(vma_infos, count);
    return ret;
}

struct vma_update_valid_end_args {
    struct libos_handle* hdl;
    size_t file_size;
};

/* returns whether prot_refresh_vma() must be applied on a VMA */
static bool vma_update_valid_end(struct libos_vma* vma, void* _args) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct vma_update_valid_end_args* args = _args;

    /* guaranteed to have inode because invoked from `write` or `truncate` callback */
    assert(args->hdl && args->hdl->inode);

    /* Page-cache-managed VMAs keep their full valid length: their end-of-file boundary
     * is enforced per page by the cache at fill time, so it tracks file growth and
     * shrinkage dynamically (see `page_cache_refresh_inode`). Trusted-page VMAs are
     * the same: their boundary is enforced per page at fill time. */
    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL | VMA_PAGECACHE | MAP_ANONYMOUS))
        return false;

    if (vma->trusted_page)
        return false;

    assert(vma->file); /* check above filtered out non-file-backed mappings */

    if (!vma->file->inode || vma->file->inode != args->hdl->inode)
        return false;

    size_t valid_length;
    if (args->file_size >= vma->offset) {
        size_t vma_length = vma->end - vma->begin;
        if (args->file_size - vma->offset > vma_length) {
            /* file size exceeds the mmapped part in VMA, the whole VMA is accessible */
            valid_length = vma_length;
        } else {
            /* file size is smaller than the mmapped part in VMA, only part of VMA is accessible */
            valid_length = args->file_size - vma->offset;
        }
    } else {
        /* file got smaller than the offset from which VMA is mapped, all VMA is inaccessible */
        valid_length = 0;
    }
    valid_length = ALLOC_ALIGN_UP(valid_length);

    vma->valid_end = vma->begin + valid_length;
    assert(vma->valid_end <= vma->end);

    return true;
}

static int prot_refresh_vma(struct libos_vma_info* vma_info) {
    int ret;

    /* NOTE: Unfortunately there's a data race here: the memory can be unmapped, or remapped, by
     * another thread by the time we get to `PalVirtualMemoryProtect`. */
    if (vma_info->valid_length) {
        ret = PalVirtualMemoryProtect(vma_info->addr, vma_info->valid_length,
                                      LINUX_PROT_TO_PAL(vma_info->prot, vma_info->flags));
        if (ret < 0)
            BUG();
    }
    if (vma_info->length - vma_info->valid_length) {
        ret = PalVirtualMemoryProtect(vma_info->addr + vma_info->valid_length,
                                      vma_info->length - vma_info->valid_length, /*prot=*/0);
        if (ret < 0)
            BUG();
    }

    return 0;
}

/* This helper function is to refresh access protections on the VMA pages of a given file handle on
 * file-extend operations (`write` and `ftruncate`). */
static int prot_refresh_mmaped_from_file_handle(struct libos_handle* hdl, size_t file_size) {
    struct libos_vma_info* vma_infos;
    size_t count;

    struct vma_update_valid_end_args args = { .hdl = hdl, .file_size = file_size };

    int ret = dump_vmas(&vma_infos, &count, /*begin=*/0, /*end=*/UINTPTR_MAX,
                        vma_update_valid_end, &args);
    if (ret < 0)
        return ret;

    for (size_t i = 0; i < count; i++) {
        ret = prot_refresh_vma(&vma_infos[i]);
        if (ret < 0)
            goto out;
    }

    ret = 0;
out:
    free_vma_info_array(vma_infos, count);
    return ret;
}

struct zero_dropped_range_args {
    struct libos_handle* hdl;
    size_t file_size;
};

static bool vma_filter_needs_zeroing(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct zero_dropped_range_args* args = arg;

    /* Page-cache-managed and trusted-page VMAs enforce the end of file per page and
     * handle dropped contents themselves; private mappings are copies whose stored
     * content is the mapping's own (Linux copy-on-write semantics), so only shared
     * emulated mappings are zeroed here. */
    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL | VMA_PAGECACHE | MAP_ANONYMOUS
                      | MAP_PRIVATE))
        return false;

    if (vma->trusted_page)
        return false;

    assert(vma->file);

    if (!vma->file->inode || vma->file->inode != args->hdl->inode)
        return false;

    return true;
}

/* Zero the part of a shared emulated mapping that a truncate dropped, i.e. the
 * currently accessible range at or past the new end of file. On Linux the dropped
 * pages are discarded: the tail of the partial page at the new end of file reads as
 * zeros, and if the file grows again the regrown range reads as zeros, never as the
 * pre-truncate contents. The emulated mapping keeps its own copy of the contents,
 * so the copy must be zeroed explicitly. Pages already revoked by an earlier
 * truncate are not touched (their contents cannot be observed, and they were
 * zeroed when they were dropped). */
static int zero_dropped_range_vma(struct libos_vma_info* vma_info, size_t file_size) {
    if (file_size >= vma_info->file_offset + vma_info->length)
        return 0; /* the whole VMA is within the file */

    uintptr_t zero_begin = (uintptr_t)vma_info->addr;
    if (file_size > vma_info->file_offset)
        zero_begin += file_size - vma_info->file_offset;
    uintptr_t zero_end = (uintptr_t)vma_info->addr + vma_info->valid_length;
    if (zero_begin >= zero_end)
        return 0;

    pal_prot_flags_t pal_prot = LINUX_PROT_TO_PAL(vma_info->prot, vma_info->flags);
    pal_prot_flags_t pal_prot_writable = pal_prot | PAL_PROT_WRITE;

    int ret = 0;
    if (pal_prot != pal_prot_writable) {
        ret = PalVirtualMemoryProtect((void*)zero_begin, zero_end - zero_begin,
                                      pal_prot_writable);
        if (ret < 0)
            return pal_to_unix_errno(ret);
    }

    memset((void*)zero_begin, 0, zero_end - zero_begin);

    if (pal_prot != pal_prot_writable) {
        /* The protection refresh that follows in `refresh_mappings_on_file` derives
         * the final protections from the new file size; restoring the VMA's own
         * protection here is only the interim state until it runs. */
        int protect_ret = PalVirtualMemoryProtect((void*)zero_begin, zero_end - zero_begin,
                                                  pal_prot);
        if (protect_ret < 0) {
            log_error("restore original permissions failed: %s", pal_strerror(protect_ret));
            BUG();
        }
    }

    return ret;
}

static int zero_dropped_range_mmaped_from_file_handle(struct libos_handle* hdl,
                                                      size_t file_size) {
    struct libos_vma_info* vma_infos;
    size_t count;

    struct zero_dropped_range_args args = { .hdl = hdl, .file_size = file_size };

    int ret = dump_vmas(&vma_infos, &count, /*begin=*/0, /*end=*/UINTPTR_MAX,
                        vma_filter_needs_zeroing, &args);
    if (ret < 0)
        return ret;

    for (size_t i = 0; i < count; i++) {
        ret = zero_dropped_range_vma(&vma_infos[i], file_size);
        if (ret < 0)
            goto out;
    }

    ret = 0;
out:
    free_vma_info_array(vma_infos, count);
    return ret;
}

static bool vma_filter_needs_msync(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct libos_handle* hdl = arg;

    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL | MAP_ANONYMOUS | MAP_PRIVATE))
        return false;

    assert(vma->file);

    if (hdl && vma->file != hdl)
        return false;

    if (!vma->file->fs || !vma->file->fs->fs_ops || !vma->file->fs->fs_ops->msync)
        return false;

    if (!(vma->file->acc_mode & MAY_WRITE))
        return false;

    return true;
}

static int msync_all(uintptr_t begin, uintptr_t end, struct libos_handle* hdl) {
    assert(IS_ALLOC_ALIGNED(begin));
    assert(end == UINTPTR_MAX || IS_ALLOC_ALIGNED(end));

    struct libos_vma_info* vma_infos;
    size_t count;

    int ret = dump_vmas(&vma_infos, &count, begin, end, vma_filter_needs_msync, hdl);
    if (ret < 0)
        return ret;

    for (size_t i = 0; i < count; i++) {
        struct libos_vma_info* vma_info = &vma_infos[i];

        struct libos_handle* file = vma_info->file;
        assert(file && file->fs && file->fs->fs_ops && file->fs->fs_ops->msync);

        /* NOTE: Unfortunately there's a data race here: the memory can be unmapped, or remapped, by
         * another thread by the time we get to `msync`. */
        if (!vma_info->valid_length)
            continue;

        uintptr_t msync_begin = MAX(begin, (uintptr_t)vma_info->addr);
        uintptr_t msync_end = MIN(end, (uintptr_t)vma_info->addr + vma_info->valid_length);
        assert(IS_ALLOC_ALIGNED(msync_begin));
        assert(IS_ALLOC_ALIGNED(msync_end));

        /* The fs msync op takes the file offset of the first byte it is given;
         * for a range starting inside the VMA that is the VMA's own offset plus
         * the distance from the VMA's start (passing the VMA's offset unchanged
         * writes a partial range back at the start of the VMA's file range). */
        ret = file->fs->fs_ops->msync(file, (void*)msync_begin, msync_end - msync_begin,
                                      vma_info->prot, vma_info->flags,
                                      vma_info->file_offset
                                          + (msync_begin - (uintptr_t)vma_info->addr));
        if (ret < 0)
            goto out;
    }

    ret = 0;
out:
    free_vma_info_array(vma_infos, count);
    return ret;
}

int msync_range(uintptr_t begin, uintptr_t end) {
    return msync_all(begin, end, /*hdl=*/NULL);
}

int msync_handle(struct libos_handle* hdl) {
    return msync_all(/*begin=*/0, /*end=*/UINTPTR_MAX, hdl);
}

void refresh_mappings_on_file(struct libos_handle* hdl, size_t new_file_size,
                              bool reload_file_contents, uint64_t reload_begin,
                              uint64_t reload_end) {
    assert(hdl->type == TYPE_TMPFS || hdl->type == TYPE_SHM || hdl->type == TYPE_CHROOT
               || hdl->type == TYPE_CHROOT_ENCRYPTED);

    /* The steps below rewrite the contents and the page protections of the file's
     * mappings (a reload first widens a mapping to writable, copies the file contents
     * in, then restores the mapping's protection; a protection refresh revokes access
     * to pages past the new end of file). Two refreshes of the same file must not run
     * concurrently: one refresh restoring a mapping's protection (or revoking its
     * past-EOF pages) while another is still copying into it makes the copy store into
     * pages that are no longer writable. Serialize refreshes per inode. Note the lock
     * is not the inode lock: the reload's file reads take the inode lock themselves. */
    lock(&hdl->inode->refresh_lock);

    if (__atomic_load_n(&hdl->inode->num_mmapped, __ATOMIC_ACQUIRE) == 0) {
        unlock(&hdl->inode->refresh_lock);
        return;
    }

    /* Page-cache-managed VMAs of this inode are not reloaded or re-protected by the
     * generic logic below (their filters skip them): coherence is the cache's own
     * property, and the only effect of a size change on them is EOF invalidation. */
    page_cache_refresh_inode(hdl->inode, new_file_size);

    if (!reload_file_contents) {
        /* A truncate (the `reload_file_contents == false` callers) drops the file
         * contents at or past the new size; shared emulated mappings hold their own
         * copies and must drop them too, before the protection refresh below
         * revokes access to the dropped range. */
        int zero_ret = zero_dropped_range_mmaped_from_file_handle(hdl, new_file_size);
        if (zero_ret < 0) {
            log_error("zeroing dropped mmapped regions of file failed: %s",
                      unix_strerror(zero_ret));
            BUG();
        }
    }

    int refresh_ret = prot_refresh_mmaped_from_file_handle(hdl, new_file_size);
    if (refresh_ret < 0) {
        log_error("refreshing page protections of mmapped regions of file failed: %s",
                  unix_strerror(refresh_ret));
        BUG();
    }

    if (!reload_file_contents) {
        unlock(&hdl->inode->refresh_lock);
        return;
    }

    int reload_ret = reload_mmaped_from_file_handle(hdl, reload_begin, reload_end);
    if (reload_ret < 0) {
        log_error("reload mmapped regions of file failed: %s", unix_strerror(reload_ret));
        BUG();
    }

    unlock(&hdl->inode->refresh_lock);
}

BEGIN_CP_FUNC(vma) {
    __UNUSED(size);
    assert(size == sizeof(struct libos_vma_info));

    struct libos_vma_info* vma = (struct libos_vma_info*)obj;
    struct libos_vma_info* new_vma = NULL;

    size_t off = GET_FROM_CP_MAP(obj);

    if (!off) {
        off = ADD_CP_OFFSET(sizeof(*vma));
        ADD_TO_CP_MAP(obj, off);

        new_vma = (struct libos_vma_info*)(base + off);
        *new_vma = *vma;

        if (vma->file)
            DO_CP(handle, vma->file, &new_vma->file);

        /* by default, file-backed memory (if shared and/or untainted) is re-mapped in child */
        bool remap_from_file = !(vma->flags & VMA_UNMAPPED) && vma->file;

        /*
         * Check whether we need to checkpoint memory this vma bookkeeps: it should be mapped and it
         * should be either anonymous memory or tainted private file-backed memory. In other cases,
         * we re-map this vma during checkpoint restore in child (see function below).
         *
         * FIXME: In case of anonymous memory, we always checkpoint memory and ignore MAP_SHARED
         *        flag. VMA content in parent and child may diverge.
         */
        if (!(vma->flags & VMA_UNMAPPED) && (!vma->file ||
                    (vma->flags & (VMA_TAINTED | MAP_PRIVATE)) == (VMA_TAINTED | MAP_PRIVATE))) {
            remap_from_file = false;

            if (!vma->file) {
                /* Send anonymous memory region. */
                assert(IS_ALLOC_ALIGNED_PTR(vma->addr));
                assert(IS_ALLOC_ALIGNED(vma->length));
                assert(vma->valid_length == vma->length);

                size_t vma_pages = vma->length / PAGE_SIZE;
                size_t bitvector_size = UDIV_ROUND_UP(vma_pages, 8);
                uint8_t* bitvector = calloc(1, bitvector_size);
                if (!bitvector)
                    return -ENOMEM;

                PalGetLazyCommitPages((uintptr_t)vma->addr, vma->length, bitvector);

                for (size_t bit_idx = 0; bit_idx < vma_pages; bit_idx++) {
                    size_t byte_idx = bit_idx / 8;
                    size_t bit_position = bit_idx % 8;

                    uint8_t byte = bitvector[byte_idx];
                    /* skip the lazily-committed pages */
                    if ((byte & (1 << bit_position)))
                        continue;

                    struct libos_mem_entry* mem;
                    DO_CP_SIZE(memory, vma->addr + bit_idx * PAGE_SIZE, PAGE_SIZE, &mem);
                    mem->prot = LINUX_PROT_TO_PAL(vma->prot, /*map_flags=*/0);
                }

                free(bitvector);
            } else {
                /*
                 * Send file-backed memory region.
                 *
                 * Access beyond the last file-backed page (reflected via vma->valid_length) should
                 * cause SIGBUS. So we send only those memory contents of VMA that are backed by the
                 * file, round up to pages. Rest of VMA memory region will be inaccessible in the
                 * child process.
                 *
                 * It may happen that the whole file-backed memory is beyond the file size (e.g.,
                 * the file was truncated after the memory was allocated). In this case we consider
                 * the whole memory region to be inaccessible in the child process.
                 */
                assert(vma->valid_length <= vma->length);
                if (vma->valid_length > 0) {
                    struct libos_mem_entry* mem;
                    DO_CP_SIZE(memory, vma->addr, vma->valid_length, &mem);
                    mem->prot = LINUX_PROT_TO_PAL(vma->prot, /*map_flags=*/0);
                }
            }
        }

        /*
         * Add a dummy memory region to the checkpoint. The content of this memory won't be
         * actually sent, just this metadata. See `receive_memory_on_stream` for more info.
         * This must come after all other `DO_CP_SIZE(memory, ...)` in this function, to maintain
         * proper ordering (memory entries are prepended to the beginning of a list in
         * the checkpoint).
         *
         * XXX: we could go with an alternative (less hacky?) approach - instead of dummy memory
         * regions we could add a dedicated list of VMAs to restore before rest of the checkpoint.
         */
        struct libos_mem_entry* mem;
        DO_CP_SIZE(memory, vma->addr, vma->length, &mem);
        mem->dummy = true;

        ADD_CP_FUNC_ENTRY(off);
        ADD_CP_ENTRY(ADDR, (uintptr_t)remap_from_file);
    } else {
        new_vma = (struct libos_vma_info*)(base + off);
    }

    if (objp)
        *objp = (void*)new_vma;
}
END_CP_FUNC(vma)

BEGIN_RS_FUNC(vma) {
    struct libos_vma_info* vma = (void*)(base + GET_CP_FUNC_ENTRY());
    bool remap_from_file = (bool)GET_CP_ENTRY(ADDR);
    CP_REBASE(vma->file);

    int ret = bkeep_mmap_fixed(vma->addr, vma->length, vma->prot, vma->flags | MAP_FIXED, vma->file,
                               vma->file_offset, vma->comment);
    if (ret < 0)
        return ret;

    size_t valid_length = vma->valid_length;

    if (!(vma->flags & VMA_UNMAPPED) && vma->file) {
        struct libos_fs* fs = vma->file->fs;
        get_handle(vma->file);

        if (remap_from_file) {
            /* Parent did not send file-backed memory region, need to mmap file contents. */
            if (!fs || !fs->fs_ops || !fs->fs_ops->mmap)
                return -EINVAL;

            ret = fs->fs_ops->mmap(vma->file, vma->addr, vma->length, vma->prot,
                                   vma->flags | MAP_FIXED, vma->file_offset, &valid_length);
            if (ret < 0)
                return ret;
        }
    }

    assert(valid_length <= vma->length);
    ret = bkeep_vma_update_valid_length(vma->addr, vma->valid_length);
    if (ret < 0)
        return ret;
}
END_RS_FUNC(vma)

BEGIN_CP_FUNC(all_vmas) {
    __UNUSED(obj);
    __UNUSED(size);
    __UNUSED(objp);
    size_t count;
    struct libos_vma_info* vmas;
    int ret = dump_all_vmas(/*include_unmapped=*/true, &vmas, &count);
    if (ret < 0) {
        return ret;
    }
    if (count == 0) {
        free_vma_info_array(vmas, count);
        return -ENOMEM;
    }

    /* Checkpoint VMAs in descending order - checkpointing code requires it. See
     * `create_mem_ranges_array` for details. */
    for (struct libos_vma_info* vma = &vmas[count - 1]; true; vma--) {
        DO_CP(vma, vma, NULL);
        if (vma == vmas)
            break;
    }

    free_vma_info_array(vmas, count);
}
END_CP_FUNC_NO_RS(all_vmas)


static void debug_print_vma(struct libos_vma* vma) {
    log_always(
        "[all=0x%lx-0x%lx; valid=0x%lx-0x%lx] prot=0x%x flags=0x%x%s%s file=%p (offset=%ld)%s%s",
        vma->begin, vma->end, vma->begin, vma->valid_end,
        vma->prot,
        vma->flags & ~(VMA_INTERNAL | VMA_UNMAPPED),
        vma->flags & VMA_INTERNAL ? "(INTERNAL " : "(",
        vma->flags & VMA_UNMAPPED ? "UNMAPPED)" : ")",
        vma->file,
        vma->offset,
        vma->comment[0] ? " comment=" : "",
        vma->comment[0] ? vma->comment : "");
}

void debug_print_all_vmas(void) {
    spinlock_lock(&vma_tree_lock);

    struct libos_vma* vma = _get_first_vma();
    while (vma) {
        debug_print_vma(vma);
        vma = _get_next_vma(vma);
    }

    spinlock_unlock(&vma_tree_lock);
}

size_t get_peak_memory_usage(void) {
    return __atomic_load_n(&g_peak_total_memory_size, __ATOMIC_RELAXED);
}

size_t get_total_memory_usage(void) {
    spinlock_lock(&vma_tree_lock);
    size_t total_memory_size = g_total_memory_size;
    spinlock_unlock(&vma_tree_lock);
    /* This memory accounting is just a simple heuristic, which does not account swap, reserved
     * memory, unmapped VMAs etc. */
    return MIN(total_memory_size, g_pal_public_state->mem_total);
}
