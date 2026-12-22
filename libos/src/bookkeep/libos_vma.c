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
#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_process.h"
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
/* In-enclave multi-process (patch 0005): classification of a VMA record. */
#define INPROC_VMA_PRIVATE 0 /* the owning process's private image in the execution window */
#define INPROC_VMA_SHARED  1 /* explicitly shared mapping; pages live in the shared zone */
#define INPROC_VMA_STORAGE 2 /* a process's private-image storage slot (LibOS-internal) */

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
    /* Patch 0005: owning process of this record (NULL for LibOS-internal VMAs) and its
     * in-enclave classification. The `vma_tree` always holds the *active* process's records
     * plus the internal ones; inactive processes' records are detached onto the owning
     * process's list (see `vma_inproc_switch_out`). */
    struct libos_process* owner;
    uint8_t inproc_kind;
    /* Patch 0005: the frame layer's per-page table for a private VMA (see the
     * frame-layer section at the end of this file): one frame id per page,
     * indexed from `inproc_anchor`, with the materialized bitvector packed
     * behind the entries. NULL while the VMA was never touched by the frame
     * layer. Meaningless for shared and unmapped VMAs. */
    int32_t* inproc_pages;
    uintptr_t inproc_anchor;
    size_t inproc_pages_len;
    /* Patch 0005: true while the table was created at a moment the record's
     * protection was still PROT_NONE, so the presence probe in
     * `inproc_pages_ensure` never ran and the materialized bits say nothing
     * about pages the stock machinery populated. Re-probed at switch-out
     * once the protection is real (see `vma_inproc_switch_out`). */
    bool inproc_table_unprobed;
    union {
        /* If this `vma` is used, it is included in `vma_tree` using this node. */
        struct avl_tree_node tree_node;
        /* Otherwise it might be cached in per thread vma cache, or might be on a temporary list
         * of to-be-freed vmas (used by _vma_bkeep_remove). Such lists use the field below. */
        struct libos_vma* next_free;
    };
    char comment[VMA_COMMENT_LEN];
};

/* Patch 0005 frame layer (defined at the end of this file). */
void inproc_pages_drop(struct libos_vma* vma);
static void inproc_pages_split(struct libos_vma* old_vma, struct libos_vma* new_vma,
                               uintptr_t addr);
static void inproc_mprotect_fixup(uintptr_t begin, uintptr_t end, int prot);
static void inproc_mprotect_presnapshot(uintptr_t begin, uintptr_t end);
static bool inproc_vma_managed(struct libos_vma* vma);
static pal_prot_flags_t inproc_pal_prot_limit(uintptr_t addr);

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
    new_vma->owner           = old_vma->owner;
    new_vma->inproc_kind     = old_vma->inproc_kind;
    /* Frame tables are never shared between records: the clone path builds
     * the child's own table, and `split_vma` partitions the original. */
    new_vma->inproc_pages = NULL;
    new_vma->inproc_anchor = 0;
    new_vma->inproc_pages_len = 0;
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

    if (old_vma->inproc_pages)
        inproc_pages_split(old_vma, new_vma, addr);
    /* The partitioned tables inherit the original's probe state (`copy_vma`
     * does not carry it: it nulls the table fields for the split). */
    new_vma->inproc_table_unprobed = old_vma->inproc_table_unprobed;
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
    if (vma->inproc_pages)
        inproc_pages_drop(vma);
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
static pal_prot_flags_t pal_mem_bkeep_fault_prot_limit(uintptr_t addr,
                                                       pal_prot_flags_t vma_prot);

#define ASLR_BITS 12
/* This variable is written to only once, during initialization, so it does not need to
 * be atomic. */
static void* g_aslr_addr_top = NULL;

int init_vma(void) {
    PalSetMemoryBookkeepingUpcalls(pal_mem_bkeep_alloc, pal_mem_bkeep_free,
                                   pal_mem_bkeep_get_vma_info);
    PalSetLazyPageFillUpcall(pal_mem_bkeep_fill_lazy_page);
    PalSetMemoryFaultProtLimitUpcall(pal_mem_bkeep_fault_prot_limit);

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
    new_vma->owner       = (flags & VMA_INTERNAL) ? NULL : get_cur_process();
    new_vma->inproc_kind = INPROC_VMA_PRIVATE;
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

    if (!is_internal && inproc_is_enabled()) {
        /* Preserve window-only content in the range before the protection
         * change can make it unreadable (frame layer, patch 0005). */
        inproc_mprotect_presnapshot((uintptr_t)addr, (uintptr_t)addr + length);
    }

    spinlock_lock(&vma_tree_lock);
    int ret = _vma_bkeep_change((uintptr_t)addr, (uintptr_t)addr + length, prot, is_internal, &vma1,
                                &vma2);
    spinlock_unlock(&vma_tree_lock);

    if (ret == 0 && !is_internal && inproc_is_enabled()) {
        /* The stock path applied the new protection to the window pages
         * directly; reconcile it with the frame layer's sharing state. */
        inproc_mprotect_fixup((uintptr_t)addr, (uintptr_t)addr + length, prot);
    }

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
    new_vma->owner       = (flags & VMA_INTERNAL) ? NULL : get_cur_process();
    new_vma->inproc_kind = INPROC_VMA_PRIVATE;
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
    if (inproc_is_enabled()) {
        /* Patch 0005: keep the address classes apart: LibOS-internal allocations go to the
         * internal zone, everything else to the execution window. */
        if (flags & VMA_INTERNAL) {
            return bkeep_mmap_any_in_range((void*)inproc_internal_base(),
                                           (void*)inproc_internal_end(),
                                           length, prot, flags, file, offset, comment,
                                           ret_val_ptr);
        }
        return bkeep_mmap_any_in_range((void*)inproc_window_base(), (void*)inproc_window_end(),
                                       length, prot, flags, file, offset, comment, ret_val_ptr);
    }
    return bkeep_mmap_any_in_range(g_pal_public_state->memory_address_start,
                                   g_pal_public_state->memory_address_end,
                                   length, prot, flags, file, offset, comment, ret_val_ptr);
}

int bkeep_mmap_any_aslr(size_t length, int prot, int flags, struct libos_handle* file,
                        uint64_t offset, const char* comment, void** ret_val_ptr) {
    int ret;
    if (inproc_is_enabled() && !(flags & VMA_INTERNAL)) {
        /* Patch 0005: ASLR allocations of the active process stay inside the window. */
        uintptr_t top = MIN((uintptr_t)g_aslr_addr_top, (uintptr_t)inproc_window_end());
        ret = bkeep_mmap_any_in_range((void*)inproc_window_base(), (void*)top, length, prot,
                                      flags, file, offset, comment, ret_val_ptr);
        if (ret >= 0) {
            return ret;
        }
        return bkeep_mmap_any(length, prot, flags, file, offset, comment, ret_val_ptr);
    }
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
    if (!vma || vma->begin != (uintptr_t)begin_addr) {
        ret = -ENOENT;
        goto out;
    }

    /* The data end is recorded for every segment mapping, trusted or
     * not: the trusted fill consumes it only for trusted pages, but
     * the patch 0005 frame layer refills segment pages for any file
     * and needs the same boundary to reproduce the segment view (see
     * `inproc_fill_apply_view`). The success answer stays trusted-only,
     * so the loader's eager tail memset for other files is unchanged. */
    vma->trusted_data_end = data_end;
    ret = vma->trusted_page ? 0 : -ENOENT;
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

/* The fault-protection-limit upcall (patch 0005): the SGX EDMM fault
 * handler consults it for committed pages before its access check. The
 * frame layer installs a managed page below its VMA's logical protection
 * (an unmaterialized page as PROT_NONE, a materialized page without
 * write permission) and resolves the resulting faults in
 * `inproc_handle_memfault`; reporting the logical protection instead
 * would make the handler read such a fault as a fault on a valid,
 * committed page and retry the faulting instruction forever. With the
 * mode off the VMA protection is returned unchanged. */
static pal_prot_flags_t pal_mem_bkeep_fault_prot_limit(uintptr_t addr,
                                                       pal_prot_flags_t vma_prot) {
    if (!inproc_is_enabled())
        return vma_prot;
    return vma_prot & inproc_pal_prot_limit(addr);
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

/* INPROC-0003-ALIGN: with patch 0005 enabled, the tree holds only the active
 * process's records (plus LibOS-internal ones, which the filters above exclude), so
 * this dump is inherently scoped to the calling process. `execve` relies on this;
 * patch 0005 does not change the dump itself or the patch 0003 loading path that
 * consumes its result. */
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

/* Patch 0005: frame-layer discard for `madvise_dontneed_visitor`,
 * defined with the frame layer below. */
static void inproc_dontneed_discard(struct libos_vma* vma, uintptr_t begin, uintptr_t end);

static bool madvise_dontneed_visitor(struct libos_vma* vma, void* visitor_arg) {
    assert(spinlock_is_locked(&vma_tree_lock));

    struct madvise_dontneed_ctx* ctx = (struct madvise_dontneed_ctx*)visitor_arg;

    if (vma->flags & (VMA_UNMAPPED | VMA_INTERNAL)) {
        ctx->error = -EINVAL;
        return false;
    }

    if (inproc_is_enabled() && !vma->file && inproc_vma_managed(vma)) {
        /* Managed anonymous range: discard at the frame layer instead
         * of zeroing through the window (see inproc_dontneed_discard). */
        uintptr_t start = MAX(ctx->begin, vma->begin);
        uintptr_t end = MIN(ctx->end, vma->valid_end);
        if (start < end) {
            inproc_dontneed_discard(vma, start, end);
        }
        return true;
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

/* ------------------------------------------------------------------------------------ */
/* ------------------------------------------------------------------------------------ */
/* In-enclave multi-process support (patch 0005).
 *
 * The `vma_tree` always holds the active process's VMA records plus the LibOS-internal
 * ones. On a process switch, the outgoing process's records are detached onto its
 * per-process list (`proc->inproc_detached_vmas`) and the incoming process's records are
 * attached back. Private pages are managed by the frame layer:
 *
 * A frame is one page of content with a reference count, owned by the frame layer and
 * never by a process image. Each private VMA carries a per-page frame table
 * (`inproc_pages`, indexed from `inproc_anchor`); an entry is a frame id, the pinned
 * zero frame (id 0: untouched anonymous content), or INPROC_ENTRY_FILE (a file page not
 * yet snapshotted, whose content still comes from the file). A bitvector packed behind
 * the table records which pages currently hold this process's content in the execution
 * window ("materialized"). Explicitly shared mappings (MAP_SHARED) never enter this
 * machinery: the class is taken from the mapping's own flags at establishment, and
 * shared pages live in the shared zone under the registry in `libos_inproc.c`.
 *
 * Sharing rules (design section 5.3): a frame with more than one reference is shared.
 * A shared page is never writable in a window and is never copied at switch time: a
 * write must break the sharing before it can land, so a shared page's window copy is
 * always identical to the frame. A write fault on a shared page breaks it (see
 * `inproc_handle_memfault`): the writer gets a fresh frame, the old frame loses a
 * reference, and the faulting instruction is re-executed; a writer that is already the
 * frame's only owner is simply promoted (the window page becomes writable, no copy).
 * Switch cost is proportional to what a run actually changed, not to the
 * footprint. Switch-in materializes nothing: every page faults in on first
 * touch through the fault path. Switch-out copies only dirty pages (pages
 * written since their backing was last synced, tracked by a per-page dirty
 * bit) plus frames that have no pool home yet; a page filled by the fault
 * path is installed without write permission, so its first write faults
 * back into the hook (promote, break or convert) and only then becomes
 * dirty. A frame's pool home is a page of
 * the global frame pool (the former per-process storage slots, now one pool); a frame
 * whose content currently lives in its owner's window page has no pool home yet and
 * gets one at switch-out. Frames are freed only when their last reference drops:
 * mapping teardown, exec clear-out and process exit all just drop references.
 *
 * All frame-table and pool operations run under `g_frame_lock` (a leaf lock; the
 * switch and fault paths take it with `vma_tree_lock` already held, never the other
 * way round). */

void inproc_pages_drop(struct libos_vma* vma);

int bkeep_vma_set_inproc_shared(void* begin_addr) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma((uintptr_t)begin_addr);
    int ret = -ENOENT;
    if (vma && vma->begin == (uintptr_t)begin_addr) {
        inproc_pages_drop(vma);
        vma->inproc_kind = INPROC_VMA_SHARED;
        ret = 0;
    }
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

#define INPROC_ENTRY_FILE (-1)

struct inproc_frame {
    uint32_t refcount;
    /* Pool page index of the frame's home, or -1 while the content lives in the
     * owning process's window page (only possible for an unshared frame whose owner
     * is active or was never switched out since the frame was created). */
    int32_t pool_page;
    int32_t next_free;
    /* A file frame (stage 2): the frame holds the content of one file page,
     * shared through the (dentry, offset) cache below. A file frame's window
     * pages are never writable, so its window content always equals the frame;
     * a write always breaks to a private anonymous frame, even for a sole
     * owner (the cache copy must stay the file's content for future
     * adopters). */
    bool is_file;
};

static spinlock_t g_frame_lock = INIT_SPINLOCK_UNLOCKED;
static struct inproc_frame* g_frames;
static size_t g_frames_len;
static size_t g_frames_cap;
static int32_t g_frame_freelist = -1;
static uintptr_t g_pool_base;
static size_t g_pool_pages;
static uint8_t* g_pool_bitmap;
static void* g_zero_page;

/* File-frame cache (stage 2): file frames are keyed by (dentry, file offset),
 * so any two processes mapping the same file page privately, fork-related or
 * not, resolve to the same frame until a write breaks it. The dentry pointer
 * is the file identity (dentries are the LibOS's canonical per-path objects;
 * two opens of one path share one). An entry holds a dentry reference for its
 * whole life, so the pointer stays valid and cannot be recycled by another
 * file. The cache itself holds no frame reference: a frame lives by its VMA
 * references only, and when the last one drops, the entry is marked dead
 * (frame = -1) and the next adopter creates a fresh frame. Entries are
 * arena-allocated and never freed (bounded by the number of distinct file
 * pages ever cached). All cache operations run under `g_frame_lock`. */
#define INPROC_FILE_CACHE_BUCKETS 1024

struct inproc_file_cache_entry {
    struct inproc_file_cache_entry* next;
    struct libos_dentry* dentry; /* held reference */
    uint64_t offset;
    int32_t frame;               /* live frame id, or -1 when dead */
};

static struct inproc_file_cache_entry** g_file_cache;
/* Serializes cache adoption (lookup, creation, fill) across the threads of
 * the one active process; frame references are taken under `g_frame_lock`
 * inside it. Lock order: vma_tree_lock, then this lock, then g_frame_lock. */
static struct libos_lock g_file_cache_lock;

/* The caller holds `g_frame_lock`. */
static struct inproc_file_cache_entry* inproc_file_cache_find_locked(
        struct libos_dentry* dent, uint64_t offset) {
    if (!g_file_cache)
        return NULL;
    uintptr_t h = (uintptr_t)dent / 16 ^ (uintptr_t)(offset / PAGE_SIZE) * 2654435761u;
    struct inproc_file_cache_entry* e = g_file_cache[h % INPROC_FILE_CACHE_BUCKETS];
    for (; e; e = e->next) {
        if (e->dentry == dent && e->offset == offset)
            return e;
    }
    return NULL;
}

/* Frame-layer arena: all frame-layer bookkeeping memory (the per-VMA page
 * tables, the frame table, the pool bitmap, the zero page) comes from a
 * dedicated arena carved out of the storage zone at init, never from the
 * LibOS heap. Several frame-layer operations run with `vma_tree_lock` held,
 * and a LibOS heap allocation can grow the heap through the VMA bookkeeping
 * itself, which self-deadlocks on that lock (bug 20). The arena is a
 * boundary-tag free list over one PAL mapping made at init; after init it
 * performs no PAL or heap calls at all. Arena operations run under
 * `g_frame_lock` (the `_locked` variants assume the caller holds it). */
struct inproc_arena_block {
    size_t size;      /* Total block size including this header, multiple of 16. */
    size_t prev_size; /* Size of the physically previous block, 0 for the first. */
    bool is_free;
    char pad[7];
};

static uintptr_t g_arena_base;
static size_t g_arena_size;

#define INPROC_ARENA_HDR sizeof(struct inproc_arena_block)

static struct inproc_arena_block* inproc_arena_next(struct inproc_arena_block* b) {
    uintptr_t next = (uintptr_t)b + b->size;
    if (next >= g_arena_base + g_arena_size)
        return NULL;
    return (struct inproc_arena_block*)next;
}

/* The caller holds `g_frame_lock`. */
static void* inproc_arena_alloc_locked(size_t size) {
    size_t need = (INPROC_ARENA_HDR + size + 15) & ~(size_t)15;
    if (need < INPROC_ARENA_HDR + 16)
        need = INPROC_ARENA_HDR + 16;
    struct inproc_arena_block* b = (struct inproc_arena_block*)g_arena_base;
    while (b) {
        if (b->is_free && b->size >= need) {
            if (b->size - need >= INPROC_ARENA_HDR + 16) {
                struct inproc_arena_block* nb =
                    (struct inproc_arena_block*)((uintptr_t)b + need);
                nb->size = b->size - need;
                nb->prev_size = need;
                nb->is_free = true;
                struct inproc_arena_block* after = inproc_arena_next(nb);
                if (after)
                    after->prev_size = nb->size;
                b->size = need;
            }
            b->is_free = false;
            return (void*)((uintptr_t)b + INPROC_ARENA_HDR);
        }
        b = inproc_arena_next(b);
    }
    return NULL;
}

/* The caller holds `g_frame_lock`. */
static void inproc_arena_free_locked(void* ptr) {
    if (!ptr)
        return;
    struct inproc_arena_block* b =
        (struct inproc_arena_block*)((uintptr_t)ptr - INPROC_ARENA_HDR);
    b->is_free = true;
    struct inproc_arena_block* next = inproc_arena_next(b);
    if (next && next->is_free) {
        b->size += next->size;
        struct inproc_arena_block* after = inproc_arena_next(b);
        if (after)
            after->prev_size = b->size;
        next = inproc_arena_next(b);
    }
    if (b->prev_size) {
        struct inproc_arena_block* prev =
            (struct inproc_arena_block*)((uintptr_t)b - b->prev_size);
        if (prev->is_free) {
            prev->size += b->size;
            struct inproc_arena_block* after = inproc_arena_next(prev);
            if (after)
                after->prev_size = prev->size;
        }
    }
}

static void* inproc_arena_alloc(size_t size) {
    spinlock_lock(&g_frame_lock);
    void* p = inproc_arena_alloc_locked(size);
    spinlock_unlock(&g_frame_lock);
    return p;
}

static void inproc_arena_free(void* ptr) {
    if (!ptr)
        return;
    spinlock_lock(&g_frame_lock);
    inproc_arena_free_locked(ptr);
    spinlock_unlock(&g_frame_lock);
}

int inproc_frames_init(void* pool_base, size_t pool_size) {
    /* The frame pool takes the storage zone from its base, the arena the tail.
     * The zone's base is the first page of per-process content storage: pool
     * pages are unmapped or sealed whenever the LibOS is not copying through
     * them, so a direct application access faults. The arena must stay mapped
     * (the frame layer works through it on behalf of every process), so it
     * cannot sit at the base (bug 25). */
    size_t arena_size = pool_size / 16;
    if (arena_size < 4 * 1024 * 1024)
        arena_size = 4 * 1024 * 1024;
    if (arena_size > 64 * 1024 * 1024)
        arena_size = 64 * 1024 * 1024;
    arena_size &= ~(size_t)(PAGE_SIZE - 1);
    if (arena_size >= pool_size)
        return -ENOMEM;
    g_pool_base = (uintptr_t)pool_base;
    g_pool_pages = (pool_size - arena_size) / PAGE_SIZE;
    g_arena_base = g_pool_base + g_pool_pages * PAGE_SIZE;
    g_arena_size = arena_size;
    int ret = PalVirtualMemoryAlloc((void*)g_arena_base, g_arena_size,
                                    PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    struct inproc_arena_block* first = (struct inproc_arena_block*)g_arena_base;
    first->size = g_arena_size;
    first->prev_size = 0;
    first->is_free = true;

    g_pool_bitmap = inproc_arena_alloc_locked((g_pool_pages + 7) / 8);
    g_frames_cap = 1024;
    g_frames = inproc_arena_alloc_locked(g_frames_cap * sizeof(*g_frames));
    g_zero_page = inproc_arena_alloc_locked(PAGE_SIZE);
    g_file_cache = inproc_arena_alloc_locked(INPROC_FILE_CACHE_BUCKETS * sizeof(*g_file_cache));
    if (!g_pool_bitmap || !g_frames || !g_zero_page || !g_file_cache)
        return -ENOMEM;
    memset(g_pool_bitmap, 0, (g_pool_pages + 7) / 8);
    memset(g_zero_page, 0, PAGE_SIZE);
    memset(g_file_cache, 0, INPROC_FILE_CACHE_BUCKETS * sizeof(*g_file_cache));
    if (!create_lock(&g_file_cache_lock))
        return -ENOMEM;
    /* Frame 0 is the pinned zero frame. */
    g_frames[0].refcount = UINT32_MAX;
    g_frames[0].pool_page = -1;
    g_frames[0].next_free = -1;
    g_frames_len = 1;
    return 0;
}

int inproc_frames_stats(size_t* out_frames, size_t* out_file_frames, size_t* out_pool_used,
                        size_t* out_pool_pages) {
    if (!g_frames)
        return -ENODEV;
    size_t frames = 0;
    size_t file_frames = 0;
    size_t pool_used = 0;
    spinlock_lock(&g_frame_lock);
    for (size_t i = 1; i < g_frames_len; i++) {
        if (g_frames[i].refcount > 0) {
            frames++;
            if (g_frames[i].is_file)
                file_frames++;
        }
    }
    for (size_t i = 0; i < g_pool_pages; i++) {
        if (g_pool_bitmap[i / 8] & (1u << (i % 8)))
            pool_used++;
    }
    spinlock_unlock(&g_frame_lock);
    *out_frames = frames;
    *out_file_frames = file_frames;
    *out_pool_used = pool_used;
    *out_pool_pages = g_pool_pages;
    return 0;
}

/* The caller holds `g_frame_lock`. */
static int32_t inproc_pool_alloc_locked(void) {
    for (size_t i = 0; i < g_pool_pages; i++) {
        if (!(g_pool_bitmap[i / 8] & (1u << (i % 8)))) {
            g_pool_bitmap[i / 8] |= (1u << (i % 8));
            return (int32_t)i;
        }
    }
    return -1;
}

/* The caller holds `g_frame_lock`. */
static void inproc_pool_free_locked(int32_t idx) {
    g_pool_bitmap[idx / 8] &= ~(1u << (idx % 8));
    (void)PalVirtualMemoryProtect((void*)(g_pool_base + (size_t)idx * PAGE_SIZE),
                                  PAGE_SIZE, 0);
}

/* The caller holds `g_frame_lock`. The returned frame has reference count 0 and
 * no pool home; the caller sets the reference count. */
static int32_t inproc_frame_new_locked(void) {
    int32_t id;
    if (g_frame_freelist >= 0) {
        id = g_frame_freelist;
        g_frame_freelist = g_frames[id].next_free;
    } else {
        if (g_frames_len == g_frames_cap) {
            size_t new_cap = g_frames_cap * 2;
            struct inproc_frame* nf = inproc_arena_alloc_locked(new_cap * sizeof(*nf));
            if (!nf)
                return -1;
            memcpy(nf, g_frames, g_frames_len * sizeof(*nf));
            inproc_arena_free_locked(g_frames);
            g_frames = nf;
            g_frames_cap = new_cap;
        }
        id = (int32_t)g_frames_len++;
    }
    g_frames[id].refcount = 0;
    g_frames[id].pool_page = -1;
    g_frames[id].is_file = false;
    return id;
}

/* The caller holds `g_frame_lock`. */
static void inproc_frame_drop_locked(int32_t id) {
    if (id <= 0)
        return;
    assert(g_frames[id].refcount > 0);
    if (--g_frames[id].refcount == 0) {
        if (g_frames[id].is_file && g_file_cache) {
            /* Unlink the frame from the file cache: the entry stays (with its
             * dentry reference) but names no frame, so the next adopter of
             * the same file page creates a fresh frame. */
            for (size_t b = 0; b < INPROC_FILE_CACHE_BUCKETS; b++) {
                for (struct inproc_file_cache_entry* e = g_file_cache[b]; e; e = e->next) {
                    if (e->frame == id)
                        e->frame = -1;
                }
            }
            g_frames[id].is_file = false;
        }
        if (g_frames[id].pool_page >= 0)
            inproc_pool_free_locked(g_frames[id].pool_page);
        g_frames[id].pool_page = -1;
        g_frames[id].next_free = g_frame_freelist;
        g_frame_freelist = id;
    }
}

static bool inproc_frame_is_file(int32_t id) {
    spinlock_lock(&g_frame_lock);
    bool r = id > 0 && g_frames[id].is_file;
    spinlock_unlock(&g_frame_lock);
    return r;
}

static uint32_t inproc_frame_refcount(int32_t id) {
    spinlock_lock(&g_frame_lock);
    uint32_t rc = id > 0 ? g_frames[id].refcount : UINT32_MAX;
    spinlock_unlock(&g_frame_lock);
    return rc;
}

/* Copies the frame's pool-home content into the window page `w` (which the caller
 * has made writable). A frame without a pool home holds its content in its owner's
 * window page; materializing it for anyone else cannot occur (shared frames always
 * have a pool home), so that case is a defensive zero-fill with a log line. */
static int inproc_copy_from_frame(int32_t id, uintptr_t w) {
    if (id == 0) {
        memcpy((void*)w, g_zero_page, PAGE_SIZE);
        return 0;
    }
    spinlock_lock(&g_frame_lock);
    int32_t pp = g_frames[id].pool_page;
    if (pp < 0) {
        spinlock_unlock(&g_frame_lock);
        log_error("inproc: materializing frame %d without a pool home", id);
        memset((void*)w, 0, PAGE_SIZE);
        return 0;
    }
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = PalVirtualMemoryAlloc((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = PalVirtualMemoryProtect((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        spinlock_unlock(&g_frame_lock);
        return pal_to_unix_errno(ret);
    }
    memcpy((void*)w, (void*)s, PAGE_SIZE);
    (void)PalVirtualMemoryProtect((void*)s, PAGE_SIZE, 0);
    spinlock_unlock(&g_frame_lock);
    return 0;
}

/* Copies the window page `w` into the frame's pool home, allocating the home first
 * if the frame has none. */
static int inproc_copy_to_frame(int32_t id, uintptr_t w) {
    spinlock_lock(&g_frame_lock);
    int32_t pp = g_frames[id].pool_page;
    if (pp < 0) {
        pp = inproc_pool_alloc_locked();
        if (pp < 0) {
            spinlock_unlock(&g_frame_lock);
            return -ENOMEM;
        }
        g_frames[id].pool_page = pp;
    }
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = PalVirtualMemoryAlloc((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = PalVirtualMemoryProtect((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        spinlock_unlock(&g_frame_lock);
        return pal_to_unix_errno(ret);
    }
    memcpy((void*)s, (void*)w, PAGE_SIZE);
    (void)PalVirtualMemoryProtect((void*)s, PAGE_SIZE, 0);
    spinlock_unlock(&g_frame_lock);
    return 0;
}

/* Reads `vma`'s file page `idx` into `dest` (any writable page-sized buffer),
 * zero-filling a short read's tail. */
static int inproc_read_file_page(struct libos_vma* vma, size_t idx, uintptr_t dest) {
    if (!vma->file || !vma->file->fs || !vma->file->fs->fs_ops ||
            !vma->file->fs->fs_ops->read)
        return -ENOSYS;
    file_off_t pos = (file_off_t)(vma->offset + idx * PAGE_SIZE);
    ssize_t r = vma->file->fs->fs_ops->read(vma->file, (void*)dest, PAGE_SIZE, &pos);
    if (r < 0)
        return (int)r;
    if ((size_t)r < PAGE_SIZE)
        memset((void*)(dest + r), 0, PAGE_SIZE - (size_t)r);
    return 0;
}

/* Fills the (writable) window page `w` with the content of `vma`'s page `idx`
 * entry: the zero page, the file (for INPROC_ENTRY_FILE), or the entry's frame. */
static bool inproc_dirty_get(struct libos_vma* vma, size_t idx);

/* A file page's shared truth is the raw file page, but a mapping's
 * view of it can end inside the page: the part past the boundary is
 * zero-fill. The boundary is the record's valid end, lowered by the
 * ELF loader's recorded segment data end (`trusted_data_end`) when
 * one is set: an ELF segment's BSS tail is the measured case, where
 * the segment's last page holds the following sections' bytes in
 * the file and a fill that installs them hands the process garbage
 * where it expects zeros (the second exec'd child's ld.so took its
 * rtld allocator state from those bytes). Applied on the window
 * side of every fill, after the content lands; the frame keeps the
 * raw page, since another mapping of the same file page may have a
 * longer valid part. The trusted fill applies the same rule
 * through the same recorded end. */
static void inproc_fill_apply_view(struct libos_vma* vma, uintptr_t page) {
    uintptr_t valid = vma->valid_end;
    /* The recorded data end bounds only the page that contains it
     * (the trusted fill applies it the same way): the field is
     * copied into sibling records by `split_vma`, and a page past
     * the end belongs to a later segment or mapping whose content
     * is the file's. A segment's pages past that page are a separate
     * anonymous record (the loader maps the BSS tail apart), so no
     * fill of this record can owe them zeros. */
    if (vma->trusted_data_end && vma->trusted_data_end >= page &&
            vma->trusted_data_end < page + PAGE_SIZE)
        valid = vma->trusted_data_end;
    if (valid >= page + PAGE_SIZE)
        return;
    uintptr_t from = MAX(valid, page);
    memset((void*)from, 0, page + PAGE_SIZE - from);
}

static int inproc_fill_page(struct libos_vma* vma, size_t idx, uintptr_t w) {
    int32_t entry = vma->inproc_pages[idx];
    int ret;
    if (entry == INPROC_ENTRY_FILE)
        ret = inproc_read_file_page(vma, idx, w);
    else
        ret = inproc_copy_from_frame(entry, w);
    /* The view clip applies only to file-sourced content (the file
     * itself or a shared cache frame): a private frame holds this
     * process's own view of the page, BSS writes included, and
     * clipping it would destroy exactly what the frame preserved. */
    if (ret == 0 && (entry == INPROC_ENTRY_FILE ||
                     (entry > 0 && inproc_frame_is_file(entry))))
        inproc_fill_apply_view(vma, w);
    return ret;
}

enum inproc_adopt_result {
    ADOPT_HIT,     /* the page's entry now names an existing live cache frame */
    ADOPT_CREATED, /* the page's entry now names a cache frame filled by us */
    ADOPT_PRIVATE, /* the page's entry now names a fresh private frame */
    ADOPT_FAILED,  /* the page's entry is unchanged */
};




/* Creates a cache frame for (vma's file, idx) and its cache entry if needed,
 * with the frame referenced once by the caller-to-be. The caller holds
 * `g_file_cache_lock` and fills the frame before any other adopter can see
 * it (adoption is serialized by the same lock). On failure the partial
 * state is rolled back. */
static int32_t inproc_file_cache_create(struct libos_vma* vma, size_t idx,
                                        struct inproc_file_cache_entry** out_entry) {
    struct libos_dentry* dent = vma->file->dentry;
    uint64_t offset = vma->offset + idx * PAGE_SIZE;

    struct inproc_file_cache_entry* e = NULL;
    spinlock_lock(&g_frame_lock);
    e = inproc_file_cache_find_locked(dent, offset);
    spinlock_unlock(&g_frame_lock);
    if (!e) {
        e = inproc_arena_alloc(sizeof(*e));
        if (!e)
            return -ENOMEM;
        e->dentry = dent;
        get_dentry(dent);
        e->offset = offset;
        e->frame = -1;
        spinlock_lock(&g_frame_lock);
        uintptr_t h = (uintptr_t)dent / 16 ^ (uintptr_t)(offset / PAGE_SIZE) * 2654435761u;
        size_t b = h % INPROC_FILE_CACHE_BUCKETS;
        e->next = g_file_cache[b];
        g_file_cache[b] = e;
        spinlock_unlock(&g_frame_lock);
    }

    spinlock_lock(&g_frame_lock);
    int32_t f = inproc_frame_new_locked();
    if (f >= 0) {
        g_frames[f].refcount = 1;
        g_frames[f].pool_page = -1;
        g_frames[f].is_file = true;
        e->frame = f;
    }
    spinlock_unlock(&g_frame_lock);
    if (f < 0)
        return -ENOMEM;
    *out_entry = e;
    return f;
}



/* Rolls back a cache frame created by `inproc_file_cache_create` whose fill
 * failed or whose content the adopter cannot use. The caller holds
 * `g_file_cache_lock`. */
static void inproc_file_cache_retire(struct inproc_file_cache_entry* e, int32_t frame) {
    spinlock_lock(&g_frame_lock);
    if (e->frame == frame)
        e->frame = -1;
    inproc_frame_drop_locked(frame);
    spinlock_unlock(&g_frame_lock);
}

/* Stores frame `f` into `vma`'s table slot `idx` if it still names the file,
 * dropping nothing. Returns false when the slot was resolved concurrently
 * (the caller then drops its own reference). Adoption runs without
 * `vma_tree_lock` (its file reads may allocate from the LibOS heap, whose
 * growth takes that lock: the bug 20 class), so the table is only touched
 * under the lock, here and in the caller's re-verification. */
static bool inproc_file_adopt_store(struct libos_vma* vma, size_t idx, int32_t f) {
    spinlock_lock(&vma_tree_lock);
    bool ok = vma->inproc_pages && idx < vma->inproc_pages_len &&
              vma->inproc_pages[idx] == INPROC_ENTRY_FILE;
    if (ok)
        vma->inproc_pages[idx] = f;
    spinlock_unlock(&vma_tree_lock);
    return ok;
}

/* Switch-out resolution: a materialized file page of a non-writable
 * VMA (populated by the stock machinery at mmap or exec time, so the
 * fault path may never see it) is identical to the file's content,
 * and is resolved to the shared cache frame here, filling a new
 * cache frame from the window page itself. The caller never passes
 * the VMA's last page: an ELF segment's loader zeroes that page's
 * tail beyond the segment's file size, so its window content is the
 * owner's adjusted view, not the file's content. Without this, pages
 * that are only ever touched inside one residency never resolve to
 * the cache at all and every process keeps a private copy. Called
 * with `vma_tree_lock` held (the switch-out walk): uses only the
 * arena, the frame table and PAL calls, never a file read or a
 * LibOS heap allocation (the bug 20 class). On failure the entry is
 * left naming the file, and the fault path resolves it later. */
static bool inproc_file_adopt_window(struct libos_vma* vma, size_t idx, uintptr_t w) {
    struct libos_dentry* dent = vma->file->dentry;
    uint64_t offset = vma->offset + idx * PAGE_SIZE;

    lock(&g_file_cache_lock);
    spinlock_lock(&g_frame_lock);
    struct inproc_file_cache_entry* e = inproc_file_cache_find_locked(dent, offset);
    int32_t f = e ? e->frame : -1;
    if (f >= 0)
        g_frames[f].refcount++;
    spinlock_unlock(&g_frame_lock);
    if (f >= 0) {
        vma->inproc_pages[idx] = f;
        unlock(&g_file_cache_lock);
        return true;
    }
    struct inproc_file_cache_entry* ne = NULL;
    f = inproc_file_cache_create(vma, idx, &ne);
    if (f < 0) {
        unlock(&g_file_cache_lock);
        return false;
    }
    bool ok = inproc_copy_to_frame(f, w) == 0;
    if (ok) {
        vma->inproc_pages[idx] = f;
    } else {
        inproc_file_cache_retire(ne, f);
    }
    unlock(&g_file_cache_lock);
    return ok;
}

/* Fills frame `f`'s pool home with `vma`'s file page `idx`, allocating
 * the home first if the frame has none. The caller holds
 * `g_file_cache_lock`, which serializes cache fills: a frame becomes
 * visible to other adopters only once its creator releases that lock,
 * so no adopter can observe a half-filled frame. The read itself runs
 * without `g_frame_lock` (only the home allocation takes it). */
static int inproc_fill_frame_from_file(struct libos_vma* vma, size_t idx, int32_t f) {
    spinlock_lock(&g_frame_lock);
    int32_t pp = g_frames[f].pool_page;
    if (pp < 0) {
        pp = inproc_pool_alloc_locked();
        if (pp >= 0)
            g_frames[f].pool_page = pp;
    }
    spinlock_unlock(&g_frame_lock);
    if (pp < 0)
        return -ENOMEM;
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = PalVirtualMemoryAlloc((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = PalVirtualMemoryProtect((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    int r = inproc_read_file_page(vma, idx, s);
    (void)PalVirtualMemoryProtect((void*)s, PAGE_SIZE, 0);
    return r;
}

/* Fault-path adoption: resolves `vma`'s file page `idx` to the shared
 * cache frame and stores the frame into the page's table slot, creating
 * and filling the frame (from the file, into its pool home) when the
 * cache has none yet, so unrelated processes mapping the same file page
 * share one frame. The resolved frame is returned in `frame_out` on
 * ADOPT_HIT and ADOPT_CREATED.
 *
 * Adoption never touches the window page. It used to copy the frame
 * content into the window here, inside the caller's dropped-lock
 * window: a sibling thread filling the same page concurrently could
 * complete its own fill meanwhile, and its closing protect (which
 * strips write for a file frame) then landed under this copy, whose
 * write faulted inside the sibling's own fault handling, where the
 * fault is undeliverable and the host kills the loader. The window
 * copy is the caller's job, under `vma_tree_lock`, after it re-checks
 * the materialized bit. Called WITHOUT `vma_tree_lock` (see
 * `inproc_file_adopt_store`). */
static enum inproc_adopt_result inproc_file_adopt_fault(struct libos_vma* vma, size_t idx,
                                                        int32_t* frame_out) {
    if (!vma->file || !vma->file->dentry)
        return ADOPT_FAILED;
    struct libos_dentry* dent = vma->file->dentry;
    uint64_t offset = vma->offset + idx * PAGE_SIZE;

    lock(&g_file_cache_lock);
    spinlock_lock(&g_frame_lock);
    struct inproc_file_cache_entry* e = inproc_file_cache_find_locked(dent, offset);
    int32_t f = e ? e->frame : -1;
    if (f >= 0)
        g_frames[f].refcount++;
    spinlock_unlock(&g_frame_lock);
    if (f >= 0) {
        /* The frame is complete: its creator filled it under this
         * same lock before the frame could be observed here. */
        if (inproc_file_adopt_store(vma, idx, f)) {
            *frame_out = f;
            unlock(&g_file_cache_lock);
            return ADOPT_HIT;
        }
        spinlock_lock(&g_frame_lock);
        inproc_frame_drop_locked(f);
        spinlock_unlock(&g_frame_lock);
        unlock(&g_file_cache_lock);
        return ADOPT_FAILED;
    }

    struct inproc_file_cache_entry* ne = NULL;
    f = inproc_file_cache_create(vma, idx, &ne);
    if (f < 0) {
        unlock(&g_file_cache_lock);
        return ADOPT_FAILED;
    }
    enum inproc_adopt_result res = ADOPT_FAILED;
    if (inproc_fill_frame_from_file(vma, idx, f) == 0 &&
            inproc_file_adopt_store(vma, idx, f)) {
        *frame_out = f;
        res = ADOPT_CREATED;
    } else {
        inproc_file_cache_retire(ne, f);
    }
    unlock(&g_file_cache_lock);
    return res;
}


static size_t inproc_vma_npages(struct libos_vma* vma) {
    return (vma->end - vma->begin) / PAGE_SIZE;
}

static uint8_t* inproc_mat_bits(struct libos_vma* vma) {
    return (uint8_t*)(vma->inproc_pages + vma->inproc_pages_len);
}

static bool inproc_mat_get(struct libos_vma* vma, size_t idx) {
    return !!(inproc_mat_bits(vma)[idx / 8] & (1u << (idx % 8)));
}

static void inproc_mat_set(struct libos_vma* vma, size_t idx, bool on) {
    if (on)
        inproc_mat_bits(vma)[idx / 8] |= (1u << (idx % 8));
    else
        inproc_mat_bits(vma)[idx / 8] &= ~(1u << (idx % 8));
}

/* The dirty bitvector, packed behind the materialized bitvector: a page is
 * dirty when its window content may be newer than its frame's pool home (or
 * its entry names no frame yet and the content lives only in the window).
 * Pages start dirty (a page populated by the stock machinery is assumed
 * diverged until the frame layer itself fills it cleanly); the fault path
 * clears the bit when it fills a page from its frame, the file or the zero
 * page, and sets it whenever it hands out write access to a page whose
 * backing is already synced. Switch-out copies only dirty pages (plus
 * frames that have no pool home yet), which is what keeps the switch cost
 * proportional to the pages a run actually wrote, not to the footprint. */
static uint8_t* inproc_dirty_bits(struct libos_vma* vma) {
    return inproc_mat_bits(vma) + (vma->inproc_pages_len + 7) / 8;
}

static bool inproc_dirty_get(struct libos_vma* vma, size_t idx) {
    return !!(inproc_dirty_bits(vma)[idx / 8] & (1u << (idx % 8)));
}

static void inproc_dirty_set(struct libos_vma* vma, size_t idx, bool on) {
    if (on)
        inproc_dirty_bits(vma)[idx / 8] |= (1u << (idx % 8));
    else
        inproc_dirty_bits(vma)[idx / 8] &= ~(1u << (idx % 8));
}

/* Ensures `vma`'s frame table matches its current geometry. A fresh table defaults
 * every page to the zero frame (anonymous) or INPROC_ENTRY_FILE (file-backed), and
 * probes which pages the stock machinery has already populated in the window
 * (their content is live and must be preserved): a protection raise to PAL_PROT_READ
 * succeeds exactly on present pages, the recorded protection is restored right
 * after. When the geometry changed under an existing table (stack growth, in-place
 * shrink), the entries are carried over by address and the ones falling outside
 * are dropped. Only called for the active process's VMAs. */

/* The presence probe: marks the materialized bit of every page of `table`
 * that the stock machinery has already populated in the window. The caller
 * guarantees the record's protection is not PROT_NONE (a PROT_NONE page
 * probes as present at the host but holds no accessible content, bug 21). */
static void inproc_probe_table(struct libos_vma* vma, int32_t* table, size_t npages,
                               bool skip_file) {
    uint8_t bv[512 / 8];
    size_t marked = 0;
    for (size_t base = 0; base < npages; base += 512) {
        size_t chunk = MIN(npages - base, (size_t)512);
        memset(bv, 0, sizeof(bv));
        PalGetLazyCommitPages(vma->begin + base * PAGE_SIZE, chunk * PAGE_SIZE, bv);
        for (size_t k = 0; k < chunk; k++) {
            if (bv[k / 8] & (1u << (k % 8)))
                continue; /* lazily committed: no content */
            size_t i = base + k;
            uintptr_t w = vma->begin + i * PAGE_SIZE;
            /* On the reprobe of a table created at PROT_NONE
             * (`skip_file`), a file page is not probe-marked: a file
             * mapping made at PROT_NONE is never populated by the
             * emulated mmap and a later mprotect does not populate it
             * either, so host presence would mark the page materialized
             * over zero content. Such pages resolve through the fault
             * fill, which reads the file. Tables created at a real
             * protection probe file pages normally: the emulated mmap
             * populated them, and a page written while writable since
             * (relocation output) is preserved exactly through its
             * materialized bit. */
            if (skip_file && table[i] == INPROC_ENTRY_FILE)
                continue;
            if (PalVirtualMemoryProtect((void*)w, PAGE_SIZE, PAL_PROT_READ) == 0) {
                ((uint8_t*)(table + npages))[i / 8] |= (1u << (i % 8));
                marked++;
                (void)PalVirtualMemoryProtect((void*)w, PAGE_SIZE,
                                              LINUX_PROT_TO_PAL(vma->prot, vma->flags));
            }
        }
    }
}

static int inproc_pages_ensure(struct libos_vma* vma) {
    size_t npages = inproc_vma_npages(vma);
    if (vma->inproc_pages && vma->inproc_anchor == vma->begin &&
            vma->inproc_pages_len == npages)
        return 0;

    size_t bytes = npages * sizeof(int32_t) + 2 * ((npages + 7) / 8);
    int32_t* table = inproc_arena_alloc(bytes);
    if (!table)
        return -ENOMEM;
    int32_t def = vma->file ? INPROC_ENTRY_FILE : 0;
    for (size_t i = 0; i < npages; i++)
        table[i] = def;
    memset(table + npages, 0, (npages + 7) / 8);
    /* Dirty bits default to set: a page this table has not seen the frame
     * layer fill is assumed to hold diverged window content. */
    memset((uint8_t*)(table + npages) + (npages + 7) / 8, 0xFF, (npages + 7) / 8);

    if (!vma->inproc_pages) {
        /* Fresh table: probe page presence in the window. A PROT_NONE VMA's
         * pages are never probed: a host-mapped guard page probes as present
         * but holds no accessible content, and copying it faults (bug 21).
         * Pages the PAL reports
         * as lazily committed (patch 0002) hold no content and are skipped
         * without a probe; outside EDMM every page reports committed, so the
         * protection probe is the presence test there. A table created while
         * the protection is still PROT_NONE (the user stack is built that
         * way: `allocate_stack`'s own `bkeep_mprotect` ensures the table
         * before the protection lands) is marked unprobed instead; the probe
         * then runs at switch-out, once the protection is real. */
        if (vma->prot) {
            inproc_probe_table(vma, table, npages, /*skip_file=*/false);
            vma->inproc_table_unprobed = false;
        } else {
            vma->inproc_table_unprobed = true;
        }
        vma->inproc_pages = table;
        vma->inproc_anchor = vma->begin;
        vma->inproc_pages_len = npages;
        return 0;
    }

    if (vma->inproc_pages) {
        /* The geometry drifted (stack or brk adjustment): pages the old table
         * did not cover may have been populated by the stock machinery in the
         * meantime, so probe their presence like the fresh-table path does.
         * The carry loop below overwrites the probed bits for pages the old
         * table did cover, whose bits are authoritative. */
        int32_t* old = vma->inproc_pages;
        size_t old_len = vma->inproc_pages_len;
        uintptr_t old_anchor = vma->inproc_anchor;
        if (vma->prot && PalPageProtectSupported()) {
            /* Probe only pages the old table did not cover. A covered page
             * may be sealed by the frame layer while this process is
             * resident (its host mapping is PROT_NONE by design, which the
             * protect test reads as present), and probing it would restore
             * the VMA protection afterwards, silently unsealing it with its
             * switch-in zero content while the carry loop below records
             * the page unmaterialized from the old table. The old table's
             * bits are authoritative for covered pages; never touch their
             * host protection here. */
            for (size_t i = 0; i < npages; i++) {
                uintptr_t w = vma->begin + i * PAGE_SIZE;
                if (w >= old_anchor && w < old_anchor + old_len * PAGE_SIZE)
                    continue;
                if (PalVirtualMemoryProtect((void*)w, PAGE_SIZE, PAL_PROT_READ) == 0) {
                    ((uint8_t*)(table + npages))[i / 8] |= (1u << (i % 8));
                    (void)PalVirtualMemoryProtect((void*)w, PAGE_SIZE,
                                                  LINUX_PROT_TO_PAL(vma->prot, vma->flags));
                }
            }
        }
        vma->inproc_table_unprobed = !vma->prot;
        uint8_t* old_bits = (uint8_t*)(old + old_len);
        uint8_t* old_dirty = old_bits + (old_len + 7) / 8;
        uint8_t* new_dirty = (uint8_t*)(table + npages) + (npages + 7) / 8;
        for (size_t i = 0; i < old_len; i++) {
            uintptr_t addr = old_anchor + i * PAGE_SIZE;
            if (addr >= vma->begin && addr < vma->end) {
                size_t ni = (addr - vma->begin) / PAGE_SIZE;
                table[ni] = old[i];
                if (old_bits[i / 8] & (1u << (i % 8)))
                    ((uint8_t*)(table + npages))[ni / 8] |= (1u << (ni % 8));
                else
                    ((uint8_t*)(table + npages))[ni / 8] &= ~(1u << (ni % 8));
                if (old_dirty[i / 8] & (1u << (i % 8)))
                    new_dirty[ni / 8] |= (1u << (ni % 8));
                else
                    new_dirty[ni / 8] &= ~(1u << (ni % 8));
            } else if (old[i] > 0) {
                spinlock_lock(&g_frame_lock);
                inproc_frame_drop_locked(old[i]);
                spinlock_unlock(&g_frame_lock);
            }
        }
        inproc_arena_free(old);
    }
    vma->inproc_pages = table;
    vma->inproc_anchor = vma->begin;
    vma->inproc_pages_len = npages;
    return 0;
}

/* Patch 0005: discard the intersection of [begin, end) with `vma` at the
 * frame layer, for `madvise_dontneed_visitor`. The stock visitor zeroes
 * anonymous ranges by writing to them; a managed page that was sealed at
 * switch-in faults on that write, and the fault handler needs
 * `vma_tree_lock`, which the traversal already holds: the write
 * self-deadlocks (measured: a thread exiting after its process was
 * switched out and back in hangs forever in glibc's exit-time
 * MADV_DONTNEED over its own stack). Discarding at the frame layer has
 * exactly the DONTNEED semantics (the pages read as zero afterwards)
 * and touches no user memory: a referenced frame is dropped, the entry
 * resets to the zero page, the dirty bit clears, and a materialized
 * window page is sealed so the next access faults in and fills zeros.
 * Runs under `vma_tree_lock`; takes `g_frame_lock` inside, the same
 * nesting order as the fault handler. */
static void inproc_dontneed_discard(struct libos_vma* vma, uintptr_t begin, uintptr_t end) {
    assert(spinlock_is_locked(&vma_tree_lock));

    if (inproc_pages_ensure(vma) < 0)
        return;

    size_t first = (begin - vma->begin) / PAGE_SIZE;
    size_t last = (end - vma->begin) / PAGE_SIZE;
    for (size_t i = first; i < last; i++) {
        int32_t entry = vma->inproc_pages[i];
        if (entry > 0) {
            spinlock_lock(&g_frame_lock);
            inproc_frame_drop_locked(entry);
            spinlock_unlock(&g_frame_lock);
            vma->inproc_pages[i] = 0;
        }
        inproc_dirty_set(vma, i, false);
        if (inproc_mat_get(vma, i)) {
            inproc_mat_set(vma, i, false);
            (void)PalVirtualMemoryProtect((void*)(vma->begin + i * PAGE_SIZE),
                                          PAGE_SIZE, 0);
        }
    }
}

/* Drops the frame references of `vma`'s table and frees it. Called when a record
 * stops describing a private mapping (record freed, converted to shared). */
void inproc_pages_drop(struct libos_vma* vma) {
    if (!vma->inproc_pages)
        return;
    /* A frame whose content still lives in this process's window page (no
     * pool home) and which other processes also reference must be pooled
     * before the reference here is dropped: the window page is about to
     * stop holding the frame's only copy. (A homless frame with a single
     * reference dies with this table, as it should.) */
    for (size_t i = 0; i < vma->inproc_pages_len; i++) {
        int32_t entry = vma->inproc_pages[i];
        if (entry <= 0 || inproc_frame_is_file(entry) || !inproc_mat_get(vma, i))
            continue;
        spinlock_lock(&g_frame_lock);
        bool homeless_shared = g_frames[entry].pool_page < 0 &&
                               g_frames[entry].refcount >= 2;
        spinlock_unlock(&g_frame_lock);
        if (homeless_shared)
            (void)inproc_copy_to_frame(entry, vma->begin + i * PAGE_SIZE);
    }
    spinlock_lock(&g_frame_lock);
    for (size_t i = 0; i < vma->inproc_pages_len; i++) {
        if (vma->inproc_pages[i] > 0)
            inproc_frame_drop_locked(vma->inproc_pages[i]);
    }
    spinlock_unlock(&g_frame_lock);
    inproc_arena_free(vma->inproc_pages);
    vma->inproc_pages = NULL;
    vma->inproc_pages_len = 0;
    vma->inproc_table_unprobed = false;
}

/* Splits `old_vma`'s frame table at `addr` (the split point of `split_vma`, which
 * has already adjusted the ranges: `old_vma` now covers [begin, addr), `new_vma`
 * covers [addr, end)). Entries are partitioned by address: the left part stays
 * with `old_vma`, the right part moves to `new_vma`; entries whose address falls
 * outside both (possible only if the table's geometry had drifted) are dropped.
 * Reference counts of moved entries do not change. */
static void inproc_pages_split(struct libos_vma* old_vma, struct libos_vma* new_vma,
                               uintptr_t addr) {
    if (!old_vma->inproc_pages)
        return;
    int32_t* old = old_vma->inproc_pages;
    size_t old_len = old_vma->inproc_pages_len;
    uintptr_t old_anchor = old_vma->inproc_anchor;
    uint8_t* old_bits = (uint8_t*)(old + old_len);
    uint8_t* old_dirty = old_bits + (old_len + 7) / 8;

    size_t llen = (addr - old_vma->begin) / PAGE_SIZE;
    size_t rlen = (new_vma->end - addr) / PAGE_SIZE;
    int32_t* lt = inproc_arena_alloc(llen * sizeof(int32_t) + 2 * ((llen + 7) / 8));
    int32_t* rt = inproc_arena_alloc(rlen * sizeof(int32_t) + 2 * ((rlen + 7) / 8));
    if (!lt || !rt) {
        log_error("inproc: out of memory splitting a frame table");
        inproc_arena_free(lt);
        inproc_arena_free(rt);
        inproc_pages_drop(old_vma);
        return;
    }
    int32_t ldef = old_vma->file ? INPROC_ENTRY_FILE : 0;
    int32_t rdef = new_vma->file ? INPROC_ENTRY_FILE : 0;
    for (size_t i = 0; i < llen; i++)
        lt[i] = ldef;
    for (size_t i = 0; i < rlen; i++)
        rt[i] = rdef;
    memset(lt + llen, 0, (llen + 7) / 8);
    memset(rt + rlen, 0, (rlen + 7) / 8);
    memset((uint8_t*)(lt + llen) + (llen + 7) / 8, 0xFF, (llen + 7) / 8);
    memset((uint8_t*)(rt + rlen) + (rlen + 7) / 8, 0xFF, (rlen + 7) / 8);

    for (size_t i = 0; i < old_len; i++) {
        uintptr_t a = old_anchor + i * PAGE_SIZE;
        bool mat = !!(old_bits[i / 8] & (1u << (i % 8)));
        bool dirty = !!(old_dirty[i / 8] & (1u << (i % 8)));
        if (a >= old_vma->begin && a < addr) {
            size_t ni = (a - old_vma->begin) / PAGE_SIZE;
            lt[ni] = old[i];
            if (mat)
                ((uint8_t*)(lt + llen))[ni / 8] |= (1u << (ni % 8));
            if (!dirty)
                ((uint8_t*)(lt + llen) + (llen + 7) / 8)[ni / 8] &= ~(1u << (ni % 8));
        } else if (a >= addr && a < new_vma->end) {
            size_t ni = (a - addr) / PAGE_SIZE;
            rt[ni] = old[i];
            if (mat)
                ((uint8_t*)(rt + rlen))[ni / 8] |= (1u << (ni % 8));
            if (!dirty)
                ((uint8_t*)(rt + rlen) + (rlen + 7) / 8)[ni / 8] &= ~(1u << (ni % 8));
        } else if (old[i] > 0) {
            spinlock_lock(&g_frame_lock);
            inproc_frame_drop_locked(old[i]);
            spinlock_unlock(&g_frame_lock);
        }
    }
    inproc_arena_free(old);
    old_vma->inproc_pages = lt;
    old_vma->inproc_anchor = old_vma->begin;
    old_vma->inproc_pages_len = llen;
    new_vma->inproc_pages = rt;
    new_vma->inproc_anchor = addr;
    new_vma->inproc_pages_len = rlen;
}

/* Gives `vma`'s materialized page `idx` a fresh private frame whose content is the
 * current window page, dropping the page's previous frame reference. The window
 * page itself is untouched (the new frame's content lives there until switch-out).
 * The caller holds `vma_tree_lock`. */
static int inproc_break_page(struct libos_vma* vma, size_t idx) {
    int32_t old = vma->inproc_pages[idx];
    spinlock_lock(&g_frame_lock);
    int32_t nf = inproc_frame_new_locked();
    if (nf < 0) {
        spinlock_unlock(&g_frame_lock);
        return -ENOMEM;
    }
    g_frames[nf].refcount = 1;
    g_frames[nf].pool_page = -1;
    if (old > 0)
        inproc_frame_drop_locked(old);
    spinlock_unlock(&g_frame_lock);
    vma->inproc_pages[idx] = nf;
    return 0;
}

/* The memory-fault hook for the frame layer, called from the LibOS memfault upcall
 * before the stock signal classification. Returns true when the fault is resolved
 * and the faulting instruction may be re-executed. Only faults of the active
 * process on its own private VMAs are candidates:
 * - a fault on a materialized shared page of a writable VMA is a write fault by
 *   construction (shared pages are installed readable but never writable): it is
 *   resolved by the CoW break, or by promotion when this process is the frame's
 *   only remaining owner;
 * - a fault on an unmaterialized page materializes it (content from its frame or
 *   the file), with the VMA protection minus write permission when the entry is
 *   shared, so a write re-faults into the break above;
 * - a read or fetch fault on a materialized page whose VMA permits the access
 *   is already satisfied by the installed page (the stale half of a first-touch
 *   race between sibling threads: the fault was taken while the page was
 *   unmaterialized, a sibling's fill landed first);
 * - anything else is a genuine fault and keeps the stock path. */
void inproc_prepare_pal_buffer(const void* addr_, size_t len, bool writable) {
    if (!inproc_is_enabled() || len == 0)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process)
        return;
    if (cur_thread->inproc_fill_depth > 0)
        return;
    uintptr_t addr = (uintptr_t)addr_;
    uintptr_t first = addr & ~(uintptr_t)(PAGE_SIZE - 1);
    uintptr_t last = (addr + len - 1) & ~(uintptr_t)(PAGE_SIZE - 1);
    for (uintptr_t page = first;; page += PAGE_SIZE) {
/* The first pass materializes the page if it is unmaterialized.
         * The second pass (a PAL write into the buffer) drives the hook's
         * write path on the now-materialized page: promotion for a sole
         * owner, a CoW break for a shared or file-backed page, so the
         * PAL's write lands in a private writable page and cannot diverge
         * a shared frame silently. The hook declines pages that are not
         * this process's managed user memory (and pages of VMAs without
         * write permission, where the PAL call keeps the stock EFAULT). */
        (void)inproc_handle_memfault(page, /*fault_err=*/0);
        if (writable)
            (void)inproc_handle_memfault(page, INPROC_FAULT_WRITE);
        if (page == last)
            break;
    }
}

/* Stores the out parameters for a page that a sibling thread has
 * already materialized while this thread's fill was in its
 * dropped-lock window: the entry the page's table slot now names and
 * the protection the sibling's fill installed for it, by the same
 * rule the fill tail below applies. Called with `vma_tree_lock`
 * held. */
static void inproc_fill_outs_satisfied(struct libos_vma* vma, size_t idx, int32_t* entry_out,
                                       int* prot_out) {
    int32_t cur = vma->inproc_pages[idx];
    int prot = vma->prot;
    if (cur == 0 || (cur > 0 && (inproc_frame_refcount(cur) >= 2 ||
                                 inproc_frame_is_file(cur))))
        prot &= ~PROT_WRITE;
    *entry_out = cur;
    *prot_out = prot;
}

/* Completes the PAL-level commit of the window page `page` ahead of
 * a fill's under-lock copy, for the case where the fill-start
 * allocation did not find the page already committed. On an EDMM PAL
 * a plain allocation of a page that an earlier lazy allocation
 * deferred commits nothing (the PAL skips lazy-marked pages), so the
 * copy would fault on a page that is not yet accepted; the fault
 * handler's bookkeeping upcall takes `vma_tree_lock`, which the fill
 * holds across the copy, and the fault self-deadlocks. Freeing the
 * page clears the lazy mark and allocating it again commits it (a
 * fresh allocation is a commit request whose accept completes before
 * the call returns), so the copy runs on a page whose permissions
 * are already effective and never faults. The page is unmaterialized,
 * so freeing it discards no content: its content lives in its entry's
 * frame or file until the copy installs it. Called with
 * `vma_tree_lock` dropped. A no-op where the fill-start allocation
 * already found the page committed (its protect made the permissions
 * effective). */
static bool inproc_fill_commit_window_page(uintptr_t page, bool page_was_committed) {
    if (page_was_committed)
        return true;
    if (PalVirtualMemoryFree((void*)page, PAGE_SIZE) < 0)
        return false;
    return PalVirtualMemoryAlloc((void*)page, PAGE_SIZE,
                                 PAL_PROT_READ | PAL_PROT_WRITE) >= 0;
}

/* Fills the window page `page` (index `idx` of `vma`, currently
 * unmaterialized) from its entry's content and installs it with the
 * protection its sharing state requires. Called with `vma_tree_lock`
 * held and returns with it held (the file-adoption path drops and
 * retakes it, re-verifying the record). On success the page's final
 * entry and installed protection are stored in the out parameters.
 * Shared by the fault hook (a first-touch fill) and by
 * `inproc_materialize_range` (a fill ahead of a LibOS write that
 * cannot take a fault). */
static bool inproc_fill_unmaterialized(struct libos_vma* vma, size_t idx, uintptr_t page,
                                       int32_t* entry_out, int* prot_out) {
    struct libos_thread* cur_thread = get_cur_thread();
    int32_t entry = vma->inproc_pages[idx];
    /* A file page beyond the VMA's valid end is beyond EOF: leave it to
     * the stock classification (SIGBUS), not the zero tail of a partial
     * page. */
    if (entry == INPROC_ENTRY_FILE && page >= vma->valid_end) {
        return false;
    }
    int ret = PalVirtualMemoryAlloc((void*)page, PAGE_SIZE,
                                    PAL_PROT_READ | PAL_PROT_WRITE);
    bool page_was_committed = false;
    if (ret == PAL_ERROR_STREAMEXIST) {
        page_was_committed = true;
        ret = PalVirtualMemoryProtect((void*)page, PAGE_SIZE,
                                      PAL_PROT_READ | PAL_PROT_WRITE);
    }
    if (ret < 0) {
        return false;
    }
    cur_thread->inproc_fill_depth++;
    if (entry == INPROC_ENTRY_FILE) {
        /* Stage 2: resolve the file page to its shared cache frame.
         * Adoption reads the file, and a file read may allocate from
         * the LibOS heap, whose growth takes `vma_tree_lock`: it must
         * not run under that lock (the bug 20 class). Drop the lock,
         * adopt, re-take it and re-verify the record before use. On
         * adoption failure the stage-1 fill below runs with the lock
         * dropped the same way. The fill depth is raised across both:
         * the filesystem reads below pass through the PAL-buffer
         * preparation, which must not re-enter the fault hook for the
         * page being filled. */
        spinlock_unlock(&vma_tree_lock);
        int32_t aframe = -1;
        enum inproc_adopt_result ar = inproc_file_adopt_fault(vma, idx, &aframe);
        /* With the lock still dropped, complete the page's PAL-level
         * commit, so the copy below (under the retaken lock) runs on a
         * page whose permissions are already effective and never
         * faults. */
        bool committed = inproc_fill_commit_window_page(page, page_was_committed);
        spinlock_lock(&vma_tree_lock);
        if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                idx >= vma->inproc_pages_len) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
        if (inproc_mat_get(vma, idx)) {
            /* A sibling thread filled this same page while our lock
             * was dropped and completed its fill tail. The page is
             * materialized and satisfies the fault; touch nothing. */
            cur_thread->inproc_fill_depth--;
            inproc_fill_outs_satisfied(vma, idx, entry_out, prot_out);
            return true;
        }
        if (!committed) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
        entry = vma->inproc_pages[idx];
        if (entry == INPROC_ENTRY_FILE) {
            /* Adoption produced no frame (or its store lost to a
             * sibling whose own fill has not landed yet): the stage-1
             * fill reads the file just like the adoption does, and a
             * file read may allocate from the LibOS heap, whose growth
             * takes `vma_tree_lock` (the bug 20 class): running it
             * under the lock self-deadlocks the faulting thread the
             * first time a read coincides with a heap growth. Drop
             * the lock for the fill as well, then re-take it and
             * re-verify the record before use. The read writes into
             * the window page across the dropped window; if a sibling
             * completed the page meanwhile, the read's result is
             * discarded by the materialized re-check below (the
             * sibling's closing protect turns the read's tail into a
             * short or failed copy, never into a signal: the copy is
             * the kernel's). */
            spinlock_unlock(&vma_tree_lock);
            int fr = inproc_fill_page(vma, idx, page);
            spinlock_lock(&vma_tree_lock);
            if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                    idx >= vma->inproc_pages_len) {
                cur_thread->inproc_fill_depth--;
                return false;
            }
            if (inproc_mat_get(vma, idx)) {
                cur_thread->inproc_fill_depth--;
                inproc_fill_outs_satisfied(vma, idx, entry_out, prot_out);
                return true;
            }
            if (fr < 0) {
                cur_thread->inproc_fill_depth--;
                return false;
            }
            entry = vma->inproc_pages[idx];
        } else if (inproc_copy_from_frame(entry, page) < 0) {
            /* Adoption resolved the page to a frame (ours or the
             * winning sibling's): copy its content into the window
             * here, under the lock, so the copy and this fill's
             * closing protect are mutually exclusive with every
             * other fill of the same page. */
            cur_thread->inproc_fill_depth--;
            return false;
        } else if (entry > 0 && inproc_frame_is_file(entry)) {
            /* The adoption resolved the page to a shared cache frame:
             * its content is the raw file page, so the segment view
             * clip applies (see `inproc_fill_page`). */
            inproc_fill_apply_view(vma, page);
        }
    } else {
        /* A frame or zero entry: the same accept completion as the
         * file branch, in the same drop-lock shape. Drop the lock,
         * commit the page, retake the lock and re-verify the record
         * before the fill writes into the page under it. */
        spinlock_unlock(&vma_tree_lock);
        bool committed = inproc_fill_commit_window_page(page, page_was_committed);
        spinlock_lock(&vma_tree_lock);
        if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                idx >= vma->inproc_pages_len) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
        if (inproc_mat_get(vma, idx)) {
            cur_thread->inproc_fill_depth--;
            inproc_fill_outs_satisfied(vma, idx, entry_out, prot_out);
            return true;
        }
        if (!committed) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
        entry = vma->inproc_pages[idx];
        if (entry == INPROC_ENTRY_FILE) {
            /* The record changed shape while the lock was dropped;
             * fail this fill and let the fault retry through the
             * file path. */
            cur_thread->inproc_fill_depth--;
            return false;
        }
        if (inproc_fill_page(vma, idx, page) < 0) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
    }
    cur_thread->inproc_fill_depth--;
    inproc_mat_set(vma, idx, true);
    /* A page whose backing is shared (a shared frame, a file frame
     * or the file itself) or the zero page is installed without write
     * permission: the first write faults back into the hook, which
     * promotes, breaks or converts it and marks it dirty. That is
     * what makes still-shared pages identical to their backing by
     * construction (no switch-time snapshot can ever find a
     * divergence) and lets switch-out copy only pages actually
     * written. A sole-owner frame page is installed with the VMA
     * protection (and marked dirty below, since its writes land
     * without a fault). LibOS-internal writes take the same fault:
     * the memfault upcall offers LibOS-context faults of a process
     * thread to this hook before the stock internal-fault path (the
     * bug 27 residual fix), so a LibOS write to a protected page
     * resolves here instead of faulting fatally, which is what the
     * earlier writable-window shape (bug 22) had to avoid. */
    int prot = vma->prot;
    if (entry == 0 || (entry > 0 && (inproc_frame_refcount(entry) >= 2 ||
                                     inproc_frame_is_file(entry))))
        prot &= ~PROT_WRITE;
    /* The fill is clean only if the page is installed without write
     * permission (the first write then faults back into the hook and
     * marks it). A sole-owner frame page installed writable takes
     * writes without a fault, so it is dirty from the start. */
    inproc_dirty_set(vma, idx, (prot & PROT_WRITE) != 0);
    (void)PalVirtualMemoryProtect((void*)page, PAGE_SIZE,
                                  LINUX_PROT_TO_PAL(prot, vma->flags));
    *entry_out = entry;
    *prot_out = prot;
    return true;
}

/* Materializes every page of [begin, end) that belongs to the current
 * process's managed VMAs and is not yet materialized, leaving
 * materialized pages and foreign or unmanaged pages untouched. For
 * LibOS writes that run where a fault cannot be taken: signal
 * delivery's frame setup writes the frame onto the app stack from
 * inside the PAL's fault delivery, where the host signal is masked
 * in its own handler, so a fault on a sealed page there kills the
 * instance before the faulting process's own signal is delivered
 * (the storage-fault cases' second escape). No-op when the mode is
 * off. */
void inproc_materialize_range(uintptr_t begin, uintptr_t end) {
    if (!inproc_is_enabled() || end <= begin)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process)
        return;
    uintptr_t page = begin & ~(uintptr_t)(PAGE_SIZE - 1);
    uintptr_t last = (end - 1) & ~(uintptr_t)(PAGE_SIZE - 1);
    for (;;) {
        bool settle_write = false;
        spinlock_lock(&vma_tree_lock);
        struct libos_vma* vma = _lookup_vma(page);
        if (vma && is_addr_in_vma(page, vma) && vma->owner == cur_thread->process &&
                inproc_vma_managed(vma) && inproc_pages_ensure(vma) == 0) {
            size_t idx = (page - vma->begin) / PAGE_SIZE;
            if (!inproc_mat_get(vma, idx)) {
                int32_t e;
                int p;
                if (inproc_fill_unmaterialized(vma, idx, page, &e, &p)) {
                    /* A fill installs a shared-backed page without
                     * write permission (the first write is supposed to
                     * fault back into the hook and break the sharing).
                     * The caller of this function writes next and
                     * cannot take that fault, so settle the page's
                     * write state now, through the hook's own
                     * write-fault resolution. */
                    settle_write = (vma->prot & PROT_WRITE) && !(p & PROT_WRITE);
                }
            }
        }
        spinlock_unlock(&vma_tree_lock);
        if (settle_write)
            (void)inproc_handle_memfault(page, INPROC_FAULT_WRITE);
        if (page == last)
            break;
        page += PAGE_SIZE;
    }
}

bool inproc_handle_memfault(uintptr_t addr, uint64_t fault_err) {
    if (!inproc_is_enabled())
        return false;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process) {
        return false;
    }
    uintptr_t page = addr & ~(uintptr_t)(PAGE_SIZE - 1);

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(page);
    /* `_lookup_vma` is a lower bound: for an address no VMA covers it
     * returns the next VMA in the tree, so the containment check is
     * what keeps an uncovered address (a wild pointer below the first
     * VMA, or in a hole) out of the table arithmetic below. Without
     * it, the index underflows and the table read lands out of bounds
     * while `vma_tree_lock` is held; the nested fault's own handler
     * then blocks on that lock and the instance hangs instead of
     * delivering the fault. `lookup_vma` guards itself the same way. */
    if (!vma || !is_addr_in_vma(page, vma) || vma->owner != cur_thread->process ||
            !inproc_vma_managed(vma)) {
        spinlock_unlock(&vma_tree_lock);
        return false;
    }
    if (inproc_pages_ensure(vma) < 0) {
        spinlock_unlock(&vma_tree_lock);
        return false;
    }
    size_t idx = (page - vma->begin) / PAGE_SIZE;
    int32_t entry = vma->inproc_pages[idx];
    bool handled = false;

    if (inproc_mat_get(vma, idx)) {
        /* A read or fetch fault on a materialized page whose VMA permits
         * that access needs no resolution: the installed page already
         * satisfies the access. Such a fault is the stale half of a
         * first-touch race: this thread took the fault while the page was
         * still unmaterialized, and a sibling thread's fill materialized
         * it before this thread's hook ran (the hook's lock serialized
         * the two). Declining it would deliver a spurious SIGSEGV for an
         * access that is legal and now backed. A genuine read or fetch
         * fault on a materialized page exists only where the VMA itself
         * forbids the access, which falls through to the declines below;
         * write faults are told apart by the hardware error code and
         * keep the write resolution and declines below. */
        if (!(fault_err & INPROC_FAULT_WRITE) &&
                (fault_err & INPROC_FAULT_FETCH ? (vma->prot & PROT_EXEC)
                                                : (vma->prot & (PROT_READ | PROT_EXEC)))) {
            handled = true;
            goto out;
        }
        if (entry == INPROC_ENTRY_FILE) {
            /* A materialized file page is installed without write permission
             * (see the fill path below), so a fault on it in a writable VMA
             * is a write fault: convert the page to a private frame whose
             * content is the window page, exactly like a CoW break. In a
             * non-writable VMA the fault is genuine. */
            if (!(vma->prot & PROT_WRITE)) {
                goto out;
            }
            if (inproc_break_page(vma, idx) < 0) {
                goto out;
            }
            inproc_dirty_set(vma, idx, true);
            (void)PalVirtualMemoryProtect((void*)page, PAGE_SIZE,
                                          LINUX_PROT_TO_PAL(vma->prot, vma->flags));
            handled = true;
            goto out;
        }
        uint32_t rc = inproc_frame_refcount(entry);
        if (!(vma->prot & PROT_WRITE)) {
            goto out;
        }
        if (entry > 0 && rc == 1 && !inproc_frame_is_file(entry)) {
            /* Sole owner, but the page was installed read-only while shared:
             * promote it in place. A file frame is never promoted: its
             * content is the cache's copy of the file page, so even a sole
             * owner's write breaks to a private frame below. */
            (void)PalVirtualMemoryProtect((void*)page, PAGE_SIZE,
                                          LINUX_PROT_TO_PAL(vma->prot, vma->flags));
            inproc_dirty_set(vma, idx, true);
            handled = true;
            goto out;
        }
        /* Shared (a real frame with several references, or the zero frame):
         * break the sharing. If the page is dirty, the frame's pool home
         * does not hold the window's current content yet (the page was
         * written before it became shared and never synced since): sync
         * the home first, while the window still holds the pre-write
         * content, so the other owners keep the content as of the fork.
         * The window page already holds the content, and the fresh
         * frame's content lives there until switch-out. */
        if (entry > 0 && inproc_dirty_get(vma, idx)) {
            if (inproc_copy_to_frame(entry, page) < 0) {
                goto out;
            }
            inproc_dirty_set(vma, idx, false);
        }
        if (inproc_break_page(vma, idx) < 0) {
            goto out;
        }
        inproc_dirty_set(vma, idx, true);
        (void)PalVirtualMemoryProtect((void*)page, PAGE_SIZE,
                                      LINUX_PROT_TO_PAL(vma->prot, vma->flags));
        handled = true;
        goto out;
    }

    /* Unmaterialized: fill the window page from the entry's content. */
    {
        int32_t fentry = entry;
        int fprot = 0;
        if (!inproc_fill_unmaterialized(vma, idx, page, &fentry, &fprot)) {
            goto out;
        }
        handled = true;
    }
out:
    spinlock_unlock(&vma_tree_lock);
    return handled;
}

/* Post-processing for a successful stock mprotect over a private VMA range of the
 * active process: the stock path applied the new protection to the window pages
 * directly, which must not make a shared page writable nor expose an
 * unmaterialized page's stale window content. Materialized shared pages in the
 * range are broken eagerly when the new protection includes write (the content
 * and visibility semantics are unchanged, only the break timing differs from
 * Linux); unmaterialized shared pages are sealed again. */
/* The protection ceiling the fault-protection-limit upcall may report
 * for the page containing `addr` (patch 0005): the frame layer's
 * installed state for a managed page with a frame table, or all bits
 * set when the frame layer does not manage the page (the upcall then
 * returns the VMA's logical protection unchanged). An unmaterialized
 * page is installed PROT_NONE; a materialized page is installed
 * without write permission until the fault hook promotes it or breaks
 * its sharing. */
static pal_prot_flags_t inproc_pal_prot_limit(uintptr_t addr) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(addr);
    if (!vma || !is_addr_in_vma(addr, vma) || !inproc_vma_managed(vma) ||
            !vma->inproc_pages) {
        spinlock_unlock(&vma_tree_lock);
        return (pal_prot_flags_t)-1;
    }
    size_t idx = (addr - vma->begin) / PAGE_SIZE;
    bool mat = inproc_mat_get(vma, idx);
    spinlock_unlock(&vma_tree_lock);
    if (!mat)
        return 0;
    return PAL_PROT_READ | PAL_PROT_EXEC;
}

/* Whether the frame layer manages this record: private records inside the
 * process window. Records outside the window (the LibOS's own image, internal
 * mappings) are instance-global, are never sealed, copied or fault-managed,
 * and stay mapped across switches exactly as in the original mode. */
static bool inproc_vma_managed(struct libos_vma* vma) {
    return vma->inproc_kind == INPROC_VMA_PRIVATE && !(vma->flags & VMA_UNMAPPED) &&
           vma->begin >= (uintptr_t)inproc_window_base() &&
           vma->end <= (uintptr_t)inproc_window_end();
}

/* Runs before `bkeep_mprotect` applies a protection change: pages in the range
 * whose content lives only in the window (their entry still names the file or
 * the zero frame) are snapshotted into frames, while the current protection
 * still lets the LibOS read them. Without this, a change to PROT_NONE would
 * strand populated content behind an unreadable page (bug 21). */
static void inproc_mprotect_presnapshot(uintptr_t begin, uintptr_t end) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(begin);
    while (vma && vma->begin < end) {
        uintptr_t lo = MAX(begin, vma->begin);
        uintptr_t hi = MIN(end, vma->end);
        if (inproc_vma_managed(vma) &&
                vma->owner == get_cur_process() &&
                (vma->prot & (PROT_READ | PROT_WRITE)) &&
                inproc_pages_ensure(vma) == 0) {
            /* The snapshot loop below only preserves pages the table
             * calls materialized, and a table goes stale whenever the
             * stock machinery populates a page after the table's last
             * probe (on this PAL a first touch of a page-cache page is
             * served by the stock fill upcall, which the fault path
             * never sees). A page populated that way and then written
             * (relocation output is the measured case) would keep
             * naming the file through this protection change, be
             * sealed by the reseal, and be refilled from the file on
             * its next fault, silently reverting the writes. Reprobe
             * first, so the loop snapshots it like any other populated
             * page. The skip_file form follows the table's creation
             * state, exactly as at switch-out. */
            inproc_probe_table(vma, vma->inproc_pages, vma->inproc_pages_len,
                               /*skip_file=*/vma->inproc_table_unprobed);
            vma->inproc_table_unprobed = false;
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                int32_t entry = vma->inproc_pages[i];
                if ((entry == 0 || entry == INPROC_ENTRY_FILE) &&
                        inproc_mat_get(vma, i)) {
                    spinlock_lock(&g_frame_lock);
                    int32_t nf = inproc_frame_new_locked();
                    if (nf >= 0) {
                        g_frames[nf].refcount = 1;
                        g_frames[nf].pool_page = -1;
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (nf < 0)
                        continue;
                    if (inproc_copy_to_frame(nf, vma->begin + i * PAGE_SIZE) == 0) {
                        vma->inproc_pages[i] = nf;
                        inproc_dirty_set(vma, i, false);
                    } else {
                        spinlock_lock(&g_frame_lock);
                        inproc_frame_drop_locked(nf);
                        spinlock_unlock(&g_frame_lock);
                    }
                }
            }
        }
        vma = _get_next_vma(vma);
    }
    spinlock_unlock(&vma_tree_lock);
}

static void inproc_mprotect_fixup(uintptr_t begin, uintptr_t end, int prot) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(begin);
    while (vma && vma->begin < end) {
        uintptr_t lo = MAX(begin, vma->begin);
        uintptr_t hi = MIN(end, vma->end);
        if (inproc_vma_managed(vma) &&
                vma->inproc_pages && inproc_pages_ensure(vma) == 0) {
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                int32_t entry = vma->inproc_pages[i];
                if (!inproc_mat_get(vma, i)) {
                    /* Unmaterialized pages are re-sealed by
                     * inproc_mprotect_reseal, called from the syscall
                     * wrapper after its own blanket host application (which
                     * runs after this fixup and would undo a seal made
                     * here). */
                    continue;
                }
                bool shared = entry == 0 ||
                              (entry > 0 && (inproc_frame_refcount(entry) >= 2 ||
                                             inproc_frame_is_file(entry)));
                if (shared && (prot & PROT_WRITE)) {
                    (void)inproc_break_page(vma, i);
                    inproc_dirty_set(vma, i, true);
                } else if ((prot & PROT_WRITE) &&
                           (entry == INPROC_ENTRY_FILE ||
                            (entry > 0 && !inproc_frame_is_file(entry)))) {
                    /* The stock call just made this page writable in the
                     * window: later writes land without a fault, so the
                     * page's backing may go stale; switch-out must sync
                     * it. (A sole owner's frame, or a file page not yet
                     * converted; a shared page was broken above instead.) */
                    inproc_dirty_set(vma, i, true);
                }
            }
        }
        vma = _get_next_vma(vma);
    }
    spinlock_unlock(&vma_tree_lock);
}

/* Re-seal every unmaterialized inproc-managed page in [begin, end). The
 * mprotect syscall wrapper applies the new protection to the whole range
 * at the host level after bkeep_mprotect (and this file's fixup) has run;
 * for an unmaterialized page that application exposes the sealed
 * reservation's zero content to reads without a fault, so the frame layer
 * would never fill the page. Sealing again after the wrapper's application
 * restores the invariant that an unmaterialized page faults on first touch
 * and is materialized by inproc_handle_memfault. Called only from
 * libos_syscall_mprotect, only when the inproc mode is enabled. */
void inproc_mprotect_reseal(uintptr_t begin, uintptr_t end) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(begin);
    while (vma && vma->begin < end) {
        uintptr_t lo = MAX(begin, vma->begin);
        uintptr_t hi = MIN(end, vma->end);
        if (inproc_vma_managed(vma) &&
                vma->inproc_pages && inproc_pages_ensure(vma) == 0) {
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                if (!inproc_mat_get(vma, i)) {
                    uintptr_t page = vma->begin + i * PAGE_SIZE;
                    (void)PalVirtualMemoryProtect((void*)page, PAGE_SIZE, 0);
                }
            }
        }
        vma = _get_next_vma(vma);
    }
    spinlock_unlock(&vma_tree_lock);
}

int vma_inproc_switch_out(struct libos_process* proc) {
    int ret = 0;
    spinlock_lock(&vma_tree_lock);

    struct libos_vma* vma = _get_first_vma();
    while (vma) {
        struct libos_vma* next = _get_next_vma(vma);
        if (vma->owner == proc && inproc_vma_managed(vma)) {
            ret = inproc_pages_ensure(vma);
            if (ret < 0)
                goto out;
            size_t npages = vma->inproc_pages_len;
            if (vma->inproc_table_unprobed && vma->prot) {
                /* The presence probe is the layer's only ground truth
                 * about which pages the PAL actually holds, and a table
                 * goes stale whenever the stock machinery populates a
                 * page after the table's last probe (on this PAL a
                 * first touch of a page-cache page is served by the
                 * stock fill upcall, which the fault path never sees;
                 * the exec'd process's user stack, whose table was
                 * created at PROT_NONE before the protection landed, is
                 * the same staleness in its extreme form). The sync loop
                 * below preserves only materialized pages and the range
                 * is released right after, so a present page the table
                 * still calls unmaterialized would be freed with its
                 * content unsaved (relocation output is the measured
                 * case) and the resumed process would refill it from
                 * its backing. Reprobe before the sync loop decides
                 * what to preserve. A table created at PROT_NONE keeps
                 * the skip_file form (its file pages were never
                 * populated, see inproc_probe_table); a record still at
                 * PROT_NONE is skipped entirely, its pages are a guard,
                 * not content (bug 21). */
                inproc_probe_table(vma, vma->inproc_pages, npages, /*skip_file=*/true);
                vma->inproc_table_unprobed = false;
            }
            /* Copy only what this run actually changed. A page the fault
             * path filled and nobody wrote is identical to its backing
             * (frame, file or zero page) by construction, and a still-
             * shared page can never have diverged: it was never writable
             * in the window since the sharing began (the clone demotes,
             * the fault path installs read-only, and any write faults
             * into the break first). What remains is exactly the dirty
             * set plus frames whose content still lives in this window
             * (no pool home): those are copied into the pool here, once,
             * and are clean for every later switch. */
            for (size_t i = 0; i < npages; i++) {
                if (!inproc_mat_get(vma, i))
                    continue;
                int32_t entry = vma->inproc_pages[i];
                uintptr_t w = vma->begin + i * PAGE_SIZE;
                if (entry == INPROC_ENTRY_FILE) {
                    /* A file page of a non-writable VMA is identical
                     * to the file's content, with one exception: the
                     * VMA's last page. For an ELF segment mapping the
                     * stock loader zeroes the part of that page beyond
                     * the segment's file size, so the window page is
                     * the owner's adjusted view, not the file's
                     * content, and must never become the shared cache
                     * frame. Every other page resolves to the shared
                     * cache frame now (pages populated by the stock
                     * machinery may never take a fault-path touch, so
                     * without this they never resolve); the last page
                     * is preserved as a private snapshot below, and
                     * the cache frame for that file page is created
                     * from the file itself by the fault path. */
                    bool last_page = i == npages - 1;
                    if (!last_page && !(vma->prot & PROT_WRITE) && vma->file &&
                            vma->file->dentry &&
                            inproc_file_adopt_window(vma, i, w)) {
                        inproc_dirty_set(vma, i, false);
                        continue;
                    }
                    /* A dirty file page of a writable VMA (populated by the
                     * stock machinery, whose writes the fault path never
                     * saw), or the last page of any file VMA (the loader-
                     * adjusted view above): snapshot its window content
                     * into a private frame. A clean one keeps naming the
                     * file and resolves through the stage-2 cache at first
                     * touch. */
                    if (!inproc_dirty_get(vma, i) ||
                            (!(vma->prot & PROT_WRITE) && !last_page))
                        continue;
                    spinlock_lock(&g_frame_lock);
                    int32_t nf = inproc_frame_new_locked();
                    if (nf >= 0) {
                        g_frames[nf].refcount = 1;
                        g_frames[nf].pool_page = -1;
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (nf < 0) {
                        ret = -ENOMEM;
                        goto out;
                    }
                    ret = inproc_copy_to_frame(nf, w);
                    if (ret < 0)
                        goto out;
                    vma->inproc_pages[i] = nf;
                    inproc_dirty_set(vma, i, false);
                } else if (entry == 0) {
                    /* A dirty zero-frame page (stock-populated while solo):
                     * its window content is real and must be preserved in a
                     * private frame. A clean one is still all zeros. */
                    if (!inproc_dirty_get(vma, i))
                        continue;
                    spinlock_lock(&g_frame_lock);
                    int32_t nf = inproc_frame_new_locked();
                    if (nf >= 0) {
                        g_frames[nf].refcount = 1;
                        g_frames[nf].pool_page = -1;
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (nf < 0) {
                        ret = -ENOMEM;
                        goto out;
                    }
                    ret = inproc_copy_to_frame(nf, w);
                    if (ret < 0)
                        goto out;
                    vma->inproc_pages[i] = nf;
                    inproc_dirty_set(vma, i, false);
                } else if (inproc_frame_is_file(entry)) {
                    /* File frame: the window page was never writable, so
                     * its content is the frame's content; nothing to copy. */
                } else {
                    spinlock_lock(&g_frame_lock);
                    bool sync = g_frames[entry].pool_page < 0 ||
                                inproc_dirty_get(vma, i);
                    spinlock_unlock(&g_frame_lock);
                    if (!sync)
                        continue;
                    ret = inproc_copy_to_frame(entry, w);
                    if (ret < 0)
                        goto out;
                    inproc_dirty_set(vma, i, false);
                }
            }
            /* Release the PAL mapping of the whole range. A parked process
             * must hold no window mappings at all: the VMA gap search only
             * sees the active process's records (parked records are detached
             * below), so a range left mapped here is invisible to the search
             * yet still allocated in the PAL, and a later allocation of the
             * active process (the exec stack is the measured case, bug 28)
             * that lands on it fails in PalVirtualMemoryAlloc. The PAL
             * allocation state is per range, not per page: a range is
             * allocated whole at creation (the exec stack reserves its full
             * size before touching a page), so freeing only the materialized
             * runs is not enough. Content is already in the frames (the loop
             * above), and switch-in re-allocates the range before restoring
             * pages. If the whole-range free fails (a range the PAL never
             * backed whole, the bug 25 shape), fall back to sealing the
             * materialized runs, the pre-bug-28 behavior for that record. */
            if (PalVirtualMemoryFree((void*)vma->begin, vma->end - vma->begin) < 0) {
                size_t i = 0;
                while (i < npages) {
                    if (!inproc_mat_get(vma, i)) {
                        i++;
                        continue;
                    }
                    size_t j = i + 1;
                    while (j < npages && inproc_mat_get(vma, j))
                        j++;
                    (void)PalVirtualMemoryProtect((void*)(vma->begin + i * PAGE_SIZE),
                                                  (j - i) * PAGE_SIZE, 0);
                    i = j;
                }
            }
            memset(inproc_mat_bits(vma), 0, (npages + 7) / 8);
        }
        vma = next;
    }

    /* Detach all of the process's records onto its own list. */
    struct libos_vma* detached = NULL;
    vma = _get_first_vma();
    while (vma) {
        struct libos_vma* next = _get_next_vma(vma);
        if (vma->owner == proc) {
            avl_tree_delete(&vma_tree, &vma->tree_node);
            vma->next_free = detached;
            detached = vma;
        }
        vma = next;
    }
    proc->inproc_detached_vmas = detached;
    proc->storage_valid = true;
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

int vma_inproc_switch_in(struct libos_process* proc) {
    int ret = 0;
    spinlock_lock(&vma_tree_lock);

    struct libos_vma* vma = (struct libos_vma*)proc->inproc_detached_vmas;
    proc->inproc_detached_vmas = NULL;
    while (vma) {
        struct libos_vma* next = vma->next_free;
        avl_tree_insert(&vma_tree, &vma->tree_node);
        vma = next;
    }

    vma = _get_first_vma();
    while (vma) {
        struct libos_vma* next = _get_next_vma(vma);
        if (vma->owner == proc && !(vma->flags & VMA_UNMAPPED)) {
            if (vma->inproc_kind == INPROC_VMA_SHARED) {
                (void)PalVirtualMemoryProtect((void*)vma->begin, vma->end - vma->begin,
                                              LINUX_PROT_TO_PAL(vma->prot, vma->flags));
            } else if (inproc_vma_managed(vma)) {
                ret = inproc_pages_ensure(vma);
                if (ret < 0)
                    goto out;
                /* Re-establish the range's PAL mapping, sealed: switch-out
                 * released the materialized runs (bug 28), so the range is
                 * unmapped while the process is parked. A range that is
                 * still mapped (a process that was never switched out, or a
                 * partial overlap) is sealed instead. */
                int aret0 = PalVirtualMemoryAlloc((void*)vma->begin,
                                                  vma->end - vma->begin, 0);
                if (aret0 == PAL_ERROR_STREAMEXIST) {
                    (void)PalVirtualMemoryProtect((void*)vma->begin,
                                                  vma->end - vma->begin, 0);
                } else if (aret0 < 0) {
                    ret = pal_to_unix_errno(aret0);
                    goto out;
                }
                /* Nothing is materialized here. Every page of the record
                 * faults in on first touch through `inproc_handle_memfault`
                 * (content from its frame, the stage-2 file cache, or the
                 * zero page), which is also what LibOS-context accesses
                 * take: the memfault upcall offers those faults to the
                 * frame layer before the stock internal-fault path (the
                 * bug 27 residual fix), so a syscall buffer in a file page
                 * or a never-touched page materializes on use exactly like
                 * a user access. Switch-in cost is therefore proportional
                 * to the record count, and a run pays one fault per page
                 * it actually touches. */
            }
        }
        vma = next;
    }
out:
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

int vma_inproc_clone_private_vmas(struct libos_process* parent, struct libos_process* child) {
    int ret = 0;

    /* Pre-allocate the child's records outside the tree lock (alloc_vma may need it). */
    size_t count = 0;
    spinlock_lock(&vma_tree_lock);
    for (struct libos_vma* vma = _get_first_vma(); vma; vma = _get_next_vma(vma)) {
        if (vma->owner == parent)
            count++;
    }
    spinlock_unlock(&vma_tree_lock);

    struct libos_vma* spare = NULL;
    for (size_t i = 0; i < count; i++) {
        struct libos_vma* nv = alloc_vma();
        if (!nv) {
            free_vmas_freelist(spare);
            return -ENOMEM;
        }
        nv->next_free = spare;
        spare = nv;
    }

    struct libos_vma* child_list = NULL;
    spinlock_lock(&vma_tree_lock);
    for (struct libos_vma* vma = _get_first_vma(); vma; vma = _get_next_vma(vma)) {
        if (vma->owner != parent)
            continue;
        if (!spare) {
            /* The parent's VMA set grew concurrently with the fork; fail the clone. */
            ret = -ENOMEM;
            goto out;
        }
        struct libos_vma* nv = spare;
        spare = spare->next_free;
        copy_vma(vma, nv);
        nv->owner = child;
        if (nv->inproc_kind == INPROC_VMA_SHARED) {
            /* The child inherits a reference to the shared allocation. */
            if (inproc_shared_addref((void*)nv->begin) < 0) {
                ret = -ENOENT;
                goto out;
            }
        }
        if (inproc_vma_managed(vma)) {
            ret = inproc_pages_ensure(vma);
            if (ret < 0)
                goto out;
            size_t npages = vma->inproc_pages_len;
            /* No page content is copied at fork, in either direction. The
             * child shares the parent's frames by reference (below); a
             * frame whose pool home is stale or absent is synced later by
             * whoever holds the window content, at switch-out or at the
             * break (the dirty bit tracks exactly those pages). What the
             * clone must do is take write access away from the parent's
             * materialized pages that become shared (the demotion pass
             * after the table copy): from this fork on, a write to a
             * shared page faults into the break, so a shared page's window
             * content is always its frame's content. The earlier shape
             * kept the active process's pages writable and resolved
             * divergence by copying at switch-out and at clone (bug 22),
             * because a LibOS-internal write could not survive a fault
             * then; since the bug 27 residual fix, LibOS-context faults of
             * a process thread are offered to the frame layer first, so
             * the write-protecting shape is survivable and the copies are
             * gone. */
            size_t bytes = npages * sizeof(int32_t) + 2 * ((npages + 7) / 8);
            int32_t* table = inproc_arena_alloc(bytes);
            if (!table) {
                ret = -ENOMEM;
                goto out;
            }
            memcpy(table, vma->inproc_pages, bytes);
            memset(table + npages, 0, (npages + 7) / 8);
            memset((uint8_t*)(table + npages) + (npages + 7) / 8, 0xFF,
                   (npages + 7) / 8);
            nv->inproc_pages = table;
            nv->inproc_anchor = nv->begin;
            nv->inproc_pages_len = npages;

            spinlock_lock(&g_frame_lock);
            for (size_t i = 0; i < npages; i++) {
                if (table[i] > 0)
                    g_frames[table[i]].refcount++;
            }
            spinlock_unlock(&g_frame_lock);

            /* A materialized page whose entry still names the file or the
             * zero frame holds this process's current (possibly diverged)
             * content in the window: give it a frame both sides now share,
             * replacing the entry on both sides, but do not copy: the new
             * frame's content lives in the parent's window page (no pool
             * home yet), the parent's page is marked dirty, and the
             * parent's switch-out (or a break, or this table's drop) pools
             * it before any other process can touch it. Read-only file
             * pages are the stage-2 exception: their window content always
             * equals the file content, so both entries keep naming the
             * file and each side resolves the page through the shared
             * cache frame at first touch. */
            for (size_t i = 0; i < npages; i++) {
                if (table[i] == INPROC_ENTRY_FILE && vma->prot &&
                        !(vma->prot & PROT_WRITE) && inproc_mat_get(vma, i)) {
                    continue;
                }
                if ((table[i] == INPROC_ENTRY_FILE || table[i] == 0) && vma->prot &&
                        inproc_mat_get(vma, i)) {
                    spinlock_lock(&g_frame_lock);
                    int32_t nf = inproc_frame_new_locked();
                    if (nf >= 0) {
                        g_frames[nf].refcount = 2;
                        g_frames[nf].pool_page = -1;
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (nf < 0) {
                        ret = -ENOMEM;
                        goto out;
                    }
                    vma->inproc_pages[i] = nf;
                    table[i] = nf;
                    inproc_dirty_set(vma, i, true);
                }
            }

            /* Demotion: every materialized page of the parent that names
             * a now-shared non-file frame loses write permission in the
             * parent's window (batched per run of consecutive pages), so
             * a later write faults into the break instead of diverging
             * silently. File frames are never writable already. */
            if (vma->prot & PROT_WRITE) {
                size_t i = 0;
                while (i < npages) {
                    int32_t e = vma->inproc_pages[i];
                    bool demote = inproc_mat_get(vma, i) && e > 0 &&
                                  !inproc_frame_is_file(e) &&
                                  inproc_frame_refcount(e) >= 2;
                    if (!demote) {
                        i++;
                        continue;
                    }
                    size_t j = i + 1;
                    while (j < npages) {
                        int32_t ej = vma->inproc_pages[j];
                        if (!inproc_mat_get(vma, j) || ej <= 0 ||
                                inproc_frame_is_file(ej) ||
                                inproc_frame_refcount(ej) < 2)
                            break;
                        j++;
                    }
                    (void)PalVirtualMemoryProtect(
                        (void*)(vma->begin + i * PAGE_SIZE), (j - i) * PAGE_SIZE,
                        LINUX_PROT_TO_PAL(vma->prot & ~PROT_WRITE, vma->flags));
                    i = j;
                }
            }

        }
        nv->next_free = child_list;
        child_list = nv;
    }
    child->inproc_detached_vmas = child_list;
    child->storage_valid = true;
    child_list = NULL;
out:
    spinlock_unlock(&vma_tree_lock);
    if (child_list) {
        /* Partially built list: the records hold file references and frame
         * references; `free_vma` drops both. */
        free_vmas_freelist(child_list);
    }
    if (spare)
        free_vmas_freelist(spare);
    return ret;
}

void vma_inproc_discard(struct libos_process* proc) {
    struct libos_vma* vma = (struct libos_vma*)proc->inproc_detached_vmas;
    proc->inproc_detached_vmas = NULL;
    if (vma)
        free_vmas_freelist(vma);
}

void vma_inproc_remove_all(struct libos_process* proc) {
    /* One record at a time, dropping the tree lock around the PAL free and the record
     * free (both may block or allocate). The exiting process is active and its threads
     * are all terminated except the caller, so its VMA set cannot change meanwhile.
     * Frame references are dropped by `free_vma`; a frame is freed only with its
     * last reference, so surviving processes' frames are undisturbed. */
    while (true) {
        spinlock_lock(&vma_tree_lock);
        struct libos_vma* vma = _get_first_vma();
        while (vma && vma->owner != proc)
            vma = _get_next_vma(vma);
        if (!vma) {
            spinlock_unlock(&vma_tree_lock);
            break;
        }
        avl_tree_delete(&vma_tree, &vma->tree_node);
        total_memory_size_sub(vma->end - vma->begin);
        spinlock_unlock(&vma_tree_lock);

        uintptr_t begin = vma->begin;
        uintptr_t end = vma->end;
        bool is_shared = vma->inproc_kind == INPROC_VMA_SHARED;
        bool unmapped = !!(vma->flags & VMA_UNMAPPED);
        /* Drop the record before freeing the window range: dropping the
         * frame references pools any frame whose only copy lives in this
         * record's window pages (`inproc_pages_drop`), which requires the
         * pages to still be allocated. (The munmap and exec teardown
         * paths free the records inside `bkeep_munmap`, likewise ahead of
         * their PAL frees.) */
        free_vma(vma);
        if (is_shared) {
            /* Shared-zone pages are freed only with the last registry reference. */
            if (inproc_shared_release((void*)begin))
                PalVirtualMemoryFree((void*)begin, end - begin);
        } else if (!unmapped) {
            PalVirtualMemoryFree((void*)begin, end - begin);
        }
    }
}

