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
#include "elf.h"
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
    /* Patch 0005: true once silent writes to this record's file pages
     * were possible at some point in the record's life: the record
     * stood writable at a table build, or an mprotect raised it to
     * writable. While the flag is clear, a file page the presence
     * probe marks holds exactly the file's content under the segment
     * view (every write to it would have faulted or passed through
     * the frame layer), so the probe discharges the page's dirty
     * default; while the flag is set the default stands, and
     * switch-out preserves such pages as private snapshots (a page
     * written while writable, relocation output being the standing
     * example, must never be silently reverted to the file's
     * content). Set in `inproc_pages_ensure` and
     * `inproc_mprotect_fixup`; never cleared while the record lives. */
    bool inproc_file_may_diverge;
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
static bool inproc_page_materialized(uintptr_t addr);
static bool inproc_page_unmaterialized(uintptr_t addr);
static int inproc_lazy_fill_upcall(uintptr_t addr, uintptr_t fill_addr, bool page_was_present,
                                   bool* claimed);
static int inproc_sealed_install_prot(struct libos_vma* vma, size_t idx);

/* Physical seal state of window pages (patch 0005). A page's entry in
 * a process's table says whether that process considers the page
 * sealed; whether the window page itself stands at protection 0 is a
 * separate, physical fact, and the two diverge: a protection-key
 * retag updates the host VMA's key but not the live enclave page
 * table entry (the SGX mapping is a pfnmap), so a page sealed by tag
 * alone can stand at a previous tenant's install protection under a
 * key the incoming process's own profile allows, and its first touch
 * then executes the previous tenant's content instead of faulting
 * into the fill path (measured on the elf_sharing case: a parent
 * resumed on its fork child's relocated text page and died on a
 * genuine #UD at an offset that is mid-instruction there). The bit
 * below tracks the physical fact: it is set exactly when a protection
 * application in this file puts a window page at protection 0 and
 * cleared exactly when one raises it or the page is freed, so the
 * switch-in reconciliation applies the physical seal precisely to
 * the pages that do not already stand under it, instead of inferring
 * the physical state from any process's table bits. Every protection
 * and free call over a window range in this file goes through the
 * two wrappers below, so the tracking cannot be bypassed by a new
 * call site. The bit is read only by the switch-in reconciliation,
 * and only for pages of managed records. A cleared bit on a page
 * that does stand sealed costs one redundant protection application;
 * the reverse error is the defect above, so the wrappers update the
 * bit only on a fully successful call. */
/* Demand-committed record storage (patch 0005). The four per-page
 * tracking records in this section (the physical-seal bitset, the
 * latch-seal bitset, the residency record, the current-key record)
 * are indexed by page offset from the user range's start (the
 * frame layer's setup runs before `g_inproc_enabled` is set, so
 * the bases and page counts it takes from the window accessors
 * span the whole user range, and the records cover every span)
 * and live in the spans the layout carves for them, but a span is
 * committed only in chunks of REC_CHUNK_PAGES managed pages, on
 * the first write that touches the chunk. Zero is every record's void value (a page unsealed,
 * no residency entry, the key unknown) and a fresh PAL allocation
 * reads as zero on both PALs, so an uncommitted chunk and a
 * committed all-zero chunk are the same record state: a read of
 * an uncommitted chunk answers void without touching it, a write
 * that would store void into one leaves it uncommitted, and any
 * other write commits its chunk first. Each record's committed
 * set is named by a bitmap in the frame arena (one bit per
 * chunk), so the setup cost of a record is its bitmap alone and
 * its committed footprint follows the managed pages actually
 * recorded, at any enclave size. Chunk commits are serialized by
 * `g_rec_commit_lock`, a leaf spinlock taken only on the
 * uncommitted slow path; the PAL allocation under it follows the
 * frame arena's precedent of allocating under a held LibOS lock.
 * A failed commit is logged and the write is dropped: the failure
 * is an out-of-memory from the PAL, at which point the enclave's
 * operation is already lost, and no record state can make that
 * worse. */
#define REC_CHUNK_PAGES 131072 /* managed pages covered by one chunk */

static spinlock_t g_rec_commit_lock = INIT_SPINLOCK_UNLOCKED;

static bool rec_chunk_committed(const uint8_t* bits, size_t chunk) {
    return bits && ((bits[chunk / 8] >> (chunk % 8)) & 1);
}

/* Commit chunk `chunk` of the record at `base` whose chunks are
 * `chunk_bytes` long and whose committed span is `total_bytes`
 * (the last chunk is clamped to it). Returns 0 when the chunk
 * stands committed, a negative PAL error otherwise. */
static int rec_ensure_chunk(uint8_t* base, size_t chunk_bytes, size_t total_bytes,
                            uint8_t* bits, size_t chunk) {
    if (rec_chunk_committed(bits, chunk))
        return 0;
    int ret = 0;
    spinlock_lock(&g_rec_commit_lock);
    if (!rec_chunk_committed(bits, chunk)) {
        size_t off = chunk * chunk_bytes;
        size_t len = total_bytes - off < chunk_bytes ? total_bytes - off
                                                     : chunk_bytes;
        ret = PalVirtualMemoryAlloc(base + off, len,
                                    PAL_PROT_READ | PAL_PROT_WRITE);
        if (ret == 0)
            bits[chunk / 8] |= (uint8_t)(1u << (chunk % 8));
        else
            log_error("inproc: committing a tracking-record chunk failed: %s",
                      pal_strerror(ret));
    }
    spinlock_unlock(&g_rec_commit_lock);
    return ret;
}

static uint8_t* g_psealed_bits;
static uint8_t* g_psealed_commit;
static size_t g_psealed_alloc_bytes;
static uintptr_t g_psealed_base;
static size_t g_psealed_pages;


static void inproc_psealed_set(uintptr_t va, bool sealed) {
    if (!g_psealed_bits || va < g_psealed_base)
        return;
    size_t idx = (va - g_psealed_base) / PAGE_SIZE;
    if (idx >= g_psealed_pages)
        return;
    if (!rec_chunk_committed(g_psealed_commit, idx / REC_CHUNK_PAGES)) {
        if (!sealed)
            return; /* clearing a bit of a void chunk changes nothing */
        if (rec_ensure_chunk(g_psealed_bits, REC_CHUNK_PAGES / 8,
                             g_psealed_alloc_bytes, g_psealed_commit,
                             idx / REC_CHUNK_PAGES) < 0)
            return;
    }
    if (sealed)
        g_psealed_bits[idx / 8] |= (uint8_t)(1u << (idx % 8));
    else
        g_psealed_bits[idx / 8] &= (uint8_t)~(1u << (idx % 8));
}

static void inproc_psealed_set_range(uintptr_t begin, size_t len, bool sealed) {
    if (!g_psealed_bits || len == 0)
        return;
    uintptr_t first = MAX(begin, g_psealed_base);
    uintptr_t last = MIN(begin + len, g_psealed_base + g_psealed_pages * PAGE_SIZE);
    for (uintptr_t va = first; va < last; va += PAGE_SIZE)
        inproc_psealed_set(va, sealed);
}

/* The 64-page block word of the physical-seal bitset at page
 * `pidx` (a multiple of 64, so a block never straddles a chunk):
 * an uncommitted chunk reads as zero, the record's void state,
 * which satisfies no block classification. */

/* Residency record of window pages (patch 0005). The switch-in
 * reconciliation seals every page of the incoming process that does
 * not already stand sealed, at a hardware price per page (on the
 * EDMM PAL a protection change is an EMODPE and an EACCEPT per
 * committed page). Measured at node footprint (39:64x), almost the
 * whole sealed set is pages the outgoing process never installed:
 * the window page still holds the incoming process's own content,
 * installed by it in an earlier tenure at its install protection
 * under its own key, and the seal plus the first-touch refill that
 * follows it change nothing about the page. The record below is the
 * physical fact that separates those pages: one word per window
 * page naming the (generation, entry) pair whose content the page
 * was last recorded to hold at its install protection. It is
 * written at switch-out, after the sync loop has made every
 * materialized unsealed page's frame current (the window page then
 * holds that page's entry content by the same invariant the sync
 * itself rests on; post-sync entries are what is recorded), for
 * every such page except file entries: a file page's window copy is
 * kept current only while its owner runs, so a parked file page is
 * never recorded and never takes the fast path below. The record
 * is cleared by the two tracked wrappers on any successful
 * protection or free over the page, so any later change to the
 * page (a seal, a fill's protection cycle, an unmap, a third
 * tenant's install) voids it; frame-content changes behind a
 * recorded entry cannot occur, because a shared frame's content is
 * immutable while shared and a file frame a write rewrote is
 * marked stale, and the switch-in stale scan rewrites such entries
 * before the reconciliation reads the record, so the recorded
 * entry no longer matches. The generation is the process's
 * registration number (see `inproc_gen` in libos_process.h), never
 * reused within a boot, so a dead process's record cannot alias a
 * new one. A cleared record on a page that does still hold the
 * incoming's content costs the seal the record exists to avoid;
 * the reverse error would serve another tenant's content as the
 * incoming's own, so the record is trusted only where every writer
 * above maintains it. Storage mirrors the seal bitset's: a span
 * carved at layout time, committed in chunks on first write (see
 * the demand-commit note at the seal bitset); a fresh chunk reads
 * as zero on both PALs and generation 0 is never assigned, so
 * every record starts void. */
static uint64_t* g_res_words;
static uint8_t* g_res_commit;
static size_t g_res_alloc_bytes;
static uintptr_t g_res_base;
static size_t g_res_pages;



static void inproc_res_clear_range(uintptr_t begin, size_t len) {
    if (!g_res_words || len == 0)
        return;
    uintptr_t first = MAX(begin, g_res_base);
    uintptr_t last = MIN(begin + len, g_res_base + g_res_pages * PAGE_SIZE);
    for (uintptr_t va = first; va < last; va += PAGE_SIZE) {
        size_t idx = (va - g_res_base) / PAGE_SIZE;
        if (rec_chunk_committed(g_res_commit, idx / REC_CHUNK_PAGES))
            g_res_words[idx] = 0;
    }
}

/* Current-key record (patch 0005). One byte per window page naming
 * the protection key the page currently stands under, in the same
 * span discipline as the seal bitset and the residency record above:
 * a span carved at layout time, committed in chunks on first write
 * (see the demand-commit note at the seal bitset), born zero,
 * and zero is the record's unknown value (a stored byte is the key
 * plus one, so no key value needs a reserved encoding). The switch-in
 * reconciliation retags every classified page to its target key; at
 * node footprint that is about 1,600 retag calls per switch over the
 * whole classified span, most of them re-applying the key the page
 * already stands under (a page that stays with the same owner across
 * a switch, or stays sealed). Where the record says every page of a
 * reconciliation stretch already stands under the stretch's target
 * key, the stretch's retag call is skipped.
 *
 * The record is a fact the LibOS established, maintained at the same
 * tracked points as the seal state: every retag in this file goes
 * through `inproc_retag_tracked`, which records the key it applied;
 * every successful allocation in this file goes through
 * `inproc_alloc_tracked`, which records the window's birth (sealed)
 * key, because the PAL commit funnel applies the birth range's key
 * to a freshly committed page; and the tracked free records the
 * birth key too, because a freed page's next commit is born under
 * it again. A deliberate key change always ends in a retag (a fresh
 * user mapping's allocation funnels through `inproc_pal_alloc`,
 * whose closing retag to key 0 is the record's last write for its
 * range), so the record's last writer for a page is the operation
 * that decided its key. Protection changes never move a page's key
 * on either PAL and do not touch the record. */
static uint8_t* g_key_bytes;
static uint8_t* g_key_commit;
static size_t g_key_alloc_bytes;
static uintptr_t g_key_base;
static size_t g_key_pages;

static void inproc_key_set_range(uintptr_t begin, size_t len, int key) {
    if (!g_key_bytes || len == 0)
        return;
    uint8_t v = (key >= 0 && key < 255) ? (uint8_t)(key + 1) : 0;
    uintptr_t first = MAX(begin, g_key_base);
    uintptr_t last = MIN(begin + len, g_key_base + g_key_pages * PAGE_SIZE);
    for (uintptr_t va = first; va < last; va += PAGE_SIZE) {
        size_t idx = (va - g_key_base) / PAGE_SIZE;
        if (!rec_chunk_committed(g_key_commit, idx / REC_CHUNK_PAGES)) {
            if (!v)
                continue; /* storing the void value into a void chunk */
            if (rec_ensure_chunk(g_key_bytes, REC_CHUNK_PAGES,
                                 g_key_alloc_bytes, g_key_commit,
                                 idx / REC_CHUNK_PAGES) < 0)
                return;
        }
        g_key_bytes[idx] = v;
    }
}

static bool inproc_key_range_is(uintptr_t begin, size_t len, int key) {
    if (!g_key_bytes || key < 0 || key >= 255)
        return false;
    if (begin < g_key_base || begin + len > g_key_base + g_key_pages * PAGE_SIZE)
        return false;
    uint8_t v = (uint8_t)(key + 1);
    size_t first = (begin - g_key_base) / PAGE_SIZE;
    size_t count = len / PAGE_SIZE;
    for (size_t i = 0; i < count; i++) {
        if (!rec_chunk_committed(g_key_commit, (first + i) / REC_CHUNK_PAGES))
            return false; /* a void byte is never the stored key + 1 */
        if (g_key_bytes[first + i] != v)
            return false;
    }
    return true;
}

/* The 64 current-key bytes at page `pidx` (a multiple of 64, so
 * the block never straddles a chunk) read as eight words: an
 * uncommitted chunk reads as zero, the record's void state, which
 * satisfies no block classification. */

static int inproc_retag_tracked(void* addr, size_t len, pal_prot_flags_t prot, int key) {
    int ret = PalVirtualMemoryRetag(addr, len, prot, key);
    if (ret == 0)
        inproc_key_set_range((uintptr_t)addr, len, key);
    return ret;
}

static int inproc_alloc_tracked(void* addr, size_t len, pal_prot_flags_t prot) {
    /* An allocation carrying no access permission (no read, write or
     * execute bit) is a pure reservation: no thread can touch its
     * pages before a later protection change, and that change
     * decides an uncommitted page's final protection at commit time
     * through the fault path. Mark it lazy so the PAL commits its
     * pages on first fault instead of at allocation time (the
     * 39:210x Item 4 fix: a fresh reservation's eager commit is what
     * charged a slot child's startup gigabytes of enclave backing).
     * Allocations carrying any access permission keep the eager
     * form. */
    if (!(prot & (PAL_PROT_READ | PAL_PROT_WRITE | PAL_PROT_EXEC)))
        prot |= PAL_PROT_LAZYALLOC;
    int ret = PalVirtualMemoryAlloc(addr, len, prot);
    if (ret == 0)
        inproc_key_set_range((uintptr_t)addr, len, g_inproc_sealed_pkey);
    return ret;
}

static int inproc_protect_tracked(void* addr, size_t len, pal_prot_flags_t prot) {
    int ret = PalVirtualMemoryProtect(addr, len, prot);
    if (ret == 0) {
        inproc_psealed_set_range((uintptr_t)addr, len, prot == 0);
        inproc_res_clear_range((uintptr_t)addr, len);
    }
    return ret;
}

static int inproc_free_tracked(void* addr, size_t len) {
    int ret = PalVirtualMemoryFree(addr, len);
    if (ret == 0) {
        inproc_psealed_set_range((uintptr_t)addr, len, false);
        inproc_res_clear_range((uintptr_t)addr, len);
        inproc_key_set_range((uintptr_t)addr, len, g_inproc_sealed_pkey);
    }
    return ret;
}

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

/* Defined below beside `dump_all_vmas_for_process`; declared here
 * because the mapping operations above it in this file use it. */
static bool inproc_range_has_foreign(uintptr_t begin, uintptr_t end,
                                     struct libos_process* cur);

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
    int ret;
    if (!is_internal && inproc_is_enabled()
            && inproc_range_has_foreign((uintptr_t)addr, (uintptr_t)addr + length,
                                        get_cur_process())) {
        /* Another tenant's records stand in this range: unmapping
         * them is not this process's to do (patch 0005, slot form). */
        ret = -EACCES;
    } else {
        ret = _vma_bkeep_remove((uintptr_t)addr, (uintptr_t)addr + length, is_internal,
                                vma2 ? &vma2 : NULL, &vmas_to_free);
    }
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
    if (!(flags & VMA_INTERNAL) && inproc_is_enabled()
            && inproc_range_has_foreign(new_vma->begin, new_vma->end, get_cur_process())) {
        /* A fixed mapping must not replace another tenant's records
         * (patch 0005, slot form). */
        ret = -EACCES;
    } else if (flags & MAP_FIXED_NOREPLACE) {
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
    int ret;
    if (!is_internal && inproc_is_enabled()
            && inproc_range_has_foreign((uintptr_t)addr, (uintptr_t)addr + length,
                                        get_cur_process())) {
        /* Another tenant's records stand in this range (patch 0005,
         * slot form): their protection is not this process's to
         * change. */
        ret = -EACCES;
    } else {
        ret = _vma_bkeep_change((uintptr_t)addr, (uintptr_t)addr + length, prot, is_internal,
                                &vma1, &vma2);
    }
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
         * internal zone, everything else to the current process's own range: its span
         * for a slot process, the execution window otherwise. */
        if (flags & VMA_INTERNAL) {
            return bkeep_mmap_any_in_range((void*)inproc_internal_base(),
                                           (void*)inproc_internal_end(),
                                           length, prot, flags, file, offset, comment,
                                           ret_val_ptr);
        }
        return bkeep_mmap_any_in_range(inproc_proc_alloc_base(get_cur_process()),
                                       inproc_proc_alloc_end(get_cur_process()),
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
        /* Patch 0005: ASLR allocations stay inside the current process's own range
         * (its span for a slot process, the execution window otherwise). */
        uintptr_t top = MIN((uintptr_t)g_aslr_addr_top,
                            (uintptr_t)inproc_proc_alloc_end(get_cur_process()));
        ret = bkeep_mmap_any_in_range(inproc_proc_alloc_base(get_cur_process()), (void*)top,
                                      length, prot, flags, file, offset, comment, ret_val_ptr);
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
    /* The PAL calls this upcall from its fault handler, on the faulting
     * thread, in that thread's own PKRU state; the frame-layer probes
     * below read the layer's tables (in the tagged arena), so the call
     * runs with the pool key enabled and the caller's state restored
     * on the way out (patch 0005). */
    uint32_t saved_pkru = inproc_pkru_save_enable();
    struct libos_vma_info vma_info;
    int ret = lookup_vma((void*)addr, &vma_info);
    if (ret < 0) {
        inproc_pkru_restore(saved_pkru);
        return ret;
    }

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
    if (inproc_is_enabled() &&
            (inproc_page_materialized(addr) || inproc_page_unmaterialized(addr))) {
        /* A page of the in-enclave frame layer (patch 0005) whose
         * content lives in its frame-table entry: a materialized page
         * switch-in left sealed. The PAL must resolve its faults through
         * the lazy-page fill upcall (which publishes the page's
         * content from its frame-table entry with EACCEPTCOPY in a
         * single step, and confirms an installed page) instead of
         * committing a zero page, retrying against a protection the
         * hardware does not grant, or propagating to the hook's
         * direct-window fill, which would expose the page's
         * placeholder contents to a concurrent reader and overwrite
         * a concurrent writer. The bit is reported for every such
         * page, installed or still sealed: the decision must not
         * flip while a fill is in flight (the upcall clears the
         * page's sealed bit before the PAL marks the page committed
         * in its tracker), and the materialized bit itself is
         * stable for the whole slice, so a fault racing a publish
         * takes the fill path, serializes on the PAL's fill lock,
         * and is arbitrated by the tracker state the PAL re-reads
         * under it. Unmaterialized pages are not reported here:
         * the fault-protection limit reports no access for them,
         * so their first touches propagate to the fault hook,
         * whose window fill is their only installer. */
        *out_prot_flags |= PAL_PROT_FILL_ON_FAULT;
    }

    ret = 0;
out:
    if (vma_info.file) {
        put_handle(vma_info.file);
    }

    inproc_pkru_restore(saved_pkru);
    return ret;
}

/* The fault-protection-limit upcall (patch 0005): the SGX EDMM fault
 * handler consults it for committed pages before its access check. The
 * frame layer installs a managed page below its VMA's logical protection
 * (a materialized page without write permission) and resolves the
 * resulting faults in `inproc_handle_memfault`; for a sealed
 * materialized page (whose content still lives in its frame-table
 * entry) the limit reports the protection the page's fill will publish
 * it with, so the handler admits the accesses the lazy-page fill can
 * satisfy and propagates the rest. For an unmaterialized page the
 * limit reports no access, so every first touch propagates to the
 * fault hook, the page's only installer. Reporting the logical
 * protection instead would make the handler read such a fault as a
 * fault on a valid, committed page and retry the faulting instruction
 * forever (or, for a lazy page, commit a zero page over the entry's
 * content). With the mode off the VMA protection is returned
 * unchanged. */
static pal_prot_flags_t pal_mem_bkeep_fault_prot_limit(uintptr_t addr,
                                                       pal_prot_flags_t vma_prot) {
    if (!inproc_is_enabled())
        return vma_prot;
    /* Same PAL fault-handler upcall discipline as
     * `pal_mem_bkeep_get_vma_info`: the limit reads the frame layer's
     * tables, so it runs with the pool key enabled (patch 0005). */
    uint32_t saved_pkru = inproc_pkru_save_enable();
    pal_prot_flags_t ret = vma_prot & inproc_pal_prot_limit(addr);
    inproc_pkru_restore(saved_pkru);
    return ret;
}

static int pal_mem_bkeep_fill_lazy_page(uintptr_t addr, uintptr_t fill_addr,
                                        bool page_was_present) {
    /* Same PAL fault-handler upcall discipline as
     * `pal_mem_bkeep_get_vma_info`: the fill reads and writes frame
     * content in the tagged pool, so it runs with the pool key
     * enabled and the faulting thread's state restored on the way
     * out (patch 0005). */
    uint32_t saved_pkru = inproc_pkru_save_enable();
    if (inproc_is_enabled()) {
        /* A page of the in-enclave frame layer (patch 0005) whose
         * content lives in its frame-table entry (a sealed
         * materialized page, an unmaterialized page) is filled from
         * that entry, not from a file: the upcall claims exactly
         * those pages and leaves every other page to the stock
         * dispatch below. */
        bool claimed = false;
        int r = inproc_lazy_fill_upcall(addr, fill_addr, page_was_present, &claimed);
        if (claimed) {
            inproc_pkru_restore(saved_pkru);
            return r;
        }
    }
    struct libos_vma_info vma_info = {0};
    int ret = lookup_vma((void*)addr, &vma_info);
    if (ret < 0) {
        inproc_pkru_restore(saved_pkru);
        return ret;
    }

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
    inproc_pkru_restore(saved_pkru);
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
    struct libos_process* cur;
};

static bool adj_visitor(struct libos_vma* vma, void* visitor_arg) {
    struct adj_visitor_ctx* ctx = visitor_arg;
    bool is_ok = !(vma->flags & (VMA_INTERNAL | VMA_UNMAPPED));
    is_ok &= (vma->prot & ctx->prot) == ctx->prot;
    /* Patch 0005: with several processes' records in the tree (slot
     * form), a range is the caller's user memory only where every
     * record in it is the caller's own: a syscall buffer pointing
     * into another tenant's span must not validate, or the LibOS
     * would copy between the caller and the other tenant's pages.
     * Under the window form the tree holds only the caller's
     * records, so this changes nothing there. */
    if (inproc_is_enabled() && vma->owner && vma->owner != ctx->cur)
        is_ok = false;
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
        .cur = get_cur_process(),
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
        .cur = get_cur_process(),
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

/* INPROC-0003-ALIGN: with patch 0005 enabled in the window form, the tree holds
 * only the active process's records (plus LibOS-internal ones, which the filters
 * above exclude), so this dump is inherently scoped to the calling process.
 * `execve` relies on this; patch 0005 does not change the dump itself or the
 * patch 0003 loading path that consumes its result. In the slot form several
 * processes' records stand in the tree at once, and `execve` uses the
 * owner-scoped dump below instead. */
int dump_all_vmas(bool include_unmapped, struct libos_vma_info** out_infos, size_t* out_count) {
    return dump_vmas_in_range(/*begin=*/0, /*end=*/UINTPTR_MAX, include_unmapped, out_infos,
                              out_count);
}

static bool vma_filter_owner(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));
    struct libos_process* proc = arg;
    if (vma->flags & VMA_INTERNAL)
        return false;
    return vma->owner == proc;
}

static bool vma_filter_owner_mapped(struct libos_vma* vma, void* arg) {
    assert(spinlock_is_locked(&vma_tree_lock));
    if (vma->flags & VMA_UNMAPPED)
        return false;
    return vma_filter_owner(vma, arg);
}

int dump_all_vmas_for_process(struct libos_process* proc, bool include_unmapped,
                              struct libos_vma_info** out_infos, size_t* out_count) {
    return dump_vmas(out_infos, out_count, /*begin=*/0, /*end=*/UINTPTR_MAX,
                     include_unmapped ? vma_filter_owner : vma_filter_owner_mapped,
                     /*arg=*/proc);
}

/* Whether any VMA record intersecting `[begin, end)` belongs to a
 * process other than `cur` (patch 0005, slot form): mapping
 * operations of one tenant must never remove, overwrite or
 * reprotect another tenant's records now that all tenants' records
 * stand in one tree. Records with no owner (LibOS-internal) are not
 * foreign. The caller holds `vma_tree_lock`. Under the window form
 * the tree holds only the caller's records, so this never fires
 * there. */
static bool inproc_range_has_foreign(uintptr_t begin, uintptr_t end,
                                     struct libos_process* cur) {
    struct libos_vma* vma = _lookup_vma(begin);
    while (vma && vma->begin < end) {
        if (vma->owner && vma->owner != cur)
            return true;
        vma = _get_next_vma(vma);
    }
    return false;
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

    if (inproc_is_enabled() && vma->owner && vma->owner != get_cur_process()) {
        /* Another tenant's record (patch 0005, slot form): its pages
         * are not this process's to discard. */
        ctx->error = -EACCES;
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
        int ret = inproc_protect_tracked((void*)zero_start, zero_end - zero_start,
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
        int ret = inproc_protect_tracked((void*)zero_start, zero_end - zero_start, pal_prot);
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
        ret = inproc_protect_tracked((void*)prot_begin, prot_end - prot_begin,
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
        int protect_ret = inproc_protect_tracked((void*)prot_begin, prot_end - prot_begin,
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
        ret = inproc_protect_tracked(vma_info->addr, vma_info->valid_length,
                                      LINUX_PROT_TO_PAL(vma_info->prot, vma_info->flags));
        if (ret < 0)
            BUG();
    }
    if (vma_info->length - vma_info->valid_length) {
        ret = inproc_protect_tracked(vma_info->addr + vma_info->valid_length,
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
        ret = inproc_protect_tracked((void*)zero_begin, zero_end - zero_begin,
                                      pal_prot_writable);
        if (ret < 0)
            return pal_to_unix_errno(ret);
    }

    memset((void*)zero_begin, 0, zero_end - zero_begin);

    if (pal_prot != pal_prot_writable) {
        /* The protection refresh that follows in `refresh_mappings_on_file` derives
         * the final protections from the new file size; restoring the VMA's own
         * protection here is only the interim state until it runs. */
        int protect_ret = inproc_protect_tracked((void*)zero_begin, zero_end - zero_begin,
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
        /* No mappings to refresh, but inproc cache frames of this file
         * may still be live (they outlive the mappings that adopted
         * them); the write retires them the same way. */
        if (reload_file_contents)
            inproc_file_write_notify(hdl->inode, reload_begin, reload_end - reload_begin);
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

    /* The stock refresh above covers shared emulated mappings only
     * (its reload filter excludes MAP_PRIVATE) and page-cache VMAs
     * not at all; the inproc frame layer holds snapshots of this
     * file's pages in private mappings, which this write has just
     * made stale. Retire them now, after the refresh's protection
     * pass, so nothing in this write re-exposes a reset page. */
    inproc_file_write_notify(hdl->inode, reload_begin, reload_end - reload_begin);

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
 * footprint. Switch-out copies only dirty pages (pages
 * written since their backing was last synced, tracked by a per-page dirty
 * bit) plus frames that have no pool home yet, and leaves the outgoing
 * process's window ranges allocated: switch-in reconciles the incoming
 * process's table against the content the outgoing left in the window
 * (a page already holding the incoming's content stays as it is, a page
 * whose incoming content has a pool home is overwritten with a plain copy,
 * any other materialized page is released singly and faults in on first
 * touch through the fault path). A parked process's ranges are released
 * on demand, where a fresh allocation actually collides with one (see
 * `inproc_pal_alloc`). A page filled by the fault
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
    /* A file frame whose file page was rewritten after the frame was
     * filled (see `inproc_file_write_notify`): the frame's content no
     * longer equals the file's. Tables of the process that was active
     * at the write are reset by the notify itself; a parked process's
     * table entries naming this frame are reset at its switch-in,
     * before any page is installed from it. Cleared when the frame is
     * freed. */
    bool stale;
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
/* Pool pages currently assigned to frames (the bitmap's popcount,
 * maintained at its two write sites). The free path compares the
 * unassigned count against INPROC_POOL_FREE_KEEP: past it, a freed
 * page is uncommitted instead of merely protected to 0, so the
 * pool's committed total tracks the live assigned set plus the
 * keep instead of the high-water of simultaneous assignments
 * (39:152x: the scavenger's release path never uncommits, and the
 * standing committed total was the pool's high-water, pinned).
 * Re-assignment of an uncommitted page takes the virgin-home path
 * (the allocation call commits it; the PAL's free tolerates a page
 * that was never committed, and its commit funnel births the page
 * under the pool's key exactly as at first assignment). */
static size_t g_pool_used;
#define INPROC_POOL_FREE_KEEP 8192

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

/* A tracking record's committed-chunk bitmap (see the
 * demand-commit note at the seal bitset): one bit per chunk of
 * the record's managed pages, born zero in the frame arena. */
static uint8_t* rec_commit_bitmap(size_t pages) {
    size_t chunks = (pages + REC_CHUNK_PAGES - 1) / REC_CHUNK_PAGES;
    size_t bytes = (chunks + 7) / 8;
    uint8_t* bits = inproc_arena_alloc_locked(bytes);
    if (bits)
        memset(bits, 0, bytes);
    return bits;
}

int inproc_frames_init(void* pool_base, size_t pool_size) {
    /* The frame pool takes the storage zone from its base, the arena the tail.
     * The zone's base is the first page of per-process content storage: pool
     * pages stand at PAL_PROT_READ whenever the LibOS is not copying through
     * them (a copy opens its page, or the pool's used prefix, writable and
     * closes it back to read-only; a freed pool page is protected to 0 until
     * its next assignment reopens it), so a direct application write to a
     * pool page faults. The arena must stay mapped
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
    g_psealed_base = (uintptr_t)inproc_window_base();
    g_psealed_pages = ((uintptr_t)inproc_window_end() - g_psealed_base) / PAGE_SIZE;
    /* The three tracking records are set up, not allocated: each
     * keeps the base of the span the layout carved for it and a
     * committed-chunk bitmap in the frame arena, and its chunks
     * are committed on first write (see the demand-commit note at
     * the seal bitset). The setup therefore commits nothing at any
     * enclave size, and every page starts in the record's void
     * state without a clearing pass. */
    g_psealed_bits = inproc_psealed_storage_base();
    if (!g_psealed_bits || inproc_psealed_storage_size() < (g_psealed_pages + 7) / 8)
        return -ENOMEM;
    g_psealed_alloc_bytes = ALLOC_ALIGN_UP((g_psealed_pages + 7) / 8);
    g_psealed_commit = rec_commit_bitmap(g_psealed_pages);
    if (!g_psealed_commit)
        return -ENOMEM;
    /* The residency record, set up like the bitset's (see the
     * record's comment at the top of this file). */
    g_res_base = (uintptr_t)inproc_window_base();
    g_res_pages = ((uintptr_t)inproc_window_end() - g_res_base) / PAGE_SIZE;
    g_res_words = inproc_res_storage_base();
    if (!g_res_words || inproc_res_storage_size() < g_res_pages * sizeof(uint64_t))
        return -ENOMEM;
    g_res_alloc_bytes = ALLOC_ALIGN_UP(g_res_pages * sizeof(uint64_t));
    g_res_commit = rec_commit_bitmap(g_res_pages);
    if (!g_res_commit)
        return -ENOMEM;
    /* The current-key record, set up like the residency record's
     * (zero is its unknown value; see the record's comment at the
     * top of this file). */
    g_key_base = (uintptr_t)inproc_window_base();
    g_key_pages = ((uintptr_t)inproc_window_end() - g_key_base) / PAGE_SIZE;
    g_key_bytes = inproc_key_storage_base();
    if (!g_key_bytes || inproc_key_storage_size() < g_key_pages)
        return -ENOMEM;
    g_key_alloc_bytes = ALLOC_ALIGN_UP(g_key_pages);
    g_key_commit = rec_commit_bitmap(g_key_pages);
    if (!g_key_commit)
        return -ENOMEM;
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
            g_pool_used++;
            return (int32_t)i;
        }
    }
    return -1;
}

/* The caller holds `g_frame_lock`. */
static void inproc_pool_free_locked(int32_t idx) {
    g_pool_bitmap[idx / 8] &= ~(1u << (idx % 8));
    g_pool_used--;
    void* page = (void*)(g_pool_base + (size_t)idx * PAGE_SIZE);
    if (g_pool_pages - g_pool_used > INPROC_POOL_FREE_KEEP &&
            inproc_free_tracked(page, PAGE_SIZE) == 0)
        return;
    (void)inproc_protect_tracked(page, PAGE_SIZE, 0);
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
    g_frames[id].stale = false;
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
        g_frames[id].stale = false;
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
    /* Only the home index is read under `g_frame_lock`; the copy itself
     * runs unlocked. A frame's home is assigned once and freed only
     * when the frame's last table reference drops, and every fill is
     * made on behalf of a table that names the frame, so the home is
     * stable for the copy's whole duration. Holding the lock across
     * the copy is worse than unnecessary: if the destination access
     * faults (a page the table marks materialized but the PAL has not
     * committed, or a protection change still pending acceptance),
     * the fault handler needs `g_frame_lock` to resolve the frame,
     * and the copy would deadlock against itself (measured at a slot
     * fork, round 39:208x Item 9). */
    spinlock_lock(&g_frame_lock);
    int32_t pp = g_frames[id].pool_page;
    spinlock_unlock(&g_frame_lock);
    if (pp < 0) {
        log_error("inproc: materializing frame %d without a pool home", id);
        memset((void*)w, 0, PAGE_SIZE);
        return 0;
    }
    /* Pool pages stand readable (see `inproc_frames_init`), so the copy
     * is a plain read of the home page. */
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    memcpy((void*)w, (void*)s, PAGE_SIZE);
    return 0;
}

/* Copies the window page `w` into the frame's pool home, allocating the home first
 * if the frame has none. The home page is opened writable for the copy and
 * closed back to the pool's standing read-only protection. The caller
 * holds `g_frame_lock`. */
static int inproc_copy_to_frame_locked(int32_t id, uintptr_t w) {
    int32_t pp = g_frames[id].pool_page;
    if (pp < 0) {
        pp = inproc_pool_alloc_locked();
        if (pp < 0) {
            return -ENOMEM;
        }
        g_frames[id].pool_page = pp;
    }
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = inproc_alloc_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        return pal_to_unix_errno(ret);
    }
    memcpy((void*)s, (void*)w, PAGE_SIZE);
    (void)inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ);
    return 0;
}

static int inproc_copy_to_frame(int32_t id, uintptr_t w) {
    /* The home index is resolved under `g_frame_lock`; the PAL calls
     * and the copy run unlocked, for the reason given in
     * `inproc_copy_from_frame`: the copy reads the owner's live page,
     * that read can fault, and the fault handler needs the frame
     * lock. The frame is kept alive by the caller's table reference,
     * so its home cannot be freed or reassigned during the copy. The
     * batched switch-out sync keeps the fully locked form
     * (`inproc_copy_to_frame_locked`), whose copies are of pages the
     * sync itself just walked as present. */
    spinlock_lock(&g_frame_lock);
    int32_t pp = g_frames[id].pool_page;
    if (pp < 0) {
        pp = inproc_pool_alloc_locked();
        if (pp >= 0)
            g_frames[id].pool_page = pp;
    }
    spinlock_unlock(&g_frame_lock);
    if (pp < 0)
        return -ENOMEM;
    uintptr_t s = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = inproc_alloc_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    memcpy((void*)s, (void*)w, PAGE_SIZE);
    (void)inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ);
    return 0;
}

static void inproc_dirty_set(struct libos_vma* vma, size_t idx, bool on);

/* Batched pool copies for the switch-out sync (patch 0005). The sync
 * copies each changed page of the outgoing process into its frame's
 * pool home, and the per-page form above pays two PAL protection
 * operations per page for the home alone (open it writable, close it
 * back to read-only), each at the per-page EDMM price: at node
 * footprint that is the sync's dominant term (measured about 40
 * microseconds per copy over 1,400 to 1,800 copies per switch-out,
 * 39:85x). The batch below collects the sync loop's copies per
 * record and applies the two protection operations once per run of
 * consecutive pool homes instead of once per page: the run's homes
 * are opened writable with one call, the copies run, and one call
 * closes the run back to read-only. Runs are split by the home's
 * state at collect time, because the opening operation differs: a
 * home the frame already held stands committed at the pool's
 * standing read-only protection, so a protection call opens it; a
 * home assigned in this flush can stand uncommitted (never used) or
 * protected to 0 (recycled), so the allocation call opens it, with
 * the protection call behind it for the already-committed case. A
 * run whose range opening fails falls back to the per-page form for
 * its pages, so the batch never changes what a copy does, only how
 * many PAL calls the openings and closings take. The table updates
 * the per-page form performs after a successful copy (naming a fresh
 * frame in the page's slot, clearing the page's dirty bit) are
 * applied at the flush for exactly the pages whose copy succeeded.
 * The batch is global state: the switch-out walk is serialized (the
 * arbiter's lock and the tree lock), so no second walk can collect
 * into it concurrently. */
#define INPROC_COPY_BATCH_MAX 256

struct inproc_copy_item {
    struct libos_vma* vma;
    size_t idx;
    int32_t frame;
    int32_t home;
    uintptr_t w;
    bool assign_entry;
    bool home_pre;
    bool done;
};

static struct inproc_copy_item g_copy_batch[INPROC_COPY_BATCH_MAX];
static size_t g_copy_batch_len;

/* Copies one run of batch items (positions [begin, end) of the
 * home-sorted `order`): the items' homes are consecutive from the
 * first item's home on and share its collect-time state class.
 * Returns 0 or a negative Unix error; copied items are marked done.
 * The caller holds `g_frame_lock`. */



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

static void inproc_fill_apply_view_at(struct libos_vma* vma, uintptr_t page, uintptr_t dest) {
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
    memset((void*)(dest + (from - page)), 0, page + PAGE_SIZE - from);
}

static void inproc_fill_apply_view(struct libos_vma* vma, uintptr_t page) {
    inproc_fill_apply_view_at(vma, page, page);
}

/* Fills the page-sized buffer `w` with the content of `vma`'s page `idx`
 * entry: the zero page, the file (for INPROC_ENTRY_FILE), or the entry's
 * frame. `view_base` is the window address the buffer stands for (the
 * buffer itself for a window fill, the faulting window page for a fill
 * into the PAL's bounce page): the view clip is computed against it. */
static int inproc_fill_page_at(struct libos_vma* vma, size_t idx, uintptr_t w,
                               uintptr_t view_base) {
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
        inproc_fill_apply_view_at(vma, view_base, w);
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
    int ret = inproc_alloc_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    int r = inproc_read_file_page(vma, idx, s);
    (void)inproc_protect_tracked((void*)s, PAGE_SIZE, PAL_PROT_READ);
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

/* Word-level access to a page bitvector: page `i` sits at byte
 * `i / 8`, bit `i % 8`, so a little-endian 64-bit load of the bytes
 * covering pages [64k, 64k + 64) puts page `64k + m` at bit `m` of
 * the word. The per-switch walks iterate these words and skip
 * uniform stretches whole: a switch's cost must track the pages
 * that carry state, and a record's footprint is mostly long runs
 * of one class (a reservation's untouched pages, a heap's installed
 * pages), which a per-page bit test pays for one by one. */
static uint64_t inproc_bits_word(const uint8_t* bits, size_t nbytes, size_t word) {
    size_t off = word * sizeof(uint64_t);
    size_t rem = off < nbytes ? nbytes - off : 0;
    uint64_t w = 0;
    if (rem > sizeof(uint64_t))
        rem = sizeof(uint64_t);
    memcpy(&w, bits + off, rem);
    return w;
}

/* Mask of the valid page bits in word `word` of a table of
 * `npages` pages: all ones except in the tail word. */
static uint64_t inproc_bits_valid_mask(size_t npages, size_t word) {
    size_t rem = npages - word * 64;
    if (rem >= 64)
        return ~0ULL;
    return (1ULL << rem) - 1;
}

/* The end of the run of pages of materialized class `mat` that
 * starts at page `i` (whose class is `mat`): whole uniform words
 * are consumed at once, per bit only inside a mixed word. */
static size_t inproc_mat_run_end(struct libos_vma* vma, size_t i, bool mat) {
    size_t npages = vma->inproc_pages_len;
    uint8_t* bits = inproc_mat_bits(vma);
    size_t nbytes = (npages + 7) / 8;
    size_t j = i;
    while (j < npages) {
        size_t word = j / 64;
        uint64_t valid = inproc_bits_valid_mask(npages, word) & (~0ULL << (j % 64));
        uint64_t cls = (mat ? inproc_bits_word(bits, nbytes, word)
                            : ~inproc_bits_word(bits, nbytes, word)) & valid;
        uint64_t gaps = ~cls & valid;
        if (gaps)
            return word * 64 + __builtin_ctzll(gaps);
        j = (word + 1) * 64;
    }
    return npages;
}

/* Index of the first materialized page at or after `from`, or the
 * table's page count when there is none: whole empty words are
 * skipped. Callers iterate a snapshot word at a time; the loops
 * converted to this form never set a materialized bit (the refill
 * only clears the bit of the page it just demoted, behind the
 * iteration cursor), so a snapshot cannot go stale ahead of the
 * cursor. */
static size_t inproc_mat_next(struct libos_vma* vma, size_t from) {
    size_t npages = vma->inproc_pages_len;
    uint8_t* bits = inproc_mat_bits(vma);
    size_t nbytes = (npages + 7) / 8;
    size_t i = from;
    while (i < npages) {
        size_t word = i / 64;
        uint64_t w = inproc_bits_word(bits, nbytes, word) &
                     inproc_bits_valid_mask(npages, word) & (~0ULL << (i % 64));
        if (w)
            return word * 64 + __builtin_ctzll(w);
        i = (word + 1) * 64;
    }
    return npages;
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

/* The sealed bitvector, packed behind the dirty bitvector: a page is
 * sealed when the frame layer itself has made its window page
 * inaccessible (at switch-in for a whole record, in the mprotect
 * reseal and the DONTNEED discard for single pages) and its content
 * lives only in its entry (frame, file or zero page). A sealed page's
 * window content is frame-layer zeros, and no stock channel can
 * populate it: any access faults into `inproc_handle_memfault`,
 * which materializes it and clears the bit at the fill's tail. The
 * presence probe must therefore never mark a sealed page: its
 * protection raise succeeds on the sealed reservation exactly as on
 * a stock-populated page, and marking it would both declare zero
 * content live and unseal the page with the record's protection,
 * stranding the entry's content behind a present page that never
 * faults (the F1 mechanism: ld.so read a zero DT_INIT_ARRAY from a
 * switch-in-sealed page the presnapshot probe had marked). */
static uint8_t* inproc_sealed_bits(struct libos_vma* vma) {
    return inproc_dirty_bits(vma) + (vma->inproc_pages_len + 7) / 8;
}

static void inproc_sealed_set(struct libos_vma* vma, size_t idx, bool on) {
    if (on)
        inproc_sealed_bits(vma)[idx / 8] |= (1u << (idx % 8));
    else
        inproc_sealed_bits(vma)[idx / 8] &= ~(1u << (idx % 8));
}

static bool inproc_sealed_get(struct libos_vma* vma, size_t idx) {
    return !!(inproc_sealed_bits(vma)[idx / 8] & (1u << (idx % 8)));
}

/* Ensures `vma`'s frame table matches its current geometry. A fresh table defaults
 * every page to the zero frame (anonymous) or INPROC_ENTRY_FILE (file-backed), and
 * probes which pages the stock machinery has already populated in the window
 * (their content is live and must be preserved): a protection raise to PAL_PROT_READ
 * succeeds exactly on present pages, the recorded protection is restored right
 * after. When the geometry changed under an existing table (stack growth, in-place
 * shrink), the entries are carried over by address and the ones falling outside
 * are dropped. Only called for the active process's VMAs. */

/* The protection the frame layer installs a page with, in Linux
 * terms, computed from the page's table entry: the VMA protection
 * minus write permission when the page's backing is shared, a file
 * frame or the zero page (the first write then faults back into the
 * fault hook, which promotes, breaks or converts it and marks it
 * dirty). */
static int inproc_entry_install_prot(int vma_prot, int32_t entry) {
    if (entry == 0 || (entry > 0 && (inproc_frame_refcount(entry) >= 2 ||
                                     inproc_frame_is_file(entry))))
        vma_prot &= ~PROT_WRITE;
    return vma_prot;
}

/* The presence probe: marks the materialized bit of every page of `table`
 * that the stock machinery has already populated in the window. The caller
 * guarantees the record's protection is not PROT_NONE (a PROT_NONE page
 * probes as present at the host but holds no accessible content, bug 21).
 * A page the frame layer has sealed is never probed: the raise succeeds
 * on its reservation exactly as on a populated page, but its window
 * holds zeros and its content lives in its entry, so marking it would
 * declare the zeros live and the restore would unseal it (see
 * `inproc_sealed_bits`). */
static void inproc_probe_table(struct libos_vma* vma, int32_t* table, size_t npages,
                               bool skip_file, bool skip_sealed, bool skip_materialized) {
    /* A page-cache record's pages are populated by the cache, not by
     * the frame layer: marking them materialized here would hand them
     * to the frame layer's fills (the lazy-fill upcall claims any
     * materialized page), freezing cache content into frames the
     * cache is the content home of its pages and keeps them coherent
     * itself, so the probe leaves such a record's table untouched. */
    if (vma->flags & VMA_PAGECACHE)
        return;
    uint8_t bv[512 / 8];
    uint8_t* sealed = (uint8_t*)(table + npages) + 2 * ((npages + 7) / 8);
    size_t nbytes = (npages + 7) / 8;
    size_t marked = 0;
    for (size_t base = 0; base < npages; base += 512) {
        size_t chunk = MIN(npages - base, (size_t)512);
        memset(bv, 0, sizeof(bv));
        PalGetLazyCommitPages(vma->begin + base * PAGE_SIZE, chunk * PAGE_SIZE, bv);
        /* The three skip tests are pure bit tests, so they are
         * combined into one skip word per 64 pages and only the
         * pages no test claims reach the per-page body below: a
         * lazily committed page (no content), a frame-layer sealed
         * page (window holds zeros) and, on the reprobe form, an
         * already materialized page (the probe only sets bits). */
        for (size_t woff = 0; woff < chunk; woff += 64) {
            size_t wlen = MIN(chunk - woff, (size_t)64);
            uint64_t valid = wlen == 64 ? ~0ULL : (1ULL << wlen) - 1;
            uint64_t skip = inproc_bits_word(bv, sizeof(bv), woff / 64);
            if (skip_sealed)
                skip |= inproc_bits_word(sealed, nbytes, (base + woff) / 64);
            if (skip_materialized)
                skip |= inproc_bits_word((uint8_t*)(table + npages), nbytes,
                                         (base + woff) / 64);
            uint64_t todo = ~skip & valid;
            while (todo) {
                size_t k = woff + __builtin_ctzll(todo);
                todo &= todo - 1;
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
                if (inproc_protect_tracked((void*)w, PAGE_SIZE, PAL_PROT_READ) == 0) {
                    ((uint8_t*)(table + npages))[i / 8] |= (1u << (i % 8));
                    marked++;
                    /* A file page of a record that was never writable
                     * in its life holds exactly the file's content
                     * under the segment view (see
                     * `inproc_file_may_diverge`): the dirty default,
                     * which assumes diverged content for any page the
                     * frame layer has not seen, is discharged for it,
                     * so switch-out resolves it to the shared cache
                     * frame like any other clean file page instead of
                     * preserving a private snapshot of identical
                     * content on every switch. */
                    if (table[i] == INPROC_ENTRY_FILE && !vma->inproc_file_may_diverge)
                        ((uint8_t*)(table + npages) + nbytes)[i / 8] &=
                            ~(1u << (i % 8));
                    /* The restore re-applies the page's recorded
                     * protection: the protection the frame layer
                     * installed it with, which for a shared, file-frame
                     * or zero-backed page is below the record's logical
                     * protection. Restoring the logical protection
                     * instead would make such a page writable in the
                     * window while its frame is still shared, and the
                     * owner's later writes would diverge the frame
                     * silently (no fault, no break, no dirty bit). */
                    (void)inproc_protect_tracked(
                        (void*)w, PAGE_SIZE,
                        LINUX_PROT_TO_PAL(inproc_entry_install_prot(vma->prot, table[i]),
                                          vma->flags));
                }
            }
        }
    }
}

/* The reprobe the preservation consumers (the mprotect
 * presnapshot, switch-out, the clone conversion) run before they
 * trust a table's materialized bits. A table goes stale only where
 * the stock machinery can populate a page without the fault path
 * seeing it, and on this PAL that is exactly the stock fill
 * upcall's class: page-cache (file-backed) pages. An anonymous
 * page populates only through the fault hook, which updates the
 * table as it fills, so a probed anonymous table can never go
 * stale again. The one anonymous staleness class is a table
 * created at PROT_NONE and never probed (its pages may have been
 * populated before the protection landed, the exec stack shape);
 * `inproc_table_unprobed` marks exactly that state, and such a
 * table gets the full probe once. A probed file record probes only
 * its unmaterialized pages: the probe only ever sets materialized
 * bits, so a page already marked cannot change, and paying two
 * protection changes per present page of every record on every
 * switch and every mprotect was the crawl this narrowing removes
 * (cost grew with total populated pages instead of the pages that
 * can actually have changed behind the table's back). */
static void inproc_reprobe_table(struct libos_vma* vma) {
    if (!vma->inproc_pages || (vma->flags & VMA_PAGECACHE))
        return;
    if (vma->inproc_table_unprobed) {
        inproc_probe_table(vma, vma->inproc_pages, vma->inproc_pages_len,
                           /*skip_file=*/true, /*skip_sealed=*/true,
                           /*skip_materialized=*/false);
        vma->inproc_table_unprobed = false;
        return;
    }
    if (!vma->file)
        return;
    inproc_probe_table(vma, vma->inproc_pages, vma->inproc_pages_len,
                       /*skip_file=*/false, /*skip_sealed=*/true,
                       /*skip_materialized=*/true);
}

static int inproc_pages_ensure(struct libos_vma* vma) {
    if (vma->file && (vma->prot & PROT_WRITE))
        vma->inproc_file_may_diverge = true;
    size_t npages = inproc_vma_npages(vma);
    if (vma->inproc_pages && vma->inproc_anchor == vma->begin &&
            vma->inproc_pages_len == npages)
        return 0;

    size_t bytes = npages * sizeof(int32_t) + 3 * ((npages + 7) / 8);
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
    /* Sealed bits default to clear: a fresh table's pages were never
     * frame-layer sealed (a record that went through switch-in already
     * has a table, ensured at switch-out). */
    memset((uint8_t*)(table + npages) + 2 * ((npages + 7) / 8), 0, (npages + 7) / 8);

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
            inproc_probe_table(vma, table, npages, /*skip_file=*/false,
                               /*skip_sealed=*/false, /*skip_materialized=*/false);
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
        if (vma->prot && PalPageProtectSupported() && !(vma->flags & VMA_PAGECACHE)) {
            /* Probe only pages the old table did not cover. A covered page
             * may be sealed by the frame layer while this process is
             * resident (its host mapping is PROT_NONE by design, which the
             * protect test reads as present), and probing it would restore
             * the VMA protection afterwards, silently unsealing it with its
             * switch-in zero content while the carry loop below records
             * the page unmaterialized from the old table. The old table's
             * bits are authoritative for covered pages; never touch their
             * host protection here. (Page-cache records are excluded for
             * the reason in `inproc_probe_table`.) */
            for (size_t i = 0; i < npages; i++) {
                uintptr_t w = vma->begin + i * PAGE_SIZE;
                if (w >= old_anchor && w < old_anchor + old_len * PAGE_SIZE)
                    continue;
                if (inproc_protect_tracked((void*)w, PAGE_SIZE, PAL_PROT_READ) == 0) {
                    ((uint8_t*)(table + npages))[i / 8] |= (1u << (i % 8));
                    /* Same dirty-default discharge as the probe in
                     * `inproc_probe_table`, for a page the old table
                     * did not cover (its entry in the new table is
                     * the file default). */
                    if (vma->file && !vma->inproc_file_may_diverge)
                        ((uint8_t*)(table + npages) + (npages + 7) / 8)[i / 8] &=
                            ~(1u << (i % 8));
                    (void)inproc_protect_tracked((void*)w, PAGE_SIZE,
                                                  LINUX_PROT_TO_PAL(vma->prot, vma->flags));
                }
            }
        }
        vma->inproc_table_unprobed = !vma->prot;
        uint8_t* old_bits = (uint8_t*)(old + old_len);
        uint8_t* old_dirty = old_bits + (old_len + 7) / 8;
        uint8_t* old_sealed = old_dirty + (old_len + 7) / 8;
        uint8_t* new_dirty = (uint8_t*)(table + npages) + (npages + 7) / 8;
        uint8_t* new_sealed = new_dirty + (npages + 7) / 8;
        /* Pages the old table did not cover were never sealed under it;
         * covered pages carry their sealed bit over with the rest. */
        memset(new_sealed, 0, (npages + 7) / 8);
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
                if (old_sealed[i / 8] & (1u << (i % 8)))
                    new_sealed[ni / 8] |= (1u << (ni % 8));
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
            (void)inproc_protect_tracked((void*)(vma->begin + i * PAGE_SIZE),
                                          PAGE_SIZE, 0);
            inproc_sealed_set(vma, i, true);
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
    uint8_t* old_sealed = old_dirty + (old_len + 7) / 8;

    size_t llen = (addr - old_vma->begin) / PAGE_SIZE;
    size_t rlen = (new_vma->end - addr) / PAGE_SIZE;
    int32_t* lt = inproc_arena_alloc(llen * sizeof(int32_t) + 3 * ((llen + 7) / 8));
    int32_t* rt = inproc_arena_alloc(rlen * sizeof(int32_t) + 3 * ((rlen + 7) / 8));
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
    memset((uint8_t*)(lt + llen) + 2 * ((llen + 7) / 8), 0, (llen + 7) / 8);
    memset((uint8_t*)(rt + rlen) + 2 * ((rlen + 7) / 8), 0, (rlen + 7) / 8);

    for (size_t i = 0; i < old_len; i++) {
        uintptr_t a = old_anchor + i * PAGE_SIZE;
        bool mat = !!(old_bits[i / 8] & (1u << (i % 8)));
        bool dirty = !!(old_dirty[i / 8] & (1u << (i % 8)));
        bool sealed = !!(old_sealed[i / 8] & (1u << (i % 8)));
        if (a >= old_vma->begin && a < addr) {
            size_t ni = (a - old_vma->begin) / PAGE_SIZE;
            lt[ni] = old[i];
            if (mat)
                ((uint8_t*)(lt + llen))[ni / 8] |= (1u << (ni % 8));
            if (!dirty)
                ((uint8_t*)(lt + llen) + (llen + 7) / 8)[ni / 8] &= ~(1u << (ni % 8));
            if (sealed)
                ((uint8_t*)(lt + llen) + 2 * ((llen + 7) / 8))[ni / 8] |= (1u << (ni % 8));
        } else if (a >= addr && a < new_vma->end) {
            size_t ni = (a - addr) / PAGE_SIZE;
            rt[ni] = old[i];
            if (mat)
                ((uint8_t*)(rt + rlen))[ni / 8] |= (1u << (ni % 8));
            if (!dirty)
                ((uint8_t*)(rt + rlen) + (rlen + 7) / 8)[ni / 8] &= ~(1u << (ni % 8));
            if (sealed)
                ((uint8_t*)(rt + rlen) + 2 * ((rlen + 7) / 8))[ni / 8] |= (1u << (ni % 8));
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
 * frame or file until the copy installs it. Takes no LibOS lock and
 * touches no enclave page content, so a caller may hold
 * `vma_tree_lock` across it. A no-op where the fill-start allocation
 * already found the page committed (its protect made the permissions
 * effective). */
static bool inproc_fill_commit_window_page(uintptr_t page, bool page_was_committed) {
    /* The completion runs for committed pages too, not only for
     * fresh ones: a page the PAL already holds committed may carry
     * the contents of a previous tenant under a protection change
     * that has only pended (an EDMM EMODPE completes at the next
     * fault on that page), so copying into it in place can leave
     * the old contents standing while the tail of the fill records
     * the page as installed (measured: a fork child executed the
     * page of a previous tenant at its return address, 39:14x).
     * Freeing and re-allocating makes the accept complete before
     * the copy in both cases; every caller serves an
     * unmaterialized page, whose contents live in its entry (or in
     * the bounce of the fill), so the free discards nothing. */
    (void)page_was_committed;
    int fr_ret = inproc_free_tracked((void*)page, PAGE_SIZE);
    int al_ret = fr_ret < 0 ? -999
                            : inproc_alloc_tracked((void*)page, PAGE_SIZE,
                                                    PAL_PROT_READ | PAL_PROT_WRITE);
    if (fr_ret < 0)
        return false;
    return al_ret >= 0;
}

/* Acquires a frame-pool page as a fill's bounce buffer and releases
 * it. The pool is LibOS-internal space no application thread can
 * address, so content produced into the bounce is invisible to the
 * process until the fill publishes it into the window page. The
 * caller holds `vma_tree_lock`; the pool allocation takes
 * `g_frame_lock` inside it, the fault handler's nesting order.
 * Acquisition returns 0 when the pool is exhausted; the fill then
 * falls back to producing the content in the window page itself
 * (the raise-first sequence the bounce replaces), which stays
 * correct but reopens the publish window under that resource
 * exhaustion. */
static uintptr_t inproc_fill_bounce_acquire(void) {
    spinlock_lock(&g_frame_lock);
    int32_t pp = inproc_pool_alloc_locked();
    spinlock_unlock(&g_frame_lock);
    if (pp < 0)
        return 0;
    uintptr_t b = g_pool_base + (size_t)pp * PAGE_SIZE;
    int ret = inproc_alloc_tracked((void*)b, PAGE_SIZE,
                                    PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)b, PAGE_SIZE,
                                      PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        spinlock_lock(&g_frame_lock);
        inproc_pool_free_locked(pp);
        spinlock_unlock(&g_frame_lock);
        return 0;
    }
    return b;
}

static void inproc_fill_bounce_release(uintptr_t b) {
    int32_t pp = (int32_t)((b - g_pool_base) / PAGE_SIZE);
    spinlock_lock(&g_frame_lock);
    inproc_pool_free_locked(pp);
    spinlock_unlock(&g_frame_lock);
}

/* Fills the window page `page` (index `idx` of `vma`, currently
 * unmaterialized) from its entry's content and installs it with the
 * protection its sharing state requires. Called with `vma_tree_lock`
 * held and returns with it held (the file-adoption path drops and
 * retakes it, re-verifying the record). On success the page's final
 * entry and installed protection are stored in the out parameters.
 * Shared by the fault hook (a first-touch fill) and by
 * `inproc_materialize_range` (a fill ahead of a LibOS write that
 * cannot take a fault).
 *
 * The entry's content is produced into a bounce page first (see
 * `inproc_fill_bounce_acquire`) while the window page stands in its
 * unmaterialized state, and is published only once complete: the
 * publish commits the window page, copies the bounce in and closes
 * with the install protection, all under `vma_tree_lock`. Raising
 * the window page to writable before its content is final (the
 * sequence this replaces) made the interval between the raise and
 * the completing copy observable to the process's other threads: a
 * reader landing in it read the page's pre-fill content, a state
 * the page never logically held, and a writer landing in it had
 * its write silently overwritten by the copy (allocator metadata
 * written by a sibling thread during a heap-growth page's first
 * touch is the measured victim). With production in the bounce, a
 * sibling access during production faults on the still-uncommitted
 * page and serializes through the fault hook, which parks it on
 * `vma_tree_lock` or satisfies it from the installed page once
 * this fill's tail has run. */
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
    uintptr_t bounce = inproc_fill_bounce_acquire();
    uintptr_t dest = bounce ? bounce : page;
    bool page_was_committed = false;
    if (!bounce) {
        /* No bounce available: produce the content in the window
         * page itself, raised first as the fill has always done. */
        int ret = inproc_alloc_tracked((void*)page, PAGE_SIZE,
                                        PAL_PROT_READ | PAL_PROT_WRITE);
        if (ret == PAL_ERROR_STREAMEXIST) {
            page_was_committed = true;
            ret = inproc_protect_tracked((void*)page, PAGE_SIZE,
                                          PAL_PROT_READ | PAL_PROT_WRITE);
        }
        if (ret < 0) {
            return false;
        }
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
        (void)inproc_file_adopt_fault(vma, idx, &aframe);
        spinlock_lock(&vma_tree_lock);
        if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                idx >= vma->inproc_pages_len) {
            if (bounce)
                inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            return false;
        }
        if (inproc_mat_get(vma, idx) && !inproc_sealed_get(vma, idx)) {
            /* A sibling thread filled this same page while our lock
             * was dropped and completed its fill tail. The page is
             * installed (materialized and no longer sealed; a page
             * materialized by an earlier slice but not yet reinstalled
             * in this one is still sealed, and this fill is the one
             * installing it) and satisfies the fault; touch nothing. */
            if (bounce)
                inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            inproc_fill_outs_satisfied(vma, idx, entry_out, prot_out);
            return true;
        }
        /* With no bounce, complete the page's PAL-level commit only
         * now, under the retaken lock and after the materialized
         * re-check above: the commit frees and re-allocates the
         * page, which discards nothing while the page is
         * unmaterialized (its content lives in its entry), but a
         * sibling fill may have published the page during the
         * dropped-lock window above, and freeing a published page
         * would destroy the state its fill tail just installed while
         * the table keeps calling the page materialized. Running the
         * commit here makes the re-check and the commit atomic
         * against sibling fills (every fill tail runs under this
         * lock), and the copy below still runs on a page whose
         * permissions are already effective and never faults: the
         * commit helper's PAL calls take no LibOS lock and touch no
         * enclave page content, exactly as in the frame branch
         * below. With a bounce, the production below does not touch
         * the window page at all, and the publish after it performs
         * the same commit under the same lock hold, after the same
         * re-checks, so the atomicity argument is unchanged. */
        if (!bounce && !inproc_fill_commit_window_page(page, page_was_committed)) {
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
             * the fill's target across the dropped window; if a
             * sibling completed the page meanwhile, the read's result
             * is discarded by the materialized re-check below. (With
             * a bounce the read lands in the bounce, which no sibling
             * can observe or disturb; without one it lands in the
             * window page, and the sibling's closing protect turns
             * the read's tail into a short or failed copy, never
             * into a signal: the copy is the kernel's.) */
            spinlock_unlock(&vma_tree_lock);
            int fr = inproc_fill_page_at(vma, idx, dest, page);
            spinlock_lock(&vma_tree_lock);
            if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                    idx >= vma->inproc_pages_len) {
                if (bounce)
                    inproc_fill_bounce_release(bounce);
                cur_thread->inproc_fill_depth--;
                return false;
            }
            if (inproc_mat_get(vma, idx) && !inproc_sealed_get(vma, idx)) {
                if (bounce)
                    inproc_fill_bounce_release(bounce);
                cur_thread->inproc_fill_depth--;
                inproc_fill_outs_satisfied(vma, idx, entry_out, prot_out);
                return true;
            }
            if (fr < 0) {
                if (bounce)
                    inproc_fill_bounce_release(bounce);
                cur_thread->inproc_fill_depth--;
                return false;
            }
            entry = vma->inproc_pages[idx];
        } else if (inproc_fill_page_at(vma, idx, dest, page) < 0) {
            /* Adoption resolved the page to a frame (ours or the
             * winning sibling's): produce its content into the
             * fill's target here, under the lock, so the production
             * and this fill's publish are mutually exclusive with
             * every other fill of the same page.
             * `inproc_fill_page_at` applies the segment view clip
             * when the frame is a shared cache frame, whose content
             * is the raw file page (see `inproc_fill_page`). */
            if (bounce)
                inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            return false;
        }
    } else {
        /* A frame or zero entry: this fill's production allocates
         * nothing and reads no file, so unlike the file branch it
         * needs no lock drop, and it must not have one. Run the
         * whole fill under the lock the caller already holds: the
         * record cannot change shape under the held lock, so no
         * re-verification or sibling-completed re-check applies
         * here. With no bounce, the commit completion runs first,
         * as before: its PAL calls take no LibOS lock and touch no
         * enclave page content, and the production then runs on a
         * page whose permissions are already effective and never
         * faults. With a bounce the production does not touch the
         * window page, and the commit completion moves to the
         * publish below. */
        if (!bounce && !inproc_fill_commit_window_page(page, page_was_committed)) {
            cur_thread->inproc_fill_depth--;
            return false;
        }
        entry = vma->inproc_pages[idx];
        if (entry == INPROC_ENTRY_FILE) {
            if (bounce)
                inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            return false;
        }
        if (inproc_fill_page_at(vma, idx, dest, page) < 0) {
            if (bounce)
                inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            return false;
        }
    }
    if (bounce) {
        /* Publish: the entry's content is complete in the bounce
         * and the window page still stands in its unmaterialized
         * state, so no thread of the process has observed any part
         * of it. Commit the window page (the same allocation and
         * commit completion the raise-first sequence ran at its
         * start, now under the held lock with the page verified
         * unmaterialized by the re-checks above, so the commit's
         * free discards nothing: the content lives in the bounce),
         * copy the bounce in, and release it; the closing protect
         * and the table tail below complete the install. */
        int ret = inproc_alloc_tracked((void*)page, PAGE_SIZE,
                                        PAL_PROT_READ | PAL_PROT_WRITE);
        bool committed = false;
        if (ret == PAL_ERROR_STREAMEXIST) {
            committed = true;
            ret = inproc_protect_tracked((void*)page, PAGE_SIZE,
                                          PAL_PROT_READ | PAL_PROT_WRITE);
        }
        if (ret < 0 || !inproc_fill_commit_window_page(page, committed)) {
            inproc_fill_bounce_release(bounce);
            cur_thread->inproc_fill_depth--;
            return false;
        }
        memcpy((void*)page, (void*)bounce, PAGE_SIZE);
        inproc_fill_bounce_release(bounce);
    }
    cur_thread->inproc_fill_depth--;
    inproc_mat_set(vma, idx, true);
    /* The page's content is live in the window now; it is no longer a
     * frame-layer sealed reservation. This is the single point where a
     * page becomes materialized, so the sealed bit clears exactly here. */
    inproc_sealed_set(vma, idx, false);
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
    (void)inproc_protect_tracked((void*)page, PAGE_SIZE,
                                  LINUX_PROT_TO_PAL(prot, vma->flags));
    /* The install retags the page to its owner's key (37:0x): from
     * here the page's content is reachable exactly by its owner's
     * user execution. A failed retag leaves the page at its
     * previous tag (the seal, or the owner's own from an earlier
     * install), and the fault hook's key-fault branch retags it on
     * the owner's next touch, so the fill does not fail for it. */
    (void)inproc_retag_tracked((void*)page, PAGE_SIZE,
                                LINUX_PROT_TO_PAL(prot, vma->flags),
                                inproc_tag_key(vma->owner));
    *entry_out = entry;
    *prot_out = prot;
    return true;
}

/* Whether the page containing `addr` is a materialized page of a
 * managed record (the attached tree holds only the active process's
 * records): the set the bookkeeping info reports with
 * PAL_PROT_FILL_ON_FAULT, so the PAL routes the page's faults through
 * the lazy-page fill upcall below. The set is every materialized page,
 * not only the ones switch-in left sealed: see the comment in
 * `pal_mem_bkeep_get_vma_info` for why the sealed bit must not gate
 * this decision. */
static bool inproc_page_materialized(uintptr_t addr) {
    uintptr_t page = addr & ~(uintptr_t)(PAGE_SIZE - 1);
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(page);
    bool mat = false;
    if (vma && is_addr_in_vma(page, vma) && inproc_vma_managed(vma) && vma->inproc_pages) {
        size_t idx = (page - vma->begin) / PAGE_SIZE;
        mat = inproc_mat_get(vma, idx);
    }
    spinlock_unlock(&vma_tree_lock);
    return mat;
}

/* Whether the page containing `addr` is an unmaterialized page of a
 * managed record with a frame table, for the bookkeeping info's
 * PAL_PROT_FILL_ON_FAULT report. The set is empty in the current
 * shape: an unmaterialized page is not filled through the PAL's
 * lazy-page fill, because that publish exposed the fill to the
 * SGX-only failure the bisect convicted (see the log of record);
 * its first touch instead propagates to the fault hook through the
 * fault-protection limit's no-access report for unmaterialized
 * pages, and the hook's window fill installs it from its entry
 * (see `inproc_fill_unmaterialized`). The predicate stays as the
 * report's second operand so the routing decision lives in one
 * place: the limit. */
static bool inproc_page_unmaterialized(uintptr_t addr) {
    uintptr_t page = addr & ~(uintptr_t)(PAGE_SIZE - 1);
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(page);
    bool unmat = false;
    if (vma && is_addr_in_vma(page, vma) && inproc_vma_managed(vma) && vma->inproc_pages)
        unmat = false;
    spinlock_unlock(&vma_tree_lock);
    return unmat;
}

/* The lazy-page fill upcall's in-enclave branch (patch 0005): the PAL
 * calls it for a fault on a page the bookkeeping info reported with
 * PAL_PROT_FILL_ON_FAULT, with the faulting page still pending (added
 * by the host, not yet accepted, so no thread can observe it). It
 * claims the pages of a managed record whose content lives in their
 * frame-table entry: the materialized pages switch-in left sealed.
 * (Unmaterialized pages are not claimed: their first touches never
 * reach this upcall, they propagate to the fault hook through the
 * fault-protection limit; the claim branch for them is disabled in
 * the code below.) For those,
 * the page's content lives in its frame-table entry, and this
 * function writes that content into the PAL's bounce page
 * (`fill_addr`); the PAL then publishes it into the faulting page
 * together with the page's install protection in a single
 * EACCEPTCOPY step, so the page is never observable with placeholder
 * contents. The bookkeeping tail mirrors
 * `inproc_fill_unmaterialized`'s (the entry refreshed by adoption,
 * the sealed bit cleared, the dirty state derived from the install
 * protection). Any other page is left unclaimed, for the stock file
 * fills in `pal_mem_bkeep_fill_lazy_page`.
 *
 * With `page_was_present` set, the PAL found the page already
 * committed under its fill lock: a sibling published it first, and the
 * table finalization below is all that remains to confirm. A negative
 * return fails the fill: the PAL returns the page to the lazy state
 * and propagates the fault to the fault hook, which resolves it
 * against the then-current table state. */
static int inproc_lazy_fill_upcall(uintptr_t addr, uintptr_t fill_addr, bool page_was_present,
                                   bool* claimed) {
    *claimed = false;
    uintptr_t page = addr & ~(uintptr_t)(PAGE_SIZE - 1);
    struct libos_thread* cur_thread = get_cur_thread();

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(page);
    if (!vma || !is_addr_in_vma(page, vma) || !inproc_vma_managed(vma) ||
            !vma->inproc_pages) {
        spinlock_unlock(&vma_tree_lock);
        return 0;
    }
    /* A page-cache record's pages are filled by the cache's own fill
     * (the stock dispatch below), never from a frame-table entry: the
     * cache is their content home. Decline even a page some earlier
     * state marked materialized. */
    if (vma->flags & VMA_PAGECACHE) {
        spinlock_unlock(&vma_tree_lock);
        return 0;
    }
    size_t idx = (page - vma->begin) / PAGE_SIZE;
    if (!inproc_mat_get(vma, idx)) {
        /* Unmaterialized pages are never claimed here: their first
         * touches propagate to the fault hook (the fault-protection
         * limit reports no access for them), and trusted records
         * must decline in any case, since the trusted fill in the
         * stock dispatch below is their only legitimate filler.
         * The claim code below the decline is disabled. */
        if (true) {
            spinlock_unlock(&vma_tree_lock);
            return 0;
        }
        /* An unmaterialized page: this upcall claims it too, so its
         * first touch is filled from its frame-table entry and
         * published through the bounce page like a sealed page's
         * reinstall, instead of reaching the fault hook's window
         * fill (see `pal_mem_bkeep_get_vma_info`). */
        *claimed = true;
        if (page_was_present) {
            /* The PAL found the page already committed: a leftover
             * committed reservation (the mprotect reseal and the
             * dontneed discard leave unmaterialized pages committed
             * at PROT_NONE), for which no pending page exists for
             * the PAL to publish into. Install it through the window
             * fill, whose production runs in its own bounce page;
             * the fill is called with the lock held and returns
             * with it held. */
            int32_t e;
            int p;
            bool ok = inproc_fill_unmaterialized(vma, idx, page, &e, &p);
            spinlock_unlock(&vma_tree_lock);
            return ok ? 0 : -EIO;
        }
        /* The page is pending. Mark it sealed (its content lives
         * in its entry and the window page is a reservation: the
         * state switch-in, the mprotect reseal and the dontneed
         * discard all leave an unmaterialized page in) and run the
         * sealed page's production and bookkeeping tail below
         * verbatim: the disagreement check reads the bit just set,
         * a sibling install during the file branch's dropped-lock
         * production clears the bit again and is detected the same
         * way, and the tail installs the page (materialized bit
         * set, sealed bit cleared, dirty derived from the install
         * protection). */
        inproc_sealed_set(vma, idx, true);
    }
    *claimed = true;
    if (page_was_present) {
        if (inproc_sealed_get(vma, idx)) {
            /* A sealed page's content lives in its entry, not in the
             * window: the seal is a hardware protection of 0 on a page
             * the tracker still counts committed (a switch-in
             * reconciliation seals such pages in place, and the
             * mprotect reseal and the dontneed discard leave
             * unmaterialized pages committed the same way). This
             * upcall cannot publish into a committed page, and
             * confirming the page as installed would unseal a page
             * whose hardware still denies every access, so the
             * faulting access would be retried against the seal
             * forever. Fail the fill instead: the fault propagates
             * to the fault hook, whose sealed-page branch installs
             * the page from its entry. */
            spinlock_unlock(&vma_tree_lock);
            return -EINVAL;
        }
        if (!inproc_dirty_get(vma, idx)) {
            /* A clean page's standing bytes are not vouched by
             * their presence either (39:187x): the page can stand
             * installed holding foreign bytes while its frame home
             * holds this process's content, and confirming it here
             * would serve those bytes. Fail the fill instead: the
             * fault propagates to the fault hook, which reinstalls
             * a clean page from its entry before accepting the
             * access. A dirty page's window copy is its only
             * current content and keeps the confirmation below. */
            spinlock_unlock(&vma_tree_lock);
            return -EINVAL;
        }
        /* The page is committed, installed and holds its content:
         * nothing to fill. */
        spinlock_unlock(&vma_tree_lock);
        return 0;
    }
    if (!inproc_sealed_get(vma, idx)) {
        /* The tracker still calls the page lazy but the table calls it
         * installed: the two states are written in the opposite order
         * by every install path, so this is a state this upcall cannot
         * publish for. Fail the fill and let the fault hook resolve
         * the access against the installed page. */
        spinlock_unlock(&vma_tree_lock);
        return -EINVAL;
    }
    int32_t entry = vma->inproc_pages[idx];
    /* A file page beyond the VMA's valid end is beyond EOF: leave it to
     * the stock classification (SIGBUS), exactly as the window fill
     * does. */
    if (entry == INPROC_ENTRY_FILE && page >= vma->valid_end) {
        spinlock_unlock(&vma_tree_lock);
        return -EACCES;
    }
    if (cur_thread)
        cur_thread->inproc_fill_depth++;
    int ret = 0;
    if (entry == INPROC_ENTRY_FILE) {
        /* Resolve the file page to its shared cache frame first, like
         * the window fill: adoption reads the file and may allocate
         * from the LibOS heap, whose growth takes `vma_tree_lock`, so
         * it runs with the lock dropped and the record is re-verified
         * under the retaken lock. */
        spinlock_unlock(&vma_tree_lock);
        int32_t aframe = -1;
        (void)inproc_file_adopt_fault(vma, idx, &aframe);
        spinlock_lock(&vma_tree_lock);
        if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                idx >= vma->inproc_pages_len) {
            ret = -EINVAL;
            goto out;
        }
        if (!inproc_sealed_get(vma, idx)) {
            /* A sibling installed the page while the lock was dropped:
             * fail the fill, the fault hook resolves the access against
             * the installed page. */
            ret = -EINVAL;
            goto out;
        }
        entry = vma->inproc_pages[idx];
        if (entry == INPROC_ENTRY_FILE) {
            /* Adoption produced no frame: read the file page into the
             * bounce page directly, again with the lock dropped (the
             * read may allocate, as above), then re-verify. */
            spinlock_unlock(&vma_tree_lock);
            int fr = inproc_fill_page_at(vma, idx, fill_addr, page);
            spinlock_lock(&vma_tree_lock);
            if (_lookup_vma(page) != vma || !vma->inproc_pages ||
                    idx >= vma->inproc_pages_len) {
                ret = -EINVAL;
                goto out;
            }
            if (!inproc_sealed_get(vma, idx)) {
                ret = -EINVAL;
                goto out;
            }
            if (fr < 0) {
                ret = fr;
                goto out;
            }
            entry = vma->inproc_pages[idx];
        } else if (inproc_fill_page_at(vma, idx, fill_addr, page) < 0) {
            ret = -EIO;
            goto out;
        }
    } else {
        /* A frame or zero entry: the content production allocates
         * nothing and reads no file, so it runs under the held lock,
         * like the window fill's frame branch. */
        if (inproc_fill_page_at(vma, idx, fill_addr, page) < 0) {
            ret = -EIO;
            goto out;
        }
        entry = vma->inproc_pages[idx];
    }
    inproc_mat_set(vma, idx, true);
    inproc_sealed_set(vma, idx, false);
    /* The PAL publishes the page at its install protection on this
     * claim, behind this file's protection calls: record the
     * physical state the publish leaves. */
    inproc_psealed_set(page, false);
    inproc_dirty_set(vma, idx, (inproc_sealed_install_prot(vma, idx) & PROT_WRITE) != 0);
    /* The PAL publishes the page with the key of the host range at
     * its address, which the switch-in walk left at the seal:
     * retag it to the owner's key first, so the published page
     * stands tagged as its owner's install (37:0x). */
    (void)inproc_retag_tracked((void*)page, PAGE_SIZE,
                                LINUX_PROT_TO_PAL(inproc_sealed_install_prot(vma, idx),
                                                  vma->flags),
                                inproc_tag_key(vma->owner));
out:
    if (cur_thread)
        cur_thread->inproc_fill_depth--;
    spinlock_unlock(&vma_tree_lock);
    return ret;
}

/* Materializes every page of [begin, end) that belongs to the current
 * process's managed VMAs and is not yet installed in the window
 * (unmaterialized, or materialized by an earlier slice but still
 * sealed), leaving installed pages and foreign or unmanaged pages
 * untouched. For LibOS writes that run where a fault cannot be taken:
 * signal delivery's frame setup writes the frame onto the app stack
 * from inside the PAL's fault delivery, where the host signal is
 * masked in its own handler, so a fault on a sealed page there kills
 * the instance before the faulting process's own signal is delivered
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
                inproc_vma_managed(vma) && !(vma->flags & VMA_PAGECACHE) &&
                inproc_pages_ensure(vma) == 0) {
            size_t idx = (page - vma->begin) / PAGE_SIZE;
            if (!inproc_mat_get(vma, idx) || inproc_sealed_get(vma, idx)) {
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

/* Reinstalls a materialized, unsealed, non-dirty page of `vma` from
 * its frame-table entry, in place of trusting its standing window
 * bytes. A clean page's content cannot have legitimately diverged
 * from its entry in this tenure (a writable install sets the dirty
 * bit, and every write resolution marks the page dirty as it hands
 * out write access), so the entry is authoritative: the reinstall
 * is content-neutral wherever the standing bytes were the page's
 * own, and corrective wherever they were not. The standing bytes of
 * an unsealed materialized page are not vouched by their presence:
 * a fault serve returned handled over foreign standing bytes whose
 * frame home and records held the process's own content (39:187x,
 * the delivering step of the 39:186x wrong-content class). The
 * reinstall runs through the sealed branch's own install: the page
 * is marked sealed (its content lives in its entry, the state the
 * fill expects) and `inproc_fill_unmaterialized` installs it, with
 * the entry and installed protection returned through the out
 * parameters exactly as that fill leaves them. On failure the page
 * stays sealed, so a later touch retries the install through the
 * fault path instead of consuming the standing bytes, and the
 * caller declines the fault rather than vouching for them. The
 * caller holds `vma_tree_lock`; the fill returns with it held. */
static bool inproc_reinstall_clean_page(struct libos_vma* vma, size_t idx, uintptr_t page,
                                        int32_t* entry_out, int* prot_out) {
    inproc_sealed_set(vma, idx, true);
    return inproc_fill_unmaterialized(vma, idx, page, entry_out, prot_out);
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
    if (vma->flags & VMA_PAGECACHE) {
        /* Page-cache records decline, with one exception. Every page
         * committed at a window address is born under the sealed key
         * (the window's birth registration), a frame-layer fill
         * retags the page it installs to its owner's key as its
         * closing step, and the cache fill publishes through the PAL
         * instead: the publish applies the birth key at the add and
         * no key may be applied to the pending page around it, so a
         * published cache page reaches its first plain touch still
         * standing under the sealed key, and the touch faults on the
         * key. That fault is this hook's to heal, in the same shape
         * as the stale-tag healing for frame-layer pages below: a
         * key fault is by definition on a present page, and the
         * cache vouches for the page's content (a resident entry, or,
         * where the unmap path destroyed the entry of a page it
         * sealed instead of freeing, the page's content checked
         * against the backing by `page_cache_resident_prot`), so
         * retag the page to its owner's key at the entry's current
         * protection and let the access retry. A store the entry's
         * write-back tracking forbids refaults as a plain protection
         * fault and takes the stock re-dirty path from there. Every
         * other fault on a cache record belongs to the cache
         * machinery (its fill upcall, or the stock access-error
         * classification), never to the frame layer, and declines
         * as before. */
        if ((fault_err & INPROC_FAULT_PKEY) &&
                inproc_key_range_is(page, PAGE_SIZE, g_inproc_sealed_pkey)) {
            pal_prot_flags_t cache_prot;
            /* The vouch may read the standing page, which stands under
             * the sealed key: enable the pool key for the call, in the
             * fill upcall's discipline. */
            uint32_t saved_pkru = inproc_pkru_save_enable();
            int vouch = page_cache_resident_prot(page, vma->file,
                                                 (vma->offset + (page - vma->begin)) / PAGE_SIZE,
                                                 vma->prot, vma->flags, &cache_prot);
            inproc_pkru_restore(saved_pkru);
            if (vouch == 0) {
                (void)inproc_retag_tracked((void*)page, PAGE_SIZE, cache_prot,
                                            inproc_tag_key(cur_thread->process));
                spinlock_unlock(&vma_tree_lock);
                return true;
            }
        }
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

    if (fault_err & INPROC_FAULT_PKEY) {
        /* A protection-key fault (37:0x): the access was denied by
         * the key the page stands tagged with; its content and its
         * own protection may both be exactly right. An unsealed
         * page's standing bytes are not on that account this
         * process's own: a page can stand materialized and unsealed
         * holding foreign bytes while its frame home holds this
         * process's content (measured, 39:187x). So a clean
         * (non-dirty) page is healed by reinstalling it from its
         * entry, not by retagging alone: the entry is authoritative
         * for a clean page, so the reinstall changes nothing where
         * the standing bytes were the page's own and corrects them
         * where they were not. A dirty page's window copy is its
         * only current content and keeps the retag-only heal. A
         * write fault then falls through to the write resolution
         * below, which may still have to break a sharing. A sealed
         * or unmaterialized page falls through to the install
         * branches below, whose fills retag as they install. */
        if (inproc_mat_get(vma, idx) && !inproc_sealed_get(vma, idx)) {
            if (!inproc_dirty_get(vma, idx)) {
                int32_t fentry = entry;
                int fprot = 0;
                if (!inproc_reinstall_clean_page(vma, idx, page, &fentry, &fprot))
                    goto out;
                entry = fentry;
            } else {
                (void)inproc_retag_tracked((void*)page, PAGE_SIZE,
                                            LINUX_PROT_TO_PAL(
                                                inproc_sealed_install_prot(vma, idx),
                                                vma->flags),
                                            inproc_tag_key(cur_thread->process));
            }
            if (!(fault_err & INPROC_FAULT_WRITE)) {
                handled = true;
                goto out;
            }
        }
    }

    if (inproc_mat_get(vma, idx)) {
        if (inproc_sealed_get(vma, idx)) {
            /* Materialized by an earlier slice but not yet reinstalled
             * in this one: switch-in re-establishes materialized runs
             * lazily, so the page's content still lives in its entry
             * and the window page is an uncommitted lazy reservation.
             * A first touch within the page's install protection is
             * published by the PAL's lazy-page fill (see
             * `inproc_lazy_fill_upcall`) and never reaches this hook;
             * a fault arrives here when its access exceeds that
             * protection (a write to a shared-backed page, which the
             * resolution below must break first), when the fill failed,
             * or from a direct call that cannot take a fault. Install
             * it through the same fill the unmaterialized path uses
             * (the fill commits the window page, copies the entry's
             * content in and closes with the page's installed
             * protection). A read or fetch fault is satisfied by the
             * install; a write fault falls through to the materialized
             * resolution below with
             * the page installed and the entry refreshed. */
            int32_t fentry = entry;
            int fprot = 0;
            if (!inproc_fill_unmaterialized(vma, idx, page, &fentry, &fprot))
                goto out;
            entry = fentry;
            if (!(fault_err & INPROC_FAULT_WRITE)) {
                handled = true;
                goto out;
            }
        }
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
         * keep the write resolution and declines below.
         * The same fault also arrives when a switch-in reconciliation
         * sealed the page in hardware (protection 0) in an intervening
         * process's slice without changing its content: this table's
         * unsealed bit is then stale, and accepting the access without
         * restoring the protection would fault again on the retry. The
         * page's install protection is therefore re-applied before the
         * access is accepted; on a page already accessible at that
         * protection the call changes nothing.
         * The standing bytes are accepted only where they are the
         * page's current content by construction: a dirty page's
         * window copy is its only current content, and a clean page
         * is reinstalled from its entry first (its entry is
         * authoritative, 39:187x), because an unsealed materialized
         * page can stand holding foreign bytes while its frame home
         * holds this process's content. */
        if (!(fault_err & INPROC_FAULT_WRITE) &&
                (fault_err & INPROC_FAULT_FETCH ? (vma->prot & PROT_EXEC)
                                                : (vma->prot & (PROT_READ | PROT_EXEC)))) {
            if (!inproc_dirty_get(vma, idx)) {
                int32_t fentry = entry;
                int fprot = 0;
                if (!inproc_reinstall_clean_page(vma, idx, page, &fentry, &fprot))
                    goto out;
                entry = fentry;
                handled = true;
                goto out;
            }
            (void)inproc_protect_tracked((void*)page, PAGE_SIZE,
                                          LINUX_PROT_TO_PAL(
                                              inproc_sealed_install_prot(vma, idx),
                                              vma->flags));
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
            (void)inproc_protect_tracked((void*)page, PAGE_SIZE,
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
            (void)inproc_protect_tracked((void*)page, PAGE_SIZE,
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
        (void)inproc_protect_tracked((void*)page, PAGE_SIZE,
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
    if (handled) {
        /* Every resolution this hook returns for a page leaves the
         * page tagged with the current process's key (37:0x): the
         * resolutions above are the events that make the page serve
         * this process's access, and a page can stand materialized
         * and unsealed in the table while carrying a stale tag
         * (a page the stock machinery populated behind the frame
         * layer's back, adopted by the presence probe: it was born
         * under the window's birth key and no frame-layer fill ever
         * installed it). Without the retag such a page's next
         * write faults as a plain protection fault (the key bit is
         * reported only when the page's own protection would have
         * allowed the access), the protection-only resolutions
         * above change nothing for it, and the access loops. The
         * retag carries the page's install protection, which is
         * the protection every resolution above leaves the page
         * at. */
        (void)inproc_retag_tracked((void*)page, PAGE_SIZE,
                                    LINUX_PROT_TO_PAL(
                                        inproc_sealed_install_prot(vma, idx),
                                        vma->flags),
                                    inproc_tag_key(cur_thread->process));
    }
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
/* The protection a sealed materialized page's install publishes it
 * with, in Linux terms: the VMA protection minus write permission when
 * the page's backing is shared, a file frame or the zero page (the
 * first write then faults back into the fault hook, which promotes,
 * breaks or converts it and marks it dirty). Computed identically by
 * the fault-protection limit (which reports it to the PAL as the
 * page's effective protection) and by the lazy-fill upcall's
 * bookkeeping tail (which derives the installed page's dirty state
 * from it). The caller holds `vma_tree_lock`. */
static int inproc_sealed_install_prot(struct libos_vma* vma, size_t idx) {
    return inproc_entry_install_prot(vma->prot, vma->inproc_pages[idx]);
}

/* The protection ceiling the fault-protection-limit upcall may report
 * for the page containing `addr` (patch 0005): the frame layer's
 * installed state for a managed page with a frame table, or all bits
 * set when the frame layer does not manage the page (the upcall then
 * returns the VMA's logical protection unchanged). A materialized
 * page switch-in has not yet reinstalled (it is still sealed: its
 * content lives in its entry) reports the protection its install
 * will publish it with (the VMA protection, minus write permission
 * for a shared, file or zero backing, exactly as the fill computes
 * it): the PAL's access check then admits the accesses the lazy-page
 * fill can satisfy, the fill publishes the page with that protection
 * in a single step, and an access beyond it (a write to a
 * shared-backed page) still propagates to the fault hook for the
 * sharing break. An unmaterialized page reports no access at all:
 * its only installer is the fault hook's window fill, so every
 * first touch propagates to the hook (see the branch below). An
 * installed materialized page is installed without write permission
 * until the fault hook promotes it or breaks its sharing. */
static pal_prot_flags_t inproc_pal_prot_limit(uintptr_t addr) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(addr);
    if (!vma || !is_addr_in_vma(addr, vma) || !inproc_vma_managed(vma) ||
            !vma->inproc_pages || (vma->flags & VMA_PAGECACHE)) {
        /* No frame-layer limit on a page-cache record's pages: the
         * frame layer holds no state for them. */
        spinlock_unlock(&vma_tree_lock);
        return (pal_prot_flags_t)-1;
    }
    size_t idx = (addr - vma->begin) / PAGE_SIZE;
    bool mat = inproc_mat_get(vma, idx);
    bool sealed = mat && inproc_sealed_get(vma, idx);
    pal_prot_flags_t limit;
    if (!mat) {
        /* An unmaterialized page's content lives in its entry, and
         * the only installer of such a page is the fault hook's
         * window fill: the bookkeeping info does not report the
         * page with PAL_PROT_FILL_ON_FAULT, so no PAL fill serves
         * it, and admitting any access here would let the PAL's
         * plain lazy commit publish a zero page over the entry's
         * content. Report no access: the PAL's access check then
         * propagates every first touch of the page to the fault
         * hook, which installs it from its entry. (A materialized
         * page the switch-in left sealed is the opposite case: it
         * is reported fill-on-fault and its limit is the
         * protection its PAL fill publishes it with, below.) */
        limit = 0;
    } else if (sealed) {
        limit = LINUX_PROT_TO_PAL(inproc_sealed_install_prot(vma, idx), vma->flags);
    } else {
        limit = PAL_PROT_READ | PAL_PROT_EXEC;
    }
    spinlock_unlock(&vma_tree_lock);
    return limit;
}

/* Whether the frame layer manages this record: private records inside the
 * span zone (span 0 is the execution window; the other spans are the slot
 * processes' resident address ranges). Records outside the span zone (the
 * LibOS's own image, internal mappings) are instance-global, are never
 * sealed, copied or fault-managed, and stay mapped across switches exactly
 * as in the original mode. */
static bool inproc_vma_managed(struct libos_vma* vma) {
    return vma->inproc_kind == INPROC_VMA_PRIVATE && !(vma->flags & VMA_UNMAPPED) &&
           vma->begin >= (uintptr_t)inproc_span_zone_base() &&
           vma->end <= (uintptr_t)inproc_span_zone_end();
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
             * page. The reprobe covers exactly the pages that can
             * have gone stale (see `inproc_reprobe_table`). */
            inproc_reprobe_table(vma);
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                int32_t entry = vma->inproc_pages[i];
                if ((entry == 0 || entry == INPROC_ENTRY_FILE) &&
                        inproc_mat_get(vma, i) && !inproc_sealed_get(vma, i)) {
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
        if (inproc_vma_managed(vma) && vma->file && (prot & PROT_WRITE))
            vma->inproc_file_may_diverge = true;
        if (inproc_vma_managed(vma) &&
                vma->inproc_pages && inproc_pages_ensure(vma) == 0) {
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                int32_t entry = vma->inproc_pages[i];
                if (!inproc_mat_get(vma, i) || inproc_sealed_get(vma, i)) {
                    /* Unmaterialized pages are re-sealed by
                     * inproc_mprotect_reseal, called from the syscall
                     * wrapper after its own blanket host application (which
                     * runs after this fixup and would undo a seal made
                     * here). A materialized page that is still sealed is
                     * not in the window either: its sharing break and
                     * dirty marking are the fault hook's work at its
                     * install, under the record's then-current
                     * protection. */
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
 * and is materialized by inproc_handle_memfault. The same pass records
 * what the wrapper's application left on the materialized pages (and on
 * managed records that have no table yet): their physical protection is
 * now the mprotect result. Called only from libos_syscall_mprotect, only
 * when the inproc mode is enabled. */
void inproc_mprotect_reseal(uintptr_t begin, uintptr_t end, int prot) {
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _lookup_vma(begin);
    while (vma && vma->begin < end) {
        uintptr_t lo = MAX(begin, vma->begin);
        uintptr_t hi = MIN(end, vma->end);
        if (inproc_vma_managed(vma) && !vma->inproc_pages) {
            /* No table yet: nothing to re-seal, but the wrapper's
             * blanket application just set the physical protection of
             * the whole intersection; record it. */
            inproc_psealed_set_range(lo, hi - lo, prot == 0);
        }
        if (inproc_vma_managed(vma) &&
                vma->inproc_pages && inproc_pages_ensure(vma) == 0) {
            size_t first = (lo - vma->begin) / PAGE_SIZE;
            size_t last = (hi - vma->begin) / PAGE_SIZE;
            for (size_t i = first; i < last; i++) {
                if (inproc_mat_get(vma, i)) {
                    /* The wrapper's blanket application set this
                     * page's physical protection to the mprotect
                     * result; record it. */
                    inproc_psealed_set(vma->begin + i * PAGE_SIZE, prot == 0);
                    continue;
                }
                {
                    uintptr_t page = vma->begin + i * PAGE_SIZE;
                    (void)inproc_protect_tracked((void*)page, PAGE_SIZE, 0);
                    /* The reseal is a tag as well as a protection:
                     * the wrapper's blanket application may leave
                     * the page's protection widened, so the seal is
                     * re-applied physically (and the tracked state
                     * updated by the tracked call), and the sealed
                     * key's tag is re-applied alongside it. */
                    (void)inproc_retag_tracked((void*)page, PAGE_SIZE, 0,
                                                g_inproc_sealed_pkey);
                    inproc_sealed_set(vma, i, true);
                }
            }
        }
        vma = _get_next_vma(vma);
    }
    spinlock_unlock(&vma_tree_lock);
}



/* Re-establishes one page of `vma`'s table as a sealed lazy
 * reservation: the window page is discarded and the page's next
 * touch refaults and refills from its entry. Used by the write
 * notify for pages whose window state the stock refresh's
 * protection pass may have disturbed (see `inproc_file_write_notify`):
 * the pass re-applies the record's protection to its whole range, and
 * on a PAL whose protection change commits the page (the direct PAL:
 * an mprotect over a PROT_NONE reservation) a lazy page comes back
 * as a plain readable zero page while the table still calls it lazy,
 * so the reservation must be laid down again after the pass. The
 * materialized bit is left as it stands: for a materialized page it
 * is what routes the next fault to the frame layer's fill (the
 * bookkeeping info reports PAL_PROT_FILL_ON_FAULT for materialized
 * pages); an unmaterialized page's reservation is the state its
 * switch-in left. Runs under `vma_tree_lock`: the free and the
 * re-allocation are PAL calls only, so a faulting sibling thread
 * blocks on the lock until the reservation stands. */
static void inproc_file_page_reestablish(struct libos_vma* vma, size_t idx) {
    uintptr_t page = vma->begin + idx * PAGE_SIZE;
    int frc = inproc_free_tracked((void*)page, PAGE_SIZE);
    int arc = frc < 0 ? -999 : inproc_alloc_tracked((void*)page, PAGE_SIZE,
                                                    PAL_PROT_LAZYALLOC);
    if (frc < 0 || arc < 0)
        (void)inproc_protect_tracked((void*)page, PAGE_SIZE, 0);
    inproc_sealed_set(vma, idx, true);
    /* The re-established page is a lazy reservation (or stands at
     * protection 0 on the failure path): not accessible either way. */
    inproc_psealed_set(page, true);
}

/* Write coherence for file pages. A file page materialized into the
 * inproc world (a shared file-cache frame, or a resident window page
 * the stock machinery populated) is a snapshot: a later write to the
 * file through the filesystem layer changes the file but not the
 * snapshot, so reads through a mapping would serve the pre-write
 * content indefinitely. Stock Gramine and Linux keep one home for a
 * file page's content (the page cache), where writes and mappings stay
 * coherent; the frame layer must restore that coherence explicitly.
 * Called from `refresh_mappings_on_file` at the end of a successful
 * write of `len` bytes at `offset` to the file behind `inode`, after
 * the stock refresh has re-protected and reloaded the file's
 * mappings: that placement is load-bearing, because the refresh's
 * protection pass re-applies each mapping's recorded protection to
 * its whole range, which disturbs lazy window pages (see
 * `inproc_file_page_reestablish`) and would undo any repair made
 * before it. Nothing after this point in the write path touches the
 * mappings, so the repair below stands until the pages' next touch:
 *
 * - the cache entry of every written page is retired and its frame
 *   marked stale, so future adopters refill from the file and parked
 *   processes drop the frame at their switch-in (see the sweep in
 *   `vma_inproc_switch_in`);
 * - in the active process's tables (the only ones in the tree; a
 *   parked process's tables are handled by the switch-in sweep),
 *   every page naming a stale file frame drops the frame and resets
 *   to the file, and every written page is then repaired in the
 *   window: a page whose window content may be the process's own
 *   writes through the mapping (a writable, dirty file page) is
 *   first converted to a private frame, the same snapshot conversion
 *   the mprotect presnapshot applies to the same state, because a
 *   private snapshot is detached from the file exactly as on Linux;
 *   any other written page is refilled in place from the file (pass
 *   2 below), the same in-place update the stock reload performs on
 *   shared mappings, which no later protection pass can undo because
 *   the page stays a normal committed page holding current content.
 *   Private (already broken) frames are untouched;
 * - every other lazy page of the file's mappings is re-established
 *   as a reservation, undoing the plain commit this write's
 *   protection pass may have laid over it. */
void inproc_file_write_notify(struct libos_inode* inode, uint64_t offset, size_t len) {
    if (!inproc_is_enabled() || !inode || len == 0)
        return;
    uint64_t first = offset / PAGE_SIZE;
    uint64_t last = (offset + len - 1) / PAGE_SIZE;

    /* Retire the cache entries of the written pages and mark their
     * frames stale, serialized against cache fills by
     * `g_file_cache_lock` (the adoption lock): a fill in flight either
     * completed before this (its frame is the one marked) or starts
     * after (and reads the updated file). The cache is keyed by
     * dentry; the written file is identified by its inode, so the
     * scan matches entries through their dentries' inodes. */
    if (g_file_cache) {
        lock(&g_file_cache_lock);
        for (size_t b = 0; b < INPROC_FILE_CACHE_BUCKETS; b++) {
            for (struct inproc_file_cache_entry* e = g_file_cache[b]; e; e = e->next) {
                if (!e->dentry || e->dentry->inode != inode)
                    continue;
                uint64_t pg = e->offset / PAGE_SIZE;
                if (pg < first || pg > last || e->frame <= 0)
                    continue;
                spinlock_lock(&g_frame_lock);
                g_frames[e->frame].stale = true;
                e->frame = -1;
                spinlock_unlock(&g_frame_lock);
            }
        }
        unlock(&g_file_cache_lock);
    }

    /* Pass 1 (under `vma_tree_lock`): reset stale-frame entries in
     * the file's inproc-managed mappings, re-establish their lazy
     * pages, and collect the pages whose window content must be
     * refilled from the file (the written pages, and resident pages
     * that named a stale frame). The refill itself reads the file
     * and so cannot run under this lock (the bug 20 class: a file
     * read may allocate from the LibOS heap, whose growth takes the
     * lock); it runs in pass 2. The target list is sized by the
     * written range; a page that cannot be collected is
     * re-established instead, which is the same repair one touch
     * later through the fault path. */
    struct inproc_refill_target {
        uintptr_t begin;
        size_t idx;
    };
    size_t cap = (size_t)(last - first + 1) * 8 + 64;
    if (cap > 65536)
        cap = 65536;
    struct inproc_refill_target* targets = malloc(cap * sizeof(*targets));
    size_t ntargets = 0;

    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = _get_first_vma();
    while (vma) {
        struct libos_vma* next = _get_next_vma(vma);
        /* Page-cache VMAs are skipped: the cache is the content home
         * of their pages and keeps them coherent itself (the frame
         * layer never adopts their pages, see `vma_inproc_switch_out`). */
        if (vma->file && vma->file->inode == inode && inproc_vma_managed(vma) &&
                !(vma->flags & VMA_PAGECACHE) && inproc_pages_ensure(vma) == 0) {
            inproc_reprobe_table(vma);
            uint64_t vma_first = vma->offset / PAGE_SIZE;
            uint64_t vma_last = vma_first + vma->inproc_pages_len - 1;
            bool overlaps = first <= vma_last && last >= vma_first;
            size_t lo = overlaps ? (size_t)(MAX(first, vma_first) - vma_first) : 0;
            size_t hi = overlaps ? (size_t)(MIN(last, vma_last) - vma_first) : 0;
            for (size_t i = 0; i < vma->inproc_pages_len; i++) {
                int32_t entry = vma->inproc_pages[i];
                bool in_range = overlaps && i >= lo && i <= hi;
                bool reset = false;
                if (entry > 0) {
                    spinlock_lock(&g_frame_lock);
                    bool is_file = g_frames[entry].is_file;
                    bool stale = is_file && g_frames[entry].stale;
                    bool drop = stale || (is_file && in_range);
                    if (drop) {
                        /* A frame that survives this drop (shared with
                         * a parked process, whose table this walk does
                         * not visit) must read as stale at that
                         * process's switch-in sweep. Linked cache
                         * frames are already marked by the cache phase
                         * above; an unlinked file frame (a last-page
                         * snapshot) is reachable only here. A frame
                         * the drop frees has the mark cleared by the
                         * drop itself. */
                        if (in_range)
                            g_frames[entry].stale = true;
                        inproc_frame_drop_locked(entry);
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (!drop) {
                        /* The write does not invalidate this page, but
                         * its protection refresh re-protected the whole
                         * record, which commits a lazy page's
                         * reservation as a readable zero page while the
                         * table still calls it sealed (the file-entry
                         * path below repairs the same state). A lazy
                         * page naming a frame, file or private, is
                         * re-established so its next touch resolves
                         * through the frame again. A resident page
                         * already holds its content. */
                        if (inproc_mat_get(vma, i) && inproc_sealed_get(vma, i) &&
                                vma->prot)
                            inproc_file_page_reestablish(vma, i);
                        continue;
                    }
                    vma->inproc_pages[i] = INPROC_ENTRY_FILE;
                    entry = INPROC_ENTRY_FILE;
                    reset = true;
                }
                if (entry == 0) {
                    /* A zero page outside the written range already
                     * holds its correct content in every window state
                     * (zeros); inside the range the file's new content
                     * is authoritative, so the page re-resolves
                     * through the file like a file entry. */
                    if (!in_range)
                        continue;
                    vma->inproc_pages[i] = entry = INPROC_ENTRY_FILE;
                }
                if (entry != INPROC_ENTRY_FILE)
                    continue;
                bool resident = inproc_mat_get(vma, i) && !inproc_sealed_get(vma, i);
                if (!in_range && !reset) {
                    /* A lazy page outside the written range: only its
                     * window state needs repair (the protection pass
                     * may have committed it); a resident one already
                     * holds this page's current content. */
                    if (!resident && vma->prot)
                        inproc_file_page_reestablish(vma, i);
                    continue;
                }
                if (resident && (vma->prot & PROT_WRITE) &&
                        inproc_dirty_get(vma, i)) {
                    /* The window page may hold the process's own
                     * writes through the mapping: convert it to a
                     * private frame instead of refilling it (the
                     * mprotect presnapshot's conversion of the same
                     * state). On failure fall through to the refill
                     * collection: the page then takes the file's
                     * content, the Linux result for a page the
                     * mapping never broke. */
                    spinlock_lock(&g_frame_lock);
                    int32_t nf = inproc_frame_new_locked();
                    if (nf >= 0) {
                        g_frames[nf].refcount = 1;
                        g_frames[nf].pool_page = -1;
                    }
                    spinlock_unlock(&g_frame_lock);
                    if (nf >= 0 &&
                            inproc_copy_to_frame(nf,
                                                 vma->begin + i * PAGE_SIZE) == 0) {
                        vma->inproc_pages[i] = nf;
                        inproc_dirty_set(vma, i, false);
                        continue;
                    }
                    if (nf >= 0) {
                        spinlock_lock(&g_frame_lock);
                        inproc_frame_drop_locked(nf);
                        spinlock_unlock(&g_frame_lock);
                    }
                }
                if (targets && ntargets < cap) {
                    targets[ntargets].begin = vma->begin;
                    targets[ntargets].idx = i;
                    ntargets++;
                } else if (!resident && vma->prot) {
                    inproc_file_page_reestablish(vma, i);
                }
            }
        }
        vma = next;
    }
    spinlock_unlock(&vma_tree_lock);

    /* Pass 2: refill the collected pages in place from the file,
     * with the lock dropped around each read, like the fault path's
     * file fills: widen the page, read the file page into it, and
     * re-protect it to the protection a fill installs for a
     * file-backed page (the record's protection without write
     * permission: the first write faults back into the hook and
     * breaks the sharing, which is what keeps the page identical to
     * the file by construction). The page is installed afterwards
     * (materialized, unsealed, clean) whatever its state before. A
     * page whose state changed since the collection, or whose
     * refill fails, is re-established as a sealed reservation
     * instead, so its next touch retries through the fault path. */
    struct libos_thread* cur_thread = get_cur_thread();
    for (size_t t = 0; t < ntargets; t++) {
        uintptr_t begin = targets[t].begin;
        size_t idx = targets[t].idx;
        uintptr_t page = begin + idx * PAGE_SIZE;
        spinlock_lock(&vma_tree_lock);
        vma = _lookup_vma(begin);
        if (!vma || vma->begin != begin || !vma->inproc_pages ||
                idx >= vma->inproc_pages_len ||
                vma->inproc_pages[idx] != INPROC_ENTRY_FILE) {
            spinlock_unlock(&vma_tree_lock);
            continue;
        }
        if (inproc_protect_tracked((void*)page, PAGE_SIZE,
                                    PAL_PROT_READ | PAL_PROT_WRITE) < 0) {
            inproc_file_page_reestablish(vma, idx);
            spinlock_unlock(&vma_tree_lock);
            continue;
        }
        if (cur_thread)
            cur_thread->inproc_fill_depth++;
        spinlock_unlock(&vma_tree_lock);
        int fr = inproc_fill_page_at(vma, idx, page, page);
        spinlock_lock(&vma_tree_lock);
        if (cur_thread)
            cur_thread->inproc_fill_depth--;
        vma = _lookup_vma(begin);
        if (vma && vma->begin == begin && vma->inproc_pages &&
                idx < vma->inproc_pages_len &&
                vma->inproc_pages[idx] == INPROC_ENTRY_FILE) {
            if (fr == 0) {
                (void)inproc_protect_tracked(
                    (void*)page, PAGE_SIZE,
                    LINUX_PROT_TO_PAL(vma->prot & ~PROT_WRITE, vma->flags));
                inproc_mat_set(vma, idx, true);
                inproc_sealed_set(vma, idx, false);
                inproc_dirty_set(vma, idx, false);
            } else {
                inproc_file_page_reestablish(vma, idx);
            }
        }
        spinlock_unlock(&vma_tree_lock);
    }
    free(targets);
}



/* The slot fork relocation pass (round 39:208x Item 2). A slot
 * fork copies the parent's image pages verbatim into the child's
 * span, so every absolute pointer the loader embedded in them
 * (GOT entries, relocated data pointers) still names the parent's
 * span, and the child's first library steps dereference such a
 * pointer and die (39:207x Items 27 to 29). The pass re-applies
 * each loaded object's relocations shifted by the span delta,
 * the operation the loader itself performs for a PIE load: for
 * every dynamic relocation whose stored word is a span address,
 * the child's copy of that word is increased by the delta. The
 * object set is every distinct file among the parent's records
 * that stands as a loaded image (a record at file offset 0, an
 * ET_DYN ELF with a PT_DYNAMIC whose address falls inside a
 * record of the same file); the tables (DT_RELA, DT_JMPREL,
 * DT_RELR) are read from the file through its handle, never
 * from the parent's memory, and parsed outside `vma_tree_lock`.
 * Only the classes whose stored word is an absolute address are
 * rewritten (RELATIVE, IRELATIVE, GLOB_DAT, JUMP_SLOT, 64, and
 * RELR targets), each value-guarded to the parent's copied
 * ranges (see `struct inproc_addr_range`); COPY
 * moves data and the TLS types store layout offsets. The pass
 * covers the read-only pages of the copy; the writable pages are
 * carried by the value scan (`inproc_slot_scan_fixup_page`),
 * which also reaches the runtime-stored pointers no table names
 * (the loader's link-map chains and global state, the thread
 * control block, allocator and stdio bookkeeping), so the two
 * together leave no copied page holding a parent-span address
 * (round 39:208x Items 2 and 6). */

struct inproc_reloc_ctx {
    uintptr_t* targets; /* parent VAs of the words to shift, ascending */
    size_t count;
    size_t cap;
    struct libos_handle** handles; /* one reference per parsed object */
    size_t nhandles;
    size_t handles_cap;
};

/* One address range of the parent that shifts with the span: a
 * record the slot clone copies into the child's span (in-span
 * and not a shared-zone record). A copied word is a pointer
 * into the child's copy exactly when its value lies in one of
 * these ranges. The span bounds alone are NOT a sound guard
 * for that test: a span is the PAL user range divided among
 * the spans (from 0x10000, tens of terabytes each), so almost
 * every value a program can hold, including small integers
 * packed two to a word, falls inside it, and shifting such a
 * word corrupts the child's data (a fork child's pipe
 * descriptors, packed in one word on its stack, were shifted
 * this way and its first write failed EBADF). The translation
 * guards, the relocation pass's value guard and the writable
 * page value scan alike, therefore test membership in this
 * set, collected from the parent's records at the clone. The
 * ranges are ascending and non-overlapping (tree order). */
struct inproc_addr_range {
    uintptr_t begin;
    uintptr_t end;
};

static bool inproc_addr_in_ranges(const struct inproc_addr_range* ranges, size_t nranges,
                                  uintptr_t addr) {
    size_t lo = 0, hi = nranges;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (addr < ranges[mid].begin)
            hi = mid;
        else if (addr >= ranges[mid].end)
            lo = mid + 1;
        else
            return true;
    }
    return false;
}

static int inproc_reloc_targets_push(struct inproc_reloc_ctx* ctx, uintptr_t addr) {
    if (ctx->count == ctx->cap) {
        size_t ncap = ctx->cap ? ctx->cap * 2 : 1024;
        uintptr_t* na = malloc(ncap * sizeof(*na));
        if (!na)
            return -ENOMEM;
        if (ctx->targets)
            memcpy(na, ctx->targets, ctx->count * sizeof(*na));
        free(ctx->targets);
        ctx->targets = na;
        ctx->cap = ncap;
    }
    ctx->targets[ctx->count++] = addr;
    return 0;
}

static int inproc_reloc_handles_push(struct inproc_reloc_ctx* ctx, struct libos_handle* hdl) {
    if (ctx->nhandles == ctx->handles_cap) {
        size_t ncap = ctx->handles_cap ? ctx->handles_cap * 2 : 16;
        struct libos_handle** na = malloc(ncap * sizeof(*na));
        if (!na)
            return -ENOMEM;
        if (ctx->handles)
            memcpy(na, ctx->handles, ctx->nhandles * sizeof(*na));
        free(ctx->handles);
        ctx->handles = na;
        ctx->handles_cap = ncap;
    }
    ctx->handles[ctx->nhandles++] = hdl;
    return 0;
}

static void inproc_reloc_release(struct inproc_reloc_ctx* ctx) {
    for (size_t i = 0; i < ctx->nhandles; i++)
        put_handle(ctx->handles[i]);
    free(ctx->handles);
    free(ctx->targets);
    memset(ctx, 0, sizeof(*ctx));
}

/* Reads exactly `size` bytes from `hdl` at file offset `pos`
 * (the fs read may return short counts; a zero read is an error). */
static int inproc_reloc_read(struct libos_handle* hdl, void* buf, size_t size, uint64_t pos) {
    if (!hdl->fs || !hdl->fs->fs_ops || !hdl->fs->fs_ops->read)
        return -ENOSYS;
    size_t done = 0;
    while (done < size) {
        file_off_t p = (file_off_t)(pos + done);
        ssize_t r = hdl->fs->fs_ops->read(hdl, (char*)buf + done, size - done, &p);
        if (r < 0)
            return (int)r;
        if (r == 0)
            return -EIO;
        done += (size_t)r;
    }
    return 0;
}

struct inproc_reloc_load {
    uint64_t offset;
    uint64_t vaddr;
    uint64_t filesz;
};

/* One file-backed record of the parent, snapshotted for the
 * collection (the dynamic-segment placement check reads it). */
struct inproc_reloc_rec {
    struct libos_dentry* dent;
    uintptr_t begin;
    uintptr_t end;
    uint64_t offset;
};

/* Converts an object vaddr to a file offset through the object's
 * PT_LOAD segments; returns false when the vaddr is not file-backed. */
static bool inproc_reloc_vaddr_to_offset(const struct inproc_reloc_load* loads, size_t nloads,
                                         uint64_t vaddr, uint64_t* out) {
    for (size_t i = 0; i < nloads; i++) {
        if (vaddr >= loads[i].vaddr && vaddr - loads[i].vaddr < loads[i].filesz) {
            *out = loads[i].offset + (vaddr - loads[i].vaddr);
            return true;
        }
    }
    return false;
}

/* Processes one relocation table (DT_RELA form) of the object
 * based at `base`: appends the target of every entry whose type
 * stores an absolute address, when the target lies in one of
 * the parent's copied ranges. */
static int inproc_reloc_parse_rela(struct inproc_reloc_ctx* ctx, struct libos_handle* hdl,
                                   const struct inproc_reloc_load* loads, size_t nloads,
                                   uintptr_t base, uint64_t table_vaddr, uint64_t table_size,
                                   uint64_t ent, const struct inproc_addr_range* ranges,
                                   size_t nranges) {
    if (!table_size)
        return 0;
    if (ent != sizeof(elf_rela_t))
        return 0; /* a form this loader does not produce; nothing was applied from it */
    uint64_t off;
    if (!inproc_reloc_vaddr_to_offset(loads, nloads, table_vaddr, &off))
        return -EIO;
    size_t n = (size_t)(table_size / ent);
    elf_rela_t buf[128];
    for (size_t i = 0; i < n; i += ARRAY_SIZE(buf)) {
        size_t chunk = n - i < ARRAY_SIZE(buf) ? n - i : ARRAY_SIZE(buf);
        int ret = inproc_reloc_read(hdl, buf, chunk * sizeof(*buf), off + i * sizeof(*buf));
        if (ret < 0)
            return ret;
        for (size_t j = 0; j < chunk; j++) {
            uint64_t type = ELF_R_TYPE(buf[j].r_info);
            if (type != R_X86_64_RELATIVE && type != R_X86_64_IRELATIVE &&
                    type != R_X86_64_GLOB_DAT && type != R_X86_64_JUMP_SLOT &&
                    type != R_X86_64_64)
                continue;
            uintptr_t target = base + (uintptr_t)buf[j].r_offset;
            if (!inproc_addr_in_ranges(ranges, nranges, target) ||
                    target % sizeof(uint64_t))
                continue;
            ret = inproc_reloc_targets_push(ctx, target);
            if (ret < 0)
                return ret;
        }
    }
    return 0;
}

/* Processes the DT_RELR table of the object based at `base`
 * (packed relative relocations: an even entry is an explicit
 * target offset, an odd entry is a bitmap of 63 targets at the
 * running offset). */
static int inproc_reloc_parse_relr(struct inproc_reloc_ctx* ctx, struct libos_handle* hdl,
                                   const struct inproc_reloc_load* loads, size_t nloads,
                                   uintptr_t base, uint64_t table_vaddr, uint64_t table_size,
                                   uint64_t ent, const struct inproc_addr_range* ranges,
                                   size_t nranges) {
    if (!table_size)
        return 0;
    if (ent != sizeof(elf_addr_t))
        return 0;
    uint64_t off;
    if (!inproc_reloc_vaddr_to_offset(loads, nloads, table_vaddr, &off))
        return -EIO;
    size_t n = (size_t)(table_size / ent);
    elf_addr_t buf[128];
    uint64_t run = 0;
    for (size_t i = 0; i < n; i += ARRAY_SIZE(buf)) {
        size_t chunk = n - i < ARRAY_SIZE(buf) ? n - i : ARRAY_SIZE(buf);
        int ret = inproc_reloc_read(hdl, buf, chunk * sizeof(*buf), off + i * sizeof(*buf));
        if (ret < 0)
            return ret;
        for (size_t j = 0; j < chunk; j++) {
            uint64_t w = (uint64_t)buf[j];
            if (!(w & 1)) {
                uintptr_t target = base + (uintptr_t)w;
                if (inproc_addr_in_ranges(ranges, nranges, target) &&
                        !(target % sizeof(uint64_t))) {
                    ret = inproc_reloc_targets_push(ctx, target);
                    if (ret < 0)
                        return ret;
                }
                run = w + sizeof(elf_addr_t);
            } else {
                for (int b = 0; b < 63; b++) {
                    if (w & (2ull << b)) {
                        uintptr_t target = base + (uintptr_t)(run + (uint64_t)b * sizeof(elf_addr_t));
                        if (inproc_addr_in_ranges(ranges, nranges, target) &&
                                !(target % sizeof(uint64_t))) {
                            ret = inproc_reloc_targets_push(ctx, target);
                            if (ret < 0)
                                return ret;
                        }
                    }
                }
                run += 63 * sizeof(elf_addr_t);
            }
        }
    }
    return 0;
}

/* Parses one object's header, program headers and dynamic
 * segment from its file and appends its in-span relocation
 * targets to `ctx`. `base0_addr` is the address of the parent's
 * record mapping this file's offset 0; the object's load base
 * is derived from it and the first PT_LOAD's vaddr, and the
 * parse only proceeds when the dynamic segment's computed
 * address falls inside a record of the same file at the
 * matching file offset (the layout every loader produces; a
 * file failing it was not loaded as an image and owes no
 * targets). Returns 0 (parsed, or not a loaded image) or a
 * negative error. */
static int inproc_reloc_parse_object(struct inproc_reloc_ctx* ctx, struct libos_handle* hdl,
                                     struct libos_dentry* dent,
                                     const struct inproc_reloc_rec* recs, size_t nrecs,
                                     uintptr_t base0_addr,
                                     const struct inproc_addr_range* ranges,
                                     size_t nranges) {
    elf_ehdr_t ehdr;
    int ret = inproc_reloc_read(hdl, &ehdr, sizeof(ehdr), 0);
    if (ret < 0)
        return 0; /* not readable as an ELF file: not a loaded image */
    if (ehdr.e_ident[EI_MAG0] != ELFMAG0 || ehdr.e_ident[EI_MAG1] != ELFMAG1 ||
            ehdr.e_ident[EI_MAG2] != ELFMAG2 || ehdr.e_ident[EI_MAG3] != ELFMAG3 ||
            ehdr.e_ident[EI_CLASS] != ELFCLASS64 || ehdr.e_type != ET_DYN ||
            ehdr.e_phnum == 0 || ehdr.e_phnum > 256 || !ehdr.e_phoff)
        return 0; /* not a position-independent image in the loaded form */

    elf_phdr_t* phdrs = malloc(ehdr.e_phnum * sizeof(*phdrs));
    if (!phdrs)
        return -ENOMEM;
    ret = inproc_reloc_read(hdl, phdrs, ehdr.e_phnum * sizeof(*phdrs), ehdr.e_phoff);
    if (ret < 0) {
        free(phdrs);
        return 0;
    }

    struct inproc_reloc_load* loads = malloc(ehdr.e_phnum * sizeof(*loads));
    if (!loads) {
        free(phdrs);
        return -ENOMEM;
    }
    size_t nloads = 0;
    const elf_phdr_t* dyn = NULL;
    const elf_phdr_t* load0 = NULL;
    for (size_t i = 0; i < ehdr.e_phnum; i++) {
        if (phdrs[i].p_type == PT_LOAD) {
            loads[nloads].offset = phdrs[i].p_offset;
            loads[nloads].vaddr  = phdrs[i].p_vaddr;
            loads[nloads].filesz = phdrs[i].p_filesz;
            nloads++;
            if (phdrs[i].p_offset == 0 && phdrs[i].p_filesz > 0)
                load0 = &phdrs[i];
        } else if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn = &phdrs[i];
        }
    }
    if (!dyn || !nloads || !load0) {
        ret = 0;
        goto out;
    }

    uintptr_t base = base0_addr - (uintptr_t)load0->p_vaddr;
    uintptr_t dyn_addr = base + (uintptr_t)dyn->p_vaddr;
    bool dyn_placed = false;
    for (size_t i = 0; i < nrecs; i++) {
        if (recs[i].dent == dent && dyn_addr >= recs[i].begin && dyn_addr < recs[i].end &&
                (dyn_addr - recs[i].begin) + recs[i].offset == dyn->p_offset) {
            dyn_placed = true;
            break;
        }
    }
    if (!dyn_placed) {
        ret = 0; /* the layout is not a loaded image's: owes no targets */
        goto out;
    }

    elf_dyn_t* dyns = malloc(dyn->p_filesz);
    if (!dyns) {
        ret = -ENOMEM;
        goto out;
    }
    ret = inproc_reloc_read(hdl, dyns, dyn->p_filesz, dyn->p_offset);
    if (ret < 0) {
        free(dyns);
        ret = 0;
        goto out;
    }

    uint64_t dt_rela = 0, dt_relasz = 0, dt_relaent = sizeof(elf_rela_t);
    uint64_t dt_jmprel = 0, dt_pltrelsz = 0, dt_pltrel = 0;
    uint64_t dt_relr = 0, dt_relrsz = 0, dt_relrent = sizeof(elf_addr_t);
    for (size_t i = 0; i < dyn->p_filesz / sizeof(elf_dyn_t); i++) {
        switch (dyns[i].d_tag) {
            case DT_RELA:     dt_rela = dyns[i].d_un.d_ptr; break;
            case DT_RELASZ:   dt_relasz = dyns[i].d_un.d_val; break;
            case DT_RELAENT:  dt_relaent = dyns[i].d_un.d_val; break;
            case DT_JMPREL:   dt_jmprel = dyns[i].d_un.d_ptr; break;
            case DT_PLTRELSZ: dt_pltrelsz = dyns[i].d_un.d_val; break;
            case DT_PLTREL:   dt_pltrel = dyns[i].d_un.d_val; break;
            case DT_RELR:     dt_relr = dyns[i].d_un.d_ptr; break;
            case DT_RELRSZ:   dt_relrsz = dyns[i].d_un.d_val; break;
            case DT_RELRENT:  dt_relrent = dyns[i].d_un.d_val; break;
            default: break;
        }
    }
    free(dyns);

    ret = inproc_reloc_parse_rela(ctx, hdl, loads, nloads, base, dt_rela, dt_relasz,
                                  dt_relaent, ranges, nranges);
    if (ret < 0)
        goto out;
    if (dt_pltrel == DT_RELA) {
        ret = inproc_reloc_parse_rela(ctx, hdl, loads, nloads, base, dt_jmprel, dt_pltrelsz,
                                      sizeof(elf_rela_t), ranges, nranges);
        if (ret < 0)
            goto out;
    }
    ret = inproc_reloc_parse_relr(ctx, hdl, loads, nloads, base, dt_relr, dt_relrsz,
                                  dt_relrent, ranges, nranges);
out:
    free(loads);
    free(phdrs);
    return ret;
}

struct inproc_reloc_obj {
    struct libos_dentry* dent;
    struct libos_handle* hdl; /* a reference, released with the context */
    uintptr_t base0_addr;     /* address of this file's offset-0 record */
    bool has_base0;
    bool dup_base0;
};

/* Collects the relocation targets of every loaded image in the
 * parent's span. Snapshots the parent's file-backed records
 * under `vma_tree_lock`, then parses the files with no lock
 * held. On success `ctx` holds the targets in ascending order;
 * the caller releases it with `inproc_reloc_release`. */
static int inproc_reloc_collect(struct inproc_reloc_ctx* ctx, struct libos_process* parent,
                                const struct inproc_addr_range* ranges, size_t nranges) {
    memset(ctx, 0, sizeof(*ctx));

    size_t nrecs = 0, recs_cap = 0;
    struct inproc_reloc_rec* recs = NULL;
    size_t nobjs = 0, objs_cap = 0;
    struct inproc_reloc_obj* objs = NULL;
    int ret = 0;

    /* The snapshot arrays are sized by a counting pass and
     * allocated outside `vma_tree_lock`: allocating under that
     * lock is a self-deadlock whenever the allocation grows the
     * LibOS heap, whose growth path takes the same lock (measured
     * at a slot fork, round 39:208x Item 20: the collecting
     * thread spun re-taking the lock inside the heap growth
     * while every other thread slept). The fill pass below
     * re-checks the capacities and fails the clone if the
     * parent's set grew between the passes, the same snapshot
     * discipline the clone applies to its spare record set. */
    spinlock_lock(&vma_tree_lock);
    for (struct libos_vma* vma = _get_first_vma(); vma; vma = _get_next_vma(vma)) {
        if (vma->owner != parent || !vma->file || !vma->file->dentry)
            continue;
        /* Both capacities are upper bounds (one object per record
         * at most); the fill pass below compacts the object set by
         * dentry and re-checks against the bound. */
        recs_cap++;
        objs_cap++;
    }
    spinlock_unlock(&vma_tree_lock);

    if (recs_cap) {
        recs = malloc(recs_cap * sizeof(*recs));
        if (!recs)
            return -ENOMEM;
    }
    if (objs_cap) {
        objs = malloc(objs_cap * sizeof(*objs));
        if (!objs) {
            free(recs);
            return -ENOMEM;
        }
    }

    spinlock_lock(&vma_tree_lock);
    for (struct libos_vma* vma = _get_first_vma(); vma; vma = _get_next_vma(vma)) {
        if (vma->owner != parent || !vma->file || !vma->file->dentry)
            continue;
        if (nrecs == recs_cap) {
            ret = -ENOMEM;
            goto out_locked;
        }
        recs[nrecs].dent   = vma->file->dentry;
        recs[nrecs].begin  = vma->begin;
        recs[nrecs].end    = vma->end;
        recs[nrecs].offset = vma->offset;
        nrecs++;

        size_t o;
        for (o = 0; o < nobjs; o++)
            if (objs[o].dent == vma->file->dentry)
                break;
        if (o == nobjs) {
            if (nobjs == objs_cap) {
                ret = -ENOMEM;
                goto out_locked;
            }
            objs[nobjs].dent = vma->file->dentry;
            objs[nobjs].hdl = vma->file;
            get_handle(objs[nobjs].hdl);
            objs[nobjs].base0_addr = 0;
            objs[nobjs].has_base0 = false;
            objs[nobjs].dup_base0 = false;
            nobjs++;
        }
        if (vma->offset == 0) {
            if (objs[o].has_base0)
                objs[o].dup_base0 = true;
            objs[o].has_base0 = true;
            objs[o].base0_addr = vma->begin;
        }
    }
out_locked:
    spinlock_unlock(&vma_tree_lock);
    if (ret < 0)
        goto out;

    for (size_t o = 0; o < nobjs; o++) {
        struct inproc_reloc_obj* obj = &objs[o];
        if (!obj->has_base0)
            continue; /* no record maps this file's first page: not a loaded image */
        if (obj->dup_base0) {
            log_error("inproc: slot fork relocation pass: file has two offset-0 records");
            ret = -EIO;
            goto out;
        }
        struct libos_handle* hdl = obj->hdl;
        ret = inproc_reloc_handles_push(ctx, hdl);
        if (ret < 0)
            goto out;
        obj->hdl = NULL; /* the context owns the reference now */

        ret = inproc_reloc_parse_object(ctx, hdl, obj->dent, recs, nrecs, obj->base0_addr,
                                        ranges, nranges);
        if (ret < 0)
            goto out;
    }

    /* Ascending order, for the clone walk's per-record slices
     * (an image set carries tens of thousands of targets; the
     * sort is a mergesort over a scratch copy: deterministic,
     * and the collection already arrives in near-sorted runs). */
    if (ctx->count > 1) {
        uintptr_t* tmp = malloc(ctx->count * sizeof(*tmp));
        if (!tmp) {
            ret = -ENOMEM;
            goto out;
        }
        for (size_t width = 1; width < ctx->count; width *= 2) {
            for (size_t lo = 0; lo < ctx->count; lo += 2 * width) {
                size_t mid = lo + width < ctx->count ? lo + width : ctx->count;
                size_t hi = lo + 2 * width < ctx->count ? lo + 2 * width : ctx->count;
                size_t i = lo, j = mid, k = lo;
                while (i < mid && j < hi)
                    tmp[k++] = ctx->targets[i] <= ctx->targets[j] ? ctx->targets[i++]
                                                                  : ctx->targets[j++];
                while (i < mid)
                    tmp[k++] = ctx->targets[i++];
                while (j < hi)
                    tmp[k++] = ctx->targets[j++];
            }
            memcpy(ctx->targets, tmp, ctx->count * sizeof(*tmp));
        }
        free(tmp);
    }

out:
    for (size_t o = 0; o < nobjs; o++)
        if (objs[o].hdl)
            put_handle(objs[o].hdl);
    free(objs);
    free(recs);
    if (ret < 0)
        inproc_reloc_release(ctx);
    return ret;
}

/* Gives the slot fork child's page `idx` of the record pair
 * (`pv`, `nv`) a private frame holding the child's current page
 * content with the `ntargets` relocation words in `targets`
 * (parent addresses on this page) shifted by `delta` where they
 * name the parent's span. The content comes through
 * `inproc_fill_page_at` on the child's record, so it is right
 * whether the page stands materialized in the parent or sealed
 * in its frame; this runs after the record's pooling step, so a
 * shared frame's content is always obtainable. A target page
 * was written by the loader at load, so its child entry names a
 * frame here: the file entry or the zero frame means that
 * invariant broke, and the clone fails instead of writing a
 * computed value. The install is the scan fixup's pattern (a
 * fresh frame, its pool home holding the bytes, the old entry
 * dropped). Returns 0 or a negative error. */
static int inproc_slot_reloc_fixup_page(struct libos_vma* pv, struct libos_vma* nv, size_t idx,
                                        const uintptr_t* targets, size_t ntargets,
                                        uintptr_t delta,
                                        const struct inproc_addr_range* ranges,
                                        size_t nranges, uint64_t* buf) {
    int32_t entry = nv->inproc_pages[idx];
    if (entry <= 0 || inproc_frame_is_file(entry)) {
        log_error("inproc: slot fork relocation target in a page without a frame "
                  "(record %p-%p, page %zu, entry %d)",
                  (void*)pv->begin, (void*)pv->end, idx, entry);
        return -EIO;
    }

    int ret = inproc_fill_page_at(nv, idx, (uintptr_t)buf, nv->begin + idx * PAGE_SIZE);
    if (ret < 0)
        return ret;

    uintptr_t page_base = pv->begin + idx * PAGE_SIZE;
    for (size_t t = 0; t < ntargets; t++) {
        size_t q = (targets[t] - page_base) / sizeof(uint64_t);
        if (inproc_addr_in_ranges(ranges, nranges, buf[q]))
            buf[q] += delta;
    }

    spinlock_lock(&g_frame_lock);
    int32_t nf = inproc_frame_new_locked();
    int32_t pp = -1;
    if (nf >= 0) {
        g_frames[nf].refcount = 1;
        pp = inproc_pool_alloc_locked();
        if (pp >= 0)
            g_frames[nf].pool_page = pp;
    }
    spinlock_unlock(&g_frame_lock);
    if (nf < 0 || pp < 0) {
        if (nf >= 0) {
            spinlock_lock(&g_frame_lock);
            inproc_frame_drop_locked(nf);
            spinlock_unlock(&g_frame_lock);
        }
        return -ENOMEM;
    }

    uintptr_t home = g_pool_base + (size_t)pp * PAGE_SIZE;
    ret = inproc_alloc_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        spinlock_lock(&g_frame_lock);
        inproc_frame_drop_locked(nf);
        spinlock_unlock(&g_frame_lock);
        return pal_to_unix_errno(ret);
    }
    memcpy((void*)home, buf, PAGE_SIZE);
    (void)inproc_protect_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ);

    spinlock_lock(&g_frame_lock);
    inproc_frame_drop_locked(entry);
    spinlock_unlock(&g_frame_lock);
    nv->inproc_pages[idx] = nf;
    return 0;
}

/* Gives the slot fork child's page `idx` of the record pair
 * (`pv`, `nv`) a private frame holding the page's content with
 * every in-span pointer value translated by `delta`. Used for
 * every writable page of the copy: writable pages are data, and
 * the addresses stored in them (the fork stack's return addresses
 * and saved frame pointers, the thread control block, the dynamic
 * loader's link-map chains and global state, the allocator's and
 * stdio's bookkeeping) must name the child's span, not the
 * parent's. The content comes through `inproc_fill_page_at` on
 * the child's record, so it is right whether the page stands
 * materialized in the parent or sealed in its frame; it is
 * produced in the caller's scratch page first (allocated outside
 * `vma_tree_lock`: a heap growth under that lock is the bug 20
 * class); the new frame's pool home receives the translated
 * bytes. Returns 0 or a negative error. */
static uint64_t inproc_ror64(uint64_t v, unsigned n) {
    return (v >> n) | (v << (64 - n));
}

static uint64_t inproc_rol64(uint64_t v, unsigned n) {
    return (v << n) | (v >> (64 - n));
}

static int inproc_slot_scan_fixup_page(struct libos_vma* pv, struct libos_vma* nv, size_t idx,
                                       uintptr_t delta,
                                       const struct inproc_addr_range* ranges,
                                       size_t nranges, uint64_t* buf, uint64_t* cbuf,
                                       uint64_t pguard, bool have_pguard) {
    int32_t entry = nv->inproc_pages[idx];
    if (entry <= 0 || inproc_frame_is_file(entry)) {
        log_error("inproc: slot fork scan page %p-%p idx=%zu has unobtainable entry %d",
                  (void*)pv->begin, (void*)pv->end, idx, entry);
        return -EIO;
    }

    int ret = inproc_fill_page_at(nv, idx, (uintptr_t)buf, nv->begin + idx * PAGE_SIZE);
    if (ret < 0)
        return ret;

    /* Adjudication pre-pass, over the page as filled, before any word
     * is rewritten. A safe-linked allocator word can itself fall
     * inside the copied ranges when the records pack densely (the
     * encoding flips only low bits of its target, so the stored value
     * numerically resembles a nearby address): the plain test below
     * would then claim it and shift it as a plain pointer, and the
     * child inherits a corrupt free list (measured on the SGX layout,
     * where the whole image set packs into a few megabytes: the
     * link word of a fastbin chunk landed in the neighbouring
     * record's range, while on the direct layout the same word
     * matched only the safe-link test). The two readings are told
     * apart by the chain: under the safe-link reading the target is
     * a free chunk, and the target's own first word decodes, under
     * the same key, to the next chunk in the copied ranges or to
     * zero (the list end). A plain pointer's decoded target is an
     * arbitrary object address, and the word stored there decoding
     * to zero or an in-range address is not a property object data
     * has. Only a word both readings claim, whose chain verifies,
     * is marked; the main loop applies the safe-link translation to
     * marked words before the plain test. A target in another page
     * of the same record is read through the frame layer while that
     * page's entry still names the parent's frame (a page already
     * scanned in this clone holds translated content and cannot
     * verify); a target in another record is not verified and the
     * word keeps the plain reading, the named residual of this
     * adjudication. Round 39:208x Item 29. */
    uint64_t enc_verified[PAGE_SIZE / sizeof(uint64_t) / 64] = {0};
    uintptr_t page_base = pv->begin + idx * PAGE_SIZE;
    for (size_t q = 0; q < PAGE_SIZE / sizeof(uint64_t); q++) {
        uint64_t w = buf[q];
        if (!w || !inproc_addr_in_ranges(ranges, nranges, w))
            continue;
        uintptr_t self_p = page_base + q * sizeof(uint64_t);
        uint64_t target = w ^ (uint64_t)(self_p >> 12);
        if (!target || (target & 0xf) ||
                !inproc_addr_in_ranges(ranges, nranges, target))
            continue;
        uint64_t tw;
        if (target >= page_base && target < page_base + PAGE_SIZE) {
            tw = buf[(target - page_base) / sizeof(uint64_t)];
        } else if (target >= pv->begin && target < pv->end) {
            size_t tidx = (target - pv->begin) / PAGE_SIZE;
            if (nv->inproc_pages[tidx] != pv->inproc_pages[tidx])
                continue;
            if (inproc_fill_page_at(nv, tidx, (uintptr_t)cbuf,
                                    nv->begin + tidx * PAGE_SIZE) < 0)
                continue;
            tw = cbuf[(target - (pv->begin + tidx * PAGE_SIZE)) /
                      sizeof(uint64_t)];
        } else {
            continue;
        }
        uint64_t decoded_tw = tw ^ (uint64_t)(target >> 12);
        if (!decoded_tw || inproc_addr_in_ranges(ranges, nranges, decoded_tw))
            enc_verified[q / 64] |= 1ull << (q % 64);
    }

    for (size_t q = 0; q < PAGE_SIZE / sizeof(uint64_t); q++) {
        if (enc_verified[q / 64] & (1ull << (q % 64))) {
            uintptr_t self_p = pv->begin + idx * PAGE_SIZE +
                               q * sizeof(uint64_t);
            uint64_t target = buf[q] ^ (uint64_t)(self_p >> 12);
            buf[q] = (uint64_t)((self_p + delta) >> 12) ^ (target + delta);
            continue;
        }
        if (inproc_addr_in_ranges(ranges, nranges, buf[q])) {
            buf[q] += delta;
            continue;
        }
        /* The C library also stores pointers in its pointer-guard
         * encoding (the exit handler list's function pointers, saved
         * jump buffers): the stored word is the address xored with
         * the thread pointer guard and rotated, so it names no span
         * and the plain test above cannot see it. Demangling with the
         * parent's guard (read from the forking thread's control
         * block, whose value the child's copy of the block carries
         * unchanged) recovers the address; a word whose demangled
         * form names the parent's copied ranges is such a pointer
         * with the same certainty the plain test gives, and it is
         * re-encoded against the shifted address. Round 39:208x
         * Item 23: without this, a slot child's exit(0) demangles
         * the parent's handler address and calls into the parent's
         * span. */
        if (have_pguard) {
            uint64_t plain = inproc_ror64(buf[q], 17) ^ pguard;
            if (inproc_addr_in_ranges(ranges, nranges, plain)) {
                buf[q] = inproc_rol64((plain + delta) ^ pguard, 17);
                continue;
            }
        }
        /* The allocator's safe-linked free lists (the tcache and
         * fastbin next pointers) are a third encoding: the stored
         * word is the target xored with the storage address shifted
         * right by 12, so it names no span either. The key is the
         * word's own address, which the scan knows: demangling with
         * the parent's address of this word recovers the target,
         * and a target naming the parent's copied ranges marks the
         * word as such a pointer with the same certainty as the
         * plain test; it is re-encoded against the word's address
         * in the child and the shifted target. Round 39:208x
         * Item 28: without this, a slot child inheriting a parent
         * heap with populated free lists decodes a parent-span
         * chunk address and the allocator aborts on its own
         * consistency check. */
        if (buf[q] != 0) {
            uintptr_t self_p = pv->begin + idx * PAGE_SIZE +
                               q * sizeof(uint64_t);
            uint64_t target = buf[q] ^ (uint64_t)(self_p >> 12);
            if (inproc_addr_in_ranges(ranges, nranges, target))
                buf[q] = (uint64_t)((self_p + delta) >> 12) ^
                         (target + delta);
        }
    }

    spinlock_lock(&g_frame_lock);
    int32_t nf = inproc_frame_new_locked();
    int32_t pp = -1;
    if (nf >= 0) {
        g_frames[nf].refcount = 1;
        pp = inproc_pool_alloc_locked();
        if (pp >= 0)
            g_frames[nf].pool_page = pp;
    }
    spinlock_unlock(&g_frame_lock);
    if (nf < 0 || pp < 0) {
        if (nf >= 0) {
            spinlock_lock(&g_frame_lock);
            inproc_frame_drop_locked(nf);
            spinlock_unlock(&g_frame_lock);
        }
        return -ENOMEM;
    }

    uintptr_t home = g_pool_base + (size_t)pp * PAGE_SIZE;
    ret = inproc_alloc_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret == PAL_ERROR_STREAMEXIST)
        ret = inproc_protect_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ | PAL_PROT_WRITE);
    if (ret < 0) {
        spinlock_lock(&g_frame_lock);
        inproc_frame_drop_locked(nf);
        spinlock_unlock(&g_frame_lock);
        return pal_to_unix_errno(ret);
    }
    memcpy((void*)home, buf, PAGE_SIZE);
    (void)inproc_protect_tracked((void*)home, PAGE_SIZE, PAL_PROT_READ);

    spinlock_lock(&g_frame_lock);
    inproc_frame_drop_locked(entry);
    spinlock_unlock(&g_frame_lock);
    nv->inproc_pages[idx] = nf;
    return 0;
}

int vma_inproc_clone_vmas_slot(struct libos_process* parent, struct libos_process* child,
                               uintptr_t delta, uintptr_t parent_tls) {
    int ret = 0;
    uintptr_t span_lo = parent->inproc_span_base;
    uintptr_t span_hi = (uintptr_t)inproc_proc_alloc_end(parent);

    /* The forking thread's pointer guard, from its control block
     * (the word at %fs:0x30). The parent is resident, so its control
     * block page stands materialized; the PAL buffer preparation is
     * the standing way to make a user page safe to touch. Read
     * before any tree lock is taken (the preparation's fault hook
     * takes it). A missing base leaves the mangled-pointer pass off;
     * the plain scan is unaffected. */
    uint64_t pguard = 0;
    bool have_pguard = false;
    if (parent_tls) {
        uintptr_t ga = parent_tls + 0x30;
        inproc_prepare_pal_buffer((const void*)ga, sizeof(uint64_t), /*writable=*/false);
        pguard = *(volatile uint64_t*)ga;
        have_pguard = true;
    }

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

    /* One scratch page for the page fixups, allocated outside the
     * tree lock (see `inproc_slot_scan_fixup_page`). */
    uint64_t* scratch = malloc(PAGE_SIZE);
    uint64_t* scratch2 = malloc(PAGE_SIZE);
    if (!scratch || !scratch2) {
        free(scratch);
        free(scratch2);
        free_vmas_freelist(spare);
        return -ENOMEM;
    }

    /* The parent's copied ranges, the translation guards' set
     * (see `struct inproc_addr_range`): the parent's records
     * that shift with the span, snapshotted under the tree lock
     * with the same shifted predicate the walk below applies.
     * The set is a snapshot, like the spare set above: if the
     * parent's records outgrow it before the walk, the clone
     * fails rather than translate against a stale set. */
    struct inproc_addr_range* ranges = NULL;
    size_t nranges = 0;
    if (count) {
        ranges = malloc(count * sizeof(*ranges));
        if (!ranges) {
            free(scratch);
            free(scratch2);
            free_vmas_freelist(spare);
            return -ENOMEM;
        }
        spinlock_lock(&vma_tree_lock);
        for (struct libos_vma* vma = _get_first_vma(); vma; vma = _get_next_vma(vma)) {
            if (vma->owner != parent || vma->inproc_kind == INPROC_VMA_SHARED)
                continue;
            if (vma->begin >= span_lo && vma->end <= span_hi) {
                if (nranges == count) {
                    spinlock_unlock(&vma_tree_lock);
                    free(ranges);
                    free(scratch);
                    free(scratch2);
                    free_vmas_freelist(spare);
                    return -ENOMEM;
                }
                ranges[nranges].begin = vma->begin;
                ranges[nranges].end   = vma->end;
                nranges++;
            }
        }
        spinlock_unlock(&vma_tree_lock);
    }

    /* The relocation pass's target collection: parses the
     * parent's loaded images from their files (the collection
     * takes and drops `vma_tree_lock` itself for its snapshot and
     * holds no lock across the file reads). */
    struct inproc_reloc_ctx reloc;
    ret = inproc_reloc_collect(&reloc, parent, ranges, nranges);
    if (ret < 0) {
        free(ranges);
        free(scratch);
        free(scratch2);
        free_vmas_freelist(spare);
        return ret;
    }

    struct libos_vma* child_list = NULL;
    struct libos_vma** child_tail = &child_list;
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
        bool shifted = nv->begin >= span_lo && nv->end <= span_hi;
        if (nv->inproc_kind == INPROC_VMA_SHARED) {
            /* The child inherits a reference to the shared allocation.
             * Shared-zone records keep their addresses in every span. */
            if (inproc_shared_addref((void*)nv->begin) < 0) {
                ret = -ENOENT;
                goto out;
            }
            shifted = false;
        }
        if (shifted) {
            nv->begin += delta;
            nv->end += delta;
            nv->valid_end += delta;
        }
        /* The relocation targets falling in this record (the
         * collection is sorted; the slice is found by binary
         * search). A target in a record that does not shift with
         * the span cannot be honored: fail the clone loudly
         * rather than hand the child a stale pointer. */
        size_t reloc_t0 = 0, reloc_t1 = 0;
        if (reloc.count) {
            size_t lo = 0, hi = reloc.count;
            while (lo < hi) {
                size_t mid = (lo + hi) / 2;
                if (reloc.targets[mid] < vma->begin)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            reloc_t0 = lo;
            hi = reloc.count;
            while (lo < hi) {
                size_t mid = (lo + hi) / 2;
                if (reloc.targets[mid] < vma->end)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            reloc_t1 = lo;
            if (reloc_t1 > reloc_t0 && !shifted) {
                log_error("inproc: slot fork relocation target in an unshifted record "
                          "%p-%p", (void*)vma->begin, (void*)vma->end);
                ret = -EIO;
                goto out;
            }
        }
        if (inproc_vma_managed(vma)) {
            ret = inproc_pages_ensure(vma);
            if (ret < 0)
                goto out;
            size_t npages = vma->inproc_pages_len;
            /* No reprobe of the parent's records here (39:208x
             * Item 17). The probe's presence test cannot distinguish
             * a committed page from a never-committed one on this
             * PAL (a protection application over a page the tracker
             * does not record as committed reports success anyway),
             * so a fresh probe over a resident parent's records
             * manufactures materialized bits for pages that hold no
             * content. The snapshot-frame creation below trusts the
             * parent's bits and reads the parent's pages, and the
             * parent's own fault machinery trusts the same bits
             * after the fork: both fault or loop on the
             * disagreement (the slot-fork spin measured in this
             * round). A slot parent's table needs no refresh at
             * this point: its pages populate through the fault hook,
             * which keeps the table current as it fills, and
             * through the load-time probe at the table's creation;
             * a table created unprobed carries that flag into the
             * child and is probed at the child's first touch, as in
             * ordinary life. The child starts with no materialized
             * bits in its span in any case. */
            size_t bytes = npages * sizeof(int32_t) + 3 * ((npages + 7) / 8);
            int32_t* table = inproc_arena_alloc(bytes);
            if (!table) {
                ret = -ENOMEM;
                goto out;
            }
            /* Same table discipline as the window clone: entries and
             * frame references are shared copy-on-write, the child
             * starts with nothing materialized in its span, and the
             * sealed and dirty bits carry the window clone's values. */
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

            /* The snapshot-frame creation of the window clone,
             * unchanged: a materialized page whose entry still names
             * the file or the zero frame gets a frame both sides now
             * share, its content still living in the parent's page. */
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

            /* Demotion, as in the window clone: the parent's
             * materialized pages that now name a shared non-file
             * frame lose write permission, so a later write faults
             * into the break. */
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
                    (void)inproc_protect_tracked(
                        (void*)(vma->begin + i * PAGE_SIZE), (j - i) * PAGE_SIZE,
                        LINUX_PROT_TO_PAL(vma->prot & ~PROT_WRITE, vma->flags));
                    i = j;
                }
            }

            if (vma->prot & PROT_WRITE) {
                /* Every writable page of the copy is translated by
                 * the value scan (see `inproc_slot_scan_fixup_page`):
                 * writable pages are data, and their in-span words
                 * are the parent's addresses in the child's layout,
                 * the loader's runtime state (its link-map chains
                 * and global state in its own data pages) and the
                 * runtime's bookkeeping (thread control block, stdio
                 * and allocator state, the fork stack) alike. No
                 * table names the runtime-written ones, so the scan
                 * is the only sound carrier for them. (Read-only
                 * records take the same scan after the relocation
                 * pass below, for the runtime-written words their
                 * frames hold; their relocation outputs are the
                 * relocation pass's own.) Pooling first, as for the
                 * read-only records below: the scan reads content
                 * through the frame layer, so a shared frame whose
                 * only copy stands in the parent's span must gain
                 * its pool home before the scan reaches it. */
                for (size_t i = 0; i < npages; i++) {
                    int32_t e = table[i];
                    if (e <= 0 || inproc_frame_is_file(e) || !inproc_mat_get(vma, i))
                        continue;
                    /* Re-pool every materialized page from the
                     * parent's live page, whether or not the frame
                     * already has a pool home. A home is a snapshot
                     * from the last pooling; the window form keeps
                     * homes current with its switch-out sync, but a
                     * resident (slot) parent has no switch-out, so
                     * its live pages have diverged from any home
                     * filled earlier (at its own birth, above all).
                     * The scan below reads content through the frame
                     * layer, which serves the home, so without this
                     * refresh the child would receive the parent's
                     * state as of the parent's birth, one generation
                     * stale. For a still-shared frame the refresh
                     * writes the same bytes every holder's live page
                     * holds (a write breaks sharing first), so a
                     * concurrent materialization reads correct
                     * content throughout. */
                    ret = inproc_copy_to_frame(e, vma->begin + i * PAGE_SIZE);
                    if (ret < 0)
                        goto out;
                }
                for (size_t i = 0; i < npages; i++) {
                    int32_t e = table[i];
                    if (e > 0 && !inproc_frame_is_file(e)) {
                        ret = inproc_slot_scan_fixup_page(vma, nv, i, delta,
                                                          ranges, nranges, scratch,
                                                          scratch2,
                                                          pguard, have_pguard);
                        if (ret < 0)
                            goto out;
                    }
                }
            } else if (vma->prot) {
                /* Fork-time pooling: the window form's invariant is
                 * that a shared frame's content is always obtainable
                 * (its pool home, once the holder switches out). A
                 * slot child can fault on a shared frame while the
                 * parent still holds the only copy in its own span,
                 * so every materialized parent page whose frame
                 * becomes shared here and has no pool home is pooled
                 * from the parent's page now. */
                for (size_t i = 0; i < npages; i++) {
                    int32_t e = table[i];
                    if (e <= 0 || inproc_frame_is_file(e) || !inproc_mat_get(vma, i))
                        continue;
                    spinlock_lock(&g_frame_lock);
                    bool homeless_shared = g_frames[e].pool_page < 0 &&
                                           g_frames[e].refcount >= 2;
                    spinlock_unlock(&g_frame_lock);
                    if (homeless_shared) {
                        ret = inproc_copy_to_frame(e, vma->begin + i * PAGE_SIZE);
                        if (ret < 0)
                            goto out;
                    }
                }
            }

            /* The relocation pass for this record, after its
             * snapshot and pooling steps have made every page's
             * content obtainable (see `inproc_slot_reloc_fixup_page`):
             * the child's copies of the loader's embedded pointers
             * are shifted into the child's own span, page by page.
             * Writable records are skipped: the value scan above
             * already shifted every in-span word of their pages,
             * the table targets among them, and applying a target
             * twice would shift it twice. */
            if (reloc_t1 > reloc_t0 && !(vma->prot & PROT_WRITE)) {
                size_t t = reloc_t0;
                while (t < reloc_t1) {
                    size_t idx = (reloc.targets[t] - vma->begin) / PAGE_SIZE;
                    size_t t2 = t + 1;
                    while (t2 < reloc_t1 &&
                            (reloc.targets[t2] - vma->begin) / PAGE_SIZE == idx)
                        t2++;
                    ret = inproc_slot_reloc_fixup_page(vma, nv, idx, &reloc.targets[t],
                                                       t2 - t, delta, ranges, nranges,
                                                       scratch);
                    if (ret < 0)
                        goto out;
                    t = t2;
                }
            }

            /* Runtime-written pointers in pages that stand
             * read-only at the fork (39:208x Item 22). The loader
             * writes part of its global state while the segment
             * is still writable (the rtld's function-pointer
             * tables in the C library's read-only-after-relocation
             * segment are the measured case: thread creation in a
             * slot fork child follows such a pointer into the
             * parent's span and dies on the key boundary). The
             * protection change that made the segment read-only
             * snapshotted those pages into frames,
             * so they are exactly the read-only pages naming a
             * frame here. No relocation table names the
             * runtime-written words, and the writable scan above
             * does not reach a read-only record, so scan those
             * pages now, after the relocation pass: the pass has
             * already shifted the pages' relocation outputs into
             * the child's layout, and the scan's guard names the
             * parent's ranges, so it shifts exactly the words
             * still holding parent addresses. Pages naming the
             * file or the zero frame hold no runtime writes and
             * are not scanned. The re-pool first is the writable
             * scan's: the scan reads content through the frame
             * layer, so every scanned page's home must hold the
             * parent's current content before the scan reaches
             * it. */
            if (vma->prot && !(vma->prot & PROT_WRITE)) {
                for (size_t i = 0; i < npages; i++) {
                    int32_t e = table[i];
                    if (e <= 0 || inproc_frame_is_file(e) || !inproc_mat_get(vma, i))
                        continue;
                    ret = inproc_copy_to_frame(e, vma->begin + i * PAGE_SIZE);
                    if (ret < 0)
                        goto out;
                }
                for (size_t i = 0; i < npages; i++) {
                    int32_t e = table[i];
                    if (e > 0 && !inproc_frame_is_file(e) && inproc_mat_get(vma, i)) {
                        ret = inproc_slot_scan_fixup_page(vma, nv, i, delta,
                                                          ranges, nranges, scratch,
                                                          scratch2,
                                                          pguard, have_pguard);
                        if (ret < 0)
                            goto out;
                    }
                }
            }
        }
        if (reloc_t1 > reloc_t0 && !inproc_vma_managed(vma)) {
            log_error("inproc: slot fork relocation target in an unmanaged record "
                      "%p-%p", (void*)vma->begin, (void*)vma->end);
            ret = -EIO;
            goto out;
        }
        /* The child's list stands in ascending address order, like
         * the window clone's (the walk above is the tree's ascending
         * walk). */
        nv->next_free = NULL;
        *child_tail = nv;
        child_tail = &nv->next_free;
    }
    spinlock_unlock(&vma_tree_lock);

    /* The child is resident from birth: insert its records into the
     * tree in one hold. From here the records are the child's own
     * and are torn down by the ordinary paths (exit, exec, munmap). */
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* nv = child_list;
    while (nv) {
        /* `tree_node` and `next_free` are one union: inserting a record
         * overwrites its list link, so the next record is saved before
         * the insert, the same discipline as `vma_inproc_switch_in`. */
        struct libos_vma* next = nv->next_free;
        avl_tree_insert(&vma_tree, &nv->tree_node);
        total_memory_size_add(nv->end - nv->begin);
        nv = next;
    }
    spinlock_unlock(&vma_tree_lock);
    child_list = NULL;
    free(scratch);
    free(scratch2);
    free(ranges);
    inproc_reloc_release(&reloc);
    return 0;
out:
    spinlock_unlock(&vma_tree_lock);
    free(scratch);
    free(scratch2);
    free(ranges);
    inproc_reloc_release(&reloc);
    if (child_list) {
        /* Partially built list: the records hold file references and frame
         * references; `free_vma` drops both. */
        free_vmas_freelist(child_list);
    }
    if (spare)
        free_vmas_freelist(spare);
    return ret;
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
                inproc_free_tracked((void*)begin, end - begin);
        } else if (!unmapped) {
            inproc_free_tracked((void*)begin, end - begin);
        }
    }
}

/* On-demand release of parked processes' window ranges, serving
 * `inproc_pal_alloc`. A parked process's ranges stay allocated in
 * the PAL (switch-out no longer releases them), but they are
 * invisible to the active process's VMA gap search, which only sees
 * the active tree: a fresh allocation the bookkeeping proved free
 * can still collide with one in the PAL. The release is exact:
 * for a collision, exactly the intersection of the requested range
 * with the parked ranges (never a whole parked record: the parked
 * records are stale copies of their processes' layouts, and the
 * requested range is already proven free in the active tree); for
 * memory exhaustion, whole parked ranges that no active-tree
 * record overlaps. The frees themselves run outside the locks;
 * the collection walks the detached lists under `vma_tree_lock`,
 * the lock every mutation of those lists takes. */
struct inproc_release_ctx {
    uintptr_t begin;
    uintptr_t end;
    uintptr_t (*ranges)[2];
    size_t count;
    size_t cap;
    /* Spans of the requested range a parked record covers (the
     * STREAMEXIST collection only): the released runs above are
     * re-established by the caller, the covered remainder already
     * stands mapped and is taken over as it stands. */
    uintptr_t (*covered)[2];
    size_t covered_count;
    size_t covered_cap;
    bool oom;
};

static bool inproc_span_add(uintptr_t (**list)[2], size_t* count, size_t* cap,
                            uintptr_t b, uintptr_t e) {
    if (*count == *cap) {
        size_t ncap = *cap ? *cap * 2 : 32;
        uintptr_t (*nr)[2] = malloc(ncap * sizeof(*nr));
        if (!nr)
            return false;
        if (*list) {
            memcpy(nr, *list, *count * sizeof(*nr));
            free(*list);
        }
        *list = nr;
        *cap = ncap;
    }
    (*list)[*count][0] = b;
    (*list)[*count][1] = e;
    (*count)++;
    return true;
}

static bool inproc_release_add(struct inproc_release_ctx* ctx, uintptr_t b, uintptr_t e) {
    if (!inproc_span_add(&ctx->ranges, &ctx->count, &ctx->cap, b, e)) {
        ctx->oom = true;
        return false;
    }
    return true;
}

static bool inproc_covered_add(struct inproc_release_ctx* ctx, uintptr_t b, uintptr_t e) {
    if (!inproc_span_add(&ctx->covered, &ctx->covered_count, &ctx->covered_cap, b, e)) {
        ctx->oom = true;
        return false;
    }
    return true;
}

static int inproc_collect_intersections_cb(struct libos_process* proc, void* arg) {
    struct inproc_release_ctx* ctx = arg;
    if (ctx->oom)
        return 0;
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = (struct libos_vma*)proc->inproc_detached_vmas;
    for (; vma; vma = vma->next_free) {
        if (vma->flags & VMA_UNMAPPED)
            continue;
        uintptr_t b = MAX(ctx->begin, vma->begin);
        uintptr_t e = MIN(ctx->end, vma->end);
        if (b >= e)
            continue;
        if (!inproc_covered_add(ctx, b, e))
            break;
        if (!inproc_vma_managed(vma) || (vma->flags & VMA_PAGECACHE) ||
                !vma->inproc_pages) {
            /* Not a frame-managed record with a table (page-cache
             * records included): its content claim on the window is
             * not the frame layer's to read, so the intersection is
             * released whole, as before. */
            if (!inproc_release_add(ctx, b, e))
                break;
            continue;
        }
        /* A frame-managed parked record: only the runs where the
         * parked owner has materialized pages are released. A page
         * the owner never materialized has its content home in its
         * table entry, not in the window page (the owner's fills
         * install from the entry on first touch, and every
         * materialized page's content was pooled at switch-out), so
         * the window page standing there is not the owner's content
         * and freeing it buys the allocation nothing: the range
         * already stands mapped, and the active process's touches
         * on it resolve through its own table's fills. Releasing
         * whole ranges here was measured to cycle a 64 MiB arena
         * reservation through a whole-range free, a whole-range
         * re-commit and a whole-range re-seal on every switch. */
        size_t first = (b - vma->begin) / PAGE_SIZE;
        size_t last = (e - vma->begin) / PAGE_SIZE;
        size_t i = inproc_mat_next(vma, first);
        while (i < last) {
            size_t j = inproc_mat_run_end(vma, i, /*mat=*/true);
            if (j > last)
                j = last;
            if (!inproc_release_add(ctx, vma->begin + i * PAGE_SIZE,
                                    vma->begin + j * PAGE_SIZE))
                break;
            i = inproc_mat_next(vma, j);
        }
        if (ctx->oom)
            break;
    }
    spinlock_unlock(&vma_tree_lock);
    return 0;
}

static int inproc_collect_uncovered_cb(struct libos_process* proc, void* arg) {
    struct inproc_release_ctx* ctx = arg;
    if (ctx->oom)
        return 0;
    spinlock_lock(&vma_tree_lock);
    struct libos_vma* vma = (struct libos_vma*)proc->inproc_detached_vmas;
    for (; vma; vma = vma->next_free) {
        if (vma->flags & VMA_UNMAPPED)
            continue;
        struct libos_vma* hit = _lookup_vma(vma->begin);
        if (hit && hit->begin < vma->end)
            continue;
        if (!inproc_release_add(ctx, vma->begin, vma->end))
            break;
    }
    spinlock_unlock(&vma_tree_lock);
    return 0;
}

/* One collection pass over every parked process, then the frees:
 * the parked records are not modified by the release (a later
 * switch-in reconciles its table against the window as it finds
 * it), so the collection cannot be repeated for progress; it is
 * gathered whole, freed whole, and the caller retries its
 * allocation once. */
static void inproc_release_parked(int (*cb)(struct libos_process* proc, void* arg),
                                  struct inproc_release_ctx* ctx) {
    for_each_process(cb, ctx);
    for (size_t k = 0; k < ctx->count; k++) {
        (void)inproc_free_tracked((void*)ctx->ranges[k][0],
                                   ctx->ranges[k][1] - ctx->ranges[k][0]);
    }
    free(ctx->ranges);
    ctx->ranges = NULL;
    ctx->count = 0;
    ctx->cap = 0;
}


/* Sorts a span list by begin address and merges overlapping or
 * adjacent spans in place; returns the merged count. */
static size_t inproc_spans_merge(uintptr_t (*spans)[2], size_t count) {
    if (!count)
        return 0;
    for (size_t i = 1; i < count; i++) {
        uintptr_t b = spans[i][0], e = spans[i][1];
        size_t j = i;
        while (j > 0 && spans[j - 1][0] > b) {
            spans[j][0] = spans[j - 1][0];
            spans[j][1] = spans[j - 1][1];
            j--;
        }
        spans[j][0] = b;
        spans[j][1] = e;
    }
    size_t out = 0;
    for (size_t i = 1; i < count; i++) {
        if (spans[i][0] <= spans[out][1]) {
            if (spans[i][1] > spans[out][1])
                spans[out][1] = spans[i][1];
        } else {
            out++;
            spans[out][0] = spans[i][0];
            spans[out][1] = spans[i][1];
        }
    }
    return out + 1;
}

/* The STREAMEXIST recovery of `inproc_pal_alloc`. The collection
 * (see `inproc_collect_intersections_cb`) gathered the released runs
 * and the covered spans of the requested range. The released runs
 * are freed and re-allocated, the parts of the range no parked
 * record covers are allocated, and the covered remainder already
 * stands mapped and is taken over as it stands: no free, no
 * re-commit, and no key reset over it, so a foreign tenant's page
 * there keeps the protection and key that make the allocator's
 * first touch on it fault into the allocator's own table's fills.
 * On any collection failure the historical shape applies: free what
 * was gathered for release and retry the allocation whole, once.
 * Sets `*retagged` when it applied the key reset itself (to the
 * subranges it established), so the caller's whole-range reset is
 * skipped for this call. */
static int inproc_pal_alloc_streamxist(struct inproc_release_ctx* ctx,
                                       pal_prot_flags_t prot, bool* retagged) {
    for_each_process(inproc_collect_intersections_cb, ctx);
    if (ctx->oom || !ctx->covered_count) {
        for (size_t k = 0; k < ctx->count; k++)
            (void)inproc_free_tracked((void*)ctx->ranges[k][0],
                                      ctx->ranges[k][1] - ctx->ranges[k][0]);
        free(ctx->ranges);
        free(ctx->covered);
        return inproc_alloc_tracked((void*)ctx->begin, ctx->end - ctx->begin, prot);
    }

    ctx->count = inproc_spans_merge(ctx->ranges, ctx->count);
    ctx->covered_count = inproc_spans_merge(ctx->covered, ctx->covered_count);
    uintptr_t (*estab)[2] = malloc((ctx->count + ctx->covered_count + 1) * sizeof(*estab));
    if (!estab) {
        for (size_t k = 0; k < ctx->count; k++)
            (void)inproc_free_tracked((void*)ctx->ranges[k][0],
                                      ctx->ranges[k][1] - ctx->ranges[k][0]);
        free(ctx->ranges);
        free(ctx->covered);
        return inproc_alloc_tracked((void*)ctx->begin, ctx->end - ctx->begin, prot);
    }
    size_t ne = 0;
    for (size_t k = 0; k < ctx->count; k++) {
        estab[ne][0] = ctx->ranges[k][0];
        estab[ne][1] = ctx->ranges[k][1];
        ne++;
    }
    uintptr_t pos = ctx->begin;
    for (size_t k = 0; k < ctx->covered_count; k++) {
        if (ctx->covered[k][0] > pos) {
            estab[ne][0] = pos;
            estab[ne][1] = ctx->covered[k][0];
            ne++;
        }
        if (ctx->covered[k][1] > pos)
            pos = ctx->covered[k][1];
    }
    if (pos < ctx->end) {
        estab[ne][0] = pos;
        estab[ne][1] = ctx->end;
        ne++;
    }

    for (size_t k = 0; k < ctx->count; k++)
        (void)inproc_free_tracked((void*)ctx->ranges[k][0],
                                  ctx->ranges[k][1] - ctx->ranges[k][0]);
    free(ctx->ranges);
    free(ctx->covered);

    int ret = 0;
    for (size_t k = 0; k < ne; k++) {
        ret = inproc_alloc_tracked((void*)estab[k][0], estab[k][1] - estab[k][0], prot);
        if (ret < 0)
            break;
    }
    if (ret >= 0 && !inproc_addr_is_shared((void*)ctx->begin)) {
        for (size_t k = 0; k < ne; k++)
            (void)inproc_retag_tracked((void*)estab[k][0], estab[k][1] - estab[k][0],
                                        prot & (PAL_PROT_READ | PAL_PROT_WRITE |
                                                PAL_PROT_EXEC),
                                        /*key=*/0);
        *retagged = true;
    }
    free(estab);
    return ret;
}

int inproc_pal_alloc(void* addr, size_t size, pal_prot_flags_t prot) {
    bool retagged = false;
    int ret = inproc_alloc_tracked(addr, size, prot);
    if (ret < 0 && inproc_is_enabled()) {
        if (ret == PAL_ERROR_STREAMEXIST) {
            struct inproc_release_ctx ctx = { .begin = (uintptr_t)addr,
                                              .end = (uintptr_t)addr + size };
            ret = inproc_pal_alloc_streamxist(&ctx, prot, &retagged);
        } else if (ret == PAL_ERROR_NOMEM) {
            struct inproc_release_ctx ctx = { .begin = 0, .end = 0 };
            inproc_release_parked(inproc_collect_uncovered_cb, &ctx);
            ret = inproc_alloc_tracked(addr, size, prot);
        }
    }
    if (ret >= 0 && !retagged && inproc_is_enabled() && !inproc_addr_is_shared(addr)) {
        /* A fresh mapping's pages are born under whatever protection
         * key the host page tables still carry for this address, and
         * removing a previous tenant's pages does not rewrite it: a
         * parked process's range freed by the release above, or a
         * range a process munmap'd or exited from, leaves its key
         * behind, and a page later added at that address on first
         * touch carries the foreign key. The access then faults on
         * the key before any fill can serve it (measured on a fresh
         * page-cache mapping placed over a parked sibling's churn
         * buffer: the first store faulted present+write+key, the PAL
         * propagated the key fault ahead of its fill machinery, and
         * the frame layer's hook declines page-cache records by
         * design, so the fault was delivered as SIGSEGV). A mapping
         * in this design is born at key 0, the state every first-run
         * mapping's pages stand in; the switch-in walk and the fault
         * hook retag a page to its owner's key where the design needs
         * that. Reset the range's key here, at the one point every
         * user mapping's allocation funnels through: the allocation
         * just marked the range's pages lazy in the PAL tracker, so
         * the retag's committed-or-lazy grouping covers the whole
         * range, and the protection passed is the allocation's own,
         * so the call changes no page's protection, only its key.
         * Shared-zone allocations keep the zone's key regime and are
         * excluded. */
        (void)inproc_retag_tracked(addr, size,
                                    prot & (PAL_PROT_READ | PAL_PROT_WRITE |
                                            PAL_PROT_EXEC),
                                    /*key=*/0);
    }
    return ret;
}

