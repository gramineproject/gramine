/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2026 xnetsc */

/*
 * LibOS page cache for encrypted files. See `libos_page_cache.h` for the design; in
 * short: the cache is the single authority on the content and state of a mapped
 * encrypted file page, mappings fault pages in through it, the read/write syscalls
 * consult it, and dirty pages flow back to the protected file on msync or eviction.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "assert.h"
#include "libos_flags_conv.h"
#include "libos_fs.h"
#include "libos_fs_encrypted.h"
#include "libos_handle.h"
#include "libos_internal.h"
#include "libos_page_cache.h"
#include "libos_utils.h"
#include "libos_vma.h"
#include "pal.h"
#include "pal_error.h"
#include "spinlock.h"
#include "toml_utils.h"

enum page_cache_state {
    PAGE_CACHE_RESIDENT_CLEAN,
    PAGE_CACHE_RESIDENT_DIRTY,
    PAGE_CACHE_EVICTED,
};

struct page_cache_entry {
    struct libos_inode* inode;
    struct libos_encrypted_file* enc;
    uint64_t page_index;
    /* Address of the page when resident; stale (but kept for debugging) when evicted. */
    uintptr_t addr;
    /* Protection (PROT_*) of the mapping this page is resident for, as of its last
     * fill; LibOS's own stores into the page (syscall overlay, truncate tail zeroing)
     * widen against it and restore it exactly. */
    int prot;
    enum page_cache_state state;
    /* MAP_PRIVATE pages are never written back and never evicted (there is no backing
     * store for their dirty content); they stay resident until unmapped. */
    bool pinned;
    /* The page was written back and then write-protected at the PAL, so the next
     * store through the mapping faults and re-dirties the entry (the fill's
     * present branch). Only ever set on a clean, may-store entry. */
    bool write_protected;
    struct page_cache_entry* hash_next;
    struct page_cache_entry* lru_prev; /* towards most-recently-used */
    struct page_cache_entry* lru_next; /* towards least-recently-used */
};

#define PAGE_CACHE_BUCKETS 256

static spinlock_t g_page_cache_lock = INIT_SPINLOCK_UNLOCKED;
static struct page_cache_entry* g_page_cache_buckets[PAGE_CACHE_BUCKETS];
static struct page_cache_entry* g_page_cache_lru_head; /* most recently used */
static struct page_cache_entry* g_page_cache_lru_tail; /* eviction end */
static size_t g_page_cache_resident_count;

static bool g_page_cache_config_done;
static bool g_page_cache_is_enabled;
static size_t g_page_cache_cap_pages;

static void page_cache_read_config(void) {
    if (g_page_cache_config_done)
        return;

    int64_t cap = -1;
    if (g_manifest_root)
        toml_int_in(g_manifest_root, "libos.page_cache_pages", /*defaultval=*/-1, &cap);
    if (cap < 0) {
        /* Product default: a fraction of the enclave memory span LibOS can observe. */
        uint64_t span = (uint64_t)((uintptr_t)g_pal_public_state->memory_address_end -
                                   (uintptr_t)g_pal_public_state->memory_address_start);
        cap = (int64_t)(span / PAGE_SIZE / 8);
        if (cap > 0 && cap < 64)
            cap = 64;
    }
    g_page_cache_cap_pages = (size_t)cap;
    /* The gate is the PAL's own answer, not a manifest key: only a PAL that
     * intercepts lazy-page faults and runs the fill upcall (SGX with EDMM) may
     * activate the cache. A manifest asking for EDMM on a host without it (e.g.
     * a direct-mode run of an SGX manifest) must not turn the cache on: its
     * pages would be completed by the host kernel with zeros and served as file
     * contents. */
    g_page_cache_is_enabled = PalLazyPageFillSupported() && g_page_cache_cap_pages > 0;
    g_page_cache_config_done = true;
}

bool page_cache_enabled(void) {
    page_cache_read_config();
    return g_page_cache_is_enabled;
}

static size_t addr_bucket(uintptr_t addr) {
    return (addr / PAGE_SIZE) & (PAGE_CACHE_BUCKETS - 1);
}

/* All `*_locked` helpers require `g_page_cache_lock`. */

static struct page_cache_entry* find_entry_by_addr_locked(uintptr_t addr) {
    struct page_cache_entry* entry = g_page_cache_buckets[addr_bucket(addr)];
    while (entry) {
        if (entry->addr == addr && entry->state != PAGE_CACHE_EVICTED)
            return entry;
        entry = entry->hash_next;
    }
    return NULL;
}

static struct page_cache_entry* find_entry_locked(struct libos_inode* inode, uint64_t page_index,
                                                  uintptr_t addr) {
    struct page_cache_entry* entry = g_page_cache_buckets[addr_bucket(addr)];
    while (entry) {
        if (entry->addr == addr && entry->inode == inode && entry->page_index == page_index)
            return entry;
        entry = entry->hash_next;
    }
    return NULL;
}

static void lru_remove_locked(struct page_cache_entry* entry) {
    if (entry->lru_prev)
        entry->lru_prev->lru_next = entry->lru_next;
    else
        g_page_cache_lru_head = entry->lru_next;
    if (entry->lru_next)
        entry->lru_next->lru_prev = entry->lru_prev;
    else
        g_page_cache_lru_tail = entry->lru_prev;
    entry->lru_prev = entry->lru_next = NULL;
}

static void lru_push_front_locked(struct page_cache_entry* entry) {
    entry->lru_prev = NULL;
    entry->lru_next = g_page_cache_lru_head;
    if (g_page_cache_lru_head)
        g_page_cache_lru_head->lru_prev = entry;
    else
        g_page_cache_lru_tail = entry;
    g_page_cache_lru_head = entry;
}

static void lru_touch_locked(struct page_cache_entry* entry) {
    if (g_page_cache_lru_head == entry)
        return;
    lru_remove_locked(entry);
    lru_push_front_locked(entry);
}

static void hash_insert_locked(struct page_cache_entry* entry) {
    size_t bucket = addr_bucket(entry->addr);
    entry->hash_next = g_page_cache_buckets[bucket];
    g_page_cache_buckets[bucket] = entry;
}

static void hash_remove_locked(struct page_cache_entry* entry) {
    struct page_cache_entry** cur = &g_page_cache_buckets[addr_bucket(entry->addr)];
    while (*cur) {
        if (*cur == entry) {
            *cur = entry->hash_next;
            entry->hash_next = NULL;
            return;
        }
        cur = &(*cur)->hash_next;
    }
}

/* Note: an EVICTED entry keeps its old address in `addr` and stays in the hash bucket of
 * that address; lookups by address must (and do) check the state, and a refill re-homes
 * the entry if the page comes back at a different address. */
static void entry_rehome_locked(struct page_cache_entry* entry, uintptr_t new_addr) {
    hash_remove_locked(entry);
    entry->addr = new_addr;
    hash_insert_locked(entry);
}

static void entry_free_locked(struct page_cache_entry* entry) {
    if (entry->state != PAGE_CACHE_EVICTED)
        g_page_cache_resident_count--;
    hash_remove_locked(entry);
    lru_remove_locked(entry);
    free(entry);
}

/*
 * Whether the page at `addr` is currently committed (present) in the enclave.
 *
 * A resident entry's page is not necessarily present: the PAL publishes a filled
 * page only after the fill upcall returns, so a page whose fill is in flight is
 * still pending, and a page whose publication failed returns to the lazy state,
 * while in both cases the entry already reads resident. `PalVirtualMemoryProtect`
 * does not detect this (it silently succeeds on a not-yet-committed page), so
 * LibOS's own copies to or from such a page would fault inside LibOS. The paths
 * below that copy between LibOS and a resident page therefore skip pages that
 * are not currently committed: a page being filled receives its contents from
 * the backing (a syscall write racing the fill is overlaid by the next sync of
 * the settled page, and the fill itself zeroes the tail of a partial page at
 * end of file), and a dirty page whose write-back is skipped keeps its dirty
 * state so a later write-back retries it. Outside EDMM every page reports
 * committed, so this is a no-op there and in direct mode.
 */
static bool page_cache_page_committed(uintptr_t addr) {
    uint8_t bits = 0;
    PalGetLazyCommitPages(addr, PAGE_SIZE, &bits);
    return !(bits & 0x1);
}

/*
 * Write back the in-file part of a dirty resident page. Bytes at or beyond the current
 * end of file are never written: like Linux, stores beyond EOF live only in the mapping
 * and are discarded on write-back; the file grows only through write/ftruncate.
 */
/* Whether the mapping this page is resident for may still be stored through:
 * a shared writable mapping (a private one is pinned instead). Stores through
 * such a mapping are invisible to the cache, which is why the fill marks its
 * pages dirty from the start. */
static bool entry_may_store(struct page_cache_entry* entry) {
    return !entry->pinned && (entry->prot & PROT_WRITE);
}

static int write_back_page_locked(struct page_cache_entry* entry) {
    if (entry->state != PAGE_CACHE_RESIDENT_DIRTY)
        return 0;

    if (!page_cache_page_committed(entry->addr))
        return -EAGAIN;

    file_off_t file_size = entry->inode->size;
    uint64_t page_start = entry->page_index * PAGE_SIZE;
    if (page_start >= (uint64_t)file_size) {
        /* Entirely beyond the file's end: the write-back itself discards such
         * stores permanently, so the content is final. A protected page returns
         * to the mapping's own protection. */
        entry->state = PAGE_CACHE_RESIDENT_CLEAN;
        if (entry->write_protected) {
            entry->write_protected = false;
            (void)PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE,
                                          LINUX_PROT_TO_PAL(entry->prot, /*flags=*/0));
        }
        return 0;
    }
    size_t len = PAGE_SIZE;
    if (page_start + len > (uint64_t)file_size)
        len = (size_t)(file_size - page_start);

    size_t count;
    int ret = encrypted_file_write(entry->enc, (void*)entry->addr, len, (file_off_t)page_start,
                                   &count);
    if (ret < 0)
        return ret;
    if (entry_may_store(entry)) {
        /* The page is current in the file now, but a store through the mapping
         * would diverge it invisibly (no fault, no hook). Write-protect the page
         * so the next store faults and the fill's present branch re-dirties the
         * entry before the store lands. If the protection cannot be applied,
         * fall back to staying dirty: correct, only slower. */
        entry->state = PAGE_CACHE_RESIDENT_CLEAN;
        entry->write_protected = false;
        int pret = PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE, PAL_PROT_READ);
        if (pret == 0)
            entry->write_protected = true;
        else
            entry->state = PAGE_CACHE_RESIDENT_DIRTY;
    } else {
        entry->state = PAGE_CACHE_RESIDENT_CLEAN;
    }
    return 0;
}

static int evict_entry_locked(struct page_cache_entry* entry) {
    assert(entry->state != PAGE_CACHE_EVICTED && !entry->pinned);

    int ret = write_back_page_locked(entry);
    if (ret < 0)
        return ret;

    /* The page must return to the lazily-allocated state, not be freed: freeing
     * uncommits it without re-arming the PAL's lazy-commit tracker, so the next
     * fault on it would not recommit it and the fill would run on a non-present
     * page. `PalFreeThenLazyReallocCommittedPages` removes the page and re-arms
     * the tracker, so the next access faults, recommits and refills. */
    ret = PalFreeThenLazyReallocCommittedPages((void*)entry->addr, PAGE_SIZE);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    entry->state = PAGE_CACHE_EVICTED;
    entry->write_protected = false;
    g_page_cache_resident_count--;
    /* Move to the LRU tail: an evicted entry costs no memory, keep it findable. */
    lru_remove_locked(entry);
    entry->lru_next = NULL;
    entry->lru_prev = g_page_cache_lru_tail;
    if (g_page_cache_lru_tail)
        g_page_cache_lru_tail->lru_next = entry;
    else
        g_page_cache_lru_head = entry;
    g_page_cache_lru_tail = entry;
    return 0;
}

/* Evict least-recently-used resident pages until the resident count is below the cap.
 * `keep` (the entry being filled) and `sibling` (the resident entry this fill is
 * about to copy its contents from, if any) are never evicted: evicting the sibling
 * would return its page to the lazy state, and the copy below would fault on it
 * inside the fill, where the fault cannot be serviced. Best effort: if nothing is
 * evictable, the caller proceeds over the cap rather than failing. */
static void make_room_locked(struct page_cache_entry* keep,
                             struct page_cache_entry* sibling) {
    while (g_page_cache_resident_count >= g_page_cache_cap_pages) {
        struct page_cache_entry* victim = g_page_cache_lru_tail;
        while (victim && (victim->state == PAGE_CACHE_EVICTED || victim->pinned ||
                          victim == keep || victim == sibling))
            victim = victim->lru_prev;
        if (!victim)
            return;
        if (evict_entry_locked(victim) < 0)
            return;
    }
}

int page_cache_fill_page(struct libos_handle* file, struct libos_vma_info* vma_info,
                         uintptr_t page_addr, uintptr_t fill_addr, bool page_was_present) {
    struct libos_inode* inode = file->inode;
    if (!inode || !inode->data)
        return -EACCES;
    struct libos_encrypted_file* enc = inode->data;

    uint64_t file_offset = vma_info->file_offset + (page_addr - (uintptr_t)vma_info->addr);
    assert(file_offset % PAGE_SIZE == 0);
    uint64_t page_index = file_offset / PAGE_SIZE;

    spinlock_lock(&g_page_cache_lock);

    struct page_cache_entry* entry = find_entry_locked(inode, page_index, page_addr);
    if (!entry) {
        /* An evicted entry for this file page may still carry its previous address
         * (the same page mapped by another VMA, or remapped elsewhere): adopt it
         * instead of creating a duplicate. */
        struct page_cache_entry* it = g_page_cache_lru_head;
        while (it) {
            if (it->inode == inode && it->page_index == page_index &&
                it->state == PAGE_CACHE_EVICTED) {
                entry = it;
                break;
            }
            it = it->lru_next;
        }
    }
    bool becomes_resident = true;
    if (entry && entry->state != PAGE_CACHE_EVICTED) {
        if (page_was_present) {
            /* The PAL committed nothing for this fault: the page is present with the
             * cache's contents in place (an earlier fill completed and published
             * it). Only the bookkeeping follows the mapping that faulted now; in
             * particular the page is not refilled, so anything the mapping stored
             * through it stays. */
            if (entry->write_protected) {
                /* A store faulted on a written-back page: re-dirty the entry and
                 * restore the mapping's protection so the store can land. */
                entry->write_protected = false;
                entry->state = PAGE_CACHE_RESIDENT_DIRTY;
                (void)PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE,
                                              LINUX_PROT_TO_PAL(vma_info->prot,
                                                                vma_info->flags));
            }
            entry->prot = vma_info->prot;
            entry->pinned = !!(vma_info->flags & MAP_PRIVATE);
            lru_touch_locked(entry);
            spinlock_unlock(&g_page_cache_lock);
            return 0;
        }
        /* The page was already filled, but the host removed the enclave page behind
         * our back and this fault is filling it again. A clean page can simply be
         * refilled from the backing; a dirty page's only copy is gone, so the fault
         * must fail rather than hand out zeros. */
        if (entry->state == PAGE_CACHE_RESIDENT_DIRTY) {
            spinlock_unlock(&g_page_cache_lock);
            return -EIO;
        }
        becomes_resident = false; /* already counted as resident */
    }

    file_off_t file_size = inode->size;
    if (file_offset >= (uint64_t)file_size) {
        /* Beyond the current end of file: fail the fault (SIGBUS via the caller chain). */
        spinlock_unlock(&g_page_cache_lock);
        return -EFAULT;
    }

    /* Another mapping of the same file page may already hold it resident: copy from
     * there instead of re-reading the backing, so both mappings see the same content. */
    struct page_cache_entry* sibling = NULL;
    if (becomes_resident) {
        struct page_cache_entry* it = g_page_cache_lru_head;
        while (it) {
            if (it != entry && it->inode == inode && it->page_index == page_index &&
                it->state != PAGE_CACHE_EVICTED) {
                sibling = it;
                break;
            }
            it = it->lru_next;
        }
        make_room_locked(entry, sibling);
    }

    if (!entry) {
        entry = malloc(sizeof(*entry));
        if (!entry) {
            spinlock_unlock(&g_page_cache_lock);
            return -ENOMEM;
        }
        memset(entry, 0, sizeof(*entry));
        entry->inode = inode;
        entry->enc = enc;
        entry->page_index = page_index;
        entry->addr = page_addr;
        entry->state = PAGE_CACHE_EVICTED; /* not resident yet; counted on success below */
        hash_insert_locked(entry);
        lru_push_front_locked(entry);
    } else if (entry->state == PAGE_CACHE_EVICTED) {
        if (entry->addr != page_addr)
            entry_rehome_locked(entry, page_addr);
        entry->enc = enc;
    }

    /* A fill for a page the PAL already committed (`page_was_present`) has
     * no bounce page: `fill_addr` is 0, and the page must be filled in
     * place, at its own address. Such a page's contents are the cache's
     * only if the entry above is resident at this address (the early
     * return handled that); in every state that reaches here (entry
     * evicted or absent: the page was committed by a path that ran no
     * fill, and still holds placeholder contents) the page must be
     * filled where it stands: widen it to writable for the fill, and
     * restore the mapping's protection afterwards (on failure, no
     * protection at all: the contents are not vouched for, so no access
     * may consume them, and a later fault retries the fill). */
    uintptr_t dest = fill_addr;
    if (page_was_present) {
        dest = page_addr;
        int pret = PalVirtualMemoryProtect((void*)page_addr, PAGE_SIZE,
                                           PAL_PROT_READ | PAL_PROT_WRITE);
        if (pret < 0) {
            spinlock_unlock(&g_page_cache_lock);
            return pal_to_unix_errno(pret);
        }
    }

    int ret;
    if (sibling) {
        memcpy((void*)dest, (void*)sibling->addr, PAGE_SIZE);
        entry->state = sibling->state;
        ret = 0;
    } else {
        size_t to_read = PAGE_SIZE;
        if (file_offset + to_read > (uint64_t)file_size)
            to_read = (size_t)(file_size - file_offset);
        size_t count = 0;
        ret = encrypted_file_read(enc, (void*)dest, to_read, (file_off_t)file_offset,
                                  &count);
        if (ret == 0 && count < to_read)
            ret = -EIO;
        if (ret == 0 && to_read < PAGE_SIZE)
            memset((void*)(dest + to_read), 0, PAGE_SIZE - to_read);
        if (ret == 0) {
            /* A writable shared mapping may be stored through at any time without a
             * fault, so its pages are conservatively dirty from the start: they are
             * written back on msync and before eviction. */
            bool may_store = (vma_info->flags & MAP_SHARED) && (vma_info->prot & PROT_WRITE);
            entry->state = may_store ? PAGE_CACHE_RESIDENT_DIRTY : PAGE_CACHE_RESIDENT_CLEAN;
        }
    }
    if (page_was_present) {
        /* Restore the in-place page's protection: the mapping's own on
         * success; on failure, none (see the widen above). A failed
         * restore on the success path fails the fill the same way: the
         * entry must not read resident over a page whose protection is
         * not the mapping's. */
        int pret = PalVirtualMemoryProtect((void*)page_addr, PAGE_SIZE,
                                           ret == 0
                                               ? LINUX_PROT_TO_PAL(vma_info->prot,
                                                                   vma_info->flags)
                                               : 0);
        if (pret < 0 && ret == 0) {
            (void)PalVirtualMemoryProtect((void*)page_addr, PAGE_SIZE, 0);
            entry->state = PAGE_CACHE_EVICTED;
            spinlock_unlock(&g_page_cache_lock);
            return pal_to_unix_errno(pret);
        }
    }
    if (ret < 0) {
        /* Fill failed; a not-yet-resident entry stays evicted so a later fault retries. */
        spinlock_unlock(&g_page_cache_lock);
        return ret;
    }

    entry->prot = vma_info->prot;
    entry->pinned = !!(vma_info->flags & MAP_PRIVATE);
    entry->write_protected = false;
    if (becomes_resident)
        g_page_cache_resident_count++;
    lru_touch_locked(entry);
    spinlock_unlock(&g_page_cache_lock);
    return 0;
}

int page_cache_mmap(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                    uint64_t offset, size_t* out_valid_size) {
    __UNUSED(offset);
    if (!hdl->inode || !hdl->inode->data)
        return -EACCES;

    /* Allocate the whole range lazily and read nothing: pages are committed by the PAL
     * on first access and filled by `page_cache_fill_page`. */
    pal_prot_flags_t pal_prot = LINUX_PROT_TO_PAL(prot, flags) | PAL_PROT_LAZYALLOC;
    int ret = inproc_pal_alloc(addr, size, pal_prot);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    ret = bkeep_vma_mark_pagecache(addr);
    if (ret < 0) {
        PalVirtualMemoryFree(addr, size);
        return ret;
    }

    /* The whole range is addressable; end-of-file is enforced per page at fill time
     * (a fault on a page beyond the current EOF fails and becomes SIGBUS), which also
     * tracks later file growth and shrinkage, unlike a fixed valid length. */
    *out_valid_size = size;
    return 0;
}

int page_cache_msync(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                     uint64_t offset) {
    __UNUSED(prot);
    __UNUSED(flags);
    __UNUSED(offset); /* entries carry their own file offsets; the argument is the VMA's
                       * and is not adjusted for partial msync ranges */

    int ret = 0;
    spinlock_lock(&g_page_cache_lock);
    for (uintptr_t page = (uintptr_t)addr; page < (uintptr_t)addr + size; page += PAGE_SIZE) {
        struct page_cache_entry* entry = find_entry_by_addr_locked(page);
        if (!entry || entry->inode != hdl->inode)
            continue;
        ret = write_back_page_locked(entry);
        if (ret < 0)
            break;
        lru_touch_locked(entry);
    }
    spinlock_unlock(&g_page_cache_lock);
    return ret;
}

int page_cache_resident_prot(uintptr_t addr, struct libos_handle* file, uint64_t page_index,
                             int prot, int map_flags, pal_prot_flags_t* out_prot) {
    spinlock_lock(&g_page_cache_lock);
    struct page_cache_entry* entry = find_entry_by_addr_locked(addr);
    if (entry) {
        *out_prot = entry->write_protected ? PAL_PROT_READ
                                           : LINUX_PROT_TO_PAL(entry->prot, /*flags=*/0);
        spinlock_unlock(&g_page_cache_lock);
        return 0;
    }

    /* No entry covers the page, so the residence that would vouch for it is
     * gone. That state has one producer: the unmap path frees a range's
     * entries before the range's pages, and a range the shared-zone unmap
     * seals instead of freeing (a partial unmap, or one that is not the
     * allocation's last reference) leaves the published page standing
     * present under the sealed key, its entry destroyed, the fill's content
     * in place; a later mapping of the same range meets that page at its
     * first touch. The vouch therefore falls to the content itself: the
     * standing page is the file page's current content, byte for byte (the
     * tail past the end of file zero, as a fill leaves it), or the miss
     * stands. On a match the entry is registered exactly as a fill's tail
     * registers it, so the healed page is indistinguishable from a
     * published one. A page at or past the end of file, a short read and
     * any content mismatch all keep the miss. */
    if (!file || !file->inode || !file->inode->data) {
        spinlock_unlock(&g_page_cache_lock);
        return -ENOENT;
    }
    struct libos_inode* inode = file->inode;
    struct libos_encrypted_file* enc = inode->data;
    uint64_t file_offset = page_index * PAGE_SIZE;
    if (file_offset >= (uint64_t)inode->size) {
        spinlock_unlock(&g_page_cache_lock);
        return -ENOENT;
    }
    size_t valid = PAGE_SIZE;
    if (file_offset + valid > (uint64_t)inode->size)
        valid = (size_t)((uint64_t)inode->size - file_offset);

    uint8_t* bounce = malloc(PAGE_SIZE);
    if (!bounce) {
        spinlock_unlock(&g_page_cache_lock);
        return -ENOENT;
    }
    size_t count = 0;
    int ret = encrypted_file_read(enc, bounce, valid, (file_off_t)file_offset, &count);
    if (ret == 0 && count == valid) {
        memset(bounce + valid, 0, PAGE_SIZE - valid);
        if (memcmp(bounce, (const void*)addr, PAGE_SIZE) != 0)
            ret = -ENOENT;
    } else {
        ret = -ENOENT;
    }
    free(bounce);
    if (ret < 0) {
        spinlock_unlock(&g_page_cache_lock);
        return ret;
    }

    entry = malloc(sizeof(*entry));
    if (!entry) {
        spinlock_unlock(&g_page_cache_lock);
        return -ENOENT;
    }
    memset(entry, 0, sizeof(*entry));
    entry->inode = inode;
    entry->enc = enc;
    entry->page_index = page_index;
    entry->addr = addr;
    /* A writable shared mapping may be stored through at any time without a
     * fault, so its pages are conservatively dirty from the start, exactly
     * as the fill registers them. */
    entry->state = ((map_flags & MAP_SHARED) && (prot & PROT_WRITE))
                       ? PAGE_CACHE_RESIDENT_DIRTY
                       : PAGE_CACHE_RESIDENT_CLEAN;
    entry->prot = prot;
    entry->pinned = !!(map_flags & MAP_PRIVATE);
    hash_insert_locked(entry);
    lru_push_front_locked(entry);
    g_page_cache_resident_count++;
    *out_prot = LINUX_PROT_TO_PAL(prot, /*flags=*/0);
    spinlock_unlock(&g_page_cache_lock);
    return 0;
}

void page_cache_evict_range(struct libos_inode* inode, uintptr_t begin, uintptr_t end) {
    spinlock_lock(&g_page_cache_lock);
    struct page_cache_entry* entry = g_page_cache_lru_head;
    while (entry) {
        struct page_cache_entry* next = entry->lru_next;
        if (entry->inode == inode && entry->addr >= begin && entry->addr < end &&
                entry->state != PAGE_CACHE_EVICTED && !entry->pinned) {
            /* Lightweight hand-back: write back only a dirty page (a clean one,
             * write-protected or not, is current in the file by construction),
             * then flip the entry without evict_entry_locked's per-page PAL
             * free-and-realloc: the caller's whole-range free and re-alloc reset
             * the PAL tracker for these addresses wholesale. A page whose
             * write-back fails stays resident, exactly as an unevictable page
             * does. */
            if (entry->state != PAGE_CACHE_RESIDENT_DIRTY ||
                    write_back_page_locked(entry) == 0) {
                entry->state = PAGE_CACHE_EVICTED;
                entry->write_protected = false;
                g_page_cache_resident_count--;
                lru_remove_locked(entry);
                entry->lru_next = NULL;
                entry->lru_prev = g_page_cache_lru_tail;
                if (g_page_cache_lru_tail)
                    g_page_cache_lru_tail->lru_next = entry;
                else
                    g_page_cache_lru_head = entry;
                g_page_cache_lru_tail = entry;
            }
        }
        entry = next;
    }
    spinlock_unlock(&g_page_cache_lock);
}

void page_cache_unmap_range(struct libos_vma_info* vma_info, uintptr_t begin, uintptr_t end) {
    if (!vma_info->file || !vma_info->file->inode)
        return;
    struct libos_inode* inode = vma_info->file->inode;

    spinlock_lock(&g_page_cache_lock);
    struct page_cache_entry* entry = g_page_cache_lru_head;
    while (entry) {
        struct page_cache_entry* next = entry->lru_next;
        if (entry->inode == inode && entry->addr >= begin && entry->addr < end)
            entry_free_locked(entry);
        entry = next;
    }
    spinlock_unlock(&g_page_cache_lock);
}

/*
 * LibOS itself sometimes has to store into a resident page (the syscall-write overlay
 * in `sync_resident_pages`, the truncate tail zeroing in `page_cache_refresh_inode`).
 * The page may belong to a read-only mapping, where such a store would fault just
 * like a user store. Widen the page to writable for the store and restore the
 * mapping's exact protection afterwards; the window covers only LibOS's own copy,
 * never user execution, so a user store to the mapping still faults.
 *
 * Returns 1 if the page was widened (`*out_restore` must then be passed to
 * `page_cache_restore_prot` after the store), 0 if the page already was writable,
 * and a negative errno if widening failed (the caller then skips the store).
 */
static int page_cache_widen_for_store(struct page_cache_entry* entry,
                                      pal_prot_flags_t* out_restore) {
    if (entry->write_protected) {
        /* The page is writable by the mapping but protected read-only by the
         * cache's write-back tracking; widen it and restore it to read-only. */
        int ret = PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE,
                                          LINUX_PROT_TO_PAL(entry->prot, /*flags=*/0));
        if (ret < 0)
            return pal_to_unix_errno(ret);
        *out_restore = PAL_PROT_READ;
        return 1;
    }
    if (entry->prot & PROT_WRITE)
        return 0;
    pal_prot_flags_t restore = LINUX_PROT_TO_PAL(entry->prot, /*map_flags=*/0);
    int ret = PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE,
                                      restore | PAL_PROT_WRITE);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    *out_restore = restore;
    return 1;
}

static void page_cache_restore_prot(struct page_cache_entry* entry,
                                    pal_prot_flags_t restore) {
    /* The store is already done; a failure here would leave the page writable in a
     * read-only mapping. It cannot fail for a resident page in practice (this is the
     * plain mprotect path), so there is nothing useful to do with the result. */
    (void)PalVirtualMemoryProtect((void*)entry->addr, PAGE_SIZE, restore);
}

void page_cache_refresh_inode(struct libos_inode* inode, size_t new_file_size) {
    spinlock_lock(&g_page_cache_lock);
    struct page_cache_entry* entry = g_page_cache_lru_head;
    while (entry) {
        struct page_cache_entry* next = entry->lru_next;
        if (entry->inode != inode) {
            entry = next;
            continue;
        }
        uint64_t page_start = entry->page_index * PAGE_SIZE;
        if (page_start >= new_file_size) {
            /* The page starts at or beyond the new end of file: discard it, like Linux
             * discards pages past a truncate. Resident pages are returned to the
             * lazily-allocated state without write-back (never plain-freed: the next
             * fault on the page must recommit it, see `evict_entry_locked`); a later
             * fault on the partial last page refills from the backing, a fault fully
             * beyond EOF fails (SIGBUS). */
            if (entry->state != PAGE_CACHE_EVICTED)
                PalFreeThenLazyReallocCommittedPages((void*)entry->addr, PAGE_SIZE);
            entry_free_locked(entry);
        } else if (entry->state != PAGE_CACHE_EVICTED &&
                   page_start + PAGE_SIZE > new_file_size) {
            /* Resident partial page at the new EOF: Linux zeroes its tail. The dirty
             * state is kept; `write_back_page_locked` already clamps write-back to the
             * (new) file size, so the zeroed tail never reaches the backing. The
             * zeroing is a LibOS store into a possibly read-only mapping: widen and
             * restore around it. A page that is not currently committed is skipped:
             * the fill publishes it with the tail already zeroed. */
            if (page_cache_page_committed(entry->addr)) {
                pal_prot_flags_t restore_prot;
                int widened = page_cache_widen_for_store(entry, &restore_prot);
                if (widened >= 0) {
                    memset((void*)(entry->addr + (new_file_size - page_start)), 0,
                           page_start + PAGE_SIZE - new_file_size);
                    if (widened > 0)
                        page_cache_restore_prot(entry, restore_prot);
                }
            }
        }
        entry = next;
    }
    spinlock_unlock(&g_page_cache_lock);
}

/* Copy between a user buffer and the resident pages covering [`pos`, `pos` + `count`)
 * of `inode`. With `to_pages`, stores the buffer into the pages (syscall write);
 * otherwise loads the pages into the buffer (syscall read). */
static void sync_resident_pages(struct libos_inode* inode, void* buf, size_t count,
                                file_off_t pos, bool to_pages) {
    if (!count)
        return;
    uint64_t begin = (uint64_t)pos;
    uint64_t end = begin + count;

    spinlock_lock(&g_page_cache_lock);
    struct page_cache_entry* entry = g_page_cache_lru_head;
    while (entry) {
        struct page_cache_entry* next = entry->lru_next;
        if (entry->inode == inode && entry->state != PAGE_CACHE_EVICTED) {
            uint64_t page_start = entry->page_index * PAGE_SIZE;
            uint64_t page_end = page_start + PAGE_SIZE;
            if (page_start < end && begin < page_end &&
                    page_cache_page_committed(entry->addr)) {
                uint64_t from = MAX(begin, page_start);
                uint64_t to = MIN(end, page_end);
                if (to_pages) {
                    /* Storing the syscall buffer into the page is a LibOS store into a
                     * possibly read-only mapping: widen and restore around it (see
                     * `page_cache_widen_for_store`). */
                    pal_prot_flags_t restore_prot;
                    int widened = page_cache_widen_for_store(entry, &restore_prot);
                    if (widened >= 0) {
                        memcpy((void*)(entry->addr + (from - page_start)),
                               (uint8_t*)buf + (from - begin), to - from);
                        if (widened > 0)
                            page_cache_restore_prot(entry, restore_prot);
                    }
                } else {
                    memcpy((uint8_t*)buf + (from - begin),
                           (void*)(entry->addr + (from - page_start)), to - from);
                }
                lru_touch_locked(entry);
            }
        }
        entry = next;
    }
    spinlock_unlock(&g_page_cache_lock);
}

void page_cache_sync_after_read(struct libos_handle* hdl, void* buf, size_t count,
                                file_off_t pos) {
    if (!hdl->inode)
        return;
    sync_resident_pages(hdl->inode, buf, count, pos, /*to_pages=*/false);
}

void page_cache_update_after_write(struct libos_handle* hdl, const void* buf, size_t count,
                                   file_off_t pos) {
    if (!hdl->inode)
        return;
    sync_resident_pages(hdl->inode, (void*)buf, count, pos, /*to_pages=*/true);
}

bool page_cache_addr_beyond_eof(struct libos_handle* file, struct libos_vma_info* vma_info,
                                uintptr_t addr) {
    if (!file->inode)
        return false;
    uint64_t file_offset = vma_info->file_offset + (ALLOC_ALIGN_DOWN_PTR(addr) -
                                                     (uintptr_t)vma_info->addr);
    return file_offset >= (uint64_t)file->inode->size;
}
