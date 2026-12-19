/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2026 xnetsc */

/*
 * Per-page manifest loading for trusted files. See `libos_trusted_pages.h` for the
 * design; in short: a trusted file covered by the merged page list is mapped
 * lazily, each page is read in on first touch, hashed and compared with the
 * file's segment of the resident list, and a filled page is never unloaded.
 * Nothing of the file is read before the first touch, and the runtime builds no
 * hash table of its own.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "assert.h"
#include "crypto.h"
#include "libos_flags_conv.h"
#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_internal.h"
#include "libos_trusted_pages.h"
#include "libos_utils.h"
#include "libos_vma.h"
#include "pal.h"
#include "pal_error.h"
#include "spinlock.h"

bool trusted_pagelist_supported(void) {
    return PalLazyPageFillSupported();
}

/*
 * Records of pages already filled. A record does not hold content and is not a
 * cache: filled pages are never unloaded, so a record exists only to answer two
 * questions: was this mapping address already filled (a re-entered fill after the
 * host removed the enclave page must refill it), and may the mapping have stored
 * through it since (then the stored content exists nowhere else and a refill
 * would silently lose it, so the re-entered fill must fail instead).
 */
struct trusted_filled_page {
    struct libos_inode* inode;
    uintptr_t addr;
    uint64_t page_index;
    bool may_store;
    struct trusted_filled_page* hash_next;
};

#define TRUSTED_FILLED_BUCKETS 256

static spinlock_t g_trusted_filled_lock = INIT_SPINLOCK_UNLOCKED;
static struct trusted_filled_page* g_trusted_filled_buckets[TRUSTED_FILLED_BUCKETS];

/*
 * Bounce buffer for one file page. The fill reads the file page into this buffer
 * and verifies it here, and only then copies the verified bytes into the PAL's
 * bounce page, which the PAL publishes into the faulting page atomically: the
 * faulting page itself is never read or written by the fill. A single static
 * buffer suffices because the PAL serializes fill upcalls under its fill lock.
 */
static uint8_t g_trusted_fill_bounce[PAGE_SIZE];

static size_t addr_bucket(uintptr_t addr) {
    return (addr / PAGE_SIZE) & (TRUSTED_FILLED_BUCKETS - 1);
}

static struct trusted_filled_page* find_filled_locked(uintptr_t addr) {
    struct trusted_filled_page* rec = g_trusted_filled_buckets[addr_bucket(addr)];
    while (rec) {
        if (rec->addr == addr)
            return rec;
        rec = rec->hash_next;
    }
    return NULL;
}

static int read_page_exact(struct libos_handle* file, void* buf, uint64_t offset, size_t size) {
    size_t done = 0;
    while (done < size) {
        size_t count = size - done;
        int ret = PalStreamRead(file->pal_handle, offset + done, &count, (uint8_t*)buf + done);
        if (ret < 0) {
            if (ret == -PAL_ERROR_INTERRUPTED || ret == -PAL_ERROR_TRYAGAIN)
                continue;
            return pal_to_unix_errno(ret);
        }
        if (count == 0)
            return -EIO;
        done += count;
    }
    return 0;
}

int trusted_page_mmap(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                      uint64_t offset, size_t* out_valid_size) {
    __UNUSED(offset);
    if (!hdl->inode)
        return -EACCES;

    /* Allocate the whole range lazily and read nothing: pages are committed by the
     * PAL on first access and filled by `trusted_page_fill_page`. */
    pal_prot_flags_t pal_prot = LINUX_PROT_TO_PAL(prot, flags) | PAL_PROT_LAZYALLOC;
    int ret = PalVirtualMemoryAlloc(addr, size, pal_prot);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    ret = bkeep_vma_mark_trustedpage(addr);
    if (ret < 0) {
        PalVirtualMemoryFree(addr, size);
        return ret;
    }

    /* The whole range is addressable; end of file is enforced per page at fill time
     * (a fault on a page at or beyond the end of file fails and becomes SIGBUS). */
    *out_valid_size = size;
    return 0;
}

int trusted_page_msync(struct libos_handle* hdl, void* addr, size_t size, int prot, int flags,
                       uint64_t offset) {
    __UNUSED(hdl);
    __UNUSED(addr);
    __UNUSED(size);
    __UNUSED(prot);
    __UNUSED(offset);
    if (flags & MAP_PRIVATE)
        return 0;
    /* A shared mapping of a trusted file has nothing that may be written back: the
     * file is immutable. The pristine path produces -EACCES for this call (its
     * write-back attempt is refused by the trusted-file write check). */
    return -EACCES;
}

int trusted_page_fill_page(struct libos_handle* file, struct libos_vma_info* vma_info,
                           uintptr_t page_addr, uintptr_t fill_addr, bool page_was_present) {
    struct libos_inode* inode = file->inode;
    if (!inode)
        return -EACCES;

    size_t list_count = 0;
    const struct trusted_chunk_hash* list = chroot_inode_page_hashes(inode, &list_count);
    if (!list)
        return -EACCES;

    uint64_t file_offset = vma_info->file_offset + (page_addr - (uintptr_t)vma_info->addr);
    assert(file_offset % PAGE_SIZE == 0);
    uint64_t page_index = file_offset / PAGE_SIZE;

    if (page_was_present) {
        /* The PAL committed nothing for this fault: the page was already present,
         * which under the PAL fill lock means an earlier fill of this page
         * completed and the page still holds its verified contents, including
         * anything the mapping stored through it since (a filled page is never
         * unloaded; the only return to the lazy state is the rollback of a fill
         * that never completed, and that precedes any use of the page). Nothing
         * to fill. */
        return 0;
    }

    spinlock_lock(&g_trusted_filled_lock);
    struct trusted_filled_page* rec = find_filled_locked(page_addr);
    if (rec && rec->may_store) {
        /* This fill would publish the backing content over a page that was already
         * filled and that the mapping may have stored through (the host removed
         * the enclave page behind our back). The stored content exists nowhere
         * else; fail the fault rather than hand out the backing content. */
        spinlock_unlock(&g_trusted_filled_lock);
        return -EIO;
    }
    spinlock_unlock(&g_trusted_filled_lock);

    file_off_t file_size = inode->size;
    if (file_offset >= (uint64_t)file_size) {
        /* Beyond the end of file: fail the fault (SIGBUS via the caller chain). */
        return -EFAULT;
    }
    if (page_index >= list_count) {
        /* The list has no entry for this page: it does not verify. */
        return -EPERM;
    }

    size_t to_read = PAGE_SIZE;
    if (file_offset + to_read > (uint64_t)file_size)
        to_read = (size_t)(file_size - file_offset);

    /* Read and verify in the local bounce buffer; the verified bytes are copied
     * into the PAL's bounce page only after the content verifies. */
    int ret = read_page_exact(file, g_trusted_fill_bounce, file_offset, to_read);
    if (ret < 0)
        return ret;

    LIB_SHA256_CONTEXT sha;
    ret = lib_SHA256Init(&sha);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    ret = lib_SHA256Update(&sha, g_trusted_fill_bounce, to_read);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    struct trusted_chunk_hash page_hash[2];
    static_assert(sizeof(page_hash) * 8 == 256, "");
    ret = lib_SHA256Final(&sha, (uint8_t*)&page_hash[0]);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    if (memcmp(&list[page_index], &page_hash[0], sizeof(list[page_index]))) {
        /* The page does not verify. Fail the fault; the access becomes a memory
         * fault. There is no retry, no fallback and no skip. */
        return -EPERM;
    }

    memcpy((void*)fill_addr, g_trusted_fill_bounce, to_read);

    if (to_read < PAGE_SIZE)
        memset((void*)(fill_addr + to_read), 0, PAGE_SIZE - to_read);

    /* For a mapping created by the ELF loader, the rest of the page containing the
     * segment's data end reads as zeroes (the loader records the data end because
     * it cannot zero the tail itself: the page is not committed before the fill).
     * The data end is recorded in the faulting page's coordinates; translate it
     * into the bounce page. */
    if (vma_info->trusted_data_end > page_addr &&
            vma_info->trusted_data_end < page_addr + PAGE_SIZE)
        memset((void*)(fill_addr + (vma_info->trusted_data_end - page_addr)), 0,
               page_addr + PAGE_SIZE - vma_info->trusted_data_end);

    spinlock_lock(&g_trusted_filled_lock);
    rec = find_filled_locked(page_addr);
    if (!rec) {
        rec = malloc(sizeof(*rec));
        if (rec) {
            size_t bucket = addr_bucket(page_addr);
            rec->hash_next = g_trusted_filled_buckets[bucket];
            g_trusted_filled_buckets[bucket] = rec;
        }
    }
    if (rec) {
        rec->inode = inode;
        rec->addr = page_addr;
        rec->page_index = page_index;
        rec->may_store = !!(vma_info->prot & PROT_WRITE);
    }
    spinlock_unlock(&g_trusted_filled_lock);
    return 0;
}

void trusted_page_unmap_range(struct libos_vma_info* vma_info, uintptr_t begin, uintptr_t end) {
    if (!vma_info->file || !vma_info->file->inode)
        return;
    struct libos_inode* inode = vma_info->file->inode;

    spinlock_lock(&g_trusted_filled_lock);
    for (size_t i = 0; i < TRUSTED_FILLED_BUCKETS; i++) {
        struct trusted_filled_page** link = &g_trusted_filled_buckets[i];
        while (*link) {
            struct trusted_filled_page* rec = *link;
            if (rec->inode == inode && rec->addr >= begin && rec->addr < end) {
                *link = rec->hash_next;
                free(rec);
            } else {
                link = &rec->hash_next;
            }
        }
    }
    spinlock_unlock(&g_trusted_filled_lock);
}

bool trusted_page_addr_beyond_eof(struct libos_handle* file, struct libos_vma_info* vma_info,
                                  uintptr_t addr) {
    if (!file->inode)
        return false;
    uint64_t file_offset = vma_info->file_offset + (addr - (uintptr_t)vma_info->addr);
    uint64_t page_start = ALIGN_DOWN(file_offset, PAGE_SIZE);
    return page_start >= (uint64_t)file->inode->size;
}
