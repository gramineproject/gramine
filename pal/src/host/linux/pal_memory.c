/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University
 * Copyright (C) 2022 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

/*
 * This file contains APIs that allocate, free or protect virtual memory.
 */

#include <asm/fcntl.h>
#include <asm/mman.h>

#include "api.h"
#include "linux_utils.h"
#include "pal.h"
#include "pal_error.h"
#include "pal_flags_conv.h"
#include "pal_internal.h"
#include "pal_linux.h"
#include "pal_linux_error.h"

uintptr_t g_vdso_start = 0;
uintptr_t g_vdso_end = 0;

bool is_in_vdso(uintptr_t addr) {
    return (g_vdso_start || g_vdso_end) && g_vdso_start <= addr && addr < g_vdso_end;
}

/* The protection-key birth ranges registered by
 * `_PalVirtualMemoryTagKey` and `_PalVirtualMemoryTagRange`:
 * allocations made inside one of them are tagged with its key at
 * allocation time.
 *
 * Each range is backed by ONE memfd, created at registration, and
 * allocations inside the range map from that file at the range
 * offset. The backing must be a single file: the generic allocation
 * below is MAP_SHARED|MAP_ANONYMOUS, i.e. a new shmem file per
 * allocation, and the host kernel refuses pkey_mprotect (EPERM)
 * once roughly 16.7k pkey-tagged pages backed by distinct shmem
 * files are concurrently mapped (measured on the frame pool, whose
 * tagged homes accumulate monotonically until the switch-out sync
 * fails with EACCES at pool page ~16722). Pages of one file carry
 * the tag without that ceiling (the same measurement reaches
 * 200000 pages). A free inside the range discards the file range
 * (hole punch), so a later allocation there reads zeros, exactly
 * as a fresh anonymous allocation does. */
#define PKEY_TAG_RANGES_MAX 4
static struct {
    void* base;
    size_t size;
    int key;
    int fd;
} g_pkey_tag_ranges[PKEY_TAG_RANGES_MAX];
static size_t g_pkey_tag_ranges_cnt = 0;

#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE   0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE  0x02
#endif

static int pkey_tag_range_register(void* addr, size_t size, int key) {
    for (size_t i = 0; i < g_pkey_tag_ranges_cnt; i++) {
        if (g_pkey_tag_ranges[i].base == addr && g_pkey_tag_ranges[i].size == size) {
            g_pkey_tag_ranges[i].key = key;
            return 0;
        }
    }
    if (g_pkey_tag_ranges_cnt >= PKEY_TAG_RANGES_MAX)
        return PAL_ERROR_NOMEM;
    long fd = DO_SYSCALL(memfd_create, "gramine_pkey_tag_range", /*flags=*/0);
    if (fd < 0)
        return unix_to_pal_error((int)fd);
    long fret = DO_SYSCALL(ftruncate, (int)fd, (long)size);
    if (fret < 0) {
        DO_SYSCALL(close, (int)fd);
        return unix_to_pal_error((int)fret);
    }
    g_pkey_tag_ranges[g_pkey_tag_ranges_cnt].base = addr;
    g_pkey_tag_ranges[g_pkey_tag_ranges_cnt].size = size;
    g_pkey_tag_ranges[g_pkey_tag_ranges_cnt].key  = key;
    g_pkey_tag_ranges[g_pkey_tag_ranges_cnt].fd   = (int)fd;
    g_pkey_tag_ranges_cnt++;
    return 0;
}

static int pkey_tag_range_for(void* addr, size_t size) {
    for (size_t i = 0; i < g_pkey_tag_ranges_cnt; i++) {
        if (addr >= g_pkey_tag_ranges[i].base
                && (uintptr_t)addr + size
                       <= (uintptr_t)g_pkey_tag_ranges[i].base + g_pkey_tag_ranges[i].size)
            return (int)i;
    }
    return -1;
}

static int pkey_tag_key_for(void* addr, size_t size) {
    int idx = pkey_tag_range_for(addr, size);
    return idx < 0 ? -1 : g_pkey_tag_ranges[idx].key;
}

int _PalVirtualMemoryTagKey(void* addr, size_t size, int* out_key) {
    long key = DO_SYSCALL(pkey_alloc, 0, 0);
    if (key < 0)
        return unix_to_pal_error((int)key);
    int ret = pkey_tag_range_register(addr, size, (int)key);
    if (ret < 0) {
        DO_SYSCALL(pkey_free, (int)key);
        return ret;
    }
    *out_key = (int)key;
    return 0;
}

int _PalVirtualMemoryAllocKey(int* out_key) {
    long key = DO_SYSCALL(pkey_alloc, 0, 0);
    if (key < 0)
        return unix_to_pal_error((int)key);
    *out_key = (int)key;
    return 0;
}

int _PalVirtualMemoryFreeKey(int key) {
    long ret = DO_SYSCALL(pkey_free, key);
    return ret < 0 ? unix_to_pal_error((int)ret) : 0;
}

int _PalVirtualMemoryTagRange(void* addr, size_t size, int key) {
    return pkey_tag_range_register(addr, size, key);
}

int _PalVirtualMemoryRetag(void* addr, size_t size, pal_prot_flags_t prot, int key) {
    int ret = DO_SYSCALL(pkey_mprotect, addr, size, PAL_PROT_TO_LINUX(prot), key);
    return ret < 0 ? unix_to_pal_error((int)ret) : 0;
}

int _PalVirtualMemoryAlloc(void* addr, size_t size, pal_prot_flags_t prot) {
    assert(WITHIN_MASK(prot, PAL_PROT_MASK));
    assert(addr);

    int flags = PAL_MEM_FLAGS_TO_LINUX(prot);
    int linux_prot = PAL_PROT_TO_LINUX(prot);

    /* An allocation fully inside a protection-key tag range maps
     * from the range's single backing file at the range offset
     * (see the registration comment); MAP_FIXED_NOREPLACE keeps the
     * occupied-address behaviour (STREAMEXIST) identical. */
    int tag_idx = pkey_tag_range_for(addr, size);
    int tag_fd = tag_idx < 0 ? -1 : g_pkey_tag_ranges[tag_idx].fd;
    uint64_t tag_off = tag_idx < 0 ? 0 : (uint64_t)((uintptr_t)addr - (uintptr_t)g_pkey_tag_ranges[tag_idx].base);

    flags |= MAP_FIXED_NOREPLACE;
    void* res_addr;
    if (tag_fd >= 0) {
        res_addr = (void*)DO_SYSCALL(mmap, addr, size, linux_prot, flags, tag_fd, tag_off);
    } else {
        flags |= MAP_ANONYMOUS;
        res_addr = (void*)DO_SYSCALL(mmap, addr, size, linux_prot, flags, -1, 0);
    }

    if (IS_PTR_ERR(res_addr)) {
        int ret = PTR_TO_ERR(res_addr);
        if (ret == -ENOMEM && FIRST_TIME()) {
            log_debug("Host Linux returned -ENOMEM on mmap(); this may happen because process's "
                      "maximum number of mappings would be exceeded. Gramine cannot handle this "
                      "case. You may want to increase the value in /proc/sys/vm/max_map_count.");
        }

        return unix_to_pal_error(ret);
    }

    assert(res_addr == addr);

    /* An allocation inside a protection-key birth range gains the
     * range's key, with the protection the allocation itself
     * carries. */
    int tag_key = pkey_tag_key_for(addr, size);
    if (tag_key >= 0) {
        int ret = DO_SYSCALL(pkey_mprotect, addr, size, linux_prot, tag_key);
        if (ret < 0) {
            DO_SYSCALL(munmap, addr, size);
            return unix_to_pal_error(ret);
        }
    }

    return 0;
}

int _PalVirtualMemoryFree(void* addr, size_t size) {
    int ret = DO_SYSCALL(munmap, addr, size);
    if (ret == -ENOMEM && FIRST_TIME()) {
        log_error("Host Linux returned -ENOMEM on munmap(); this may happen because process's "
                  "maximum number of mappings would be exceeded. Gramine cannot handle this case. "
                  "You may want to increase the value in /proc/sys/vm/max_map_count.");
    }
    if (ret < 0)
        return unix_to_pal_error(ret);
    /* A free fully inside a protection-key tag range also discards
     * the range's backing-file range, so the next allocation there
     * reads zeros (see the registration comment). The punch is
     * unconditional for in-range frees: it is a no-op for offsets
     * never written through the file (in particular pages mapped
     * before the range was registered, whose content lived in
     * their own per-allocation files and died with the munmap). */
    int tag_idx = pkey_tag_range_for(addr, size);
    if (tag_idx >= 0 && g_pkey_tag_ranges[tag_idx].fd >= 0) {
        uint64_t off = (uint64_t)((uintptr_t)addr - (uintptr_t)g_pkey_tag_ranges[tag_idx].base);
        (void)DO_SYSCALL(fallocate, g_pkey_tag_ranges[tag_idx].fd,
                         FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, (long)size);
    }
    return 0;
}

int _PalVirtualMemoryProtect(void* addr, size_t size, pal_prot_flags_t prot) {
    int ret = DO_SYSCALL(mprotect, addr, size, PAL_PROT_TO_LINUX(prot));
    return ret < 0 ? unix_to_pal_error(ret) : 0;
}

static int read_proc_meminfo(const char* key, unsigned long* val) {
    int fd = DO_SYSCALL(open, "/proc/meminfo", O_RDONLY | O_CLOEXEC, 0);

    if (fd < 0)
        return PAL_ERROR_DENIED;

    char buffer[40];
    int ret = 0;
    size_t n;
    size_t r = 0;
    size_t len = strlen(key);

    ret = PAL_ERROR_DENIED;
    while (1) {
        ret = DO_SYSCALL(read, fd, buffer + r, 40 - r);
        if (ret < 0) {
            ret = PAL_ERROR_DENIED;
            break;
        }

        for (n = r; n < r + ret; n++)
            if (buffer[n] == '\n')
                break;

        r += ret;
        if (n == r + ret || n <= len) {
            ret = PAL_ERROR_INVAL;
            break;
        }

        if (!memcmp(key, buffer, len) && buffer[len] == ':') {
            for (size_t i = len + 1; i < n; i++)
                if (buffer[i] != ' ') {
                    *val = atol(buffer + i);
                    break;
                }
            ret = 0;
            break;
        }

        memmove(buffer, buffer + n + 1, r - n - 1);
        r -= n + 1;
    }

    DO_SYSCALL(close, fd);
    return ret;
}

unsigned long _PalMemoryQuota(void) {
    if (g_pal_linux_state.memory_quota == (unsigned long)-1)
        return 0;

    if (g_pal_linux_state.memory_quota)
        return g_pal_linux_state.memory_quota;

    unsigned long quota = 0;
    if (read_proc_meminfo("MemTotal", &quota) < 0) {
        g_pal_linux_state.memory_quota = (unsigned long)-1;
        return 0;
    }

    return (g_pal_linux_state.memory_quota = quota * 1024);
}

struct proc_maps_info {
    uintptr_t vdso_start;
    uintptr_t vdso_end;
    uintptr_t highest_addr;
    uintptr_t stack_top;
};

static int proc_maps_info_callback(struct proc_maps_range* r, void* arg) {
    struct proc_maps_info* proc_maps_info = arg;

    if (r->name) {
        if (!strcmp(r->name, "[vdso]")) {
            proc_maps_info->vdso_start = r->start;
            proc_maps_info->vdso_end = r->end;
        } else if (!strcmp(r->name, "[stack]")) {
            proc_maps_info->stack_top = r->start;
        }
    }

    if (proc_maps_info->highest_addr < r->end) {
        proc_maps_info->highest_addr = r->end;
    }

    return pal_add_initial_range(r->start, r->end - r->start, r->prot, r->name ?: "");
}

int init_memory_bookkeeping(void) {
    struct proc_maps_info proc_maps_info = { 0 };
    int ret = parse_proc_maps("/proc/self/maps", &proc_maps_info_callback, &proc_maps_info);
    if (ret < 0) {
        return unix_to_pal_error(ret);
    }

    if (proc_maps_info.stack_top == 0) {
        log_error("failed to find the stack in \"/proc/self/maps\"");
        return PAL_ERROR_NOMEM;
    }

#ifdef __hppa__
#error "Your arch grows stack towards high addresses, this is not supported."
#endif
    /* Allocate a guard page above the stack. We do not support further stack auto growth. */
    void* ptr = (void*)(proc_maps_info.stack_top - PAGE_SIZE);
    void* mmap_ret = (void*)DO_SYSCALL(mmap, ptr, PAGE_SIZE, PROT_NONE,
                                       MAP_FIXED_NOREPLACE | MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (IS_PTR_ERR(mmap_ret)) {
        ret = PTR_TO_ERR(mmap_ret);
        log_error("failed to map a stack guard page: %s", unix_strerror(ret));
        return unix_to_pal_error(ret);
    }
    assert(mmap_ret == ptr);
    ret = pal_add_initial_range((uintptr_t)ptr, PAGE_SIZE, /*prot=*/0, "stack guard");
    if (ret < 0) {
        return ret;
    }

    uintptr_t start_addr = MMAP_MIN_ADDR;
    uintptr_t end_addr = MIN(proc_maps_info.highest_addr, ARCH_HIGHEST_ADDR);

    /* Verify that the address is mappable. `MMAP_MIN_ADDR` is hardcoded in Gramine and actual min
     * mmap address could be different. */
    while (1) {
        if (start_addr >= end_addr) {
            return PAL_ERROR_NOMEM;
        }

        ptr = (void*)DO_SYSCALL(mmap, start_addr, PAGE_SIZE, PROT_NONE,
                                MAP_FIXED_NOREPLACE | MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (!IS_PTR_ERR(ptr)) {
            assert(ptr == (void*)start_addr);
            DO_SYSCALL(munmap, ptr, g_pal_public_state.alloc_align);
            break;
        } else if (PTR_TO_ERR(ptr) == -EEXIST) {
            break;
        }

        if (start_addr >> (sizeof(start_addr) * 8 - 1)) {
            /* Address would overflow. */
            return PAL_ERROR_NOMEM;
        }
        start_addr <<= 1;
    }

    g_pal_public_state.memory_address_start = (void*)start_addr;
    g_pal_public_state.memory_address_end = (void*)end_addr;

    g_pal_public_state.shared_address_start = g_pal_public_state.memory_address_start;
    g_pal_public_state.shared_address_end = g_pal_public_state.memory_address_end;

    g_vdso_start = proc_maps_info.vdso_start;
    g_vdso_end = proc_maps_info.vdso_end;
    return 0;
}

/* This fd is never closed (but it does not live through `execve`). */
static int g_reserved_ranges_fd = -1;

void pal_read_next_reserved_range(uintptr_t last_range_start, uintptr_t* out_next_range_start,
                                  uintptr_t* out_next_range_end) {
    __UNUSED(last_range_start);
    uintptr_t new_range[2];

    int ret = -EBADF;
    if (g_reserved_ranges_fd >= 0) {
        ret = read_all(g_reserved_ranges_fd, new_range, sizeof(new_range));
    }
    if (ret < 0) {
        *out_next_range_start = 0;
        *out_next_range_end = 0;
        return;
    }

    assert(new_range[0] <= new_range[1] && new_range[1] <= last_range_start);
    *out_next_range_start = new_range[0];
    *out_next_range_end = new_range[1];
}

int init_reserved_ranges(int fd) {
    int ret = DO_SYSCALL(fcntl, fd, F_SETFD, FD_CLOEXEC);
    if (ret < 0) {
        return unix_to_pal_error(ret);
    }
    g_reserved_ranges_fd = fd;
    return 0;
}
