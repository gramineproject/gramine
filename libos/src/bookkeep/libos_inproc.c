/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * In-enclave multi-process support (patch 0005): scheduler, address-space layout,
 * in-enclave `fork`, process exit cleanup and the shared-mapping registry.
 *
 * One LibOS instance hosts multiple processes inside a single enclave, in the
 * slot form or the window form (see `libos_inproc.h` for the classification).
 * In the slot form each process's private pages stay resident in its own span
 * and its threads run concurrently with the other tenants'; explicitly shared
 * mappings live in the shared zone. In the window form exactly one process is
 * active at a time: its private pages reside in the execution window (span 0)
 * with their recorded permissions, every other process's private pages sit in
 * its storage region with page permissions set to none (see
 * `libos/src/bookkeep/libos_vma.c` for the switch machinery). The isolation
 * provided here is fault containment between cooperating, measured programs
 * of one trust domain, not a security boundary.
 */

#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "assert.h"
#include "elf.h"
#include "libos_context.h"
#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_ipc.h"
#include "libos_lock.h"
#include "libos_process.h"
#include "libos_rwlock.h"
#include "libos_signal.h"
#include "libos_tcb.h"
#include "libos_thread.h"
#include "libos_types.h"
#include "libos_utils.h"
#include "libos_vma.h"
#include "linux_abi/errors.h"
#include "linux_abi/sched.h"
#include "list.h"
#include "pal.h"
#include "spinlock.h"
#include "toml_utils.h"

static bool g_inproc_enabled = false;
int g_inproc_pool_pkey = -1;
int g_inproc_sealed_pkey = -1;
uint32_t g_inproc_keys_deny_mask = 0;
int g_inproc_active_pkey = -1;

int inproc_process_pkey_alloc(void) {
    int key = -1;
    int ret = PalVirtualMemoryAllocKey(&key);
    if (ret < 0 || key <= 0)
        return -1;
    g_inproc_keys_deny_mask |= 3u << (2 * key);
    return key;
}

void inproc_process_pkey_release(int key) {
    if (key <= 0)
        return;
    g_inproc_keys_deny_mask &= ~(3u << (2 * key));
    (void)PalVirtualMemoryFreeKey(key);
}

int inproc_tag_key(struct libos_process* proc) {
    return proc->inproc_pkey > 0 ? proc->inproc_pkey : 0;
}

/* Address layout (the internal and shared zones and each storage slot
 * are one `g_region_size`; the spans tile the rest of the user range):
 *   [user_start, +max spans)       per-process spans (span 0 first)
 *   [+max spans, +psealed span)    physical-seal tracking storage
 *   [then +1 region)               LibOS-internal zone
 *   [+1 region, +2 regions)        shared zone
 *   [+2 regions, +(2 + max))       per-process storage slots
 * Span 0 is the classic execution window: a window-form process's
 * private pages reside there while it is active, and an unhosted
 * initial process is confined to it exactly as it was to the window
 * before the slot form. A slot process owns one whole span: its
 * pages stay resident there and are never switched. All spans have
 * the same size (`g_span_size`).
 * The zones tile the PAL user range from its start up to the early
 * LibOS memory range; the rest of the range is not used by any zone. */
static uintptr_t g_window_base;
static uintptr_t g_window_end;
static size_t g_span_size;
static uintptr_t g_span_zone_end;
static uint64_t g_span_slots;
/* Set by `inproc_classify_initial`: this instance's tree is a slot
 * tree when its initial process classified SLOT. In a slot tree the
 * ET_EXEC territory holder (class OUT) is a resident tenant like
 * any slot process; in a window tree the OUT process is the window
 * tenant and is governed by the window discipline instead. */
static bool g_slot_tree;
static uintptr_t g_psealed_storage_base;
static size_t g_psealed_storage_size;
static uintptr_t g_res_storage_base;
static size_t g_res_storage_size;
static uintptr_t g_key_storage_base;
static size_t g_key_storage_size;
static uintptr_t g_internal_base;
static uintptr_t g_internal_end;
static uintptr_t g_shared_base;
static uintptr_t g_shared_end;
static uintptr_t g_storage_base;
static size_t g_region_size;
static uint64_t g_max_processes;

/* Storage slot allocation bitmap (bit i set: slot i in use) and the scheduler lock.
 * The scheduler lock serializes process switches, runnable-thread accounting and
 * process exit bookkeeping. Lock order: `g_inproc_lock` before per-process locks
 * (`children_lock`, `signal_queue_lock`) and before `vma_tree_lock`. */
static uint64_t g_storage_slots;
static struct libos_lock g_inproc_lock;

/* Registry of explicitly shared mappings in the shared zone. A shared allocation is
 * created by the first mapping, inherited by children on fork (reference count) and
 * its pages are freed only when the last reference is dropped. Protected by its own
 * leaf lock, not `g_inproc_lock`: the exit path calls the release function from
 * `vma_inproc_remove_all` while already holding `g_inproc_lock`, and the registry
 * functions never take any other lock, so the two locks are never nested. */
DEFINE_LIST(inproc_shared_alloc);
DEFINE_LISTP(inproc_shared_alloc);
struct inproc_shared_alloc {
    uintptr_t begin;
    size_t length;
    unsigned int refcount;
    LIST_TYPE(inproc_shared_alloc) list;
};
static LISTP_TYPE(inproc_shared_alloc) g_shared_allocs;
static struct libos_lock g_shared_allocs_lock;

/* SCM_RIGHTS transfer queues (see `libos_inproc.h`). Guarded by their own leaf
 * lock: sends and receives happen on ordinary syscall paths that hold no
 * in-enclave lock. Queues are keyed by the connection's bound unix address;
 * with several simultaneous clients of one listening socket the batches are
 * delivered FIFO per address, the framing limit of the underlying byte
 * stream. */
#define INPROC_SCM_MAX_KEYS    32
#define INPROC_SCM_MAX_BATCHES 8

struct inproc_scm_batch {
    size_t count;
    struct libos_handle* handles[INPROC_SCM_MAX_FDS];
};

struct inproc_scm_queue {
    bool used;
    size_t key_len;
    char key[sizeof(struct sockaddr_storage)];
    size_t head;
    size_t tail;
    struct inproc_scm_batch batches[INPROC_SCM_MAX_BATCHES];
};

static struct libos_lock g_scm_lock;
static struct inproc_scm_queue g_scm_queues[INPROC_SCM_MAX_KEYS];

static uint32_t g_inproc_gen_counter = 0;

bool inproc_is_enabled(void) {
    return g_inproc_enabled;
}

bool inproc_config_enabled(void) {
    bool enabled = false;
    if (toml_bool_in(g_manifest_root, "libos.inproc_processes", /*defaultval=*/false,
                     &enabled) < 0)
        return false;
    return enabled;
}

void* inproc_window_base(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_start;
    return (void*)g_window_base;
}

void* inproc_window_end(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    return (void*)g_window_end;
}

void* inproc_span_zone_base(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_start;
    return (void*)g_window_base;
}

void* inproc_span_zone_end(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    return (void*)g_span_zone_end;
}

bool inproc_proc_is_slot(struct libos_process* proc) {
    return proc && proc->inproc_class == INPROC_CLASS_SLOT;
}

/* A resident process runs in its own span, concurrently with every
 * other tenant, outside the window discipline: every slot process,
 * and the ET_EXEC territory holder of a slot tree (class OUT
 * there). Scheduler accounting, gating and preparation are all
 * no-ops for resident processes. In a window tree no process is
 * resident by this test except slot processes, which do not occur
 * there. */
bool inproc_proc_is_resident(struct libos_process* proc) {
    if (!proc)
        return false;
    if (proc->inproc_class == INPROC_CLASS_SLOT)
        return true;
    return g_slot_tree && proc->inproc_class == INPROC_CLASS_OUT;
}

bool inproc_hosting_current(void) {
    return g_inproc_enabled && inproc_proc_is_slot(get_cur_process());
}

void* inproc_proc_alloc_base(struct libos_process* proc) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_start;
    if (inproc_proc_is_slot(proc))
        return (void*)proc->inproc_span_base;
    return (void*)g_window_base;
}

void* inproc_proc_alloc_end(struct libos_process* proc) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    if (inproc_proc_is_slot(proc))
        return (void*)(proc->inproc_span_base + g_span_size);
    return (void*)g_window_end;
}

int inproc_user_key_current(void) {
    struct libos_thread* thread = get_cur_thread();
    if (thread && inproc_proc_is_resident(thread->process))
        return thread->process->inproc_pkey;
    return g_inproc_active_pkey;
}

/* Classifies the initial process (see `libos_inproc.h`). The initial
 * process was given span 0's bookkeeping in `inproc_init`; this only
 * decides its class, from the initial executable's ELF type. A
 * position-independent image with a protection key of its own is
 * hosted in the slot form; anything else is not hosted, so its
 * children take the original new-enclave path and its own behavior
 * is the pre-0005 behavior in span 0. */
int inproc_classify_initial(void) {
    if (!g_inproc_enabled)
        return 0;
    struct libos_process* init = &g_init_process;
    init->inproc_span_index = 0;
    init->inproc_span_base = g_window_base;
    g_span_slots |= 1ull;

    uint16_t type = 0;
    int ret = rtld_peek_elf_type(init->exec, &type);
    if (ret == 0 && type == ET_DYN && init->inproc_pkey > 0) {
        init->inproc_class = INPROC_CLASS_SLOT;
        g_slot_tree = true;
        log_debug("inproc: the initial image is position-independent; hosting "
                  "this tree in the slot form");
    } else {
        init->inproc_class = INPROC_CLASS_OUT;
        if (ret == 0 && type == ET_DYN)
            log_warning("inproc: the initial image is position-independent but "
                        "the process holds no protection key; not hosting");
    }
    return 0;
}

/* Span assignment (the caller holds `g_inproc_lock`, except during
 * init): bit i of `g_span_slots` set means span i is owned. The
 * scan starts at 1: span 0 is the ET_EXEC territory, never an
 * ordinary slot span. It is assigned directly, by
 * `inproc_classify_initial` to the initial process and by
 * `inproc_exec_transition` to a process taking the territory,
 * and freed back to the territory state by the exit teardown.
 * Handing span 0 to a slot birth once the initial process has
 * exited would make the bitmap's territory test in the exec
 * transition read a resident slot tenant as the territory
 * holder (and the transition's fixed-address load collide with
 * that tenant's resident image): a slot process in span 0 is
 * not the holder, and the count the permanent ruling caps is
 * the non-PIE count, not span 0's occupancy (39:208x Item 18). */
static int inproc_span_alloc_locked(void) {
    for (uint64_t i = 1; i < g_max_processes; i++) {
        if (!(g_span_slots & (1ull << i))) {
            g_span_slots |= 1ull << i;
            return (int)i;
        }
    }
    return -1;
}

static void inproc_span_free_locked(int index) {
    if (index >= 0 && (uint64_t)index < g_max_processes)
        g_span_slots &= ~(1ull << index);
}

/* The exec class transition (user ruling of 2026-12-31 20:25 to
 * 20:30 CST, PATCH5-LOG round 39:207x Item 14; the release account
 * is Item 15). Called from `libos_syscall_execve` after the new
 * image is settled and before any state is touched: a negative
 * return fails the exec with the process intact. In a slot tree
 * the ET_EXEC territory is span 0: it is held exactly when a live
 * process other than the exec'ing one occupies span 0, and free
 * exactly when span 0 is unoccupied or the exec'ing process
 * itself occupies it. The transitions:
 * - slot process, new image ET_EXEC, territory free: the process
 *   releases its span, takes span 0, and becomes the territory
 *   holder (class OUT). A slot process already in span 0 changes
 *   class in place.
 * - slot process, new image ET_EXEC, territory held by another:
 *   the exec is refused with -ENOEXEC. This is the permanent
 *   ruling of 2026-12-31 22:51 CST (PATCH5-LOG round 39:208x
 *   Item 1: "永久遵守一个飞地只能最多有一个非 pie 的，超出报错"):
 *   one enclave holds at most one non-PIE process, the count is
 *   0 or 1 forever, and an operation that would make it 2 inside
 *   the enclave fails with an error. The refusal is the final
 *   behavior, not a placeholder: it closes Item 13's Case A and
 *   Case B, and no exec-point new-enclave fallback is to be
 *   built. Every other exec follows the invariant.
 * - territory holder, new image ET_DYN: the process takes a
 *   fresh span (allocated first, so span 0 is never re-handed to
 *   it), releases the territory, and becomes a slot process.
 *   No free span fails the exec with -ENOMEM.
 * - Same-class execs (slot to ET_DYN, holder to ET_EXEC) change
 *   nothing: span and protection key are kept.
 * In a window tree there are no transitions: the single OUT
 * process's behavior is the pre-0005 behavior throughout. The
 * protection key is the process's own in every case and is never
 * part of a transition. */
int inproc_exec_transition(struct libos_process* proc, uint16_t new_type) {
    if (!g_inproc_enabled || !g_slot_tree)
        return 0;
    if (new_type != ET_DYN && new_type != ET_EXEC)
        return 0;

    lock(&g_inproc_lock);
    int ret = 0;
    if (new_type == ET_EXEC && proc->inproc_class == INPROC_CLASS_SLOT) {
        if (proc->inproc_span_index != 0) {
            if (g_span_slots & 1ull) {
                ret = -ENOEXEC;
                goto out;
            }
            inproc_span_free_locked(proc->inproc_span_index);
            g_span_slots |= 1ull;
            proc->inproc_span_index = 0;
            proc->inproc_span_base = g_window_base;
        }
        proc->inproc_class = INPROC_CLASS_OUT;
    } else if (new_type == ET_DYN && proc->inproc_class == INPROC_CLASS_OUT) {
        int idx = inproc_span_alloc_locked();
        if (idx < 0) {
            ret = -ENOMEM;
            goto out;
        }
        inproc_span_free_locked(0);
        proc->inproc_span_index = idx;
        proc->inproc_span_base = g_window_base + (uintptr_t)idx * g_span_size;
        proc->inproc_class = INPROC_CLASS_SLOT;
    }
out:
    unlock(&g_inproc_lock);
    return ret;
}

/* The seal-state storage accessors return the layout globals
 * unconditionally: their only caller is the frame layer's setup,
 * which runs inside `inproc_init` before `g_inproc_enabled` is set. */
void* inproc_psealed_storage_base(void) {
    return (void*)g_psealed_storage_base;
}

size_t inproc_psealed_storage_size(void) {
    return g_psealed_storage_size;
}

void* inproc_res_storage_base(void) {
    return (void*)g_res_storage_base;
}

size_t inproc_res_storage_size(void) {
    return g_res_storage_size;
}

void* inproc_key_storage_base(void) {
    return (void*)g_key_storage_base;
}

size_t inproc_key_storage_size(void) {
    return g_key_storage_size;
}



void* inproc_internal_base(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_start;
    return (void*)g_internal_base;
}

void* inproc_internal_end(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    return (void*)g_internal_end;
}

void* inproc_shared_base(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    return (void*)g_shared_base;
}

void* inproc_shared_end(void) {
    if (!g_inproc_enabled)
        return g_pal_public_state->memory_address_end;
    return (void*)g_shared_end;
}

size_t inproc_region_size(void) {
    return g_region_size;
}

bool inproc_addr_is_shared(const void* addr) {
    return g_inproc_enabled && (uintptr_t)addr >= g_shared_base
           && (uintptr_t)addr < g_shared_end;
}

int inproc_init(void) {
    bool enabled = false;
    int ret = toml_bool_in(g_manifest_root, "libos.inproc_processes", /*defaultval=*/false,
                           &enabled);
    if (ret < 0) {
        log_error("Cannot parse 'libos.inproc_processes' (the value must be `true` or `false`)");
        return ret;
    }
    if (!enabled)
        return 0;

    if (!PalPageProtectSupported()) {
        /* Without page protection the direct-read hard line cannot be implemented;
         * fall back to the pre-0005 behavior (cross-enclave fork). */
        log_warning("In-enclave multi-process support requires PAL page protection, "
                    "falling back to cross-enclave processes");
        return 0;
    }

    int64_t max_processes = 0;
    ret = toml_int_in(g_manifest_root, "libos.inproc_max_processes", /*defaultval=*/8,
                      &max_processes);
    if (ret < 0) {
        log_error("Cannot parse 'libos.inproc_max_processes' (the value must be an integer)");
        return ret;
    }
    int64_t region_size = 0;
    ret = toml_int_in(g_manifest_root, "libos.inproc_region_size", /*defaultval=*/0,
                      &region_size);
    if (ret < 0) {
        log_error("Cannot parse 'libos.inproc_region_size' (the value must be an integer)");
        return ret;
    }
    if (max_processes < 1 || max_processes > 64) {
        log_error("libos.inproc_max_processes must be between 1 and 64");
        return -EINVAL;
    }

    uintptr_t user_start = (uintptr_t)g_pal_public_state->memory_address_start;
    uintptr_t user_end   = (uintptr_t)g_pal_public_state->memory_address_end;
    /* Zone units of the tiled layout: one span per process, the
     * internal zone, the shared zone, and one storage slot per
     * process. */
    uint64_t zones = (uint64_t)max_processes * 2 + 2;

    /* The zones must not overlap the early LibOS memory range: allocations made before
     * this point (trusted/allowed file lists, initial VMAs) live there and are not
     * subject to the zone clamping. The zones therefore tile the user range from its
     * start up to that range (or to the range's end when the early range lies outside
     * the user range). */
    uintptr_t early_start = (uintptr_t)g_pal_public_state->early_libos_mem_range_start;
    uintptr_t early_end   = (uintptr_t)g_pal_public_state->early_libos_mem_range_end;
    uintptr_t zones_top   = user_end;
    if (early_start > user_start && early_start < user_end)
        zones_top = early_start;

    /* The physical-seal tracking (libos_vma.c) keeps one bit per page
     * of the PAL user range. The bitset is sized by that VA span,
     * which on the direct PAL is roughly 128 TiB, so it cannot live
     * in a committed-content allocation such as the frame arena: it
     * gets its own span of the tiled layout, carved beside the spans.
     * The span is at most one page in 32768 of the range. The frame
     * layer commits the bitset in this span in chunks on first
     * write (see `inproc_frames_init`). */
    size_t psealed_span = (((user_end - user_start) / PAGE_SIZE + 7) / 8 + PAGE_SIZE - 1)
                          & ~(size_t)(PAGE_SIZE - 1);
    /* The residency record (libos_vma.c) keeps one word per page of
     * the same range, at eight bytes per page, in a span of its own
     * carved beside the seal bitset's. */
    size_t res_span = ((user_end - user_start) / PAGE_SIZE * sizeof(uint64_t)
                       + PAGE_SIZE - 1) & ~(size_t)(PAGE_SIZE - 1);
    /* The current-key record (libos_vma.c) keeps one byte per page
     * of the same range, in a span of its own beside the residency
     * record's. */
    size_t key_span = ((user_end - user_start) / PAGE_SIZE
                       + PAGE_SIZE - 1) & ~(size_t)(PAGE_SIZE - 1);
    size_t tracking_total = psealed_span + res_span + key_span;
    if (tracking_total >= zones_top - user_start) {
        log_error("User address range is too small for in-enclave multi-process "
                  "support");
        return -ENOMEM;
    }

    size_t region;
    size_t span;
    if (region_size > 0) {
        region = ALLOC_ALIGN_DOWN((size_t)region_size);
        /* The configured size is the per-zone unit of the internal and shared
         * zones and the per-process storage budget: quantities of committed
         * content. A span is a process's whole VA layout span,
         * reservations included, which answers a different quantity, so the
         * spans divide the part of the tiled span the fixed zones leave
         * instead of copying the same number: pinning the configured size
         * to a deployment's committed footprint must not cap every
         * process's address layout at that number either. */
        uint64_t rest = (uint64_t)(max_processes + 2) * (uint64_t)region;
        if (region < 64 * 1024 * 1024
                || rest + tracking_total >= zones_top - user_start
                || zones_top - user_start - rest - tracking_total
                        < (uint64_t)max_processes * 64 * 1024 * 1024) {
            log_error("User address range is too small for in-enclave multi-process "
                      "support");
            return -ENOMEM;
        }
        span = ALLOC_ALIGN_DOWN((zones_top - user_start - (size_t)rest - tracking_total)
                                / (uint64_t)max_processes);
    } else {
        region = ALLOC_ALIGN_DOWN((zones_top - user_start - tracking_total) / zones);
        if (region < 64 * 1024 * 1024
                || zones * (uint64_t)region > zones_top - user_start - tracking_total) {
            log_error("User address range is too small for in-enclave multi-process "
                      "support");
            return -ENOMEM;
        }
        span = region;
    }

    g_span_size     = span;
    g_window_base   = user_start;
    g_window_end    = g_window_base + span;
    g_span_zone_end = g_window_base + (uint64_t)max_processes * span;
    g_psealed_storage_base = g_span_zone_end;
    g_psealed_storage_size = psealed_span;
    g_res_storage_base = g_psealed_storage_base + psealed_span;
    g_res_storage_size = res_span;
    g_key_storage_base = g_res_storage_base + res_span;
    g_key_storage_size = key_span;
    g_internal_base = g_key_storage_base + key_span;
    g_internal_end  = g_internal_base + region;
    g_shared_base   = g_internal_end;
    g_shared_end    = g_shared_base + region;
    g_storage_base  = g_shared_end;
    g_region_size   = region;
    g_max_processes = (uint64_t)max_processes;

    uintptr_t zones_end   = g_storage_base + g_max_processes * g_region_size;
    if (early_start < zones_end && g_window_base < early_end) {
        log_error("In-enclave zones overlap the early LibOS memory range, disabling "
                  "in-enclave multi-process support");
        return -ENOMEM;
    }

    /* The frame pool must be readable by the LibOS only (user ruling,
     * 2026-12-25): the whole storage zone is tagged with a dedicated
     * protection key before the frame layer sets up over it, and from
     * here on user-mode execution runs with that key access-disabled
     * (see `g_inproc_pool_pkey` in libos_inproc.h). The mechanism needs
     * protection keys usable inside this environment; without them the
     * requirement cannot be met, so init fails instead of shipping a
     * pool that user code can read. */
    if (!libos_xstate_has_pkru()) {
        log_error("In-enclave multi-process support requires usable protection "
                  "keys (PKU) for the frame pool; on SGX, set "
                  "sgx.cpu_features.pkru = \"required\" in the manifest");
        return -ENOSYS;
    }
    int pkey = -1;
    ret = PalVirtualMemoryTagKey((void*)g_storage_base,
                                 g_region_size * g_max_processes, &pkey);
    if (ret < 0) {
        log_error("Failed to tag the in-enclave frame pool with a protection key: %s",
                  pal_strerror(ret));
        return pal_to_unix_errno(ret);
    }
    g_inproc_pool_pkey = pkey;
    g_inproc_keys_deny_mask = 3u << (2 * pkey);
    inproc_pkru_enter_libos();

    /* The seal is a protection-key tag (37:0x): allocate the sealed
     * key and register the whole window range with it as its birth
     * key, so every page committed at a window address is born
     * sealed. Without the key there is no seal at all, so init fails
     * here exactly as it does without the pool key above. */
    int sealed_key = -1;
    ret = PalVirtualMemoryAllocKey(&sealed_key);
    if (ret < 0 || sealed_key <= 0) {
        log_error("inproc: allocating the seal protection key failed: %s",
                  ret < 0 ? pal_strerror(ret) : "no key available");
        return -ENOSYS;
    }
    g_inproc_sealed_pkey = sealed_key;
    g_inproc_keys_deny_mask |= 3u << (2 * sealed_key);
    /* The registration covers the seal-state and residency storage
     * spans as well, so their pages are born under the seal key like
     * the window's (and, on the direct PAL, backed by the same
     * single file). */
    ret = PalVirtualMemoryTagRange((void*)g_window_base,
                                   g_internal_base - g_window_base, sealed_key);
    if (ret < 0) {
        log_error("inproc: tagging the window range with the seal key failed: %s",
                  pal_strerror(ret));
        return pal_to_unix_errno(ret);
    }

    /* The frame pool spans the whole storage zone area (the former per-process
     * slots are bookkeeping only now; frame homes come from the pool). */
    ret = inproc_frames_init((void*)g_storage_base, g_region_size * g_max_processes);
    if (ret < 0) {
        log_error("Failed to set up the in-enclave frame pool");
        return ret;
    }

    if (!create_lock(&g_inproc_lock)) {
        return -ENOMEM;
    }
    if (!create_lock(&g_shared_allocs_lock)) {
        return -ENOMEM;
    }
    if (!create_lock(&g_scm_lock)) {
        return -ENOMEM;
    }
    INIT_LISTP(&g_shared_allocs);
    g_storage_slots = 0;
    g_inproc_enabled = true;

    /* The initial process occupies storage slot 0 and span 0 and
     * starts out active. Its hosting class is decided later, in
     * `inproc_classify_initial`, once the exec handle exists. */
    struct libos_process* init = &g_init_process;
    g_storage_slots |= 1ull;
    g_span_slots |= 1ull;
    init->inproc_span_index = 0;
    init->inproc_span_base = g_window_base;
    init->storage_base = (void*)g_storage_base;
    init->storage_size = g_region_size;
    init->inproc_pkey = inproc_process_pkey_alloc();
    init->inproc_gen = ++g_inproc_gen_counter;
    g_inproc_active_pkey = init->inproc_pkey;
    init->vmid = g_process_ipc_ids.self_vmid;
    log_debug("In-enclave multi-process support enabled: %lu spans of %zu bytes "
              "from %p (span 0 is the execution window), internal [%p, %p), "
              "shared [%p, %p), %lu storage slots of %zu bytes",
              (unsigned long)g_max_processes, g_span_size, (void*)g_window_base,
              (void*)g_internal_base, (void*)g_internal_end, (void*)g_shared_base,
              (void*)g_shared_end, (unsigned long)g_max_processes, g_region_size);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Storage slots (the caller holds `g_inproc_lock`, except during init). */

static void* inproc_alloc_storage_slot(void) {
    for (uint64_t i = 0; i < g_max_processes; i++) {
        if (!(g_storage_slots & (1ull << i))) {
            g_storage_slots |= 1ull << i;
            return (void*)(g_storage_base + i * g_region_size);
        }
    }
    return NULL;
}

static void inproc_free_storage_slot(void* base) {
    uint64_t i = ((uintptr_t)base - g_storage_base) / g_region_size;
    if (i < g_max_processes)
        g_storage_slots &= ~(1ull << i);
}

/* ------------------------------------------------------------------ */
/* Shared-mapping registry. */

int inproc_shared_register(void* addr, size_t length) {
    struct inproc_shared_alloc* alloc = malloc(sizeof(*alloc));
    if (!alloc)
        return -ENOMEM;
    alloc->begin = (uintptr_t)addr;
    alloc->length = length;
    alloc->refcount = 1;

    lock(&g_shared_allocs_lock);
    struct inproc_shared_alloc* existing;
    LISTP_FOR_EACH_ENTRY(existing, &g_shared_allocs, list) {
        if (existing->begin == alloc->begin) {
            existing->refcount++;
            unlock(&g_shared_allocs_lock);
            free(alloc);
            return 0;
        }
    }
    LISTP_ADD(alloc, &g_shared_allocs, list);
    unlock(&g_shared_allocs_lock);
    return 0;
}

int inproc_shared_addref(void* addr) {
    int ret = -ENOENT;
    lock(&g_shared_allocs_lock);
    struct inproc_shared_alloc* alloc;
    LISTP_FOR_EACH_ENTRY(alloc, &g_shared_allocs, list) {
        if (alloc->begin == (uintptr_t)addr) {
            alloc->refcount++;
            ret = 0;
            break;
        }
    }
    unlock(&g_shared_allocs_lock);
    return ret;
}

bool inproc_shared_release(void* addr) {
    bool last = false;
    lock(&g_shared_allocs_lock);
    struct inproc_shared_alloc* alloc;
    LISTP_FOR_EACH_ENTRY(alloc, &g_shared_allocs, list) {
        if (alloc->begin == (uintptr_t)addr) {
            if (--alloc->refcount == 0) {
                LISTP_DEL(alloc, &g_shared_allocs, list);
                free(alloc);
                last = true;
            }
            break;
        }
    }
    unlock(&g_shared_allocs_lock);
    return last;
}

/* ------------------------------------------------------------------ */
/* Scheduler. */


/* A process is schedulable when another process's work can proceed once it
 * is activated: it has runnable threads, or a deferred child-exit wakeup
 * that activation will drain (bug 29: counting it as blocked can hand the
 * gate to a process whose own wait only this process can satisfy). The
 * `deferred_wait_queue` pointer is written under the process's children
 * lock, but every in-enclave deferral and drain is serialized by
 * `g_inproc_lock`, which the callers of this helper hold. */


/* Reconciles `proc`'s wait-list membership with its current state: on the
 * list exactly when schedulable and not the running process. A process
 * that newly becomes schedulable joins at the tail; one already on the
 * list keeps its place. The caller holds `g_inproc_lock`. */

/* ------------------------------------------------------------------ */
/* Priority arbitration (design section 5.4): levels, clusters, rounds.
 *
 * The wait list above is the ready set's membership; the selection over
 * it is grouped, not flat. A thread's scheduling values give it a level
 * (see `inproc_thread_level`); a process's runnable threads at one level
 * form a cluster; clusters compete in arrival order of their earliest
 * unserved runnable thread. Service is recorded per thread: a thread
 * counts as served in the current round, at the level where the
 * service was rendered, when its `inproc_served_epoch` equals
 * `g_arb_epoch` and its `inproc_served_level` equals that level:
 * the mark is written per level (see `inproc_mark_served`), so it
 * is also read per level. A round's completion is not an event: at a
 * selection where no candidate has an unserved member but some
 * candidate can run at all, the round completes at that very pick (the
 * counter advances) and the pick is the new round's first. Rounds count
 * from 1 so a never-marked thread (epoch 0) is unserved in every round.
 * All state in this section is guarded by `g_inproc_lock`. */

/* The level of a thread's scheduling values as one comparable key (a
 * larger key is a higher level): the real-time class above the normal
 * class, ordered by priority value within it; the normal class ordered
 * by nice (a lower nice is a higher level); the idle class last. Two
 * threads are at the same level exactly when their keys are equal. */

/* The level a deferred child-exit wakeup competes at: below every
 * thread level (it has no thread to carry a level or a served mark). */
#define INPROC_LEVEL_DEFERRED (-2)

/* Folds one thread into its process's candidate aggregate. A thread
 * contributes when it is runnable: an application thread of the process
 * that is not blocked in an accounted wait. */

/* Records `proc`'s service in the current round at `level`: every
 * runnable thread of the process at that level is marked served (the
 * cluster's threads share the tenure the pick grants), or, for
 * INPROC_LEVEL_DEFERRED, the process's deferred wakeup is marked. The
 * caller holds `g_inproc_lock`. */

/* One competition over folded candidates, run only at a cluster-turn
 * boundary (design section 5.4, the boundary-selection rule). The order
 * is: (1) the winning level by priority, never bent: the highest level
 * holding any unserved runnable thread; (2) within the winning level,
 * the incumbent process's own unserved cluster goes first (the window
 * does not move, no process switch is paid), ahead of other processes'
 * clusters at that level even ones that have waited longer; (3) then
 * the level's remaining unserved clusters in their standing order (the
 * smallest standing sequence first). The incumbent preference operates
 * only inside a level: it never lifts the incumbent's lower-level
 * cluster over another process's higher-level one. A revived or
 * refilled cluster of the incumbent is governed by this preference; a
 * revived cluster of another process keeps its standing under rule (3)
 * (behind the same-level clusters still waiting unserved). A deferred
 * wakeup wins only when no candidate has an unserved thread. Returns
 * NULL when no candidate has an unserved member at all. */



/* Opens a cluster turn for `proc` at `level` (or records a deferred
 * service, which is not a cluster turn): the turn's membership is the
 * cluster's unserved runnable set at this moment, stamped with the new
 * turn id; the members are marked served for the round. A thread that
 * becomes ready after this point is not a member: it appends at the
 * cluster's tail but belongs to the cluster's next candidacy, and does
 * not extend the turn. The caller holds `g_inproc_lock`. */

/* Accounts `thread` as served for its process's current cluster turn
 * when it is an uncounted starting member (it blocked, exited, or
 * checked in at a preemption boundary). The caller holds
 * `g_inproc_lock`. */


/* The ready stamp for a thread being accounted runnable: its release
 * stamp when an in-enclave release event satisfied its stream wait
 * (so threads readied by one release burst are ordered by the order
 * of the releases themselves), otherwise a fresh sequence value. The
 * caller holds `g_inproc_lock`. */



/* Records a release event: an in-enclave stream operation that can
 * satisfy registered waits (a pipe write satisfies read waiters on
 * the same pipe, a pipe read satisfies write waiters; an eventfd
 * write or read likewise on the same handle). Every matching waiter
 * that is still blocked claims the next sequence value as its ready
 * stamp, in the order the releases happen, so the accounting that
 * later readies them (their own unblock, or a selection's reconcile)
 * orders a simultaneous release burst by release order rather than
 * by resume order. Waits whose releases cannot be matched in-enclave
 * (sockets: the two ends of a connection share no identifier a send
 * can be matched against, and the peer may be outside the enclave)
 * record no release and keep the accounting-time stamp. */
void inproc_stream_released(PAL_HANDLE handle, const char* key,
                            pal_wait_flags_t satisfied_event) {
    __UNUSED(handle);
    __UNUSED(key);
    __UNUSED(satisfied_event);
    /* A release is observed by the waiting thread's own PAL wait; there is
     * no scheduler accounting to update. */
}


/* Folds satisfied stream waits into the runnable accounting. A thread
 * blocked in `inproc_wait_stream` (pipe, socket and eventfd waits)
 * is marked runnable only when its own wait returns and it resumes,
 * which on a contended host can lag arbitrarily behind the moment
 * its handle became ready: a selection that runs in between still
 * counts it as blocked, and can pick a lower level over a
 * just-satisfied higher one, or fall back to an all-blocked process
 * that then has to hand the window over through the gate (a phantom
 * switch). A stream wait's readiness is externally observable,
 * unlike the advisory thread-queue wakes (a futex wake only means
 * "re-check the value"), so the selection polls the registered wait
 * handles itself, under the scheduler lock it already holds, and
 * accounts every satisfied wait as runnable at the decision point.
 * The caller holds `g_inproc_lock`. */

/* Runs one selection under the priority discipline over the wait list
 * (skipping `exclude` and members that are no longer schedulable), with
 * `incumbent` (the running process, or NULL) also competing through the
 * stay preference: the incumbent is never a switch target distinct from
 * itself, it only wins or loses as a whole, and its deferred state does
 * not compete (an active process's wakeups are not deferred). On a win
 * the winner's service is marked for the round and the winner is
 * returned, with `*out_stay` set when the winner is the incumbent.
 * Returns NULL when nothing in the set can run. The caller holds
 * `g_inproc_lock`. */





/* Counts `thread`'s check-in for its process's latched preemption. The
 * caller holds `g_inproc_lock` and has verified the latch is set, the
 * process is active and the thread has not arrived yet. When this is the
 * last needed arrival, the window switch is performed here (or the
 * preemption dissolves when the wait list has emptied), the other
 * arrivals are released, and true is returned; the caller then parks on
 * its process's gate if the process is no longer active. */

/* Check-in driver shared by the interrupt upcall (with a context to save
 * and restore) and the LibOS exit boundaries (context NULL: the thread's
 * user context is in its TCB bookkeeping). Returns true when a latched
 * preemption was consumed for this thread (it parked until its process
 * was reactivated, or the preemption dissolved). `fault_arrival` marks
 * a delivery through the memory-fault path on a latch-sealed page: the
 * first-latch deferral does not apply to it, because the faulting
 * thread is barred from its own memory and renders no service by being
 * deferred, it only re-faults. */

/* Check-in for a thread that is about to park in a wait or exit (its hands
 * leave user memory by the call itself, so it never waits for the switch:
 * it only counts its arrival, performing the switch when it is the last
 * one). Called at the entries of `inproc_thread_blocked` and
 * `inproc_thread_exiting`. */





static int count_processes_cb(struct libos_process* proc, void* arg) {
    __UNUSED(proc);
    size_t* count = arg;
    (*count)++;
    return 0;
}




/* Picks the next process to activate at a turn boundary: the wait list
 * is the ready set's membership and the priority selection
 * (`inproc_select`, with no incumbent: the process giving up the window
 * cannot run or is leaving) decides over it. When the selection finds
 * nothing, falls back to a registry scan: a schedulable process first
 * (the list's maintenance can lag a deferral that landed outside the
 * scheduler lock), otherwise any other live process (its threads are
 * all blocked; they proceed when their waits complete, with the gate
 * open). A fallback pick is still a pick: the winner's service is
 * marked and its cluster turn opened at its best unserved level (or at
 * its best level when all its runnable threads are already served this
 * round). Returns NULL when no other live process exists. The caller
 * holds `g_inproc_lock`. */

/* Activates `next` (its image is switched into the window and its gate is opened).
 * `prev` is the process just switched out, whose window content the switch-in
 * reconciles against, or NULL when no process was switched out (the
 * process-exit path). The caller holds `g_inproc_lock`. */

/* Switches from the active process `cur` to `next`. The caller holds `g_inproc_lock`. */

/* Starts the window clock of `cur` if its window is pending: the
 * activated process's first thread to resume through the gate stamps
 * `window_since_us` at its actual run and reconciles the timer, so the
 * quantum counts from the process's first executed instruction after
 * the switch, not from the arbiter-side activation (whose host
 * scheduling lag is unbounded under load). Called at
 * `inproc_gate_wait`'s exit, the funnel every return to user code
 * passes (every syscall exit, every wait return, every check-in), so
 * no thread of the process can run user code before the stamp. */


int inproc_wait_stream(PAL_HANDLE handle, pal_wait_flags_t event, const char* key) {
    pal_wait_flags_t events = event;
    pal_wait_flags_t ret_events = 0;
    uint64_t timeout_us = 0;
    int ret = PalStreamsWaitEvents(1, &handle, &events, &ret_events, &timeout_us);
    if (ret == 0 && (ret_events & (event | PAL_WAIT_ERROR | PAL_WAIT_HANG_UP)))
        return 0; /* ready now: the operation proceeds without blocking */
    if (ret < 0 && ret != PAL_ERROR_TRYAGAIN)
        return 0; /* cannot poll this handle: keep the plain blocking behavior */

    /* The operation would block. Register the wait on the thread and wait
     * on the PAL handle. */
    struct libos_thread* cur_thread = get_cur_thread();
    if (cur_thread) {
        cur_thread->inproc_stream_handle = handle;
        cur_thread->inproc_stream_event = event;
        cur_thread->inproc_release_seq = 0;
        if (key) {
            size_t klen = strlen(key);
            if (klen >= sizeof(cur_thread->inproc_stream_key))
                klen = sizeof(cur_thread->inproc_stream_key) - 1;
            memcpy(cur_thread->inproc_stream_key, key, klen);
            cur_thread->inproc_stream_key[klen] = '\0';
        } else {
            cur_thread->inproc_stream_key[0] = '\0';
        }
    }
    ret = PalStreamsWaitEvents(1, &handle, &events, &ret_events, /*timeout_us=*/NULL);
    if (cur_thread) {
        cur_thread->inproc_stream_handle = NULL;
        cur_thread->inproc_stream_key[0] = '\0';
    }
    if (ret < 0)
        return pal_to_unix_errno(ret);
    return 0;
}

int inproc_scm_send(const void* key, size_t key_len, struct libos_handle** handles,
                    size_t count) {
    if (count == 0 || count > INPROC_SCM_MAX_FDS || key_len > sizeof(struct sockaddr_storage)) {
        return -EINVAL;
    }
    int ret = 0;
    lock(&g_scm_lock);
    struct inproc_scm_queue* q = NULL;
    struct inproc_scm_queue* empty = NULL;
    for (size_t i = 0; i < INPROC_SCM_MAX_KEYS; i++) {
        if (g_scm_queues[i].used && g_scm_queues[i].key_len == key_len &&
                memcmp(g_scm_queues[i].key, key, key_len) == 0) {
            q = &g_scm_queues[i];
            break;
        }
        if (!g_scm_queues[i].used && !empty)
            empty = &g_scm_queues[i];
    }
    if (!q) {
        q = empty;
        if (q) {
            q->used = true;
            q->key_len = key_len;
            memcpy(q->key, key, key_len);
            q->head = q->tail = 0;
        }
    }
    if (!q) {
        ret = -ENOMEM;
    } else {
        size_t next = (q->tail + 1) % INPROC_SCM_MAX_BATCHES;
        if (next == q->head) {
            ret = -ENOMEM;
        } else {
            struct inproc_scm_batch* b = &q->batches[q->tail];
            b->count = count;
            memcpy(b->handles, handles, count * sizeof(*handles));
            q->tail = next;
        }
    }
    unlock(&g_scm_lock);
    /* On success the queue owns the references; on failure the caller keeps
     * them. */
    return ret;
}

int inproc_scm_recv(const void* key, size_t key_len, struct libos_handle** out,
                    size_t* out_count) {
    int found = 0;
    lock(&g_scm_lock);
    for (size_t i = 0; i < INPROC_SCM_MAX_KEYS; i++) {
        struct inproc_scm_queue* q = &g_scm_queues[i];
        if (!q->used || q->key_len != key_len || memcmp(q->key, key, key_len) != 0)
            continue;
        if (q->head != q->tail) {
            struct inproc_scm_batch* b = &q->batches[q->head];
            memcpy(out, b->handles, b->count * sizeof(*out));
            *out_count = b->count;
            b->count = 0;
            q->head = (q->head + 1) % INPROC_SCM_MAX_BATCHES;
            found = 1;
        }
        break;
    }
    unlock(&g_scm_lock);
    return found;
}







void inproc_lock(void) {
    lock(&g_inproc_lock);
}

void inproc_unlock(void) {
    unlock(&g_inproc_lock);
}

void inproc_after_wait(void) {
    if (!g_inproc_enabled)
        return;
    lock(&g_inproc_lock);
    unlock(&g_inproc_lock);
}

void inproc_process_deferred_wakeups(struct libos_process* proc) {
    lock(&proc->children_lock);
    struct libos_thread_queue* queue = proc->deferred_wait_queue;
    proc->deferred_wait_queue = NULL;
    unlock(&proc->children_lock);

    while (queue) {
        struct libos_thread_queue* next = queue->next;
        struct libos_thread* thread = queue->thread;
        __atomic_store_n(&queue->in_use, false, __ATOMIC_RELEASE);
        /* Same ordering requirement as in `mark_child_exited_in`: the `in_use` store
         * must be visible before the wakeup. */
        COMPILER_BARRIER();
        thread_wakeup(thread);
        put_thread(thread);
        queue = next;
    }


}


/* Performs the clear_child_tid release of an exiting `thread`, for
 * `cleanup_thread` (which owns one reference to the thread). The whole
 * decision runs under `g_inproc_lock`, the lock every window switch is
 * performed under, so it cannot race a switch: while the lock is held
 * the owning process's activation state is stable. (The previous shape
 * decided on an unlocked `is_active` read in `cleanup_thread`: a switch
 * interposing between the read and the write dropped the release or
 * wrote into a just-sealed window, hanging or crashing multithreaded
 * thread exit in a non-initial process.) When the process is active the
 * release is written immediately, with the owner-explicit futex wake
 * (the caller is the async worker, which has no process context). When
 * it is inactive the release is deferred to its next activation (the
 * deferred list takes over the reference). When the process has exited
 * the release is dropped: no joiner can exist anymore. Returns true
 * when the thread reference was consumed; false when the caller must
 * perform the stock release itself. */
bool inproc_tid_release(struct libos_thread* thread) {
    struct libos_process* proc = thread->process;
    if (!proc || !thread->clear_child_tid)
        return false;

    lock(&g_inproc_lock);
    if (lookup_process_by_pid(proc->pid) != proc) {
        unlock(&g_inproc_lock);
        put_thread(thread);
        return true;
    }
    release_clear_child_tid_for_process(thread->clear_child_tid, proc);
    unlock(&g_inproc_lock);
    put_thread(thread);
    return true;
}

/* ------------------------------------------------------------------ */
/* In-enclave fork. */

struct inproc_clone_args {
    PAL_HANDLE create_event;
    PAL_HANDLE initialize_event;
    bool is_thread_initialized;
    /* Birth failure recorded by the entry trampoline when the child's
     * main thread exits without reaching the initialized store: the
     * parent's wait is a wait on that thread (its creation, binding and
     * readiness), and the trampoline is the thread's own entry frame,
     * so every return path of the wrapper resolves the wait, by
     * construction rather than by the wrapper remembering to signal
     * (lifecycle ruling, 39:207x Items 23 and 24). Zero while the birth
     * stands unresolved or succeeded. */
    int birth_error;
    struct libos_thread* thread;
    void* stack;
    unsigned long tls;
    PAL_CONTEXT* regs;
    /* Slot form only: the child's span sits `delta` above the
     * parent's, and a saved register value inside the parent's span
     * `[span_lo, span_hi)` names the child's corresponding address
     * at value + delta. Zero for the window form (no translation). */
    uintptr_t delta;
    uintptr_t span_lo;
    uintptr_t span_hi;
};

/* Translates one saved register value of a slot fork child: a value
 * pointing into the parent's span names the same offset in the
 * child's span (the child's records are the parent's, shifted by the
 * span delta); any other value passes unchanged. */
static uint64_t inproc_translate_reg(uint64_t value, const struct inproc_clone_args* arg) {
    if (arg->delta && value >= arg->span_lo && value < arg->span_hi)
        return value + arg->delta;
    return value;
}

static int inproc_clone_thread_wrapper(void* arg_);

/* The child's main thread enters through this trampoline. On success
 * the wrapper never returns (it restores the child's context), so any
 * return is a birth failure: record it and set the initialize event,
 * resolving the parent's birth wait as a failure. No return path of
 * the wrapper can bypass this frame, so the resolution does not
 * depend on the wrapper signalling on its way out. */
static int inproc_clone_thread_entry(void* arg_) {
    struct inproc_clone_args* arg = (struct inproc_clone_args*)arg_;
    int ret = inproc_clone_thread_wrapper(arg_);
    if (!__atomic_load_n(&arg->is_thread_initialized, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&arg->birth_error, ret < 0 ? ret : -EFAULT, __ATOMIC_RELEASE);
        PalEventSet(arg->initialize_event);
    }
    return ret;
}

static int inproc_clone_thread_wrapper(void* arg_) {
    /* A LibOS thread start: open the frame pool's protection key for
     * this thread's LibOS execution (patch 0005, see libos_inproc.h). */
    inproc_pkru_enter_libos();
    /* Mirrors `clone_implementation_wrapper` in `libos/src/sys/libos_clone.c`. */
    struct inproc_clone_args* arg = (struct inproc_clone_args*)arg_;
    struct libos_thread* my_thread = arg->thread;
    assert(my_thread);

    libos_tcb_init();
    set_cur_thread(my_thread);

    int ret = event_wait_with_retry(arg->create_event);
    if (ret < 0) {
        return ret;
    }

    libos_tcb_t* tcb = my_thread->libos_tcb;

    log_setprefix(tcb);

    /* The `set_child_tid` write is deliberately NOT done here: it targets
     * this process's own user memory, which the window does not hold yet
     * (the parent's image is resident, and the pages the child shares with
     * the parent are write-protected in it since the clone demotion). The
     * write happens below, in this process's own residency, where the
     * fault path resolves it like any other write. */

    void* stack = arg->stack;

    struct libos_vma_info vma_info;
    if (lookup_vma(ALLOC_ALIGN_DOWN_PTR(stack), &vma_info) < 0) {
        return -EFAULT;
    }
    my_thread->stack_top = (char*)vma_info.addr + vma_info.length;
    my_thread->stack_red = my_thread->stack = vma_info.addr;
    if (vma_info.file) {
        put_handle(vma_info.file);
    }

    add_thread(my_thread);

    PAL_CONTEXT regs;
    pal_context_copy(&regs, arg->regs);
    pal_context_set_sp(&regs, (unsigned long)stack);
    if (arg->delta) {
        /* Slot form: the child resumes in its own span, so every
         * saved register value that points into the parent's span is
         * shifted by the span delta (the instruction and frame
         * pointers, and any pointer the compiler kept in a register
         * across the fork). `rax` carries the fork return value and
         * is not a pointer; `rsp` was set from the translated stack
         * above. Pointer values in memory are the fork contract's
         * boundary (see `inproc_clone_process`), except the stack's
         * own, which the clone's stack fixup translated in place. */
        regs.rip = inproc_translate_reg(regs.rip, arg);
        regs.rbp = inproc_translate_reg(regs.rbp, arg);
        regs.rbx = inproc_translate_reg(regs.rbx, arg);
        regs.rcx = inproc_translate_reg(regs.rcx, arg);
        regs.rdx = inproc_translate_reg(regs.rdx, arg);
        regs.rsi = inproc_translate_reg(regs.rsi, arg);
        regs.rdi = inproc_translate_reg(regs.rdi, arg);
        regs.r8  = inproc_translate_reg(regs.r8, arg);
        regs.r9  = inproc_translate_reg(regs.r9, arg);
        regs.r10 = inproc_translate_reg(regs.r10, arg);
        regs.r12 = inproc_translate_reg(regs.r12, arg);
        regs.r13 = inproc_translate_reg(regs.r13, arg);
        regs.r14 = inproc_translate_reg(regs.r14, arg);
        regs.r15 = inproc_translate_reg(regs.r15, arg);
    }
    tcb->context.regs = &regs;
    tcb->context.tls = arg->tls;

    PalEventSet(arg->initialize_event);
    __atomic_store_n(&arg->is_thread_initialized, true, __ATOMIC_RELEASE);
    /* We are not allowed to use `arg` after this point. */

    put_thread(my_thread);

    if (my_thread->set_child_tid) {
        *(my_thread->set_child_tid) = my_thread->tid;
        my_thread->set_child_tid = NULL;
    }

    restore_child_context_after_clone(&tcb->context);
}

static struct libos_signal_dispositions* inproc_dup_dispositions(
        struct libos_signal_dispositions* old) {
    struct libos_signal_dispositions* new = malloc(sizeof(*new));
    if (!new)
        return NULL;
    lock(&old->lock);
    memcpy(new->actions, old->actions, sizeof(new->actions));
    unlock(&old->lock);
    if (!create_lock(&new->lock)) {
        free(new);
        return NULL;
    }
    refcount_set(&new->ref_count, 1);
    return new;
}

long inproc_clone_process(IDTYPE child_vmid, unsigned long flags, struct libos_thread* thread,
                          unsigned long tls, unsigned long user_stack_addr,
                          int* set_parent_tid) {
    struct libos_process* parent = get_cur_process();
    struct libos_thread* self = get_cur_thread();
    long ret = 0;
    /* Slot form: the child is born resident in its own span and
     * running; none of the window scheduler's construction state
     * (preparation, the managed set, the wait list, the gate) applies
     * to it. Set when the parent's class is known, below. */
    bool slot = false;
    int span_index = -1;
    uintptr_t delta = 0;
    bool vmas_copied = false;

    struct libos_child_process* child_process = create_child_process();
    if (!child_process)
        return -ENOMEM;

    struct libos_process* child = alloc_process_object();
    if (!child) {
        destroy_child_process(child_process);
        return -ENOMEM;
    }

    slot = parent->inproc_class == INPROC_CLASS_SLOT;

    lock(&g_inproc_lock);
    child->storage_base = inproc_alloc_storage_slot();
    unlock(&g_inproc_lock);
    if (!child->storage_base) {
        ret = -ENOMEM;
        goto fail_no_storage;
    }
    child->storage_size = g_region_size;
    /* A key of its own from birth: its installs are tagged with it and
     * every other tenant's user execution denies it. Allocation
     * failure leaves the child keyless (installs tagged 0); the clone
     * itself does not fail for it. */
    child->inproc_pkey = inproc_process_pkey_alloc();
    child->inproc_gen = ++g_inproc_gen_counter;

    if (slot) {
        /* A slot process's key is its isolation domain: a keyless
         * birth is an admission failure, not a degraded tenant (the
         * key budget is finite and measured; see the round's gate 1
         * record). The child also needs a span of its own. Both
         * failures unwind the storage slot directly: `fail_no_storage`
         * is the path for a creation that holds nothing. */
        if (child->inproc_pkey <= 0) {
            lock(&g_inproc_lock);
            inproc_free_storage_slot(child->storage_base);
            unlock(&g_inproc_lock);
            child->storage_base = NULL;
            ret = -ENOMEM;
            goto fail_no_storage;
        }
        lock(&g_inproc_lock);
        span_index = inproc_span_alloc_locked();
        if (span_index >= 0) {
            child->inproc_class = INPROC_CLASS_SLOT;
            child->inproc_span_index = span_index;
            child->inproc_span_base = g_window_base + (uintptr_t)span_index * g_span_size;
        }
        unlock(&g_inproc_lock);
        if (span_index < 0) {
            inproc_process_pkey_release(child->inproc_pkey);
            child->inproc_pkey = -1;
            lock(&g_inproc_lock);
            inproc_free_storage_slot(child->storage_base);
            unlock(&g_inproc_lock);
            child->storage_base = NULL;
            ret = -ENOMEM;
            goto fail_no_storage;
        }
        delta = child->inproc_span_base - parent->inproc_span_base;
    }

    child->pid  = thread->tid;
    child->ppid = parent->pid;
    child->vmid = child_vmid;
    rwlock_read_lock(&g_process_id_lock);
    child->pgid = parent->pgid;
    child->sid  = parent->sid;
    rwlock_read_unlock(&g_process_id_lock);

    lock(&parent->fs_lock);
    child->root  = parent->root;
    child->cwd   = parent->cwd;
    child->umask = parent->umask;
    child->exec  = parent->exec;
    get_dentry(child->root);
    get_dentry(child->cwd);
    get_handle(child->exec);
    unlock(&parent->fs_lock);

    /* Fork semantics: the child receives a copy of the parent's handle map. */
    ret = dup_handle_map(&child->handle_map, parent->handle_map);
    if (ret < 0)
        goto fail;
    set_handle_map(thread, child->handle_map);

    /* Fork semantics: the child receives a copy of the parent's signal dispositions.
     * The parent's dispositions are taken from the forking thread: upstream keeps the
     * (shared, refcounted) dispositions object on the thread, and the per-process field
     * is only this patch's record for processes it created, so it is not set for the
     * initial process. The child thread's pointer is re-pointed at the copy below and
     * the child's process field records it. */
    child->signal_dispositions = inproc_dup_dispositions(self->signal_dispositions);
    if (!child->signal_dispositions) {
        ret = -ENOMEM;
        goto fail;
    }
    put_signal_dispositions(thread->signal_dispositions);
    thread->signal_dispositions = child->signal_dispositions;
    get_signal_dispositions(thread->signal_dispositions);

    if (slot) {
        /* Signal handler and restorer addresses name code in the
         * parent's image: in the child's span the same code stands
         * at the address plus the span delta. The SIG_DFL and
         * SIG_IGN constants are not addresses in any span and pass
         * unchanged. */
        uintptr_t span_lo = parent->inproc_span_base;
        uintptr_t span_hi = span_lo + g_span_size;
        lock(&child->signal_dispositions->lock);
        for (int i = 0; i < SIGS_CNT; i++) {
            struct __kernel_sigaction* act = &child->signal_dispositions->actions[i];
            uintptr_t handler = (uintptr_t)act->k_sa_handler;
            if (handler >= span_lo && handler < span_hi)
                act->k_sa_handler = (__sighandler_t)(handler + delta);
            uintptr_t restorer = (uintptr_t)act->sa_restorer;
            if (restorer >= span_lo && restorer < span_hi)
                act->sa_restorer = (void (*)(void))(restorer + delta);
        }
        unlock(&child->signal_dispositions->lock);
    }

    lock(&parent->brk_lock);
    child->brk_region = parent->brk_region;
    unlock(&parent->brk_lock);

    if (slot) {
        /* The brk region is named by absolute addresses: the child's
         * heap stands at the parent's plus the span delta. */
        if (child->brk_region.brk_start)
            child->brk_region.brk_start += delta;
        if (child->brk_region.brk_current)
            child->brk_region.brk_current += delta;
        if (child->brk_region.brk_end)
            child->brk_region.brk_end += delta;
    }

    /* Copy the parent's VMA records and its current window pages into the child's
     * storage slot. The parent is active, so its image is in the window. In
     * the slot form the child's records are the parent's shifted by the span
     * delta, inserted into the tree directly (the child is resident from
     * birth), with the copy's pointer contents translated into the child's
     * layout (the value scan for writable pages, the relocation pass for
     * the read-only ones). */
    ret = vma_inproc_clone_vmas_slot(parent, child, delta, (uintptr_t)tls);
    if (ret < 0)
        goto fail;
    vmas_copied = true;

    thread->process = child;

    if (slot) {
        /* The child's tid pointers name addresses in its own layout,
         * which is the parent's shifted by the span delta. */
        if (thread->set_child_tid)
            thread->set_child_tid = (int*)((uintptr_t)thread->set_child_tid + delta);
        if (thread->clear_child_tid)
            thread->clear_child_tid = (int*)((uintptr_t)thread->clear_child_tid + delta);
    }

    /* SCHED_RESET_ON_FORK: a creator whose scheduling values carry the
     * flag hands the child the default policy and real-time priority,
     * not its own (the flag itself does not carry over, and nice is not
     * part of the reset: the system keeps the child's nice). The values
     * were inherited in `get_new_thread`; the reset belongs to the
     * new-process path only, never to a new thread of the same
     * process. */
    if (thread->sched_reset_on_fork) {
        thread->sched_policy = SCHED_NORMAL;
        thread->sched_rt_priority = 0;
        thread->sched_reset_on_fork = false;
    }

    /* The child thread runs in this LibOS instance and needs its own LibOS
     * stack, exactly like a thread created by `do_clone` (which calls
     * `alloc_thread_libos_stack` for the new thread): the wrapper's
     * `set_cur_thread` copies `thread->libos_stack_bottom` into the TCB, and
     * the syscall entry switches to it on the child's first syscall. The
     * thread object's destructor frees the stack, so the failure paths below
     * need no extra unwinding for it. */
    ret = alloc_thread_libos_stack(thread);
    if (ret < 0)
        goto fail;

    child_process->pid = child->pid;
    child_process->child_termination_signal = flags & CSIGNAL;
    child_process->uid = thread->uid;
    child_process->vmid = child_vmid;

    /* Start the child's main thread (mirrors the thread path of
     * `libos_syscall_clone`). */
    struct inproc_clone_args args = {
        .is_thread_initialized = false,
        .stack = (void*)((user_stack_addr
                              ?: pal_context_get_sp(self->libos_tcb->context.regs))
                         + delta),
        /* A slot child's TLS base is the parent's shifted by the span
         * delta, like its stack and its tid pointers: the value names
         * the thread's control block in the parent's layout (inherited
         * via `get_tls`, or supplied with CLONE_SETTLS), and the
         * child's copy of that block stands at the shifted address.
         * Leaving the parent's value would run the child on the
         * parent's control block (round 39:208x Item 5). */
        .tls = slot && tls ? tls + delta : tls,
        .regs = self->libos_tcb->context.regs,
        .thread = thread,
        .delta = delta,
        .span_lo = slot ? parent->inproc_span_base : 0,
        .span_hi = slot ? parent->inproc_span_base + g_span_size : 0,
    };

    get_thread(thread);

    ret = PalEventCreate(&args.create_event, /*init_signaled=*/false, /*auto_clear=*/false);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto fail_thread;
    }
    ret = PalEventCreate(&args.initialize_event, /*init_signaled=*/false,
                         /*auto_clear=*/false);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto fail_thread;
    }

    PAL_HANDLE pal_handle = NULL;
    ret = PalThreadCreate(inproc_clone_thread_entry, &args, &pal_handle);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto fail_thread;
    }
    thread->pal_handle = pal_handle;

    if (set_parent_tid)
        *set_parent_tid = thread->tid;

    PalEventSet(args.create_event);
    ret = event_wait_with_retry(args.initialize_event);
    if (ret < 0) {
        /* Same unrecoverable case as in `libos_syscall_clone`: the child thread might
         * be running correctly. */
        log_error("event_wait_with_retry failed with: %s", unix_strerror(ret));
        PalProcessExit(1);
    }
    ret = __atomic_load_n(&args.birth_error, __ATOMIC_ACQUIRE);
    if (ret) {
        /* The child's main thread exited before completing the birth:
         * the birth has failed (lifecycle ruling, 39:207x Items 23 and
         * 24). The thread is dead and was never registered; destroy its
         * PAL handle and run the full release of the half-born process
         * through the ordinary failure path below. */
        if (thread->pal_handle) {
            PalObjectDestroy(thread->pal_handle);
            thread->pal_handle = NULL;
        }
        goto fail_thread;
    }
    while (!__atomic_load_n(&args.is_thread_initialized, __ATOMIC_ACQUIRE)) {
        CPU_RELAX();
    }
    PalObjectDestroy(args.initialize_event);
    PalObjectDestroy(args.create_event);

    register_process(child);
    add_child_process(child_process);

    return child->pid;

fail_thread:
    put_thread(thread);
    if (args.create_event)
        PalObjectDestroy(args.create_event);
    if (args.initialize_event)
        PalObjectDestroy(args.initialize_event);
fail:
    if (slot) {
        /* The slot child's records stand in the tree (it was born
         * resident); remove them like an exiting process's. Its span
         * and key return to their pools. */
        if (vmas_copied)
            vma_inproc_remove_all(child);
        lock(&g_inproc_lock);
        inproc_span_free_locked(child->inproc_span_index);
        unlock(&g_inproc_lock);
        if (child->inproc_pkey > 0) {
            inproc_process_pkey_release(child->inproc_pkey);
            child->inproc_pkey = -1;
        }
    }
    if (child->signal_dispositions) {
        put_signal_dispositions(child->signal_dispositions);
        child->signal_dispositions = NULL;
    }
    if (child->handle_map) {
        put_handle_map(child->handle_map);
        child->handle_map = NULL;
    }
    put_handle(child->exec);
    put_dentry(child->cwd);
    put_dentry(child->root);
    lock(&g_inproc_lock);
    inproc_free_storage_slot(child->storage_base);
    unlock(&g_inproc_lock);
fail_no_storage:
    free_process_object(child);
    destroy_child_process(child_process);
    return ret;
}

/* ------------------------------------------------------------------ */
/* exec and exit. */

void inproc_on_exec(struct libos_process* proc) {
    __UNUSED(proc);
    if (!g_inproc_enabled)
        return;
    /* The exec clear-out of the process's VMAs has already released the old
     * image's frames; there is no stored private image to drop. */
}

struct find_adopter_ctx {
    struct libos_process* dying;
    struct libos_process* adopter;
};

static int find_adopter_cb(struct libos_process* proc, void* arg) {
    struct find_adopter_ctx* ctx = arg;
    if (proc == ctx->dying)
        return 0;
    if (!ctx->adopter || proc->pid < ctx->adopter->pid)
        ctx->adopter = proc;
    return 0;
}

/* Moves the dying process's children and zombies to the surviving process with the
 * smallest pid, updating the orphans' `ppid`. Without a survivor, the child entries
 * are destroyed. The caller holds `g_inproc_lock`. */
static void inproc_reparent_children(struct libos_process* dying) {
    struct find_adopter_ctx ctx = { .dying = dying };
    for_each_process(find_adopter_cb, &ctx);
    struct libos_process* adopter = ctx.adopter;

    lock(&dying->children_lock);
    /* The dying process's own waiters are its own threads, which are all terminated
     * except the caller; their queue nodes live on their stacks. Drop the queues. */
    dying->wait_queue = NULL;
    dying->deferred_wait_queue = NULL;

    if (!adopter) {
        struct libos_child_process* child;
        struct libos_child_process* tmp;
        LISTP_FOR_EACH_ENTRY_SAFE(child, tmp, &dying->children, list) {
            LISTP_DEL(child, &dying->children, list);
            destroy_child_process(child);
        }
        LISTP_FOR_EACH_ENTRY_SAFE(child, tmp, &dying->zombies, list) {
            LISTP_DEL(child, &dying->zombies, list);
            destroy_child_process(child);
        }
        unlock(&dying->children_lock);
        return;
    }

    lock(&adopter->children_lock);
    struct libos_child_process* child;
    struct libos_child_process* tmp;
    LISTP_FOR_EACH_ENTRY_SAFE(child, tmp, &dying->children, list) {
        LISTP_DEL(child, &dying->children, list);
        LISTP_ADD(child, &adopter->children, list);
        struct libos_process* orphan = lookup_process_by_pid(child->pid);
        if (orphan)
            orphan->ppid = adopter->pid;
    }
    LISTP_FOR_EACH_ENTRY_SAFE(child, tmp, &dying->zombies, list) {
        LISTP_DEL(child, &dying->zombies, list);
        LISTP_ADD(child, &adopter->zombies, list);
        struct libos_process* orphan = lookup_process_by_pid(child->pid);
        if (orphan)
            orphan->ppid = adopter->pid;
    }
    unlock(&adopter->children_lock);
    unlock(&dying->children_lock);
}

bool inproc_on_process_exit(struct libos_process* proc, int exit_code, int term_signal) {
    struct libos_thread* cur_thread = get_cur_thread();

    /* The whole exit bookkeeping is serialized on the in-enclave lock. */
    lock(&g_inproc_lock);

    /* Child-exit bookkeeping on the parent (a local process) comes first, while the
     * parent's registry entry is looked up by pid. A parent outside this enclave (the
     * initial process's parent) is not in the registry; the final LibOS exit reports
     * to it through the IPC path in `thread_exit`. */
    if (proc->ppid) {
        struct libos_process* parent = lookup_process_by_pid(proc->ppid);
        if (parent && parent != proc) {
            mark_child_exited_in_process(parent, proc->pid, cur_thread->uid, exit_code,
                                         term_signal);
            if (inproc_proc_is_resident(parent)) {
                /* A resident parent is running concurrently, so a wakeup
                 * deferred to it would never be delivered by any later
                 * activation: drain it now, while the lock is held. */
                inproc_process_deferred_wakeups(parent);
            }
        }
    }

    inproc_reparent_children(proc);

    /* Resource cleanup, all of it keyed on this process only. The process's
     * VMAs stand in the global tree; remove them and free their pages.
     * LibOS-internal VMAs (owner NULL) are not touched. */
    vma_inproc_remove_all(proc);

    if (proc->storage_base) {
        /* The slot range is frame-pool territory in the copy-on-write form
         * and is not unmapped (bug 23); only the slot bookkeeping is
         * released. The process's frames were released by the VMA teardown
         * above, by reference count. */
        inproc_free_storage_slot(proc->storage_base);
        proc->storage_base = NULL;
    }
    if (inproc_proc_is_resident(proc)) {
        /* The span returns to the pool for a later process (for the
         * territory holder this releases the territory, span 0). Its
         * pages were freed by the VMA teardown above; a later tenant's
         * allocations retag what they install (see `inproc_pal_alloc`),
         * and its fills install its own content before any access. */
        inproc_span_free_locked(proc->inproc_span_index);
    }
    if (proc->inproc_pkey > 0) {
        /* The key is recycled only now, after the VMA teardown: every
         * page this process left was either unmapped by the teardown or
         * stands classified by the other tenants' tables, so a later
         * process allocated this same key value cannot inherit
         * reachability to the dead content. */
        inproc_process_pkey_release(proc->inproc_pkey);
        proc->inproc_pkey = -1;
    }
    if (proc->handle_map) {
        put_handle_map(proc->handle_map);
        proc->handle_map = NULL;
    }
    if (proc->signal_dispositions) {
        put_signal_dispositions(proc->signal_dispositions);
        proc->signal_dispositions = NULL;
    }
    if (proc->exec) {
        put_handle(proc->exec);
        proc->exec = NULL;
    }
    if (proc->cwd) {
        put_dentry(proc->cwd);
        proc->cwd = NULL;
    }
    if (proc->root) {
        put_dentry(proc->root);
        proc->root = NULL;
    }

    unregister_process(proc);
    register_exited_process(proc);

    /* The survivors are already running; nothing is activated by an exit.
     * The LibOS exits exactly when no live process remains (this process
     * was unregistered above). */
    size_t remaining = 0;
    for_each_process(count_processes_cb, &remaining);
    unlock(&g_inproc_lock);

    /* Note: the process object itself is deliberately not freed. The calling thread
     * still references it through its TCB for the rest of the exit path, and no other
     * thread can safely reclaim it; process objects of exited processes are retained
     * for the lifetime of the LibOS instance. */
    return remaining == 0;
}

