/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * In-enclave multi-process support (patch 0005): scheduler, address-space layout,
 * in-enclave `fork`, process exit cleanup and the shared-mapping registry.
 *
 * One LibOS instance hosts multiple processes inside a single enclave. Exactly one
 * process is active at a time: its private pages reside in the execution window with
 * their recorded permissions, every other process's private pages sit in its storage
 * region with page permissions set to none, and explicitly shared mappings live in the
 * shared zone (see `libos/src/bookkeep/libos_vma.c` for the switch machinery). The
 * isolation provided here is fault containment between cooperating, measured programs
 * of one trust domain, not a security boundary.
 */

#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "assert.h"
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

/* Address layout (all zones have the same size, `g_region_size`):
 *   [user_start, +1 region)        execution window
 *   [+1 region, +2 regions)        LibOS-internal zone
 *   [+2 regions, +3 regions)       shared zone
 *   [+3 regions, +(3 + max))       per-process storage slots
 * The rest of the PAL user range is not used by any zone. */
static uintptr_t g_window_base;
static uintptr_t g_window_end;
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

/* Explicit wait list and forced arbitration (design section 5.4). The wait
 * list holds exactly the processes that are schedulable (runnable threads,
 * or a deferred child-exit wakeup pending) and not running, in the order
 * they became schedulable; both the block-driven switch and the forced
 * arbitration take its head. All state below is guarded by `g_inproc_lock`.
 *
 * The arbitration timer is a single async timer event whose arg is
 * `g_arb_token` (distinct from the alarm events' per-process arg, so the
 * async machinery's cancel sweep never touches the other family's events).
 * The timer manages exactly the managed set: the running process plus the
 * ready processes on the wait list. A process in preparation (an `execve`
 * load in flight on its own thread, or a fork child still under
 * construction) is in neither set: it is never selected, no deadline runs
 * against it, and while any process is in preparation the instance has no
 * clock at all (a preparation entry destroys the current clock and voids
 * the running process's deadline and latch; nothing accumulates across a
 * preparation). The clock exists exactly when the managed set holds at
 * least two processes and no process is in preparation: it is created at
 * the ready transition that establishes that state (a forked child's
 * activation-ready moment, an exec's completion), with the then-running
 * process's per-run deadline counting from the creation moment, and it is
 * destroyed inside the exit that brings the managed set back to one,
 * before the survivor next runs. Arm and disarm are the state-based
 * reconcile below, so both are idempotent and a creation that fails
 * before its ready moment has nothing to roll back. */
static LISTP_TYPE(libos_process) g_inproc_wait_list = LISTP_INIT;
static uint64_t g_quantum_us = 20 * 1000;
static bool g_arb_armed = false;
static size_t g_arb_managed = 1;
static size_t g_arb_preparing = 0;
static unsigned long long g_arb_interrupts = 0;
static char g_arb_token;

/* Priority arbitration state (design section 5.4; the machinery is in
 * the priority section below): the current round (counting from 1, so a
 * never-marked thread is unserved in every round), the ready-arrival
 * sequence, the cluster-turn counter and the process-switch count. All
 * guarded by `g_inproc_lock`. */
static uint64_t g_arb_epoch = 1;
static uint64_t g_inproc_seq = 0;
static uint64_t g_inproc_turn_counter = 0;
static unsigned long long g_arb_switches = 0;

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
    int64_t quantum_ms = 0;
    ret = toml_int_in(g_manifest_root, "libos.inproc_quantum_ms", /*defaultval=*/20,
                      &quantum_ms);
    if (ret < 0) {
        log_error("Cannot parse 'libos.inproc_quantum_ms' (the value must be an integer)");
        return ret;
    }
    if (quantum_ms < 1) {
        log_error("libos.inproc_quantum_ms must be at least 1");
        return -EINVAL;
    }
    g_quantum_us = (uint64_t)quantum_ms * 1000;

    if (max_processes < 1 || max_processes > 64) {
        log_error("libos.inproc_max_processes must be between 1 and 64");
        return -EINVAL;
    }

    uintptr_t user_start = (uintptr_t)g_pal_public_state->memory_address_start;
    uintptr_t user_end   = (uintptr_t)g_pal_public_state->memory_address_end;
    uint64_t zones = (uint64_t)max_processes + 3;

    size_t region;
    if (region_size > 0) {
        region = ALLOC_ALIGN_DOWN((size_t)region_size);
    } else {
        region = ALLOC_ALIGN_DOWN((user_end - user_start) / zones);
    }
    if (region < 64 * 1024 * 1024 || zones * (uint64_t)region > user_end - user_start) {
        log_error("User address range is too small for in-enclave multi-process support");
        return -ENOMEM;
    }

    g_window_base   = user_start;
    g_window_end    = g_window_base + region;
    g_internal_base = g_window_end;
    g_internal_end  = g_internal_base + region;
    g_shared_base   = g_internal_end;
    g_shared_end    = g_shared_base + region;
    g_storage_base  = g_shared_end;
    g_region_size   = region;
    g_max_processes = (uint64_t)max_processes;

    /* The zones must not overlap the early LibOS memory range: allocations made before
     * this point (trusted/allowed file lists, initial VMAs) live there and are not
     * subject to the zone clamping. */
    uintptr_t early_start = (uintptr_t)g_pal_public_state->early_libos_mem_range_start;
    uintptr_t early_end   = (uintptr_t)g_pal_public_state->early_libos_mem_range_end;
    uintptr_t zones_end   = g_storage_base + g_max_processes * g_region_size;
    if (early_start < zones_end && g_window_base < early_end) {
        log_error("In-enclave zones overlap the early LibOS memory range, disabling "
                  "in-enclave multi-process support");
        return -ENOMEM;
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
    INIT_LISTP(&g_inproc_wait_list);
    g_storage_slots = 0;
    /* The initial process is running and ready: the managed set holds
     * one process, nothing is in preparation, and the arbitration timer
     * starts disarmed. */
    g_arb_managed = 1;
    g_arb_preparing = 0;
    g_arb_armed = false;
    g_inproc_enabled = true;

    /* The initial process occupies storage slot 0 and starts out active. */
    struct libos_process* init = &g_init_process;
    g_storage_slots |= 1ull;
    init->storage_base = (void*)g_storage_base;
    init->storage_size = g_region_size;
    init->storage_valid = false;
    init->vmid = g_process_ipc_ids.self_vmid;
    init->runnable_threads = 1;
    /* The initial thread starts its first ready period here. */
    struct libos_thread* init_thread = get_cur_thread();
    if (init_thread)
        init_thread->inproc_ready_seq = ++g_inproc_seq;
    __atomic_store_n(&init->is_active, true, __ATOMIC_RELAXED);
    ret = PalEventCreate(&init->gate_event, /*init_signaled=*/true, /*auto_clear=*/false);
    if (ret < 0) {
        log_error("Failed to create the initial process gate event: %s",
                  unix_strerror(pal_to_unix_errno(ret)));
        return pal_to_unix_errno(ret);
    }
    ret = PalEventCreate(&init->preempt_event, /*init_signaled=*/false, /*auto_clear=*/false);
    if (ret < 0) {
        log_error("Failed to create the initial process preempt event: %s",
                  unix_strerror(pal_to_unix_errno(ret)));
        return pal_to_unix_errno(ret);
    }

    log_debug("In-enclave multi-process support enabled: window [%p, %p), internal "
              "[%p, %p), shared [%p, %p), %lu storage slots of %zu bytes",
              (void*)g_window_base, (void*)g_window_end, (void*)g_internal_base,
              (void*)g_internal_end, (void*)g_shared_base, (void*)g_shared_end,
              (unsigned long)g_max_processes, g_region_size);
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

static struct libos_process* inproc_pick_next(struct libos_process* exclude);
static void inproc_switch(struct libos_process* cur, struct libos_process* next);

/* A process is schedulable when another process's work can proceed once it
 * is activated: it has runnable threads, or a deferred child-exit wakeup
 * that activation will drain (bug 29: counting it as blocked can hand the
 * gate to a process whose own wait only this process can satisfy). The
 * `deferred_wait_queue` pointer is written under the process's children
 * lock, but every in-enclave deferral and drain is serialized by
 * `g_inproc_lock`, which the callers of this helper hold. */
static bool inproc_schedulable(struct libos_process* proc) {
    /* A process in preparation (an `execve` load in flight) is outside
     * the managed set by state: it is never a switch target. */
    if (__atomic_load_n(&proc->inproc_exec_count, __ATOMIC_RELAXED) > 0)
        return false;
    return proc->runnable_threads > 0 || proc->deferred_wait_queue != NULL;
}

static void inproc_waitlist_remove(struct libos_process* proc) {
    if (proc->in_wait_list) {
        LISTP_DEL(proc, &g_inproc_wait_list, wait_list);
        proc->in_wait_list = false;
    }
}

/* Reconciles `proc`'s wait-list membership with its current state: on the
 * list exactly when schedulable and not the running process. A process
 * that newly becomes schedulable joins at the tail; one already on the
 * list keeps its place. The caller holds `g_inproc_lock`. */
static void inproc_waitlist_update(struct libos_process* proc) {
    bool want = !__atomic_load_n(&proc->is_active, __ATOMIC_RELAXED)
                && inproc_schedulable(proc);
    if (want && !proc->in_wait_list) {
        LISTP_ADD_TAIL(proc, &g_inproc_wait_list, wait_list);
        proc->in_wait_list = true;
    } else if (!want && proc->in_wait_list) {
        inproc_waitlist_remove(proc);
    }
}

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
static int64_t inproc_thread_level(const struct libos_thread* thread) {
    switch (thread->sched_policy) {
        case SCHED_FIFO:
        case SCHED_RR:
            return 2000 + thread->sched_rt_priority;
        case SCHED_IDLE:
            return 0;
        default: /* SCHED_NORMAL, SCHED_BATCH, anything unrecognized */
            return 1000 - thread->sched_nice;
    }
}

/* The level a deferred child-exit wakeup competes at: below every
 * thread level (it has no thread to carry a level or a served mark). */
#define INPROC_LEVEL_DEFERRED (-2)

struct inproc_candidate {
    struct libos_process* proc;
    bool has_runnable;      /* any runnable thread */
    bool has_unserved;      /* any runnable thread unserved this round */
    int64_t best_level;     /* highest level with a runnable thread, -1 if none */
    int64_t unserved_level; /* highest level with an unserved runnable thread */
    uint64_t unserved_seq;  /* standing at that level: the smallest ready
                               sequence among its unserved runnable threads */
    bool deferred_unserved; /* a deferred wakeup is pending and unserved */
};

struct inproc_fold_ctx {
    struct inproc_candidate* cands;
    size_t count;
};

/* Folds one thread into its process's candidate aggregate. A thread
 * contributes when it is runnable: an application thread of the process
 * that is not blocked in an accounted wait. */
static int inproc_fold_cb(struct libos_thread* thread, void* arg) {
    struct inproc_fold_ctx* ctx = arg;
    if (!thread->process || is_internal(thread) || thread->inproc_blocked)
        return 0;
    for (size_t i = 0; i < ctx->count; i++) {
        struct inproc_candidate* cand = &ctx->cands[i];
        if (cand->proc != thread->process)
            continue;
        int64_t level = inproc_thread_level(thread);
        cand->has_runnable = true;
        if (level > cand->best_level)
            cand->best_level = level;
        if (thread->inproc_served_epoch != g_arb_epoch
                || thread->inproc_served_level != level) {
            cand->has_unserved = true;
            if (level > cand->unserved_level ||
                    (level == cand->unserved_level &&
                     thread->inproc_ready_seq < cand->unserved_seq)) {
                cand->unserved_level = level;
                cand->unserved_seq = thread->inproc_ready_seq;
            }
        }
        break;
    }
    return 0;
}

struct inproc_mark_ctx {
    struct libos_process* proc;
    int64_t level;
};

static int inproc_mark_cb(struct libos_thread* thread, void* arg) {
    struct inproc_mark_ctx* ctx = arg;
    if (!thread->process || is_internal(thread) || thread->inproc_blocked)
        return 0;
    if (thread->process == ctx->proc && inproc_thread_level(thread) == ctx->level) {
        thread->inproc_served_epoch = g_arb_epoch;
        thread->inproc_served_level = ctx->level;
    }
    return 0;
}

/* Records `proc`'s service in the current round at `level`: every
 * runnable thread of the process at that level is marked served (the
 * cluster's threads share the tenure the pick grants), or, for
 * INPROC_LEVEL_DEFERRED, the process's deferred wakeup is marked. The
 * caller holds `g_inproc_lock`. */
static void inproc_mark_served(struct libos_process* proc, int64_t level) {
    if (level == INPROC_LEVEL_DEFERRED) {
        proc->inproc_deferred_served_epoch = g_arb_epoch;
        return;
    }
    struct inproc_mark_ctx ctx = { .proc = proc, .level = level };
    walk_thread_list(inproc_mark_cb, &ctx, /*one_shot=*/false);
}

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
static struct inproc_candidate* inproc_compete(struct inproc_candidate* cands,
                                               size_t count,
                                               struct libos_process* incumbent,
                                               int64_t* out_level) {
    int64_t win_level = -1;
    for (size_t i = 0; i < count; i++) {
        if (cands[i].has_unserved && cands[i].unserved_level > win_level)
            win_level = cands[i].unserved_level;
    }
    if (win_level >= 0) {
        struct inproc_candidate* best = NULL;
        for (size_t i = 0; i < count; i++) {
            struct inproc_candidate* cand = &cands[i];
            if (!cand->has_unserved || cand->unserved_level != win_level)
                continue;
            if (incumbent && cand->proc == incumbent) {
                *out_level = win_level;
                return cand;
            }
            if (!best || cand->unserved_seq < best->unserved_seq)
                best = cand;
        }
        *out_level = win_level;
        return best;
    }
    for (size_t i = 0; i < count; i++) {
        if (cands[i].deferred_unserved) {
            *out_level = INPROC_LEVEL_DEFERRED;
            return &cands[i];
        }
    }
    return NULL;
}

struct inproc_turn_ctx {
    struct libos_process* proc;
    int64_t level;
    int count;
};

static int inproc_turn_stamp_cb(struct libos_thread* thread, void* arg) {
    struct inproc_turn_ctx* ctx = arg;
    if (!thread->process || is_internal(thread) || thread->inproc_blocked)
        return 0;
    if (thread->process == ctx->proc && inproc_thread_level(thread) == ctx->level &&
            (thread->inproc_served_epoch != g_arb_epoch
             || thread->inproc_served_level != ctx->level)) {
        thread->inproc_turn_id = ctx->proc->inproc_turn_id;
        thread->inproc_turn_counted = false;
        ctx->count++;
    }
    return 0;
}

/* Opens a cluster turn for `proc` at `level` (or records a deferred
 * service, which is not a cluster turn): the turn's membership is the
 * cluster's unserved runnable set at this moment, stamped with the new
 * turn id; the members are marked served for the round. A thread that
 * becomes ready after this point is not a member: it appends at the
 * cluster's tail but belongs to the cluster's next candidacy, and does
 * not extend the turn. The caller holds `g_inproc_lock`. */
static void inproc_begin_turn(struct libos_process* proc, int64_t level) {
    if (level == INPROC_LEVEL_DEFERRED) {
        proc->inproc_turn_id = 0;
        proc->inproc_turn_remaining = 0;
        inproc_mark_served(proc, level);
        return;
    }
    proc->inproc_turn_id = ++g_inproc_turn_counter;
    proc->inproc_turn_level = level;
    struct inproc_turn_ctx ctx = { .proc = proc, .level = level, .count = 0 };
    walk_thread_list(inproc_turn_stamp_cb, &ctx, /*one_shot=*/false);
    proc->inproc_turn_remaining = ctx.count;
    inproc_mark_served(proc, level);
}

/* Accounts `thread` as served for its process's current cluster turn
 * when it is an uncounted starting member (it blocked, exited, or
 * checked in at a preemption boundary). The caller holds
 * `g_inproc_lock`. */
static void inproc_turn_count_member(struct libos_process* proc,
                                     struct libos_thread* thread) {
    if (proc->inproc_turn_id != 0 && thread->inproc_turn_id == proc->inproc_turn_id &&
            !thread->inproc_turn_counted) {
        thread->inproc_turn_counted = true;
        if (proc->inproc_turn_remaining > 0)
            proc->inproc_turn_remaining--;
    }
}

static void inproc_candidate_reset(struct inproc_candidate* cand,
                                   struct libos_process* proc) {
    cand->proc = proc;
    cand->has_runnable = false;
    cand->has_unserved = false;
    cand->best_level = -1;
    cand->unserved_level = -1;
    cand->unserved_seq = 0;
    cand->deferred_unserved = proc->deferred_wait_queue != NULL &&
                              proc->inproc_deferred_served_epoch != g_arb_epoch;
}

/* The ready stamp for a thread being accounted runnable: its release
 * stamp when an in-enclave release event satisfied its stream wait
 * (so threads readied by one release burst are ordered by the order
 * of the releases themselves), otherwise a fresh sequence value. The
 * caller holds `g_inproc_lock`. */
static uint64_t inproc_ready_stamp_locked(struct libos_thread* thread) {
    if (thread->inproc_release_seq) {
        uint64_t seq = thread->inproc_release_seq;
        thread->inproc_release_seq = 0;
        return seq;
    }
    return ++g_inproc_seq;
}

struct inproc_release_ctx {
    PAL_HANDLE handle;
    const char* key;
    pal_wait_flags_t satisfied_event;
};

static int inproc_release_stamp_cb(struct libos_thread* thread, void* arg) {
    struct inproc_release_ctx* ctx = arg;
    if (!thread->process || is_internal(thread))
        return 0;
    if (!thread->inproc_blocked || !thread->inproc_stream_handle)
        return 0;
    if (thread->inproc_stream_event != ctx->satisfied_event)
        return 0;
    if (thread->inproc_release_seq)
        return 0; /* the first satisfying release claims the stamp */
    if (ctx->key) {
        if (strcmp(thread->inproc_stream_key, ctx->key) != 0)
            return 0;
    } else if (thread->inproc_stream_key[0] != '\0'
               || thread->inproc_stream_handle != ctx->handle) {
        return 0;
    }
    thread->inproc_release_seq = ++g_inproc_seq;
    return 0;
}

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
    if (!g_inproc_enabled)
        return;
    struct inproc_release_ctx ctx = {
        .handle = handle, .key = key, .satisfied_event = satisfied_event,
    };
    lock(&g_inproc_lock);
    walk_thread_list(inproc_release_stamp_cb, &ctx, /*one_shot=*/false);
    unlock(&g_inproc_lock);
}

static int inproc_reconcile_stream_cb(struct libos_thread* thread, void* arg) {
    __UNUSED(arg);
    if (!thread->process || is_internal(thread))
        return 0;
    if (thread->inproc_blocked && !thread->inproc_stream_handle) {
        return 0;
    }
    if (!thread->inproc_blocked || !thread->inproc_stream_handle)
        return 0;
    PAL_HANDLE handle = thread->inproc_stream_handle;
    pal_wait_flags_t events = thread->inproc_stream_event;
    pal_wait_flags_t ret_events = 0;
    uint64_t timeout_us = 0;
    int ret = PalStreamsWaitEvents(1, &handle, &events, &ret_events, &timeout_us);
    if (ret < 0 || !(ret_events & (thread->inproc_stream_event | PAL_WAIT_ERROR
                                   | PAL_WAIT_HANG_UP))) {
        return 0;
    }
    /* The wait's own condition holds: account the thread runnable from
     * now. Its `inproc_thread_unblocked` at the wait's return finds
     * `inproc_blocked` already clear and is a no-op. */
    thread->inproc_blocked = false;
    thread->inproc_ready_seq = inproc_ready_stamp_locked(thread);
    thread->process->runnable_threads++;
    inproc_waitlist_update(thread->process);
    return 0;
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
static void inproc_reconcile_stream_waits_locked(void) {
    walk_thread_list(inproc_reconcile_stream_cb, NULL, /*one_shot=*/false);
}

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
static struct libos_process* inproc_select(struct libos_process* exclude,
                                           struct libos_process* incumbent,
                                           bool* out_stay) {
    inproc_reconcile_stream_waits_locked();
    /* The wait list holds at most `libos.inproc_max_processes` (at most
     * 64, enforced at init) processes, plus the incumbent's own entry. */
    struct inproc_candidate cands[65];
    size_t count = 0;
    struct libos_process* proc;
    LISTP_FOR_EACH_ENTRY(proc, &g_inproc_wait_list, wait_list) {
        if (proc == exclude || !inproc_schedulable(proc))
            continue;
        if (count >= ARRAY_SIZE(cands) - 1)
            break;
        inproc_candidate_reset(&cands[count], proc);
        count++;
    }
    if (incumbent) {
        inproc_candidate_reset(&cands[count], incumbent);
        cands[count].deferred_unserved = false;
        count++;
    }
    if (count == 0)
        return NULL;

    struct inproc_fold_ctx ctx = { .cands = cands, .count = count };
    walk_thread_list(inproc_fold_cb, &ctx, /*one_shot=*/false);
    int64_t level = 0;
    struct inproc_candidate* winner = inproc_compete(cands, count, incumbent, &level);
    if (!winner) {
        bool any = false;
        for (size_t i = 0; i < count; i++) {
            if (cands[i].has_runnable || cands[i].proc->deferred_wait_queue) {
                any = true;
                break;
            }
        }
        if (!any)
            return NULL;
        /* The round completes at this pick: advance the counter (the
         * marks clear by comparison) and re-run the selection as the
         * new round's first pick. */
        g_arb_epoch++;
        for (size_t i = 0; i < count; i++) {
            struct libos_process* p = cands[i].proc;
            bool was_incumbent = incumbent && p == incumbent;
            inproc_candidate_reset(&cands[i], p);
            if (was_incumbent)
                cands[i].deferred_unserved = false;
        }
        walk_thread_list(inproc_fold_cb, &ctx, /*one_shot=*/false);
        /* The pick that opens the new round follows the standing
         * order alone: the incumbent preference serves a cluster's
         * pending (never-served) candidacy within a round, and does
         * not carry across the roll, or a just-served incumbent would
         * be re-picked ahead of its equals round after round. */
        winner = inproc_compete(cands, count, /*incumbent=*/NULL, &level);
        if (!winner)
            return NULL; /* `any` held, so a winner exists */
    }
    /* The win opens the winner's cluster turn at this boundary: its
     * starting membership is stamped and marked served. When the winner
     * is the incumbent, the win is its cluster's next candidacy taking
     * the window again (a fresh turn, a fresh quantum, no switch). */
    inproc_begin_turn(winner->proc, level);
    *out_stay = incumbent && winner->proc == incumbent;
    return winner->proc;
}

struct find_active_ctx {
    struct libos_process* active;
};

static int find_active_cb(struct libos_process* proc, void* arg) {
    struct find_active_ctx* ctx = arg;
    if (__atomic_load_n(&proc->is_active, __ATOMIC_RELAXED)) {
        ctx->active = proc;
        return 1;
    }
    return 0;
}

static struct libos_process* inproc_find_active(void) {
    struct find_active_ctx ctx = { .active = NULL };
    for_each_process(find_active_cb, &ctx);
    return ctx.active;
}

static void inproc_arb_timer_cb(IDTYPE caller, void* arg);
static int clear_arrived_cb(struct libos_thread* thread, void* arg);

/* Reconciles the arbitration clock with the current state and records
 * the outcome in `g_arb_armed`: the clock exists exactly when the
 * managed set holds at least two processes and no process is in
 * preparation; otherwise the pending timer event is cancelled. On the
 * transition that creates the clock, the running process's per-run
 * deadline is set to count from this moment. While the clock exists the
 * event is set for the active process's deadline (or one quantum out
 * while a preemption is pending, as the re-interrupt cadence).
 * Idempotent. The caller holds `g_inproc_lock`; the lock order is
 * `g_inproc_lock` before the async worker lock, as everywhere in this
 * file. */
static void inproc_arb_reconcile_locked(void) {
    struct libos_process* active = NULL;
    if (g_arb_managed >= 2 && g_arb_preparing == 0)
        active = inproc_find_active();
    if (!active) {
        g_arb_armed = false;
        install_async_event(NULL, /*time_us=*/0, &inproc_arb_timer_cb, &g_arb_token);
        return;
    }
    if (!g_arb_armed) {
        uint64_t now = 0;
        if (PalSystemTimeQuery(&now) == 0)
            active->window_since_us = now;
    }
    g_arb_armed = true;
    uint64_t delay = g_quantum_us;
    if (!active->preempt_pending && active->window_since_us) {
        uint64_t now = 0;
        if (PalSystemTimeQuery(&now) == 0) {
            uint64_t deadline = active->window_since_us + g_quantum_us;
            delay = deadline > now ? deadline - now : 1;
        }
    }
    install_async_event(NULL, delay, &inproc_arb_timer_cb, &g_arb_token);
}

/* Voids `proc`'s latched preemption, if any, releasing threads that
 * already checked in: the clock that produced the latch no longer
 * exists, so none of its effects survive. The caller holds
 * `g_inproc_lock`. */
static void inproc_clear_latch_locked(struct libos_process* proc) {
    if (!proc->preempt_pending)
        return;
    proc->preempt_pending = false;
    proc->preempt_arrivals = 0;
    proc->preempt_needed = 0;
    walk_thread_list(clear_arrived_cb, proc, /*one_shot=*/false);
    if (proc->preempt_event)
        PalEventSet(proc->preempt_event);
}

/* Preparation transitions (design section 5.4). Entering preparation
 * destroys the clock: the counts change and the reconcile cancels the
 * timer event, and the running process's latched preemption is voided,
 * because a deadline does not survive into a preparation. The ready
 * transition that leaves no process in preparation (re)creates the
 * clock through the same reconcile, with the then-running process's
 * deadline counting from that moment. */

/* The current process leaves the managed set into preparation (an
 * `execve` load starts on its own thread). Called on the 0 -> 1
 * transition of the process's `inproc_exec_count`. */
void inproc_prep_begin(void) {
    if (!g_inproc_enabled)
        return;
    struct libos_process* cur = get_cur_process();
    lock(&g_inproc_lock);
    if (g_arb_managed > 0)
        g_arb_managed--;
    g_arb_preparing++;
    if (cur)
        inproc_clear_latch_locked(cur);
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);
}

/* The current process re-enters the managed set at its ready moment
 * (an `execve` load completed, or failed and the process resumes its
 * old image). Called on the 1 -> 0 transition of the process's
 * `inproc_exec_count`. */
void inproc_prep_ready(void) {
    if (!g_inproc_enabled)
        return;
    lock(&g_inproc_lock);
    if (g_arb_preparing > 0)
        g_arb_preparing--;
    g_arb_managed++;
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);
}

struct arb_thread_ctx {
    struct libos_process* proc;
    struct libos_thread* threads[64];
    size_t count;
    bool collect;
};

/* Counts or collects references to the threads of `proc` that a
 * preemption must stop: application threads that are neither blocked in
 * a wait (they park through the gate on wakeup) nor already checked in. */
static int arb_thread_cb(struct libos_thread* thread, void* arg) {
    struct arb_thread_ctx* ctx = arg;
    if (thread->process != ctx->proc || is_internal(thread) || thread->inproc_blocked
            || thread->inproc_preempt_arrived)
        return 0;
    if (ctx->collect) {
        if (ctx->count >= ARRAY_SIZE(ctx->threads))
            return 0;
        get_thread(thread);
        ctx->threads[ctx->count] = thread;
    }
    ctx->count++;
    return 0;
}

static int clear_arrived_cb(struct libos_thread* thread, void* arg) {
    struct libos_process* proc = arg;
    if (thread->process == proc)
        thread->inproc_preempt_arrived = false;
    return 0;
}

/* The arbitration timer's callback (async worker thread). It never reads
 * the process table: under `g_inproc_lock` it re-reads only scheduler
 * state (armed flag, managed and preparing counts, the active process,
 * its window start and latch), so a firing that lands mid-transition (a
 * creation, a preparation or an exit half done) sees either a consistent
 * state or a mismatch it reconciles away: `g_arb_armed` is true only
 * while the clock exists, and a preparation entry destroys the clock
 * under the same lock, so a firing that was already queued finds nothing
 * to act on. On a true expiry it latches the victim's preemption and
 * interrupts its threads after releasing the lock; it performs no switch
 * itself. */
static void inproc_arb_timer_cb(IDTYPE caller, void* arg) {
    __UNUSED(caller);
    __UNUSED(arg);
    if (!g_inproc_enabled)
        return;

    struct arb_thread_ctx collect = { .collect = true };
    size_t ntargets = 0;

    lock(&g_inproc_lock);
    struct libos_process* active = g_arb_armed ? inproc_find_active() : NULL;
    if (!active) {
        inproc_arb_reconcile_locked();
        unlock(&g_inproc_lock);
        return;
    }
    if (!active->preempt_pending) {
        uint64_t now = 0;
        if (PalSystemTimeQuery(&now) < 0) {
            unlock(&g_inproc_lock);
            return;
        }
        if (!active->window_since_us || now - active->window_since_us < g_quantum_us) {
            /* Stale or early firing: a newer event covers the deadline. */
            inproc_arb_reconcile_locked();
            unlock(&g_inproc_lock);
            return;
        }
        if (LISTP_EMPTY(&g_inproc_wait_list)) {
            /* No other process is runnable: the holder simply continues
             * with a fresh window (no empty swap). */
            active->window_since_us = now;
            inproc_arb_reconcile_locked();
            unlock(&g_inproc_lock);
            return;
        }
        /* Latch the preemption: it is never dropped, only consumed at a
         * check-in point or cleared by the victim's next activation. */
        struct arb_thread_ctx count = { .collect = false };
        count.proc = active;
        walk_thread_list(arb_thread_cb, &count, /*one_shot=*/false);
        if (count.count == 0) {
            active->window_since_us = now;
            inproc_arb_reconcile_locked();
            unlock(&g_inproc_lock);
            return;
        }
        active->preempt_pending = true;
        active->preempt_arrivals = 0;
        active->preempt_needed = (int)count.count;
        PalEventClear(active->preempt_event);
    }
    collect.proc = active;
    walk_thread_list(arb_thread_cb, &collect, /*one_shot=*/false);
    ntargets = collect.count;
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);

    for (size_t i = 0; i < ntargets; i++) {
        if (collect.threads[i]->pal_handle)
            PalThreadResume(collect.threads[i]->pal_handle);
        put_thread(collect.threads[i]);
    }
}

/* Counts `thread`'s check-in for its process's latched preemption. The
 * caller holds `g_inproc_lock` and has verified the latch is set, the
 * process is active and the thread has not arrived yet. When this is the
 * last needed arrival, the window switch is performed here (or the
 * preemption dissolves when the wait list has emptied), the other
 * arrivals are released, and true is returned; the caller then parks on
 * its process's gate if the process is no longer active. */
static bool inproc_preempt_arrive_locked(struct libos_thread* thread,
                                         struct libos_process* proc) {
    thread->inproc_preempt_arrived = true;
    proc->preempt_arrivals++;
    g_arb_interrupts++;
    /* Checking in at the preemption boundary is this thread's service
     * for the current cluster turn when it is a starting member: the
     * turn completes once every member has been accounted this way (or
     * has blocked or exited). */
    inproc_turn_count_member(proc, thread);
    if (proc->preempt_arrivals != proc->preempt_needed)
        return false;

    struct libos_process* next = NULL;
    if (proc->inproc_turn_id == 0 || proc->inproc_turn_remaining == 0) {
        /* The cluster turn is complete (or none was in progress): this
         * is a turn boundary, so the selection runs, with the victim
         * itself competing through the boundary rule's incumbent
         * preference. A win by the victim is its cluster's next
         * candidacy taking the window again: no switch, a fresh
         * quantum. While the turn is unfinished the selection does not
         * run at all: changes in the ready set (a revived cluster, a
         * newly-ready higher-level cluster, another process's cluster)
         * never interrupt a turn in progress. */
        bool stay = false;
        next = inproc_select(/*exclude=*/proc, /*incumbent=*/proc, &stay);
        if (stay)
            next = NULL;
        else if (!next)
            next = inproc_pick_next(proc);
    }
    if (next) {
        inproc_switch(proc, next);
    } else {
        uint64_t now = 0;
        if (PalSystemTimeQuery(&now) == 0)
            proc->window_since_us = now;
    }
    proc->preempt_pending = false;
    proc->preempt_arrivals = 0;
    proc->preempt_needed = 0;
    walk_thread_list(clear_arrived_cb, proc, /*one_shot=*/false);
    if (proc->preempt_event)
        PalEventSet(proc->preempt_event);
    inproc_arb_reconcile_locked();
    return true;
}

/* Check-in driver shared by the interrupt upcall (with a context to save
 * and restore) and the LibOS exit boundaries (context NULL: the thread's
 * user context is in its TCB bookkeeping). Returns true when a latched
 * preemption was consumed for this thread (it parked until its process
 * was reactivated, or the preemption dissolved). */
static bool inproc_preempt_checkin(PAL_CONTEXT* context) {
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || is_internal(cur_thread)
            || cur_thread->inproc_preempt_checkin)
        return false;
    struct libos_process* cur = cur_thread->process;

    lock(&g_inproc_lock);
    if (!cur->preempt_pending || cur_thread->inproc_preempt_arrived
            || !__atomic_load_n(&cur->is_active, __ATOMIC_RELAXED)) {
        unlock(&g_inproc_lock);
        return false;
    }
    if (context) {
        /* A full struct copy, not `pal_context_copy`: the `fpregs` pointer
         * must survive. It names the delivering frame's xstate buffer,
         * which outlives the park because the park happens inside that
         * delivery; restoring the pointer restores the exact FP state. */
        cur_thread->inproc_preempt_context = *context;
        cur_thread->inproc_preempt_context_valid = true;
    }
    cur_thread->inproc_preempt_checkin = true;
    bool last = inproc_preempt_arrive_locked(cur_thread, cur);
    unlock(&g_inproc_lock);

    if (!last)
        event_wait_with_retry(cur->preempt_event);
    inproc_gate_wait();
    cur_thread->inproc_preempt_checkin = false;
    if (context && cur_thread->inproc_preempt_context_valid) {
        *context = cur_thread->inproc_preempt_context;
        cur_thread->inproc_preempt_context_valid = false;
    }
    return true;
}

/* Check-in for a thread that is about to park in a wait or exit (its hands
 * leave user memory by the call itself, so it never waits for the switch:
 * it only counts its arrival, performing the switch when it is the last
 * one). Called at the entries of `inproc_thread_blocked` and
 * `inproc_thread_exiting`. */
static void inproc_preempt_arrive_parked(void) {
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || is_internal(cur_thread))
        return;
    struct libos_process* cur = cur_thread->process;
    /* A process in preparation is outside interrupt management: its
     * threads do not check in (its preparation entry already voided any
     * latch). */
    if (__atomic_load_n(&cur->inproc_exec_count, __ATOMIC_RELAXED) > 0)
        return;
    lock(&g_inproc_lock);
    if (cur->preempt_pending && !cur_thread->inproc_preempt_arrived
            && __atomic_load_n(&cur->is_active, __ATOMIC_RELAXED))
        inproc_preempt_arrive_locked(cur_thread, cur);
    unlock(&g_inproc_lock);
}

bool inproc_preempt_interrupt(PAL_CONTEXT* context) {
    if (!g_inproc_enabled)
        return false;
    return inproc_preempt_checkin(context);
}

void inproc_preempt_consume(void) {
    if (!g_inproc_enabled)
        return;
    /* A process in preparation (`execve` load in flight) is outside
     * interrupt management: no clock runs against it, and its
     * preparation entry already voided any latch, so there is nothing
     * to consume until its ready moment starts a fresh deadline. */
    if (get_cur_process() &&
            __atomic_load_n(&get_cur_process()->inproc_exec_count, __ATOMIC_RELAXED) > 0)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || is_internal(cur_thread)
            || cur_thread->inproc_preempt_checkin)
        return;
    if (!cur_thread->process->preempt_pending)
        return;
    inproc_preempt_checkin(NULL);
}

static int count_processes_cb(struct libos_process* proc, void* arg) {
    __UNUSED(proc);
    size_t* count = arg;
    (*count)++;
    return 0;
}

int inproc_sched_stats(int* out_armed, size_t* out_processes, size_t* out_managed,
                       size_t* out_preparing, unsigned long long* out_interrupts,
                       unsigned long long* out_switches) {
    if (!g_inproc_enabled)
        return -ENOENT;
    size_t count = 0;
    for_each_process(count_processes_cb, &count);
    lock(&g_inproc_lock);
    *out_armed = g_arb_armed ? 1 : 0;
    *out_managed = g_arb_managed;
    *out_preparing = g_arb_preparing;
    *out_interrupts = g_arb_interrupts;
    *out_switches = g_arb_switches;
    unlock(&g_inproc_lock);
    *out_processes = count;
    return 0;
}

struct pick_next_ctx {
    struct libos_process* exclude;
    struct libos_process* first_other;
    struct libos_process* first_runnable;
};

static int pick_next_cb(struct libos_process* proc, void* arg) {
    struct pick_next_ctx* ctx = arg;
    if (proc == ctx->exclude)
        return 0;
    if (!ctx->first_other)
        ctx->first_other = proc;
    /* A process with a deferred child-exit wakeup pending is schedulable
     * exactly like a runnable one: activation drains the queue and wakes
     * its waiter (inproc_activate). Counting it as blocked here can hand
     * the gate to a process whose own wait only the deferred process can
     * satisfy (it reaps the child, then writes the pipe the chosen
     * process is reading), deadlocking both. The queue pointer is
     * written under the process's children lock, but every inproc
     * deferral and drain is serialized by `g_inproc_lock`, which the
     * caller of the pick holds. */
    if (!ctx->first_runnable &&
            (proc->runnable_threads > 0 || proc->deferred_wait_queue))
        ctx->first_runnable = proc;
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
static struct libos_process* inproc_pick_next(struct libos_process* exclude) {
    bool stay = false;
    struct libos_process* winner = inproc_select(exclude, /*incumbent=*/NULL, &stay);
    if (winner)
        return winner;
    struct pick_next_ctx ctx = { .exclude = exclude };
    for_each_process(pick_next_cb, &ctx);
    struct libos_process* fb = ctx.first_runnable ?: ctx.first_other;
    if (fb) {
        struct inproc_candidate cand;
        inproc_candidate_reset(&cand, fb);
        struct inproc_fold_ctx fctx = { .cands = &cand, .count = 1 };
        walk_thread_list(inproc_fold_cb, &fctx, /*one_shot=*/false);
        if (cand.has_unserved)
            inproc_begin_turn(fb, cand.unserved_level);
        else if (cand.has_runnable)
            inproc_begin_turn(fb, cand.best_level);
        else if (cand.deferred_unserved)
            inproc_begin_turn(fb, INPROC_LEVEL_DEFERRED);
    }
    return fb;
}

/* Activates `next` (its image is switched into the window and its gate is opened).
 * The caller holds `g_inproc_lock`. */
static void inproc_activate(struct libos_process* next) {
    int ret = vma_inproc_switch_in(next);
    if (ret < 0) {
        /* Without the image in the window the process cannot run; there is no
         * fallback. */
        log_error("Failed to switch in process %u: %s", next->pid, unix_strerror(ret));
        PalProcessExit(1);
    }
    /* The running process is not on the wait list; its arbitration window
     * starts now and any latch from a previous window is void. */
    inproc_waitlist_remove(next);
    uint64_t now = 0;
    if (PalSystemTimeQuery(&now) == 0)
        next->window_since_us = now;
    next->preempt_pending = false;
    next->preempt_arrivals = 0;
    next->preempt_needed = 0;
    walk_thread_list(clear_arrived_cb, next, /*one_shot=*/false);
    __atomic_store_n(&next->is_active, true, __ATOMIC_RELEASE);
    PalEventSet(next->gate_event);
    inproc_process_deferred_wakeups(next);
    inproc_arb_reconcile_locked();
}

/* Switches from the active process `cur` to `next`. The caller holds `g_inproc_lock`. */
static void inproc_switch(struct libos_process* cur, struct libos_process* next) {
    g_arb_switches++;
    /* Losing the window ends the loser's cluster turn, whatever state it
     * was in; the winner's turn was opened by the selection that picked
     * it. */
    cur->inproc_turn_id = 0;
    cur->inproc_turn_remaining = 0;
    PalEventClear(cur->gate_event);
    int ret = vma_inproc_switch_out(cur);
    if (ret < 0) {
        log_error("Failed to switch out process %u: %s", cur->pid, unix_strerror(ret));
        PalProcessExit(1);
    }
    __atomic_store_n(&cur->is_active, false, __ATOMIC_RELEASE);
    /* A process that gives up the window while still schedulable (yield or
     * preemption) joins the wait list at the tail; a blocked one stays off
     * it until it becomes schedulable again. */
    inproc_waitlist_update(cur);
    inproc_activate(next);
}

void inproc_gate_wait(void) {
    if (!g_inproc_enabled)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process)
        return;
    struct libos_process* cur = cur_thread->process;
    /* A woken thread of the active process whose preemption is latched
     * checks in here, before it touches user memory again. */
    if (__atomic_load_n(&cur->is_active, __ATOMIC_ACQUIRE) && cur->preempt_pending
            && !cur_thread->inproc_preempt_checkin)
        inproc_preempt_checkin(NULL);
    while (!__atomic_load_n(&cur->is_active, __ATOMIC_ACQUIRE)) {
        /* If the active process has no runnable thread, all of its threads are
         * parked in waits and none of them can ever perform a switch: switches are
         * executed by a thread of the process giving up the window. This thread is
         * runnable, so take the window over instead of waiting for a switch that
         * cannot happen: the next process is the wait list's head, which is
         * this process exactly when it is first in line. The victim is fully
         * parked, so no user code is preempted; its threads re-check the gate
         * when their waits complete. */
        lock(&g_inproc_lock);
        if (!__atomic_load_n(&cur->is_active, __ATOMIC_RELAXED)) {
            struct libos_process* active = inproc_find_active();
            if (active && active != cur && active->runnable_threads == 0
                    && __atomic_load_n(&active->inproc_exec_count,
                                       __ATOMIC_RELAXED) == 0) {
                struct libos_process* next = inproc_pick_next(active);
                if (next && inproc_schedulable(next)) {
                    inproc_switch(active, next);
                }
            }
        }
        unlock(&g_inproc_lock);
        if (__atomic_load_n(&cur->is_active, __ATOMIC_ACQUIRE))
            break;
        if (event_wait_with_retry(cur->gate_event) < 0)
            break;
    }
}

int inproc_wait_stream(PAL_HANDLE handle, pal_wait_flags_t event, const char* key) {
    pal_wait_flags_t events = event;
    pal_wait_flags_t ret_events = 0;
    uint64_t timeout_us = 0;
    int ret = PalStreamsWaitEvents(1, &handle, &events, &ret_events, &timeout_us);
    if (ret == 0 && (ret_events & (event | PAL_WAIT_ERROR | PAL_WAIT_HANG_UP)))
        return 0; /* ready now: the operation proceeds without blocking */
    if (ret < 0 && ret != PAL_ERROR_TRYAGAIN)
        return 0; /* cannot poll this handle: keep the plain blocking behavior */

    /* The operation would block. Account this thread as blocked (which switches
     * another process in when it was the last runnable thread of the active
     * process), wait on the PAL handle, and re-check the gate on wake-up, before
     * the caller touches user memory: the same sequence as the `thread_wait`
     * wrapper, with a pollable-event wait in place of the scheduler event. The
     * wait is registered on the thread first, so a selection can poll the
     * handle itself and account this thread runnable the moment the wait is
     * satisfied, instead of when this thread happens to resume (see
     * `inproc_reconcile_stream_waits_locked`). */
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
    inproc_thread_blocked();
    ret = PalStreamsWaitEvents(1, &handle, &events, &ret_events, /*timeout_us=*/NULL);
    /* The registration is cleared only after the unblock accounting:
     * while this thread is between the wait's return and
     * `inproc_thread_unblocked` (which can itself wait on the
     * scheduler lock a selection is holding), a selection must still
     * find the registration and poll the wait satisfied, not see a
     * blocked thread with no wait to test. */
    inproc_thread_unblocked();
    if (cur_thread) {
        cur_thread->inproc_stream_handle = NULL;
        cur_thread->inproc_stream_key[0] = '\0';
    }
    inproc_gate_wait();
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

void inproc_thread_blocked(void) {
    if (!g_inproc_enabled)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || cur_thread->inproc_blocked)
        return;
    struct libos_process* cur = cur_thread->process;
    /* Inside `execve` the process is not switchable (the image load runs
     * on LibOS-global loader state): the wait is accounted like any
     * other, but it neither checks in for a latched preemption nor
     * releases the window. */
    bool in_exec = __atomic_load_n(&cur->inproc_exec_count, __ATOMIC_RELAXED) > 0;
    if (!in_exec)
        /* Parking in a wait is a preemption check-in point: this thread's
         * hands leave user memory with the wait itself. */
        inproc_preempt_arrive_parked();
    lock(&g_inproc_lock);
    /* The flag and the runnable count change together under the scheduler
     * lock: a selection must never see the thread as neither blocked nor
     * counted runnable (the torn state the stream-wait reconcile exists
     * to close). */
    cur_thread->inproc_blocked = true;
    /* Blocking is this thread's service for the current cluster turn
     * when it is a starting member (idempotent with the check-in
     * accounting in the preemption path). */
    inproc_turn_count_member(cur, cur_thread);
    if (cur->runnable_threads > 0)
        cur->runnable_threads--;
    if (!in_exec && __atomic_load_n(&cur->is_active, __ATOMIC_RELAXED)
            && cur->runnable_threads == 0) {
        struct libos_process* next = inproc_pick_next(cur);
        if (next)
            inproc_switch(cur, next);
    }
    inproc_waitlist_update(cur);
    unlock(&g_inproc_lock);
}

void inproc_thread_unblocked(void) {
    if (!g_inproc_enabled)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || !cur_thread->inproc_blocked)
        return;
    struct libos_process* cur = cur_thread->process;
    lock(&g_inproc_lock);
    /* Cleared under the lock, together with the count increment below:
     * clearing it before the accounting lands would let a selection see
     * this thread as neither blocked (so the stream reconcile skips its
     * registered wait) nor runnable (so an all-blocked fallback fires),
     * while its wait has in fact returned. The re-check under the lock
     * keeps the accounting exactly-once: if a selection's reconcile
     * already accounted this thread runnable, this is a no-op. */
    if (!cur_thread->inproc_blocked) {
        unlock(&g_inproc_lock);
        return;
    }
    cur_thread->inproc_blocked = false;
    /* A fresh ready period starts now: the arrival stamp orders this
     * thread's cluster in its level's unserved competition (and, for a
     * thread re-readying after service, its served mark is untouched:
     * the stamp alone does not revive anything). */
    cur_thread->inproc_ready_seq = inproc_ready_stamp_locked(cur_thread);
    cur->runnable_threads++;
    /* Becoming schedulable joins the wait list at the tail (a no-op while
     * this process is the running one). */
    inproc_waitlist_update(cur);
    unlock(&g_inproc_lock);
}

void inproc_thread_created(struct libos_thread* thread) {
    if (!g_inproc_enabled || !thread || !thread->process)
        return;
    struct libos_process* proc = thread->process;
    lock(&g_inproc_lock);
    thread->inproc_ready_seq = ++g_inproc_seq;
    proc->runnable_threads++;
    inproc_waitlist_update(proc);
    unlock(&g_inproc_lock);
}

void inproc_thread_create_failed(struct libos_thread* thread) {
    if (!g_inproc_enabled || !thread || !thread->process)
        return;
    struct libos_process* proc = thread->process;
    lock(&g_inproc_lock);
    /* The thread was accounted at creation but never released, so it has
     * no other accounting events to unwind: take the birth accounting
     * back exactly. */
    if (thread->inproc_ready_seq) {
        thread->inproc_ready_seq = 0;
        if (proc->runnable_threads > 0)
            proc->runnable_threads--;
        inproc_waitlist_update(proc);
    }
    unlock(&g_inproc_lock);
}

void inproc_thread_exiting(void) {
    if (!g_inproc_enabled)
        return;
    struct libos_thread* cur_thread = get_cur_thread();
    if (!cur_thread || !cur_thread->process || cur_thread->inproc_blocked)
        return;
    /* An exiting thread never returns to user code: it counts as a
     * preemption check-in. */
    inproc_preempt_arrive_parked();
    struct libos_process* cur = cur_thread->process;
    lock(&g_inproc_lock);
    /* Exiting is this thread's service for the current cluster turn
     * when it is a starting member. */
    inproc_turn_count_member(cur, cur_thread);
    if (cur->runnable_threads > 0)
        cur->runnable_threads--;
    if (__atomic_load_n(&cur->is_active, __ATOMIC_RELAXED) && cur->runnable_threads == 0) {
        struct libos_process* next = inproc_pick_next(cur);
        if (next)
            inproc_switch(cur, next);
    }
    inproc_waitlist_update(cur);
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

    /* Deferred clear_child_tid releases. The list is guarded by
     * `g_inproc_lock`, which the activation path holds while calling this
     * function. `proc` is active now (its VMAs are attached and its pages are
     * in the window), so the releases can write to its user memory and wake
     * its futex with the right owner. */
    struct libos_thread* tid_thread = proc->deferred_tid_releases;
    proc->deferred_tid_releases = NULL;
    while (tid_thread) {
        struct libos_thread* next = tid_thread->inproc_tid_release_next;
        tid_thread->inproc_tid_release_next = NULL;
        release_clear_child_tid_for_process(tid_thread->clear_child_tid, proc);
        put_thread(tid_thread);
        tid_thread = next;
    }
}

static int inproc_wakeup_blocked_thread(struct libos_thread* thread, void* arg) {
    struct libos_process* proc = arg;
    if (thread->process == proc && thread->inproc_blocked)
        thread_wakeup(thread);
    return 0;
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
    if (__atomic_load_n(&proc->is_active, __ATOMIC_RELAXED)) {
        release_clear_child_tid_for_process(thread->clear_child_tid, proc);
        unlock(&g_inproc_lock);
        put_thread(thread);
        return true;
    }
    thread->inproc_tid_release_next = proc->deferred_tid_releases;
    proc->deferred_tid_releases = thread;
    /* The release runs when `proc` is next activated. Wake its blocked
     * threads so one of them reaches a gate check and can take the window
     * over when the currently active process is fully parked: the joiner is
     * blocked in a futex wait on exactly this release, and without the
     * wakeup it would only notice at `proc`'s next activation, which may
     * depend on the joiner itself (the active peer waiting for the joiner's
     * process). Threads parked in PAL waits are not waiting on their
     * scheduler event and ignore the wakeup. */
    walk_thread_list(inproc_wakeup_blocked_thread, proc, /*one_shot=*/false);
    unlock(&g_inproc_lock);
    return true;
}

/* ------------------------------------------------------------------ */
/* In-enclave fork. */

struct inproc_clone_args {
    PAL_HANDLE create_event;
    PAL_HANDLE initialize_event;
    bool is_thread_initialized;
    struct libos_thread* thread;
    void* stack;
    unsigned long tls;
    PAL_CONTEXT* regs;
};

static int inproc_clone_thread_wrapper(void* arg_) {
    /* Mirrors `clone_implementation_wrapper` in `libos/src/sys/libos_clone.c`, with an
     * additional gate wait: the child process starts out inactive and its thread must
     * not touch user memory until the scheduler activates the process (only then does
     * the execution window hold the child's image). */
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
     * write happens after the gate wait below, in this process's own
     * residency, where the fault path resolves it like any other write. */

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
    tcb->context.regs = &regs;
    tcb->context.tls = arg->tls;

    PalEventSet(arg->initialize_event);
    __atomic_store_n(&arg->is_thread_initialized, true, __ATOMIC_RELEASE);
    /* We are not allowed to use `arg` after this point. */

    put_thread(my_thread);

    inproc_gate_wait();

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

    struct libos_child_process* child_process = create_child_process();
    if (!child_process)
        return -ENOMEM;

    struct libos_process* child = alloc_process_object();
    if (!child) {
        destroy_child_process(child_process);
        return -ENOMEM;
    }

    /* Timer lifecycle (design section 5.4): the child is in preparation
     * for the whole construction below. Entering preparation destroys
     * the arbitration clock (the reconcile cancels the timer event and
     * the active process's latched preemption is voided), so the build
     * runs untimed; the child joins the managed set only at its ready
     * moment at the end of this function, which (re)creates the clock.
     * A failure before that moment only drops the preparation count in
     * the unwind (`fail_no_storage`): nothing was armed for this child,
     * so there is no timer state to roll back. */
    lock(&g_inproc_lock);
    g_arb_preparing++;
    struct libos_process* prep_active = inproc_find_active();
    if (prep_active)
        inproc_clear_latch_locked(prep_active);
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);

    lock(&g_inproc_lock);
    child->storage_base = inproc_alloc_storage_slot();
    unlock(&g_inproc_lock);
    if (!child->storage_base) {
        ret = -ENOMEM;
        goto fail_no_storage;
    }
    child->storage_size = g_region_size;
    child->storage_valid = false;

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

    lock(&parent->brk_lock);
    child->brk_region = parent->brk_region;
    unlock(&parent->brk_lock);

    /* Copy the parent's VMA records and its current window pages into the child's
     * storage slot. The parent is active, so its image is in the window. */
    ret = vma_inproc_clone_private_vmas(parent, child);
    if (ret < 0)
        goto fail;

    ret = PalEventCreate(&child->gate_event, /*init_signaled=*/false, /*auto_clear=*/false);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto fail;
    }
    ret = PalEventCreate(&child->preempt_event, /*init_signaled=*/false, /*auto_clear=*/false);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto fail;
    }
    __atomic_store_n(&child->is_active, false, __ATOMIC_RELAXED);
    child->runnable_threads = 1;

    thread->process = child;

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
     * `libos_syscall_clone`). The thread parks on the child's gate before touching
     * user memory. */
    struct inproc_clone_args args = {
        .is_thread_initialized = false,
        .stack = (void*)(user_stack_addr
                             ?: pal_context_get_sp(self->libos_tcb->context.regs)),
        .tls = tls,
        .regs = self->libos_tcb->context.regs,
        .thread = thread,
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
    ret = PalThreadCreate(inproc_clone_thread_wrapper, &args, &pal_handle);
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
    while (!__atomic_load_n(&args.is_thread_initialized, __ATOMIC_ACQUIRE)) {
        CPU_RELAX();
    }
    PalObjectDestroy(args.initialize_event);
    PalObjectDestroy(args.create_event);

    register_process(child);
    add_child_process(child_process);

    /* The child's ready moment: construction is complete, so it leaves
     * the preparation state and joins the managed set, starting out
     * schedulable and not running (the wait list's tail). If it was the
     * last process in preparation, this transition (re)creates the
     * arbitration clock with the running process's deadline counting
     * from now. */
    lock(&g_inproc_lock);
    if (g_arb_preparing > 0)
        g_arb_preparing--;
    g_arb_managed++;
    /* The child's first thread starts its first ready period at the
     * ready moment. */
    thread->inproc_ready_seq = ++g_inproc_seq;
    inproc_waitlist_update(child);
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);

    return child->pid;

fail_thread:
    put_thread(thread);
    if (args.create_event)
        PalObjectDestroy(args.create_event);
    if (args.initialize_event)
        PalObjectDestroy(args.initialize_event);
fail:
    if (child->gate_event) {
        PalObjectDestroy(child->gate_event);
        child->gate_event = NULL;
    }
    if (child->preempt_event) {
        PalObjectDestroy(child->preempt_event);
        child->preempt_event = NULL;
    }
    vma_inproc_discard(child);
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
    /* The creation failed before the child's ready moment: it only
     * leaves the preparation state, and the reconcile restores the
     * clock if the remaining state calls for one. The child was never
     * in the managed set and never armed anything. */
    lock(&g_inproc_lock);
    if (g_arb_preparing > 0)
        g_arb_preparing--;
    inproc_arb_reconcile_locked();
    unlock(&g_inproc_lock);
    free_process_object(child);
    destroy_child_process(child_process);
    return ret;
}

/* ------------------------------------------------------------------ */
/* exec and exit. */

void inproc_on_exec(struct libos_process* proc) {
    if (!g_inproc_enabled)
        return;
    /* The process stays active and its new image is loaded into the window; the
     * old image's frames were released by the exec clear-out of its VMAs. The
     * slot range itself is frame-pool territory in the copy-on-write form
     * (the pool spans the whole storage zone), so nothing is unmapped here:
     * other processes' frame homes live in this range (bug 23). */
    proc->storage_valid = false;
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
    struct libos_process* next = NULL;
    bool was_active;


    /* The whole exit bookkeeping is serialized on the scheduler lock. */
    lock(&g_inproc_lock);

    /* The exiting process leaves the wait list at once. */
    inproc_waitlist_remove(proc);

    /* Child-exit bookkeeping on the parent (a local process) comes first, while the
     * parent's registry entry is looked up by pid. A parent outside this enclave (the
     * initial process's parent) is not in the registry; the final LibOS exit reports
     * to it through the IPC path in `thread_exit`. */
    if (proc->ppid) {
        struct libos_process* parent = lookup_process_by_pid(proc->ppid);
        if (parent && parent != proc) {
            mark_child_exited_in_process(parent, proc->pid, cur_thread->uid, exit_code,
                                         term_signal);
            /* The mark may have deferred a waiter wakeup to the parent,
             * which makes the parent schedulable: it joins the wait list
             * at the tail. */
            inproc_waitlist_update(parent);
        }
    }

    inproc_reparent_children(proc);

    /* Resource cleanup, all of it keyed on this process only. */
    was_active = __atomic_load_n(&proc->is_active, __ATOMIC_RELAXED);
    if (was_active) {
        /* The process's VMAs are in the global tree; remove them and free the window
         * pages. LibOS-internal VMAs (owner NULL) are not touched. */
        vma_inproc_remove_all(proc);
    } else {
        vma_inproc_discard(proc);
    }
    PalEventClear(proc->gate_event);
    __atomic_store_n(&proc->is_active, false, __ATOMIC_RELEASE);

    if (proc->storage_base) {
        /* The slot range is frame-pool territory in the copy-on-write form
         * and is not unmapped (bug 23); only the slot bookkeeping is
         * released. The process's frames were released by the VMA teardown
         * above, by reference count. */
        inproc_free_storage_slot(proc->storage_base);
        proc->storage_base = NULL;
        proc->storage_valid = false;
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
    if (proc->gate_event) {
        PalObjectDestroy(proc->gate_event);
        proc->gate_event = NULL;
    }
    if (proc->preempt_event) {
        PalObjectDestroy(proc->preempt_event);
        proc->preempt_event = NULL;
    }

    /* Pending deferred clear_child_tid releases die with the process: its
     * address space is gone, so the releases are moot, but the thread
     * references they hold must be returned. */
    struct libos_thread* dead_tid = proc->deferred_tid_releases;
    proc->deferred_tid_releases = NULL;
    while (dead_tid) {
        struct libos_thread* dead_next = dead_tid->inproc_tid_release_next;
        dead_tid->inproc_tid_release_next = NULL;
        put_thread(dead_tid);
        dead_tid = dead_next;
    }

    unregister_process(proc);
    register_exited_process(proc);

    /* Timer lifecycle: this exit removes the process from the set it
     * belonged to. For a managed process whose exit brings the managed
     * set back to one, the reconcile in the activation below (or the
     * direct reconcile when nothing is activated) destroys the clock
     * here, inside the exit and before the survivor next runs, so the
     * survivor receives no further arbitration interrupt. A process
     * that dies mid-preparation (the `execve` error path) only drops
     * the preparation count. */
    if (__atomic_load_n(&proc->inproc_exec_count, __ATOMIC_RELAXED) > 0) {
        if (g_arb_preparing > 0)
            g_arb_preparing--;
    } else if (g_arb_managed > 0) {
        g_arb_managed--;
    }

    next = inproc_pick_next(proc);
    if (next)
        inproc_activate(next);
    else
        inproc_arb_reconcile_locked();

    unlock(&g_inproc_lock);

    /* Note: the process object itself is deliberately not freed. The calling thread
     * still references it through its TCB for the rest of the exit path, and no other
     * thread can safely reclaim it; process objects of exited processes are retained
     * for the lifetime of the LibOS instance. */
    return next == NULL;
}

