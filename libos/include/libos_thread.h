/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2020 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "api.h"
#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_pollable_event.h"
#include "libos_refcount.h"
#include "libos_signal.h"
#include "libos_tcb.h"
#include "libos_types.h"
#include "linux_abi/errors.h"
#include "linux_abi/signals.h"
#include "list.h"
#include "pal.h"

#define WAKE_QUEUE_TAIL ((void*)1)
/* If next is NULL, then this node is not on any queue.
 * Otherwise it is a valid pointer to the next node or WAKE_QUEUE_TAIL. */
struct wake_queue_node {
    struct wake_queue_node* next;
};
struct wake_queue_head {
    struct wake_queue_node* first;
};

struct libos_signal_dispositions {
    struct __kernel_sigaction actions[SIGS_CNT];
    struct libos_lock lock;
    refcount_t ref_count;
};

/* `struct libos_rt_signal_queue` and `struct libos_signal_queue` live in `libos_signal.h`:
 * the process-wide signal queue is a field of `struct libos_process` (patch 0005), which
 * cannot include this header. */

#define GET_CPU_MASK_LEN() (BITS_TO_LONGS(g_pal_public_state->topo_info.threads_cnt))

struct libos_process;

DEFINE_LIST(libos_thread);
DEFINE_LISTP(libos_thread);
struct libos_thread {
    /* Field for inserting threads on global `g_thread_list`. */
    LIST_TYPE(libos_thread) list;

    /* Process this thread belongs to (patch 0005). `NULL` on LibOS-internal threads, which
     * are bound to the initial process; see `get_cur_process()`. */
    struct libos_process* process;

    /* Patch 0005: scheduler accounting state: true while this thread is blocked in a
     * LibOS wait primitive (between `inproc_thread_blocked` and
     * `inproc_thread_unblocked`). */
    bool inproc_blocked;

    /* Patch 0005: while this thread is blocked in `inproc_wait_stream`,
     * the PAL handle and event mask its wait polls, so a selection can
     * test the wait's readiness directly (see
     * `inproc_reconcile_stream_waits_locked` in libos_inproc.c). NULL
     * when the thread is not in a stream wait. */
    PAL_HANDLE inproc_stream_handle;
    pal_wait_flags_t inproc_stream_event;
    /* Patch 0005, release-order stamping: the sequence value claimed
     * by the in-enclave release event that satisfied this thread's
     * registered stream wait (see `inproc_stream_released`), or 0
     * when no release has been recorded. The accounting that readies
     * the thread (its own unblock, or a selection's reconcile) adopts
     * this value as the thread's ready stamp, so threads readied by
     * one release burst are ordered by the order of the releases
     * themselves, not by the order their accounting happens to run. */
    uint64_t inproc_release_seq;
    /* Patch 0005: channel key of the registered wait, used to match
     * release events to waiters. For pipe waits it is the pipe URI,
     * which both ends of a pipe carry; it is empty for waits matched
     * by PAL handle identity (eventfd) and for waits whose releases
     * are not matched in-enclave (sockets). */
    char inproc_stream_key[PIPE_URI_SIZE];

    /* Patch 0005: next node in the owning process's deferred clear_child_tid
     * release list (`libos_process::deferred_tid_releases`). */
    struct libos_thread* inproc_tid_release_next;

    /* Patch 0005, forced arbitration: this thread has checked in for its
     * process's pending preemption (it is parked or about to park, hands off
     * user memory), and the re-entry guard for the check-in's own gate wait.
     * `inproc_preempt_context` holds the user context delivered by the
     * arbitration interrupt while the thread is parked; it is restored into
     * the upcall context when the process is reactivated. */
    bool inproc_preempt_arrived;
    bool inproc_preempt_checkin;
    bool inproc_preempt_context_valid;
    PAL_CONTEXT inproc_preempt_context;

    /* Patch 0005: nonzero while this thread is inside the frame layer's
     * page fill (the fill reads the file through the filesystem, whose
     * PAL-buffer preparation must not re-enter the fault hook for the
     * page being filled). */
    unsigned int inproc_fill_depth;

    /* Patch 0005, priority arbitration (design section 5.4): this thread's
     * own scheduling values. The system has no process-level priority:
     * policy and real-time priority are per thread (the `pid` argument of
     * `sched_setscheduler` names a thread) and nice is stored and effective
     * per thread. The zero values are the defaults (normal policy, rt
     * priority 0, nice 0); a new thread inherits its creator's values (see
     * `get_new_thread`), exec preserves them, and a forked child starts
     * from the defaults when the creator's values carry
     * `sched_reset_on_fork`. The values are consumed only in the in-enclave
     * mode: there the sched syscalls store and report them and the arbiter
     * reads them under the scheduler lock; in the original mode the
     * syscalls keep the stock discard-and-constant behaviour and nothing
     * reads the fields. */
    int sched_policy;
    int sched_rt_priority;
    int sched_nice;
    bool sched_reset_on_fork;

    /* Patch 0005, priority arbitration: `inproc_ready_seq` is the arrival
     * sequence of this thread's current ready period, stamped when the
     * thread becomes runnable (creation, wakeup); a cluster's standing in
     * a level's unserved competition is the smallest of these over its
     * unserved runnable threads. `inproc_served_epoch` is the arbiter's
     * round in which this thread was last marked served; the thread
     * counts as served in the current round, at the level recorded in
     * `inproc_served_level`, exactly when it equals the arbiter's
     * current round (rounds count from 1, so the zero-initial value
     * is never "served"). */
    uint64_t inproc_ready_seq;
    uint64_t inproc_served_epoch;
    /* Patch 0005: the level at which the service recorded in
     * `inproc_served_epoch` was rendered. The mark is per level:
     * serving a thread's cluster at one level does not mark it at
     * any other (design section 5.4), so the fold counts a thread
     * as served only where epoch and level both match. */
    int64_t inproc_served_level;

    /* Patch 0005, cluster turns (design section 5.4): when this thread is
     * a starting member of its process's current cluster turn,
     * `inproc_turn_id` equals the process's current turn id and
     * `inproc_turn_counted` records whether the member has been accounted
     * served for that turn (it blocked, exited, or checked in at a
     * preemption boundary). A thread that becomes ready mid-turn is not a
     * member: it belongs to the cluster's next candidacy. Guarded by the
     * scheduler lock. */
    uint64_t inproc_turn_id;
    bool inproc_turn_counted;

    /* Pointer to the bottom of the internal LibOS stack. */
    void* libos_stack_bottom;

    /* thread identifier */
    IDTYPE tid;

    /* credentials */
    IDTYPE uid, gid, euid, egid, suid, sgid;

    struct {
        size_t count;
        gid_t* groups;
    } groups_info;

    /* thread pal handle */
    PAL_HANDLE pal_handle;

    struct libos_handle_map* handle_map;

    /* child tid */
    int* set_child_tid;
    int* clear_child_tid;    /* LibOS zeroes it to notify parent that thread exited.
                              * Be careful - unverified user pointer! */
    int clear_child_tid_pal; /* PAL zeroes it to notify LibOS that thread exited */

    /* Thread signal mask. Should be accessed with `this_thread->lock` held. Must not be modified
     * by threads other than the current thread. */
    __sigset_t signal_mask;
    /* Old, saved signal mask. Accessible only by the current thread. */
    __sigset_t saved_sigmask;
    /* True if the above mask was set and needs to be restored. */
    bool has_saved_sigmask;
    /* If you need both locks, take `thread->signal_dispositions->lock` before `thread->lock`. */
    struct libos_signal_dispositions* signal_dispositions;
    struct libos_signal_queue signal_queue;
    /* For the field below, see the explanation in "libos/src/bookkeep/libos_signal.c" near
     * `g_process_pending_signals_cnt`. */
    uint64_t pending_signals;

    /*
     * Space to store a forced, synchronous signal. Needed to handle e.g. `SIGSEGV` caused by
     * referencing an invalid address, which we need to handle before any user-generated `SIGSEGV`
     * (via `kill`), hence we cannot use a normal signal queue in such case.
     */
    struct libos_signal forced_signal;

    /* This field can be accessed without any locks, but each thread can access only its own. */
    stack_t signal_altstack;

    /* futex robust list */
    struct robust_list_head* robust_list; // careful - unverified user pointer!

    PAL_HANDLE scheduler_event;

    struct wake_queue_node wake_queue;

    /* Reusable event for thread usage. */
    struct libos_pollable_event pollable_event;

    bool time_to_die;

    void* stack;
    void* stack_top;
    void* stack_red;
    libos_tcb_t* libos_tcb;
    void* frameptr;

    unsigned long* cpu_affinity_mask;

    refcount_t ref_count;
    struct libos_lock lock;
};

struct libos_thread_queue {
    struct libos_thread_queue* next;
    struct libos_thread* thread;
    /* We use this field to mark that this object is still in use (is on some queue). This is needed
     * to distinguish spurious wake-ups from real ones. */
    bool in_use;
};

int init_threading(void);
int init_id_ranges(IDTYPE preload_tid);

static inline bool is_internal(struct libos_thread* thread) {
    return thread->tid == 0;
}

/*!
 * \brief Allocate a new ID.
 *
 * \param move_ownership_to  VMID of the process to pass ownership of ID to; if set, ID is removed
 *                           from owned and locally tracked IDs.
 *
 * \returns new ID on success, `0` on failure (`0` is an invalid ID).
 *
 * If \p move_ownership_to is set, the returned ID should not be freed with #release_id since it's
 * no longer locally tracked and the current process no longer owns it.
 */
IDTYPE get_new_id(IDTYPE move_ownership_to);

/*!
 * \brief Release (free) a previously allocated ID.
 *
 * \param id  ID to release.
 */
void release_id(IDTYPE id);

void free_signal_queue(struct libos_signal_queue* queue);

void get_signal_dispositions(struct libos_signal_dispositions* dispositions);
void put_signal_dispositions(struct libos_signal_dispositions* dispositions);

void get_thread(struct libos_thread* thread);
void put_thread(struct libos_thread* thread);

void log_setprefix(libos_tcb_t* tcb);

static inline struct libos_thread* get_cur_thread(void) {
    return LIBOS_TCB_GET(tp);
}

static inline unsigned int get_cur_tid(void) {
    struct libos_thread* thread = get_cur_thread();
    if (!thread) {
        return 0;
    }
    return thread->tid;
}

static inline void set_cur_thread(struct libos_thread* thread) {
    assert(thread);

    libos_tcb_t* tcb = libos_get_tcb();

    if (thread == tcb->tp) {
        return;
    }

    get_thread(thread);
    if (tcb->tp) {
        put_thread(tcb->tp);
    }

    tcb->tp = thread;
    tcb->libos_stack_bottom = thread->libos_stack_bottom;
    thread->libos_tcb = tcb;

    log_setprefix(tcb);
}

static inline void thread_prepare_wait(void) {
    struct libos_thread* cur_thread = get_cur_thread();
    assert(!is_internal(cur_thread));
    PalEventClear(cur_thread->scheduler_event);
}

static inline int thread_wait(uint64_t* timeout_us, bool ignore_pending_signals) {
    struct libos_thread* cur_thread = get_cur_thread();
    assert(!is_internal(cur_thread));

    if (!ignore_pending_signals && have_pending_signals()) {
        return -EINTR;
    }

    /* Patch 0005: scheduler accounting for the in-enclave process switch (may switch
     * another process in if this was the last runnable thread of the active process);
     * after the wait, the thread re-checks its process's gate before it touches user
     * memory again. All three calls are no-ops when the feature is disabled. */
    inproc_thread_blocked();
    int ret = PalEventWait(cur_thread->scheduler_event, timeout_us);
    ret = ret == PAL_ERROR_TRYAGAIN ? -ETIMEDOUT : pal_to_unix_errno(ret);
    inproc_thread_unblocked();
    inproc_gate_wait();
    return ret;
}

static inline void thread_wakeup(struct libos_thread* thread) {
    PalEventSet(thread->scheduler_event);
}

/* Adds the thread to the wake-up queue.
 * If this thread is already on some queue, then it *will* be woken up soon and there is no need
 * to add it to another queue.
 * queue->first should be a valid pointer or WAKE_QUEUE_TAIL (i.e. cannot be NULL).
 *
 * Returns 0 if the thread was added to the queue, 1 otherwise. */
static inline int add_thread_to_queue(struct wake_queue_head* queue, struct libos_thread* thread) {
    struct wake_queue_node* nptr = NULL;
    struct wake_queue_node* qnode = &thread->wake_queue;

    /* Atomic cmpxchg is enough, no need to take thread->lock */
    if (!__atomic_compare_exchange_n(&qnode->next, &nptr, queue->first,
                                     /*weak=*/false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        return 1;
    }

    get_thread(thread);

    queue->first = qnode;
    return 0;
}

/* Wakes up all threads on the queue.
 * This is a destructive operation - queue cannot be used after calling this function. */
static inline void wake_queue(struct wake_queue_head* queue) {
    struct wake_queue_node* qnode = queue->first;

    while (qnode != WAKE_QUEUE_TAIL) {
        struct libos_thread* thread = container_of(qnode, struct libos_thread, wake_queue);

        qnode = qnode->next;
        __atomic_store_n(&thread->wake_queue.next, NULL, __ATOMIC_RELAXED);

        thread_wakeup(thread);
        put_thread(thread);
    }
}

/*!
 * \brief Look up the thread for a given ID.
 *
 * \param tid  Thread ID to look for.
 *
 * Searches global threads list for a thread with ID equal to \p tid.
 * If no thread was found returns NULL.
 * Increases refcount of the returned thread.
 */
struct libos_thread* lookup_thread(IDTYPE tid);

/*!
 * \brief Create a new thread structure, which is a copy of the current thread.
 *
 * `tid` field is not initialized (i.e. is `0`) and it is the caller's responsibility to initialize
 * it.
 */
struct libos_thread* get_new_thread(void);
struct libos_thread* get_new_internal_thread(void);

/*!
 * \brief Allocate a new stack for LibOS calls (emulated syscalls).
 *
 * \param thread  Thread for which to allocate a new stack.
 *
 * \returns `0` on success and negative error code on failure.
 *
 * Should be called only once per thread.
 */
int alloc_thread_libos_stack(struct libos_thread* thread);

/* Adds `thread` to global thread list. */
void add_thread(struct libos_thread* thread);

void cleanup_thread(IDTYPE caller, void* thread);
bool check_last_thread(bool mark_self_dead);
/* Like `check_last_thread`, but only threads of the caller's process count
 * (patch 0005). LibOS-internal threads (process == NULL) never count. */
bool check_last_thread_of_process(bool mark_self_dead);

int walk_thread_list(int (*callback)(struct libos_thread*, void*), void* arg, bool one_shot);

void get_handle_map(struct libos_handle_map* map);
void put_handle_map(struct libos_handle_map* map);

static inline struct libos_handle_map* get_thread_handle_map(struct libos_thread* thread) {
    return thread ? thread->handle_map : get_cur_thread()->handle_map;
}

static inline void set_handle_map(struct libos_thread* thread, struct libos_handle_map* map) {
    get_handle_map(map);

    assert(thread);

    if (thread->handle_map)
        put_handle_map(thread->handle_map);

    thread->handle_map = map;
}

bool kill_other_threads(void);
/* Like `kill_other_threads`, but only threads of `proc` are killed; a NULL `proc`
 * kills all threads (patch 0005). */
bool kill_other_threads_of_process(struct libos_process* proc);
noreturn void thread_exit(int error_code, int term_signal);
noreturn void process_exit(int error_code, int term_signal);

void release_robust_list(struct robust_list_head* head);
void release_clear_child_tid(int* clear_child_tid);
/* Like `release_clear_child_tid`, but the futex wake is keyed with `owner`
 * instead of the calling thread's process (patch 0005: used when the release
 * is performed on behalf of a process other than the caller's, at the moment
 * that process is activated). */
void release_clear_child_tid_for_process(int* clear_child_tid, struct libos_process* owner);
