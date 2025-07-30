/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2020 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "api.h"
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

/* For more info see: man signal(7) */
#define MAX_SIGNAL_LOG 32

struct libos_rt_signal_queue {
    uint64_t put_idx;
    uint64_t get_idx;
    struct libos_signal* queue[MAX_SIGNAL_LOG];
};

/*
 * We store standard signals directly inside queue and real-time signals as pointers to objects
 * obtained via `malloc`.
 * `pending_mask` stores mask of signals present in this queue.
 * Accesses to this queue should be protected by a lock.
 */
struct libos_signal_queue {
    __sigset_t pending_mask;
    struct libos_signal standard_signals[SIGRTMIN - 1];
    struct libos_rt_signal_queue rt_signal_queues[SIGS_CNT - SIGRTMIN + 1];
};

#define GET_CPU_MASK_LEN() (BITS_TO_LONGS(g_pal_public_state->topo_info.threads_cnt))

DEFINE_LIST(libos_thread);
DEFINE_LISTP(libos_thread);
struct libos_thread {
    /* Field for inserting threads on global `g_thread_list`. */
    LIST_TYPE(libos_thread) list;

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

    int ret = PalEventWait(cur_thread->scheduler_event, timeout_us);
    return ret == PAL_ERROR_TRYAGAIN ? -ETIMEDOUT : pal_to_unix_errno(ret);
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

/*
 * Counts exiting threads whose `cleanup_thread()` has not finished yet. The async worker thread
 * may still write to the `clear_child_tid` of such threads after they have removed themselves from
 * the global thread list.
 */
extern uint64_t g_pending_thread_cleanups_cnt;

/* Called by an exiting thread before it removes itself from the global thread list. Does nothing
 * for the main thread, which never runs `cleanup_thread()`. */
static inline void inc_pending_thread_cleanups(struct libos_thread* thread) {
    if (thread->pal_handle == g_pal_public_state->first_thread)
        return;
    (void)__atomic_add_fetch(&g_pending_thread_cleanups_cnt, 1, __ATOMIC_RELAXED);
}

/* Called after `cleanup_thread()` cleared `clear_child_tid` of the exiting thread, or right away if
 * `cleanup_thread()` will not run. Does nothing for the main thread. */
static inline void dec_pending_thread_cleanups(struct libos_thread* thread) {
    if (thread->pal_handle == g_pal_public_state->first_thread)
        return;
    uint64_t prev_cnt = __atomic_fetch_sub(&g_pending_thread_cleanups_cnt, 1, __ATOMIC_RELEASE);
    assert(prev_cnt > 0);
    __UNUSED(prev_cnt);
}

/* Waits until the counter drops to zero. */
static inline void wait_for_pending_thread_cleanups(void) {
    while (__atomic_load_n(&g_pending_thread_cleanups_cnt, __ATOMIC_ACQUIRE) != 0)
        PalThreadYieldExecution();
}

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
noreturn void thread_exit(int error_code, int term_signal);
noreturn void process_exit(int error_code, int term_signal);

void release_robust_list(struct robust_list_head* head);
void release_clear_child_tid(int* clear_child_tid);
