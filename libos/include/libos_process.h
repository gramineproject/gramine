/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2020 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */
#pragma once

#include <stdbool.h>

#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_lock.h"
#include "libos_rwlock.h"
#include "libos_signal.h"
#include "libos_types.h"
#include "list.h"
#include "pal.h"

extern struct libos_rwlock g_process_id_lock;

struct libos_signal_dispositions;

/* Per-process `brk` state. Used to live in file-static variables in
 * `libos/src/sys/libos_brk.c` (patch 0005). */
struct libos_brk_region {
    size_t data_segment_size;
    char* brk_start;
    char* brk_current;
    char* brk_end;
};

DEFINE_LIST(libos_process);
DEFINE_LISTP(libos_process);

DEFINE_LIST(libos_child_process);
DEFINE_LISTP(libos_child_process);
struct libos_child_process {
    IDTYPE pid;
    IDTYPE vmid;

    /* Signal sent to the parent process (us) on this child termination. */
    int child_termination_signal;

    /* These 3 fields are set when the child terminates. */
    int exit_code;
    int term_signal;
    IDTYPE uid;

    LIST_TYPE(libos_child_process) list;
};

struct libos_process {
    /* These 2 fields are constant and can safely be read without any locks held. */
    IDTYPE pid;
    IDTYPE ppid;

    /* Process Group ID. Protected by `g_process_id_lock`. */
    IDTYPE pgid;

    /* Session ID. Protected by `g_process_id_lock`. */
    IDTYPE sid;

    /* Currently all threads share filesystem information. For more info check `CLONE_FS` flag in
     * `clone.c`. Protected by `fs_lock`. */
    struct libos_dentry* root;
    struct libos_dentry* cwd;
    mode_t umask;

    /* Handle to the executable file. Protected by `fs_lock`. */
    struct libos_handle* exec;

    /* Threads waiting for some child to exit. Protected by `children_lock`. */
    struct libos_thread_queue* wait_queue;

    /* List of child processes that are still running. Protected by `children_lock`. */
    LISTP_TYPE(libos_child_process) children;
    /* List of already exited children. Protected by `children_lock`. */
    LISTP_TYPE(libos_child_process) zombies;

    struct libos_lock children_lock;

    /* If g_dcache_lock is also required, acquire g_dcache_lock first and then fs_lock */
    struct libos_lock fs_lock;

    /* Complete command line for the process, as reported by /proc/[pid]/cmdline; currently filled
     * once during initialization and not able to be modified.
     * See https://github.com/gramineproject/gramine/issues/79. */
    char* cmdline;
    size_t cmdline_size;

    /* Fields below implement in-enclave multi-process support (patch 0005). They are only
     * used when `libos.inproc_processes` is enabled; with the feature disabled there is
     * exactly one process object (`g_init_process`) and behavior is unchanged. */

    /* Node in the LibOS-wide process registry (`g_process_registry` in
     * `libos/src/bookkeep/libos_process.c`). */
    LIST_TYPE(libos_process) registry_list;

    /* Local IPC identity of this process. For the initial process this equals
     * `g_process_ipc_ids.self_vmid`. */
    IDTYPE vmid;

    /* Handle map owned by this process. All threads of the process reference this map
     * (their `thread->handle_map` points here). */
    struct libos_handle_map* handle_map;

    /* Signal dispositions shared by all threads of this process. */
    struct libos_signal_dispositions* signal_dispositions;

    /* Process-wide pending signal queue. Used to live in file-static variables in
     * `libos/src/bookkeep/libos_signal.c`. Protected by `signal_queue_lock`. */
    struct libos_signal_queue signal_queue;
    struct libos_lock signal_queue_lock;
    /* Number of signals currently in `signal_queue`; kept in sync under
     * `signal_queue_lock`, readable atomically without the lock. */
    uint64_t pending_signals_cnt;

    /* Per-process `brk` state and its lock. */
    struct libos_brk_region brk_region;
    struct libos_lock brk_lock;

    /* Scheduling: threads of this process may run user code only while `is_active` is
     * true; otherwise they wait on `gate_event`. `runnable_threads` counts threads of
     * this process that are not blocked in a LibOS wait primitive. Both fields are
     * protected by the in-enclave scheduler lock (`libos/src/bookkeep/libos_inproc.c`). */
    PAL_HANDLE gate_event;
    int runnable_threads;
    bool is_active;

    /* Node in the scheduler's explicit wait list (`g_inproc_wait_list` in
     * `libos/src/bookkeep/libos_inproc.c`): a process is on the list exactly
     * when it is schedulable (runnable threads, or a deferred child-exit
     * wakeup pending) and not the running process. Guarded by the scheduler
     * lock, like the fields below. */
    LIST_TYPE(libos_process) wait_list;
    bool in_wait_list;

    /* Forced arbitration (design section 5.4): `window_since_us` is when
     * this process last took the execution window (PAL time, microseconds);
     * holding the window past `libos.inproc_quantum_ms` with a non-empty
     * wait list makes the timer latch `preempt_pending`. The latch is never
     * dropped: the victim's threads check in (counted in
     * `preempt_arrivals` against `preempt_needed`, the number of its
     * threads that were not blocked when the latch was set), the last
     * check-in performs the switch and sets `preempt_event` to release the
     * earlier arrivals into their gate wait. Activation clears all of it. */
    uint64_t window_since_us;
    bool preempt_pending;
    int preempt_needed;
    int preempt_arrivals;
    PAL_HANDLE preempt_event;

    /* Threads of this process currently inside `execve`. The image load
     * runs on LibOS-global loader state (the loaded-object list, the
     * migrated environment), so while this count is nonzero the process
     * is in the preparation state: it is outside the arbitration's
     * managed set (never a switch target, no clock runs against it, the
     * instance's clock is destroyed for the load's duration), it is
     * never switched away from, and a blocking wait inside the load does
     * not release the window. The 0 -> 1 transition is the preparation
     * entry and the 1 -> 0 transition (the new image is entered, or the
     * load failed and the old image resumes) is the ready moment; both
     * drive the arbitration lifecycle in libos_inproc.c. */
    unsigned int inproc_exec_count;

    /* Patch 0005, priority arbitration: the arbiter's round in which this
     * process's deferred child-exit wakeup was last served. The wakeup is
     * a schedulable state with no runnable thread, so no thread can carry
     * its served mark; it competes as one unserved member below every
     * thread level until this field equals the arbiter's current round.
     * Guarded by the scheduler lock. */
    uint64_t inproc_deferred_served_epoch;

    /* Patch 0005, cluster turns (design section 5.4): the current cluster
     * turn of this process while it holds the window. `inproc_turn_id` is
     * nonzero exactly while a turn is in progress; the turn's membership
     * is the cluster's unserved runnable set at the turn's start (the
     * member threads carry the same id), its level is
     * `inproc_turn_level`, and `inproc_turn_remaining` counts the members
     * not yet accounted served. Selection is evaluated only at turn
     * boundaries: a turn in progress is never interrupted by changes in
     * the ready set. Guarded by the scheduler lock. */
    uint64_t inproc_turn_id;
    int64_t inproc_turn_level;
    int inproc_turn_remaining;

    /* Waiters (from `wait4`/`waitid`) whose wakeup was deferred because this process
     * was not active when a child exited. Processed by the scheduler when this process
     * becomes active. Protected by `children_lock`. */
    struct libos_thread_queue* deferred_wait_queue;

    /* Per-process ITIMER_REAL state (patch 0005). Pre-0005 this lived in a file-static
     * global in `libos/src/sys/libos_alarm.c`, shared by every process hosted in the
     * instance. Guarded by `real_itimer_lock`. */
    spinlock_t real_itimer_lock;
    unsigned long real_itimer_timeout;
    unsigned long real_itimer_reset;

    /* Threads whose clear_child_tid release was deferred because this process was not
     * active when their async cleanup ran (patch 0005); the release writes to the
     * process's user memory and wakes its futex, so it can only happen while this
     * process is active. Drained by `inproc_process_deferred_wakeups` on activation.
     * Singly linked through `libos_thread::inproc_tid_release_next`, guarded by the
     * in-enclave scheduler lock. */
    struct libos_thread* deferred_tid_releases;

    /* Storage region: while this process is not active, its private pages live in
     * `[storage_base, storage_base + storage_size)` instead of the execution window.
     * `storage_valid` is true when the storage region holds this process's private
     * image (i.e. the process was switched out at least once and has not exec'd or
     * exited since). */
    void* storage_base;
    size_t storage_size;
    bool storage_valid;

    /* Head of this process's detached VMA record list (an opaque `struct libos_vma*`
     * chain owned by `libos/src/bookkeep/libos_vma.c`); non-NULL only while the
     * process is not active. */
    void* inproc_detached_vmas;
};

/* The initial (first) process of this LibOS instance. */
extern struct libos_process g_init_process;

/*!
 * \brief Process the current thread belongs to.
 *
 * Returns `&g_init_process` for LibOS-internal threads (which have no process of their
 * own) and before the main thread is bound to the initial process.
 */
struct libos_process* get_cur_process(void);

/*
 * `g_process` historically named the single process of the LibOS instance. With
 * in-enclave multi-process support (patch 0005) it names the process of the current
 * thread. Code that must operate on a specific other process (e.g. the parent of an
 * exiting child) uses the process object directly.
 */
#define g_process (*get_cur_process())

/* Process registry (patch 0005): all live processes of this LibOS instance. */
int register_process(struct libos_process* proc);
void unregister_process(struct libos_process* proc);
struct libos_process* lookup_process_by_pid(IDTYPE pid);
struct libos_process* lookup_process_by_vmid(IDTYPE vmid);
/* Exited-process registry (patch 0005): process objects are retained after exit, so
 * a pid that belonged to a local process stays distinguishable from a pid this
 * instance never owned (the former is ESRCH for kill once reaped, the latter may
 * live in another enclave and goes through IPC). */
void register_exited_process(struct libos_process* proc);
struct libos_process* lookup_exited_process_by_pid(IDTYPE pid);
/* True while `pid` sits in some local process's zombies list (exited, not yet
 * reaped): such a process still exists for kill purposes. */
bool process_is_unreaped_zombie(IDTYPE pid);
/* Calls `cb(proc, arg)` for every registered process; stops and returns the callback's
 * value on the first non-zero return. */
int for_each_process(int (*cb)(struct libos_process* proc, void* arg), void* arg);
/* Allocates and initializes a fresh process object (locks, lists, signal queue).
 * Does not register it. */
struct libos_process* alloc_process_object(void);
void free_process_object(struct libos_process* proc);

int init_process(void);
int init_process_cmdline(const char* const* argv);

/* Allocates a new child process structure, initializing all fields. */
struct libos_child_process* create_child_process(void);
/* Frees `child` with all accompanying resources. */
void destroy_child_process(struct libos_child_process* child);
/* Adds `child` to `g_process` children list. */
void add_child_process(struct libos_child_process* child);

/*
 * These 2 functions mark a child as exited, moving it from `children` list to `zombies` list
 * and generate a child-termination signal (if needed).
 * Return `true` if the child was found, `false` otherwise.
 */
bool mark_child_exited_by_vmid(IDTYPE vmid, IDTYPE child_uid, int exit_code, int signal);
bool mark_child_exited_by_pid(IDTYPE pid, IDTYPE child_uid, int exit_code, int signal);

/* Same as `mark_child_exited_by_pid`, but operates on an explicit parent process object
 * (patch 0005: the exiting child's thread performs the bookkeeping on its parent, which
 * may not be the currently active process). If the parent is not the current process,
 * the child-termination signal is appended to the parent's signal queue and the waiter
 * wakeup is deferred until the parent becomes active. */
bool mark_child_exited_in_process(struct libos_process* parent, IDTYPE pid, IDTYPE child_uid,
                                  int exit_code, int signal);

/*!
 * \brief Check whether the process is a zombie process (terminated but not yet waited for).
 *
 * \param pid  PID of the process to check.
 *
 * Returns `true` if the process \p pid is found in the zombie list of `g_process`.
 */
bool is_zombie_process(IDTYPE pid);
