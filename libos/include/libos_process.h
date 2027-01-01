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

    /* Waiters (from `wait4`/`waitid`) whose wakeup was deferred to this
     * process. Processed by `inproc_process_deferred_wakeups`. Protected by
     * `children_lock`. */
    struct libos_thread_queue* deferred_wait_queue;

    /* Per-process ITIMER_REAL state (patch 0005). Pre-0005 this lived in a file-static
     * global in `libos/src/sys/libos_alarm.c`, shared by every process hosted in the
     * instance. Guarded by `real_itimer_lock`. */
    spinlock_t real_itimer_lock;
    unsigned long real_itimer_timeout;
    unsigned long real_itimer_reset;

    /* Storage region bookkeeping for this process's slot in the storage
     * zone (the frame pool spans the whole zone; see libos_inproc.c). */
    void* storage_base;
    size_t storage_size;

    /* Head of this process's detached VMA record list (an opaque `struct libos_vma*`
     * chain owned by `libos/src/bookkeep/libos_vma.c`); non-NULL only while the
     * process is not active. */
    void* inproc_detached_vmas;

    /* The memory protection key governing this process's installed window
     * pages (patch 0005): every install of this process's content into the
     * window retags the page with this key, and every other process's user
     * execution runs with this key access-disabled, so a page holding this
     * process's content traps for every other tenant. A value <= 0 means
     * the process holds no key (allocation exhausted): its installs are
     * tagged with the default key, and the switch-in tag discipline still
     * seals other tenants' pages against it. */
    int inproc_pkey;

    /* A generation number for the window residency record (patch
     * 0005): assigned once from a boot-wide counter when the process
     * registers with the in-enclave machinery and never reused, so
     * a record naming the process that installed a window page
     * cannot alias a later process. Zero means never registered. */
    uint32_t inproc_gen;

    /* Hosting classification (patch 0005, slot form): the process's
     * class, decided by its current image at load time
     * (INPROC_CLASS_* in `libos_inproc.h`). A SLOT process owns the
     * span `[inproc_span_base, inproc_span_base + span size)`, its
     * pages stay resident there, and it runs concurrently with every
     * other slot process on its own threads and its own protection
     * key. An OUT process is not hosted: its children are separate
     * enclave instances, exactly as without the feature. Zero
     * (INPROC_CLASS_NONE) while the feature is off or the process
     * has not been classified. */
    uint8_t inproc_class;
    int inproc_span_index;
    uintptr_t inproc_span_base;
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
