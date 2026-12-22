/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * In-enclave multi-process support (patch 0005).
 *
 * One LibOS instance hosts multiple processes inside a single enclave. At any moment
 * exactly one process is active: its private pages reside in the execution window (the
 * canonical user address range) with their recorded permissions, while every other
 * process's private pages sit in its per-process storage region with page permissions
 * set to none. Process switches copy the private images between the window and the
 * storage regions and flip page permissions accordingly; see
 * `libos/src/bookkeep/libos_inproc.c` and the design document
 * (INENCLAVE-PROCESS-DESIGN.md).
 *
 * The isolation provided here is fault containment between cooperating, measured
 * programs of one trust domain, not a security boundary.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "libos_types.h"

struct libos_process;
struct libos_thread;
struct libos_handle;

/* Whether in-enclave multi-process support is enabled (manifest key
 * `libos.inproc_processes` set and the PAL page-protection capability present).
 * When false, all functions in this header are no-ops or fall back to the pre-0005
 * behavior. */
bool inproc_is_enabled(void);

/* Reads the configuration and computes the user address space layout. Called once
 * from `libos_init` after `init_process`. */
int inproc_init(void);

/* Sets up the frame layer's global state over the frame pool (the storage zone
 * area). Called from `inproc_init` once the layout is known; the implementation
 * lives with the VMA machinery in `libos_vma.c`. */
int inproc_frames_init(void* pool_base, size_t pool_size);

/* Whether the manifest configures in-enclave multi-process support (the
 * `libos.inproc_processes` key only, without the runtime capability check).
 * Used by early setup that runs before `inproc_init` (the /proc node
 * registration); the load path of anything registered on this basis checks
 * `inproc_is_enabled()` again. */
bool inproc_config_enabled(void);

/* Frame-layer accounting snapshot (implementation in `libos_vma.c`): the
 * number of live frames, the number of live file frames among them, the
 * number of pool pages in use and the pool's total page count. Returns a
 * negative error when the frame layer is not set up. This is the
 * observability surface for the stage-2 sharing proof (frame counts around
 * processes mapping the same file), exposed read-only through
 * /proc/inproc_frames. */
int inproc_frames_stats(size_t* out_frames, size_t* out_file_frames, size_t* out_pool_used,
                        size_t* out_pool_pages);

/* The frame layer's memory-fault hook (implementation in `libos_vma.c`): resolves
 * copy-on-write breaks and first-touch materializations for the active process.
 * Returns true when the fault is resolved and the faulting instruction may be
 * re-executed. `fault_err` is the faulting access's hardware error code (the
 * PAL context's `err` field): bit 1 set means the access was a write, bit 4
 * set means an instruction fetch, neither means a read. Callers that drive
 * the hook without a hardware fault (buffer preparation, write settling)
 * pass the access they are about to perform: 0 for a read,
 * INPROC_FAULT_WRITE for a write. */
#define INPROC_FAULT_WRITE 0x2
#define INPROC_FAULT_FETCH 0x10
bool inproc_handle_memfault(uintptr_t addr, uint64_t fault_err);
/* Materializes the not-yet-materialized pages of [begin, end) that
 * belong to the current process's managed VMAs, ahead of a LibOS
 * write that cannot take a fault (signal-frame setup). No-op when
 * the mode is off. */
void inproc_materialize_range(uintptr_t begin, uintptr_t end);
/* Re-seal unmaterialized managed pages in [begin, end) after the mprotect
 * syscall wrapper's blanket host application; see libos_vma.c. */
void inproc_mprotect_reseal(uintptr_t begin, uintptr_t end);

/* Prepares a user buffer for a PAL stream/socket call (implementation in
 * `libos_vma.c`). The PAL moves data between the host and the buffer
 * directly, without an enclave fault, so a buffer page that is not
 * materialized in the window (or, for a PAL write into it, is shared)
 * would fail the host call with EFAULT and silently bypass the
 * copy-on-write break. Filesystem and socket operations call this with
 * their buffer right before the PAL call (after any readiness wait):
 * every page of the range belonging to the current process is
 * materialized through the fault hook, and for `writable` (the PAL
 * writes into the buffer) additionally made private and writable
 * through the hook's write path. Pages outside the current process's
 * managed VMAs are skipped; the PAL call itself produces the verdict
 * for those. A no-op when the in-enclave multi-process mode is off. */
void inproc_prepare_pal_buffer(const void* addr, size_t len, bool writable);

/* Creates a new in-enclave process as a copy of the current process (the in-enclave
 * form of `fork`). Mirrors `do_clone_new_vm` in `libos/src/sys/libos_clone.c`:
 * `child_vmid` and the child `thread`'s `tid` are already allocated by the caller; on
 * success the child thread is started and ownership of `thread` is transferred.
 * Returns the child pid on success, a negative error code otherwise. */
long inproc_clone_process(IDTYPE child_vmid, unsigned long flags, struct libos_thread* thread,
                          unsigned long tls, unsigned long user_stack_addr,
                          int* set_parent_tid);

/* Drops the process's stored private image on `execve` (the process stays active and
 * its new image is loaded into the execution window). */
void inproc_on_exec(struct libos_process* proc);

/* Shared-mapping registry: `inproc_shared_register` records a new shared-zone
 * allocation (or bumps the reference count of an existing one at the same address),
 * `inproc_shared_addref` records a fork inheritance, and `inproc_shared_release`
 * drops a reference, returning true when the last reference was dropped (the caller
 * then frees the pages). */
int inproc_shared_register(void* addr, size_t length);
int inproc_shared_addref(void* addr);
bool inproc_shared_release(void* addr);

/* Per-process cleanup on process exit (normal or fatal): drops the process's private
 * image, storage region, VMAs and registry entry, and performs child-exit bookkeeping
 * on the parent. Called from the process exit path; the process's threads are already
 * terminated except the calling one. Returns true when no other live process remains
 * and the whole LibOS should exit, false when other processes continue (in which case
 * the next process has been switched in and the caller must end only its own thread). */
bool inproc_on_process_exit(struct libos_process* proc, int exit_code, int term_signal);

/* Gate check for a thread of a non-active process: blocks until the thread's process
 * becomes active. Called on syscall return and after wakeups from LibOS wait
 * primitives, before the thread touches user memory again. No-op for the active
 * process and when the feature is disabled. */
void inproc_gate_wait(void);

/* Runnable-thread accounting hooks for the scheduler: called by LibOS wait primitives
 * when the current thread blocks (`inproc_thread_blocked`) and when it wakes up
 * (`inproc_thread_unblocked`). `inproc_thread_blocked` may trigger a process switch
 * if the current process has no runnable threads left. */
void inproc_thread_blocked(void);
void inproc_thread_unblocked(void);

/* Stream-wait yield point for blocking stream operations whose wait would
 * otherwise happen inside the PAL (pipe and unix-socket reads/writes, design
 * section 5.6: a blocking read blocks the reading process's thread and so
 * triggers the section 5.4 switch condition). If `handle` is already ready
 * for `event` (PAL_WAIT_READ or PAL_WAIT_WRITE), returns 0 at once. Otherwise
 * accounts the current thread as blocked (possibly switching another process
 * in), waits on the PAL handle, and re-checks the process gate before
 * returning, exactly like the `thread_wait` wrapper. Returns 0 when the
 * caller should proceed with the operation, or a negative errno. Only called
 * when the feature is enabled. */
int inproc_wait_stream(PAL_HANDLE handle, pal_wait_flags_t event, const char* key);
void inproc_stream_released(PAL_HANDLE handle, const char* key,
                            pal_wait_flags_t satisfied_event);

/* In-enclave SCM_RIGHTS transfer queues (design section 6: explicit handle
 * passing between processes of one instance, accounted by the LibOS onto the
 * same handle object). A unix socket's byte stream has no message framing, so
 * a batch of handles sent with one `sendmsg` is queued under the connection's
 * key (the bound unix address both endpoints store: the client's remote
 * address, the accepted socket's local address, a socketpair's shared random
 * abstract address) and the peer's next `recvmsg` on that connection installs
 * the oldest queued batch into its own process's handle table. `handles` are
 * references owned by the caller; `inproc_scm_send` takes them over on
 * success only. `inproc_scm_recv` returns 1 and transfers one batch's
 * references to the caller, or 0 when no batch is queued. Only used when the
 * feature is enabled. */
int inproc_scm_send(const void* key, size_t key_len, struct libos_handle** handles,
                    size_t count);
int inproc_scm_recv(const void* key, size_t key_len, struct libos_handle** out,
                    size_t* out_count);
#define INPROC_SCM_MAX_FDS 64

/* Forced arbitration (design section 5.4). `inproc_preempt_interrupt` is
 * called from the PAL_EVENT_INTERRUPTED upcall for a thread that was running
 * user code: when its process has a latched preemption, it saves the upcall
 * context on the thread, performs the check-in (the last arrival switches
 * the window inside this call) and parks until the process is reactivated,
 * then restores the saved context into the upcall context and returns true.
 * Returns false when no preemption is pending for the thread's process (the
 * stock upcall behavior then applies). `inproc_preempt_consume` is the same
 * check-in for a thread at a LibOS exit boundary (syscall return, gate
 * entry), where the thread's user context lives in its TCB bookkeeping and
 * needs no saving. Both are no-ops when the feature is disabled. */
bool inproc_preempt_interrupt(PAL_CONTEXT* context);
void inproc_preempt_consume(void);

/* Scheduler observability snapshot for `/proc/inproc_sched`: whether the
 * arbitration timer is armed, the number of live processes, the managed-set
 * count (the running process plus the ready processes), the number of
 * processes in preparation and the total number of arbitration deliveries
 * so far. Returns a negative error when the feature is not set up. */
int inproc_sched_stats(int* out_armed, size_t* out_processes, size_t* out_managed,
                       size_t* out_preparing, unsigned long long* out_interrupts,
                       unsigned long long* out_switches);

/* Preparation transitions of the current process (design section 5.4):
 * `inproc_prep_begin` moves it from the managed set into preparation when
 * an `execve` load starts (the 0 -> 1 transition of its inproc exec
 * count); `inproc_prep_ready` moves it back at the ready moment (the
 * 1 -> 0 transition: the load completed, or failed and the old image
 * resumes). Entering preparation destroys the arbitration clock; the
 * ready transition that leaves no process in preparation (re)creates it.
 * Both are no-ops when the feature is disabled. */
void inproc_prep_begin(void);
void inproc_prep_ready(void);

/* Scheduler accounting for a newly created thread (starts out runnable)
 * and for a thread that exits without being the last thread of its process
 * (`inproc_thread_exiting` operates on the current thread and may switch another
 * process in). */
void inproc_thread_created(struct libos_thread* thread);
/* Undoes `inproc_thread_created` when the creation fails before the thread
 * is released (the thread never ran, so the accounting is simply taken
 * back). */
void inproc_thread_create_failed(struct libos_thread* thread);
void inproc_thread_exiting(void);

/* Wakes the waiters recorded in `proc->deferred_wait_queue` (child-exit wakeups that
 * arrived while `proc` was inactive) and performs the clear_child_tid releases
 * recorded in `proc->deferred_tid_releases`. Called by the scheduler when `proc`
 * becomes active. */
void inproc_process_deferred_wakeups(struct libos_process* proc);

/* Performs `thread`'s clear_child_tid release for `cleanup_thread`, deciding
 * under `g_inproc_lock` (the lock every window switch runs under, so the
 * decision cannot race a switch): released at once with the owner-explicit
 * futex wake when the owning process is active; recorded on the process's
 * deferred list when it is inactive (the list takes over the caller's thread
 * reference and the release runs at the process's next activation); dropped
 * when the process has exited. Returns true when the reference was consumed,
 * false when the caller must perform the stock release itself. */
bool inproc_tid_release(struct libos_thread* thread);

/* Whether `addr` lies in the shared zone (explicitly shared mappings live there and
 * are exempt from the switch machinery). */
bool inproc_addr_is_shared(const void* addr);

/* Address layout of the user address space when the feature is enabled. The execution
 * window is `[inproc_window_base(), inproc_window_end())`; shared mappings are
 * allocated from `[inproc_shared_base(), inproc_shared_end())`. When the feature is
 * disabled these return the full PAL user range and an empty shared range. */
void* inproc_window_base(void);
void* inproc_window_end(void);
void* inproc_internal_base(void);
void* inproc_internal_end(void);
void* inproc_shared_base(void);
void* inproc_shared_end(void);
size_t inproc_region_size(void);

