/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * In-enclave multi-process support (patch 0005).
 *
 * One LibOS instance hosts multiple processes inside a single enclave, in one
 * of two forms decided per process by its current image at load time:
 *
 * - Slot form (position-independent images, ET_DYN): each process owns a
 *   disjoint span of the user address range and its own protection-key
 *   domain; its pages stay resident in its span and its threads run
 *   concurrently with every other slot process's threads. There is no
 *   activation and no switching for slot processes.
 * - Window form: at any moment exactly one process is active: its private
 *   pages reside in the execution window (span 0) with their recorded
 *   permissions, while every other process's private pages sit in its
 *   per-process storage region with page permissions set to none. Process
 *   switches copy the private images between the window and the storage
 *   regions and flip page permissions accordingly.
 *
 * A process whose image is not position-independent (ET_EXEC) is not
 * hosted: its children are separate enclave instances, as without the
 * feature. See `libos/src/bookkeep/libos_inproc.c` and the design document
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
struct libos_inode;

/* Whether in-enclave multi-process support is enabled (manifest key
 * `libos.inproc_processes` set and the PAL page-protection capability present).
 * When false, all functions in this header are no-ops or fall back to the pre-0005
 * behavior. */
bool inproc_is_enabled(void);

/* Hosting classes (slot form): a process's class is decided by its
 * current image at load time. ET_DYN (position-independent) images
 * are hosted in the slot form; ET_EXEC images are not hosted and
 * their processes' children are separate enclave instances (the
 * original behavior). */
#define INPROC_CLASS_NONE 0
#define INPROC_CLASS_OUT  1
#define INPROC_CLASS_SLOT 2

/* Classifies the initial process by its executable's ELF type:
 * called once from `libos_init` after the exec handle exists and
 * before the initial stack is allocated. A position-independent
 * initial image takes span 0 as a SLOT process; any other initial
 * image is OUT (not hosted). No-op when the feature is disabled. */
int inproc_classify_initial(void);

/* Whether the current process is hosted in the slot form (the
 * feature is enabled and its class is SLOT): the clone dispatch and
 * its id-ownership line key on this, so a non-hosted parent's fork
 * takes the original new-enclave path. */
bool inproc_hosting_current(void);

/* Whether `proc` is hosted in the slot form. */
bool inproc_proc_is_slot(struct libos_process* proc);
bool inproc_proc_is_resident(struct libos_process* proc);
int inproc_exec_transition(struct libos_process* proc, uint16_t new_type);

/* The slot zone: the span of the user range tiled into the
 * per-process spans, `[inproc_span_zone_base(), inproc_span_zone_end())`.
 * The classic execution window is span 0 inside it. When the feature
 * is disabled these return the full PAL user range. */
void* inproc_span_zone_base(void);
void* inproc_span_zone_end(void);

/* The address range a process's user allocations are confined to:
 * its own span for a slot process, the classic window (span 0)
 * otherwise. When the feature is disabled, the full PAL user range. */
void* inproc_proc_alloc_base(struct libos_process* proc);
void* inproc_proc_alloc_end(struct libos_process* proc);

/* The protection key the current thread's user execution runs
 * under: its own process's key for a slot process (each slot thread
 * runs under its own process's key domain, concurrently with every
 * other tenant), the active process's key otherwise. */
int inproc_user_key_current(void);

/* Reads the configuration and computes the user address space layout. Called once
 * from `libos_init` after `init_process`. */
int inproc_init(void);

/* Sets up the frame layer's global state over the frame pool (the storage zone
 * area). Called from `inproc_init` once the layout is known; the implementation
 * lives with the VMA machinery in `libos_vma.c`. */
int inproc_frames_init(void* pool_base, size_t pool_size);

/* The protection key tagging the frame pool (the storage zone), allocated by
 * the PAL in `inproc_init`; -1 while the pool is untagged (the feature is off
 * or init has not run yet). While a key is set, the pool is readable by the
 * LibOS only: user-mode execution runs with the key access-disabled in the
 * thread's PKRU, and LibOS execution enables it. The toggle points are every
 * entry from user code into the LibOS (syscall emulation, the exception
 * upcalls, LibOS thread starts), which enables the key, and every return to
 * user code, which disables it; a wild user read of a pool page therefore
 * faults, while every LibOS access (frame copies, fills, the arena) runs
 * with the key open. WRPKRU is unprivileged, so code that deliberately
 * executes it can open the key for itself: the level is fault containment,
 * the same level the rest of this design claims. */
extern int g_inproc_pool_pkey;

/* The protection key of the seal (patch 0005): pages whose content
 * belongs to no runnable tenant are tagged with it, and every process's
 * user execution runs with it access-disabled, so a sealed page traps
 * on first touch whatever its page protection stands at. The window
 * range is registered with this key as its birth key in `inproc_init`,
 * so a page committed at a window address is born sealed. -1 while the
 * mode is off. */
extern int g_inproc_sealed_pkey;

/* The PKRU deny mask of every key the mode governs: the pool key, the
 * sealed key and every live process key, two bits per key. LibOS
 * execution clears the whole mask; user execution sets it, except for
 * the running process's own key. */
extern uint32_t g_inproc_keys_deny_mask;

/* The protection key of the currently active process, or -1 while it
 * holds none. Set at every activation, before the process's gate
 * opens; user execution only ever happens for the active process. */
extern int g_inproc_active_pkey;

/* Allocates a protection key for a process (returns <= 0 when the
 * keys are exhausted; the process then runs keyless) and releases one
 * at process exit. */
int inproc_process_pkey_alloc(void);
void inproc_process_pkey_release(int key);

/* The tag a process's installs carry: its own key, or the default
 * key 0 while it holds none. */
int inproc_tag_key(struct libos_process* proc);

static inline uint32_t inproc_rdpkru(void) {
    uint32_t pkru;
    uint32_t dummy;
    __asm__ volatile(".byte 0x0f, 0x01, 0xee" : "=a"(pkru), "=d"(dummy) : "c"(0));
    return pkru;
}

static inline void inproc_wrpkru(uint32_t pkru) {
    __asm__ volatile(".byte 0x0f, 0x01, 0xef" ::"a"(pkru), "c"(0), "d"(0) : "memory");
}

/* Sets the current thread's PKRU for the execution it is entering: LibOS
 * execution (libos == true) enables the pool key's access, user execution
 * disables it (both read and write). No-op while the pool is untagged.
 *
 * The profile is computed absolutely, never from the thread's current
 * value: a thread's PKRU otherwise keeps whatever bits it inherited
 * (the enclave-entry default denies every key), and a key allocated
 * after the thread's last toggle would stay in that inherited state
 * for it, neither reliably denied in user execution nor reliably
 * enabled in LibOS execution (measured: the LibOS init thread's
 * EACCEPT of a birth-tagged page faulted on the seal key, which had
 * been allocated after its last toggle). A page can only carry a key
 * this layer allocated, so denying every key but the allowed ones
 * denies nothing that exists ungoverned. */
static inline void inproc_pkru_set(bool libos) {
    if (g_inproc_pool_pkey < 0)
        return;
    uint32_t next;
    if (libos) {
        /* LibOS execution acts on any process's pages (fills, syncs,
         * probes, refills): every key is enabled. */
        next = 0;
    } else {
        /* User execution: every key is access-disabled except the
         * default key and the executing process's own key, whose
         * pages are exactly the ones it may touch. For a slot
         * process that is the thread's own process (slot processes
         * run concurrently, each under its own key); for the window
         * form it is the active process. */
        next = 0xFFFFFFFFu & ~(3u << (2 * 0));
        int user_key = inproc_user_key_current();
        if (user_key > 0)
            next &= ~(3u << (2 * user_key));
    }
    if (next != inproc_rdpkru())
        inproc_wrpkru(next);
}

static inline void inproc_pkru_enter_libos(void) {
    inproc_pkru_set(/*libos=*/true);
}

static inline void inproc_pkru_enter_user(void) {
    inproc_pkru_set(/*libos=*/false);
}

/* For code the PAL invokes on a thread in an arbitrary state (its fault
 * handler's upcalls into the LibOS): enables the pool key for the
 * duration of the call and returns the thread's previous PKRU, to be
 * handed to `inproc_pkru_restore` on exit, because the faulting access
 * is re-executed (or the fault propagates) in the caller's own context
 * afterwards. No-ops while the pool is untagged. */
static inline uint32_t inproc_pkru_save_enable(void) {
    if (g_inproc_pool_pkey < 0)
        return 0;
    uint32_t cur = inproc_rdpkru();
    if (cur & g_inproc_keys_deny_mask)
        inproc_wrpkru(cur & ~g_inproc_keys_deny_mask);
    return cur;
}

static inline void inproc_pkru_restore(uint32_t saved) {
    if (g_inproc_pool_pkey < 0)
        return;
    if (inproc_rdpkru() != saved)
        inproc_wrpkru(saved);
}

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
/* Bit 5 of the hardware error code: the access was denied by the
 * memory protection key the page stands tagged with (the page's own
 * protection would have allowed it). Same bit position in the host
 * page-fault error code and in the SGX exception info. */
#define INPROC_FAULT_PKEY  0x20
bool inproc_handle_memfault(uintptr_t addr, uint64_t fault_err);
/* Materializes the not-yet-materialized pages of [begin, end) that
 * belong to the current process's managed VMAs, ahead of a LibOS
 * write that cannot take a fault (signal-frame setup). No-op when
 * the mode is off. */
void inproc_materialize_range(uintptr_t begin, uintptr_t end);
/* Re-seal unmaterialized managed pages in [begin, end) after the mprotect
 * syscall wrapper's blanket host application; see libos_vma.c. */
void inproc_mprotect_reseal(uintptr_t begin, uintptr_t end, int prot);
/* Drops the inproc layer's cached copies of a file's pages after a
 * successful write changed them, so later reads through any mapping of
 * the file see the new content; see libos_vma.c. No-op when the
 * in-enclave multi-process mode is off. */
void inproc_file_write_notify(struct libos_inode* inode, uint64_t offset, size_t len);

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
 * the caller must end only its own thread). */
bool inproc_on_process_exit(struct libos_process* proc, int exit_code, int term_signal);

/* Stream-wait yield point for blocking stream operations whose wait would
 * otherwise happen inside the PAL (pipe and unix-socket reads/writes). If
 * `handle` is already ready for `event` (PAL_WAIT_READ or PAL_WAIT_WRITE),
 * returns 0 at once. Otherwise the current thread's wait is registered on
 * the thread and the call waits on the PAL handle. Returns 0 when the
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

/* Wakes the waiters recorded in `proc->deferred_wait_queue` (child-exit wakeups
 * deferred to `proc`). Called from the process exit path for a resident
 * parent, whose threads are already running. */
/* Ordering pass for a thread returning from a blocking wait: cross-process
 * state changes that wake waiters (a child's exit marking is the standing
 * example) are published under `g_inproc_lock`, and the woken thread must
 * observe the publisher's completed state, not the marking half of it.
 * Taking the lock once on the wait's return orders the thread after any
 * in-flight publication. No-op when the feature is disabled. */
void inproc_after_wait(void);

/* Takes/releases the in-enclave lock around a cross-process decision made
 * outside the bookkeeping file: a lookup that must not race a birth, an
 * exec transition or an exit teardown takes the lock, so it observes the
 * state either before the change began or after it completed, never the
 * middle of it. Callers must not hold the lock already. */
void inproc_lock(void);
void inproc_unlock(void);


void inproc_process_deferred_wakeups(struct libos_process* proc);

/* Performs `thread`'s clear_child_tid release for `cleanup_thread`, deciding
 * under `g_inproc_lock`: the owning process is resident in every reachable
 * form, so the release is written at once with the owner-explicit futex
 * wake; it is dropped when the process has exited. Returns true when the
 * reference was consumed, false when the caller must perform the stock
 * release itself. */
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
/* The span carved from the tiled layout immediately above the window
 * that holds the physical-seal tracking bitset (one bit per window
 * page, allocated by the frame layer at this address). */
void* inproc_psealed_storage_base(void);
size_t inproc_psealed_storage_size(void);
void* inproc_res_storage_base(void);
size_t inproc_res_storage_size(void);
void* inproc_key_storage_base(void);
size_t inproc_key_storage_size(void);
void* inproc_internal_base(void);
void* inproc_internal_end(void);
void* inproc_shared_base(void);
void* inproc_shared_end(void);
size_t inproc_region_size(void);

