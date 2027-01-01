/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * This file contains operands to handle streams with URIs that start with "pipe:" or "pipe.srv:".
 */

#include <asm/errno.h>
#include <asm/fcntl.h>
#include <asm/poll.h>
#include <linux/poll.h>
#include <linux/types.h>
#include <linux/un.h>

#include "api.h"
#include "cpu.h"
#include "crypto.h"
#include "enclave_ocalls.h"
#include "linux_utils.h"
#include "pal.h"
#include "pal_error.h"
#include "pal_flags_conv.h"
#include "pal_internal.h"
#include "pal_linux.h"
#include "pal_linux_error.h"

DEFINE_LIST(handshake_helper_thread);
struct handshake_helper_thread {
    int clear_on_thread_exit;    /* 1 on init; set to 0 when the thread really exited */
    PAL_HANDLE thread_hdl;       /* thread PAL handle to free when clear_on_worker_exit == 0 */
    LIST_TYPE(handshake_helper_thread) list;
};

static spinlock_t g_handshake_helper_thread_list_lock = INIT_SPINLOCK_UNLOCKED;
DEFINE_LISTP(handshake_helper_thread);
static LISTP_TYPE(handshake_helper_thread) g_handshake_helper_thread_list = LISTP_INIT;

static int pipe_session_key(const char* name, size_t name_size, PAL_SESSION_KEY* session_key) {
    return lib_HKDF_SHA256((uint8_t*)&g_master_key, sizeof(g_master_key), /*salt=*/NULL,
                           /*salt_size=*/0, (const uint8_t*)name, name_size,
                           (uint8_t*)session_key, sizeof(*session_key));
}

/*!
 * \brief Release a pipe handle's resources (SSL context, host fd, memory).
 *
 * Called exactly once per handle, by `pipe_drop_handshake_ref()` when the last
 * handshake reference goes away.
 */
static void pipe_finalize_handle(PAL_HANDLE handle) {
    if (handle->pipe.ssl_ctx) {
        _PalStreamSecureFree((LIB_SSL_CONTEXT*)handle->pipe.ssl_ctx);
    }

    int ret = ocall_close(handle->pipe.fd);
    if (ret < 0) {
        log_error("closing pipe host fd %d failed: %s", handle->pipe.fd, unix_strerror(ret));
        /* We cannot do anything about it anyway... */
    }

    free(handle);
}

/*!
 * \brief Drop one handshake reference to a pipe handle.
 *
 * A pipe handle with a handshake helper thread is referenced twice: by its
 * owner and by the helper. The helper drops its reference after storing the
 * handshake outcome (its last access to the handle); the owner drops its
 * reference when it tears the handle down. Whoever drops the last reference
 * finalizes the handle. A teardown that cannot wait for the helper (the
 * handshake backstop expired in `pipe_handshake_wait()`) therefore never frees
 * the handle under a helper still inside its attempt: it drops the owner's
 * reference and leaves the handle to the helper, which finalizes it when its
 * attempt returns. If the helper never returns, the handle (its memory and
 * host fd) is leaked rather than freed under the helper; that is the bounded
 * cost of the backstop, paid only on the backstop path itself.
 */
static void pipe_drop_handshake_ref(PAL_HANDLE handle) {
    if (__atomic_sub_fetch(&handle->pipe.handshake_refs, 1, __ATOMIC_ACQ_REL) == 0)
        pipe_finalize_handle(handle);
}

static noreturn int thread_handshake_func(void* param) {
    PAL_HANDLE handle = (PAL_HANDLE)param;

    assert(handle);
    assert(handle->hdr.type == PAL_TYPE_PIPE || handle->hdr.type == PAL_TYPE_PIPECLI);
    assert(!handle->pipe.ssl_ctx);
    assert(!handle->pipe.handshake_done);

    /* garbage collect finished helper threads, to prevent leakage of PAL handles */
    spinlock_lock(&g_handshake_helper_thread_list_lock);
    struct handshake_helper_thread* thread_to_gc;
    struct handshake_helper_thread* tmp;
    LISTP_FOR_EACH_ENTRY_SAFE(thread_to_gc, tmp, &g_handshake_helper_thread_list, list) {
        if (__atomic_load_n(&thread_to_gc->clear_on_thread_exit, __ATOMIC_ACQUIRE) == 0) {
            LISTP_DEL(thread_to_gc, &g_handshake_helper_thread_list, list);
            _PalObjectDestroy(thread_to_gc->thread_hdl);
            free(thread_to_gc);
        }
    }
    spinlock_unlock(&g_handshake_helper_thread_list_lock);

    bool failed = false;

    int ret = _PalStreamSecureInit(handle, handle->pipe.is_server, &handle->pipe.session_key,
                                   (LIB_SSL_CONTEXT**)&handle->pipe.ssl_ctx, NULL, 0);
    if (ret < 0) {
        /* The handshake failed or the other end closed the pipe. Do not exit the process and
         * do not leave the waiters on this handle spinning forever: mark the handshake as
         * failed below (after the garbage-collection registration, as this thread's last
         * accesses to the handle, together with the reference drop) so that every wait site
         * returns an error instead. */
        log_error("Failed to initialize secure pipe: %s", pal_strerror(ret));
        failed = true;
    }

    if (!failed && handle->pipe.nonblocking) {
        ret = ocall_fsetnonblock(handle->pipe.fd, /*nonblocking=*/1);
        if (ret < 0) {
            log_error("Failed to set handle as non-blocking: %s", unix_strerror(ret));
            failed = true;
        }
    }

    struct handshake_helper_thread* thread = malloc(sizeof(*thread));
    if (!thread) {
        log_error("Failed to allocate helper handshake thread list item");
        /* Cannot register this thread for garbage collection; still mark the handshake as
         * failed so that waiters on this handle return an error instead of spinning, and
         * drop this thread's handshake reference (the last access to the handle from this
         * thread) so the handle is finalized by whoever drops the last reference. */
        __atomic_store_n(&handle->pipe.handshake_failed, true, __ATOMIC_RELEASE);
        pipe_drop_handshake_ref(handle);
        _PalThreadExit(/*clear_child_tid=*/NULL);
        /* UNREACHABLE */
    }

    /* parent thread associates this child thread with the pipe handle during `pipe_connect()`
     * or in `pipe_waitforclient()` (for accepted ends) */
    while (!__atomic_load_n(&handle->pipe.handshake_helper_thread_hdl, __ATOMIC_ACQUIRE))
        CPU_RELAX();

    thread->thread_hdl = handle->pipe.handshake_helper_thread_hdl;
    assert(thread->thread_hdl->hdr.type == PAL_TYPE_THREAD);

    INIT_LIST_HEAD(thread, list);
    thread->clear_on_thread_exit = 1;

    spinlock_lock(&g_handshake_helper_thread_list_lock);
    LISTP_ADD_TAIL(thread, &g_handshake_helper_thread_list, list);
    spinlock_unlock(&g_handshake_helper_thread_list_lock);

    /* Storing the outcome is this thread's last access to the handle's handshake
     * state: once the outcome is visible, other threads may proceed to tear the
     * handle down. Drop the helper's handshake reference after the store; if the
     * owner already dropped its own reference (a teardown that hit the backstop),
     * this drop is the last one and finalizes the handle here. The handle is not
     * touched after the drop. */
    if (failed) {
        __atomic_store_n(&handle->pipe.handshake_failed, true, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&handle->pipe.handshake_done, true, __ATOMIC_RELEASE);
    }
    pipe_drop_handshake_ref(handle);
    _PalThreadExit(/*clear_child_tid=*/&thread->clear_on_thread_exit);
    /* UNREACHABLE */
}

/*!
 * \brief Start the handshake helper thread for one end of a pipe.
 *
 * \param handle  PAL handle of type `pipe` or `pipecli` whose handshake flags are cleared.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * The helper thread (`thread_handshake_func`) runs this end's half of the secure-session
 * handshake, stores the outcome in the handle's handshake flags, and drops its
 * handshake reference as its last access to the handle. This function registers the
 * helper's thread handle in the handle, which is
 * what the helper waits for before its garbage-collection bookkeeping.
 */
static int pipe_start_handshake(PAL_HANDLE handle) {
    PAL_HANDLE thread_hdl;

    /* The helper holds one handshake reference from here until it has stored its
     * outcome (see `pipe_drop_handshake_ref()`); take it before the thread exists,
     * so the handle cannot be finalized before the helper starts. */
    __atomic_store_n(&handle->pipe.handshake_refs, 2, __ATOMIC_RELEASE);

    int ret = _PalThreadCreate(&thread_hdl, thread_handshake_func, /*param=*/handle);
    if (ret < 0) {
        /* No helper thread exists; the owner's reference is the only one again. */
        __atomic_store_n(&handle->pipe.handshake_refs, 1, __ATOMIC_RELEASE);
        return PAL_ERROR_DENIED;
    }

    /* inform helper thread about its PAL thread handle `thread_hdl`; see
     * `thread_handshake_func()` */
    __atomic_store_n(&handle->pipe.handshake_helper_thread_hdl, thread_hdl, __ATOMIC_RELEASE);
    return 0;
}

/*!
 * \brief Sweep a listening pipe's pending list: queue resolved connections, destroy failed ones.
 *
 * \param srv  PAL handle of type `pipesrv`.
 *
 * Connections accepted by `pipe_waitforclient()` whose handshake half is still in flight sit
 * on the listener's pending list. This sweep is the only place they leave it: a connection
 * whose half completed moves to the ready queue (in arrival order), a connection whose half
 * failed is destroyed. A connection still handshaking stays pending. The lists are
 * manipulated under the listener's spinlock; destructions (which may wait, bounded by the
 * handshake backstop) happen outside it.
 */
static void pipe_srv_sweep(PAL_HANDLE srv) {
    /* Detach the pending list; entries still handshaking are re-parked below. */
    spinlock_lock(&srv->pipe.lock);
    struct pipe_accepted_entry* pending = srv->pipe.srv_pending_head;
    srv->pipe.srv_pending_head = NULL;
    srv->pipe.srv_pending_tail = NULL;
    spinlock_unlock(&srv->pipe.lock);

    while (pending) {
        struct pipe_accepted_entry* entry = pending;
        pending = entry->next;
        entry->next = NULL;
        PAL_HANDLE clnt = (PAL_HANDLE)entry->client_handle;

        if (__atomic_load_n(&clnt->pipe.handshake_failed, __ATOMIC_ACQUIRE)) {
            /* Record the failure for a claiming call before destroying the
             * connection (see `srv_claim_failure` in the handle definition):
             * if no claimer was waiting on this connection, its failure must
             * still reach one, or a rendezvous claimer arriving afterwards
             * would park on this listener forever, waiting for a connection
             * that already came and failed. */
            spinlock_lock(&srv->pipe.lock);
            if (!srv->pipe.srv_claim_failure)
                srv->pipe.srv_claim_failure = PAL_ERROR_CONNFAILED;
            spinlock_unlock(&srv->pipe.lock);
            _PalObjectDestroy(clnt);
            free(entry);
            continue;
        }

        spinlock_lock(&srv->pipe.lock);
        if (__atomic_load_n(&clnt->pipe.handshake_done, __ATOMIC_ACQUIRE)) {
            if (srv->pipe.srv_accepted_tail) {
                srv->pipe.srv_accepted_tail->next = entry;
            } else {
                srv->pipe.srv_accepted_head = entry;
            }
            srv->pipe.srv_accepted_tail = entry;
        } else {
            if (srv->pipe.srv_pending_tail) {
                srv->pipe.srv_pending_tail->next = entry;
            } else {
                srv->pipe.srv_pending_head = entry;
            }
            srv->pipe.srv_pending_tail = entry;
        }
        spinlock_unlock(&srv->pipe.lock);
    }
}

/*!
 * \brief Park a freshly accepted connection on a listening pipe's pending list.
 *
 * \param srv    PAL handle of type `pipesrv`.
 * \param entry  Entry wrapping the accepted `pipecli` handle, whose handshake half
 *               has been started (see `pipe_start_handshake()`).
 */
static void pipe_srv_park(PAL_HANDLE srv, struct pipe_accepted_entry* entry) {
    entry->next = NULL;
    spinlock_lock(&srv->pipe.lock);
    if (srv->pipe.srv_pending_tail) {
        srv->pipe.srv_pending_tail->next = entry;
    } else {
        srv->pipe.srv_pending_head = entry;
    }
    srv->pipe.srv_pending_tail = entry;
    spinlock_unlock(&srv->pipe.lock);
}

/*!
 * \brief Accept the host connections currently pending on a listening pipe.
 *
 * \param srv  PAL handle of type `pipesrv`.
 *
 * \returns The number of connections accepted (>= 0), or a negative PAL error
 *          on a fatal accept error (also recorded in the listener's
 *          `srv_accept_error`).
 *
 * Each accepted connection gets its `pipecli` handle, has its handshake half
 * started (`pipe_start_handshake()`) and is parked on the listener's pending
 * list; from there `pipe_srv_sweep()` moves it to the ready queue once its
 * half completes. This is the whole of the listener's accept-side work, and it
 * runs on whatever LibOS thread called in: an accepting application's thread
 * (from `pipe_waitforclient()`), or the LibOS accept-driver thread (through
 * the `PAL_OPTION_DRIVE_ONLY` call mode). It never blocks: the host fd is
 * re-asserted nonblocking first (`pipe_attrsetbyhdl()` may have flipped it),
 * and the accept loop ends at the first would-block.
 */
static int pipe_srv_drain(PAL_HANDLE srv) {
    int ret = ocall_fsetnonblock(srv->pipe.fd, /*nonblocking=*/1);
    if (ret < 0)
        return unix_to_pal_error(ret);

    int accepted = 0;
    while (true) {
        int fd = ocall_accept(srv->pipe.fd, /*addr=*/NULL, /*addrlen=*/NULL,
                              /*local_addr=*/NULL, /*local_addrlen=*/NULL,
                              SOCK_CLOEXEC);
        if (fd < 0) {
            if (fd == -EAGAIN || fd == -EWOULDBLOCK || fd == -EINTR)
                break;
            if (fd == -ECONNABORTED)
                continue;
            /* Any other accept error is fatal for this listener (e.g. it was
             * shut down via `pipe_delete()`): record it so that claiming
             * callers report it instead of waiting for connections that can
             * never arrive, and return it. */
            int err = unix_to_pal_error(fd);
            __atomic_store_n(&srv->pipe.srv_accept_error, err, __ATOMIC_RELEASE);
            return accepted > 0 ? accepted : err;
        }

        PAL_HANDLE clnt = calloc(1, HANDLE_SIZE(pipe));
        if (!clnt) {
            log_error("failed to allocate the accepted pipe handle");
            ocall_close(fd);
            continue;
        }

        init_handle_hdr(clnt, PAL_TYPE_PIPECLI);
        clnt->flags |= PAL_HANDLE_FD_READABLE | PAL_HANDLE_FD_WRITABLE;
        clnt->pipe.fd          = fd;
        clnt->pipe.nonblocking = srv->pipe.nonblocking;

        /* create the SSL pre-shared key for this end of the pipe */
        spinlock_init(&clnt->pipe.lock);
        clnt->pipe.handshake_helper_thread_hdl = NULL;
        clnt->pipe.ssl_ctx        = NULL;
        clnt->pipe.is_server      = false;
        clnt->pipe.handshake_done = false;
        clnt->pipe.handshake_failed = false;
        clnt->pipe.handshake_refs = 1;
        COPY_ARRAY(clnt->pipe.session_key, srv->pipe.session_key);

        struct pipe_accepted_entry* new_entry = malloc(sizeof(*new_entry));
        if (!new_entry) {
            log_error("failed to allocate the accepted pipe queue entry");
            ocall_close(clnt->pipe.fd);
            free(clnt);
            continue;
        }

        if (pipe_start_handshake(clnt) < 0) {
            /* No helper thread could be started for this connection (e.g. the
             * enclave's thread slots are exhausted), so its handshake can
             * never run. Do not tear the connection down invisibly here: park
             * it as already failed, so its failure reaches a claiming caller
             * through the same channel as a failed handshake (the sweep
             * destroys it and records it for the claim; see
             * `pipe_srv_sweep()`). Tearing it down here would strand a
             * rendezvous claimer (the LibOS pollable-event and pipe setups
             * wait for exactly one connection on their listener) with nothing
             * left to wait for. The handle carries no helper reference
             * (`pipe_start_handshake()` restored the count), so destroying it
             * finalizes it at once. */
            __atomic_store_n(&clnt->pipe.handshake_failed, true, __ATOMIC_RELEASE);
            new_entry->client_handle = clnt;
            pipe_srv_park(srv, new_entry);
            accepted++;
            continue;
        }

        new_entry->client_handle = clnt;
        pipe_srv_park(srv, new_entry);
        accepted++;
    }
    return accepted;
}

/*!
 * \brief Create a listening abstract UNIX socket as preparation for connecting two ends of a pipe.
 *
 * \param[out] handle   PAL handle of type `pipesrv` with abstract UNIX socket opened for listening.
 * \param      name     String uniquely identifying the pipe.
 * \param      options  May contain PAL_OPTION_NONBLOCK.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * An abstract UNIX socket with name "/gramine/<pipename>" is opened for listening. A corresponding
 * PAL handle with type `pipesrv` is created. This PAL handle typically serves only as an
 * intermediate step to connect two ends of the pipe (`pipecli` and `pipe`). As soon as the other
 * end of the pipe connects to this listening socket, a new accepted socket and the corresponding
 * PAL handle are created, and this `pipesrv` handle can be closed.
 */
static int pipe_listen(PAL_HANDLE* out_handle, const char* name, pal_stream_options_t options) {
    int ret;

    struct sockaddr_un addr;
    ret = get_gramine_unix_socket_addr(name, &addr);
    if (ret < 0)
        return PAL_ERROR_DENIED;

    size_t addrlen = sizeof(struct sockaddr_un);
    int nonblock = options & PAL_OPTION_NONBLOCK ? SOCK_NONBLOCK : 0;

    ret = ocall_listen(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | nonblock, 0, /*ipv6_v6only=*/0,
                       (struct sockaddr*)&addr, &addrlen);
    if (ret < 0)
        return unix_to_pal_error(ret);

    PAL_HANDLE hdl = calloc(1, HANDLE_SIZE(pipe));
    if (!hdl) {
        ocall_close(ret);
        return PAL_ERROR_NOMEM;
    }

    init_handle_hdr(hdl, PAL_TYPE_PIPESRV);
    hdl->flags |= PAL_HANDLE_FD_READABLE; /* cannot write to a listening socket */
    hdl->pipe.fd          = ret;
    hdl->pipe.nonblocking = !!(options & PAL_OPTION_NONBLOCK);

    /* pipesrv handle is only intermediate so it doesn't need SSL context or session key */
    spinlock_init(&hdl->pipe.lock);
    hdl->pipe.ssl_ctx        = NULL;
    hdl->pipe.is_server      = false;
    hdl->pipe.handshake_done = true; /* pipesrv doesn't do any handshake so consider it done */
    hdl->pipe.handshake_refs = 1;    /* no helper thread; the owner holds the only reference */

    ret = pipe_session_key(name, strlen(name) + 1, &hdl->pipe.session_key);
    if (ret < 0) {
        ocall_close(hdl->pipe.fd);
        free(hdl);
        return PAL_ERROR_DENIED;
    }

    /* The host fd is kept nonblocking from here on (the accept paths re-assert
     * it, because `pipe_attrsetbyhdl()` may flip it): no PAL accept path ever
     * blocks in the host accept itself, waiting is done explicitly in
     * `pipe_waitforclient()`. The handle's `nonblocking` flag is a separate,
     * LibOS-facing attribute (also flipped by `pipe_attrsetbyhdl()`) and keeps
     * its own meaning for the accept paths' would-block behavior. No
     * background accept thread is started: the accept work is driven by
     * `pipe_waitforclient()` calls, on LibOS threads (see there). */
    ret = ocall_fsetnonblock(hdl->pipe.fd, /*nonblocking=*/1);
    if (ret < 0) {
        ocall_close(hdl->pipe.fd);
        free(hdl);
        return unix_to_pal_error(ret);
    }

    hdl->pipe.srv_accept_error  = 0;
    hdl->pipe.srv_claim_failure = 0;
    hdl->pipe.srv_pending_head  = NULL;
    hdl->pipe.srv_pending_tail  = NULL;
    hdl->pipe.srv_accepted_head = NULL;
    hdl->pipe.srv_accepted_tail = NULL;

    *out_handle = hdl;
    return 0;
}

/*!
 * \brief Accept the other end of the pipe and create PAL handle for our end of the pipe.
 *
 * \param      handle   PAL handle of type `pipesrv` with abstract UNIX socket opened for listening.
 * \param[out] client   PAL handle of type `pipecli` connected to the other end of the pipe (`pipe`).
 * \param      options  flags to set on \p client handle.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * Caller creates a `pipesrv` PAL handle with the underlying abstract UNIX socket opened for
 * listening, and then calls this function to wait for the other end of the pipe to connect.
 * When the connection request arrives, a new `pipecli` PAL handle is created with the
 * corresponding underlying socket and is returned in `client`. This `pipecli` PAL handle denotes
 * our end of the pipe. Typically, `pipesrv` handle is not needed after this and can be closed.
 */
static int pipe_waitforclient(PAL_HANDLE handle, PAL_HANDLE* out_client,
                              pal_stream_options_t options) {
    if (handle->hdr.type != PAL_TYPE_PIPESRV)
        return PAL_ERROR_NOTSERVER;

    assert(WITHIN_MASK(options, PAL_OPTION_NONBLOCK | PAL_OPTION_DRIVE_ONLY));
    bool nonblocking = options & PAL_OPTION_NONBLOCK;

    /* The accept work (host accept plus the accepted end's half of the
     * secure-session handshake) is driven by this function, on the caller's
     * thread; the PAL starts no thread for it. A connection is handed out only
     * once it is accept-ready: its half of the handshake completed
     * successfully, so the returned `pipecli` handle is fully usable. A
     * connection whose accept errored or whose half handshake failed is never
     * handed out, and its connecting end observes a plain connect failure,
     * exactly as if the port/path were not listened on at all; a claiming call
     * that waited on such a connection (or that arrives after it failed)
     * receives the failure as its return value instead of waiting on for a
     * different connection. A half handshake that never completes leaves the
     * connecting end to hit the handshake backstop and fail the same way. The
     * host-level accept alone never makes a connecting end succeed: it only
     * moves the connection to this listener's pending list.
     *
     * Accept-readiness must also be produced for connections nobody has called
     * an accept for yet (a blocking connect returns only once its connection
     * is accept-ready, and a poll-driven acceptor claims only after its
     * readiness wait fired, which requires the connection to have been
     * accepted and its half completed first). That production is the LibOS
     * accept-driver thread's job: it calls this function with
     * `PAL_OPTION_DRIVE_ONLY` on every listener the LibOS registered with it,
     * which performs the accept work (see `pipe_srv_drain()`) without claiming
     * anything.
     *
     * Whether a claiming call may wait follows the *listener's* nonblocking
     * flag, not this call's option (the option only sets the accepted handle's
     * flag, applied below): a nonblocking listener reports `PAL_ERROR_TRYAGAIN`
     * when nothing is ready, a blocking listener waits for the next ready
     * connection even if this call passes `PAL_OPTION_NONBLOCK` (the LibOS
     * pollable-event setup relies on exactly that). */
    bool may_wait = !handle->pipe.nonblocking;

    if (options & PAL_OPTION_DRIVE_ONLY) {
        /* Drive-only call (the LibOS accept-driver thread): sweep resolved
         * connections to the ready queue, surface a recorded fatal accept
         * error, accept the host connections currently pending. Never claims,
         * never waits. */
        pipe_srv_sweep(handle);
        int accept_error = __atomic_load_n(&handle->pipe.srv_accept_error,
                                           __ATOMIC_ACQUIRE);
        if (accept_error)
            return accept_error;
        int drained = pipe_srv_drain(handle);
        if (drained < 0)
            return drained;
        return drained > 0 ? 0 : PAL_ERROR_TRYAGAIN;
    }

    while (true) {
        pipe_srv_sweep(handle);

        spinlock_lock(&handle->pipe.lock);
        struct pipe_accepted_entry* entry = handle->pipe.srv_accepted_head;
        if (entry) {
            handle->pipe.srv_accepted_head = entry->next;
            if (!handle->pipe.srv_accepted_head)
                handle->pipe.srv_accepted_tail = NULL;
            /* A connection is being handed out; any failure recorded for an
             * earlier one is history and must not surface at a later claim. */
            handle->pipe.srv_claim_failure = 0;
        }
        spinlock_unlock(&handle->pipe.lock);

        if (entry) {
            PAL_HANDLE clnt = (PAL_HANDLE)entry->client_handle;
            free(entry);

            /* Apply this accept call's nonblocking option to the accepted handle
             * (it was created with the listener's own flag): adjust the host fd
             * and the handle flag if they differ. */
            if (clnt->pipe.nonblocking != nonblocking) {
                int ret = ocall_fsetnonblock(clnt->pipe.fd, nonblocking);
                if (ret < 0) {
                    _PalObjectDestroy(clnt);
                    return unix_to_pal_error(ret);
                }
                clnt->pipe.nonblocking = nonblocking;
            }

            *out_client = clnt;
            return 0;
        }

        int accept_error = __atomic_load_n(&handle->pipe.srv_accept_error,
                                           __ATOMIC_ACQUIRE);
        if (accept_error)
            return accept_error;

        /* Connections still handshaking: a caller that may wait waits for the
         * oldest one to resolve (the yielding `pipe_handshake_wait()`), and
         * this call's outcome is that connection's outcome:
         * - resolved: loop; the sweep at the top moves it to the ready queue
         *   and claims it.
         * - failed: return the failure (below). This call waited on that
         *   specific connection; silently waiting for a different one instead
         *   would strand rendezvous callers (the LibOS pollable-event and
         *   pipe setups, whose listener only ever receives the one
         *   connection they made themselves), and it matches the pristine
         *   behavior of this call, whose in-line handshake failure was its
         *   return value.
         * - neither (the wait's bound elapsed with the handshake still in
         *   flight): the connection is slow, not dead. Do not destroy it and
         *   do not give up on it: destroying it would strand both ends (the
         *   connecting end believes it is connected and will never connect
         *   again, and this caller would wait for a second connection that
         *   can never arrive). Loop and wait on it again; its helper always
         *   reports an outcome (done or failed), which ends the wait one way
         *   or the other. The backstop bounds the waits that must fail (a
         *   blocking connect, a teardown), not a claim on a live handshake.
         * A caller that may not wait skips this and only tries to accept
         * more work below. */
        spinlock_lock(&handle->pipe.lock);
        struct pipe_accepted_entry* oldest = handle->pipe.srv_pending_head;
        PAL_HANDLE oldest_clnt = oldest ? (PAL_HANDLE)oldest->client_handle : NULL;
        if (oldest_clnt) {
            /* Hold a handshake reference across the wait below: another caller
             * may sweep this entry off the list and destroy the connection
             * while this thread waits on its outcome, and the reference keeps
             * the handle alive until the wait is over (the handle is finalized
             * by whoever drops the last reference, see
             * `pipe_drop_handshake_ref()`). */
            __atomic_add_fetch(&oldest_clnt->pipe.handshake_refs, 1, __ATOMIC_ACQ_REL);
        }
        spinlock_unlock(&handle->pipe.lock);
        if (oldest_clnt && may_wait) {
            bool resolved = pipe_handshake_wait(oldest_clnt);
            bool failed = __atomic_load_n(&oldest_clnt->pipe.handshake_failed,
                                          __ATOMIC_ACQUIRE);
            pipe_drop_handshake_ref(oldest_clnt);
            if (resolved) {
                /* Claim it at the top of the loop. */
                continue;
            }
            if (!failed) {
                /* The wait's bound elapsed with the handshake still in
                 * flight: wait on it again, per the comment above. */
                continue;
            }
            /* The connection this call waited on failed: consume any failure
             * a sweep recorded for it in the meantime (this return is its
             * report) and return the failure. The entry itself is left for
             * the sweep (or the listener's destroy) to clean up. */
            spinlock_lock(&handle->pipe.lock);
            handle->pipe.srv_claim_failure = 0;
            spinlock_unlock(&handle->pipe.lock);
            return PAL_ERROR_CONNFAILED;
        }

        /* Accept the host connections currently pending on this listener
         * (starting each one's handshake half) and loop; the sweep at the top
         * claims the ones that resolved in the meantime. */
        int drained = pipe_srv_drain(handle);
        if (drained < 0)
            return drained;
        if (drained > 0)
            continue;

        if (!may_wait)
            return PAL_ERROR_TRYAGAIN;

        /* A connection that arrived and failed before this call could wait
         * on it has already been destroyed by a sweep, which recorded the
         * failure on the listener: report it instead of parking, or a
         * rendezvous claimer would wait here forever for a connection that
         * already came and failed. */
        spinlock_lock(&handle->pipe.lock);
        int claim_failure = handle->pipe.srv_claim_failure;
        handle->pipe.srv_claim_failure = 0;
        spinlock_unlock(&handle->pipe.lock);
        if (claim_failure)
            return claim_failure;

        /* Nothing is ready and nothing is in flight (a caller that may wait
         * and has a connection in flight waits on it above, and never gets
         * here): sleep until the host listener reports a connection, in
         * bounded slices, re-checking the pending and ready lists between
         * slices, because another thread (the LibOS accept-driver thread) may
         * have accepted the connection into the pending list meanwhile, in
         * which case the host fd no longer reports it. Each slice blocks in
         * the host poll; this is not a spin. */
        struct pollfd pfd = { .fd = handle->pipe.fd, .events = POLLIN };
        uint64_t slice_us = 10000;
        (void)ocall_poll(&pfd, /*nfds=*/1, &slice_us);
    }
}

/*!
 * \brief Connect to the other end of the pipe and create PAL handle for our end of the pipe.
 *
 * \param[out] handle   PAL handle of type `pipe` with abstract UNIX socket connected to another end.
 * \param      name     String uniquely identifying the pipe.
 * \param      options  May contain PAL_OPTION_NONBLOCK.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * This function connects to the other end of the pipe, represented as an abstract UNIX socket
 * "/gramine/<pipename>" opened for listening. When the connection succeeds, a new `pipe` PAL
 * handle is created with the corresponding underlying socket and is returned in `handle`.
 * The other end of the pipe is typically of type `pipecli`.
 */
static int pipe_connect(PAL_HANDLE* out_handle, const char* name, pal_stream_options_t options) {
    int ret;

    struct sockaddr_un addr;
    ret = get_gramine_unix_socket_addr(name, &addr);
    if (ret < 0)
        return PAL_ERROR_DENIED;

    assert(WITHIN_MASK(options, PAL_OPTION_NONBLOCK));
    unsigned int addrlen = sizeof(struct sockaddr_un);
    bool nonblocking = options & PAL_OPTION_NONBLOCK;
    /* We do not take `nonblocking` into account here - it will be set by `thread_handshake_func`
     * later if needed. */
    ret = ocall_connect(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, /*ipv6_v6only=*/0,
                        (const struct sockaddr*)&addr, addrlen, NULL, NULL);
    if (ret < 0)
        return unix_to_pal_error(ret);

    PAL_HANDLE hdl = calloc(1, HANDLE_SIZE(pipe));
    if (!hdl) {
        ocall_close(ret);
        return PAL_ERROR_NOMEM;
    }

    init_handle_hdr(hdl, PAL_TYPE_PIPE);
    hdl->flags |= PAL_HANDLE_FD_READABLE | PAL_HANDLE_FD_WRITABLE;
    hdl->pipe.fd            = ret;
    hdl->pipe.nonblocking   = nonblocking;

    /* create the SSL pre-shared key for this end of the pipe and initialize SSL context */
    ret = pipe_session_key(name, strlen(name) + 1, &hdl->pipe.session_key);
    if (ret < 0) {
        ocall_close(hdl->pipe.fd);
        free(hdl);
        return PAL_ERROR_DENIED;
    }

    spinlock_init(&hdl->pipe.lock);
    hdl->pipe.handshake_helper_thread_hdl = NULL;
    hdl->pipe.ssl_ctx        = NULL;
    hdl->pipe.is_server      = true;
    hdl->pipe.handshake_done = false;
    hdl->pipe.handshake_failed = false;
    hdl->pipe.handshake_refs = 1;

    /* Start the helper thread that initializes the SSL context (by performing the
     * SSL handshake); a separate thread is needed because the underlying handshake
     * implementation is blocking and assumes that client and server are two parallel
     * entities (e.g., two threads). */
    ret = pipe_start_handshake(hdl);
    if (ret < 0) {
        ocall_close(hdl->pipe.fd);
        free(hdl);
        return ret;
    }

    if (!nonblocking) {
        /* A blocking connect must report the outcome of the connection attempt
         * itself, not defer it to the first read or write: connecting to a
         * port/path that is not accept-ready (nobody accepted, the accept errored,
         * or the accept side's half of the handshake has not completed) is a
         * connect failure, exactly like connecting to a port/path that is not
         * listened on at all. So wait (yielding, see `pipe_handshake_wait()`) for
         * the handshake to resolve before returning; on failure, or if the
         * backstop bound is hit, tear the handle down and fail the connect with
         * the same error the host connect to a nonexistent path produces
         * (`PAL_ERROR_CONNFAILED`).
         *
         * Waiting here cannot deadlock against the accept side: the accept work
         * is driven by `pipe_waitforclient()` on its caller's thread, and every
         * LibOS call sequence that connects to a listener it owns has a LibOS
         * thread driving that accept (an accepting application thread, the IPC
         * worker thread, or the sequence's own accept call). The one shape that
         * would self-deadlock - connect first, accept afterwards, on the same
         * thread - is defused in the LibOS itself: its `create_pipes()` and
         * `socketpair()` helpers perform the connect as a nonblocking,
         * in-progress attempt, drive the accept, and only then wait for the
         * connect outcome. A blocking connect to a listener whose owner never
         * accepts is driven by nobody and fails at the backstop, which is
         * exactly the not-accept-ready case this wait exists to report.
         *
         * The teardown mirrors `pipe_destroy()`: drop this thread's handshake
         * reference and report the failure. If the wait returned because the
         * handshake failed, the helper is done with the handle and the drop
         * finalizes it; if the backstop fired, the helper may still be inside
         * its attempt, and the drop leaves the handle to the helper, which
         * finalizes it when its attempt returns (see `pipe_drop_handshake_ref()`).
         * The handle, its SSL context and its host fd are never released under
         * an in-flight handshake. */
        if (!pipe_handshake_wait(hdl)) {
            pipe_drop_handshake_ref(hdl);
            return PAL_ERROR_CONNFAILED;
        }
    }
    /* A nonblocking connect returns with the attempt in flight. Blocking and
     * nonblocking connects share one failure semantics; asynchrony only decides
     * when the failure is delivered: a failed (or backstopped) attempt surfaces
     * as this handle's error event in `_PalStreamsWaitEvents()` (`PAL_WAIT_ERROR`),
     * which the LibOS presents as the poll/epoll error event and completes its
     * connection-state bookkeeping on. The LibOS side of this contract (the unix
     * connect op reporting the attempt as in progress, so the socket stays in its
     * connecting state, gated from reads, writes and shutdown, until the
     * completion check runs) is in `libos/src/net/unix.c`. */

    *out_handle = hdl;
    return 0;
}

/*!
 * \brief Create PAL handle of type `pipesrv` or `pipe` depending on `type`.
 *
 * \param[out] handle   Created PAL handle of type `pipesrv` or `pipe`.
 * \param      type     Can be URI_TYPE_PIPE or URI_TYPE_PIPE_SRV.
 * \param      uri      Content is either NUL (for anonymous pipe) or a string with pipe name.
 * \param      access   Not used.
 * \param      share    Not used.
 * \param      create   Not used.
 * \param      options  May contain PAL_OPTION_NONBLOCK.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * Depending on the combination of `type` and `uri`, the following PAL handles are created:
 *
 * - `type` is URI_TYPE_PIPE_SRV: create `pipesrv` handle (intermediate listening socket) with
 *                                the name created by `get_gramine_unix_socket_addr`. Caller is
 *                                expected to call pipe_waitforclient() afterwards.
 *
 * - `type` is URI_TYPE_PIPE: create `pipe` handle (connecting socket) with the name created by
 *                            `get_gramine_unix_socket_addr`.
 */
static int pipe_open(PAL_HANDLE* handle, const char* type, const char* uri, enum pal_access access,
                     pal_share_flags_t share, enum pal_create_mode create,
                     pal_stream_options_t options) {
    __UNUSED(access);
    __UNUSED(create);
    assert(create == PAL_CREATE_IGNORED);

    if (!WITHIN_MASK(share, PAL_SHARE_MASK) || !WITHIN_MASK(options, PAL_OPTION_MASK))
        return PAL_ERROR_INVAL;

    if (!strcmp(type, URI_TYPE_PIPE_SRV))
        return pipe_listen(handle, uri, options);

    if (!strcmp(type, URI_TYPE_PIPE))
        return pipe_connect(handle, uri, options);

    return PAL_ERROR_INVAL;
}

/* The handshake runs on a dedicated helper thread (see `thread_handshake_func`), which stores
 * exactly one of `handshake_done`/`handshake_failed` when its attempt returns. The wait yields
 * the thread on every iteration (`_PalThreadYieldExecution`, pal_threading.c, via
 * `ocall_sched_yield`): a pure spin here would burn the enclave's bounded thread pool and
 * starve the very threads (the helper, the accepting thread) that make the handshake resolve.
 * An attempt can also never return at all (the helper never enters or never finishes its
 * handshake); the wait is therefore also bounded, and a timeout is treated exactly like a
 * failure, so that callers get an error instead of waiting forever. The bound is a backstop:
 * with both ends of a pipe driving their handshakes from helper threads and the wait yielding,
 * a local handshake resolves in milliseconds and the timeout does not fire. */
bool pipe_handshake_wait(PAL_HANDLE handle) {
    uint64_t now_us = 0;
    bool have_deadline = _PalSystemTimeQuery(&now_us) == 0;
    uint64_t deadline_us = now_us + PIPE_HANDSHAKE_WAIT_TIMEOUT_US;
    uint64_t iterations = 0;

    while (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&handle->pipe.handshake_failed, __ATOMIC_ACQUIRE))
            return false;
        _PalThreadYieldExecution();
        /* Checking the time is not free, so check the deadline only once in a while; the
         * cadence only affects how far past the deadline the wait can run. If the time
         * cannot be queried at all, the wait degrades to the unbounded yielding poll. */
        if (have_deadline && (++iterations & 0x3FF) == 0
                && _PalSystemTimeQuery(&now_us) == 0 && now_us >= deadline_us) {
            log_error("pipe handshake did not resolve within %llu microseconds, treating it "
                      "as failed",
                      (unsigned long long)PIPE_HANDSHAKE_WAIT_TIMEOUT_US);
            return false;
        }
    }
    return true;
}

size_t pipe_bytes_avail(PAL_HANDLE handle) {
    if (handle->hdr.type != PAL_TYPE_PIPECLI && handle->hdr.type != PAL_TYPE_PIPE)
        return 0;
    if (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE))
        return 0;
    if (!handle->pipe.ssl_ctx)
        return 0;
    /* Do not let a readiness query queue behind a blocking operation on
     * the same context: that operation is already responsible for the
     * buffered data, and a failed try-lock only means this wait falls
     * back to the host fd's state. */
    if (!spinlock_lock_timeout(&handle->pipe.lock, 1000))
        return 0;
    size_t bytes = _PalStreamSecureBytesAvail((LIB_SSL_CONTEXT*)handle->pipe.ssl_ctx);
    spinlock_unlock(&handle->pipe.lock);
    return bytes;
}

/*!
 * \brief Read from pipe.
 *
 * \param      handle  PAL handle of type `pipecli` or `pipe`.
 * \param      offset  Not used.
 * \param      len     Size of user-supplied buffer.
 * \param[out] buffer  User-supplied buffer to read data to.
 *
 * \returns Number of bytes read on success, negative PAL error code otherwise.
 */
static int64_t pipe_read(PAL_HANDLE handle, uint64_t offset, uint64_t len, void* buffer) {
    if (offset)
        return PAL_ERROR_INVAL;

    if (handle->hdr.type != PAL_TYPE_PIPECLI && handle->hdr.type != PAL_TYPE_PIPE)
        return PAL_ERROR_NOTCONNECTION;

    ssize_t bytes;
    /* use a secure session (should be already initialized) */
    while (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE))
        CPU_RELAX();

    if (!handle->pipe.ssl_ctx)
        return PAL_ERROR_NOTCONNECTION;

    spinlock_lock(&handle->pipe.lock);
    bytes = _PalStreamSecureRead(handle->pipe.ssl_ctx, buffer, len,
                                 /*is_blocking=*/!handle->pipe.nonblocking);
    spinlock_unlock(&handle->pipe.lock);

    return bytes;
}

/*!
 * \brief Write to pipe.
 *
 * \param handle  PAL handle of type `pipecli` or `pipe`.
 * \param offset  Not used.
 * \param len     Size of user-supplied buffer.
 * \param buffer  User-supplied buffer to write data from.
 *
 * \returns Number of bytes written on success, negative PAL error code otherwise.
 */
static int64_t pipe_write(PAL_HANDLE handle, uint64_t offset, uint64_t len, const void* buffer) {
    if (offset)
        return PAL_ERROR_INVAL;

    if (handle->hdr.type != PAL_TYPE_PIPECLI && handle->hdr.type != PAL_TYPE_PIPE)
        return PAL_ERROR_NOTCONNECTION;

    ssize_t bytes;
    /* use a secure session (should be already initialized) */
    while (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE))
        CPU_RELAX();

    if (!handle->pipe.ssl_ctx)
        return PAL_ERROR_NOTCONNECTION;

    spinlock_lock(&handle->pipe.lock);
    bytes = _PalStreamSecureWrite(handle->pipe.ssl_ctx, buffer, len,
                                  /*is_blocking=*/!handle->pipe.nonblocking);
    spinlock_unlock(&handle->pipe.lock);

    return bytes;
}

/*!
 * \brief Destroy pipe (close host FD and free all objects).
 *
 * \param handle  PAL handle of type `pipesrv`, `pipecli`, or `pipe`.
 */
static void pipe_destroy(PAL_HANDLE handle) {
    assert(handle->hdr.type == PAL_TYPE_PIPESRV || handle->hdr.type == PAL_TYPE_PIPECLI
            || handle->hdr.type == PAL_TYPE_PIPE);

    if (handle->hdr.type == PAL_TYPE_PIPESRV) {
        /* No background thread touches this listener's lists (the accept work is
         * driven by `pipe_waitforclient()` callers), so there is nothing to stop:
         * destroy every connection that was accepted but never claimed, whether
         * still handshaking (pending) or accept-ready (queued). Each destruction
         * is reference-counted against its helper thread, and a handshake still
         * in flight is shut down first (see below), so it resolves as a failure
         * rather than completing under the teardown. */
        struct pipe_accepted_entry* entry = handle->pipe.srv_pending_head;
        while (entry) {
            struct pipe_accepted_entry* next = entry->next;
            _PalObjectDestroy((PAL_HANDLE)entry->client_handle);
            free(entry);
            entry = next;
        }
        handle->pipe.srv_pending_head = NULL;
        handle->pipe.srv_pending_tail = NULL;

        entry = handle->pipe.srv_accepted_head;
        while (entry) {
            struct pipe_accepted_entry* next = entry->next;
            _PalObjectDestroy((PAL_HANDLE)entry->client_handle);
            free(entry);
            entry = next;
        }
        handle->pipe.srv_accepted_head = NULL;
        handle->pipe.srv_accepted_tail = NULL;
    }

    /* If the handshake is still in flight, shut the host fd down first: the
     * helper's reads and writes then error out and its attempt resolves as a
     * failure at once. Without this, the wait below would double as a
     * completion wait (tearing a connection down must fail it, not give its
     * handshake a grace period in which the connecting end succeeds), and a
     * wedged peer could stall the destruction for the whole backstop. The
     * handle's memory is untouched by this; it stays reference-counted as
     * described below. A listening handle never has a handshake in flight
     * (`handshake_done` is set at its creation), so this only fires for the
     * two connection ends. */
    if (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&handle->pipe.handshake_failed, __ATOMIC_ACQUIRE)) {
        ocall_shutdown(handle->pipe.fd, SHUT_RDWR);
    }

    /* Wait (bounded by the backstop) until the handshake resolves, then drop this
     * thread's handshake reference. The helper stores its outcome
     * (`handshake_done` or `handshake_failed`) before dropping its own reference
     * (see `thread_handshake_func`), so the handle is finalized by whichever of
     * the two drops comes last, provably after the helper's last access to it.
     * If the wait returned on the backstop, the helper may still be inside its
     * attempt; the drop then leaves the handle to the helper, which finalizes it
     * when its attempt returns, instead of the handle being freed here under the
     * in-flight handshake. */
    (void)pipe_handshake_wait(handle);
    pipe_drop_handshake_ref(handle);
}

/*!
 * \brief Shut down pipe.
 *
 * \param handle       PAL handle of type `pipesrv`, `pipecli`, or `pipe`.
 * \param delete_mode  See #pal_delete_mode.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 */
static int pipe_delete(PAL_HANDLE handle, enum pal_delete_mode delete_mode) {
    int shutdown;
    switch (delete_mode) {
        case PAL_DELETE_ALL:
            shutdown = SHUT_RDWR;
            break;
        case PAL_DELETE_READ:
            shutdown = SHUT_RD;
            break;
        case PAL_DELETE_WRITE:
            shutdown = SHUT_WR;
            break;
        default:
            return PAL_ERROR_INVAL;
    }

    /* This pipe might use a secure session, make sure all initial work is done.
     * The wait is the shared bounded one (`pipe_handshake_wait()`): a handshake
     * that failed, or that hit the backstop, means there is no established
     * connection to shut down. (This site previously open-coded an unbounded
     * spin on `handshake_done` alone, which a failed handshake never satisfies
     * now that a failure no longer exits the process.) */
    if (!pipe_handshake_wait(handle))
        return PAL_ERROR_NOTCONNECTION;

    ocall_shutdown(handle->pipe.fd, shutdown);
    return 0;
}

/*!
 * \brief Retrieve attributes of PAL handle.
 *
 * \param      handle  PAL handle of type `pipesrv`, `pipecli`, or `pipe`.
 * \param[out] attr    User-supplied buffer to store handle's current attributes.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 */
static int pipe_attrquerybyhdl(PAL_HANDLE handle, PAL_STREAM_ATTR* attr) {
    int ret;

    memset(attr, 0, sizeof(*attr));

    attr->handle_type  = handle->hdr.type;
    attr->nonblocking  = handle->pipe.nonblocking;

    /* get number of bytes available for reading (doesn't make sense for "listening" pipes) */
    attr->pending_size = 0;
    if (handle->hdr.type != PAL_TYPE_PIPESRV) {
        ret = ocall_fionread(handle->pipe.fd);
        if (ret < 0)
            return unix_to_pal_error(ret);

        attr->pending_size = ret;
    }

    return 0;
}

/*!
 * \brief Set attributes of PAL handle.
 *
 * \param handle  PAL handle of type `pipesrv`, `pipecli`, or `pipe`.
 * \param attr    User-supplied buffer with new handle's attributes.
 *
 * \returns 0 on success, negative PAL error code otherwise.
 *
 * Currently only `nonblocking` attribute can be set.
 */
static int pipe_attrsetbyhdl(PAL_HANDLE handle, PAL_STREAM_ATTR* attr) {
    /* This pipe might use a secure session, make sure all initial work is done. */
    while (!__atomic_load_n(&handle->pipe.handshake_done, __ATOMIC_ACQUIRE)) {
        CPU_RELAX();
    }

    bool* nonblocking = &handle->pipe.nonblocking;

    if (attr->nonblocking != *nonblocking) {
        int ret = ocall_fsetnonblock(handle->pipe.fd, attr->nonblocking);
        if (ret < 0)
            return unix_to_pal_error(ret);

        *nonblocking = attr->nonblocking;
    }

    return 0;
}

struct handle_ops g_pipe_ops = {
    .open           = &pipe_open,
    .waitforclient  = &pipe_waitforclient,
    .read           = &pipe_read,
    .write          = &pipe_write,
    .destroy        = &pipe_destroy,
    .delete         = &pipe_delete,
    .attrquerybyhdl = &pipe_attrquerybyhdl,
    .attrsetbyhdl   = &pipe_attrsetbyhdl,
};
