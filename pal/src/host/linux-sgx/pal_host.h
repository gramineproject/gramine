/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * This file contains definition of PAL host ABI.
 */

#pragma once

#ifndef IN_PAL
#error "cannot be included outside PAL"
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "list.h"
#include "spinlock.h"

DEFINE_LIST(pal_handle_thread);
struct pal_handle_thread {
    PAL_HDR reserved;
    void* tcs;
    LIST_TYPE(pal_handle_thread) list;
    void* param;
};

/* RPC streams are encrypted with 256-bit AES keys */
typedef uint8_t PAL_SESSION_KEY[32];

/*
 * One accepted connection of a listening pipe (PAL_TYPE_PIPESRV), tracked from
 * host-accept until it is handed out. An entry sits on the listener's pending list
 * while the accept side's work for that connection is still in flight, and moves to
 * the ready queue only once that work is entirely done, i.e. its half of the pipe
 * handshake has completed successfully; host-accept alone, handle creation alone,
 * or a started-but-unfinished handshake do not make a connection ready, and such
 * connections never appear in the ready queue. Entries are consumed by
 * `pipe_waitforclient()` in arrival order. `client_handle` is a PAL_HANDLE of type
 * PAL_TYPE_PIPECLI.
 */
struct pipe_accepted_entry {
    void* client_handle;
    struct pipe_accepted_entry* next;
};

typedef struct {
    /*
     * Here we define the internal structure of PAL_HANDLE.
     * user has no access to the content inside these handles.
     */

    PAL_HDR hdr;
    /* Bitmask of `PAL_HANDLE_FD_*` flags. */
    uint32_t flags;

    union {
        /* Common field for accessing underlying host fd. See also `PAL_HANDLE_FD_READABLE`. */
        struct {
            PAL_IDX fd;
        } generic;

        struct {
            PAL_IDX fd;
            char* realpath;
            bool seekable; /* regular files are seekable, FIFO pipes are not */
        } file;

        struct {
            PAL_IDX fd;
            bool nonblocking;
            bool is_server;
            PAL_SESSION_KEY session_key;
            bool handshake_done;
            bool handshake_failed;
            void* ssl_ctx;
            void* handshake_helper_thread_hdl;
            /*
             * Number of live references to this handle from the handshake machinery:
             * one held by the handle's owner and, while a handshake helper thread
             * exists, one held by the helper. Accessed only atomically. The handle's
             * memory, `ssl_ctx` and host fd are released by whoever drops the last
             * reference (see `pipe_drop_handshake_ref()` in pal_pipes.c), which is
             * what keeps a teardown that runs into the handshake backstop from
             * freeing the handle under a helper still inside its handshake attempt.
             */
            uint32_t handshake_refs;
            /*
             * This lock guards accesses to ssl_ctx (a wrapper around mbedTLS SSL/TLS context; the
             * only crypto adapter currently used in Gramine). By design, an mbedTLS SSL/TLS context
             * is assumed to be used within a single thread and thus does not use any locking. In
             * Gramine, though, the pipe and its associated SSL/TLS context can be used in multiple
             * threads. Without protecting pipe read/write operations with a lock, mbedTLS internal
             * handling of the context would exhibit data races.
             *
             * Taking this lock should be fine in most cases, regardless of whether read/write is
             * blocking or not. If it is blocking, then another thread (waiting to acquire this
             * lock) will spin on the lock which is fine (though it burns CPU cycles). If it's
             * nonblocking, then all other operations on this handle are also nonblocking, so the
             * lock will be released soon and we won't block indefinitely. There is a case though,
             * that can cause this to block for arbitrary long periods: one thread e.g. does a
             * blocking read, then another one does a nonblocking read (either by specifying
             * `MSG_DONTWAIT` flag or using `fcntl` to add `O_NONBLOCK`); the second thread is
             * incorrectly blocked in this case. Hopefully no app depends on it and if it does for
             * some reason, it should not result in a deadlock -- hopefully some data arrives (or
             * the pipe is closed) and unlocks the first blocked thread.
             *
             * Since we're in PAL layer, we can only use spinlocks (not e.g. futexes). It is
             * suboptimal (for blocking operations), but the hope is that multiple threads
             * simultaneously operating on the pipe is a rare scenario.
             */
            spinlock_t lock;
            /*
             * Listening-pipe (PAL_TYPE_PIPESRV) accept state; unused for other pipe
             * types. There is no background accept thread: `pipe_waitforclient()`
             * drives the accept work (host accept plus the accepted end's handshake
             * half) on its caller's thread, and the two lists below are the hand-off
             * between such calls. `srv_pending_*` holds connections that were
             * accepted but whose handshake half is still in flight; `srv_accepted_*`
             * holds accept-ready connections (accept side's half handshake
             * completed) in arrival order. Both lists are guarded by `lock` above.
             * `srv_accept_error` records a fatal host accept error (a negative PAL
             * error code, 0 while none happened) so that `pipe_waitforclient()` can
             * report it instead of waiting for connections that can never arrive.
             */
            int srv_accept_error;
            /*
             * One-shot record of the latest accepted connection whose handshake
             * failed and which the sweep destroyed before any claiming call
             * waited on it (a negative PAL error code, 0 while none is
             * recorded). A claiming `pipe_waitforclient()` that would otherwise
             * park consumes the record and returns it, so the failure reaches a
             * caller instead of evaporating: a rendezvous claimer (the LibOS
             * pollable-event and pipe setups wait for exactly one connection on
             * their listener) would otherwise wait forever for a connection
             * that already came and failed. Drive-only calls never consume it,
             * and a successful claim discards it (that failure is history once
             * a later connection is handed out).
             */
            int srv_claim_failure;
            struct pipe_accepted_entry* srv_pending_head;
            struct pipe_accepted_entry* srv_pending_tail;
            struct pipe_accepted_entry* srv_accepted_head;
            struct pipe_accepted_entry* srv_accepted_tail;
        } pipe;

        struct {
            PAL_IDX fd;
            /* TODO: add other flags in future, if needed (e.g., semaphore) */
            bool nonblocking;
        } eventfd;

        struct {
            PAL_IDX fd;
        } console;

        struct {
            PAL_IDX fd;
            char* realpath;
            bool nonblocking;
        } dev;

        struct {
            PAL_IDX fd;
            char* realpath;
            void* buf;
            void* ptr;
            void* end;
            bool endofstream;
        } dir;

        struct {
            PAL_IDX fd;
            enum pal_socket_domain domain;
            enum pal_socket_type type;
            struct socket_ops* ops;
            uint64_t linger;
            size_t recv_buf_size;
            size_t send_buf_size;
            uint64_t recvtimeout_us;
            uint64_t sendtimeout_us;
            bool is_nonblocking;
            bool reuseaddr;
            bool reuseport;
            bool keepalive;
            bool broadcast;
            bool tcp_cork;
            uint32_t tcp_user_timeout;
            uint32_t tcp_keepidle;
            uint32_t tcp_keepintvl;
            uint8_t tcp_keepcnt;
            bool tcp_nodelay;
            bool ipv6_v6only;
        } sock;

        struct {
            PAL_IDX stream;
            bool nonblocking;
            bool is_server;
            PAL_SESSION_KEY session_key;
            void* ssl_ctx;
        } process;

        struct pal_handle_thread thread;

        struct {
            /* Guards accesses to the rest of the fields.
             * We need to be able to set `signaled` and `signaled_untrusted` atomically, which is
             * impossible without a lock. They are essentialy the same field, but we need two
             * separate copies, because we need to guard against malicious host modifications yet
             * still be able to call futex on it. */
            spinlock_t lock;
            /* Current number of waiters - used solely as an optimization. `uint32_t` because futex
             * syscall does not allow for more than `INT_MAX` waiters anyway. */
            uint32_t waiters_cnt;
            bool signaled;
            bool auto_clear;
            /* Access to the *content* of this field should be atomic, because it's used as futex
             * word on the untrusted host. We use 8-byte ints instead of classic 4-byte ints for
             * this futex word. This is to mitigate CVE-2022-21166 (INTEL-SA-00615) which requires
             * all writes to untrusted memory from within the enclave to be done in 8-byte chunks
             * aligned to 8-bytes boundary. We can safely typecast this 8-byte int to a 4-byte futex
             * word because Intel SGX implies a little-endian CPU. */
            uint64_t* signaled_untrusted;
        } event;
    };
}* PAL_HANDLE;

#define HANDLE_TYPE(handle) ((handle)->hdr.type)

/* These two flags indicate whether the underlying host fd of `PAL_HANDLE` is readable and/or
 * writable respectively. If none of these is set, then the handle has no host-level fd. */
#define PAL_HANDLE_FD_READABLE  1
#define PAL_HANDLE_FD_WRITABLE  2
/* Set if an error was seen on this handle. */
#define PAL_HANDLE_FD_ERROR     4
/* Set if a hang-up was seen on this handle. */
#define PAL_HANDLE_FD_HANG_UP   8

/* Upper bound (in microseconds) on how long a thread waits for a pipe's secure-session
 * handshake to resolve; see pipe_handshake_wait() in pal_pipes.c. This bound is a backstop,
 * not the mechanism that makes handshakes resolve: both ends of a pipe drive their handshake
 * from a helper thread and the wait yields the thread while polling, so a local handshake
 * resolves in milliseconds. The bound exists only to convert a handshake that still never
 * resolves (its helper thread never enters or never returns from its attempt) into an error
 * return instead of an infinite wait. */
#define PIPE_HANDSHAKE_WAIT_TIMEOUT_US (500ULL * 1000)

/*!
 * \brief Wait for the pipe's secure-session handshake to resolve.
 *
 * Polls `handshake_done`/`handshake_failed`, yielding the thread on every iteration, until
 * one of them is set or PIPE_HANDSHAKE_WAIT_TIMEOUT_US elapses.
 *
 * \returns true if the handshake completed, false if it failed or timed out.
 */
bool pipe_handshake_wait(PAL_HANDLE handle);

/*!
 * \brief Number of decrypted application bytes already buffered for a pipe.
 *
 * A secure pipe's host fd can be drained while application bytes remain in
 * the TLS record buffer. Stream waits must report those bytes as readable;
 * otherwise a poll following a short read sleeps even though data is already
 * inside the enclave.
 */
size_t pipe_bytes_avail(PAL_HANDLE handle);
