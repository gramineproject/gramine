/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University
 * Copyright (C) 2022 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

#include <linux/poll.h>

#include "cpu.h"
#include "enclave_ocalls.h"
#include "pal.h"
#include "pal_error.h"
#include "pal_internal.h"
#include "pal_linux_error.h"

/* To avoid expensive malloc/free (due to locking), use stack if the required space is small
 * enough. */
#define NFDS_LIMIT_TO_USE_STACK 16

int _PalStreamsWaitEvents(size_t count, PAL_HANDLE* handle_array, pal_wait_flags_t* events,
                          pal_wait_flags_t* ret_events, uint64_t* timeout_us) {
    struct pollfd* fds = NULL;
    bool* buffered_read = NULL;
    bool allocate_on_stack = count <= NFDS_LIMIT_TO_USE_STACK;

    if (allocate_on_stack) {
        static_assert(sizeof(*fds) * NFDS_LIMIT_TO_USE_STACK <= 128,
                      "Would use too much space on stack, reduce the limit");
        fds = __builtin_alloca(count * sizeof(*fds));
        buffered_read = __builtin_alloca(count * sizeof(*buffered_read));
    } else {
        fds = malloc(count * sizeof(*fds));
        if (!fds) {
            return PAL_ERROR_NOMEM;
        }
        buffered_read = malloc(count * sizeof(*buffered_read));
        if (!buffered_read) {
            free(fds);
            return PAL_ERROR_NOMEM;
        }
    }
    memset(fds, 0, count * sizeof(*fds));
    memset(buffered_read, 0, count * sizeof(*buffered_read));

    bool have_handshake_error = false;

    for (size_t i = 0; i < count; i++) {
        PAL_HANDLE handle = handle_array[i];
        /* If `handle` does not have a host fd, just ignore it. */
        if (handle && (handle->flags & (PAL_HANDLE_FD_READABLE | PAL_HANDLE_FD_WRITABLE))) {
            short fdevents = 0;
            if (events[i] & PAL_WAIT_READ) {
                fdevents |= POLLIN;
            }
            if (events[i] & PAL_WAIT_WRITE) {
                fdevents |= POLLOUT;
            }
            /* Set `POLLRDHUP` unconditionally here, so that the host `ppoll()` always reports
             * `POLLRDHUP` if it happened. */
            fdevents |= POLLRDHUP;
            fds[i].fd = handle->generic.fd;
            fds[i].events = fdevents;

            if (handle->hdr.type == PAL_TYPE_PIPE || handle->hdr.type == PAL_TYPE_PIPECLI) {
                if (pipe_handshake_wait(handle)) {
                    if (events[i] & PAL_WAIT_READ)
                        buffered_read[i] = pipe_bytes_avail(handle) > 0;
                } else {
                    /* A pipe whose handshake failed or did not resolve within the bound is
                     * reported as an error event on this handle alone (the event translation
                     * below turns the PAL_HANDLE_FD_ERROR flag into PAL_WAIT_ERROR, which the
                     * LibOS maps to the per-fd error event, e.g. EPOLLERR). It must not fail
                     * the whole multi-handle wait: callers such as a language runtime's
                     * netpoller treat an error return from the wait itself (e.g. epoll_wait
                     * failing with ENOTCONN) as fatal, while a per-fd error event is the
                     * normal poll semantics for one dead member of the set. Exclude the
                     * handle from the host poll and let the remaining handles wait
                     * normally. */
                    handle->flags |= PAL_HANDLE_FD_ERROR;
                    fds[i].fd = -1;
                    have_handshake_error = true;
                }
            }
        } else {
            fds[i].fd = -1;
        }
    }

    /* A listening pipe handle (PAL_TYPE_PIPESRV) can hold accepted connections
     * in its pending and ready lists while its host fd shows nothing: an accept
     * call consumed the host connection and its handshake half completes in the
     * background (on a helper thread), invisible to the host poll. Readiness
     * for such a handle is a state (a connection completed), not a host-fd
     * edge. A poll-driven accept loop (the shape language runtimes use: wait
     * for readability, accept, wait again) must observe the completed
     * connection on every wait, or it is stranded and the peer's request is
     * never served.
     *
     * The host fd's readability is never authoritative for such a handle: a
     * connection can arrive at any moment during the wait and be drained from
     * the backlog by the accept path before this wait's poll re-checks the fd,
     * and a connection already swept into the ready list does not touch the fd
     * at all. A single host poll for the caller's whole timeout can therefore
     * sleep through a completed connection in both cases (arriving mid-poll,
     * or completed before the wait began), and the list re-check below, which
     * runs only after a poll return, is never reached. So whenever a listening
     * handle is in the wait set at all, slice the host poll and re-check the
     * lists between slices, so a connection completed before or during the
     * wait is presented, within one slice of its completion. Each slice blocks
     * in the host poll; this is not a spin. */
    bool have_srv = false;
    for (size_t i = 0; i < count; i++) {
        PAL_HANDLE handle = handle_array[i];
        if (handle && handle->hdr.type == PAL_TYPE_PIPESRV) {
            have_srv = true;
            break;
        }
    }

    bool have_buffered_read = false;
    for (size_t i = 0; i < count; i++) {
        if (buffered_read[i]) {
            have_buffered_read = true;
            break;
        }
    }
    uint64_t immediate_timeout = 0;

    uint64_t deadline_us = 0;
    /* Last remaining time on the caller's budget observed inside the sliced
     * wait, for the write-back at `out` below. */
    uint64_t last_remaining_us = 0;
    if (have_srv) {
        uint64_t now_us;
        if (_PalSystemTimeQuery(&now_us) == 0) {
            deadline_us = timeout_us ? now_us + *timeout_us : UINT64_MAX;
            last_remaining_us = timeout_us ? *timeout_us : 0;
        } else {
            /* Cannot slice without a clock: fall back to a single wait. */
            have_srv = false;
        }
    }

    int ret;
    while (true) {
        uint64_t slice_us = 0;
        uint64_t* wait_timeout = timeout_us;
        if (have_srv) {
            uint64_t now_us;
            if (_PalSystemTimeQuery(&now_us) != 0 || now_us >= deadline_us) {
                ret = PAL_ERROR_TRYAGAIN;
                goto out;
            }
            uint64_t remaining = deadline_us - now_us;
            last_remaining_us = remaining;
            slice_us = have_buffered_read ? 0 : (remaining < 10000 ? remaining : 10000);
            wait_timeout = &slice_us;
        } else if (have_buffered_read) {
            wait_timeout = &immediate_timeout;
        }

        for (size_t i = 0; i < count; i++)
            fds[i].revents = 0;

        ret = ocall_poll(fds, count, wait_timeout);
        if (ret < 0) {
            ret = unix_to_pal_error(ret);
            goto out;
        }

        bool any_events = false;
        for (size_t i = 0; i < count; i++) {
            ret_events[i] = 0;

            PAL_HANDLE handle = handle_array[i];
            if (!handle || !(handle->flags & (PAL_HANDLE_FD_READABLE | PAL_HANDLE_FD_WRITABLE))) {
                /* We skipped this fd. */
                continue;
            }

            if (fds[i].revents & POLLIN)
                ret_events[i] |= PAL_WAIT_READ;
            if (fds[i].revents & POLLOUT)
                ret_events[i] |= PAL_WAIT_WRITE;
            if (buffered_read[i])
                ret_events[i] |= PAL_WAIT_READ;

            /* FIXME: something is wrong here, it reads and writes to flags without any locks... */

            /* report error events on this FD */
            if (fds[i].revents & (POLLERR | POLLNVAL))
                handle->flags |= PAL_HANDLE_FD_ERROR;
            if (handle->flags & PAL_HANDLE_FD_ERROR)
                ret_events[i] |= PAL_WAIT_ERROR;

            /* report hang-up events on this FD */
            if (fds[i].revents & (POLLHUP | POLLRDHUP))
                handle->flags |= PAL_HANDLE_FD_HANG_UP;
            if (handle->flags & PAL_HANDLE_FD_HANG_UP)
                ret_events[i] |= PAL_WAIT_HANG_UP;

            /* A listener with a completed connection (queued, or still on the
             * pending list with its handshake done) is readable, whatever its
             * (drained) host fd says; the accept call that follows sweeps the
             * pending list and hands the connection out. */
            if (handle->hdr.type == PAL_TYPE_PIPESRV && (events[i] & PAL_WAIT_READ) &&
                !(ret_events[i] & PAL_WAIT_READ)) {
                spinlock_lock(&handle->pipe.lock);
                bool ready = handle->pipe.srv_accepted_head != NULL;
                if (!ready) {
                    struct pipe_accepted_entry* e = handle->pipe.srv_pending_head;
                    while (e) {
                        PAL_HANDLE clnt = (PAL_HANDLE)e->client_handle;
                        if (__atomic_load_n(&clnt->pipe.handshake_done, __ATOMIC_ACQUIRE)) {
                            ready = true;
                            break;
                        }
                        e = e->next;
                    }
                }
                spinlock_unlock(&handle->pipe.lock);
                if (ready)
                    ret_events[i] |= PAL_WAIT_READ;
            }

            if (ret_events[i])
                any_events = true;
        }

        if (any_events || have_handshake_error) {
            /* If the host poll timed out but a handshake error was recorded
             * above, the error event is delivered instead of a bare timeout. */
            ret = 0;
            goto out;
        }
        if (!have_srv) {
            /* timed out */
            ret = PAL_ERROR_TRYAGAIN;
            goto out;
        }
        /* Nothing yet, and a listening handle is in the set: wait another
         * slice and re-check its lists, until the caller's deadline. */
    }

out:
    if (have_srv && timeout_us) {
        /* The sliced wait above polls on a local per-slice timeout, so the
         * remaining-time write-back that ocall_poll performs on the
         * single-wait path (where it receives the caller's own pointer)
         * never reaches the caller's variable. Restore that contract on
         * every exit from the sliced wait: report the time left until the
         * deadline, zero once it has passed. Callers rely on it (the LibOS
         * epoll path, for one, asserts the timeout reads as fully consumed
         * when the wait reports a timeout). If the clock cannot be read at
         * this point, fall back to the last remaining value observed
         * inside the loop rather than leaving the caller's original
         * value in place. */
        uint64_t now_us;
        if (_PalSystemTimeQuery(&now_us) == 0) {
            *timeout_us = deadline_us > now_us ? deadline_us - now_us : 0;
        } else {
            *timeout_us = last_remaining_us;
        }
    }
    if (!allocate_on_stack) {
        free(fds);
        free(buffered_read);
    }
    return ret;
}
