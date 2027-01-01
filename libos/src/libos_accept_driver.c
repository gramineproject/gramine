/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2021 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

/*
 * The LibOS accept driver.
 *
 * On the SGX PAL, accepting a connection on a listening pipe is only half of
 * the work: the accepted end's secure-session handshake must also complete
 * before the connection is accept-ready and can be handed out (a connection
 * that is not accept-ready must be indistinguishable from a connection to a
 * path nobody listens on). That accept-side work has to be produced even for
 * connections nobody has called an accept for yet:
 *
 * - a blocking connect returns only once its connection is accept-ready, but
 *   the accepting application thread may be the very thread that connects
 *   only afterwards (connect-then-accept in one thread), or may accept only
 *   after a readiness wait;
 * - a readiness wait on a listener can only report a connection once the
 *   connection was accepted and its handshake half completed, so a
 *   poll-driven acceptor (the shape language runtimes use) never gets woken
 *   for a connection that still sits in the host backlog.
 *
 * The work is therefore driven from here: a LibOS-internal thread (created at
 * init through the same machinery as the IPC worker thread, running with a
 * LibOS TCB, so every call it makes enters the PAL through the LibOS). The
 * PAL itself starts no thread for this. The thread waits on the registered
 * listeners' host fds through `PalStreamsWaitEvents()` and drives each
 * listener through `PalStreamWaitForClient()` with `PAL_OPTION_DRIVE_ONLY`,
 * which performs the host accepts and starts the handshakes without claiming
 * anything; claiming stays with the existing accept paths.
 */

#include "api.h"
#include "libos_accept_driver.h"
#include "libos_internal.h"
#include "libos_pollable_event.h"
#include "libos_thread.h"
#include "log.h"
#include "pal.h"

#define LOG_PREFIX "accept driver: "

struct accept_driver_entry {
    PAL_HANDLE srv;
    /* Number of driver loop iterations currently between snapshot and drive
     * for this entry. Only touched under `g_accept_driver_lock`, except that
     * `libos_accept_driver_unregister()` polls it (under the lock, in a yield
     * loop) after removing the entry from the registry. */
    size_t inflight;
};

static spinlock_t g_accept_driver_lock = INIT_SPINLOCK_UNLOCKED;
static struct accept_driver_entry** g_accept_driver_entries = NULL;
static size_t g_accept_driver_count = 0;
static size_t g_accept_driver_capacity = 0;

static struct libos_thread* g_accept_driver_thread = NULL;

void libos_accept_driver_register(PAL_HANDLE srv) {
    if (!srv)
        return;

    struct accept_driver_entry* entry = malloc(sizeof(*entry));
    if (!entry) {
        log_error(LOG_PREFIX "failed to allocate a registry entry");
        return;
    }
    entry->srv = srv;
    entry->inflight = 0;

    spinlock_lock(&g_accept_driver_lock);
    for (size_t i = 0; i < g_accept_driver_count; i++) {
        if (g_accept_driver_entries[i]->srv == srv) {
            spinlock_unlock(&g_accept_driver_lock);
            free(entry);
            return;
        }
    }
    if (g_accept_driver_count == g_accept_driver_capacity) {
        size_t new_capacity = g_accept_driver_capacity ? g_accept_driver_capacity * 2 : 8;
        struct accept_driver_entry** new_entries =
            malloc(new_capacity * sizeof(*new_entries));
        if (!new_entries) {
            spinlock_unlock(&g_accept_driver_lock);
            log_error(LOG_PREFIX "failed to grow the registry");
            free(entry);
            return;
        }
        memcpy(new_entries, g_accept_driver_entries,
               g_accept_driver_count * sizeof(*new_entries));
        free(g_accept_driver_entries);
        g_accept_driver_entries = new_entries;
        g_accept_driver_capacity = new_capacity;
    }
    g_accept_driver_entries[g_accept_driver_count++] = entry;
    spinlock_unlock(&g_accept_driver_lock);

    /* Wake the driver thread so it rebuilds its wait set with this listener
     * included. Registration can predate the thread (the IPC listener is
     * created first); the thread's first snapshot covers that case. */
    if (g_accept_driver_thread)
        set_pollable_event(&g_accept_driver_thread->pollable_event);
}

void libos_accept_driver_unregister(PAL_HANDLE srv) {
    struct accept_driver_entry* entry = NULL;

    spinlock_lock(&g_accept_driver_lock);
    for (size_t i = 0; i < g_accept_driver_count; i++) {
        if (g_accept_driver_entries[i]->srv == srv) {
            entry = g_accept_driver_entries[i];
            memmove(&g_accept_driver_entries[i], &g_accept_driver_entries[i + 1],
                    (g_accept_driver_count - i - 1) * sizeof(*g_accept_driver_entries));
            g_accept_driver_count--;
            break;
        }
    }
    if (!entry) {
        spinlock_unlock(&g_accept_driver_lock);
        return;
    }
    /* The entry is out of the registry, so no new drive can pick it up; wait
     * for a drive already in flight on it to finish. The caller destroys the
     * handle right after this returns. */
    while (entry->inflight > 0) {
        spinlock_unlock(&g_accept_driver_lock);
        PalThreadYieldExecution();
        spinlock_lock(&g_accept_driver_lock);
    }
    spinlock_unlock(&g_accept_driver_lock);
    free(entry);

    if (g_accept_driver_thread)
        set_pollable_event(&g_accept_driver_thread->pollable_event);
}

static noreturn void accept_driver_main(void) {
    PAL_HANDLE* handles = NULL;
    pal_wait_flags_t* events = NULL;
    pal_wait_flags_t* ret_events = NULL;
    struct accept_driver_entry** snapshot = NULL;
    size_t capacity = 0;

    while (1) {
        /* Snapshot the registry; slot 0 of the wait set is this thread's own
         * pollable event, poked on every registry change. The snapshot holds
         * each entry in flight (see `libos_accept_driver_unregister()`). */
        spinlock_lock(&g_accept_driver_lock);
        size_t count = g_accept_driver_count;
        if (count > capacity) {
            spinlock_unlock(&g_accept_driver_lock);
            free(handles);
            free(events);
            free(ret_events);
            free(snapshot);
            handles = malloc((count + 1) * sizeof(*handles));
            events = malloc((count + 1) * sizeof(*events));
            ret_events = malloc((count + 1) * sizeof(*ret_events));
            snapshot = malloc(count * sizeof(*snapshot));
            if (!handles || !events || !ret_events || !snapshot) {
                log_error(LOG_PREFIX "arrays allocation failed");
                PalProcessExit(1);
            }
            capacity = count;
            continue;
        }
        for (size_t i = 0; i < count; i++) {
            snapshot[i] = g_accept_driver_entries[i];
            snapshot[i]->inflight++;
        }
        spinlock_unlock(&g_accept_driver_lock);

        handles[0] = g_accept_driver_thread->pollable_event.read_handle;
        events[0] = PAL_WAIT_READ;
        for (size_t i = 0; i < count; i++) {
            handles[i + 1] = snapshot[i]->srv;
            events[i + 1] = PAL_WAIT_READ;
        }
        memset(ret_events, 0, (count + 1) * sizeof(*ret_events));

        /* The wait is event-driven: a connection arriving on any registered
         * listener reports its host fd readable at once. The timeout only
         * bounds how long a listener with a wedged handshake can keep this
         * wait in its internal re-check slices, so the loop comes back here
         * and the drive below sweeps the wedged connection out. */
        uint64_t timeout_us = 100000;
        int ret = PalStreamsWaitEvents(count + 1, handles, events, ret_events, &timeout_us);
        if (ret < 0 && ret != PAL_ERROR_INTERRUPTED && ret != PAL_ERROR_TRYAGAIN) {
            log_error(LOG_PREFIX "PalStreamsWaitEvents failed: %s", pal_strerror(ret));
        }

        if (ret_events[0])
            clear_pollable_event(&g_accept_driver_thread->pollable_event);

        /* Drive every registered listener, not only the ones the wait
         * reported: a connection that arrived just after the wait snapshot is
         * equally cheap to drive (the drive is nonblocking and ends at the
         * first would-block), and a listener whose handshake just resolved
         * needs no drive at all, which the drive call finds out itself. The
         * result is not interesting here: accept errors are recorded on the
         * PAL listener and surface to the claiming callers. */
        for (size_t i = 0; i < count; i++) {
            PAL_HANDLE dummy = NULL;
            PalStreamWaitForClient(snapshot[i]->srv, &dummy,
                                   PAL_OPTION_NONBLOCK | PAL_OPTION_DRIVE_ONLY);
        }

        spinlock_lock(&g_accept_driver_lock);
        for (size_t i = 0; i < count; i++)
            snapshot[i]->inflight--;
        spinlock_unlock(&g_accept_driver_lock);
    }
}

static int accept_driver_wrapper(void* arg) {
    __UNUSED(arg);
    /* A LibOS thread start: open the frame pool's protection key for
     * this thread's LibOS execution (patch 0005, see libos_inproc.h). */
    inproc_pkru_enter_libos();
    assert(g_accept_driver_thread);

    libos_tcb_init();
    set_cur_thread(g_accept_driver_thread);

    log_setprefix(libos_get_tcb());

    log_debug(LOG_PREFIX "started");
    accept_driver_main();
    /* Unreachable. */
}

int init_accept_driver(void) {
    g_accept_driver_thread = get_new_internal_thread();
    if (!g_accept_driver_thread) {
        return -ENOMEM;
    }

    PAL_HANDLE handle = NULL;
    int ret = PalThreadCreate(accept_driver_wrapper, NULL, &handle);
    if (ret < 0) {
        put_thread(g_accept_driver_thread);
        g_accept_driver_thread = NULL;
        return pal_to_unix_errno(ret);
    }

    g_accept_driver_thread->pal_handle = handle;
    return 0;
}
