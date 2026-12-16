/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2021 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */
#pragma once

#include "pal.h"

/*
 * The LibOS accept driver: a LibOS-internal thread (created at init, like the
 * IPC worker thread) that produces accept-readiness for the listening pipe
 * handles registered with it. See `libos/src/libos_accept_driver.c` for the
 * full rationale.
 *
 * `libos_accept_driver_register()` is called for every listening pipe handle
 * the LibOS creates (named UNIX sockets at `bind()`, and the server ends from
 * `create_pipe()`); `libos_accept_driver_unregister()` is called before such
 * a handle is destroyed, and returns only once no drive is in flight on it.
 * Unregistering a handle that was never registered is a no-op.
 */
int init_accept_driver(void);
void libos_accept_driver_register(PAL_HANDLE srv);
void libos_accept_driver_unregister(PAL_HANDLE srv);
