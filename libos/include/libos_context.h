/* SPDX-License-Identifier: LGPL-3.0-or-later */

/*
 * This file contains definitions for CPU context.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

void libos_xstate_init(void);
uint64_t libos_xstate_size(void);
bool libos_xstate_has_pkru(void);
void libos_xstate_restore(const void* xstate_extended);
