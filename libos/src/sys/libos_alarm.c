/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * Implementation of system calls "alarm", "setitmer" and "getitimer".
 */

#include <stdint.h>

#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_process.h"
#include "libos_signal.h"
#include "libos_table.h"
#include "libos_thread.h"
#include "libos_utils.h"
#include "spinlock.h"

/*
 * Patch 0005: the ITIMER_REAL state and the pending async timer event belong
 * to one process (carried in `libos_process::real_itimer_*` and in the async
 * event's `arg`). Pre-0005 both were instance-global (a file-static struct
 * here, and `install_async_event` cancelling every pending timer), which is
 * the same thing when the instance hosts a single process.
 */

struct timer_wakeup_ctx {
    struct libos_process* proc;
    int sig;
};

static int wakeup_timer_thread(struct libos_thread* thread, void* arg) {
    struct timer_wakeup_ctx* ctx = arg;
    if (thread->process != ctx->proc)
        return 0;
    return wakeup_one_thread_on_signal(thread, (void*)(long)ctx->sig);
}

static void signal_process(struct libos_process* proc, int signo) {
    siginfo_t info = {
        .si_signo = signo,
        .si_pid = proc->pid,
        .si_code = SI_USER,
    };
    if (append_process_signal_to(proc, &info) < 0) {
        log_warning("signal_alarm: failed to deliver a signal");
        return;
    }

    /* Mirror `kill_current_proc`'s wakeup, restricted to the owning process:
     * a thread of `proc` blocked in pause()/sigsuspend must notice the queued
     * signal even though this callback runs on the async worker, whose
     * current process is the initial process. If `proc` is inactive the
     * wakeup has no runnable target and delivery happens when `proc` becomes
     * active, per the in-enclave delivery model. */
    struct timer_wakeup_ctx ctx = { .proc = proc, .sig = signo };
    int ret = walk_thread_list(wakeup_timer_thread, &ctx, /*one_shot=*/true);
    if (ret < 0 && ret != -ESRCH) {
        log_warning("signal_alarm: failed to wake a thread of the owning process");
    }
}

static void signal_current_proc(int signo) {
    siginfo_t info = {
        .si_signo = signo,
        .si_pid = g_process.pid,
        .si_code = SI_USER,
    };
    if (kill_current_proc(&info) < 0) {
        log_warning("signal_alarm: failed to deliver a signal");
    }
}

static void signal_alarm(IDTYPE caller, void* arg) {
    __UNUSED(caller);
    struct libos_process* proc = arg;
    if (proc) {
        signal_process(proc, SIGALRM);
    } else {
        signal_current_proc(SIGALRM);
    }
}

long libos_syscall_alarm(unsigned int seconds) {
    uint64_t usecs = 1000000ULL * seconds;

    /* With the in-enclave scheduler off, keep the stock shape exactly: the
     * event carries no owner and delivery goes through signal_current_proc. */
    struct libos_process* owner = inproc_is_enabled() ? get_cur_process() : NULL;
    int64_t ret = install_async_event(NULL, usecs, &signal_alarm, owner);
    if (ret < 0)
        return ret;

    uint64_t usecs_left = (uint64_t)ret;
    int secs = usecs_left / 1000000ULL;
    if (usecs_left % 1000000ULL)
        secs++;
    return secs;
}

static void signal_itimer(IDTYPE caller, void* arg) {
    // XXX: Can we simplify this code or streamline with the other callback?
    __UNUSED(caller);
    struct libos_process* proc = arg;
    if (!proc) {
        signal_current_proc(SIGALRM);
        return;
    }

    spinlock_lock(&proc->real_itimer_lock);

    proc->real_itimer_timeout += proc->real_itimer_reset;
    uint64_t next_reset = proc->real_itimer_reset;

    spinlock_unlock(&proc->real_itimer_lock);

    if (next_reset) {
        int64_t ret = install_async_event(/*object=*/NULL, next_reset, &signal_itimer,
                                          /*arg=*/proc);
        if (ret < 0) {
            log_error(
                "failed to re-enqueue the next timer event initially set up by 'setitimer()': %s",
                unix_strerror(ret));
            die_or_inf_loop();
        }
    }

    signal_process(proc, SIGALRM);
}

#ifndef ITIMER_REAL
#define ITIMER_REAL 0
#endif

long libos_syscall_setitimer(int which, struct __kernel_itimerval* value,
                             struct __kernel_itimerval* ovalue) {
    if (which != ITIMER_REAL)
        return -ENOSYS;

    /* Technically, as of v6.5.2, Linux supports value==NULL with a special meaning (setting timer
     * to 0), but it throws a warning that it will be removed in the future versions, so we probably
     * don't have to implement it. */
    if (!is_user_memory_readable(value, sizeof(*value)))
        return -EFAULT;
    if (ovalue && !is_user_memory_writable(ovalue, sizeof(*ovalue)))
        return -EFAULT;

    uint64_t setup_time = 0;
    int ret = PalSystemTimeQuery(&setup_time);
    if (ret < 0) {
        return pal_to_unix_errno(ret);
    }

    uint64_t next_value = value->it_value.tv_sec * (uint64_t)1000000 + value->it_value.tv_usec;
    uint64_t next_reset = value->it_interval.tv_sec * (uint64_t)1000000
                          + value->it_interval.tv_usec;

    struct libos_process* proc = get_cur_process();
    /* Same gating as in `libos_syscall_alarm`: no owner on the event when
     * the in-enclave scheduler is off. */
    struct libos_process* owner = inproc_is_enabled() ? proc : NULL;

    spinlock_lock(&proc->real_itimer_lock);

    uint64_t current_timeout = proc->real_itimer_timeout > setup_time
                               ? proc->real_itimer_timeout - setup_time
                               : 0;
    uint64_t current_reset = proc->real_itimer_reset;

    int64_t install_ret = install_async_event(NULL, next_value, &signal_itimer, /*arg=*/owner);

    if (install_ret < 0) {
        spinlock_unlock(&proc->real_itimer_lock);
        return install_ret;
    }

    proc->real_itimer_timeout = setup_time + next_value;
    proc->real_itimer_reset   = next_reset;

    spinlock_unlock(&proc->real_itimer_lock);

    if (ovalue) {
        ovalue->it_interval.tv_sec  = current_reset / 1000000;
        ovalue->it_interval.tv_usec = current_reset % 1000000;
        ovalue->it_value.tv_sec     = current_timeout / 1000000;
        ovalue->it_value.tv_usec    = current_timeout % 1000000;
    }

    return 0;
}

long libos_syscall_getitimer(int which, struct __kernel_itimerval* value) {
    if (which != ITIMER_REAL)
        return -ENOSYS;

    if (!is_user_memory_writable(value, sizeof(*value)))
        return -EFAULT;

    uint64_t setup_time = 0;
    int ret = PalSystemTimeQuery(&setup_time);
    if (ret < 0) {
        return pal_to_unix_errno(ret);
    }

    struct libos_process* proc = get_cur_process();

    spinlock_lock(&proc->real_itimer_lock);
    uint64_t current_timeout = proc->real_itimer_timeout > setup_time
                               ? proc->real_itimer_timeout - setup_time
                               : 0;
    uint64_t current_reset = proc->real_itimer_reset;
    spinlock_unlock(&proc->real_itimer_lock);

    value->it_interval.tv_sec  = current_reset / 1000000;
    value->it_interval.tv_usec = current_reset % 1000000;
    value->it_value.tv_sec     = current_timeout / 1000000;
    value->it_value.tv_usec    = current_timeout % 1000000;
    return 0;
}
