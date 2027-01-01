/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * Implementation of system calls "sched_yield", "setpriority", "getpriority", "sched_setparam",
 * "sched_getparam", "sched_setscheduler", "sched_getscheduler", "sched_get_priority_max",
 * "sched_get_priority_min", "sched_rr_get_interval", "sched_setaffinity", "sched_getaffinity",
 * "getcpu".
 */

#include "api.h"
#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_process.h"
#include "libos_table.h"
#include "libos_thread.h"
#include "linux_abi/errors.h"
#include "linux_abi/limits.h"
#include "linux_abi/sched.h"
#include "pal.h"

long libos_syscall_sched_yield(void) {
    PalThreadYieldExecution();
    return 0;
}

/* Patch 0005: in the in-enclave mode the scheduling surface below is
 * real: policy, real-time priority and nice are stored per thread (the
 * system has no process-level priority) and the arbiter consumes them.
 * In the original mode every function keeps the stock
 * discard-and-constant behaviour, guarded by the same
 * `inproc_is_enabled()` checks. `sched_setattr`/`sched_getattr` have no
 * entries in the syscall table and stay unimplemented in both modes. */

/* Resolves the thread a sched call names: `pid` is a thread id, 0 is
 * the caller. The returned thread carries a reference. */
static struct libos_thread* sched_resolve_thread(pid_t pid) {
    if (pid) {
        return lookup_thread(pid);
    }
    struct libos_thread* thread = get_cur_thread();
    if (thread)
        get_thread(thread);
    return thread;
}

struct nice_match_ctx {
    int which;
    struct libos_process* target_process; /* PRIO_PROCESS */
    IDTYPE target_pgid;                   /* PRIO_PGRP */
    IDTYPE target_uid;                    /* PRIO_USER */
    bool write;
    int niceval;
    bool matched;
    int min_nice;
};

static int nice_match_cb(struct libos_thread* thread, void* arg) {
    struct nice_match_ctx* ctx = arg;
    bool match = false;
    switch (ctx->which) {
        case PRIO_PROCESS:
            match = thread->process == ctx->target_process;
            break;
        case PRIO_PGRP:
            match = thread->process && thread->process->pgid == ctx->target_pgid;
            break;
        case PRIO_USER:
            match = thread->uid == ctx->target_uid;
            break;
    }
    if (!match)
        return 0;
    ctx->matched = true;
    if (ctx->write) {
        thread->sched_nice = ctx->niceval;
    } else if (thread->sched_nice < ctx->min_nice) {
        ctx->min_nice = thread->sched_nice;
    }
    return 0;
}

/* Shared body of the in-enclave setpriority/getpriority: nice is a
 * per-thread value; PRIO_PROCESS writes it across the target thread
 * group and reads back the group's lowest nice, PRIO_PGRP and PRIO_USER
 * match by the process's group and the thread's uid respectively, and
 * `who` 0 names the caller's own process, group or uid. */
static long sched_priority_common(int which, int who, bool write, int niceval) {
    struct nice_match_ctx ctx = { .which = which, .write = write, .niceval = niceval,
                                  .min_nice = 20 };
    struct libos_thread* cur = get_cur_thread();
    switch (which) {
        case PRIO_PROCESS:
            ctx.target_process = who ? lookup_process_by_pid(who) : get_cur_process();
            if (!ctx.target_process)
                return -ESRCH;
            break;
        case PRIO_PGRP:
            ctx.target_pgid = who ? (IDTYPE)who : get_cur_process()->pgid;
            break;
        case PRIO_USER:
            ctx.target_uid = who ? (IDTYPE)who : cur->uid;
            break;
        default:
            return -EINVAL;
    }
    walk_thread_list(nice_match_cb, &ctx, /*one_shot=*/false);
    if (!ctx.matched)
        return -ESRCH;
    /* The kernel ABI returns 20 - nice (the glibc wrapper converts it
     * back), so the lowest nice of the matched set is reported in that
     * form. */
    return write ? 0 : 20 - ctx.min_nice;
}

long libos_syscall_setpriority(int which, int who, int niceval) {
    if (inproc_is_enabled()) {
        if (which != PRIO_PROCESS && which != PRIO_PGRP && which != PRIO_USER)
            return -EINVAL;
        /* The kernel clamps the requested nice value to [-20, 19]. */
        if (niceval > 19)
            niceval = 19;
        if (niceval < -20)
            niceval = -20;
        return sched_priority_common(which, who, /*write=*/true, niceval);
    }

    /* dummy implementation: ignore user-supplied niceval and return success */
    __UNUSED(who);

    if (which != PRIO_PROCESS && which != PRIO_PGRP && which != PRIO_USER)
        return -EINVAL;

    if (niceval < 1 || niceval > 40)
        return -EACCES;

    return 0;
}

long libos_syscall_getpriority(int which, int who) {
    if (inproc_is_enabled()) {
        if (which != PRIO_PROCESS && which != PRIO_PGRP && which != PRIO_USER)
            return -EINVAL;
        return sched_priority_common(which, who, /*write=*/false, /*niceval=*/0);
    }

    /* dummy implementation: always return the default nice value of 20 */
    __UNUSED(who);

    if (which != PRIO_PROCESS && which != PRIO_PGRP && which != PRIO_USER)
        return -EINVAL;

    return 20; /* default nice value on Linux */
}

long libos_syscall_sched_setparam(pid_t pid, struct __kernel_sched_param* param) {
    if (!is_user_memory_readable(param, sizeof(*param)))
        return -EFAULT;

    if (pid < 0)
        return -EINVAL;

    if (inproc_is_enabled()) {
        struct libos_thread* thread = sched_resolve_thread(pid);
        if (!thread)
            return -ESRCH;
        /* The priority must fit the thread's current policy: [1, 99]
         * for the real-time policies, exactly 0 otherwise. */
        bool rt = thread->sched_policy == SCHED_FIFO || thread->sched_policy == SCHED_RR;
        long ret = 0;
        if (rt) {
            if (param->__sched_priority < 1 || param->__sched_priority > 99)
                ret = -EINVAL;
        } else if (param->__sched_priority != 0) {
            ret = -EINVAL;
        }
        if (ret == 0)
            thread->sched_rt_priority = param->__sched_priority;
        put_thread(thread);
        return ret;
    }

    /* dummy implementation: ignore user-supplied param and return success */
    return 0;
}

long libos_syscall_sched_getparam(pid_t pid, struct __kernel_sched_param* param) {
    if (!is_user_memory_writable(param, sizeof(*param)))
        return -EFAULT;

    if (pid < 0)
        return -EINVAL;

    if (inproc_is_enabled()) {
        struct libos_thread* thread = sched_resolve_thread(pid);
        if (!thread)
            return -ESRCH;
        param->__sched_priority = thread->sched_rt_priority;
        put_thread(thread);
        return 0;
    }

    /* dummy implementation: always return sched_priority of 0 (implies
     * non-real-time sched policy) */
    param->__sched_priority = 0;
    return 0;
}

long libos_syscall_sched_setscheduler(pid_t pid, int policy, struct __kernel_sched_param* param) {
    bool reset_on_fork = (policy & SCHED_RESET_ON_FORK) != 0;
    policy &= ~SCHED_RESET_ON_FORK;

    if (!is_user_memory_readable(param, sizeof(*param)))
        return -EFAULT;

    if (pid < 0)
        return -EINVAL;

    /* fail on unrecognized policies */
    if (policy != SCHED_NORMAL && policy != SCHED_BATCH &&
            policy != SCHED_IDLE && /* non-real-time */
            policy != SCHED_FIFO && policy != SCHED_RR /* real-time */)
        return -EINVAL;

    /* non-real-time policies must have priority of 0 */
    if ((policy == SCHED_NORMAL || policy == SCHED_BATCH || policy == SCHED_IDLE) &&
            (param->__sched_priority != 0))
        return -EINVAL;

    /* real-time policies must have priority in range [1, 99] */
    if ((policy == SCHED_FIFO || policy == SCHED_RR) &&
            (param->__sched_priority < 1 || param->__sched_priority > 99))
        return -EINVAL;

    if (inproc_is_enabled()) {
        struct libos_thread* thread = sched_resolve_thread(pid);
        if (!thread)
            return -ESRCH;
        thread->sched_policy = policy;
        thread->sched_rt_priority = param->__sched_priority;
        thread->sched_reset_on_fork = reset_on_fork;
        put_thread(thread);
    }

    return 0;
}

long libos_syscall_sched_getscheduler(pid_t pid) {
    if (pid < 0)
        return -EINVAL;

    if (inproc_is_enabled()) {
        struct libos_thread* thread = sched_resolve_thread(pid);
        if (!thread)
            return -ESRCH;
        int policy = thread->sched_policy;
        put_thread(thread);
        return policy;
    }

    /* dummy implementation: always return SCHED_NORMAL (default
     * round-robin time-sharing policy) */
    return SCHED_NORMAL;
}

long libos_syscall_sched_get_priority_max(int policy) {
    /* fail on unrecognized policies */
    if (policy != SCHED_NORMAL && policy != SCHED_BATCH &&
            policy != SCHED_IDLE && /* non-real-time */
            policy != SCHED_FIFO && policy != SCHED_RR /* real-time */)
        return -EINVAL;

    /* real-time policies have max priority of 99 */
    if (policy == SCHED_FIFO || policy == SCHED_RR)
        return 99;

    /* non-real-time policies have max priority of 0 */
    return 0;
}

long libos_syscall_sched_get_priority_min(int policy) {
    /* fail on unrecognized policies */
    if (policy != SCHED_NORMAL && policy != SCHED_BATCH &&
            policy != SCHED_IDLE && /* non-real-time */
            policy != SCHED_FIFO && policy != SCHED_RR /* real-time */)
        return -EINVAL;

    /* real-time policies have min priority of 1 */
    if (policy == SCHED_FIFO || policy == SCHED_RR)
        return 1;

    /* non-real-time policies have min priority of 0 */
    return 0;
}

/* dummy implementation: always return 100 ms (default in Linux) */
long libos_syscall_sched_rr_get_interval(pid_t pid, struct timespec* interval) {
    if (pid < 0)
        return -EINVAL;

    if (!is_user_memory_writable(interval, sizeof(*interval)))
        return -EFAULT;

    interval->tv_sec  = 0;
    interval->tv_nsec = 100000000; /* default value of 100 ms in Linux */
    return 0;
}

long libos_syscall_sched_setaffinity(pid_t pid, unsigned int user_mask_size,
                                     unsigned long* user_mask_ptr) {
    int ret;

    if (!is_user_memory_readable(user_mask_ptr, user_mask_size)) {
        return -EFAULT;
    }

    struct libos_thread* thread;
    if (pid) {
        thread = lookup_thread(pid);
        if (!thread) {
            return -ESRCH;
        }
    } else {
        thread = get_cur_thread();
        get_thread(thread);
    }

    /* allocate temporary CPU mask on stack for the common case of platforms with <= 1024 CPUs; we
     * try to avoid heap allocations because current memory allocator has a global lock */
    bool cpu_mask_on_heap;
    unsigned long* cpu_mask;
    size_t cpu_mask_size = GET_CPU_MASK_LEN() * sizeof(*cpu_mask);

    if (cpu_mask_size <= 128) {
        /* fast path: allocate on stack if the platform has <= 1024 CPUs */
        cpu_mask_on_heap = false;
        cpu_mask = __alloca(cpu_mask_size);
    } else {
        /* slow path: allocate on heap if the platform has > 1024 CPUs */
        cpu_mask_on_heap = true;
        cpu_mask = malloc(cpu_mask_size);
        if (!cpu_mask) {
            ret = -ENOMEM;
            goto out;
        }
    }

    memset(cpu_mask, 0, cpu_mask_size);
    memcpy(cpu_mask, user_mask_ptr, MIN(user_mask_size, cpu_mask_size));

    bool seen_online = false;
    size_t threads_count = g_pal_public_state->topo_info.threads_cnt;
    /* Remove offline cores from mask. */
    for (size_t i = 0; i < GET_CPU_MASK_LEN(); i++) {
        for (size_t j = 0; j < BITS_IN_TYPE(__typeof__(*cpu_mask)); j++) {
            size_t thread_idx = i * BITS_IN_TYPE(__typeof__(*cpu_mask)) + j;
            if (thread_idx >= threads_count
                    || !g_pal_public_state->topo_info.threads[thread_idx].is_online) {
                cpu_mask[i] &= ~(1ul << j);
            }
            if (cpu_mask[i] & (1ul << j)) {
                seen_online = true;
            }
        }
    }

    if (!seen_online) {
        ret = -EINVAL;
        goto out;
    }

    lock(&thread->lock);
    ret = PalThreadSetCpuAffinity(thread->pal_handle, cpu_mask, GET_CPU_MASK_LEN());
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out_unlock;
    }

    memcpy(thread->cpu_affinity_mask, cpu_mask, cpu_mask_size);
    ret = 0;

out_unlock:
    unlock(&thread->lock);
out:
    if (cpu_mask_on_heap)
        free(cpu_mask);
    put_thread(thread);
    return ret;
}

long libos_syscall_sched_getaffinity(pid_t pid, unsigned int user_mask_size,
                                     unsigned long* user_mask_ptr) {
    if (!is_user_memory_writable(user_mask_ptr, user_mask_size)) {
        return -EFAULT;
    }

    if (user_mask_size % sizeof(unsigned long)) {
        return -EINVAL;
    }

    if (user_mask_size < GET_CPU_MASK_LEN() * sizeof(unsigned long)) {
        return -EINVAL;
    }

    struct libos_thread* thread;
    if (pid) {
        thread = lookup_thread(pid);
        if (!thread) {
            return -ESRCH;
        }
    } else {
        thread = get_cur_thread();
        get_thread(thread);
    }

    lock(&thread->lock);
    memcpy(user_mask_ptr, thread->cpu_affinity_mask, GET_CPU_MASK_LEN() * sizeof(unsigned long));
    unlock(&thread->lock);

    put_thread(thread);
    return GET_CPU_MASK_LEN() * sizeof(unsigned long);
}

/* Approx. implementation that returns a random bit that is set from the cpu affinity mask
 * associated with the current calling thread */
long libos_syscall_getcpu(unsigned* cpu, unsigned* node, void* unused_cache) {
    __UNUSED(unused_cache);

    int ret;
    if (cpu && !is_user_memory_writable(cpu, sizeof(*cpu)))
        return -EFAULT;

    if (node && !is_user_memory_writable(node, sizeof(*node)))
        return -EFAULT;

    struct libos_thread* thread = get_cur_thread();

    unsigned long rand_num = 0;
    ret = PalRandomBitsRead(&rand_num, sizeof(rand_num));
    if (ret < 0) {
        return pal_to_unix_errno(ret);
    }

    lock(&thread->lock);
    /* CPU affinity mask is basically an array of unsigned long(s). Below logic randomly selects a
     * bit set from the threads's cpu affinity mask and returns it to the user. */
    size_t num_bits = 0;
    for (size_t i = 0; i < GET_CPU_MASK_LEN(); i++)
        num_bits += count_ulong_bits_set(thread->cpu_affinity_mask[i]);
    assert(num_bits);
    size_t target_bit = rand_num % num_bits;

    unsigned long cpu_current = ULONG_MAX;
    for (size_t i = 0; i < GET_CPU_MASK_LEN(); i++) {
        size_t cnt_bits_set = count_ulong_bits_set(thread->cpu_affinity_mask[i]);
        if (target_bit >= cnt_bits_set) {
            target_bit -= cnt_bits_set;
        } else {
            unsigned long cpumask = thread->cpu_affinity_mask[i];
            /* Mask out `target_bit` lowest bits. */
            while (target_bit--) {
                cpumask &= cpumask - 1;
            }
            assert(cpumask);
            cpu_current = __builtin_ctzl(cpumask) +
                          i * BITS_IN_TYPE(__typeof__(*thread->cpu_affinity_mask));
            break;
        }
    }
    unlock(&thread->lock);

    assert(cpu_current < GET_CPU_MASK_LEN() * BITS_IN_TYPE(__typeof__(*thread->cpu_affinity_mask)));
    assert(g_pal_public_state->topo_info.threads[cpu_current].is_online);

    if (cpu)
        *cpu = cpu_current;

    if (node) {
        size_t core_id = g_pal_public_state->topo_info.threads[cpu_current].core_id;
        *node = g_pal_public_state->topo_info.cores[core_id].node_id;
    }

    return 0;
}
