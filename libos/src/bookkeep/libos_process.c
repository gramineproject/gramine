/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2020 Intel Corporation
 *                    Borys Popławski <borysp@invisiblethingslab.com>
 */

#include "api.h"
#include "libos_checkpoint.h"
#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_lock.h"
#include "libos_process.h"
#include "libos_rwlock.h"
#include "libos_signal.h"
#include "libos_thread.h"
#include "list.h"

typedef bool (*child_cmp_t)(const struct libos_child_process*, unsigned long);

struct libos_process g_init_process = { .pid = 0 };
struct libos_rwlock g_process_id_lock;

/* Process registry (patch 0005): all live processes of this LibOS instance. */
static LISTP_TYPE(libos_process) g_process_registry = LISTP_INIT;
static struct libos_lock g_process_registry_lock;
static bool g_process_registry_ready = false;

struct libos_process* get_cur_process(void) {
    struct libos_thread* cur_thread = get_cur_thread();
    if (cur_thread && cur_thread->process) {
        return cur_thread->process;
    }
    return &g_init_process;
}

int register_process(struct libos_process* proc) {
    assert(g_process_registry_ready);
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_process_registry, registry_list) {
        if (p == proc) {
            unlock(&g_process_registry_lock);
            return 0;
        }
    }
    LISTP_ADD(proc, &g_process_registry, registry_list);
    unlock(&g_process_registry_lock);
    return 0;
}

void unregister_process(struct libos_process* proc) {
    assert(g_process_registry_ready);
    lock(&g_process_registry_lock);
    LISTP_DEL(proc, &g_process_registry, registry_list);
    unlock(&g_process_registry_lock);
}

struct libos_process* lookup_process_by_pid(IDTYPE pid) {
    struct libos_process* ret = NULL;
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_process_registry, registry_list) {
        if (p->pid == pid) {
            ret = p;
            break;
        }
    }
    unlock(&g_process_registry_lock);
    return ret;
}

/* Exited-process registry (patch 0005): objects of processes that exited in this
 * instance, kept for the lifetime of the instance (the objects are never freed). */
static LISTP_TYPE(libos_process) g_exited_process_registry = LISTP_INIT;

void register_exited_process(struct libos_process* proc) {
    assert(g_process_registry_ready);
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_exited_process_registry, registry_list) {
        if (p == proc) {
            unlock(&g_process_registry_lock);
            return;
        }
    }
    LISTP_ADD(proc, &g_exited_process_registry, registry_list);
    unlock(&g_process_registry_lock);
}

struct libos_process* lookup_exited_process_by_pid(IDTYPE pid) {
    struct libos_process* ret = NULL;
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_exited_process_registry, registry_list) {
        if (p->pid == pid) {
            ret = p;
            break;
        }
    }
    unlock(&g_process_registry_lock);
    return ret;
}

struct zombie_scan_ctx {
    IDTYPE pid;
    bool found;
};

static int zombie_scan_cb(struct libos_process* proc, void* arg) {
    struct zombie_scan_ctx* ctx = arg;
    lock(&proc->children_lock);
    struct libos_child_process* zombie;
    LISTP_FOR_EACH_ENTRY(zombie, &proc->zombies, list) {
        if (zombie->pid == ctx->pid) {
            ctx->found = true;
            break;
        }
    }
    unlock(&proc->children_lock);
    return ctx->found ? 1 : 0;
}

bool process_is_unreaped_zombie(IDTYPE pid) {
    struct zombie_scan_ctx ctx = { .pid = pid, .found = false };
    for_each_process(zombie_scan_cb, &ctx);
    return ctx.found;
}

struct libos_process* lookup_process_by_vmid(IDTYPE vmid) {
    struct libos_process* ret = NULL;
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_process_registry, registry_list) {
        if (p->vmid == vmid) {
            ret = p;
            break;
        }
    }
    unlock(&g_process_registry_lock);
    return ret;
}

int for_each_process(int (*cb)(struct libos_process* proc, void* arg), void* arg) {
    int ret = 0;
    lock(&g_process_registry_lock);
    struct libos_process* p;
    LISTP_FOR_EACH_ENTRY(p, &g_process_registry, registry_list) {
        ret = cb(p, arg);
        if (ret) {
            break;
        }
    }
    unlock(&g_process_registry_lock);
    return ret;
}

struct libos_process* alloc_process_object(void) {
    struct libos_process* proc = calloc(1, sizeof(*proc));
    if (!proc) {
        return NULL;
    }

    if (!create_lock(&proc->children_lock) || !create_lock(&proc->fs_lock)
            || !create_lock(&proc->signal_queue_lock) || !create_lock(&proc->brk_lock)) {
        /* Init-time style failure handling: process creation fails as a whole. */
        free(proc);
        return NULL;
    }
    spinlock_init(&proc->real_itimer_lock);

    INIT_LISTP(&proc->children);
    INIT_LISTP(&proc->zombies);
    INIT_LIST_HEAD(proc, registry_list);
    INIT_LIST_HEAD(proc, wait_list);
    proc->wait_queue = NULL;
    /* default Linux umask */
    proc->umask = 0022;
    return proc;
}

void free_process_object(struct libos_process* proc) {
    assert(LIST_EMPTY(proc, registry_list));
    if (lock_created(&proc->children_lock)) {
        destroy_lock(&proc->children_lock);
    }
    if (lock_created(&proc->fs_lock)) {
        destroy_lock(&proc->fs_lock);
    }
    if (lock_created(&proc->signal_queue_lock)) {
        destroy_lock(&proc->signal_queue_lock);
    }
    if (lock_created(&proc->brk_lock)) {
        destroy_lock(&proc->brk_lock);
    }
    if (proc->gate_event) {
        PalObjectDestroy(proc->gate_event);
        proc->gate_event = NULL;
    }
    if (proc->preempt_event) {
        PalObjectDestroy(proc->preempt_event);
        proc->preempt_event = NULL;
    }
    free(proc->cmdline);
    free(proc);
}

int init_process(void) {
    /* If init_* function fails, then the whole process should die, so we do not need to clean-up
     * on errors. */
    if (!rwlock_create(&g_process_id_lock)) {
        return -ENOMEM;
    }

    if (!g_process_registry_ready) {
        if (!create_lock(&g_process_registry_lock)) {
            return -ENOMEM;
        }
        g_process_registry_ready = true;
    }
    INIT_LIST_HEAD(&g_init_process, registry_list);
    INIT_LIST_HEAD(&g_init_process, wait_list);
    if (register_process(&g_init_process) < 0) {
        return -ENOMEM;
    }

    if (g_init_process.pid) {
        /* `g_init_process` is already initialized, e.g. via checkpointing code. */
        return 0;
    }

    if (!create_lock(&g_init_process.children_lock)) {
        return -ENOMEM;
    }
    if (!create_lock(&g_init_process.fs_lock)) {
        return -ENOMEM;
    }
    spinlock_init(&g_init_process.real_itimer_lock);

    /* `pid` and `pgid` are initialized together with the first thread. */
    g_init_process.ppid = 0;

    g_init_process.sid = 0;

    INIT_LISTP(&g_init_process.children);
    INIT_LISTP(&g_init_process.zombies);

    g_init_process.wait_queue = NULL;

    /* default Linux umask */
    g_init_process.umask = 0022;

    lock(&g_dcache_lock);
    /* Temporarily set `root` to `g_dentry_root`. It will be updated if necessary in
     * `init_mount_root`. */
    g_init_process.root = g_dentry_root;
    get_dentry(g_init_process.root);
    /* Temporarily set `cwd` to `g_dentry_root`. It will be updated if necessary in `init_mount`. */
    g_init_process.cwd = g_dentry_root;
    get_dentry(g_init_process.cwd);
    unlock(&g_dcache_lock);

    /* `g_init_process.exec` will be initialized later on (in `init_important_handles`). */
    g_init_process.exec = NULL;

    return 0;
}

int init_process_cmdline(const char* const* argv) {
    size_t size = 0;

    for (const char* const* a = argv; *a; a++) {
        size += strlen(*a) + 1;
    }

    char* cmdline = calloc(1, size);
    if (!cmdline) {
        return -ENOMEM;
    }

    size = 0;
    for (const char* const* a = argv; *a; a++) {
        memcpy(cmdline + size, *a, strlen(*a));
        size += strlen(*a) + 1;
    }

    g_process.cmdline = cmdline;
    /* The command line arguments passed are stored in /proc/self/cmdline as part of the proc fs.
     * They are not separated by space, but by NUL instead. So, it is essential to maintain the
     * cmdline_size also as a member here. */
    g_process.cmdline_size = size;

    return 0;
}

struct libos_child_process* create_child_process(void) {
    struct libos_child_process* child = calloc(1, sizeof(*child));
    if (!child) {
        return NULL;
    }

    INIT_LIST_HEAD(child, list);

    return child;
}

void destroy_child_process(struct libos_child_process* child) {
    assert(LIST_EMPTY(child, list));

    free(child);
}

void add_child_process(struct libos_child_process* child) {
    assert(LIST_EMPTY(child, list));
    lock(&g_process.children_lock);
    LISTP_ADD(child, &g_process.children, list);
    unlock(&g_process.children_lock);
}

static bool cmp_child_by_vmid(const struct libos_child_process* child, unsigned long arg) {
    IDTYPE vmid = (IDTYPE)arg;
    return child->vmid == vmid;
}

static bool cmp_child_by_pid(const struct libos_child_process* child, unsigned long arg) {
    IDTYPE pid = (IDTYPE)arg;
    return child->pid == pid;
}

static bool mark_child_exited_in(struct libos_process* parent, child_cmp_t child_cmp,
                                 unsigned long arg, IDTYPE child_uid, int exit_code,
                                 int signal) {
    bool ret = false;
    int parent_signal = 0;
    IDTYPE child_pid = 0;
    struct libos_thread_queue* wait_queue = NULL;
    bool parent_is_current = parent == get_cur_process();

    lock(&parent->children_lock);

    struct libos_child_process* child = NULL;
    struct libos_child_process* tmp = NULL;
    LISTP_FOR_EACH_ENTRY_SAFE(child, tmp, &parent->children, list) {
        if (child_cmp(child, arg)) {
            child->exit_code = exit_code;
            child->term_signal = signal;
            child->uid = child_uid;

            LISTP_DEL(child, &parent->children, list);
            /* TODO: if SIGCHLD is ignored or has SA_NOCLDWAIT flag set, then the child should not
             * become a zombie. */
            LISTP_ADD(child, &parent->zombies, list);

            parent_signal = child->child_termination_signal;
            child_pid = child->pid;

            wait_queue = parent->wait_queue;
            parent->wait_queue = NULL;

            ret = true;
            break;
        }
    }

    /* We send signal to the parent process while still holding the lock, so that no thread is
     * able to see 0 pending signals but still get an exited child info. */
    if (parent_signal) {
        siginfo_t info = {0};
        info.si_signo = parent_signal;
        info.si_pid = child_pid;
        info.si_uid = child_uid;
        fill_siginfo_code_and_status(&info, signal, exit_code);
        int x;
        if (parent_is_current) {
            x = kill_current_proc(&info);
        } else {
            /* The parent is not running: appending to its signal queue (LibOS data) is
             * safe, delivery happens when the parent becomes active (patch 0005). */
            x = append_process_signal_to(parent, &info);
        }
        if (x < 0) {
            log_error("Sending child death signal failed: %d!", x);
        }
    }

    if (wait_queue && !parent_is_current) {
        /* The waiters must not be woken while their process is inactive: on wakeup they
         * would complete `wait4`/`waitid` and write results into the execution window,
         * which currently holds another process's image. Defer the wakeup; the
         * scheduler processes `deferred_wait_queue` when the parent becomes active. */
        if (parent->deferred_wait_queue) {
            struct libos_thread_queue* tail = parent->deferred_wait_queue;
            while (tail->next) {
                tail = tail->next;
            }
            tail->next = wait_queue;
        } else {
            parent->deferred_wait_queue = wait_queue;
        }
        wait_queue = NULL;
    }

    unlock(&parent->children_lock);

    while (wait_queue) {
        struct libos_thread_queue* next = wait_queue->next;
        struct libos_thread* thread = wait_queue->thread;
        __atomic_store_n(&wait_queue->in_use, false, __ATOMIC_RELEASE);
        /* In theory the atomic release store above does not prevent hoisting of code to before it.
         * Here we rely on the order: first store to `in_use`, then wake the thread. Let's add
         * a compiler barrier to prevent compiler from messing with this (e.g. if `thread_wakeup`
         * gets inlined). */
        COMPILER_BARRIER();
        thread_wakeup(thread);
        put_thread(thread);
        wait_queue = next;
    }

    return ret;
}

bool mark_child_exited_by_vmid(IDTYPE vmid, IDTYPE child_uid, int exit_code, int signal) {
    return mark_child_exited_in(get_cur_process(), cmp_child_by_vmid, (unsigned long)vmid,
                                child_uid, exit_code, signal);
}

bool mark_child_exited_by_pid(IDTYPE pid, IDTYPE child_uid, int exit_code, int signal) {
    return mark_child_exited_in(get_cur_process(), cmp_child_by_pid, (unsigned long)pid,
                                child_uid, exit_code, signal);
}

bool mark_child_exited_in_process(struct libos_process* parent, IDTYPE pid, IDTYPE child_uid,
                                  int exit_code, int signal) {
    return mark_child_exited_in(parent, cmp_child_by_pid, (unsigned long)pid, child_uid,
                                exit_code, signal);
}

bool is_zombie_process(IDTYPE pid) {
    bool found = false;
    lock(&g_process.children_lock);

    struct libos_child_process* zombie;
    LISTP_FOR_EACH_ENTRY(zombie, &g_process.zombies, list) {
        if (zombie->pid == pid) {
            found = true;
            goto out;
        }
    }

out:
    unlock(&g_process.children_lock);
    return found;
}

BEGIN_CP_FUNC(process_description) {
    __UNUSED(size);
    __UNUSED(objp);
    assert(size == sizeof(struct libos_process));

    struct libos_process* process = (struct libos_process*)obj;

    size_t children_count = 0;
    size_t zombies_count = 0;
    struct libos_child_process* child = NULL;
    LISTP_FOR_EACH_ENTRY(child, &process->children, list) {
        ++children_count;
    }
    struct libos_child_process* zombie = NULL;
    LISTP_FOR_EACH_ENTRY(zombie, &process->zombies, list) {
        ++zombies_count;
    }

    size_t off = ADD_CP_OFFSET(sizeof(struct libos_process) + sizeof(children_count)
                               + children_count * sizeof(*child)
                               + sizeof(zombies_count)
                               + zombies_count * sizeof(*zombie));
    char* data_ptr = (char*)(base + off);
    struct libos_process* new_process = (struct libos_process*)data_ptr;
    data_ptr += sizeof(*new_process);

    memset(new_process, '\0', sizeof(*new_process));

    new_process->pid = process->pid;
    new_process->ppid = process->ppid;
    new_process->pgid = process->pgid;
    new_process->sid = process->sid;

    /* copy cmdline (used by /proc/[pid]/cmdline) from the current process */
    char* new_cmdline = (char*)(base + ADD_CP_OFFSET(g_process.cmdline_size));
    memcpy(new_cmdline, g_process.cmdline, g_process.cmdline_size);
    new_process->cmdline = new_cmdline;
    new_process->cmdline_size = g_process.cmdline_size;

    DO_CP_MEMBER(dentry, process, new_process, root);
    DO_CP_MEMBER(dentry, process, new_process, cwd);
    new_process->umask = process->umask;

    DO_CP_MEMBER(handle, process, new_process, exec);

    INIT_LISTP(&new_process->children);
    INIT_LISTP(&new_process->zombies);

    clear_lock(&new_process->fs_lock);
    clear_lock(&new_process->children_lock);

    *(size_t*)data_ptr = children_count;
    data_ptr += sizeof(size_t);
    struct libos_child_process* children = (struct libos_child_process*)data_ptr;
    data_ptr += children_count * sizeof(*children);
    size_t i = 0;
    LISTP_FOR_EACH_ENTRY(child, &process->children, list) {
        children[i] = *child;
        INIT_LIST_HEAD(&children[i], list);
        i++;
    }

    assert(i == children_count);

    *(size_t*)data_ptr = zombies_count;
    data_ptr += sizeof(size_t);
    struct libos_child_process* zombies = (struct libos_child_process*)data_ptr;
    data_ptr += zombies_count * sizeof(*zombies);
    i = 0;
    LISTP_FOR_EACH_ENTRY(zombie, &process->zombies, list) {
        zombies[i] = *zombie;
        INIT_LIST_HEAD(&zombies[i], list);
        i++;
    }

    assert(i == zombies_count);

    ADD_CP_FUNC_ENTRY(off);
}
END_CP_FUNC(process_description)

BEGIN_RS_FUNC(process_description) {
    struct libos_process* process = (void*)(base + GET_CP_FUNC_ENTRY());
    __UNUSED(offset);

    CP_REBASE(process->root);
    CP_REBASE(process->cwd);
    CP_REBASE(process->exec);
    CP_REBASE(process->cmdline);

    if (process->exec) {
        get_handle(process->exec);
    }
    if (process->root) {
        get_dentry(process->root);
    }
    if (process->cwd) {
        get_dentry(process->cwd);
    }

    if (!create_lock(&process->fs_lock)) {
        return -ENOMEM;
    }
    if (!create_lock(&process->children_lock)) {
        destroy_lock(&process->fs_lock);
        return -ENOMEM;
    }
    /* We never checkpoint any thread wait queues, since after clone/execve there is only one thread
     * and by definition it is not waiting. */
    process->wait_queue = NULL;

    INIT_LISTP(&process->children);
    INIT_LISTP(&process->zombies);

    char* data_ptr = (char*)process + sizeof(*process);
    size_t children_count = *(size_t*)data_ptr;
    data_ptr += sizeof(children_count);
    struct libos_child_process* children = (struct libos_child_process*)data_ptr;
    data_ptr += children_count * sizeof(*children);
    for (size_t i = 0; i < children_count; i++) {
        LISTP_ADD_TAIL(&children[i], &process->children, list);
    }

    size_t zombies_count = *(size_t*)data_ptr;
    data_ptr += sizeof(zombies_count);
    struct libos_child_process* zombies = (struct libos_child_process*)data_ptr;
    data_ptr += zombies_count * sizeof(*zombies);
    for (size_t i = 0; i < zombies_count; i++) {
        LISTP_ADD_TAIL(&zombies[i], &process->zombies, list);
    }

    g_process = *process;
#ifdef DEBUG
    memset(process, '\xcc', sizeof(*process));
#endif
}
END_RS_FUNC(process_description)
