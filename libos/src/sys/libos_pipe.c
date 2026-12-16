/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * Implementation of system calls "pipe", "pipe2", "mknod", and "mknodat".
 */

#include "libos_accept_driver.h"
#include "libos_flags_conv.h"
#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_table.h"
#include "libos_types.h"
#include "libos_utils.h"
#include "linux_abi/errors.h"
#include "linux_abi/fs.h"
#include "pal.h"
#include "pal_error.h"
#include "perm.h"
#include "stat.h"

static int create_pipes(struct libos_handle* srv, struct libos_handle* cli, int flags, char* name) {
    int ret = 0;
    char uri[PIPE_URI_SIZE];

    PAL_HANDLE hdl0 = NULL; /* server pipe (temporary, waits for connect from hdl2) */
    PAL_HANDLE hdl1 = NULL; /* one pipe end (accepted connect from hdl2) */
    PAL_HANDLE hdl2 = NULL; /* other pipe end (connects to hdl0 and talks to hdl1) */

    ret = create_pipe(name, uri, PIPE_URI_SIZE, &hdl0, /*use_vmid_for_name=*/false);
    if (ret < 0) {
        log_error("pipe creation failure");
        return ret;
    }

    /* The connecting end is opened as a nonblocking (in-progress) PAL attempt,
     * even for a blocking pipe: a blocking PAL connect waits for the pipe
     * handshake, whose accept half only the `PalStreamWaitForClient()` below -
     * on this same thread - can drive, so a blocking connect here could never
     * resolve before the accept call that happens after it returns. With the
     * attempt in flight, the accept call drives the accept side of the
     * rendezvous, and the connecting end's outcome is confirmed afterwards
     * (before the pair is handed out, so nothing about the pair's readiness is
     * deferred to its first use). */
    ret = PalStreamOpen(uri, PAL_ACCESS_RDWR, /*share_flags=*/0, PAL_CREATE_IGNORED,
                        LINUX_OPEN_FLAGS_TO_PAL_OPTIONS(flags) | PAL_OPTION_NONBLOCK,
                        &hdl2);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        log_error("pipe connection failure");
        goto out;
    }

    do {
        ret = PalStreamWaitForClient(hdl0, &hdl1, /*options=*/0);
    } while (ret == PAL_ERROR_INTERRUPTED);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        log_error("pipe acceptance failure");
        goto out;
    }

    /* The accepted end is accept-ready, which means the rendezvous completed;
     * confirm the connecting end's outcome through the PAL wait, whose
     * per-handle handshake wait resolves (or reports the attempt's error)
     * within the PAL's handshake bound. */
    {
        pal_wait_flags_t events     = PAL_WAIT_WRITE;
        pal_wait_flags_t ret_events = 0;
        uint64_t timeout_us         = 0;
        ret = PalStreamsWaitEvents(1, &hdl2, &events, &ret_events, &timeout_us);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            log_error("pipe connection confirmation failure");
            goto out;
        }
        if (ret_events & PAL_WAIT_ERROR) {
            ret = pal_to_unix_errno(PAL_ERROR_CONNFAILED);
            log_error("pipe connection failure");
            goto out;
        }
        if (!(ret_events & PAL_WAIT_WRITE)) {
            ret = -EIO;
            log_error("pipe connection confirmation failure");
            goto out;
        }
    }

    assert(!srv->pal_handle);
    assert(!cli->pal_handle);
    srv->pal_handle = hdl1;
    cli->pal_handle = hdl2;

    assert(!srv->uri);
    assert(!cli->uri);
    srv->uri = strdup(uri);
    cli->uri = strdup(uri);
    if (!srv->uri || !cli->uri) {
        ret = -ENOENT;
        goto out;
    }

    if (flags & O_NONBLOCK) {
        ret = set_handle_nonblocking(cli, /*on=*/true);
        if (ret < 0)
            goto out;

        ret = set_handle_nonblocking(srv, /*on=*/true);
        if (ret < 0) {
            goto out;
        }
    } else {
        /* The connecting end was opened as a nonblocking PAL attempt (see
         * above); restore the blocking mode the caller asked for. The accepted
         * end already carries it (the accept call above applied it). */
        ret = set_handle_nonblocking(cli, /*on=*/false);
        if (ret < 0)
            goto out;
    }

    ret = 0;

out:;
    libos_accept_driver_unregister(hdl0);
    int tmp_ret = PalStreamDelete(hdl0, PAL_DELETE_ALL);
    PalObjectDestroy(hdl0);
    if (ret || tmp_ret) {
        if (hdl1)
            PalObjectDestroy(hdl1);
        if (hdl2)
            PalObjectDestroy(hdl2);

        free(srv->uri);
        srv->uri = NULL;
        free(cli->uri);
        cli->uri = NULL;
    }
    return ret ?: tmp_ret;
}

static void undo_set_fd_handle(int fd) {
    if (fd >= 0) {
        struct libos_handle* hdl = detach_fd_handle(fd, NULL, NULL);
        if (hdl)
            put_handle(hdl);
    }
}

long libos_syscall_pipe2(int* filedes, int flags) {
    int ret = 0;

    if (flags & O_DIRECT) {
        log_warning("libos_syscall_pipe2(): ignoring not supported O_DIRECT flag");
        flags &= ~O_DIRECT;
    }

    if (flags & ~(O_NONBLOCK | O_CLOEXEC)) {
        return -EINVAL;
    }

    if (!is_user_memory_writable(filedes, 2 * sizeof(int)))
        return -EFAULT;

    int vfd1 = -1;
    int vfd2 = -1;

    struct libos_handle* hdl1 = get_new_handle();
    struct libos_handle* hdl2 = get_new_handle();

    if (!hdl1 || !hdl2) {
        ret = -ENOMEM;
        goto out;
    }

    hdl1->type = TYPE_PIPE;
    hdl1->fs = &pipe_builtin_fs;
    hdl1->flags = O_RDONLY;
    hdl1->acc_mode = MAY_READ;

    hdl2->type = TYPE_PIPE;
    hdl2->fs = &pipe_builtin_fs;
    hdl2->flags = O_WRONLY;
    hdl2->acc_mode = MAY_WRITE;

    hdl1->info.pipe.ready_for_ops = true;
    hdl2->info.pipe.ready_for_ops = true;

    ret = create_pipes(hdl1, hdl2, flags, hdl1->info.pipe.name);
    if (ret < 0)
        goto out;

    memcpy(hdl2->info.pipe.name, hdl1->info.pipe.name, sizeof(hdl2->info.pipe.name));

    vfd1 = set_new_fd_handle(hdl1, flags & O_CLOEXEC ? FD_CLOEXEC : 0, NULL);
    if (vfd1 < 0) {
        ret = vfd1;
        goto out;
    }

    vfd2 = set_new_fd_handle(hdl2, flags & O_CLOEXEC ? FD_CLOEXEC : 0, NULL);
    if (vfd2 < 0) {
        ret = vfd2;
        goto out;
    }

    filedes[0] = vfd1;
    filedes[1] = vfd2;

    ret = 0;
out:
    if (ret < 0) {
        undo_set_fd_handle(vfd1);
        undo_set_fd_handle(vfd2);
    }
    if (hdl1)
        put_handle(hdl1);
    if (hdl2)
        put_handle(hdl2);
    return ret;
}

long libos_syscall_pipe(int* filedes) {
    return libos_syscall_pipe2(filedes, 0);
}

long libos_syscall_mknodat(int dirfd, const char* pathname, mode_t mode, dev_t dev) {
    int ret = 0;
    __UNUSED(dev);

    /* corner case of regular file: emulate via open() + close() */
    if (!(mode & S_IFMT) || S_ISREG(mode)) {
        mode &= ~S_IFREG;
        /* FIXME: Gramine assumes that file is at least readable by owner, in particular, see
         *        unlink() emulation that uses PalStreamOpen(). We change empty mode to readable
         *        by user here to allow a consequent unlink. Was detected on LTP mknod tests. */
        int fd = libos_syscall_openat(dirfd, pathname, O_CREAT | O_EXCL, mode ?: PERM_r________);
        if (fd < 0)
            return fd;
        return libos_syscall_close(fd);
    }

    int vfd1 = -1;
    int vfd2 = -1;

    struct libos_handle* hdl1 = NULL;
    struct libos_handle* hdl2 = NULL;

    if (!S_ISFIFO(mode))
        return -EINVAL;

    if (!is_user_string_readable(pathname))
        return -EFAULT;

    if (pathname[0] == '\0')
        return -ENOENT;

    /* add named pipe as a pseudo entry to file system (relative to dfd) */
    struct libos_dentry* dir  = NULL;
    struct libos_dentry* dent = NULL;

    if (*pathname != '/' && (ret = get_dirfd_dentry(dirfd, &dir)) < 0)
        return ret;

    lock(&g_dcache_lock);
    ret = path_lookupat(dir, pathname, LOOKUP_NO_FOLLOW | LOOKUP_CREATE, &dent);
    if (ret < 0) {
        goto out;
    }

    if (dent->inode) {
        ret = -EEXIST;
        goto out;
    }

    /* create two pipe ends */
    hdl1 = get_new_handle();
    hdl2 = get_new_handle();

    if (!hdl1 || !hdl2) {
        ret = -ENOMEM;
        goto out;
    }

    /* HACK: We associate these temporary handles with `dent`, so that `dent` gets checkpointed and
     * the child process sees it (since we do not checkpoint the whole dentry tree at the moment) */

    hdl1->type = TYPE_PIPE;
    hdl1->fs = &fifo_builtin_fs;
    hdl1->flags = O_RDONLY;
    hdl1->acc_mode = MAY_READ;
    get_dentry(dent);
    hdl1->dentry = dent;

    hdl2->type = TYPE_PIPE;
    hdl2->fs = &fifo_builtin_fs;
    hdl2->flags = O_WRONLY;
    hdl2->acc_mode = MAY_WRITE;
    get_dentry(dent);
    hdl2->dentry = dent;

    /* FIFO must be open'ed to start read/write operations, mark as not ready */
    hdl1->info.pipe.ready_for_ops = false;
    hdl2->info.pipe.ready_for_ops = false;

    /* FIFO pipes are created in blocking mode; they will be changed to non-blocking if open()'ed
     * in non-blocking mode later (see fifo_open) */
    ret = create_pipes(hdl1, hdl2, /*flags=*/0, hdl1->info.pipe.name);
    if (ret < 0)
        goto out;

    memcpy(hdl2->info.pipe.name, hdl1->info.pipe.name, sizeof(hdl2->info.pipe.name));

    /* assign virtual FDs to both handles; ideally FDs must be assigned during open(<named-pipe>)
     * but then checkpointing after mknod() would not migrate the prepared hdl1 and hdl2; also FDs
     * are easier to bind to dentry created here */
    vfd1 = set_new_fd_handle(hdl1, /*fd_flags=*/0, NULL);
    if (vfd1 < 0) {
        ret = vfd1;
        goto out;
    }

    vfd2 = set_new_fd_handle(hdl2, /*fd_flags=*/0, NULL);
    if (vfd2 < 0) {
        ret = vfd2;
        goto out;
    }

    /* set up the dentry for FIFO */
    ret = fifo_setup_dentry(dent, mode & ~S_IFMT, vfd1, vfd2);
    if (ret < 0)
        goto out;

    ret = 0;
out:
    unlock(&g_dcache_lock);
    if (ret < 0) {
        undo_set_fd_handle(vfd1);
        undo_set_fd_handle(vfd2);
    }
    if (dir)
        put_dentry(dir);
    if (dent)
        put_dentry(dent);
    if (hdl1)
        put_handle(hdl1);
    if (hdl2)
        put_handle(hdl2);
    return ret;
}

long libos_syscall_mknod(const char* pathname, mode_t mode, dev_t dev) {
    return libos_syscall_mknodat(AT_FDCWD, pathname, mode, dev);
}
