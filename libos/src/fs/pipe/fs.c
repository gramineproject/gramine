/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * This file contains code for implementation of `pipe` and `fifo` filesystems.
 *
 * Named pipes (`fifo`) are implemented as special dentries/inodes in the filesystem, with `fs`
 * fields overriden to `fifo_builtin_fs`.
 *
 * - We create two temporary handles for read and write end of pipe, with corresponding PAL handles,
 *   and put them in process FD table (see `libos_pipe.c`)
 * - We create an inode for the named pipe, and store both FDs with it (`struct fifo_data`)
 * - When opening a file for reading or writing, we retrieve one of the temporary handles and
 *   transfer the PAL handle to a newly initialized handle.
 *
 * Note that each end of a named pipe can only be retrieved once.
 *
 * It would be better to store the temporary handles directly, without allocating FDs for them.
 * However, using FDs makes it easier to checkpoint a named pipe.
 */

#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_inproc.h"
#include "libos_internal.h"
#include "libos_lock.h"
#include "libos_process.h"
#include "libos_signal.h"
#include "libos_thread.h"
#include "linux_abi/errors.h"
#include "linux_abi/fs.h"
#include "pal.h"
#include "perm.h"
#include "stat.h"

struct fifo_data {
    int fd_read;
    int fd_write;
};

static int fifo_icheckpoint(struct libos_inode* inode, void** out_data, size_t* out_size) {
    assert(locked(&inode->lock));

    struct fifo_data* fifo_data = inode->data;
    struct fifo_data* fifo_data_cp = malloc(sizeof(*fifo_data_cp));
    if (!fifo_data_cp)
        return -ENOMEM;

    fifo_data_cp->fd_read = fifo_data->fd_read;
    fifo_data_cp->fd_write = fifo_data->fd_write;

    *out_data = fifo_data_cp;
    *out_size = sizeof(*fifo_data_cp);
    return 0;
}

static int fifo_irestore(struct libos_inode* inode, void* data) {
    /* Use the data from checkpoint blob directly */
    inode->data = data;
    return 0;
}

int fifo_setup_dentry(struct libos_dentry* dent, mode_t perm, int fd_read, int fd_write) {
    assert(locked(&g_dcache_lock));
    assert(!dent->inode);

    struct libos_inode* inode = get_new_inode(dent->mount, S_IFIFO, perm);
    if (!inode)
        return -ENOMEM;

    struct fifo_data* fifo_data = malloc(sizeof(*fifo_data));
    if (!fifo_data) {
        put_inode(inode);
        return -ENOMEM;
    }
    fifo_data->fd_read = fd_read;
    fifo_data->fd_write = fd_write;

    inode->fs = &fifo_builtin_fs;
    inode->data = fifo_data;

    dent->inode = inode;

    return 0;
}

static void fill_pipe_stat(struct stat* stat) {
    memset(stat, 0, sizeof(*stat));

    struct libos_thread* thread = get_cur_thread();
    stat->st_uid     = (uid_t)thread->uid;
    stat->st_gid     = (gid_t)thread->gid;
    stat->st_mode    = PERM_rw_______ | S_IFIFO;
}

static ssize_t pipe_read(struct libos_handle* hdl, void* buf, size_t count, file_off_t* pos) {
    assert(hdl->type == TYPE_PIPE);
    __UNUSED(pos);

    if (!hdl->info.pipe.ready_for_ops)
        return -EACCES;

    if (inproc_is_enabled() && !(hdl->flags & O_NONBLOCK)) {
        /* A blocking pipe read is a scheduler yield point (patch 0005, design
         * section 5.6): wait for readiness through the in-enclave accounting
         * instead of blocking inside the PAL. */
        int wret = inproc_wait_stream(hdl->pal_handle, PAL_WAIT_READ, hdl->info.pipe.name);
        if (wret < 0)
            return wret;
    }

    inproc_prepare_pal_buffer(buf, count, /*writable=*/true);
    size_t orig_count = count;
    int ret = PalStreamRead(hdl->pal_handle, 0, &count, buf);
    ret = pal_to_unix_errno(ret);
    if (ret == 0 && count > 0)
        /* A successful read frees pipe space: a release event for
         * this pipe's write waiters (patch 0005, release-order
         * stamping). */
        inproc_stream_released(hdl->pal_handle, hdl->info.pipe.name, PAL_WAIT_WRITE);
    maybe_epoll_et_trigger(hdl, ret, /*in=*/true, ret == 0 ? count < orig_count : false);
    if (ret < 0) {
        return ret;
    }

    return (ssize_t)count;
}

static ssize_t pipe_write(struct libos_handle* hdl, const void* buf, size_t count,
                          file_off_t* pos) {
    assert(hdl->type == TYPE_PIPE);
    __UNUSED(pos);

    if (!hdl->info.pipe.ready_for_ops)
        return -EACCES;

    if (inproc_is_enabled() && !(hdl->flags & O_NONBLOCK)) {
        int wret = inproc_wait_stream(hdl->pal_handle, PAL_WAIT_WRITE, hdl->info.pipe.name);
        if (wret < 0)
            return wret;
    }

    inproc_prepare_pal_buffer(buf, count, /*writable=*/false);
    size_t orig_count = count;
    int ret = PalStreamWrite(hdl->pal_handle, 0, &count, (void*)buf);
    ret = pal_to_unix_errno(ret);
    if (ret == 0 && count > 0)
        /* A successful write is the release event for this pipe's
         * read waiters (patch 0005, release-order stamping). */
        inproc_stream_released(hdl->pal_handle, hdl->info.pipe.name, PAL_WAIT_READ);
    maybe_epoll_et_trigger(hdl, ret, /*in=*/false, ret == 0 ? count < orig_count : false);
    if (ret < 0) {
        if (ret == -EPIPE) {
            siginfo_t info = {
                .si_signo = SIGPIPE,
                .si_pid = g_process.pid,
                .si_code = SI_USER,
            };
            if (kill_current_proc(&info) < 0) {
                log_error("pipe_write: failed to deliver a signal");
            }
        }
        return ret;
    }

    return (ssize_t)count;
}

static int pipe_hstat(struct libos_handle* hdl, struct stat* stat) {
    __UNUSED(hdl);
    fill_pipe_stat(stat);
    return 0;
}

static int pipe_setflags(struct libos_handle* handle, unsigned int flags, unsigned int mask) {
    assert(mask != 0);
    assert((flags & ~mask) == 0);

    /* TODO: what is this check? Why it has no locking? */
    if (!handle->pal_handle)
        return 0;

    if (!WITHIN_MASK(flags, O_NONBLOCK)) {
        return -EINVAL;
    }

    lock(&handle->lock);

    PAL_STREAM_ATTR attr;
    int ret = PalStreamAttributesQueryByHandle(handle->pal_handle, &attr);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    bool nonblocking = flags & O_NONBLOCK;
    if (attr.nonblocking != nonblocking) {
        attr.nonblocking = nonblocking;
        ret = PalStreamAttributesSetByHandle(handle->pal_handle, &attr);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }
    }

    handle->flags = (handle->flags & ~mask) | flags;
    ret = 0;

out:
    unlock(&handle->lock);
    return ret;
}

static int fifo_open(struct libos_handle* hdl, struct libos_dentry* dent, int flags) {
    assert(locked(&g_dcache_lock));
    assert(dent->inode);

    struct fifo_data* fifo_data = dent->inode->data;

    /* FIXME: man 7 fifo says "[with non-blocking flag], opening for write-only fails with ENXIO
     *        unless the other end has already been opened". We cannot enforce this failure since
     *        Gramine doesn't know whether the other process already opened this FIFO. */

    if ((flags & O_ACCMODE) == O_RDWR) {
        /* POSIX disallows FIFOs opened for read-write, but Linux allows it. We must choose only
         * one end (read or write) in our emulation, so we treat such FIFOs as read-only. This
         * covers most apps seen in the wild (in particular, LTP apps). */
        log_warning("FIFO (named pipe) '%s' cannot be opened in read-write mode in Gramine. "
                    "Treating it as read-only.", dent->mount->path);
        flags = (flags & ~O_ACCMODE) | O_RDONLY;
    }

    int fd;

    lock(&dent->inode->lock);
    if (flags & O_WRONLY) {
        fd = fifo_data->fd_write;
        fifo_data->fd_write = -1;
    } else {
        fd = fifo_data->fd_read;
        fifo_data->fd_read = -1;
    }
    unlock(&dent->inode->lock);

    if (fd == -1) {
        /* fd is invalid, happens if app tries to open the same FIFO end twice; this is ok in
         * normal Linux but Gramine uses TLS-encrypted pipes which are inherently point-to-point;
         * if this changes, should remove this error case (see GitHub issue #1417) */
        return -EOPNOTSUPP;
    }

    struct libos_handle* fifo_hdl = get_fd_handle(fd, /*fd_flags=*/NULL, /*map=*/NULL);
    if (!fifo_hdl) {
        return -ENOENT;
    }

    if (flags & O_NONBLOCK) {
        /* FIFOs were created in blocking mode (see libos_syscall_mknodat), change their
         * attributes. */
        int ret = pipe_setflags(fifo_hdl, flags & O_NONBLOCK, O_NONBLOCK);
        if (ret < 0) {
            put_handle(fifo_hdl);
            return ret;
        }
    }

    /* rewire new hdl to contents of intermediate FIFO hdl */
    assert(fifo_hdl->type == TYPE_PIPE);
    assert(fifo_hdl->uri);
    assert(fifo_hdl->acc_mode == ACC_MODE(flags & O_ACCMODE));

    hdl->type       = fifo_hdl->type;
    hdl->info       = fifo_hdl->info;
    hdl->pal_handle = fifo_hdl->pal_handle;

    hdl->uri = strdup(fifo_hdl->uri);
    if (!hdl->uri)
        return -ENOMEM;

    hdl->info.pipe.ready_for_ops = true;

    fifo_hdl->pal_handle = NULL; /* ownership of PAL handle is transferred to hdl */

    /* can remove intermediate FIFO hdl and its fd now */
    struct libos_handle* tmp = detach_fd_handle(fd, NULL, NULL);
    assert(tmp == fifo_hdl);
    put_handle(tmp);      /* matches detach_fd_handle() */
    put_handle(fifo_hdl); /* matches get_fd_handle() */

    return 0;
}

static int fifo_stat(struct libos_dentry* dent, struct stat* stat) {
    __UNUSED(dent);
    fill_pipe_stat(stat);
    return 0;
}

static struct libos_fs_ops pipe_fs_ops = {
    .read     = &pipe_read,
    .write    = &pipe_write,
    .hstat    = &pipe_hstat,
    .setflags = &pipe_setflags,
};

static struct libos_fs_ops fifo_fs_ops = {
    .read     = &pipe_read,
    .write    = &pipe_write,
    .hstat    = &pipe_hstat,
    .setflags = &pipe_setflags,
};

static struct libos_d_ops fifo_d_ops = {
    .open        = &fifo_open,
    .stat        = &fifo_stat,
    .icheckpoint = &fifo_icheckpoint,
    .irestore    = &fifo_irestore,
};

struct libos_fs pipe_builtin_fs = {
    .name   = "pipe",
    .fs_ops = &pipe_fs_ops,
};

struct libos_fs fifo_builtin_fs = {
    .name   = "fifo",
    .fs_ops = &fifo_fs_ops,
    .d_ops  = &fifo_d_ops,
};
