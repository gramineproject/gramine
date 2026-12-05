/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * Implementation of system calls "readv" and "writev".
 */

#include "libos_fs.h"
#include "libos_handle.h"
#include "libos_internal.h"
#include "libos_table.h"
#include "linux_abi/errors.h"

/* TODO: `readv` and `writev` syscalls below are not correctly atomic if the implementation does not
 * provide `.readv` and `.writev` callbacks and does not use file position (`hdl->pos`). This most
 * notably affects pipes. */

long libos_syscall_readv(unsigned long fd, struct iovec* vec, unsigned long vlen) {
    int ret = 0;

    struct libos_handle* hdl = get_fd_handle(fd, NULL, NULL);
    if (!hdl)
        return -EBADF;

    if (hdl->type == TYPE_PATH || !(hdl->acc_mode & MAY_READ)) {
        ret = -EBADF;
        goto out_no_unlock;
    }

    const struct libos_fs_ops* ops = hdl->fs ? hdl->fs->fs_ops : NULL;
    if (!ops) {
        ret = -EACCES;
        goto out_no_unlock;
    }
    if (!hdl->is_dir && !ops->readv && !ops->read) {
        ret = -EINVAL;
        goto out_no_unlock;
    }

    size_t arr_size;
    if (__builtin_mul_overflow(sizeof(*vec), vlen, &arr_size)) {
        ret = -EINVAL;
        goto out_no_unlock;
    }
    if (!is_user_memory_readable(vec, arr_size)) {
        ret = -EINVAL;
        goto out_no_unlock;
    }

    for (size_t i = 0; i < vlen; i++) {
        if (vec[i].iov_base) {
            if (!access_ok(vec[i].iov_base, vec[i].iov_len)) {
                ret = -EINVAL;
                goto out_no_unlock;
            }
            if (!is_user_memory_writable(vec[i].iov_base, vec[i].iov_len)) {
                ret = -EFAULT;
                goto out_no_unlock;
            }
        }
    }

    maybe_lock_pos_handle(hdl);

    if (hdl->is_dir) {
        ret = -EISDIR;
        goto out;
    }

    if (ops->readv) {
        ret = ops->readv(hdl, vec, vlen, &hdl->pos);
        goto out;
    }

    ssize_t bytes = 0;
    for (size_t i = 0; i < vlen; i++) {
        if (!vec[i].iov_base)
            continue;

        ssize_t b_vec = ops->read(hdl, vec[i].iov_base, vec[i].iov_len, &hdl->pos);
        if (b_vec < 0) {
            ret = bytes ?: b_vec;
            goto out;
        }

        bytes += b_vec;
    }

    ret = bytes;
out:
    maybe_unlock_pos_handle(hdl);
out_no_unlock:
    put_handle(hdl);
    if (ret == -EINTR) {
        ret = -ERESTARTSYS;
    }
    return ret;
}

long libos_syscall_writev(unsigned long fd, struct iovec* vec, unsigned long vlen) {
    int ret = 0;

    struct libos_handle* hdl = get_fd_handle(fd, NULL, NULL);
    if (!hdl)
        return -EBADF;

    if (hdl->type == TYPE_PATH || !(hdl->acc_mode & MAY_WRITE)) {
        ret = -EBADF;
        goto out_no_unlock;
    }

    const struct libos_fs_ops* ops = hdl->fs ? hdl->fs->fs_ops : NULL;
    if (!ops) {
        ret = -EACCES;
        goto out_no_unlock;
    }
    if (!hdl->is_dir && !ops->writev && !ops->write) {
        ret = -EINVAL;
        goto out_no_unlock;
    }

    size_t arr_size;
    if (__builtin_mul_overflow(sizeof(*vec), vlen, &arr_size)) {
        ret = -EINVAL;
        goto out_no_unlock;
    }
    if (!is_user_memory_readable(vec, arr_size)) {
        ret = -EINVAL;
        goto out_no_unlock;
    }

    for (size_t i = 0; i < vlen; i++) {
        if (vec[i].iov_base) {
            if (!access_ok(vec[i].iov_base, vec[i].iov_len)) {
                ret = -EINVAL;
                goto out_no_unlock;
            }
            if (!is_user_memory_readable(vec[i].iov_base, vec[i].iov_len)) {
                ret = -EFAULT;
                goto out_no_unlock;
            }
        }
    }

    maybe_lock_pos_handle(hdl);

    if (hdl->is_dir) {
        ret = -EISDIR;
        goto out;
    }

    if (ops->writev) {
        ret = ops->writev(hdl, vec, vlen, &hdl->pos);
        goto out;
    }

    ssize_t bytes = 0;
    for (size_t i = 0; i < vlen; i++) {
        if (!vec[i].iov_base)
            continue;

        ssize_t b_vec = ops->write(hdl, vec[i].iov_base, vec[i].iov_len, &hdl->pos);
        if (b_vec < 0) {
            ret = bytes ?: b_vec;
            goto out;
        }

        bytes += b_vec;
    }

    ret = bytes;
out:
    maybe_unlock_pos_handle(hdl);
out_no_unlock:
    put_handle(hdl);
    if (ret == -EINTR) {
        ret = -ERESTARTSYS;
    }
    return ret;
}
