/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2022 Intel Corporation
 *                    Paweł Marczewski <pawel@invisiblethingslab.com>
 */

/*
 * This implements the `chroot_encrypted` filesystem, intended to replace PAL protected files.
 *
 * This filesystem keeps the following data:
 *
 * - The mount (`libos_mount`) holds a `libos_encrypted_files_key` object. This is the encryption
 *   key for files. Multiple mounts can use the same key. The list of keys is managed in
 *   `libos_fs_encrypted.c`.
 *
 * - Inodes (`libos_inode`, for regular files) hold a `libos_encrypted_file` object in `inode->data`
 *   field. This object lives as long as the inode, but is kept *open* only as long as there are
 *   `libos_handle` objects corresponding to it. We use `encrypted_file_{get,put}` operations to
 *   maintain that invariant.
 *
 *   It is possible that inode has no corresponding `libos_encrypted_file` object, i.e.
 *   `inode->data` is NULL. This happens if the encrypted file is corrupted; in this case we want to
 *   allow at least some operations on the file (currently only `unlink()`), but all other
 *   operations return -EACCES.
 *
 *   An open `libos_encrypted_file` object keeps an open PAL handle and associated data
 *   (`pf_context_t`), so that operations (read, write, truncate...) can be performed on the file.
 *
 * - Handles (`libos_handle`) hold no extra data. File operations on a handle use the
 *   `libos_encrypted_file` object for its inode. As a result, multiple handles for a given file
 *   still correspond to one PAL handle.
 *
 * TODO:
 *
 * - flush all files on process exit
 */

#define _POSIX_C_SOURCE 200809L /* for SSIZE_MAX */
#include <limits.h>

#include "libos_fs.h"
#include "libos_fs_encrypted.h"
#include "libos_page_cache.h"
#include "libos_vma.h"
#include "perm.h"
#include "stat.h"
#include "toml_utils.h"

/*
 * Always add read and write permissions to files created on host. PAL requires opening the file
 * even for operations such as `unlink` or `chmod`, and the underlying `libos_fs_encrypted` module
 * opens the file for reading and writing.
 */
#define HOST_PERM(perm) ((perm) | PERM_rw_______)

static int chroot_encrypted_mount(struct libos_mount_params* params, void** mount_data) {
    if (!params->uri) {
        log_error("Missing file URI");
        return -EINVAL;
    }
    if (!strstartswith(params->uri, URI_PREFIX_FILE)) {
        log_error("'%s' is invalid file URI", params->uri);
        return -EINVAL;
    }

    const char* key_name = params->key_name ?: "default";

    struct libos_encrypted_files_key* key;
    int ret = get_or_create_encrypted_files_key(key_name, &key);
    if (ret < 0)
        return ret;

    *mount_data = key;
    return 0;
}

static ssize_t chroot_encrypted_checkpoint(void** checkpoint, void* mount_data) {
    struct libos_encrypted_files_key* key = mount_data;

    *checkpoint = strdup(key->name);
    if (!*checkpoint)
        return -ENOMEM;
    return strlen(key->name) + 1;
}

static int chroot_encrypted_migrate(void* checkpoint, void** mount_data) {
    const char* name = checkpoint;

    struct libos_encrypted_files_key* key;
    int ret = get_or_create_encrypted_files_key(name, &key);
    if (ret < 0)
        return ret;
    *mount_data = key;
    return 0;
}

static void chroot_encrypted_idrop(struct libos_inode* inode) {
    assert(locked(&inode->lock));

    if (inode->data) {
        struct libos_encrypted_file* enc = inode->data;
        encrypted_file_destroy(enc);
    }
}

static int chroot_encrypted_lookup(struct libos_dentry* dent) {
    assert(locked(&g_dcache_lock));

    char* uri = NULL;
    struct libos_inode* inode = NULL;

    /*
     * We don't know the file type yet, so we can't construct a PAL URI with the right prefix.
     * However, "file:" prefix is good enough here: `PalStreamAttributesQuery` will access the file
     * and report the right file type.
     *
     * See also the comment in `fs.c:chroot_lookup` (but note that this case is simpler, because we
     * don't allow "dev:" mounts).
     */
    int ret = dentry_uri(dent, S_IFREG, &uri);
    if (ret < 0)
        goto out;

    if (strendswith(uri, RECOVERY_FILE_URI_SUFFIX)) {
        ret = -ENOENT;
        goto out;
    }

    PAL_STREAM_ATTR pal_attr;
    ret = PalStreamAttributesQuery(uri, &pal_attr);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    mode_t type;
    switch (pal_attr.handle_type) {
        case PAL_TYPE_FILE:
            type = S_IFREG;
            break;
        case PAL_TYPE_DIR:
            type = S_IFDIR;
            break;
        default:
            log_warning("trying to access '%s' which is not an encrypted file or directory",
                        uri);
            ret = -EACCES;
            goto out;
    }

    mode_t perm = pal_attr.share_flags;

    inode = get_new_inode(dent->mount, type, perm);
    if (!inode) {
        ret = -ENOMEM;
        goto out;
    }

    if (type == S_IFREG) {
        struct libos_encrypted_file* enc;
        file_off_t size;

        struct libos_encrypted_files_key* key = dent->mount->data;
        ret = encrypted_file_open(uri, key, dent->mount->enable_recovery, &enc);
        if (ret < 0) {
            if (ret == -EACCES) {
                /* allow the inode to be created even if the underlying encrypted file is corrupted;
                 * this is useful for unlinking a corrupted file */
                inode->data = NULL;
            } else {
                goto out;
            }
        } else {
            ret = encrypted_file_get_size(enc, &size);
            encrypted_file_put(enc);

            if (ret < 0) {
                encrypted_file_destroy(enc);
                goto out;
            }

            inode->data = enc;
            inode->size = size;
        }
    }
    dent->inode = inode;
    get_inode(inode);
    ret = 0;

out:
    if (inode)
        put_inode(inode);
    free(uri);
    return ret;
}

static int chroot_encrypted_open(struct libos_handle* hdl, struct libos_dentry* dent, int flags) {
    assert(locked(&g_dcache_lock));
    assert(dent->inode);
    __UNUSED(flags);

    int ret;

    if (dent->inode->type == S_IFREG) {
        struct libos_encrypted_file* enc = dent->inode->data;
        if (!enc)
            return -EACCES;

        lock(&dent->inode->lock);
        ret = encrypted_file_get(enc);
        unlock(&dent->inode->lock);
        if (ret < 0)
            return ret;
    }

    hdl->inode = dent->inode;
    get_inode(dent->inode);
    hdl->type = TYPE_CHROOT_ENCRYPTED;
    hdl->seekable = true;
    hdl->pos = 0;
    return 0;
}

static int chroot_encrypted_creat(struct libos_handle* hdl, struct libos_dentry* dent, int flags,
                                  mode_t perm) {
    assert(locked(&g_dcache_lock));
    assert(!dent->inode);
    __UNUSED(flags);

    char* uri = NULL;
    struct libos_inode* inode =  NULL;

    int ret = dentry_uri(dent, S_IFREG, &uri);
    if (ret < 0)
        return ret;

    if (strendswith(uri, RECOVERY_FILE_URI_SUFFIX)) {
        ret = -ENOENT;
        goto out;
    }

    inode = get_new_inode(dent->mount, S_IFREG, HOST_PERM(perm));
    if (!inode) {
        ret = -ENOMEM;
        goto out;
    }

    struct libos_encrypted_files_key* key = dent->mount->data;
    struct libos_encrypted_file* enc;
    ret = encrypted_file_create(uri, HOST_PERM(perm), key, dent->mount->enable_recovery, &enc);
    if (ret < 0)
        goto out;

    /* Keep `enc->use_count` at 1, since it will be associated with the handle */

    inode->data = enc;
    dent->inode = inode;
    get_inode(inode);

    hdl->inode = dent->inode;
    get_inode(inode);
    hdl->type = TYPE_CHROOT_ENCRYPTED;
    hdl->seekable = true;
    hdl->pos = 0;
    ret = 0;
out:
    free(uri);
    if (inode)
        put_inode(inode);
    return ret;
}

static int chroot_encrypted_mkdir(struct libos_dentry* dent, mode_t perm) {
    assert(locked(&g_dcache_lock));
    assert(!dent->inode);

    struct libos_inode* inode = get_new_inode(dent->mount, S_IFDIR, perm);
    if (!inode)
        return -ENOMEM;

    char* uri = NULL;

    int ret = dentry_uri(dent, S_IFDIR, &uri);
    if (ret < 0)
        goto out;

    /* This opens a "dir:..." URI */
    PAL_HANDLE palhdl;
    ret = PalStreamOpen(uri, PAL_ACCESS_RDONLY, HOST_PERM(perm), PAL_CREATE_ALWAYS,
                        /*options=*/0, &palhdl);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }
    PalObjectDestroy(palhdl);

    inode->type = S_IFDIR;
    inode->perm = perm;
    dent->inode = inode;
    get_inode(inode);
    ret = 0;

out:
    put_inode(inode);
    free(uri);
    return ret;
}

static int chroot_encrypted_unlink(struct libos_dentry* dent) {
    assert(locked(&g_dcache_lock));
    assert(dent->inode);

    char* uri;
    int ret = dentry_uri(dent, dent->inode->type, &uri);
    if (ret < 0)
        return ret;

    PAL_HANDLE palhdl;
    ret = PalStreamOpen(uri, PAL_ACCESS_RDONLY, /*share_flags=*/0, PAL_CREATE_NEVER,
                        /*options=*/0, &palhdl);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    ret = PalStreamDelete(palhdl, PAL_DELETE_ALL);
    PalObjectDestroy(palhdl);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }
    ret = 0;
out:
    free(uri);
    return ret;
}

static int chroot_encrypted_rename(struct libos_dentry* old, struct libos_dentry* new) {
    assert(locked(&g_dcache_lock));
    assert(old->inode);
    assert(old->inode->type == S_IFREG);

    int ret;
    char* new_uri = NULL;

    ret = dentry_uri(new, old->inode->type, &new_uri);
    if (ret < 0)
        return ret;

    lock(&old->inode->lock);

    struct libos_encrypted_file* enc = old->inode->data;
    if (!enc) {
        ret = -EACCES;
        goto out;
    }

    ret = encrypted_file_get(enc);
    if (ret < 0)
        goto out;

    ret = encrypted_file_rename(enc, new_uri);
    encrypted_file_put(enc);
out:
    unlock(&old->inode->lock);
    free(new_uri);
    return ret;
}

static int chroot_encrypted_chmod(struct libos_dentry* dent, mode_t perm) {
    assert(locked(&g_dcache_lock));
    assert(dent->inode);

    if (dent->inode->type == S_IFREG && !dent->inode->data)
        return -EACCES;

    char* uri = NULL;

    int ret = dentry_uri(dent, dent->inode->type, &uri);
    if (ret < 0)
        goto out;

    PAL_HANDLE palhdl;
    ret = PalStreamOpen(uri, PAL_ACCESS_RDONLY, /*share_flags=*/0, PAL_CREATE_NEVER,
                        /*options=*/0, &palhdl);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }
    mode_t host_perm = HOST_PERM(perm);
    PAL_STREAM_ATTR attr = {.share_flags = host_perm};
    ret = PalStreamAttributesSetByHandle(palhdl, &attr);
    PalObjectDestroy(palhdl);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }
    ret = 0;

out:
    free(uri);
    return ret;
}

static int chroot_encrypted_fchmod(struct libos_handle* hdl, mode_t perm) {
    assert(hdl->inode);

    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    mode_t host_perm = HOST_PERM(perm);
    PAL_STREAM_ATTR attr = {.share_flags = host_perm};
    int ret = PalStreamAttributesSetByHandle(enc->pal_handle, &attr);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    return 0;
}

static int chroot_encrypted_flush(struct libos_handle* hdl) {
    assert(hdl->type == TYPE_CHROOT_ENCRYPTED);
    if (hdl->inode->type != S_IFREG)
        return 0;

    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    /* If there are any MAP_SHARED mappings for the file, this will write data to `enc` */
    int ret = msync_handle(hdl);
    if (ret < 0)
        return ret;

    /* This will write changes from `enc` to host file */
    lock(&hdl->inode->lock);
    ret = encrypted_file_flush(enc);
    unlock(&hdl->inode->lock);
    return ret;
}

static int chroot_encrypted_close(struct libos_handle* hdl) {
    assert(hdl->type == TYPE_CHROOT_ENCRYPTED);
    if (hdl->inode->type != S_IFREG)
        return 0;

    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    lock(&hdl->inode->lock);
    encrypted_file_put(enc);
    unlock(&hdl->inode->lock);

    return 0;
}

static ssize_t chroot_encrypted_read(struct libos_handle* hdl, void* buf, size_t count,
                                     file_off_t* pos) {
    assert(hdl->type == TYPE_CHROOT_ENCRYPTED);
    if (hdl->inode->type != S_IFREG) {
        assert(hdl->inode->type == S_IFDIR);
        return -EISDIR;
    }

    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    size_t actual_count;

    lock(&hdl->inode->lock);
    int ret = encrypted_file_read(enc, buf, count, *pos, &actual_count);
    unlock(&hdl->inode->lock);

    if (ret < 0)
        return ret;
    assert(actual_count <= count);
    /* Resident mapping pages may hold newer content than the backing (stores through a
     * mapping that were not written back yet): overlay them onto the read result. */
    page_cache_sync_after_read(hdl, buf, actual_count, *pos);
    *pos += actual_count;
    return actual_count;
}

static ssize_t chroot_encrypted_write(struct libos_handle* hdl, const void* buf, size_t count,
                                      file_off_t* pos) {
    assert(hdl->type == TYPE_CHROOT_ENCRYPTED);
    if (hdl->inode->type != S_IFREG) {
        assert(hdl->inode->type == S_IFDIR);
        return -EISDIR;
    }

    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    size_t actual_count;

    lock(&hdl->inode->lock);

    file_off_t actual_pos = (hdl->flags & O_APPEND) ? hdl->inode->size : *pos;
    int ret = encrypted_file_write(enc, buf, count, actual_pos, &actual_count);
    if (ret < 0) {
        unlock(&hdl->inode->lock);
        return ret;
    }

    assert(actual_count <= count);
    *pos = actual_pos + actual_count;
    if (hdl->inode->size < *pos)
        hdl->inode->size = *pos;

    /* Keep resident mapping pages in sync with what was just written, so a store
     * through this path is visible through mappings immediately (and vice versa). */
    page_cache_update_after_write(hdl, buf, actual_count, actual_pos);

    size_t new_size = hdl->inode->size;
    unlock(&hdl->inode->lock);

    refresh_mappings_on_file(hdl, new_size, /*reload_file_contents=*/true,
                             (uint64_t)actual_pos, (uint64_t)(actual_pos + actual_count));
    return (ssize_t)actual_count;
}

static int chroot_encrypted_truncate(struct libos_handle* hdl, file_off_t size) {
    assert(hdl->type == TYPE_CHROOT_ENCRYPTED);
    if (hdl->inode->type != S_IFREG) {
        assert(hdl->inode->type == S_IFDIR);
        return -EISDIR;
    }

    int ret;
    struct libos_encrypted_file* enc = hdl->inode->data;
    assert(enc);

    lock(&hdl->inode->lock);
    ret = encrypted_file_set_size(enc, size);
    if (ret < 0) {
        unlock(&hdl->inode->lock);
        return ret;
    }

    hdl->inode->size = size;
    unlock(&hdl->inode->lock);

    refresh_mappings_on_file(hdl, size, /*reload_file_contents=*/false, /*reload_begin=*/0,
                             /*reload_end=*/0);
    return 0;
}

static int chroot_encrypted_stat(struct libos_dentry* dent, struct stat* buf) {
    assert(locked(&g_dcache_lock));
    assert(dent->inode);

    if (dent->inode->type == S_IFREG && !dent->inode->data)
        return -EACCES;

    return generic_inode_stat(dent, buf);
}

/* With the page cache active (EDMM), mappings of encrypted files are demand-paged and
 * coherent with the syscall path, like on Linux; otherwise the pristine emulated
 * implementation is used, unchanged. */
static int chroot_encrypted_mmap(struct libos_handle* hdl, void* addr, size_t size, int prot,
                                 int flags, uint64_t offset, size_t* valid_size) {
    if (page_cache_enabled())
        return page_cache_mmap(hdl, addr, size, prot, flags, offset, valid_size);
    return generic_emulated_mmap(hdl, addr, size, prot, flags, offset, valid_size);
}

static int chroot_encrypted_msync(struct libos_handle* hdl, void* addr, size_t size, int prot,
                                  int flags, uint64_t offset) {
    if (page_cache_enabled())
        return page_cache_msync(hdl, addr, size, prot, flags, offset);
    return generic_emulated_msync(hdl, addr, size, prot, flags, offset);
}

struct libos_fs_ops chroot_encrypted_fs_ops = {
    .mount      = &chroot_encrypted_mount,
    .flush      = &chroot_encrypted_flush,
    .read       = &chroot_encrypted_read,
    .write      = &chroot_encrypted_write,
    .seek       = &generic_inode_seek,
    .hstat      = &generic_inode_hstat,
    .truncate   = &chroot_encrypted_truncate,
    .poll       = &generic_inode_poll,
    .close      = &chroot_encrypted_close,
    .checkpoint = &chroot_encrypted_checkpoint,
    .migrate    = &chroot_encrypted_migrate,
    .mmap       = &chroot_encrypted_mmap,
    .msync      = &chroot_encrypted_msync,
    .fchmod     = &chroot_encrypted_fchmod,
};

struct libos_d_ops chroot_encrypted_d_ops = {
    .open          = &chroot_encrypted_open,
    .lookup        = &chroot_encrypted_lookup,
    .creat         = &chroot_encrypted_creat,
    .mkdir         = &chroot_encrypted_mkdir,
    .stat          = &chroot_encrypted_stat,
    .readdir       = &chroot_readdir, /* same as in `chroot` filesystem */
    .unlink        = &chroot_encrypted_unlink,
    .rename        = &chroot_encrypted_rename,
    .chmod         = &chroot_encrypted_chmod,
    .idrop         = &chroot_encrypted_idrop,
};

struct libos_fs chroot_encrypted_builtin_fs = {
    .name   = "encrypted",
    .fs_ops = &chroot_encrypted_fs_ops,
    .d_ops  = &chroot_encrypted_d_ops,
};
