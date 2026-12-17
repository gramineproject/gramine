/* Copyright (C) 2024 Intel Corporation
 *                    Dmitrii Kuvaiskii <dmitrii.kuvaiskii@intel.com>
 */

/*
 * This file contains code for trusted files in 'chroot' filesystem.
 *
 * Trusted files (TF) are integrity protected and transparently verified when accessed by Gramine
 * or by app running inside Gramine. For each file that requires authentication (specified in the
 * manifest as "sgx.trusted_files"), a SHA256 hash is generated and stored in the manifest, signed
 * and verified as part of the enclave's crypto measurement. When user opens such a file, Gramine
 * loads the whole file, calculates its SHA256 hash, and checks against the corresponding hash in
 * the manifest. If the hashes do not match, the file access will be rejected.
 *
 * During the generation of the SHA256 hash, a 128-bit hash (truncated SHA256) is also generated for
 * each chunk (of size TRUSTED_CHUNK_SIZE) in the file. The per-chunk hashes are used for partial
 * verification in future reads, to avoid re-verifying the whole file again or the need of caching
 * the whole file contents.
 */

#include <stdbool.h>
#include <stdint.h>

#include "api.h"
#include "crypto.h"
#include "hex.h"
#include "libos_fs.h"
#include "libos_internal.h"
#include "libos_trusted_pages.h"
#include "list.h"
#include "pal.h"
#include "path_utils.h"
#include "toml.h"
#include "toml_utils.h"

/* FIXME: current size is 16KB, but maybe there's a better size for perf/mem trade-off? */
#define TRUSTED_CHUNK_SIZE (PAGE_SIZE * 4UL)

/* FIXME: use hash table instead of list */
DEFINE_LIST(trusted_file);
struct trusted_file {
    LIST_TYPE(trusted_file) list;
    struct trusted_file_hash file_hash;      /* hash over file, retrieved from the manifest */
    /* Segment of the one merged page list (see below), located by the `page_offset`
     * and `page_count` keys of the manifest entry: this file's per-page hashes are
     * the `page_count` consecutive entries of the resident list starting at entry
     * `page_offset`. Only meaningful when `has_page_segment` is set. */
    bool has_page_segment;
    uint64_t page_offset;
    size_t page_count;
    size_t path_len;
    char path[]; /* must be NULL-terminated */
};

/*
 * The one merged page list for all trusted files: the signer's per-page hashes
 * (16 bytes per 4KB page, first 128 bits of the page's SHA-256) for every trusted
 * file, concatenated in manifest order into one binary table. The PAL loads the
 * table from the `<app>.pagelist` file at startup and hands it over in
 * `g_pal_public_state`; `init_trusted_files` verifies it in full, once, against
 * the root hash anchored in the manifest (`sgx.page_list_sha256`), and it stays
 * resident for the process's whole lifetime, never re-read and never recomputed.
 * The base is available from PAL initialization on (in particular, already during
 * checkpoint restore in a child process); the entry count is valid once
 * `init_trusted_files` has verified the table.
 */
static size_t g_page_list_count = 0;
static bool g_page_list_root_present = false;

const struct trusted_chunk_hash* trusted_page_list_base(void) {
    return (const struct trusted_chunk_hash*)g_pal_public_state->trusted_page_list;
}

bool trusted_file_has_page_list(struct trusted_file* tf) {
    return tf->has_page_segment;
}

const struct trusted_chunk_hash* trusted_file_page_hashes(struct trusted_file* tf,
                                                          size_t* out_count) {
    *out_count = tf->page_count;
    return trusted_page_list_base() + tf->page_offset;
}

uint64_t trusted_file_page_offset(struct trusted_file* tf) {
    return tf->page_offset;
}

/* initialized once at startup and read-only afterwards, so doesn't require locking */
DEFINE_LISTP(trusted_file);
static LISTP_TYPE(trusted_file) g_trusted_file_list = LISTP_INIT;

static int read_file_exact(PAL_HANDLE handle, void* buffer, uint64_t offset, size_t size) {
    size_t buffer_offset = 0;
    size_t remaining = size;

    while (remaining > 0) {
        size_t count = remaining;
        int ret = PalStreamRead(handle, offset + buffer_offset, &count, buffer + buffer_offset);
        if (ret < 0) {
            if (ret == -PAL_ERROR_INTERRUPTED || ret == -PAL_ERROR_TRYAGAIN) {
                continue;
            }
            return pal_to_unix_errno(ret);
        } else if (count == 0) {
            return -ENODATA;
        }

        assert(count <= remaining);
        remaining -= count;
        buffer_offset += count;
    }
    return 0;
}

struct trusted_file* get_trusted_file(const char* path) {
    size_t norm_path_size = strlen(path) + 1; /* overapproximate */
    char* norm_path = malloc(norm_path_size);
    if (!norm_path)
        return NULL;

    bool normalized = get_norm_path(path, norm_path, &norm_path_size);
    if (!normalized) {
        free(norm_path);
        return NULL;
    }

    struct trusted_file* tf = NULL;
    struct trusted_file* tmp;
    LISTP_FOR_EACH_ENTRY(tmp, &g_trusted_file_list, list) {
        if (tmp->path_len == norm_path_size - 1 && !memcmp(tmp->path, norm_path, norm_path_size)) {
            tf = tmp;
            break;
        }
    }
    free(norm_path);
    return tf;
}

size_t get_chunk_hashes_size(size_t file_size) {
    return sizeof(struct trusted_chunk_hash) * UDIV_ROUND_UP(file_size, TRUSTED_CHUNK_SIZE);
}

/* calculate chunk hashes and compare with hash in manifest */
int load_trusted_file(struct trusted_file* tf, size_t file_size,
                      struct trusted_chunk_hash** out_chunk_hashes) {
    int ret;
    uint8_t* tmp_chunk = NULL;
    struct trusted_chunk_hash* chunk_hashes = NULL;
    PAL_HANDLE handle = NULL;

    char* uri = alloc_concat(URI_PREFIX_FILE, URI_PREFIX_FILE_LEN, tf->path, tf->path_len);
    if (!uri) {
        ret = -ENOMEM;
        goto out;
    }

    chunk_hashes = malloc(get_chunk_hashes_size(file_size));
    if (!chunk_hashes) {
        ret = -ENOMEM;
        goto out;
    }

    /* FIXME: use pre-allocated object in common case (e.g. for the first thread) */
    tmp_chunk = malloc(TRUSTED_CHUNK_SIZE);
    if (!tmp_chunk) {
        ret = -ENOMEM;
        goto out;
    }

    ret = PalStreamOpen(uri, PAL_ACCESS_RDONLY, /*share_flags=*/0, PAL_CREATE_NEVER,
                        /*options=*/0, &handle);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    LIB_SHA256_CONTEXT file_sha;
    ret = lib_SHA256Init(&file_sha);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    struct trusted_chunk_hash* chunk_hashes_item = chunk_hashes;
    for (uint64_t offset = 0; offset < file_size; offset += TRUSTED_CHUNK_SIZE) {
        /* For each file chunk of size TRUSTED_CHUNK_SIZE, generate 128-bit hash from SHA-256 hash
         * over contents of this file chunk (we simply truncate SHA-256 hash to first 128 bits; this
         * is fine for integrity purposes). Also, generate a SHA-256 hash for the whole file
         * contents to compare with the manifest "reference" hash value. */
        uint64_t chunk_size = MIN(file_size - offset, TRUSTED_CHUNK_SIZE);

        LIB_SHA256_CONTEXT chunk_sha;
        ret = lib_SHA256Init(&chunk_sha);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }
        ret = read_file_exact(handle, tmp_chunk, offset, chunk_size);
        if (ret < 0)
            goto out;
        ret = lib_SHA256Update(&file_sha, tmp_chunk, chunk_size);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }
        ret = lib_SHA256Update(&chunk_sha, tmp_chunk, chunk_size);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        struct trusted_chunk_hash chunk_hash[2];
        static_assert(sizeof(chunk_hash) * 8 == 256, "");
        ret = lib_SHA256Final(&chunk_sha, (uint8_t*)&chunk_hash[0]);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        /* note that we truncate SHA256 to 128 bits */
        memcpy(chunk_hashes_item, &chunk_hash[0], sizeof(*chunk_hashes_item));
        chunk_hashes_item++;
    }

    struct trusted_file_hash file_hash;
    ret = lib_SHA256Final(&file_sha, file_hash.bytes);
    if (ret < 0) {
        ret = pal_to_unix_errno(ret);
        goto out;
    }

    /* check the generated hash-over-whole-file against the reference hash in the manifest */
    if (memcmp(&file_hash, &tf->file_hash, sizeof(file_hash))) {
        log_warning("Hash of trusted file '%s' does not match with the reference hash in manifest",
                    tf->path);
        ret = -EPERM;
        goto out;
    }

    *out_chunk_hashes = chunk_hashes;
    ret = 0;
out:
    if (ret < 0)
        free(chunk_hashes);
    if (handle)
        PalObjectDestroy(handle);
    free(tmp_chunk);
    free(uri);
    return ret;
}

int read_and_verify_trusted_file(PAL_HANDLE handle, uint64_t offset, size_t count, uint8_t* buf,
                                 size_t file_size, struct trusted_chunk_hash* chunk_hashes) {
    int ret;

    if (offset >= file_size)
        return 0;

    uint64_t end = MIN(offset + count, file_size);
    uint64_t aligned_offset = ALIGN_DOWN(offset, TRUSTED_CHUNK_SIZE);

    /* FIXME: use pre-allocated object in common case (e.g. for the first thread) */
    uint8_t* tmp_chunk = malloc(TRUSTED_CHUNK_SIZE);
    if (!tmp_chunk)
        return -ENOMEM;

    uint8_t* buf_pos = buf;
    uint64_t chunk_offset = aligned_offset;
    struct trusted_chunk_hash* chunk_hashes_item = chunk_hashes +
                                                       aligned_offset / TRUSTED_CHUNK_SIZE;
    for (; chunk_offset < end; chunk_offset += TRUSTED_CHUNK_SIZE) {
        size_t chunk_size  = MIN(file_size - chunk_offset, TRUSTED_CHUNK_SIZE);
        uint64_t chunk_end = chunk_offset + chunk_size;

        LIB_SHA256_CONTEXT chunk_sha;
        ret = lib_SHA256Init(&chunk_sha);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        if (chunk_offset >= offset && chunk_end <= end) {
            /* if current chunk-to-verify completely resides in the requested region-to-copy,
             * directly copy into buf (without a scratch buffer) and hash in-place */
            ret = read_file_exact(handle, buf_pos, chunk_offset, chunk_size);
            if (ret < 0)
                goto out;
            ret = lib_SHA256Update(&chunk_sha, buf_pos, chunk_size);
            if (ret < 0) {
                ret = pal_to_unix_errno(ret);
                goto out;
            }
            buf_pos += chunk_size;
        } else {
            /* if current chunk-to-verify only partially overlaps with the requested region-to-copy,
             * read the file contents into a scratch buffer, verify hash and then copy only the part
             * needed by the caller */
            ret = read_file_exact(handle, tmp_chunk, chunk_offset, chunk_size);
            if (ret < 0)
                goto out;
            ret = lib_SHA256Update(&chunk_sha, tmp_chunk, chunk_size);
            if (ret < 0) {
                ret = pal_to_unix_errno(ret);
                goto out;
            }

            /* determine which part of the chunk is needed by the caller */
            uint64_t copy_start = MAX(chunk_offset, offset);
            uint64_t copy_end   = MIN(chunk_offset + chunk_size, end);
            assert(copy_end > copy_start);

            memcpy(buf_pos, tmp_chunk + copy_start - chunk_offset, copy_end - copy_start);
            buf_pos += copy_end - copy_start;
        }

        struct trusted_chunk_hash chunk_hash[2]; /* each chunk_hash is 128 bits in size */
        static_assert(sizeof(chunk_hash) * 8 == 256, "");
        ret = lib_SHA256Final(&chunk_sha, (uint8_t*)&chunk_hash[0]);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        if (memcmp(chunk_hashes_item, &chunk_hash[0], sizeof(*chunk_hashes_item))) {
            ret = -EPERM;
            goto out;
        }

        chunk_hashes_item++;
    }

    ret = 0;
out:
    free(tmp_chunk);
    return ret;
}

/*
 * Per-page variant of read_and_verify_trusted_file(), used for trusted files whose
 * manifest entry carries a page list: the verification unit is one file page
 * (PAGE_SIZE) and the reference hashes are the signer's list, so no hash table is
 * built at runtime and nothing is pre-read. A page that does not verify fails the
 * read with -EPERM and no bytes from that page are delivered.
 */
int read_and_verify_trusted_file_pages(PAL_HANDLE handle, uint64_t offset, size_t count,
                                       uint8_t* buf, size_t file_size,
                                       struct trusted_chunk_hash* page_hashes) {
    int ret;

    if (offset >= file_size)
        return 0;

    uint64_t end = MIN(offset + count, file_size);
    uint64_t aligned_offset = ALIGN_DOWN(offset, PAGE_SIZE);

    uint8_t* tmp_page = malloc(PAGE_SIZE);
    if (!tmp_page)
        return -ENOMEM;

    uint8_t* buf_pos = buf;
    uint64_t page_offset = aligned_offset;
    struct trusted_chunk_hash* page_hashes_item = page_hashes + aligned_offset / PAGE_SIZE;
    for (; page_offset < end; page_offset += PAGE_SIZE) {
        size_t page_size  = MIN(file_size - page_offset, PAGE_SIZE);
        uint64_t page_end = page_offset + page_size;

        LIB_SHA256_CONTEXT page_sha;
        ret = lib_SHA256Init(&page_sha);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        if (page_offset >= offset && page_end <= end) {
            /* the whole page resides in the requested region: read directly into
             * buf and hash in place */
            ret = read_file_exact(handle, buf_pos, page_offset, page_size);
            if (ret < 0)
                goto out;
            ret = lib_SHA256Update(&page_sha, buf_pos, page_size);
            if (ret < 0) {
                ret = pal_to_unix_errno(ret);
                goto out;
            }
            buf_pos += page_size;
        } else {
            /* the page only partially overlaps the requested region: read it into
             * a scratch buffer, verify, and copy out only the needed part */
            ret = read_file_exact(handle, tmp_page, page_offset, page_size);
            if (ret < 0)
                goto out;
            ret = lib_SHA256Update(&page_sha, tmp_page, page_size);
            if (ret < 0) {
                ret = pal_to_unix_errno(ret);
                goto out;
            }

            uint64_t copy_start = MAX(page_offset, offset);
            uint64_t copy_end   = MIN(page_offset + page_size, end);
            assert(copy_end > copy_start);

            memcpy(buf_pos, tmp_page + copy_start - page_offset, copy_end - copy_start);
            buf_pos += copy_end - copy_start;
        }

        struct trusted_chunk_hash page_hash[2]; /* each page hash is 128 bits in size */
        static_assert(sizeof(page_hash) * 8 == 256, "");
        ret = lib_SHA256Final(&page_sha, (uint8_t*)&page_hash[0]);
        if (ret < 0) {
            ret = pal_to_unix_errno(ret);
            goto out;
        }

        if (memcmp(page_hashes_item, &page_hash[0], sizeof(*page_hashes_item))) {
            ret = -EPERM;
            goto out;
        }

        page_hashes_item++;
    }

    ret = 0;
out:
    free(tmp_page);
    return ret;
}

static int register_trusted_file(const char* path, const char* hash_str, bool has_page_segment,
                                 uint64_t page_offset, size_t page_count) {
    if (strlen(hash_str) != sizeof(struct trusted_file_hash) * 2) {
        log_error("Hash (%s) of a trusted file %s is not a SHA256 hash", hash_str, path);
        return -EINVAL;
    }

    size_t path_len = strlen(path);
    if (path_len > URI_MAX) {
        log_error("Size of file exceeds maximum %dB: %s", URI_MAX, path);
        return -EINVAL;
    }

    struct trusted_file_hash file_hash;
    char* bytes = hex2bytes(hash_str, strlen(hash_str), file_hash.bytes, sizeof(file_hash.bytes));
    if (!bytes) {
        log_error("Could not parse hash of trusted file: %s", path);
        return -EINVAL;
    }

    if (has_page_segment) {
        if (!g_page_list_root_present) {
            log_error("Trusted file %s carries a page list segment, but the manifest has no "
                      "page list root hash", path);
            return -EINVAL;
        }
        if (trusted_pagelist_supported() && page_offset + page_count > g_page_list_count) {
            log_error("Page list segment of trusted file %s (offset %lu, count %zu) exceeds "
                      "the page list (%zu entries)", path, page_offset, page_count,
                      g_page_list_count);
            return -EINVAL;
        }
    }

    struct trusted_file* new = malloc(sizeof(*new) + path_len + 1);
    if (!new)
        return -ENOMEM;

    INIT_LIST_HEAD(new, list);
    new->path_len = path_len;
    memcpy(new->path, path, path_len + 1);
    memcpy(&new->file_hash, &file_hash, sizeof(file_hash));
    new->has_page_segment = has_page_segment;
    new->page_offset = page_offset;
    new->page_count = page_count;

    LISTP_ADD_TAIL(new, &g_trusted_file_list, list);
    return 0;
}

static int init_one_trusted_file(toml_table_t* toml_trusted_file,
                                 toml_raw_t toml_trusted_uri_raw,
                                 toml_raw_t toml_trusted_sha256_raw, size_t idx) {
    int ret;

    /* FIXME: toml_trusted_uri_str and toml_trusted_sha256_str are temporary strings, allocating
     *        them is redundant; however tomlc99 lib has only toml_rtos() function that returns a
     *        newly allocated string rather than a slice into the parsed TOML structure */
    char* toml_trusted_uri_str = NULL;
    char* toml_trusted_sha256_str = NULL;

    /* FIXME: instead of re-allocating in register_trusted_file(), could pass ownership to it */
    char* norm_trusted_path = NULL;

    ret = toml_rtos(toml_trusted_uri_raw, &toml_trusted_uri_str);
    if (ret < 0 || !toml_trusted_uri_str) {
        log_error("Invalid trusted file in manifest at index %ld ('uri' is not a string)", idx);
        ret = -EINVAL;
        goto out;
    }

    ret = toml_rtos(toml_trusted_sha256_raw, &toml_trusted_sha256_str);
    if (ret < 0 || !toml_trusted_sha256_str) {
        log_error("Invalid trusted file in manifest at index %ld ('sha256' is not a string)", idx);
        ret = -EINVAL;
        goto out;
    }

    /* the `page_offset` and `page_count` keys are optional, but must appear together */
    int64_t page_offset = -1;
    int64_t page_count = -1;
    ret = toml_int_in(toml_trusted_file, "page_offset", /*defaultval=*/-1, &page_offset);
    if (ret < 0) {
        log_error("Invalid trusted file in manifest at index %ld ('page_offset' is not an "
                  "integer)", idx);
        ret = -EINVAL;
        goto out;
    }
    ret = toml_int_in(toml_trusted_file, "page_count", /*defaultval=*/-1, &page_count);
    if (ret < 0) {
        log_error("Invalid trusted file in manifest at index %ld ('page_count' is not an "
                  "integer)", idx);
        ret = -EINVAL;
        goto out;
    }
    bool has_page_segment = page_offset >= 0 || page_count >= 0;
    if (has_page_segment && (page_offset < 0 || page_count < 0)) {
        log_error("Invalid trusted file in manifest at index %ld ('page_offset' and "
                  "'page_count' must appear together)", idx);
        ret = -EINVAL;
        goto out;
    }

    if (!strstartswith(toml_trusted_uri_str, URI_PREFIX_FILE)) {
        log_error("Invalid URI [%s]: Trusted files must start with '" URI_PREFIX_FILE "'",
                  toml_trusted_uri_str);
        ret = -EINVAL;
        goto out;
    }

    size_t norm_trusted_path_size = strlen(toml_trusted_uri_str) - URI_PREFIX_FILE_LEN + 1;
    norm_trusted_path = malloc(norm_trusted_path_size);
    if (!norm_trusted_path) {
        ret = -ENOMEM;
        goto out;
    }

    bool normalized = get_norm_path(toml_trusted_uri_str + URI_PREFIX_FILE_LEN,
                                    norm_trusted_path, &norm_trusted_path_size);
    if (!normalized) {
        log_error("Trusted file path (%s) normalization failed", toml_trusted_uri_str);
        ret = -EINVAL;
        goto out;
    }

    ret = register_trusted_file(norm_trusted_path, toml_trusted_sha256_str, has_page_segment,
                                (uint64_t)page_offset, (size_t)page_count);
    if (ret < 0) {
        log_error("Trusted file registration (%s) failed", toml_trusted_uri_str);
        goto out;
    }

    ret = 0;
out:
    free(norm_trusted_path);
    free(toml_trusted_uri_str);
    free(toml_trusted_sha256_str);
    return ret;
}

/*
 * Verify the merged page list handed over by the PAL against the root hash anchored
 * in the manifest (`sgx.page_list_sha256`), once, in full, before any entry is
 * registered. Without a root hash there is no list (manifests signed before this
 * mechanism existed); entries carrying page list segments are then refused by
 * `register_trusted_file`. With the capability gate off, the list is never consulted
 * (files take the pristine paths), so its presence is not required either.
 */
static int init_page_list(toml_table_t* manifest_sgx) {
    int ret;

    char* root_str = NULL;
    ret = toml_string_in(manifest_sgx, "page_list_sha256", &root_str);
    if (ret < 0) {
        log_error("Cannot parse 'sgx.page_list_sha256'");
        return ret;
    }
    if (!root_str)
        return 0;

    g_page_list_root_present = true;

    if (!trusted_pagelist_supported()) {
        /* The mechanism is inactive on this PAL; the list is never consulted. */
        free(root_str);
        return 0;
    }

    if (strlen(root_str) != sizeof(struct trusted_file_hash) * 2) {
        log_error("Page list root hash (%s) is not a SHA256 hash", root_str);
        free(root_str);
        return -EINVAL;
    }

    struct trusted_file_hash root_hash;
    if (!hex2bytes(root_str, strlen(root_str), root_hash.bytes, sizeof(root_hash.bytes))) {
        log_error("Could not parse page list root hash");
        free(root_str);
        return -EINVAL;
    }
    free(root_str);

    const uint8_t* list = (const uint8_t*)g_pal_public_state->trusted_page_list;
    uint64_t list_size = g_pal_public_state->trusted_page_list_size;
    if (!list || list_size == 0 || list_size % sizeof(struct trusted_chunk_hash) != 0) {
        log_error("Manifest anchors a page list, but the PAL did not provide a valid one");
        return -EINVAL;
    }

    LIB_SHA256_CONTEXT sha;
    ret = lib_SHA256Init(&sha);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    ret = lib_SHA256Update(&sha, list, list_size);
    if (ret < 0)
        return pal_to_unix_errno(ret);
    struct trusted_file_hash digest;
    ret = lib_SHA256Final(&sha, digest.bytes);
    if (ret < 0)
        return pal_to_unix_errno(ret);

    if (memcmp(&digest, &root_hash, sizeof(root_hash))) {
        log_error("Page list does not match the root hash in the manifest");
        return -EPERM;
    }

    g_page_list_count = list_size / sizeof(struct trusted_chunk_hash);
    return 0;
}

int init_trusted_files(void) {
    int ret;

    assert(g_manifest_root);
    toml_table_t* manifest_sgx = toml_table_in(g_manifest_root, "sgx");
    if (!manifest_sgx)
        return 0;

    toml_array_t* toml_trusted_files = toml_array_in(manifest_sgx, "trusted_files");
    if (!toml_trusted_files)
        return 0;

    ret = init_page_list(manifest_sgx);
    if (ret < 0)
        return ret;

    ssize_t toml_trusted_files_cnt = toml_array_nelem(toml_trusted_files);
    assert(toml_trusted_files_cnt >= 0);

    for (size_t i = 0; i < (size_t)toml_trusted_files_cnt; i++) {
        /* read `sgx.trusted_file = {uri = "file:foo", sha256 = "deadbeef"}` entry from manifest */
        toml_table_t* toml_trusted_file = toml_table_at(toml_trusted_files, i);
        if (!toml_trusted_file) {
            log_error("Invalid trusted file in manifest at index %ld (not a TOML table)", i);
            return -EINVAL;
        }

        toml_raw_t toml_trusted_uri_raw = toml_raw_in(toml_trusted_file, "uri");
        if (!toml_trusted_uri_raw) {
            log_error("Invalid trusted file in manifest at index %ld (no 'uri' key)", i);
            return -EINVAL;
        }

        toml_raw_t toml_trusted_sha256_raw = toml_raw_in(toml_trusted_file, "sha256");
        if (!toml_trusted_sha256_raw) {
            log_error("Invalid trusted file in manifest at index %ld (no 'sha256' key)", i);
            return -EINVAL;
        }

        ret = init_one_trusted_file(toml_trusted_file, toml_trusted_uri_raw,
                                    toml_trusted_sha256_raw, i);
        if (ret < 0)
            return ret;
    }

    return 0;
}
