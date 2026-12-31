/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <unistd.h>

#include "common.h"

#define CHECK_ERRNO(call, expected)                                                           \
    do {                                                                                      \
        long ret = (call);                                                                    \
        if (ret != -1 || errno != (expected))                                                 \
            errx(1, "%s returned %ld (errno %d), expected %s", #call, ret, errno, #expected); \
    } while (0)

int main(void) {
    char byte        = 'x';
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    struct iovec bad = {.iov_base = (void*)1, .iov_len = 1};
    int pipefd[2];
    CHECK(pipe2(pipefd, O_NONBLOCK));

    CHECK_ERRNO(readv(pipefd[1], &bad, 1), EBADF);
    CHECK_ERRNO(writev(pipefd[0], &bad, 1), EBADF);
    CHECK_ERRNO(readv(pipefd[1], &iov, 0), EBADF);

    int path = CHECK(open(".", O_PATH | O_DIRECTORY));
    CHECK_ERRNO(read(path, &byte, 1), EBADF);
    CHECK_ERRNO(readv(path, &iov, 1), EBADF);
    CHECK(close(path));
    CHECK_ERRNO(writev(path, &bad, 1), EBADF);

    int ep = CHECK(epoll_create1(0));
    CHECK_ERRNO(read(ep, &byte, 1), EINVAL);
    CHECK_ERRNO(write(ep, &byte, 1), EINVAL);
    CHECK_ERRNO(readv(ep, &iov, 1), EINVAL);
    CHECK_ERRNO(writev(ep, &iov, 1), EINVAL);
    CHECK_ERRNO(readv(ep, &bad, 1), EINVAL);
    CHECK_ERRNO(writev(ep, &iov, 0), EINVAL);
    if ((CHECK(fcntl(ep, F_GETFL)) & O_ACCMODE) != O_RDWR)
        errx(1, "expected O_RDWR on epoll fd");
    CHECK_ERRNO(pread(ep, &byte, 1, 0), ESPIPE);
    CHECK_ERRNO(pwrite(ep, &byte, 1, 0), ESPIPE);
    CHECK_ERRNO(sendfile(pipefd[1], ep, NULL, 1), EINVAL);
    CHECK_ERRNO(sendfile(ep, pipefd[0], NULL, 1), EINVAL);

    /* The manifest creates mnt as the parent of a tmpfs mount. */
    int dir = CHECK(open("mnt", O_RDONLY | O_DIRECTORY));
    CHECK_ERRNO(read(dir, &byte, 1), EISDIR);
    CHECK_ERRNO(readv(dir, &iov, 1), EISDIR);
    CHECK(close(dir));

    CHECK(close(ep));
    CHECK(close(pipefd[0]));
    CHECK(close(pipefd[1]));
    puts("TEST OK");
    return 0;
}
