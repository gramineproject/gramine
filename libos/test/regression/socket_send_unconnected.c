/* SPDX-License-Identifier: LGPL-3.0-or-later */

/*
 * Checks the error and the SIGPIPE signal from write() on stream sockets that cannot send. As on
 * Linux, a UNIX socket that is not connected fails with ENOTCONN and raises no SIGPIPE, while a TCP
 * socket that is not connected and a UNIX socket whose write side is shut down fail with EPIPE and
 * raise SIGPIPE.
 */

#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "common.h"

static volatile sig_atomic_t g_sigpipe_count = 0;

static void sigpipe_handler(int signum) {
    g_sigpipe_count++;
}

static void check_write(const char* desc, int fd, int expected_errno, int expected_sigpipe_count) {
    g_sigpipe_count = 0;
    errno           = 0;
    ssize_t ret     = write(fd, "x", 1);
    if (ret != -1 || errno != expected_errno)
        errx(1, "%s: write returned %zd with errno %d, expected -1 with errno %d", desc, ret, errno,
             expected_errno);
    if (g_sigpipe_count != expected_sigpipe_count)
        errx(1, "%s: got %d SIGPIPE signal(s), expected %d", desc, (int)g_sigpipe_count,
             expected_sigpipe_count);
}

int main(void) {
    struct sigaction act = {
        .sa_handler = sigpipe_handler,
    };
    CHECK(sigaction(SIGPIPE, &act, NULL));

    int s = CHECK(socket(AF_UNIX, SOCK_STREAM, 0));
    check_write("new UNIX socket", s, ENOTCONN, 0);
    CHECK(close(s));

    struct sockaddr_un addr = {
        .sun_family = AF_UNIX,
        .sun_path   = "\0socket_send_unconnected",
    };
    s = CHECK(socket(AF_UNIX, SOCK_STREAM, 0));
    CHECK(bind(s, (struct sockaddr*)&addr, sizeof(addr)));
    CHECK(listen(s, 1));
    check_write("listening UNIX socket", s, ENOTCONN, 0);
    CHECK(close(s));

    s = CHECK(socket(AF_INET, SOCK_STREAM, 0));
    check_write("new TCP socket", s, EPIPE, 1);
    CHECK(close(s));

    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    CHECK(shutdown(fds[0], SHUT_WR));
    check_write("UNIX socket with write side shut down", fds[0], EPIPE, 1);
    CHECK(close(fds[0]));
    CHECK(close(fds[1]));

    puts("TEST OK");
    return 0;
}
