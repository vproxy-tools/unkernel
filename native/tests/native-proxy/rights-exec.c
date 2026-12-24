/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Verify EMU -> Native SCM_RIGHTS truncation (MSG_CTRUNC, no FD leak)
 * and Native -> EMU SCM_RIGHTS rejection (EOPNOTSUPP). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "rights-exec.c:%d: %s (errno %d)\n", __LINE__, #x, errno); \
    _Exit(91); \
} } while (0)

static union {
    struct cmsghdr align;
    unsigned char buf[CMSG_SPACE(sizeof(int))];
} control;

#ifdef EMULATED_PARENT
int main(void)
{
    int sv[2];
    CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(dup2(sv[1], 0) == 0);
        execl("/rx/rights-child", "rights-child", (char *)NULL);
        _Exit(92);
    }
    CHECK(!close(sv[1]));
    int file = open("/data/payload", O_RDONLY | O_CLOEXEC);
    CHECK(file >= 0);

    char token = 'f';
    struct iovec iov = {&token, 1};
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.buf, .msg_controllen = sizeof(control.buf),
    };
    memset(control.buf, 0, sizeof(control.buf));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &file, sizeof(file));
    CHECK(sendmsg(sv[0], &msg, MSG_NOSIGNAL) == 1);

    char reply = 0;
    CHECK(recv(sv[0], &reply, 1, 0) == 1 && reply == 'K');
    CHECK(!close(file) && !close(sv[0]));
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    puts("PASS-RIGHTS-EXEC");
    return 0;
}
#else
int main(void)
{
    int lib = open("/etc/ld.so.cache", O_RDONLY | O_CLOEXEC);
    CHECK(lib == 3);

    /* Receiving SCM_RIGHTS from EMU delivers payload with MSG_CTRUNC and no FD. */
    char token = 0;
    struct iovec iov = {&token, 1};
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.buf, .msg_controllen = sizeof(control.buf),
    };
    memset(control.buf, 0, sizeof(control.buf));
    CHECK(recvmsg(0, &msg, MSG_CMSG_CLOEXEC) == 1 && token == 'f');
    CHECK((msg.msg_flags & MSG_CTRUNC) && !msg.msg_controllen);
    /* Confirm no FD was leaked into the Native process. */
    int probe = dup(0);
    CHECK(probe == 4 && !close(probe));

    /* Sending SCM_RIGHTS from Native returns EOPNOTSUPP. */
    int fd = open("/data/payload", O_RDONLY | O_CLOEXEC);
    CHECK(fd == 4);
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof(control.buf);
    memset(control.buf, 0, sizeof(control.buf));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    CHECK(sendmsg(0, &msg, MSG_NOSIGNAL) == -1 && errno == EOPNOTSUPP);
    CHECK(!close(fd) && !close(lib));

    /* Plain payload over the same Unix socket succeeds. */
    CHECK(send(0, "K", 1, MSG_NOSIGNAL) == 1);
    return 0;
}
#endif
