/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "IPC FAIL %d %s errno=%d\n", \
    __LINE__, #x, errno); exit(1); } } while (0)
#define FAILS(x, e) CHECK((x) == -1 && errno == (e))
#define ADDR(a) (struct sockaddr *)&(a), sizeof(a)

static void wait_read(int fd)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
}

static void check_type(const char *path, unsigned type)
{
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & S_IFMT) == type);
}

static void check_credentials(int fd)
{
    int one = 1;
    struct ucred cred;
    socklen_t n = sizeof(cred);
    FAILS(getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &n), EOPNOTSUPP);
    FAILS(setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)), EOPNOTSUPP);
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {(void *)"X", 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = control, .msg_controllen = sizeof(control)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    FAILS(sendmsg(fd, &msg, 0), EOPNOTSUPP);
}

static void client(int type, const char *path)
{
    int fd = socket(AF_UNIX, type, 0);
    CHECK(fd >= 0);
    int value = 65536;
    socklen_t n = sizeof(value);
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &value, n));
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/ipc/missing"};
    FAILS(connect(fd, ADDR(addr)), ENOENT);
    int shared = dup(fd);
    CHECK(shared >= 0 && !close(fd));
    strcpy(addr.sun_path, path);
    CHECK(!connect(shared, ADDR(addr)));
    CHECK(!getsockopt(shared, SOL_SOCKET, SO_SNDBUF, &value, &n) && value == 131072);
    check_credentials(shared);
    n = sizeof(addr);
    memset(&addr, 0, n);
    CHECK(!getpeername(shared, (void *)&addr, &n) && !strcmp(addr.sun_path, path));
    CHECK(write(shared, "abc", 3) == 3);
    wait_read(shared);
    char buf[16] = {0};
    CHECK(!ioctl(shared, FIONREAD, &value) && value == 3);
    CHECK(recv(shared, buf, 3, MSG_PEEK) == 3 && !memcmp(buf, "def", 3));
    CHECK(read(shared, buf, 3) == 3 && !memcmp(buf, "def", 3));
    CHECK(!close(shared));
}

static void server(void)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/ipc/listener"};
    int ep = epoll_create1(0), fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
    CHECK(ep >= 0 && fd >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    CHECK(!bind(fd, ADDR(addr)) && !listen(fd, 3));
    check_type(addr.sun_path, S_IFSOCK);
    CHECK(!chmod(addr.sun_path, 0777));
    CHECK(epoll_wait(ep, &ev, 1, 5000) == 1 && ev.data.fd == fd && (ev.events & EPOLLIN));
    int child = accept(fd, NULL, NULL);
    CHECK(child >= 0);
    check_credentials(child);
    CHECK(!close(ep) && !close(fd) && !unlink(addr.sun_path));
    char buf[8], control[128];
    struct iovec v = {buf, sizeof(buf)};
    struct msghdr msg = {.msg_iov = &v, .msg_iovlen = 1,
                         .msg_control = control, .msg_controllen = sizeof(control)};
    CHECK(recvmsg(child, &msg, 0) == 2 && !memcmp(buf, "hi", 2));
    CHECK(!msg.msg_controllen && (msg.msg_flags & MSG_CTRUNC));
    CHECK(write(child, "ok", 2) == 2 && !shutdown(child, SHUT_WR));
    CHECK(!read(child, buf, 1) && !close(child));
}

static void datagram(void)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/ipc/dgram"};
    int a = socket(AF_UNIX, SOCK_DGRAM, 0), b = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(a >= 0 && b >= 0);
    CHECK(!bind(a, ADDR(addr)));
    CHECK(sendto(b, "hi", 2, 0, ADDR(addr)) == 2);
    char buf[8];
    CHECK(recv(a, buf, sizeof(buf), 0) == 2 && !memcmp(buf, "hi", 2));
    CHECK(!unlink(addr.sun_path));
    addr.sun_path[0] = 0;
    FAILS(sendto(b, "x", 1, 0, ADDR(addr)), EXDEV);
    CHECK(!close(a) && !close(b));
    a = socket(AF_UNIX, SOCK_DGRAM, 0);
    b = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(!bind(a, ADDR(addr)) && !connect(b, ADDR(addr)));
    CHECK(write(b, "z", 1) == 1 && read(a, buf, 1) == 1 && buf[0] == 'z');
    CHECK(!close(a) && !close(b));
}

static void pipes(void)
{
    CHECK(!mkfifo("/ipc/to-host", 0666));
    check_type("/ipc/to-host", S_IFIFO);
    check_type("/ipc/from-host", S_IFIFO);
    FAILS(open("/ipc/to-host", O_WRONLY | O_NONBLOCK), ENXIO);
    int fd = open("/ipc/from-host", O_RDONLY);
    CHECK(fd >= 0);
    wait_read(fd);
    char buf[8];
    CHECK(read(fd, buf, 4) == 4 && !memcmp(buf, "fifo", 4));
    CHECK(!read(fd, buf, 1) && !close(fd));
    fd = open("/ipc/to-host", O_WRONLY);
    CHECK(fd >= 0 && write(fd, "pipe", 4) == 4 && !close(fd));
    CHECK(!mkfifo("/ipc/local", 0600));
    int r = open("/ipc/local", O_RDONLY | O_NONBLOCK);
    CHECK(r >= 0 && !read(r, buf, 1));
    int w = open("/ipc/local", O_WRONLY | O_NONBLOCK);
    CHECK(w >= 0 && !unlink("/ipc/local"));
    FAILS(read(r, buf, 1), EAGAIN);
    CHECK(!close(r));
    signal(SIGPIPE, SIG_IGN);
    FAILS(write(w, "x", 1), EPIPE);
    CHECK(!close(w));
}

static void cross(int server)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/ipc/long-"};
    memset(a.sun_path + strlen(a.sun_path), 's', sizeof(a.sun_path) - strlen(a.sun_path) - 1);
    char ch;
    CHECK(fd >= 0);
    if (server) {
        CHECK(!mkfifo("/ipc/shared", 0666));
        CHECK(!bind(fd, ADDR(a)) && !listen(fd, 2));
        int peer = accept(fd, NULL, NULL);
        CHECK(peer >= 0 && !close(fd));
        CHECK(read(peer, &ch, 1) == 1 && ch == 'a');
        int f = open("/ipc/shared", O_WRONLY);
        CHECK(f >= 0 && write(f, "b", 1) == 1 && !close(f));
        CHECK(!close(peer) && !unlink(a.sun_path) && !unlink("/ipc/shared"));
    } else {
        for (int i = 0; connect(fd, ADDR(a)); i++) {
            CHECK(i < 1000 && (errno == ENOENT || errno == ECONNREFUSED));
            usleep(10000);
        }
        CHECK(write(fd, "a", 1) == 1);
        int f = open("/ipc/shared", O_RDONLY);
        CHECK(f >= 0 && read(f, &ch, 1) == 1 && ch == 'b' && !close(f));
        CHECK(!close(fd));
    }
    puts("PASS-CROSS");
}

static void interrupted(int sig) { (void)sig; }

static void cancel(void)
{
    struct sigaction sa = {.sa_handler = interrupted};
    CHECK(!sigaction(SIGUSR1, &sa, NULL));
    CHECK(!mkfifo("/ipc/cancel", 0600));
    for (int i = 0; i < 2; ++i) {
        int status;
        pid_t parent = getpid(), child = fork();
        CHECK(child >= 0);
        if (!child) {
            usleep(150000);
            _exit(kill(parent, SIGUSR1) != 0);
        }
        FAILS(open("/ipc/cancel", i ? O_WRONLY : O_RDONLY), EINTR);
        CHECK(waitpid(child, &status, 0) == child && !status);
    }
    CHECK(!unlink("/ipc/cancel"));
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        cross(!strcmp(argv[1], "server"));
        return 0;
    }
    client(SOCK_STREAM, "/ipc/stream");
    client(SOCK_SEQPACKET, "/ipc/seq");
    server();
    datagram();
    pipes();
    cancel();
    puts("PASS-IPC");
    return 0;
}
