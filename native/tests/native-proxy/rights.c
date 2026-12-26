/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "rights.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int guest, library, file, dir;

static void check_lib(int fd)
{
    char buf[4];
    CHECK(pread(fd, buf, sizeof(buf), 0) == 4 && !memcmp(buf, "\177ELF", 4));
}

static int next_fd(void)
{
    int copy = dup(file);
    CHECK(copy >= 0 && !close(copy));
    return copy;
}

enum { MAX_FILES = 4 };
struct payload {
    struct iovec vec;
    char tag;
    _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(MAX_FILES * sizeof(int))];
};

static struct msghdr message(struct payload *p, char tag, const int *fds, int count)
{
    CHECK(count >= 0 && count <= MAX_FILES);
    memset(p, 0, sizeof(*p));
    p->tag = tag;
    p->vec = (struct iovec){&p->tag, 1};
    struct msghdr msg = {.msg_iov = &p->vec, .msg_iovlen = 1,
                         .msg_control = p->control, .msg_controllen = sizeof(p->control)};
    if (fds) {
        size_t n = count * sizeof(int);
        msg.msg_controllen = CMSG_SPACE(n);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(n);
        memcpy(CMSG_DATA(c), fds, n);
    }
    return msg;
}

static int give(int tx, const int *fds, int count)
{
    struct payload p;
    struct msghdr msg = message(&p, 'F', fds, count);
    return sendmsg(tx, &msg, MSG_NOSIGNAL);
}

static void pairs(int type)
{
    int s[2];
    CHECK(!socketpair(AF_UNIX, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, s));
    for (int i = 0; i < 2; i++) {
        int got = 0;
        socklen_t len = sizeof(got);
        CHECK(!getsockopt(s[i], SOL_SOCKET, SO_TYPE, &got, &len) && got == type);
        CHECK(fcntl(s[i], F_GETFD) == FD_CLOEXEC && (fcntl(s[i], F_GETFL) & O_NONBLOCK));
    }
    char c;
    FAILS(read(s[1], &c, 1), EAGAIN);
    int pending = 0;
    CHECK(write(s[1], "X", 1) == 1);
    CHECK(!ioctl(s[0], FIONREAD, &pending) && pending == 1);
    CHECK(read(s[0], &c, 1) == 1 && c == 'X');
    if (guest)
        FAILS(give(s[0], &file, 1), EOPNOTSUPP);
    CHECK(!close(s[0]) && !close(s[1]));
}

static socklen_t unix_address(struct sockaddr_un *addr, int abstract, char id)
{
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    int len;
    if (abstract) {
        /* Both NUL bytes count in this length-delimited abstract name. */
        len = snprintf(addr->sun_path, sizeof(addr->sun_path), "%cUK-%d%c%c", 0, getpid(), 0, id);
    } else {
        len = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s/%c.sock",
                       guest ? "/tmp/rights" : ".", id) + 1;
    }
    CHECK(len > 1 && len < (int)sizeof(addr->sun_path));
    return offsetof(struct sockaddr_un, sun_path) + len;
}

static void named(int abstract)
{
    struct sockaddr_un server, client, addr;
    socklen_t slen = unix_address(&server, abstract, 's');
    socklen_t clen = unix_address(&client, abstract, 'c'), len = sizeof(addr);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0), tx = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(listener >= 0 && tx >= 0 && !bind(listener, (void *)&server, slen));
    CHECK(!listen(listener, 1) && !bind(tx, (void *)&client, clen));
    CHECK(!connect(tx, (void *)&server, slen));
    int rx = accept4(listener, (void *)&addr, &len, SOCK_CLOEXEC);
    CHECK(rx >= 0 && len == clen && !memcmp(&addr, &client, clen));
    len = sizeof(addr);
    CHECK(!getpeername(tx, (void *)&addr, &len) && len == slen && !memcmp(&addr, &server, slen));
    len = sizeof(addr);
    CHECK(!getsockname(rx, (void *)&addr, &len) && len == slen && !memcmp(&addr, &server, slen));
    if (!abstract)
        CHECK(!unlink(client.sun_path) && !unlink(server.sun_path));
    CHECK(!close(listener) && write(tx, "a", 1) == 1 && !close(tx));
    char c;
    CHECK(read(rx, &c, 1) == 1 && c == 'a' && !read(rx, &c, 1));
    CHECK(!close(rx));
}

static void tty_input(void)
{
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(master >= 0);
    CHECK(!grantpt(master));
    CHECK(!unlockpt(master));
    int slave = open(ptsname(master), O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(slave >= 0);
    struct termios mode;
    CHECK(!tcgetattr(slave, &mode));
    cfmakeraw(&mode);
    CHECK(!tcsetattr(slave, TCSANOW, &mode));
    char buf[4];
    int pending = -1;
    CHECK(write(master, "abc", 3) == 3);
    struct pollfd ready = {.fd = slave, .events = POLLIN};
    CHECK(poll(&ready, 1, 1000) == 1);
    CHECK(!ioctl(slave, FIONREAD, &pending) && pending == 3);
    CHECK(read(slave, buf, 3) == 3 && !memcmp(buf, "abc", 3));

    CHECK(!tcgetattr(slave, &mode));
    mode.c_lflag |= ICANON;
    CHECK(!tcsetattr(slave, TCSANOW, &mode));
    CHECK(write(master, "a", 1) == 1);
    CHECK(!ioctl(slave, FIONREAD, &pending) && pending == 0);
    CHECK(write(master, "\n", 1) == 1);
    CHECK(poll(&ready, 1, 1000) == 1);
    CHECK(!ioctl(slave, FIONREAD, &pending) && pending == 2);
    CHECK(read(slave, buf, 2) == 2 && !memcmp(buf, "a\n", 2));
    CHECK(!close(slave) && !close(master));
}

static void pipes(void)
{
    int fds[2];
#ifdef SYS_pipe
    CHECK(!syscall(SYS_pipe, fds));
#else
    CHECK(!pipe(fds));
#endif
    CHECK(!fcntl(fds[0], F_GETFD) && !fcntl(fds[1], F_GETFD));
    char byte;
    CHECK(write(fds[1], "A", 1) == 1 && !close(fds[1]));
    int pending = 0;
    CHECK(!ioctl(fds[0], FIONREAD, &pending) && pending == 1);
    CHECK(read(fds[0], &byte, 1) == 1 && byte == 'A');
    CHECK(!read(fds[0], &byte, 1) && !close(fds[0]));
    CHECK(!pipe2(fds, O_NONBLOCK | O_CLOEXEC));
    for (int i = 0; i < 2; i++)
        CHECK(fcntl(fds[i], F_GETFD) == FD_CLOEXEC && (fcntl(fds[i], F_GETFL) & O_NONBLOCK));
    FAILS(read(fds[0], &byte, 1), EAGAIN);
    CHECK(write(fds[1], "B", 1) == 1 && !close(fds[1]));
    CHECK(read(fds[0], &byte, 1) == 1 && byte == 'B');
    CHECK(!read(fds[0], &byte, 1) && !close(fds[0]));
}

static void errors(int tx, int rx)
{
    int before = next_fd();
    struct payload p;
    struct msghdr msg = message(&p, '!', &file, 1);
    CMSG_FIRSTHDR(&msg)->cmsg_len = 1;
    FAILS(sendmsg(tx, &msg, 0), EINVAL);
    if (guest) {
        FAILS(give(tx, &file, 1), EOPNOTSUPP);
        FAILS(give(tx, &library, 1), EOPNOTSUPP);
        struct payload out[2];
        struct mmsghdr senders[] = {
            {.msg_hdr = message(&out[0], 'a', NULL, 0)},
            {.msg_hdr = message(&out[1], 'b', &file, 1), .msg_len = 99},
        };
        senders[0].msg_hdr.msg_control = NULL;
        senders[0].msg_hdr.msg_controllen = 0;
        CHECK(syscall(SYS_sendmmsg, tx, senders, 2, 0) == 1);
        CHECK(senders[0].msg_len == 1 && senders[1].msg_len == 99);
        char c;
        CHECK(read(rx, &c, 1) == 1 && c == 'a');
    }
    msg = message(&p, 0, NULL, 0);
    FAILS(recvmsg(rx, &msg, MSG_DONTWAIT), EAGAIN);
    int pair[2];
    FAILS(pipe2(pair, O_RDWR), EINVAL);
    FAILS(syscall(SYS_pipe2, (void *)-1, O_CLOEXEC), EFAULT);
    FAILS(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, (void *)-1), EFAULT);
    CHECK(next_fd() == before);
    check_lib(library);
}

static void limits(void)
{
    int sv[2], pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) && sv[0] == 3 && sv[1] == 4);
    file = open("data", O_RDONLY);
    CHECK(file == 5);
    for (int i = 6; i < 15; ++i)
        CHECK(dup(file) == i);
    for (int attempt = 0; attempt < 4; ++attempt) {
        FAILS(pipe2(pair, O_CLOEXEC), EMFILE);
        FAILS(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), EMFILE);
        CHECK(next_fd() == 15);
    }
    for (int i = 3; i < 15; ++i)
        CHECK(!close(i));
    puts("PASS-RIGHTS-LIMIT");
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[2], "limit")) {
        struct rlimit max = {16, 16};
        if (!strcmp(argv[1], "direct"))
            CHECK(!setrlimit(RLIMIT_NOFILE, &max));
        limits();
        return 0;
    }
    CHECK(argc == 3 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    guest = !strcmp(argv[1], "guest");
    library = open(LIBM, O_RDONLY | O_CLOEXEC);
    file = open("data", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    dir = open(".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    CHECK(library == 3 && file == 4 && dir == 5 && write(file, "abcdef", 6) == 6);
    tty_input();
    pairs(SOCK_STREAM);
    pairs(SOCK_DGRAM);
    pairs(SOCK_SEQPACKET);
    named(0);
    named(1);
    int s[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, s) && s[0] == 6 && s[1] == 7);
    pipes();
    errors(s[0], s[1]);
    check_lib(library);
    CHECK(next_fd() == 8 && !close(library));
    CHECK(!close(s[0]) && !close(s[1]) && !close(dir) && !close(file));
    puts("PASS-RIGHTS");
    return 0;
}
