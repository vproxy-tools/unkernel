/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "splice.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { PAGE = 4096, SIZE = 1024 * 1024 + 73 };
static unsigned char data[SIZE];

static int fixture(void)
{
    int fd = open("source", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    for (int i = 0; i < SIZE; ++i)
        data[i] = (unsigned char)(i * 7 + (i >> 8) + (i >> 12) * 31);
    for (int pos = 0; pos < SIZE;) {
        ssize_t n = write(fd, data + pos, SIZE - pos);
        CHECK(n > 0);
        pos += n;
    }
    CHECK(!lseek(fd, 0, SEEK_SET));
    return fd;
}

static void drain(int fd, int start, int count)
{
    unsigned char buf[PAGE];
    while (count > 0) {
        ssize_t n = read(fd, buf, count > PAGE ? PAGE : count);
        CHECK(n > 0 && !memcmp(buf, data + start, n));
        count -= n;
        start += n;
    }
}

static void check_file(int fd, off_t at, int start, size_t count)
{
    unsigned char buf[PAGE];
    CHECK(count <= sizeof(buf) && pread(fd, buf, count, at) == (ssize_t)count);
    CHECK(!memcmp(buf, data + start, count));
}

static void offsets(int src, int dst)
{
    int p[2], q[2];
    CHECK(!pipe2(p, O_NONBLOCK) && !pipe(q));
    off_t in = 13, out = 29;
    CHECK(sendfile(dst, src, &in, 53) == 53 && in == 66);
    CHECK(!lseek(src, 0, SEEK_CUR) && lseek(dst, 0, SEEK_CUR) == 53);
    check_file(dst, 0, 13, 53);
    CHECK(splice(src, &in, p[1], NULL, 67, 0) == 67 && in == 133);
    CHECK(splice(p[0], NULL, q[1], NULL, 67, SPLICE_F_MOVE) == 67);
    CHECK(splice(q[0], NULL, dst, &out, 67, 0) == 67 && out == 96);
    CHECK(!lseek(src, 0, SEEK_CUR) && lseek(dst, 0, SEEK_CUR) == 53);
    check_file(dst, 29, 66, 67);
    CHECK(lseek(src, SIZE - 37, SEEK_SET) == SIZE - 37);
    CHECK(splice(src, NULL, p[1], NULL, PAGE, 0) == 37 && lseek(src, 0, SEEK_CUR) == SIZE);
    CHECK(splice(p[0], NULL, dst, NULL, 37, 0) == 37 && lseek(dst, 0, SEEK_CUR) == 90);
    check_file(dst, 53, SIZE - 37, 37);
    CHECK(!splice(src, NULL, p[1], NULL, 1, 0));
    FAILS(splice(p[0], NULL, dst, NULL, 1, SPLICE_F_NONBLOCK), EAGAIN);
    FAILS(splice(src, NULL, dst, NULL, 1, 0), EINVAL);
    FAILS(splice(src, NULL, p[1], &out, 1, 0), ESPIPE);
    FAILS(splice(p[0], &in, dst, NULL, 1, 0), ESPIPE);
    FAILS(splice(src, &in, p[1], NULL, 1, 1U << 31), EINVAL);
    FAILS(syscall(SYS_splice, src, (void *)-1, p[1], NULL, 1, 0), EFAULT);
    FAILS(syscall(SYS_sendfile, p[1], src, (void *)-1, 1), EFAULT);
    CHECK(!syscall(SYS_splice, -1, (void *)-1, -1, (void *)-1, 0, 1U << 31));
    unsigned char byte;
    FAILS(read(p[0], &byte, 1), EAGAIN);
    CHECK(in == 133 && out == 96);
    CHECK(!close(p[0]) && !close(p[1]) && !close(q[0]) && !close(q[1]));
}

static void writeback(int src, int dst)
{
    int p[2];
    CHECK(!pipe2(p, O_NONBLOCK));
    off_t *ro = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(ro != MAP_FAILED);
    ro[0] = 509;
    ro[1] = SIZE;
    CHECK(!mprotect(ro, PAGE, PROT_READ));
    /* Reading the offset succeeds, but its update fails after transfer. */
    FAILS(sendfile(p[1], src, ro, 71), EFAULT);
    drain(p[0], 509, 71);
    FAILS(splice(src, ro, p[1], NULL, 93, 0), EFAULT);
    drain(p[0], 509, 93);
    CHECK(write(p[1], data + 123, 59) == 59);
    FAILS(splice(p[0], NULL, dst, ro, 59, 0), EFAULT);
    check_file(dst, 509, 123, 59);
    unsigned char byte;
    FAILS(read(p[0], &byte, 1), EAGAIN);
    FAILS(sendfile(p[1], src, ro + 1, 1), EFAULT);
    FAILS(sendfile(-1, src, ro, 1), EFAULT);
    FAILS(splice(src, ro + 1, p[1], NULL, 1, 0), EFAULT);
    FAILS(splice(src, ro, -1, NULL, 1, 0), EBADF);
    CHECK(ro[0] == 509 && ro[1] == SIZE);
    CHECK(lseek(src, 0, SEEK_CUR) == SIZE && lseek(dst, 0, SEEK_CUR) == 90);
    CHECK(!munmap(ro, PAGE) && !close(p[0]) && !close(p[1]));
}

static void boundaries(int src, int dst)
{
    int kw = open("/rw/export", O_RDWR), lib = open(LIBM, O_RDONLY), p[2];
    CHECK(kw >= 0 && lib >= 0 && !pipe2(p, O_NONBLOCK));
    off_t pos = 1;
    char c;
    CHECK(sendfile(dst, kw, &pos, 1) == 1 && pos == 2);
    CHECK(sendfile(kw, src, &pos, 1) == 1 && pos == 3);
    CHECK(splice(kw, &pos, p[1], NULL, 1, 0) == 1 && pos == 4);
    CHECK(read(p[0], &c, 1) == 1 && c == 'o');
    FAILS(splice(lib, &pos, p[1], NULL, 1, 0), EBADF);
    FAILS(sendfile(dst, lib, &pos, 1), EBADF);
    CHECK(write(p[1], "Y", 1) == 1);
    FAILS(splice(p[0], NULL, lib, &pos, 1, 0), EBADF);
    CHECK(splice(p[0], NULL, kw, &pos, 1, 0) == 1 && pos == 5);
    CHECK(pread(kw, &c, 1, 4) == 1 && c == 'Y');
    CHECK(pread(kw, &c, 1, 0) == 1 && c == (char)data[2]);
    CHECK(lseek(kw, 0, SEEK_CUR) == 1 && !lseek(lib, 0, SEEK_CUR));
    CHECK(pwrite(kw, "u", 1, 0) == 1 && pwrite(kw, "u", 1, 4) == 1);
    CHECK(!close(kw) && !close(lib) && !close(p[0]) && !close(p[1]));
}

static void pressure(int tx, int rx, int src)
{
    off_t pos = 13;
    CHECK(!lseek(src, 0, SEEK_SET) && !fcntl(tx, F_SETFL, O_NONBLOCK));
    /* Neither end drains the connection until the sender is blocked.
     * ACKs can temporarily free space after the first short transfer. */
    ssize_t n = sendfile(tx, src, &pos, SIZE - 13);
    CHECK(n > 0 && n < SIZE - 13 && pos == n + 13);
    for (;;) {
        off_t before = pos;
        n = sendfile(tx, src, &pos, SIZE - pos);
        if (n < 0) {
            CHECK(errno == EAGAIN && pos == before);
            break;
        }
        CHECK(n > 0 && pos == before + n && pos < SIZE);
    }
    CHECK(!lseek(src, 0, SEEK_CUR));
    drain(rx, 13, pos - 13);
    struct pollfd out = {.fd = tx, .events = POLLOUT};
    CHECK(poll(&out, 1, 5000) == 1 && (out.revents & POLLOUT));
    off_t resume = pos;
    CHECK(sendfile(tx, src, &pos, 19) == 19 && pos == resume + 19);
    drain(rx, resume, 19);
    CHECK(!fcntl(tx, F_SETFL, 0));
    CHECK(lseek(src, SIZE - 31, SEEK_SET) == SIZE - 31);
    CHECK(sendfile(tx, src, NULL, PAGE) == 31 && lseek(src, 0, SEEK_CUR) == SIZE);
    CHECK(!sendfile(tx, src, NULL, 1));
    drain(rx, SIZE - 31, 31);
}

static void transfer(int tx, int rx, int src, int dst, off_t start)
{
    int p[2];
    CHECK(!pipe(p));
    off_t from = start, to = start;
    CHECK(splice(src, &from, p[1], NULL, PAGE, 0) == PAGE && from == start + PAGE);
    for (int sent = 0; sent < PAGE;) {
        ssize_t n = splice(p[0], NULL, tx, NULL, PAGE - sent, SPLICE_F_MORE);
        CHECK(n > 0);
        sent += n;
    }
    CHECK(!shutdown(tx, SHUT_WR));
    while (to < start + PAGE) {
        ssize_t n = splice(rx, NULL, p[1], NULL, start + PAGE - to, 0);
        CHECK(n > 0);
        off_t previous = to;
        CHECK(splice(p[0], NULL, dst, &to, n, 0) == n && to == previous + n);
    }
    CHECK(!splice(rx, NULL, p[1], NULL, 1, 0));
    check_file(dst, start, start, PAGE);
    CHECK(!close(p[0]) && !close(p[1]));
}

static void network(int src, int dst, off_t base)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    int size = 16384;
    CHECK(listener >= 0 && client >= 0);
    CHECK(!setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)));
    CHECK(!setsockopt(client, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    CHECK(!bind(listener, (void *)&addr, len) && !listen(listener, 1));
    CHECK(!getsockname(listener, (void *)&addr, &len) && addr.sin_port);
    CHECK(!connect(client, (void *)&addr, len));
    int server = accept(listener, NULL, NULL);
    CHECK(server >= 0 && !close(listener));
    pressure(client, server, src);
    transfer(client, server, src, dst, base + PAGE);
    transfer(server, client, src, dst, base + 3 * PAGE);
    CHECK(!close(server) && !close(client));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    int guest = !strcmp(argv[1], "guest");
    int src = fixture(), dst = open("target", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(dst >= 0);
    offsets(src, dst);
    writeback(src, dst);
    if (guest)
        boundaries(src, dst);
    network(src, dst, 0);
    puts("PASS-SPLICE-LOCAL");
    if (guest) {
        int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
        network(src, dst, 4 * PAGE);
        puts("PASS-SPLICE-WORKNET");
    }
    CHECK(!close(src) && !close(dst));
    return 0;
}
