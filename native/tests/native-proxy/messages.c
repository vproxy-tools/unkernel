/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "messages.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

/* Use the batch syscalls directly, including the kernel timeout writeback. */
#define SEND(fd, batch, n, flags) syscall(SYS_sendmmsg, fd, batch, n, flags)
#define RECV(fd, batch, n, flags, timeout) syscall(SYS_recvmmsg, fd, batch, n, flags, timeout)

static int guest;

static int bound(int type, struct sockaddr_in *addr)
{
    int fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);
    *addr = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(*addr);
    CHECK(fd >= 0 && !bind(fd, (void *)addr, len));
    CHECK(!getsockname(fd, (void *)addr, &len) && addr->sin_port);
    return fd;
}

static void stream(void)
{
    struct sockaddr_in addr;
    int listener = bound(SOCK_STREAM, &addr), tx = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!listen(listener, 1) && tx >= 0 && !connect(tx, (void *)&addr, sizeof(addr)));
    int rx = accept(listener, NULL, NULL);
    CHECK(rx >= 0 && !close(listener));
    struct iovec out[] = {{"ab", 2}, {NULL, 0}, {"cdef", 4}};
    struct msghdr msg = {.msg_iov = out, .msg_iovlen = 3};
    CHECK(sendmsg(tx, &msg, MSG_NOSIGNAL) == 6);
    struct iovec tail[] = {{"ghij", 4}, {"kl", 2}, {"mnopqr", 6}};
    struct mmsghdr batch[] = {
        {.msg_hdr = {.msg_iov = tail, .msg_iovlen = 2}},
        {.msg_hdr = {.msg_iov = tail + 2, .msg_iovlen = 1}},
    };
    CHECK(SEND(tx, batch, 2, 0) == 2 && batch[0].msg_len == 6 && batch[1].msg_len == 6);
    CHECK(!shutdown(tx, SHUT_WR));
    FAILS(sendmsg(tx, &msg, MSG_NOSIGNAL), EPIPE);
    char buf[18];
    struct iovec in[] = {{buf + 12, 6}, {buf, 12}};
    struct msghdr reply = {.msg_iov = in, .msg_iovlen = 2};
    CHECK(recvmsg(rx, &reply, MSG_WAITALL) == 18 && !memcmp(buf, "ghijklmnopqrabcdef", 18));
    CHECK(!recvmsg(rx, &reply, 0));
    CHECK(!close(tx) && !close(rx));
}

static void vectors(int tx, int rx, struct sockaddr_in *src, struct sockaddr_in *dst)
{
    struct iovec out[] = {{"a\0", 2}, {NULL, 0}, {"bcdef", 5}};
    struct msghdr msg = {.msg_name = dst, .msg_namelen = sizeof(*dst),
                         .msg_iov = out, .msg_iovlen = 3};
    CHECK(sendmsg(tx, &msg, 0) == 7);
    struct sockaddr_in from = {.sin_port = 42};
    char buf[] = "........";
    struct iovec in[] = {{buf + 4, 2}, {NULL, 0}, {buf, 2}};
    struct msghdr reply = {.msg_name = &from, .msg_namelen = sizeof(sa_family_t),
                           .msg_iov = in, .msg_iovlen = 3};
    CHECK(recvmsg(rx, &reply, MSG_PEEK | MSG_TRUNC) == 7);
    CHECK(reply.msg_flags == MSG_TRUNC && !memcmp(buf, "bc..a\0..", 8));
    CHECK(reply.msg_namelen == sizeof(from) && from.sin_family == AF_INET && from.sin_port == 42);
    CHECK(reply.msg_iov == in && reply.msg_iovlen == 3 && in[0].iov_base == buf + 4);
    CHECK(recvmsg(rx, &reply, MSG_PEEK) == 4 && reply.msg_flags == MSG_TRUNC);
    in[0] = (struct iovec){buf, 2};
    in[2] = (struct iovec){buf + 2, 6};
    CHECK(recvmsg(rx, &reply, 0) == 7 && !memcmp(buf, "a\0bcdef.", 8));
    CHECK(!reply.msg_flags && from.sin_port == src->sin_port);
    CHECK(from.sin_addr.s_addr == src->sin_addr.s_addr);
    CHECK(!connect(tx, (void *)dst, sizeof(*dst)));
    struct msghdr empty = {0};
    CHECK(!sendmsg(tx, &empty, 0) && !recvmsg(rx, &empty, 0));
    reply.msg_flags = 73;
    FAILS(recvmsg(rx, &reply, MSG_DONTWAIT), EAGAIN);
    CHECK(reply.msg_flags == 73 && reply.msg_namelen == sizeof(from));
    struct msghdr bad = {.msg_iov = (void *)-1, .msg_iovlen = 1};
    FAILS(sendmsg(tx, &bad, 0), EFAULT);
    FAILS(recvmsg(rx, &bad, MSG_DONTWAIT), EFAULT);
    bad.msg_iovlen = IOV_MAX + 1;
    FAILS(sendmsg(tx, &bad, 0), EMSGSIZE);
    FAILS(recvmsg(rx, &bad, MSG_DONTWAIT), EMSGSIZE);
    static char large[65537];
    struct iovec data = {large, sizeof(large)};
    bad = (struct msghdr){.msg_iov = &data, .msg_iovlen = 1};
    FAILS(sendmsg(tx, &bad, 0), EMSGSIZE);
    FAILS(write(tx, large, sizeof(large)), EMSGSIZE);
    struct iovec split[] = {{large, 65536}, {large + 65536, 1}};
    FAILS(writev(tx, split, 2), EMSGSIZE);
    FAILS(recv(rx, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN);
    if (guest) {
        bad = (struct msghdr){.msg_control = large, .msg_controllen = 2049};
        FAILS(sendmsg(tx, &bad, 0), ENOBUFS);
    }
    data.iov_len = 65536;
    CHECK(send(tx, "!", 1, 0) == 1);
    reply = (struct msghdr){.msg_iov = &data, .msg_iovlen = 1};
    CHECK(recvmsg(rx, &reply, 0) == 1 && large[0] == '!');
}

static void batch(int tx, int rx)
{
    struct iovec out[] = {{"on", 2}, {"e", 1}, {"two!", 4}};
    struct mmsghdr senders[] = {
        {.msg_hdr = {.msg_iov = out, .msg_iovlen = 2}},
        {.msg_hdr = {.msg_iov = out + 2, .msg_iovlen = 1}},
        {.msg_hdr = {.msg_iov = out, .msg_iovlen = IOV_MAX + 1}, .msg_len = 91},
    };
    CHECK(SEND(tx, senders, 3, 0) == 2);
    CHECK(senders[0].msg_len == 3 && senders[1].msg_len == 4 && senders[2].msg_len == 91);
    FAILS(SEND(tx, senders + 2, 1, 0), EMSGSIZE);
    char buf[] = "........";
    struct iovec in[] = {{buf, 1}, {buf + 1, 3}, {buf + 4, 2}};
    struct mmsghdr items[] = {
        {.msg_hdr = {.msg_iov = in, .msg_iovlen = 2}},
        {.msg_hdr = {.msg_iov = in + 2, .msg_iovlen = IOV_MAX + 1}, .msg_len = 92},
    };
    /* A bad second header leaves its packet queued and a pending error
     * for the next recvmmsg. EAGAIN after MSG_WAITFORONE is not saved. */
    CHECK(RECV(rx, items, 2, 0, NULL) == 1);
    CHECK(items[0].msg_len == 3 && items[1].msg_len == 92 && !memcmp(buf, "one.", 4));
    items[1].msg_hdr.msg_iovlen = 1;
    FAILS(RECV(rx, items, 2, MSG_DONTWAIT, NULL), EMSGSIZE);
    struct timespec t = {.tv_sec = 3};
    CHECK(RECV(rx, items, 2, MSG_WAITFORONE, &t) == 1);
    CHECK(t.tv_sec >= 0 && t.tv_sec < 3 && items[0].msg_len == 4);
    CHECK(items[1].msg_len == 92 && !memcmp(buf, "two!....", 8));
    FAILS(RECV(rx, items, 2, MSG_DONTWAIT, NULL), EAGAIN);
    CHECK(SEND(tx, senders, 2, 0) == 2);
    CHECK(RECV(rx, items, 2, MSG_TRUNC, NULL) == 2);
    CHECK(items[0].msg_len == 3 && items[1].msg_len == 4);
    CHECK(!items[0].msg_hdr.msg_flags && items[1].msg_hdr.msg_flags == MSG_TRUNC);
    CHECK(!memcmp(buf, "one!tw..", 8));
    /* Linux checks the time limit after each successful receive. */
    CHECK(SEND(tx, senders, 2, 0) == 2);
    t = (struct timespec){0};
    CHECK(RECV(rx, items, 2, 0, &t) == 1 && items[0].msg_len == 3);
    CHECK(RECV(rx, items, 1, 0, NULL) == 1 && items[0].msg_len == 4);
    /* SO_ERROR and the next recvmmsg consume the same deferred error. */
    CHECK(SEND(tx, senders, 2, 0) == 2);
    items[1].msg_hdr.msg_iovlen = IOV_MAX + 1;
    CHECK(RECV(rx, items, 2, 0, NULL) == 1 && items[0].msg_len == 3);
    int error = 0;
    socklen_t optlen = sizeof(error);
    CHECK(!getsockopt(rx, SOL_SOCKET, SO_ERROR, &error, &optlen) && error == EMSGSIZE);
    CHECK(!getsockopt(rx, SOL_SOCKET, SO_ERROR, &error, &optlen) && error == 0);
    CHECK(RECV(rx, items, 1, 0, NULL) == 1 && items[0].msg_len == 4);
    t.tv_nsec = 1000000000;
    FAILS(RECV(rx, items, 1, MSG_DONTWAIT, &t), EINVAL);
}

static void writeback(int tx, int rx)
{
    size_t page = getpagesize();
    struct mmsghdr *item = mmap(NULL, page, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(item != MAP_FAILED);
    char data[] = "test";
    struct iovec vec = {data, 4};
    *item = (struct mmsghdr){.msg_hdr = {.msg_iov = &vec, .msg_iovlen = 1}, .msg_len = 93};
    CHECK(!mprotect(item, page, PROT_READ));
    /* The datagram is already sent when writing msg_len fails. Receiving
     * likewise transfers the payload before copying back the header. */
    FAILS(SEND(tx, item, 1, 0), EFAULT);
    CHECK(item->msg_len == 93);
    memset(data, 0, 4);
    FAILS(RECV(rx, item, 1, 0, NULL), EFAULT);
    CHECK(item->msg_len == 93 && !memcmp(data, "test", 4));
    FAILS(recv(rx, data, 4, MSG_DONTWAIT), EAGAIN);
    CHECK(!munmap(item, page));
}

static void ancillary(int tx, int rx, int worknet)
{
    int one = 1, ttl = 42;
    CHECK(!setsockopt(rx, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)));
    if (!worknet)
        CHECK(!setsockopt(rx, IPPROTO_IP, IP_RECVTTL, &one, sizeof(one)));
    union { struct cmsghdr align; unsigned char data[128]; } control = {0};
    struct iovec out = {"C", 1};
    struct msghdr msg = {.msg_iov = &out, .msg_iovlen = 1, .msg_control = control.data,
                         .msg_controllen = CMSG_SPACE(sizeof(ttl))};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = IPPROTO_IP;
    c->cmsg_type = IP_TTL;
    c->cmsg_len = CMSG_LEN(sizeof(ttl));
    memcpy(CMSG_DATA(c), &ttl, sizeof(ttl));
    if (worknet) {
        FAILS(sendmsg(tx, &msg, 0), EOPNOTSUPP);
        msg.msg_control = NULL;
        msg.msg_controllen = 0;
    }
    CHECK(sendmsg(tx, &msg, 0) == 1);
    char value;
    struct iovec in = {&value, 1};
    struct msghdr reply = {.msg_iov = &in, .msg_iovlen = 1, .msg_control = control.data,
                           .msg_controllen = 1};
    if (!worknet) {
        CHECK(recvmsg(rx, &reply, MSG_PEEK) == 1 && (reply.msg_flags & MSG_CTRUNC));
        CHECK(!reply.msg_controllen);
    }
    memset(control.data, 0, sizeof(control.data));
    reply.msg_controllen = sizeof(control.data);
    CHECK(recvmsg(rx, &reply, 0) == 1 && value == 'C' && !reply.msg_flags);
    if (worknet) {
        CHECK(!reply.msg_controllen);
        return;
    }
    int seen = 0;
    for (c = CMSG_FIRSTHDR(&reply); c; c = CMSG_NXTHDR(&reply, c)) {
        CHECK(c->cmsg_level == IPPROTO_IP);
        if (c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo pkt;
            CHECK(c->cmsg_len == CMSG_LEN(sizeof(pkt)));
            memcpy(&pkt, CMSG_DATA(c), sizeof(pkt));
            CHECK(pkt.ipi_ifindex > 0 && pkt.ipi_addr.s_addr == htonl(INADDR_LOOPBACK));
            seen |= 1;
        } else {
            int got;
            CHECK(c->cmsg_type == IP_TTL && c->cmsg_len == CMSG_LEN(sizeof(got)));
            memcpy(&got, CMSG_DATA(c), sizeof(got));
            CHECK(got == ttl);
            seen |= 2;
        }
    }
    CHECK(seen == 3);
}

static _Thread_local volatile sig_atomic_t caught;

static void handler(int sig)
{
    caught = sig;
}

static void *interrupt(void *arg)
{
    struct timespec delay = {.tv_nsec = 60000000};
    CHECK(!clock_nanosleep(CLOCK_MONOTONIC, 0, &delay, NULL));
    CHECK(!pthread_kill(*(pthread_t *)arg, SIGUSR1) && !caught);
    return NULL;
}

static long millis(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void blocking(int rx)
{
    struct sigaction act = {.sa_handler = handler};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    sigset_t mask;
    CHECK(!sigemptyset(&mask) && !sigaddset(&mask, SIGUSR1));
    CHECK(!pthread_sigmask(SIG_UNBLOCK, &mask, NULL));
    pthread_t self = pthread_self(), worker;
    char data[] = "....";
    struct iovec vec = {data, 4};
    struct mmsghdr item = {.msg_hdr = {.msg_iov = &vec, .msg_iovlen = 1}, .msg_len = 94};
    for (int batch = 0; batch < 2; ++batch) {
        struct timespec t = {.tv_sec = 5};
        caught = 0;
        CHECK(!pthread_create(&worker, NULL, interrupt, &self));
        if (batch)
            FAILS(RECV(rx, &item, 1, 0, &t), EINTR);
        else
            FAILS(recvmsg(rx, &item.msg_hdr, 0), EINTR);
        CHECK(caught == SIGUSR1 && !pthread_join(worker, NULL));
        CHECK(item.msg_len == 94 && !memcmp(data, "....", 4) && t.tv_sec == 5 && !t.tv_nsec);
    }
    struct timeval timeout = {.tv_usec = 100000};
    CHECK(!setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    long start = millis();
    FAILS(RECV(rx, &item, 1, MSG_WAITFORONE, NULL), EAGAIN);
    CHECK(millis() - start >= 80 && item.msg_len == 94);
}

static void exercise(int worknet)
{
    stream();
    struct sockaddr_in src, dst;
    int tx = bound(SOCK_DGRAM, &src), rx = bound(SOCK_DGRAM, &dst);
    vectors(tx, rx, &src, &dst);
    batch(tx, rx);
    writeback(tx, rx);
    ancillary(tx, rx, worknet);
    blocking(rx);
    CHECK(!close(tx) && !close(rx));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    guest = !strcmp(argv[1], "guest");
    exercise(0);
    puts("PASS-MESSAGES-LOCAL");
    if (guest) {
        int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
        exercise(1);
        puts("PASS-MESSAGES-WORKNET");
    }
    return 0;
}
