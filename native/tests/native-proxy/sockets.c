/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "sockets.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

union address {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};

static int family, initial = -1;
static socklen_t addrlen;
static union address tcp_peer, udp_peer;

static union address loopback(unsigned port)
{
    CHECK(port <= 65535);
    if (family == AF_INET)
        return (union address){.v4 = {.sin_family = AF_INET, .sin_port = htons(port),
                                     .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}};
    return (union address){.v6 = {.sin6_family = AF_INET6, .sin6_port = htons(port),
                                 .sin6_addr = in6addr_loopback}};
}

static int port(union address addr, socklen_t len)
{
    CHECK(len == addrlen && addr.sa.sa_family == family);
    if (family == AF_INET) {
        CHECK(addr.v4.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && addr.v4.sin_port);
        return ntohs(addr.v4.sin_port);
    }
    CHECK(IN6_IS_ADDR_LOOPBACK(&addr.v6.sin6_addr) && addr.v6.sin6_port);
    return ntohs(addr.v6.sin6_port);
}

static int endpoint(int fd, int peer)
{
    union address addr;
    socklen_t len = sizeof(addr);
    if (peer)
        CHECK(!getpeername(fd, &addr.sa, &len));
    else
        CHECK(!getsockname(fd, &addr.sa, &len));
    return port(addr, len);
}

static int option(int fd, int level, int key)
{
    int value = -1;
    socklen_t len = sizeof(value);
    CHECK(!getsockopt(fd, level, key, &value, &len) && len == sizeof(value));
    return value;
}

static void enable(int fd, int level, int key)
{
    int one = 1;
    CHECK(!setsockopt(fd, level, key, &one, sizeof(one)));
    CHECK(option(fd, level, key) == 1);
}

static int make_socket(int type)
{
    int fd = socket(family, type | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(option(fd, SOL_SOCKET, SO_TYPE) == type);
    CHECK(option(fd, SOL_SOCKET, SO_DOMAIN) == family);
    CHECK(option(fd, SOL_SOCKET, SO_PROTOCOL) == (type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP));
    return fd;
}

static union address bind_local(int fd)
{
    union address addr = loopback(0);
    if (family == AF_INET6)
        enable(fd, IPPROTO_IPV6, IPV6_V6ONLY);
    CHECK(!bind(fd, &addr.sa, addrlen));
    return loopback(endpoint(fd, 0));
}

static void read_stream(int fd, const char *expected)
{
    char buf[32];
    size_t len = strlen(expected);
    CHECK(len <= sizeof(buf));
    for (size_t i = 0; i < len;) {
        ssize_t n = read(fd, buf + i, len - i);
        CHECK(n > 0);
        i += n;
    }
    CHECK(!memcmp(buf, expected, len) && read(fd, buf, 1) == 0);
}

static void local_tcp(void)
{
    int listener = make_socket(SOCK_STREAM), client = make_socket(SOCK_STREAM);
    int value = 1;
    socklen_t len = sizeof(value);
    FAILS(getsockopt(client, SOL_SOCKET, 0x7fffffff, &value, &len), ENOPROTOOPT);
    FAILS(setsockopt(client, SOL_SOCKET, SO_KEEPALIVE, &value, 1), EINVAL);
    enable(client, IPPROTO_TCP, TCP_NODELAY);
    enable(listener, SOL_SOCKET, SO_REUSEADDR);
    union address addr = bind_local(listener), peer;
    CHECK(!listen(listener, 2) && option(listener, SOL_SOCKET, SO_ACCEPTCONN) == 1);
    CHECK(!connect(client, &addr.sa, addrlen));
    len = sizeof(peer);
    int flags = SOCK_CLOEXEC | SOCK_NONBLOCK;
    int fd = family == AF_INET ? accept(listener, &peer.sa, &len)
                                : accept4(listener, &peer.sa, &len, flags);
    CHECK(fd >= 0 && port(peer, len) == endpoint(client, 0));
    CHECK(endpoint(fd, 1) == endpoint(client, 0));
    CHECK(endpoint(fd, 0) == endpoint(client, 1) && endpoint(fd, 0) == endpoint(listener, 0));
    /* A short address buffer receives a prefix and the true length. */
    memset(&peer, 0x5a, sizeof(peer));
    len = sizeof(sa_family_t);
    CHECK(!getpeername(fd, &peer.sa, &len) && len == addrlen);
    CHECK(peer.sa.sa_family == family && peer.sa.sa_data[0] == 0x5a);
    CHECK(fcntl(fd, F_GETFD) == (family == AF_INET ? 0 : FD_CLOEXEC));
    int status = fcntl(fd, F_GETFL);
    CHECK(status >= 0 && (status & O_NONBLOCK) == (family == AF_INET ? 0 : O_NONBLOCK));
    int server = dup(fd);
    CHECK(server >= 0 && !fcntl(server, F_GETFD));
    CHECK(!fcntl(server, F_SETFL, O_NONBLOCK));
    status = fcntl(fd, F_GETFL);
    CHECK(status >= 0 && (status & O_NONBLOCK));
    char byte;
    FAILS(read(fd, &byte, 1), EAGAIN);
    FAILS(syscall(SYS_recvfrom, fd, (void *)1, 1, MSG_DONTWAIT, NULL, NULL), EAGAIN);
    CHECK(!fcntl(fd, F_SETFL, 0) && !close(fd) && !close(listener));
    CHECK(write(client, "ping", 4) == 4 && !shutdown(client, SHUT_WR));
    FAILS(sendto(client, "x", 1, MSG_NOSIGNAL, NULL, 0), EPIPE);
    CHECK(recvfrom(server, &byte, 1, MSG_PEEK, NULL, NULL) == 1 && byte == 'p');
    CHECK(!ioctl(server, FIONREAD, &value) && value == 4);
    read_stream(server, "ping");
    CHECK(syscall(SYS_recvfrom, server, (void *)1, 1, 0, NULL, NULL) == 0);
    CHECK(write(server, "pong", 4) == 4 && !shutdown(server, SHUT_WR));
    read_stream(client, "pong");
    CHECK(!close(server) && !close(client));
}

static void local_udp(void)
{
    int a = make_socket(SOCK_DGRAM), b = make_socket(SOCK_DGRAM);
    union address src = bind_local(a), dst = bind_local(b), from;
    socklen_t len = sizeof(from);
    char buf[] = "........";
    int pending = -1;
    CHECK(sendto(a, "datagram", 8, 0, &dst.sa, addrlen) == 8);
    CHECK(recvfrom(b, buf, 2, MSG_PEEK | MSG_TRUNC, &from.sa, &len) == 8);
    CHECK(!memcmp(buf, "da......", 8) && port(from, len) == port(src, addrlen));
    CHECK(!ioctl(b, FIONREAD, &pending) && pending == 8);
    CHECK(recvfrom(b, buf, 3, MSG_TRUNC, &from.sa, &len) == 8);
    CHECK(!memcmp(buf, "dat.....", 8) && port(from, len) == port(src, addrlen));
    CHECK(!connect(b, &src.sa, addrlen) && endpoint(b, 1) == port(src, addrlen));
    CHECK(!write(b, "", 0) && !read(a, buf, sizeof(buf)));
    CHECK(write(b, "reply", 5) == 5 && read(a, buf, sizeof(buf)) == 5);
    CHECK(!memcmp(buf, "reply", 5));
    CHECK(!sendto(a, "", 0, 0, &dst.sa, addrlen));
    CHECK(!recvfrom(b, buf, sizeof(buf), 0, NULL, NULL));
    CHECK(!sendto(a, "", 0, 0, &dst.sa, addrlen));
    CHECK(!syscall(SYS_recvfrom, b, (void *)1, 1, 0, NULL, NULL));
    FAILS(syscall(SYS_sendto, a, (void *)1, 1, 0, &dst.sa, addrlen), EFAULT);
    FAILS(recvfrom(b, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL), EAGAIN);
    CHECK(!close(a) && !close(b));
}

struct clients { int tcp, udp; };

static struct clients clients(void)
{
    return (struct clients){make_socket(SOCK_STREAM), make_socket(SOCK_DGRAM)};
}

/* The two Python endpoints exist only on the Host loopback interfaces. */
static void isolated(struct clients c)
{
    FAILS(connect(c.tcp, &tcp_peer.sa, addrlen), ECONNREFUSED);
    CHECK(sendto(c.udp, "isolated", 8, 0, &udp_peer.sa, addrlen) == 8);
    CHECK(!close(c.tcp) && !close(c.udp));
}

static void exchange(struct clients c, const char *role)
{
    size_t n = strlen(role);
    CHECK(!connect(c.tcp, &tcp_peer.sa, addrlen));
    CHECK(endpoint(c.tcp, 1) == port(tcp_peer, addrlen));
    CHECK(write(c.tcp, role, n) == (ssize_t)n && !shutdown(c.tcp, SHUT_WR));
    read_stream(c.tcp, role);
    CHECK(!close(c.tcp));
    CHECK(sendto(c.udp, role, n, 0, &udp_peer.sa, addrlen) == (ssize_t)n);
    union address from;
    socklen_t len = sizeof(from);
    char buf[32];
    CHECK(recvfrom(c.udp, buf, sizeof(buf), 0, &from.sa, &len) == (ssize_t)n);
    CHECK(!memcmp(buf, role, n) && port(from, len) == port(udp_peer, addrlen));
    CHECK(!close(c.udp));
}

static void *worker(void *unused)
{
    (void)unused;
    exchange(clients(), "inherited");
    if (initial >= 0) {
        CHECK(!setns(initial, 0));
        isolated(clients());
    }
    return NULL;
}

static void process_inheritance(void)
{
    struct clients inherited = clients();
    int gate[2];
    CHECK(!pipe(gate));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        char byte;
        CHECK(!close(gate[1]));
        CHECK(read(gate[0], &byte, 1) == 0 && !close(gate[0]));
        exchange(clients(), "child");
        if (initial >= 0) {
            CHECK(!setns(initial, CLONE_NEWNET));
            isolated(clients());
        }
        /* The parent already closed its last references. Neither that
         * close nor our namespace switch may reroute these descriptors. */
        exchange(inherited, "parent-closed");
        _exit(0);
    }
    CHECK(!close(inherited.tcp) && !close(inherited.udp));
    CHECK(!close(gate[0]) && !close(gate[1]));
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

int main(int argc, char **argv)
{
    CHECK(argc == 5 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct") ||
                        !strcmp(argv[1], "disabled")));
    CHECK(!strcmp(argv[2], "4") || !strcmp(argv[2], "6"));
    family = atoi(argv[2]) == 4 ? AF_INET : AF_INET6;
    addrlen = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    tcp_peer = loopback(atoi(argv[3]));
    udp_peer = loopback(atoi(argv[4]));
    local_tcp();
    local_udp();
    if (!strcmp(argv[1], "disabled")) {
        FAILS(open("/run/netns/hostnet", O_RDONLY), ENOENT);
        isolated(clients());
        printf("PASS-SOCKETS-%s\n", argv[2]);
        return 0;
    }
    if (!strcmp(argv[1], "guest")) {
        initial = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
        int host = open("/run/netns/hostnet", O_RDONLY | O_CLOEXEC);
        CHECK(initial >= 0 && host >= 0);
        FAILS(setns(-1, CLONE_NEWNET), EBADF);
        isolated(clients());
        struct clients old = clients();
        CHECK(!setns(host, CLONE_NEWNET) && !close(host));
        isolated(old);
        local_tcp();
        local_udp();
    }
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, worker, NULL));
    CHECK(!pthread_join(thread, NULL));
    process_inheritance();
    /* Only the worker and child switched back. These must still be Host
     * sockets, even when first connected after restoring our namespace. */
    struct clients retained = clients();
    if (initial >= 0) {
        CHECK(!setns(initial, CLONE_NEWNET) && !close(initial));
        isolated(clients());
    }
    exchange(retained, "retained");
    printf("PASS-SOCKETS-%s\n", argv[2]);
    return 0;
}
