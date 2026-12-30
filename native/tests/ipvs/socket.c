// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Both sockets stay inside isolated Guest namespaces. The parent network
// namespace runs IPVS. Neither endpoint shares the director's routes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/ip.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

static struct sockaddr_in addr(const char *ip, unsigned port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}

static int endpoint(const char *pid, int type)
{
    char path[96];
    snprintf(path, sizeof(path), "/proc/%s/ns/net", pid);
    int ns = open(path, O_RDONLY);
    CHECK(ns >= 0);
    CHECK(setns(ns, CLONE_NEWNET) == 0);
    close(ns);
    int s = socket(AF_INET, type, 0);
    CHECK(s >= 0);
    struct timeval tv = {.tv_sec = 2};
    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)));
    int one = 1;
    CHECK(!setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
    return s;
}

#include "icmp.h"

static void expect(int fd, const void *buf, size_t n)
{
    char rx[8192];
    CHECK(n <= sizeof(rx));
    CHECK(recv(fd, rx, n, MSG_WAITALL) == (ssize_t)n);
    CHECK(memcmp(rx, buf, n) == 0);
}

/* Guest UDP timeout is two seconds. Renew before expiry and keep the old
 * server tuple around to replay one delayed response after reconnecting. */
static void expiry(int c, int server)
{
    struct sockaddr_in old, peer;
    socklen_t len = sizeof(old);
    unsigned rx;
    for (unsigned i = 0; i < 6; i++) {
        if (i) sleep(i == 5 ? 4 : 1);
        CHECK(send(c, &i, sizeof(i), 0) == sizeof(i));
        CHECK(recvfrom(server, &rx, sizeof(rx), 0, (void *)&peer, &len) == sizeof(rx));
        CHECK(rx == i);
        if (!i) old = peer;
        int same = peer.sin_addr.s_addr == old.sin_addr.s_addr && peer.sin_port == old.sin_port;
        CHECK(same == (i != 5));
        if (!same) {
            CHECK(sendto(server, &rx, sizeof(rx), 0, (void *)&old, len) == sizeof(rx));
            struct pollfd p = {.fd = c, .events = POLLIN};
            CHECK(poll(&p, 1, 150) == 0);
        }
        CHECK(sendto(server, &rx, sizeof(rx), 0, (void *)&peer, len) == sizeof(rx));
        expect(c, &i, sizeof(i));
    }
    puts("PASS UDP renewal, expiry and late reply");
}

/* Keep the original 16-port test independent of the 65-object test. */
static void fill_pool(int server, struct sockaddr_in vip, uint32_t first, int objects)
{
    unsigned count = objects ? 65 : 16;
    int clients[65];
    struct sockaddr_in peers[65];
    for (unsigned i = 0; i <= count; i++) {
        int c = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(c >= 0);
        CHECK(connect(c, (void *)&vip, sizeof(vip)) == 0);
        CHECK(send(c, &i, sizeof(i), 0) == sizeof(i));
        struct pollfd p = {.fd = server, .events = POLLIN};
        if (i == count) {
            CHECK(!poll(&p, 1, 100));
            break;
        }
        CHECK(poll(&p, 1, 500) == 1);
        struct sockaddr_in peer;
        socklen_t len = sizeof(peer);
        unsigned rx;
        CHECK(recvfrom(server, &rx, sizeof(rx), 0, (void *)&peer, &len) == sizeof(rx));
        CHECK(rx == i);
        unsigned slot = ntohl(peer.sin_addr.s_addr) - first;
        unsigned port = ntohs(peer.sin_port) - 16384;
        CHECK(slot < 2 && port < (objects ? 16384U : 8U));
        for (unsigned j = 0; j < i; j++)
            CHECK(peer.sin_addr.s_addr != peers[j].sin_addr.s_addr ||
                  peer.sin_port != peers[j].sin_port);
        CHECK(sendto(server, &rx, sizeof(rx), 0, (void *)&peer, len) == sizeof(rx));
        expect(c, &i, sizeof(i));
        clients[i] = c;
        peers[i] = peer;
    }
    for (unsigned i = 0; i < count; i++) {
        unsigned data = 100 + i;
        CHECK(send(clients[i], &data, sizeof(data), 0) == sizeof(data));
        expect(server, &data, sizeof(data));
        CHECK(sendto(server, &data, sizeof(data), 0, (void *)&peers[i], sizeof(peers[i])) == sizeof(data));
        struct pollfd p = {.fd = clients[i], .events = POLLIN};
        CHECK(poll(&p, 1, 500) == 1);
        expect(clients[i], &data, sizeof(data));
        close(clients[i]);
    }
    printf("PASS pool %u unique mappings survive one rejected\n", count);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "occupy")) {
        for (int i = 0; i < 8; i++) {
            int s = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in local = addr(argv[2], 16384 + 2*i);
            CHECK(s >= 0 && !bind(s, (void *)&local, sizeof(local)));
        }
        CHECK(!close(creat("/tmp/occupied", 0600)));
        sleep(30);
        return 0;
    }
    if (argc != 8) {
        fprintf(stderr, "socket CLIENT_PID SERVER_PID tcp|udp|hold|rst|multi|zero|frag|icmp|mtu|drop|fill|objects VIP RIP LIP_MIN LIP_MAX\n");
        return 2;
    }
    int hold = !strcmp(argv[3], "hold");
    int multi = !strcmp(argv[3], "multi");
    int rst = !strcmp(argv[3], "rst");
    int direct = !strcmp(argv[3], "dr") || !strcmp(argv[3], "tun");
    int nat = !strcmp(argv[3], "nat");
    int load = nat || direct || !strcmp(argv[3], "fnat");
    int order = !strcmp(argv[3], "reorder");
    int batch = !strcmp(argv[3], "evict");
    int half = !strcmp(argv[3], "half") || batch;
    int tcp = !strcmp(argv[3], "tcp") || !strcmp(argv[3], "quote-tcp") ||
              hold || multi || rst || order || half;
    int type = tcp ? SOCK_STREAM : SOCK_DGRAM;
    int server = endpoint(argv[2], type);
    struct sockaddr_in rs = addr(direct ? argv[4] : argv[5], direct ? 9000 : nat ? 9101 : 9001);
    if (multi) rs.sin_addr.s_addr = INADDR_ANY;
    struct sockaddr_in vip = addr(argv[4], 9000);
    uint32_t first = ntohl(addr(argv[6], 0).sin_addr.s_addr);
    uint32_t last = ntohl(addr(argv[7], 0).sin_addr.s_addr);
    if (strcmp(argv[3], "icmp")) {
        CHECK(bind(server, (void *)&rs, sizeof(rs)) == 0);
        if (tcp) CHECK(listen(server, 8) == 0);
    }
    int c = endpoint(argv[1], type);
    if (rst) {
        struct sockaddr_in fixed = addr("10.0.0.2", 42000);
        CHECK(!bind(c, (void *)&fixed, sizeof(fixed)));
    }
    if (!strcmp(argv[3], "zero")) {
        int one = 1;
        CHECK(!setsockopt(c, SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one)));
        CHECK(!setsockopt(server, SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one)));
    }
    if (!strcmp(argv[3], "fill") || !strcmp(argv[3], "objects")) {
        fill_pool(server, vip, first, !strcmp(argv[3], "objects"));
        return 0;
    }
    int mtu = !strcmp(argv[3], "mtu");
    if (half) {
        if (batch) {
            for (int i = 1; i < 64; i++) {
                int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                CHECK(fd >= 0);
                CHECK(connect(fd, (void *)&vip, sizeof(vip)) < 0 && errno == EINPROGRESS);
            }
        }
        CHECK(!fcntl(c, F_SETFL, O_NONBLOCK));
        CHECK(connect(c, (void *)&vip, sizeof(vip)) < 0 && errno == EINPROGRESS);
        struct pollfd p = {.fd = c, .events = POLLOUT};
        CHECK(!poll(&p, 1, 1400));
        close(c);
        puts("PASS half-open SYN retransmission");
        return 0;
    }
    int discover = mtu ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
    CHECK(!setsockopt(c, IPPROTO_IP, IP_MTU_DISCOVER, &discover, sizeof(discover)));
    CHECK(connect(c, (void *)&vip, sizeof(vip)) == 0);
    if (!strcmp(argv[3], "expiry")) {
        expiry(c, server);
        return 0;
    }
    unsigned char msg[8192];
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = (i * 13 + 9) & 255;
    size_t n = mtu ? 1350 : (tcp || !strcmp(argv[3], "frag")) ? sizeof(msg) : 1024;
    CHECK(send(c, msg, n, 0) == (ssize_t)n);
    if (!strcmp(argv[3], "icmp") || mtu || !strcmp(argv[3], "drop")) {
        int expected = mtu ? EMSGSIZE : !strcmp(argv[3], "drop") ? EAGAIN : ECONNREFUSED;
        CHECK(recv(c, msg, sizeof(msg), 0) == -1 && errno == expected);
        if (expected == EAGAIN) {
            struct pollfd fd = {.fd = server, .events = POLLIN};
            CHECK(poll(&fd, 1, 0) == 0);
        }
        if (mtu) {
            int m;
            socklen_t l = sizeof(m);
            CHECK(!getsockopt(c, IPPROTO_IP, IP_MTU, &m, &l));
            CHECK(m == 1200);
            CHECK(send(c, msg, 1100, 0) == 1100);
            expect(server, msg, 1100);
            puts("PASS resumed after PMTU");
        }
        printf("PASS %s errno=%d\n", argv[3], expected);
        return 0;
    }
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    int s;
    if (tcp) {
        s = accept(server, (void *)&peer, &len);
        CHECK(s >= 0);
    } else {
        s = server;
        char b;
        CHECK(recvfrom(s, &b, 1, MSG_PEEK, (void *)&peer, &len) == 1);
        CHECK(!connect(s, (void *)&peer, len));
    }
    printf("backend peer %s:%u\n", inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));
    if (multi) {
        struct sockaddr_in local;
        CHECK(!getsockname(s, (void *)&local, &len));
        uint32_t ip = ntohl(local.sin_addr.s_addr);
        CHECK(ip == first || ip == last);
        CHECK(ntohl(peer.sin_addr.s_addr) == ip + 30);
    } else {
        CHECK(ntohl(peer.sin_addr.s_addr) >= first && ntohl(peer.sin_addr.s_addr) <= last);
    }
    if (nat || direct || !strcmp(argv[3], "rollback")) {
        struct sockaddr_in local;
        CHECK(!getsockname(c, (void *)&local, &len));
        CHECK(local.sin_port == peer.sin_port);
    } else {
        CHECK(ntohs(peer.sin_port) >= 16384 && ntohs(peer.sin_port) <= 32767);
    }
    for (int i = 0; i < (load ? 120 : 3); i++) {
        if (i) CHECK(send(c, msg, n, 0) == (ssize_t)n);
        expect(s, msg, n);
        msg[0]++;
        CHECK(send(s, msg, n, 0) == (ssize_t)n);
        expect(c, msg, n);
        if (load) usleep(25000);
        if (hold && !i) {
            CHECK(!close(creat("/tmp/connected", 0600)));
            for (int j = 0; j < 300 && access("/tmp/resume", F_OK); j++) usleep(50000);
            CHECK(!access("/tmp/resume", F_OK));
        }
    }
    if (!strncmp(argv[3], "quote-", 6)) {
        check_icmp(argv, c, tcp, rs, vip, peer);
        return 0;
    }
    if (order) {
        int one = 1;
        struct tcp_info info;
        socklen_t ninfo = sizeof(info);
        CHECK(!getsockopt(c, IPPROTO_TCP, TCP_INFO, &info, &ninfo));
        CHECK(info.tcpi_options & TCPI_OPT_SACK);
        CHECK(!setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)));
        for (int j = 0; j < 20; j++) {
            for (int k = 0; k < 16; k++) {
                msg[k*512] = j*16+k;
                CHECK(send(c, msg + k*512, 512, 0) == 512);
            }
            expect(s, msg, sizeof(msg));
        }
        printf("PASS TCP options=%u and in-order socket delivery\n", info.tcpi_options);
    }
    if (!strcmp(argv[3], "gso")) {
        int size = 1024;
        for (int i = 0; i < 2; i++) {
            int tx = i ? s : c, rx = i ? c : s;
            CHECK(!setsockopt(tx, IPPROTO_UDP, UDP_SEGMENT, &size, sizeof(size)));
            for (unsigned j = 0; j < 8; j++) msg[j * size] = i * 8 + j;
            CHECK(send(tx, msg, sizeof(msg), 0) == sizeof(msg));
            for (unsigned j = 0; j < 8; j++) expect(rx, msg + j * size, size);
        }
        puts("PASS UDP segmentation 2x8");
    }
    if (rst) {
        struct linger reset = {.l_onoff = 1};
        CHECK(!setsockopt(s, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)));
        close(s);
        CHECK(recv(c, msg, sizeof(msg), 0) < 0 && errno == ECONNRESET);
    } else if (tcp) {
        CHECK(!shutdown(c, SHUT_WR));
        CHECK(!recv(s, msg, sizeof(msg), 0));
        CHECK(!shutdown(s, SHUT_WR));
        CHECK(!recv(c, msg, sizeof(msg), 0));
        close(s);
    }
    close(c);
    close(server);
    printf("PASS %s payload=%zu\n", argv[3], n);
    return 0;
}
