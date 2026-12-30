/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Closed Guest-only ICMP endpoints. Verify the complete returned quote. */
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

struct quote {
    struct icmphdr error;
    struct iphdr ip;
    union {
        struct udphdr udp;
        struct tcphdr tcp;
    } l4;
};

static uint16_t checksum(const void *p, size_t len, unsigned sum)
{
    for (const unsigned char *b = p; len; b += 2, len -= 2) {
        uint16_t word;
        memcpy(&word, b, 2);
        sum += word;
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t transport_checksum(struct quote *q)
{
    unsigned length = ntohs(q->ip.tot_len) - sizeof(q->ip);
    unsigned sum = htons(q->ip.protocol) + htons(length);
    sum += (uint16_t)~checksum(&q->ip.saddr, 8, 0);
    return checksum(&q->l4, length, sum);
}

static int icmp_endpoint(const char *pid, const char *host)
{
    close(endpoint(pid, SOCK_DGRAM));
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    CHECK(s >= 0);
    struct sockaddr_in local = addr(host, 0);
    CHECK(!bind(s, (void *)&local, sizeof(local)));
    return s;
}

static void quotes(int tx, int rx, int tcp, int client_side,
                   struct sockaddr_in from, struct sockaddr_in to,
                   struct sockaddr_in translated_src, struct sockaddr_in translated_dst)
{
    for (int test = 0; test < 7; test++) {
        int invalid = test >= 4;
        struct quote q = {0};
        q.error.type = test == 2 ? ICMP_TIME_EXCEEDED : ICMP_DEST_UNREACH;
        q.error.code = test == 2 ? ICMP_EXC_TTL : test == 1 ? ICMP_FRAG_NEEDED : ICMP_PORT_UNREACH;
        if (test == 1) q.error.un.frag.mtu = htons(1232);
        q.ip.version = 4;
        q.ip.ihl = 5;
        q.ip.ttl = 63;
        q.ip.protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP;
        q.ip.saddr = from.sin_addr.s_addr;
        q.ip.daddr = to.sin_addr.s_addr;
        unsigned length = tcp ? sizeof(q.l4.tcp) : sizeof(q.l4.udp);
        q.ip.tot_len = htons(sizeof(q.ip) + length);
        q.ip.frag_off = htons(test == 6 ? 1 : IP_DF);
        q.ip.check = checksum(&q.ip, sizeof(q.ip), 0);
        q.l4.udp.source = from.sin_port;
        q.l4.udp.dest = test == 5 ? htons(17) : to.sin_port;
        if (tcp) {
            q.l4.tcp.doff = 5;
            q.l4.tcp.ack = 1;
            q.l4.tcp.check = transport_checksum(&q);
        } else {
            q.l4.udp.len = htons(length);
            if (test != 3) q.l4.udp.check = transport_checksum(&q);
        }
        unsigned n = sizeof(q.error) + sizeof(q.ip) +
                     (test == 4 ? 4 : test == 3 ? 8 : length);
        q.error.checksum = checksum(&q, n, 0);
        CHECK(sendto(tx, &q, n, 0, (void *)&from, sizeof(from)) == (ssize_t)n);
        struct pollfd fd = {.fd = rx, .events = POLLIN};
        int ready = poll(&fd, 1, invalid ? 80 : 1500);
        if (invalid) {
            CHECK(ready == 0);
            continue;
        }
        if (ready != 1)
            fprintf(stderr, "missing ICMP client_side=%d tcp=%d case=%d\n", client_side, tcp, test);
        CHECK(ready == 1);
        struct {
            struct iphdr outer;
            struct quote inner;
            char extra[128];
        } wire;
        CHECK(recv(rx, &wire, sizeof(wire), 0) == (ssize_t)(sizeof(wire.outer) + n));
        struct quote *got = &wire.inner;
        CHECK(wire.outer.ihl == 5 && wire.outer.ttl == 63);
        CHECK(!checksum(&wire.outer, sizeof(wire.outer), 0));
        CHECK(!checksum(got, n, 0) && !checksum(&got->ip, sizeof(got->ip), 0));
        CHECK(got->error.type == q.error.type && got->error.code == q.error.code);
        CHECK(got->error.un.frag.mtu == q.error.un.frag.mtu);
        struct sockaddr_in origin;
        socklen_t size = sizeof(origin);
        CHECK(!getsockname(tx, (void *)&origin, &size));
        CHECK(wire.outer.saddr == (origin.sin_addr.s_addr == to.sin_addr.s_addr ?
                                   translated_dst.sin_addr.s_addr : origin.sin_addr.s_addr));
        CHECK(wire.outer.daddr == translated_src.sin_addr.s_addr);
        CHECK(got->ip.saddr == translated_src.sin_addr.s_addr);
        CHECK(got->ip.daddr == translated_dst.sin_addr.s_addr);
        CHECK(got->l4.udp.source == translated_src.sin_port);
        CHECK(got->l4.udp.dest == translated_dst.sin_port);
        if (test != 3) CHECK(!transport_checksum(got));
        else if (!tcp) CHECK(!got->l4.udp.check);
    }
}

static void check_icmp(char **argv, int c, int tcp, struct sockaddr_in rs,
                       struct sockaddr_in vip, struct sockaddr_in lip)
{
    struct sockaddr_in client;
    socklen_t len = sizeof(client);
    CHECK(!getsockname(c, (void *)&client, &len));
    int front = icmp_endpoint(argv[1], "10.0.0.2");
    int back = icmp_endpoint(argv[2], "10.1.0.2");
    quotes(back, front, tcp, 0, lip, rs, client, vip);
    quotes(front, back, tcp, 1, vip, client, rs, lip);
    int router = icmp_endpoint(argv[2], "10.1.0.77");
    quotes(router, front, tcp, 0, lip, rs, client, vip);
    close(router);
    router = icmp_endpoint(argv[1], "10.0.0.77");
    quotes(router, back, tcp, 1, vip, client, rs, lip);
    close(router);
    close(back);
    close(front);
    puts("PASS ICMP both directions, MTU, TTL, unreachable and short quotes");
}
