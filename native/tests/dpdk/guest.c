// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <linux/genetlink.h>
#include "queue_stats.h"

/* The Zig sysroot can predate threaded NAPI. These IDs are the netdev
 * generic-netlink UAPI (NAPI_GET, NAPI_SET and their attributes). */
enum { NAPI_GET = 11, NAPI_SET = 14, A_INDEX = 1, A_ID = 2, A_PID = 4, A_THREADED = 8 };

static int napi_cmd(int fd, int family, int cmd, int id, int *index, int *pid)
{
    struct sockaddr_nl nl = { .nl_family = AF_NETLINK };
    struct request req = {
        .hdr = { .nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN), .nlmsg_type = family,
                 .nlmsg_flags = NLM_F_REQUEST | (cmd == NAPI_SET ? NLM_F_ACK : 0) },
    };
    struct genlmsghdr *gen = NLMSG_DATA(&req.hdr);
    gen->cmd = cmd;
    gen->version = 1;
    if (family == GENL_ID_CTRL)
        add(&req, CTRL_ATTR_FAMILY_NAME, "netdev", 7);
    else
        add(&req, A_ID, &id, sizeof(id));
    if (cmd == NAPI_SET) {
        int busy = 2;
        add(&req, A_THREADED, &busy, sizeof(busy));
    }
    CHECK(sendto(fd, &req, req.hdr.nlmsg_len, 0, (void *)&nl, sizeof(nl)) == req.hdr.nlmsg_len);
    int n = recv(fd, &req, sizeof(req), 0);
    CHECK(NLMSG_OK(&req.hdr, n));
    if (req.hdr.nlmsg_type == NLMSG_ERROR)
        return ((struct nlmsgerr *)gen)->error;
    n -= NLMSG_LENGTH(GENL_HDRLEN);
    for (struct rtattr *a = (void *)(gen + 1); RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        if (family == GENL_ID_CTRL && a->rta_type == CTRL_ATTR_FAMILY_ID)
            return *(uint16_t *)RTA_DATA(a);
        if (a->rta_type == A_INDEX && index)
            memcpy(index, RTA_DATA(a), sizeof(*index));
        if (a->rta_type == A_PID && pid)
            memcpy(pid, RTA_DATA(a), sizeof(*pid));
    }
    return 0;
}

static int veth(unsigned first, unsigned second)
{
    int a, b;
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    CHECK(fd >= 0 && !pair_create(&a, &b));
    int family = napi_cmd(fd, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0, NULL, NULL);
    CHECK(family > 0);
    for (int i = 0; i < 2; ++i) {
        struct ifreq ifr = {};
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "xp%d", i);
        uint32_t gro[] = {0x2c, 1}, tso[] = {0x1f, 0};
        ifr.ifr_data = (void *)gro;
        CHECK(!ioctl(control, 0x8946, &ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "xp%d", 1 - i);
        ifr.ifr_data = (void *)tso;
        CHECK(!ioctl(control, 0x8946, &ifr));
    }
    unsigned found = 0;
    for (int id = 1; id < 128 && found != 2; ++id) {
        int ifindex = 0, pid = 0;
        if (napi_cmd(fd, family, NAPI_GET, id, &ifindex, NULL) ||
            (ifindex != a && ifindex != b))
            continue;
        CHECK(!napi_cmd(fd, family, NAPI_SET, id, NULL, NULL));
        CHECK(!napi_cmd(fd, family, NAPI_GET, id, NULL, &pid) && pid > 0);
        /* kthread_run publishes the PID before kthread_affine_node()
         * sets the initial mask. No RX has been scheduled yet. */
        char path[64], stat[256];
        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        for (int attempt = 0; ; ++attempt) {
            FILE *file = fopen(path, "r");
            CHECK(file && fgets(stat, sizeof(stat), file));
            fclose(file);
            char *end = strrchr(stat, ')');
            if (end && end[1] == ' ' && end[2] == 'S')
                break;
            CHECK(attempt < 1000);
            usleep(1000);
        }
        cpu_set_t mask, actual;
        CPU_ZERO(&mask);
        CPU_SET(found ? second : first, &mask);
        CHECK(!sched_setaffinity(pid, sizeof(mask), &mask));
        CHECK(!sched_getaffinity(pid, sizeof(actual), &actual) && CPU_EQUAL(&mask, &actual));
        ++found;
    }
    CHECK(found == 2);
    unsigned char data[60] = {255,255,255,255,255,255, 2,0,0,0,0,1, 0x88,0xb6};
    CHECK(!transmit(a, data, sizeof(data)) && !transmit(b, data, sizeof(data)));
    puts("PASS veth threaded NAPI");
    return 0;
}

static unsigned frame(unsigned char *bytes, unsigned q, unsigned seq, int dest)
{
    static const unsigned sizes[] = {60, 64, 128, 512, 1514};
    unsigned len = sizes[seq % COUNT(sizes)];
    for (unsigned i = 0; i < len; ++i)
        bytes[i] = (i * 73 + seq + q * 23) & 255;
    memcpy(bytes, "\x02\x55\x4b\0\0\1\x02\x55\x4b\0\0\1\x88\xb6", 14);
    bytes[5] = dest;
    bytes[14] = q;
    memcpy(bytes + 15, &seq, sizeof(seq));
    return len;
}

static int raw_test(int src, unsigned tx_queues, const char *target, unsigned queues, int drop)
{
    struct queue_stats before[16], after[16];
    unsigned char data[1515], actual[1515];
    int dst = if_nametoindex(target);
    CHECK(src && dst && index0);
    int fd = listener(dst);
    CHECK(fd >= 0);
    int one = 1;
    CHECK(!setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
    for (unsigned q = 0; q < tx_queues; q++) {
        unsigned r = q % queues;
        CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
        CHECK(!read_stats(target, queues, before));
        unsigned count = drop ? 1 : 1101;
        for (unsigned seq = 0; seq < count;) {
            unsigned n = seq ? 32 : 1;
            if (n > count - seq)
                n = count - seq;
            for (unsigned i = 0; i < n; ++i) {
                unsigned len = frame(data, q, seq + i, dst == index0 ? 1 : 2);
                CHECK(!transmit(src, data, len));
            }
            for (unsigned i = 0; i < n; ++i) {
                struct pollfd p = { .fd = fd, .events = POLLIN };
                unsigned len = frame(data, q, seq + i, dst == index0 ? 1 : 2);
                if (drop) {
                    CHECK(poll(&p, 1, 100) == 0);
                    break;
                }
                if (poll(&p, 1, 2000) != 1 || recv(fd, actual, sizeof(actual), 0) != len ||
                    memcmp(actual, data, len)) {
                    printf("FAIL %s q=%u seq=%u len=%u\n", target, q, seq + i, len);
                    return 1;
                }
            }
            seq += n;
        }
        CHECK(!read_stats(target, queues, after));
        CHECK(after[r].polls > before[r].polls && !after[r].wrong_cpu);
        CHECK(after[r].received - before[r].received == count);
        printf("PASS port=%s q=%u count=%u drop=%d polls=%lu\n",
               target, r, count, drop, (unsigned long)after[r].polls);
    }
    struct sockaddr_ll dst_addr = { .sll_family = AF_PACKET, .sll_ifindex = src,
                                    .sll_protocol = htons(0x88b6) };
    CHECK(sendto(control, data, sizeof(data), 0, (void *)&dst_addr, sizeof(dst_addr)) < 0 &&
          errno == EMSGSIZE);
    close(fd);
    return 0;
}

/* Two packet taps share skb data. Drain the first and leave the second
 * on a management CPU across another burst. No page may be reused yet. */
static int hold_pages(unsigned queues)
{
    unsigned char data[1514], actual[1514];
    int dst = if_nametoindex("dpdk1");
    int fd[] = { listener(dst), listener(dst) };
    CHECK(dst && fd[0] >= 0 && fd[1] >= 0);
    for (unsigned q = 0; q < queues; ++q) {
        CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
        for (unsigned seq = 0; seq < 256; ++seq) {
            unsigned len = frame(data, q, seq, 2);
            CHECK(!transmit(index0, data, len));
        }
        for (unsigned tap = 0; tap < 2; ++tap) {
            for (unsigned seq = 0; seq < 256; ++seq) {
                unsigned len = frame(data, q, seq, 2);
                struct pollfd p = { .fd = fd[tap], .events = POLLIN };
                CHECK(poll(&p, 1, 2000) == 1);
                CHECK(recv(fd[tap], actual, sizeof(actual), 0) == len);
                CHECK(!memcmp(data, actual, len));
            }
            if (!tap) {
                for (unsigned i = 0; i < 8; ++i) {
                    unsigned len = frame(data, q, 256 + i, 2);
                    CHECK(!transmit(index0, data, len));
                }
                struct pollfd p = { .fd = fd[0], .events = POLLIN };
                CHECK(poll(&p, 1, 150) == 0);
            }
        }
        usleep(20000);
    }
    close(fd[0]);
    close(fd[1]);
    puts("PASS two taps held all RX pages");
    return raw_test(index0, queues, "dpdk1", queues, 0);
}

static int tx_packets(unsigned long long *count)
{
    FILE *f = fopen("/sys/class/net/dpdk0/statistics/tx_packets", "r");
    CHECK(f && fscanf(f, "%llu", count) == 1);
    return fclose(f);
}

static int lifecycle(unsigned queues, unsigned peer_queues)
{
    int paired = peer_queues != 0;
    struct ifreq req = { .ifr_name = "dpdk0" };
    int dst = paired ? if_nametoindex("dpdk1") : index0;
    unsigned cycles = paired ? 6 : 100;
    int one = 1;
    CHECK(dst);
    for (unsigned i = 0; i < cycles; ++i) {
        unsigned n = i % 2 ? queues : 1;
        unsigned long long before, after;
        CHECK(!tx_packets(&before));
        uint32_t ch[9] = {0x3d, 0, 0, 0, 0, 0, 0, 0, n};
        req.ifr_data = (void *)ch;
        CHECK(!ioctl(control, 0x8946, &req));
        ch[0] = 0x3c;
        CHECK(!ioctl(control, 0x8946, &req) && ch[4] == queues && ch[8] == n);
        CHECK(!tx_packets(&after) && after == before);
        uint32_t reset[] = {0x34, 4}; /* ETHTOOL_RESET, ETH_RESET_DMA */
        req.ifr_data = (void *)reset;
        CHECK(!ioctl(control, 0x8946, &req) && !reset[1]);
        CHECK(!ioctl(control, SIOCGIFFLAGS, &req));
        req.ifr_flags |= IFF_UP;
        CHECK(!ioctl(control, SIOCSIFFLAGS, &req));
        reset[1] = 4;
        req.ifr_data = (void *)reset;
        CHECK(ioctl(control, 0x8946, &req) < 0 && errno == EBUSY);
        int listener_fd = listener(dst);
        CHECK(listener_fd >= 0 &&
              !setsockopt(listener_fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
        for (unsigned q = 0; q < n; ++q) {
            unsigned char data[1514], actual[1514];
            CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
            unsigned len = frame(data, q, i, paired ? 2 : 1);
            CHECK(!transmit(index0, data, len));
            struct pollfd p = { .fd = listener_fd, .events = POLLIN };
            CHECK(poll(&p, 1, 2000) == 1);
            CHECK(recv(listener_fd, actual, sizeof(actual), 0) == len &&
                  !memcmp(actual, data, len));
        }
        /* Stop with traffic in flight. No tap retains this final burst. */
        close(listener_fd);
        unsigned char payload[64] = {2,0x55,0x4b,0,0,1, 2,0x55,0x4b,0,0,1, 0x88,0xb7};
        for (unsigned j = 0; j < 64; ++j)
            CHECK(!transmit(index0, payload, sizeof(payload)));
        CHECK(!ioctl(control, SIOCGIFFLAGS, &req));
        req.ifr_flags &= ~IFF_UP;
        CHECK(!ioctl(control, SIOCSIFFLAGS, &req));
        if (paired) {
            /* Even a queue not used by dpdk0 must keep polling dpdk1. */
            struct queue_stats before[16], after[16];
            CHECK(!read_stats("dpdk1", peer_queues, before));
            usleep(20000);
            CHECK(!read_stats("dpdk1", peer_queues, after));
            for (unsigned q = 0; q < peer_queues; ++q)
                CHECK(after[q].polls > before[q].polls && !after[q].wrong_cpu);
            continue;
        }
        if (i % 20 == 19) {
            printf("cycle=%u\n", i + 1);
            char path[64];
            snprintf(path, sizeof(path), "/sync/cycle-%u", i + 1);
            int fd = open(path, O_WRONLY | O_CREAT, 0600);
            CHECK(fd >= 0 && !close(fd));
            snprintf(path, sizeof(path), "/sync/ack-%u", i + 1);
            for (unsigned tries = 0; access(path, F_OK); ++tries) {
                CHECK(tries < 500);
                usleep(10000);
            }
        }
    }
    puts(paired ? "PASS sibling queues keep polling across reconfiguration" :
                  "PASS 100 port cycles with reset, queue changes and in-flight traffic");
    return 0;
}

static int saturate(unsigned queues)
{
    unsigned char data[1514];
    for (unsigned seq = 0;;seq++) {
        for (unsigned q = 0; q < queues; q++) {
            CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
            for (unsigned k = 0; k < 16; k++) {
                frame(data, q, seq * 16 + k, 2);
                if (transmit(index0, data, 60))
                    return 1;
            }
        }
    }
}

static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static int paced(unsigned queues, unsigned rate)
{
    unsigned char data[1514];
    uint64_t start = now_us();
    unsigned n = 0;
    while (now_us() - start < 4000000) {
        unsigned q = (n / 16) % queues;
        CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
        for (unsigned k = 0; k < 16; k++, n++) {
            frame(data, q, n, 1);
            CHECK(!transmit(index0, data, 60));
        }
        if (rate) {
            uint64_t deadline = start + n * 1000000ULL / rate, t = now_us();
            if (deadline > t)
                usleep(deadline - t);
        }
    }
    printf("PASS paced rate=%u frames=%u\n", rate, n);
    return 0;
}

static int memory_stress(void)
{
    size_t size = 16U << 20;
    uint64_t start = now_us();
    unsigned n = 0;
    do {
        char *buf = mmap(NULL, size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(buf != MAP_FAILED);
        for (size_t i = 0; i < size; i += 4096)
            buf[i] = 42;
        CHECK(!mprotect(buf, size, PROT_READ));
        CHECK(buf[4096] == 42);
        CHECK(!munmap(buf, size));
        ++n;
    } while (now_us() - start < 4000000);
    printf("PASS mprotect rounds=%u\n", n);
    return 0;
}

static int drop_program(int install)
{
    const struct bpf_insn prog[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_DROP), EXIT_INSN,
    };
    int fd = install ? load(BPF_PROG_TYPE_XDP, prog, COUNT(prog)) : -1;
    CHECK(!install || fd >= 0);
    CHECK(!attach(if_nametoindex("dpdk1"), fd, XDP_FLAGS_SKB_MODE, 0));
    return 0;
}

static int sockets(int server, int v6, const char *mode)
{
    int tcp = !strcmp(mode, "tcp");
    int gso = !strcmp(mode, "gso");
    int frag = !strcmp(mode, "frag");
    struct sockaddr_storage storage = {};
    struct sockaddr_in *addr = (void *)&storage;
    struct sockaddr_in6 *addr6 = (void *)&storage;
    int family = v6 ? AF_INET6 : AF_INET;
    int len = v6 ? sizeof(*addr6) : sizeof(*addr);
    int port = 20800 + 2 * v6 + tcp;
    int fd = socket(family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    if (gso) {
        int segment = 1024;
        CHECK(!setsockopt(fd, IPPROTO_UDP, 103 /* UDP_SEGMENT */, &segment, sizeof(segment)));
    }
    if (frag) {
        int df = IP_PMTUDISC_DONT;
        CHECK(!setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &df, sizeof(df)));
    }
    alarm(12);
    if (v6) {
        addr6->sin6_family = family;
        addr6->sin6_port = htons(port);
        CHECK(inet_pton(family, "fd42::2", &addr6->sin6_addr) == 1);
    } else {
        addr->sin_family = family;
        addr->sin_port = htons(port);
        CHECK(inet_pton(family, "192.0.2.2", &addr->sin_addr) == 1);
    }
    if (server) {
        CHECK(!bind(fd, (void *)&storage, len));
        if (tcp) {
            CHECK(!listen(fd, 1));
            fd = accept(fd, NULL, NULL);
            CHECK(fd >= 0);
        }
    } else {
        CHECK(!connect(fd, (void *)&storage, len));
    }
    unsigned char expected[16384], actual[sizeof(expected)];
    unsigned size = tcp ? sizeof(expected) : (gso || frag ? 4096 : 1400);
    for (unsigned i = 0; i < size; ++i)
        expected[i] = (17 * i + port) & 255;
    if (!server)
        CHECK(send(fd, expected, size, 0) == size);
    socklen_t n = sizeof(storage);
    unsigned step = gso ? 1024 : size;
    for (unsigned off = 0; off < size; off += step)
        CHECK(recvfrom(fd, actual + off, step, MSG_WAITALL, (void *)&storage, &n) == step);
    if (server) {
        CHECK(!memcmp(actual, expected, size));
        for (unsigned i = 0; i < size; ++i)
            actual[i] ^= 0x5a;
        CHECK(sendto(fd, actual, size, 0, tcp ? NULL : (void *)&storage, tcp ? 0 : n) == size);
    } else {
        for (unsigned i = 0; i < size; ++i)
            CHECK(actual[i] == (expected[i] ^ 0x5a));
        printf("PASS IPv%d %s %u bytes both ways\n", v6 ? 6 : 4,
               tcp ? "TCP" : gso ? "UDP-GSO" : frag ? "UDP-frag" : "UDP", size);
    }
    return 0;
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    CHECK(argc >= 3);
    if (!strcmp(argv[1], "serve") || !strcmp(argv[1], "client")) {
        CHECK(argc == 4);
        return sockets(!strcmp(argv[1], "serve"), atoi(argv[2]) == 6, argv[3]);
    }
    control = socket(AF_PACKET, SOCK_RAW, 0);
    CHECK(control >= 0);
    if (!strcmp(argv[1], "pair")) {
        int a, b;
        return pair_create(&a, &b);
    }
    if (!strcmp(argv[1], "blackhole"))
        return drop_program(atoi(argv[2]));
    if (!strcmp(argv[1], "veth") && argc == 4)
        return veth(atoi(argv[2]), atoi(argv[3]));
    index0 = if_nametoindex("dpdk0");
    CHECK(index0 || !strcmp(argv[1], "txstats"));
    unsigned queues = atoi(argv[2]);
    CHECK(queues && queues <= 16);
    if (!strcmp(argv[1], "split")) {
        CHECK(argc == 6);
        unsigned atx = atoi(argv[3]), brx = atoi(argv[4]), btx = atoi(argv[5]);
        CHECK(atx && brx && btx && atx <= 16 && brx <= 16 && btx <= 16);
        CHECK(!raw_test(index0, atx, "dpdk1", brx, 0));
        return raw_test(if_nametoindex("dpdk1"), btx, "dpdk0", queues, 0);
    }
    if (!strcmp(argv[1], "resize")) {
        CHECK(argc == 5);
        unsigned tx = atoi(argv[3]);
        uint32_t ch[9] = {0x3d, 0, 0, 0, 0, queues, tx, 0, 0};
        struct ifreq req = { .ifr_data = (void *)ch };
        snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", argv[4]);
        CHECK(!ioctl(control, 0x8946, &req));
        ch[0] = 0x3c;
        CHECK(!ioctl(control, 0x8946, &req) && ch[5] == queues && ch[6] == tx);
        return 0;
    }
    if (!strcmp(argv[1], "channels")) {
        uint32_t ch[9] = {0x3d, 0, 0, 0, 0, 0, 0, 0, queues};
        struct ifreq req = { .ifr_data = (void *)ch };
        CHECK(argc == 4);
        snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", argv[3]);
        CHECK(!ioctl(control, 0x8946, &req));
        return 0;
    }
    if (!strcmp(argv[1], "lifecycle"))
        return lifecycle(queues, 0);
    if (!strcmp(argv[1], "paired") || !strcmp(argv[1], "mapped")) {
        unsigned peer = argc == 4 ? atoi(argv[3]) : queues;
        CHECK(peer && peer <= 16);
        if (!strcmp(argv[1], "paired"))
            return lifecycle(queues, peer);
        CHECK(!raw_test(index0, queues, "dpdk1", peer, 0));
        return raw_test(if_nametoindex("dpdk1"), peer, "dpdk0", queues, 0);
    }
    if (!strcmp(argv[1], "txstats")) {
        struct queue_stats s[16];
        CHECK(argc == 5 && !read_stats(argv[3], queues, s));
        uint64_t direct = 0, ring = 0, sent = 0;
        for (unsigned q = 0; q < queues; ++q) {
            CHECK(!s[q].wrong_cpu && !s[q].short_tx && !s[q].ring_full && !s[q].xdp_frames);
            direct += s[q].direct;
            ring += s[q].ring;
            sent += s[q].sent;
        }
        printf("PASS skb %s direct=%lu ring=%lu sent=%lu\n", argv[3], direct, ring, sent);
        CHECK(direct + ring == sent && ring && (atoi(argv[4]) ? direct >= 3 : !direct));
        return 0;
    }
    if (!strcmp(argv[1], "xstats")) {
        struct queue_stats s[16];
        CHECK(!read_stats("dpdk1", queues, s));
        CHECK(s[0].drop >= 3 && s[0].aborted == 1 && s[0].redirect >= 2);
        for (unsigned q = 0; q < queues; ++q) {
            CHECK(s[q].pass && s[q].tx && s[q].redirect && !s[q].wrong_cpu);
            CHECK(s[q].xdp_frames == s[q].xmit && s[q].direct >= s[q].tx && !s[q].ring_full);
            CHECK(s[q].err == (q ? 0 : 2) && s[q].xmit_err == !q && s[q].xmit);
        }
        puts("PASS driver XDP queue statistics");
        return 0;
    }
    if (!strcmp(argv[1], "hold"))
        return hold_pages(queues);
    if (!strcmp(argv[1], "paced") && argc == 4)
        return paced(queues, atoi(argv[3]));
    if (!strcmp(argv[1], "memory"))
        return memory_stress();
    if (!strcmp(argv[1], "load"))
        return saturate(queues);
    if (!strcmp(argv[1], "drop")) {
        CHECK(!drop_program(1));
        CHECK(!raw_test(index0, queues, "dpdk1", queues, 1));
        return 0;
    }
    if (!strcmp(argv[1], "detach"))
        return drop_program(0);
    CHECK(!strcmp(argv[1], "frames") && argc == 4);
    return raw_test(index0, queues, argv[3], queues, 0);
}
