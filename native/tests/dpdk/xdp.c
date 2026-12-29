// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include <stdlib.h>
#include <stddef.h>
#include "queue_stats.h"

extern int kwxsk_queue(int from, int to, unsigned queue, unsigned queues, int jit);
static int dst, from_rx, jit;
static unsigned queues;

static int observe(unsigned q, int fd, unsigned tag, int changed)
{
    unsigned char data[64] = {2,0x55,0x4b,0,0,2, 2,0x55,0x4b,0,0,1, 0x88,0xb6};
    unsigned char actual[64];
    data[18] = tag;
    CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
    CHECK(!transmit(index0, data, sizeof(data)));
    struct pollfd p = { .fd = fd < 0 ? rx : fd, .events = POLLIN };
    if (fd < 0) {
        CHECK(!poll(&p, 1, 80));
        return 0;
    }
    CHECK(poll(&p, 1, 1500) == 1);
    CHECK(recv(fd, actual, sizeof(actual), 0) == sizeof(data));
    if (changed)
        data[18] = 0;
    CHECK(!memcmp(data, actual, sizeof(data)));
    return 0;
}

static int install(int prog)
{
    CHECK(prog >= 0 && !execution_mode(prog, BPF_PROG_TYPE_XDP, jit));
    CHECK(!attach(dst, prog, XDP_FLAGS_DRV_MODE, 0));
    CHECK(!attached(dst, XDP_ATTACHED_DRV, prog));
    return 0;
}

static int action(int verdict)
{
    const struct bpf_insn ins[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, verdict), EXIT_INSN,
    };
    int fd = load(BPF_PROG_TYPE_XDP, ins, COUNT(ins));
    CHECK(!install(fd));
    close(fd);
    return 0;
}

static int metadata(unsigned first)
{
    enum { PAGE = 4096 };
    union bpf_attr a = { .map_type = BPF_MAP_TYPE_RINGBUF, .max_entries = PAGE };
    int ring = bpf(BPF_MAP_CREATE, &a);
    CHECK(ring >= 0);
    uint64_t *consumer = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    uint64_t *producer = mmap(NULL, PAGE * 3, PROT_READ, MAP_SHARED, ring, PAGE);
    CHECK(consumer != MAP_FAILED && producer != MAP_FAILED);
    const struct bpf_insn ins[] = {
        INSN(BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct xdp_md, ingress_ifindex), 0),
        INSN(BPF_STX | BPF_MEM | BPF_W, 10, 2, -12, 0),
        INSN(BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct xdp_md, rx_queue_index), 0),
        INSN(BPF_STX | BPF_MEM | BPF_W, 10, 2, -8, 0),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_smp_processor_id),
        INSN(BPF_STX | BPF_MEM | BPF_W, 10, 0, -4, 0),
        INSN(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, ring),
        INSN(0, 0, 0, 0, 0),
        INSN(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        INSN(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -12),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 12),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ringbuf_output),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_PASS), EXIT_INSN,
    };
    int fd = load(BPF_PROG_TYPE_XDP, ins, COUNT(ins));
    CHECK(!install(fd));
    for (unsigned q = 0; q < queues; ++q) {
        CHECK(!observe(q, rx, 10, 0));
        uint64_t offset = *consumer;
        CHECK(__atomic_load_n(producer, __ATOMIC_ACQUIRE) == offset + 24);
        uint32_t *event = (void *)((char *)producer + PAGE + offset);
        CHECK(__atomic_load_n(event, __ATOMIC_ACQUIRE) == 12);
        CHECK(event[2] == dst && event[3] == q && event[4] == first + q);
        printf("PASS ringbuf ifindex=%u queue=%u cpu=%u\n", event[2], q, event[4]);
        __atomic_store_n(consumer, offset + 24, __ATOMIC_RELEASE);
    }
    close(fd);
    CHECK(!action(XDP_PASS));
    munmap(producer, PAGE * 3);
    munmap(consumer, PAGE);
    close(ring);
    return 0;
}

/* Redirect a tagged frame once. The peer can send it right back to
 * this interface when the map points to the opposite port. */
static int redirect_program(int map, unsigned key)
{
    struct bpf_insn ins[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_PASS),
        INSN(BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct xdp_md, data), 0),
        INSN(BPF_LDX | BPF_MEM | BPF_W, 3, 1, offsetof(struct xdp_md, data_end), 0),
        INSN(BPF_ALU64 | BPF_MOV | BPF_X, 4, 2, 0, 0),
        INSN(BPF_ALU64 | BPF_ADD | BPF_K, 4, 0, 0, 19),
        INSN(BPF_JMP | BPF_JGT | BPF_X, 4, 3, 8, 0),
        INSN(BPF_LDX | BPF_MEM | BPF_B, 3, 2, 18, 0),
        INSN(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, 6, 0),
        INSN(BPF_ST | BPF_MEM | BPF_B, 2, 0, 18, 0),
        INSN(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
        INSN(0, 0, 0, 0, 0),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, key),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, XDP_DROP),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_redirect_map), EXIT_INSN,
    };
    return load(BPF_PROG_TYPE_XDP, ins, COUNT(ins));
}

static int redirect(void)
{
    int map = array(BPF_MAP_TYPE_DEVMAP, 4);
    CHECK(map >= 0);
    int fd = redirect_program(map, 0);
    CHECK(!install(fd));
    CHECK(!observe(0, -1, 1, 0));
    CHECK(!element(BPF_MAP_UPDATE_ELEM, map, 0, &dst));
    CHECK(!observe(0, from_rx, 2, 1));
    CHECK(!element(BPF_MAP_UPDATE_ELEM, map, 0, &index0));
    CHECK(!observe(queues - 1, rx, 3, 1));
    CHECK(!element(BPF_MAP_DELETE_ELEM, map, 0, NULL));
    CHECK(!observe(0, -1, 4, 0));
    close(fd);
    close(map);
    puts("PASS dual port devmap, key update and miss");
    return 0;
}

/* The software wire cannot reach RX queues above the peer's TX count.
 * Send those frames via CPUMAP and verify the CPU before redirecting
 * to the egress port. The sender stays on the management CPU. */
static int remote_redirect(unsigned cpu)
{
    union bpf_attr attr = { .map_type = BPF_MAP_TYPE_CPUMAP, .key_size = 4,
                             .value_size = 8, .max_entries = cpu + 1 };
    int map = bpf(BPF_MAP_CREATE, &attr);
    CHECK(map >= 0);
    const struct bpf_insn ins[] = {
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_smp_processor_id),
        INSN(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 4, cpu),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, index0),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_redirect), EXIT_INSN,
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_DROP), EXIT_INSN,
    };
    int fd = load_hook(BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP, ins, COUNT(ins));
    unsigned value[2] = {128, fd};
    CHECK(fd >= 0 && !element(BPF_MAP_UPDATE_ELEM, map, cpu, value));
    int prog = redirect_program(map, cpu);
    CHECK(!install(prog));
    close(prog);
    close(fd);
    close(map);
    return 0;
}

static int routes(unsigned ingress, unsigned outputs, unsigned inputs, char **expected)
{
    const char *in = ingress ? "dpdk1" : "dpdk0";
    const char *out = ingress ? "dpdk0" : "dpdk1";
    struct queue_stats before[16], after[16], source[16];
    int map = array(BPF_MAP_TYPE_DEVMAP, 4);
    CHECK(map >= 0 && outputs && outputs <= 16 && inputs && inputs <= 16);
    dst = if_nametoindex(in);
    index0 = if_nametoindex(out);
    rx = listener(dst);
    int prog = redirect_program(map, 0);
    CHECK(rx >= 0 && !element(BPF_MAP_UPDATE_ELEM, map, 0, &index0));
    CHECK(!install(prog));
    for (unsigned q = 0; q < inputs; q++) {
        unsigned cpu, tx;
        char path = 0;
        CHECK(sscanf(expected[q], "%u:%u:%c", &cpu, &tx, &path) >= 2 && cpu < 16 && tx < outputs);
        CHECK(!read_stats(in, inputs, source));
        CHECK(!read_stats(out, outputs, before));
        if (q >= outputs)
            CHECK(!remote_redirect(cpu));
        for (unsigned i = 1; i <= 8; i++)
            CHECK(!observe(q % outputs, rx, i, 1));
        CHECK(!read_stats(out, outputs, after));
        for (unsigned j = 0; j < outputs; j++) {
            CHECK(after[j].xmit - before[j].xmit == (j == tx ? 8 : 0));
            CHECK(after[j].xdp_frames - before[j].xdp_frames == (j == tx ? 8 : 0));
            CHECK(!after[j].xmit_err && !after[j].wrong_cpu && !after[j].short_tx && !after[j].ring_full);
            if (path) {
                /* The injector uses one ring as well as any remote redirect. */
                unsigned local = j == tx && path == 'L' ? 8 : 0;
                unsigned remote = (j == q % outputs ? 8 : 0) + (j == tx && path == 'R' ? 8 : 0);
                CHECK(after[j].direct - before[j].direct == local);
                CHECK(after[j].ring - before[j].ring == remote);
            }
        }
        CHECK(!read_stats(in, inputs, after));
        for (unsigned j = 0; j < inputs; j++) {
            CHECK(after[j].redirect - source[j].redirect == (j == q % outputs ? 8 : 0));
            CHECK(!after[j].err && !after[j].wrong_cpu);
        }
        printf("PASS redirect %s cpu=%u -> %s q=%u via %s path=%c\n",
               in, cpu, out, tx, q < outputs ? "ring" : "cpumap", path ? path : '-');
    }
    CHECK(!attach(dst, -1, XDP_FLAGS_DRV_MODE, 0));
    close(prog);
    close(map);
    close(rx);
    return 0;
}

static int bounce(unsigned ingress, unsigned outputs, unsigned inputs, char **expected)
{
    const char *dev = ingress ? "dpdk1" : "dpdk0";
    struct queue_stats before[16], after[16];
    int one = 1;

    CHECK(outputs && outputs <= 16 && inputs && inputs <= 16);
    dst = if_nametoindex(dev);
    index0 = if_nametoindex(ingress ? "dpdk0" : "dpdk1");
    from_rx = listener(index0);
    CHECK(from_rx >= 0);
    CHECK(!setsockopt(from_rx, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
    CHECK(!action(XDP_TX));
    for (unsigned q = 0; q < inputs; q++) {
        unsigned tx;
        char path;
        CHECK(sscanf(expected[q], "%u:%c", &tx, &path) == 2 && tx < outputs);
        CHECK(!read_stats(dev, outputs, before));
        /* Wrap both the 512-slot ring and completion table twice.
         * Use full bursts plus a short tail and verify frame order. */
        enum { count = 1101, burst = 32 };
        unsigned char data[64] = {2,0x55,0x4b,0,0,1, 2,0x55,0x4b,0,0,2, 0x88,0xb6};
        unsigned char actual[sizeof(data)];
        struct pollfd p = { .fd = from_rx, .events = POLLIN };
        data[5] = ingress ? 1 : 2;
        data[11] = ingress ? 2 : 1;
        CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
        for (unsigned base = 0; base < count; base += burst) {
            for (unsigned i = base; i < base + burst && i < count; ++i) {
                memcpy(data + 18, &i, sizeof(i));
                CHECK(!transmit(index0, data, sizeof(data)));
            }
            for (unsigned i = base; i < base + burst && i < count; ++i) {
                memcpy(data + 18, &i, sizeof(i));
                CHECK(poll(&p, 1, 1500) == 1);
                CHECK(recv(from_rx, actual, sizeof(actual), 0) == sizeof(data));
                CHECK(!memcmp(data, actual, sizeof(data)));
            }
        }
        CHECK(!read_stats(dev, outputs, after));
        for (unsigned j = 0; j < outputs; j++) {
            unsigned n = j == tx ? count : 0;
            CHECK(after[j].xdp_frames - before[j].xdp_frames == n);
            CHECK(after[j].direct - before[j].direct == (path == 'L' ? n : 0));
            CHECK(after[j].ring - before[j].ring == (path == 'R' ? n : 0));
            CHECK(!after[j].xmit_err && !after[j].wrong_cpu && !after[j].short_tx && !after[j].ring_full);
        }
        printf("PASS XDP_TX %s rx=%u tx=%u path=%c\n", dev, q, tx, path);
    }
    CHECK(!attach(dst, -1, XDP_FLAGS_DRV_MODE, 0));
    close(from_rx);
    return 0;
}

static int reject_redirects(void)
{
    const struct bpf_insn bad_if[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 0x123456),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_redirect), EXIT_INSN,
    };
    const struct bpf_insn too_long[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 1500),
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_xdp_adjust_tail),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_TX), EXIT_INSN,
    };
    int fd = load(BPF_PROG_TYPE_XDP, bad_if, COUNT(bad_if));
    CHECK(!install(fd) && !observe(0, -1, 66, 0));
    close(fd);
    fd = load(BPF_PROG_TYPE_XDP, too_long, COUNT(too_long));
    CHECK(!install(fd) && !observe(0, -1, 67, 0));
    close(fd);
    puts("PASS invalid target and oversized XDP TX");
    return 0;
}

static int tc(void)
{
    const struct bpf_insn ins[] = {
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 2 /* TC_ACT_SHOT */), EXIT_INSN,
    };
    CHECK(!action(XDP_PASS));
    int fd = load_hook(BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, ins, COUNT(ins));
    CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SCHED_CLS, jit));
    union bpf_attr a = { .link_create = {
        .prog_fd = fd, .target_ifindex = dst, .attach_type = BPF_TCX_INGRESS,
    } };
    int link = bpf(BPF_LINK_CREATE, &a);
    CHECK(link >= 0 && !observe(0, -1, 6, 0));
    close(link);
    close(fd);
    CHECK(!observe(0, rx, 7, 0));
    puts("PASS TC ingress drop and detach");
    return 0;
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    CHECK(argc >= 5);
    jit = atoi(argv[1]);
    control = socket(AF_PACKET, SOCK_RAW, 0);
    CHECK(control >= 0);
    if (!strcmp(argv[2], "bounce"))
        return bounce(atoi(argv[3]), atoi(argv[4]), argc - 5, argv + 5);
    if (!strcmp(argv[2], "routes"))
        return routes(atoi(argv[3]), atoi(argv[4]), argc - 5, argv + 5);
    CHECK(argc == 5);
    queues = atoi(argv[2]);
    index0 = if_nametoindex("dpdk0");
    dst = if_nametoindex("dpdk1");
    CHECK(dst && index0 && queues);
    if (!strcmp(argv[4], "swap")) {
        for (int i = 0; i < 40; ++i)
            CHECK(!action(i % 2 ? XDP_DROP : XDP_PASS));
        CHECK(!attach(dst, -1, XDP_FLAGS_DRV_MODE, 0));
        puts("PASS 40 XDP replacements under load");
        return 0;
    }
    rx = listener(dst);
    from_rx = listener(index0);
    int one = 1;
    CHECK(rx >= 0 && from_rx >= 0);
    CHECK(!setsockopt(rx, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
    CHECK(!setsockopt(from_rx, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
    CHECK(!metadata(atoi(argv[3])));
    CHECK(!action(XDP_DROP) && !observe(0, -1, 100, 0));
    CHECK(!action(XDP_ABORTED) && !observe(0, -1, 101, 0));
    CHECK(!action(XDP_TX));
    for (unsigned q = 0; q < queues; ++q)
        CHECK(!observe(q, from_rx, 102, 0));
    puts("PASS driver XDP PASS DROP ABORTED TX");
    CHECK(!redirect() && !reject_redirects() && !tc());
    CHECK(!attach(dst, -1, XDP_FLAGS_DRV_MODE, 0));
    for (unsigned q = 0; q < queues; ++q)
        CHECK(!kwxsk_queue(index0, dst, q, queues, jit));
    puts("PASS XDP checks");
    return 0;
}
