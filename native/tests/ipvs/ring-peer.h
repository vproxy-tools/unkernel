// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
#include <arpa/inet.h>
#include <time.h>
static uint64_t nsnow(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ULL + t.tv_nsec;
}
static inline void p16(uint8_t *p, unsigned v)
{
    uint16_t x = htons(v);
    memcpy(p, &x, 2);
}
static inline void p32(uint8_t *p, unsigned v)
{
    uint32_t x = htonl(v);
    memcpy(p, &x, 4);
}
static inline unsigned g16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return ntohs(v);
}
static inline unsigned g32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return ntohl(v);
}
static unsigned cks(const uint8_t *p)
{
    unsigned s = 0;
    for (int i = 0; i < 20; i += 2)
        s += g16(p + i);
    s = (s >> 16) + (s & 65535);
    s = (s >> 16) + (s & 65535);
    return (~s) & 65535;
}
#define CLIENT 0x0a000002u
#define VIP 0x0a000064u
#define RS 0x0a010000u
// Closed software-ring peer. The only endpoints are the two in-process PMDs.
static int lanes, error, translate, native, duplicate;
static unsigned udp, closing, passes, pass, prefill_frames;
static int direct_route, tunnel, one_way;
static uint64_t steady_start;
static uint32_t used[2][128][512];
static unsigned window, limit, complete, wire, retry, hits[4], issued[2], finished[2];
struct state {
    uint8_t stage, rs, syns;
    uint16_t sport;
    uint32_t sip;
};
static struct state state[2][1000000];
struct work {
    unsigned id, q, stage;
};
static struct work next[512];
static unsigned rd, wr, pool, remap, verified;
static uint32_t seen[2][4];
static unsigned ipcount(int q)
{
    return __builtin_popcount(seen[q][0]) + __builtin_popcount(seen[q][1]) +
           __builtin_popcount(seen[q][2]) + __builtin_popcount(seen[q][3]);
}
static inline unsigned l4ck(const uint8_t *p)
{
    unsigned s = p[23] + g16(p + 16) - 20;
    for (unsigned j = 26; j < 14U + g16(p + 16); j += 2)
        s += g16(p + j);
    s = (s >> 16) + (s & 65535);
    s = (s >> 16) + (s & 65535);
    return (~s) & 65535;
}
static int putmsg(struct uk_dpdk_fabric *f, unsigned q, unsigned id, unsigned stage, unsigned copy)
{
    int reverse = stage == 2 || stage == 5 || stage == 7;
    unsigned port = q ^ reverse, base = q << 17, cl = CLIENT + base + id / 50000U,
             cp = 10000 + id % 50000;
    struct state *c = &state[q][id];
    unsigned queue = (id + reverse + copy) % f->nrx[port];
    struct rte_mbuf *m = uk_rx_alloc(&f->rx[port][queue], f->port[port].pool);
    if (!m) {
        retry++;
        return 0;
    }
    uint8_t *p = (void *)rte_pktmbuf_append(m, 64);
    if (!p)
        abort();
    memset(p, 0, 64);
    p[0] = 2;
    p[1] = 0x55;
    p[2] = 0x4b;
    p[5] = port + 1;
    p[6] = 2;
    p[7] = 0x33;
    p[11] = reverse ? c->rs : 1;
    p16(p + 12, 0x800);
    p[14] = 0x45;
    p16(p + 16, pass && !udp ? 48 : 40);
    p16(p + 18, id);
    p[22] = 64;
    p[23] = udp ? 17 : 6;
    p32(p + 26, reverse ? RS + base + c->rs : cl);
    p32(p + 30, reverse ? c->sip : VIP + base);
    p16(p + 34, reverse ? 9001 : cp);
    p16(p + 36, reverse ? c->sport : 9000);
    p16(p + 24, cks(p + 14));
    if (udp) {
        p16(p + 38, 20);
        p32(p + 42, id);
        p32(p + 46, pass);
        p32(p + 50, stage);
        unsigned check = l4ck(p);
        p16(p + 40, check ? check : 65535);
    } else {
        unsigned delta = pass ? 1 + (pass - 1) * 8 : stage >= 3;
        p32(p + 38, (reverse ? 345678 : 123456) + id + delta);
        p32(p + 42, stage == 1 ? 0 : stage == 2 ? 123457 + id :
            (reverse ? 123456 : 345678) + id + delta + (stage == 5 ? 8 : stage == 7));
        p[46] = 0x50;
        p[47] = stage == 1 ? 2 : stage == 2 ? 18 : pass ? 24 :
                stage == 6 && (id & 1) ? 17 : stage >= 6 ? 20 : 16;
        p16(p + 48, 65535);
        if (pass) {
            p32(p + 54, id);
            p32(p + 58, pass);
        }
        p16(p + 50, l4ck(p));
    }
    if (rte_ring_enqueue(f->port[port].rx[queue], m)) {
        rte_pktmbuf_free(m);
        retry++;
        return 0;
    }
    f->counters[port][queue].peer_tx++;
    c->stage = stage;
    return 1;
}
/* With DR and IPIP the reply bypasses IPVS. After the server receives
 * a SYN, model a direct SYN-ACK and inject the client's final ACK. */
static int check_direct(unsigned port, const uint8_t *p, unsigned len)
{
    unsigned q = 1 - port, base = q << 17;
    unsigned iplen = pass && !udp ? 48 : 40;
    if (!p || q >= (unsigned)lanes || len < 14 + iplen + (tunnel ? 20 : 0) ||
        g16(p) != 0x233 || g16(p + 6) != 0x255 || g16(p + 12) != 0x800)
        return 0;
    unsigned rs = p[5];
    if (rs != 2 && rs != 3)
        return 0;
    if (tunnel) {
        if (p[23] != 4 || g16(p + 16) != 20 + iplen || cks(p + 14) ||
            g32(p + 26) != RS + base + 1 || g32(p + 30) != RS + base + rs)
            return 0;
        p += 20;
    }
    unsigned id = udp ? g32(p + 42) : pass ? g32(p + 54) :
                  g32(p + 38) - 123456 - (p[47] != 2);
    if (p[23] != (udp ? 17 : 6) || g16(p + 16) != iplen || cks(p + 14) || l4ck(p) ||
        id >= issued[q] || g32(p + 26) != CLIENT + base + id / 50000U ||
        g32(p + 30) != VIP + base || g16(p + 34) != 10000 + id % 50000 ||
        g16(p + 36) != 9000)
        return 0;
    struct state *c = &state[q][id];
    unsigned stage = c->stage;
    if (udp) {
        if (stage != (pass ? 4 : 1) || g16(p + 38) != 20 || !g16(p + 40) ||
            g32(p + 46) != pass || g32(p + 50) != stage)
            return 0;
    } else if (pass) {
        if (stage != 4 || p[47] != 24 || g32(p + 58) != pass ||
            g32(p + 38) != 123457 + id + 8 * (pass - 1) ||
            g32(p + 42) != 345679 + id + 8 * (pass - 1))
            return 0;
    } else if ((stage != 1 && stage != 3) || p[47] != (stage == 1 ? 2 : 16) ||
               g32(p + 42) != (stage == 1 ? 0 : 345679 + id)) {
        return 0;
    }
    if (stage == 1) {
        c->rs = rs;
        hits[rs]++;
    } else if (c->rs != rs) {
        return 0;
    }
    wire++;
    c->stage = 0;
    if (!udp && stage == 1) {
        if (wr - rd >= 512)
            abort();
        next[wr++ % 512] = (struct work){id, q, 3};
        return 1;
    }
    if (!pass)
        verified++;
    complete++;
    finished[q]++;
    return 1;
}

static int checkmsg(unsigned port, const uint8_t *p, unsigned len)
{
    if (direct_route)
        return check_direct(port, p, len);
    unsigned iplen = pass && !udp ? 48 : 40;
    if (!p || len < 14 + iplen || len > 64 || g16(p + 12) != 0x800 ||
        p[23] != (udp ? 17 : 6) || p[22] != 63 ||
        g16(p + 16) != iplen || cks(p + 14) || l4ck(p) || g16(p) != 0x233 || g16(p + 6) != 0x255 ||
        g32(p + 8) != 0x4b000001u + port)
        return 0;
    unsigned rev = g16(p + 34) == 9000 && (g32(p + 26) == VIP || g32(p + 26) == VIP + (1U << 17));
    unsigned q = rev ? port : 1 - port, base = q << 17;
    if (q >= (unsigned)lanes)
        return 0;
    unsigned id = udp ? g32(p + 42) : pass ? g32(p + 54) :
                  rev ? g32(p + 38) - 345678 - (p[47] == 20) :
                  g32(p + 38) - 123456 - (p[47] != 2);
    if (id >= issued[q])
        return 0;
    struct state *c = &state[q][id];
    unsigned sip = g32(p + 26), sport = g16(p + 34);
    if (rev) {
        if (g32(p + 30) != CLIENT + base + id / 50000U || g16(p + 36) != 10000 + id % 50000)
            return 0;
    } else if (!translate) {
        if (sip != CLIENT + base + id / 50000U || sport != 10000 + id % 50000)
            return 0;
    } else {
        unsigned index = sip - (RS + base + 32);
        if (index >= pool || !sport) {
            if (!error)
                fprintf(stderr, "unexpected source %08x %u -> %08x %u flags=%u\n", sip, sport,
                        g32(p + 30), g16(p + 36), p[47]);
            return 0;
        }
        if (native && c->stage == 1 && !c->syns) {
            if (sport < 16384 || sport > 32767)
                return 0;
            unsigned bit = sport - 16384;
            uint32_t *word = &used[q][index][bit / 32], mask = 1U << (bit % 32);
            if (*word & mask)
                return 0;
            *word |= mask;
        }
        seen[q][index / 32] |= 1U << (index % 32);
    }
    unsigned stage = c->stage, rs = p[5];
    if (stage < 1 || stage > 7 || rev != (stage == 2 || stage == 5 || stage == 7))
        return 0;
    if (rev) {
        if (rs != 1 || g32(p + 26) != VIP + base || g16(p + 34) != 9000)
            return 0;
    } else {
        if ((rs != 2 && rs != 3) || g32(p + 30) != (RS + rs) + base || g16(p + 36) != 9001)
            return 0;
        if (stage == 1 && !c->syns) {
            c->rs = rs;
            hits[rs]++;
            c->sip = sip;
            c->sport = sport;
            remap += sport != 10000 + id % 50000;
            if (id == 0)
                fprintf(stderr, "IPVS sample lane=%u src=%08x:%u dst=%08x:%u\n", q, sip, sport,
                        g32(p + 30), g16(p + 36));
        } else if (rs != c->rs || sip != c->sip || sport != c->sport)
            return 0;
        else if (stage == 3)
            verified++;
    }

    if (udp) {
        if (g16(p + 38) != 20 || !g16(p + 40) || g32(p + 46) != pass || g32(p + 50) != stage)
            return 0;
        if (one_way && stage != (pass ? 4 : 1))
            return 0;
        if (stage == 2 || (one_way && !pass))
            verified++;
    } else if (pass) {
        unsigned seq = 123457 + id + 8 * (pass - 1);
        unsigned ack = 345679 + id + 8 * (pass - 1);
        if (p[47] != 24 || g32(p + 58) != pass || g32(p + 38) != (rev ? ack : seq) ||
            g32(p + 42) != (rev ? seq + 8 : ack))
            return 0;
    } else if (stage >= 6) {
        if (!closing || p[47] != (stage == 6 && (id & 1) ? 17 : 20) ||
            g32(p + 38) != (rev ? 345679 : 123457) + id ||
            g32(p + 42) != (rev ? 123458 : 345679) + id)
            return 0;
    } else if (p[47] != (stage == 1 ? 2 : rev ? 18 : 16) ||
               g32(p + 38) != (rev ? 345678 + id : 123456 + id + (stage == 3)) ||
               g32(p + 42) != (rev ? 123457 + id : stage == 3 ? 345679 + id : 0)) {
        return 0;
    }

    wire++;
    // In the race test both copies must reach the very same RS and LIP:LPORT.
    // Wait for both SYNs before synthesizing one SYN-ACK.
    if (stage == 1 && ++c->syns == 1 && duplicate)
        return 1;
    c->stage = 0;
    if (one_way || (stage == 3 && !closing) || (udp && stage == 2) || stage == 5 ||
        (stage == 6 && !(id & 1)) || stage == 7) {
        complete++;
        finished[q]++;
    } else {
        if (wr - rd >= 512)
            abort();
        next[wr++ % 512] = (struct work){id, q, stage == 3 ? 6 : stage + 1};
    }
    return 1;
}
static void *peer_loop(void *arg)
{
    struct uk_dpdk_fabric *f = arg;
    pthread_setname_np(pthread_self(), "uk-ring-peer");
    const char *mode = getenv("VSMODE");
    if (!mode || !getenv("VSPOOL") || !getenv("VSFLOWS") || !getenv("VSDIR") || !getenv("VSWIN") ||
        !getenv("VSPATH") || f->count != 2)
        abort();
    native = !strcmp(getenv("VSPATH"), "tracked") || !strcmp(getenv("VSPATH"), "fnat") || !strcmp(getenv("VSPATH"), "notrack");
    translate = native || !strcmp(getenv("VSPATH"), "snat");
    duplicate = getenv("VSDUP") && !strcmp(getenv("VSDUP"), "1");
    const char *workload = getenv("VSLOAD");
    tunnel = !strcmp(getenv("VSPATH"), "tun");
    direct_route = tunnel || !strcmp(getenv("VSPATH"), "dr");
    closing = workload && !strcmp(workload, "close");
    one_way = direct_route || (workload && !strcmp(workload, "forward"));
    udp = (direct_route && (!workload || strcmp(workload, "tcp"))) ||
          (workload && (!strcmp(workload, "udp") || !strcmp(workload, "forward")));
    passes = getenv("VSPASSES") ? atoi(getenv("VSPASSES")) : 0;
    lanes = !strcmp(mode, "tcp") ? 1 : 2;
    pool = atoi(getenv("VSPOOL"));
    limit = atoi(getenv("VSFLOWS"));
    window = atoi(getenv("VSWIN"));
    if (!pool || pool > 128 || !window || window > 128 || limit > 1000000 || limit < 10000 ||
        limit % 2)
        abort();
    char go[512], done[512];
    snprintf(go, sizeof go, "%s/go", getenv("VSDIR"));
    snprintf(done, sizeof done, "%s/done", getenv("VSDIR"));
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(1, &set);
    if (pthread_setaffinity_np(pthread_self(), sizeof set, &set))
        abort();
    uint64_t cpu_start = 0;
    struct timespec cpu;
    uint64_t begin = 0, last = 0;
    unsigned previous = 0;
    int ended = 0;
    unsigned cut = 10000;
    pthread_mutex_lock(&f->lock);
    while (!f->stopping) {
        if (ended || !atomic_load(&f->generation[0]) || !atomic_load(&f->generation[1]) ||
            (!begin && access(go, F_OK))) {
            pthread_mutex_unlock(&f->lock);
            usleep(1000);
            pthread_mutex_lock(&f->lock);
            continue;
        }
        if (!begin) {
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu);
            cpu_start = cpu.tv_sec * 1000000000ULL + cpu.tv_nsec;
            begin = nsnow();
        }
        for (unsigned i = 0; i < 2; i++)
            for (unsigned txq = 0; txq < f->ntx[i]; txq++) {
                void *pkts[32];
                unsigned n = rte_ring_dequeue_burst(f->port[i].tx[txq], pkts, 32, NULL);
                f->counters[i][txq].peer_rx += n;
                for (unsigned k = 0; k < n; k++) {
                    struct rte_mbuf *m = pkts[k];
                    uint8_t tmp[96];
                    if (!checkmsg(i,
                                  m->pkt_len > sizeof(tmp) ? NULL : rte_pktmbuf_read(m, 0, m->pkt_len, tmp),
                                  m->pkt_len)) {
                        if (!error++)
                            fprintf(stderr, "CPS invalid port=%u size=%u completed=%u\n", i,
                                    m->pkt_len, complete);
                    }
                    rte_pktmbuf_free(m);
                }
            }
        uint64_t elapsed = nsnow() - begin;
        if (complete != previous) {
            previous = complete;
            last = elapsed;
        }
        if (elapsed - last > 1500000000ULL)
            error++;
        if (error || elapsed > 90000000000ULL || complete == cut) {
            if (!pass)
                fprintf(stderr,
                    "CPS count=%u ns=%lu cps=%.0f frames=%u rs2=%u rs3=%u lane0=%u lane1=%u "
                    "retry=%u bad=%u\n",
                    complete, elapsed, complete * 1e9 / elapsed, wire, hits[2], hits[3],
                    finished[0], finished[1], retry, error);
            if (!error && complete == limit && pass < passes) {
                if (!pass) {
                    prefill_frames = wire;
                    steady_start = elapsed;
                }
                pass++;
                complete = previous = 0;
                memset(issued, 0, sizeof(issued));
                memset(finished, 0, sizeof(finished));
            } else if (error || complete != cut || cut == limit) {
                if (pass)
                    fprintf(stderr, "STEADY frames=%u ns=%lu pps=%.0f retry=%u bad=%u\n",
                            wire - prefill_frames, elapsed - steady_start,
                            (wire - prefill_frames) * 1e9 / (elapsed - steady_start), retry, error);
                clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu);
                fprintf(stderr, "PEER cpu_ns=%llu\n",
                        cpu.tv_sec * 1000000000ULL + cpu.tv_nsec - cpu_start);
                fprintf(stderr, "FULLNAT verified=%u remapped=%u ips0=%d ips1=%d\n", verified,
                        remap, ipcount(0), ipcount(1));
                FILE *fp = fopen(done, "w");
                if (fp)
                    fclose(fp);
                ended = 1;
                continue;
            }
            cut = RTE_MIN(limit, cut < 100000 ? 100000U : cut < 500000 ? 500000U : 1000000U);
        }
        while (rd != wr) {
            struct work w = next[rd % 512];
            if (!putmsg(f, w.q, w.id, w.stage, w.stage == 1))
                break;
            rd++;
        }
        for (int q = 0; q < lanes; q++)
            for (int i = 0; i < 32 && issued[q] < cut / lanes && issued[q] - finished[q] < window;
                 i++) {
                if (!putmsg(f, q, issued[q], pass ? 4 : 1, 0))
                    break;
                if (duplicate && !putmsg(f, q, issued[q], 1, 1)) {
                    if (wr - rd >= 512)
                        abort();
                    next[wr++ % 512] = (struct work){issued[q], q, 1};
                }
                issued[q]++;
            }
        pthread_mutex_unlock(&f->lock);
        pthread_mutex_lock(&f->lock);
    }
    pthread_mutex_unlock(&f->lock);
    return NULL;
}
