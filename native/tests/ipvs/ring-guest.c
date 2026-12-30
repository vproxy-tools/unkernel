// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Test-only helpers for two in-process ring ports in a fresh Guest.
#include <arpa/inet.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter/nf_nat.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)
static int fd;

static void stats(const char *name)
{
    struct {
        uint32_t cmd, n;
        uint64_t s[16][19];
    } st = {.cmd = 0x1d};
    struct ifreq r = {.ifr_data = (void *)&st};
    snprintf(r.ifr_name, sizeof(r.ifr_name), "%s", name);
    CHECK(!ioctl(fd, 0x8946, &r));
    CHECK(st.n && st.n <= 16 * 19 && st.n % 19 == 0);
    for (unsigned i = 0; i < st.n / 19; i++) {
        uint64_t *s = st.s[i];
        printf("STATS %s queue=%u rx=%lu tx=%lu direct=%lu ring=%lu full=%lu wrong=%lu short=%lu drops=%lu\n",
               name, i, s[2], s[3], s[15], s[16], s[18], s[1], s[4], s[5] + s[6]);
        CHECK(s[3] == s[15] + s[16] && !s[1] && !s[4] && !s[5] && !s[6] && !s[18]);
    }
}

static void neighbors(unsigned lane)
{
    for (int i = 1; i <= 3; i++) {
        for (int addr = 0; addr < (i == 1 ? 20 : 1); addr++) {
            struct arpreq a = {0};
            strcpy(a.arp_dev, ((i > 1) ^ lane) ? "dpdk1" : "dpdk0");
            a.arp_flags = ATF_PERM | ATF_COM;
            a.arp_ha.sa_family = ARPHRD_ETHER;
            a.arp_ha.sa_data[0] = 2;
            a.arp_ha.sa_data[1] = 0x33;
            a.arp_ha.sa_data[5] = i;
            struct sockaddr_in *ip = (void *)&a.arp_pa;
            ip->sin_family = AF_INET;
            ip->sin_addr.s_addr = htonl((i == 1 ? 0x0a000002 + addr : 0x0a010000 + i) + (lane << 17));
            CHECK(!ioctl(fd, SIOCSARP, &a));
        }
    }
}

/* Preserve the empty table's built-in verdicts and final error target.
 * Only edit the chain in the isolated Guest. Reject pre-existing rules. */
static void rules(unsigned lanes, const char *mode, int readback)
{
    int raw = !strcmp(mode, "notrack");
    unsigned hook = raw ? NF_INET_PRE_ROUTING : NF_INET_POST_ROUTING;
    struct ipt_getinfo info = {0};
    strcpy(info.name, raw ? "raw" : "nat");
    socklen_t size = sizeof(info);
    CHECK(!getsockopt(fd, SOL_IP, IPT_SO_GET_INFO, &info, &size));
    size = sizeof(struct ipt_get_entries) + info.size;
    struct ipt_get_entries *entries = calloc(1, size);
    CHECK(entries);
    strcpy(entries->name, info.name);
    entries->size = info.size;
    CHECK(!getsockopt(fd, SOL_IP, IPT_SO_GET_ENTRIES, entries, &size));
    unsigned start = info.hook_entry[hook];
    char *base = (void *)entries->entrytable;
    if (readback) {
        for (unsigned i = start; i < info.underflow[hook];) {
            struct ipt_entry *p = (void *)(base + i);
            printf("RULE target=%s hits=%llu bytes=%llu\n", ipt_get_target(p)->u.user.name,
                   (unsigned long long)p->counters.pcnt, (unsigned long long)p->counters.bcnt);
            i += p->next_offset;
        }
        free(entries);
        return;
    }
    CHECK(info.valid_hooks & (1u << hook));
    CHECK(info.underflow[hook] == start);
    unsigned n = raw ? 2 * lanes : lanes;
    unsigned match = raw ? sizeof(struct xt_entry_match) + XT_ALIGN(sizeof(struct xt_tcp)) : 0;
    unsigned stride = sizeof(struct ipt_entry) + match + sizeof(struct xt_entry_target) +
                      (raw ? 0 : XT_ALIGN(sizeof(struct nf_nat_ipv4_multi_range_compat)));
    unsigned add = n * stride;
    struct ipt_replace *r = calloc(1, sizeof(*r) + info.size + add);
    CHECK(r);
    strcpy(r->name, info.name);
    r->num_counters = info.num_entries;
    r->counters = calloc(info.num_entries, sizeof(*r->counters));
    CHECK(r->counters);
    r->valid_hooks = info.valid_hooks;
    r->size = info.size + add;
    r->num_entries = info.num_entries + n;
    for (int i = 0; i < NF_INET_NUMHOOKS; i++) {
        r->underflow[i] = info.underflow[i] + (info.underflow[i] >= start ? add : 0);
        r->hook_entry[i] = info.hook_entry[i] + (info.hook_entry[i] > start ? add : 0);
    }
    char *dst = (void *)r->entries;
    memcpy(dst, base, start);
    memcpy(dst + start + add, base + start, info.size - start);
    for (unsigned i = 0; i < n; i++) {
        unsigned q = i % lanes;
        unsigned rs = 0x0a010000u + (q << 17);
        struct ipt_entry *e = (void *)(dst + start + i * stride);
        struct ipt_ip *ip = &e->ip;
        e->target_offset = sizeof(*e) + match;
        e->next_offset = stride;
        struct xt_entry_target *target = ipt_get_target(e);
        target->u.user.target_size = stride - e->target_offset;
        ip->proto = !strcmp(mode, "miss") ? IPPROTO_UDP : IPPROTO_TCP;
        if (raw) {
            int rev = i >= lanes;
            struct xt_entry_match *m = (void *)e->elems;
            m->u.user.match_size = match;
            strcpy(m->u.user.name, "tcp");
            struct xt_tcp *tcp = (void *)m->data;
            tcp->spts[0] = rev ? 9001 : 0;
            tcp->spts[1] = rev ? 9001 : 65535;
            tcp->dpts[0] = rev ? 16384 : 9000;
            tcp->dpts[1] = rev ? 32767 : 9000;
            snprintf(ip->iniface, sizeof(ip->iniface), "dpdk%u", q ^ rev);
            memset(ip->iniface_mask, 255, 6);
            ip->dst.s_addr = htonl(rev ? rs : 0x0a000064u + (q << 17));
            ip->dmsk.s_addr = htonl(rev ? 0xffffff00u : 0xffffffffu);
            ip->src.s_addr = htonl(rev ? rs : 0x0a000000u + (q << 17));
            ip->smsk.s_addr = htonl(0xffffff00u);
            strcpy(target->u.user.name, "NOTRACK");
        } else {
            snprintf(ip->outiface, sizeof(ip->outiface), "dpdk%u", 1 - q);
            memset(ip->outiface_mask, 255, 6);
            ip->dst.s_addr = htonl(rs);
            ip->dmsk.s_addr = htonl(0xffffff00u);
            strcpy(target->u.user.name, "SNAT");
            struct nf_nat_ipv4_multi_range_compat *range = (void *)target->data;
            range->rangesize = 1;
            range->range[0] = (struct nf_nat_ipv4_range){
                .flags = NF_NAT_RANGE_MAP_IPS, .min_ip = htonl(rs + 32), .max_ip = htonl(rs + 159)};
        }
    }
    CHECK(!setsockopt(fd, SOL_IP, IPT_SO_SET_REPLACE, r, sizeof(*r) + r->size));
    free(r->counters);
    free(r);
    free(entries);
}

int main(int argc, char **argv)
{
    CHECK(argc == 4);
    unsigned lanes = atoi(argv[2]);
    CHECK(lanes == 1 || lanes == 2);
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    CHECK(fd >= 0);
    int done = !strcmp(argv[1], "done");
    if (!done) {
        for (unsigned q = 0; q < lanes; q++) neighbors(q);
    } else {
        stats("dpdk0");
        stats("dpdk1");
    }
    if (!strcmp(argv[3], "notrack") || !strcmp(argv[3], "snat") || !strcmp(argv[3], "miss"))
        rules(lanes, argv[3], done);
    if (!strcmp(argv[3], "notrack") || !strcmp(argv[3], "tracked"))
        rules(lanes, "miss", done);
    close(fd);
    return 0;
}
