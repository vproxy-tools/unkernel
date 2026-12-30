// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Only install rules in fresh Guest namespaces with empty built-in chains.
#include <arpa/inet.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/xt_mark.h>
#include <linux/netfilter/xt_state.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)
static int fd;
static const char *mode;
static int readback;
enum action { BYPASS, COUNT, MARK, NAT };

static void chain(const char *name, unsigned hook, enum action action)
{
    struct ipt_getinfo info = {0};
    strcpy(info.name, name);
    socklen_t len = sizeof(info);
    CHECK(!getsockopt(fd, SOL_IP, IPT_SO_GET_INFO, &info, &len));
    CHECK(info.valid_hooks & (1U << hook));
    len = sizeof(struct ipt_get_entries) + info.size;
    struct ipt_get_entries *old = calloc(1, len);
    CHECK(old);
    strcpy(old->name, name);
    old->size = info.size;
    CHECK(!getsockopt(fd, SOL_IP, IPT_SO_GET_ENTRIES, old, &len));
    char *base = (void *)old->entrytable;
    unsigned pos = info.hook_entry[hook];
    unsigned n = action == NAT || action == MARK ? 1 : 2;
    if (readback) {
        for (unsigned i = 0; i < n; i++) {
            CHECK(pos < info.underflow[hook]);
            const struct ipt_entry *e = (void *)(base + pos);
            printf("chain=%s hook=%u direction=%u packets=%llu\n", name, hook, i,
                   (unsigned long long)e->counters.pcnt);
            if (action == COUNT || action == BYPASS)
                CHECK(e->counters.pcnt == 120);
            else if (action == NAT)
                CHECK(e->counters.pcnt == (!strcmp(mode, "rollback") ? 1 : 4));
            else
                CHECK(e->counters.pcnt > 0);
            pos += e->next_offset;
        }
        CHECK(pos == info.underflow[hook]);
        free(old);
        return;
    }
    CHECK(info.underflow[hook] == pos);
    unsigned match = action == BYPASS ? XT_ALIGN(sizeof(struct xt_udp)) :
                     action == COUNT ? XT_ALIGN(sizeof(struct xt_state_info)) : 0;
    if (match) match += sizeof(struct xt_entry_match);
    unsigned target = action == NAT ? XT_ALIGN(sizeof(struct nf_nat_ipv4_multi_range_compat)) :
                      action == MARK ? XT_ALIGN(sizeof(struct xt_mark_tginfo2)) :
                      action == COUNT ? XT_ALIGN(sizeof(int)) : 0;
    target += sizeof(struct xt_entry_target);
    unsigned stride = sizeof(struct ipt_entry) + match + target, add = stride * n;
    struct ipt_replace *r = calloc(1, sizeof(*r) + info.size + add);
    CHECK(r);
    strcpy(r->name, name);
    r->num_counters = info.num_entries;
    r->counters = calloc(r->num_counters, sizeof(*r->counters));
    CHECK(r->counters);
    r->valid_hooks = info.valid_hooks;
    r->num_entries = info.num_entries + n;
    r->size = info.size + add;
    for (unsigned i = 0; i < NF_INET_NUMHOOKS; i++) {
        if (!(r->valid_hooks & (1U << i))) continue;
        r->hook_entry[i] = info.hook_entry[i] + (info.hook_entry[i] > pos ? add : 0);
        r->underflow[i] = info.underflow[i] + (info.underflow[i] >= pos ? add : 0);
    }
    char *dst = (void *)r->entries;
    memcpy(dst, base, pos);
    memcpy(dst + pos + add, base + pos, info.size - pos);
    for (unsigned i = 0; i < n; i++) {
        struct ipt_entry *e = (void *)(dst + pos + i * stride);
        e->target_offset = sizeof(*e) + match;
        e->next_offset = stride;
        struct xt_entry_target *t = ipt_get_target(e);
        t->u.user.target_size = target;
        struct ipt_ip *ip = &e->ip;
        if (action == NAT) {
            int rollback = !strcmp(mode, "rollback");
            strcpy(ip->outiface, rollback ? "back" : "eth0");
            memset(ip->outiface_mask, 0xff, 5);
            ip->src.s_addr = inet_addr(rollback ? "10.0.0.2" : "10.33.0.1");
            ip->smsk.s_addr = ~0U;
            strcpy(t->u.user.name, "SNAT");
            struct nf_nat_ipv4_multi_range_compat *range = (void *)t->data;
            range->rangesize = 1;
            range->range[0].flags = NF_NAT_RANGE_MAP_IPS;
            range->range[0].min_ip = range->range[0].max_ip =
                inet_addr(rollback ? "10.1.0.1" : "10.0.2.15");
            continue;
        }
        int output = hook == NF_INET_LOCAL_OUT;
        const char *dev = (i ^ output) ? "back" : "front";
        strcpy(output ? ip->outiface : ip->iniface, dev);
        memset(output ? ip->outiface_mask : ip->iniface_mask, 0xff, strlen(dev)+1);
        ip->proto = IPPROTO_UDP;
        ip->src.s_addr = inet_addr(output ? (i ? "10.0.0.100" : "10.1.0.32") :
                                            (i ? "10.1.0.2" : "10.0.0.2"));
        ip->dst.s_addr = inet_addr(output ? (i ? "10.0.0.2" : "10.1.0.2") :
                                            (i ? "10.1.0.32" : "10.0.0.100"));
        ip->smsk.s_addr = htonl(output && !i ? 0xfffffffe : 0xffffffff);
        ip->dmsk.s_addr = htonl(!output && i ? 0xfffffffe : 0xffffffff);
        if (action == MARK) {
            strcpy(t->u.user.name, "MARK");
            t->u.user.revision = 2;
            struct xt_mark_tginfo2 *mark = (void *)t->data;
            mark->mark = 42;
            mark->mask = ~0U;
            continue;
        }
        struct xt_entry_match *m = (void *)e->elems;
        m->u.user.match_size = match;
        if (action == BYPASS) {
            strcpy(m->u.user.name, "udp");
            struct xt_udp *udp = (void *)m->data;
            udp->spts[0] = i ? 9001 : 0;
            udp->spts[1] = i ? 9001 : 65535;
            udp->dpts[0] = i ? 16384 : 9000;
            udp->dpts[1] = i ? 32767 : 9000;
            strcpy(t->u.user.name, "NOTRACK");
        } else {
            strcpy(m->u.user.name, "state");
            ((struct xt_state_info *)m->data)->statemask = XT_STATE_UNTRACKED;
            ((struct xt_standard_target *)t)->verdict = -NF_ACCEPT - 1;
        }
    }
    CHECK(!setsockopt(fd, SOL_IP, IPT_SO_SET_REPLACE, r, sizeof(*r) + r->size));
    free(r->counters);
    free(r);
    free(old);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    CHECK(fd >= 0);
    mode = argv[1];
    readback = !strcmp(argv[2], "check");
    CHECK(readback || !strcmp(argv[2], "init"));
    if (!strcmp(mode, "rollback")) {
        chain("nat", NF_INET_POST_ROUTING, NAT);
    } else if (!strcmp(mode, "mark")) {
        chain("mangle", NF_INET_PRE_ROUTING, MARK);
    } else {
        CHECK(!strcmp(mode, "coexist"));
        chain("raw", NF_INET_PRE_ROUTING, BYPASS);
        chain("filter", NF_INET_LOCAL_OUT, COUNT);
        chain("filter", NF_INET_LOCAL_IN, COUNT);
        chain("nat", NF_INET_POST_ROUTING, NAT);
    }
    close(fd);
    return 0;
}
