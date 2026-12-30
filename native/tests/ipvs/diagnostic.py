#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Generate a Clang VFS overlay for a disposable diagnostic Guest kernel.

Print one Kbuild argument per line. The checkout and regular builds stay
unchanged. Only built-in IPVS and IPv4 conntrack are supported here.
"""
import json
from pathlib import Path
import sys

if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != '--fixed-table'):
    sys.exit("usage: diagnostic.py KSRC OUT [--fixed-table]")

src = Path(sys.argv[1]).resolve() / 'net/netfilter'
out = Path(sys.argv[2]).resolve()
out.mkdir(parents=True, exist_ok=True)
tests = Path(__file__).with_suffix('.h').read_text()
overlay = []
header = r'''
#include <linux/ktime.h>
#include <linux/percpu.h>
struct test_cost {
    u64 calls, time;
};
struct test_stats {
    struct test_cost lookup, route, rewrite, alloc, release, resize;
    u64 ct, first_busy, port_busy, gso, nonlinear;
};
DECLARE_PER_CPU(struct test_stats, fnat_counts);
extern int fnat_fault;
int fnat_test_packets(void);
int fnat_test_sync(struct netns_ipvs *);
#define ADD(field, amount) this_cpu_add(fnat_counts.field, amount)
#define COUNT(field) ADD(field, 1)
#define TIME_CALL(field, call) ({ u64 _start = ktime_get_ns(); \
    typeof(call) _v = (call); \
    ADD(field.time, ktime_get_ns() - _start); COUNT(field.calls); _v; })
'''


def edit(file, changes, append=''):
    orig = src / file
    content = orig.read_text()
    for pattern, replacement in changes:
        if pattern not in content:
            raise ValueError(f'{orig.name} missing {pattern!r}')
        content = content.replace(pattern, replacement, 1)
    path = out / orig.name
    path.write_text(content + '\n' + append)
    overlay.append({'type': 'file', 'name': str(orig), 'external-contents': str(path)})


def emit():
    config = out / 'overlay.json'
    config.write_text(json.dumps({'version': 0, 'roots': overlay}))
    for file in overlay:
        print(f"CFLAGS_{Path(file['name']).stem}.o=-ivfsoverlay {config}")


inc = '#include <net/ip_vs.h>'
if len(sys.argv) == 4:
    # Isolate empty-table growth without timing hooks or fault injection.
    edit('ipvs/ip_vs_conn.c', [
        (inc, inc + '\n#undef IP_VS_CONN_TAB_MIN_BITS\n#define IP_VS_CONN_TAB_MIN_BITS 19')
    ])
    emit()
    sys.exit(0)

edit('ipvs/ip_vs_sync.c', [(inc, inc + header)], '#define TEST_SYNC\n' + tests)
edit('nf_conntrack_core.c', [
    ('#include <net/netfilter/nf_conntrack.h>',
     '#include <net/netfilter/nf_conntrack.h>\nstruct netns_ipvs;\n' + header),
    ('ct_count = atomic_inc_return(&cnet->count);',
     'COUNT(ct);\n\tct_count = atomic_inc_return(&cnet->count);')
])
edit('ipvs/ip_vs_conn.c', [
    (inc, inc + header),
    ('cp = kmem_cache_alloc(ip_vs_conn_cachep, GFP_ATOMIC);',
     'cp = cmpxchg(&fnat_fault, 1, 0) == 1 ? NULL : kmem_cache_alloc(ip_vs_conn_cachep, GFP_ATOMIC);'),
    ('bool more_work = false;', 'u64 started = 0;\n\tbool more_work = false;'),
    ('t_new = ip_vs_conn_tab_alloc(ipvs, new_size, lfactor);',
     'started = ktime_get_ns();\n\tt_new = ip_vs_conn_tab_alloc(ipvs, new_size, lfactor);'),
    ('atomic_inc(&ipvs->conn_tab_changes);',
     'COUNT(resize.calls);\n\tADD(resize.time, ktime_get_ns()-started);\n\tatomic_inc(&ipvs->conn_tab_changes);')
])
edit('ipvs/ip_vs_fnat.c', [
    (inc, inc + header),
    ('spin_lock_bh(lock);', 'if (!spin_trylock_bh(lock)) { COUNT(first_busy); spin_lock_bh(lock); }'),
    ('cp = ip_vs_conn_in_get(p);', 'cp = TIME_CALL(lookup, ip_vs_conn_in_get(p));'),
    ('return ip_route_output_key(cp->ipvs->net, fl);',
     'return TIME_CALL(route, ip_route_output_key(cp->ipvs->net, fl));'),
    ('!ip_vs_fnat_reserve(cp, index, fl.saddr)', '!TIME_CALL(alloc, ip_vs_fnat_reserve(cp, index, fl.saddr))'),
    ('if (!remote(rt) || rt->dst.dev->ifindex != index',
     'if (cmpxchg(&fnat_fault, 3, 0) == 3 || !remote(rt) || rt->dst.dev->ifindex != index'),
    ('bool ip_vs_fnat_rewrite(', 'static bool test_rewrite('),
], '''
bool ip_vs_fnat_rewrite(struct sk_buff *skb, struct ip_vs_conn *cp,
                        struct ip_vs_iphdr *iph, bool reply)
{
    if (skb_is_gso(skb)) COUNT(gso);
    if (skb_is_nonlinear(skb)) COUNT(nonlinear);
    return TIME_CALL(rewrite, test_rewrite(skb, cp, iph, reply));
}
#define TEST_SKB
''' + tests)
edit('ipvs/ip_vs_laddr.c', [
    (inc, inc + header + '''
DEFINE_PER_CPU(struct test_stats, fnat_counts);
int fnat_fault;
'''),
    ('set = kzalloc_obj(*set);', 'set = cmpxchg(&fnat_fault, 2, 0) == 2 ? NULL : kzalloc_obj(*set);'),
    ('spin_lock_bh(&p->lock);\n\tpos = p->next[block]',
     'if (!spin_trylock_bh(&p->lock)) { COUNT(port_busy); spin_lock_bh(&p->lock); }\n\tpos = p->next[block]'),
    ('void ip_vs_fnat_release(', 'static void test_release('),
    ('if (!sysfs_streq(buf, "refresh")) {', '''
    if (sysfs_streq(buf, "packets"))
        return fnat_test_packets();
    if (sysfs_streq(buf, "sync"))
        return fnat_test_sync(net_ipvs(fn->net));
    if (sysfs_streq(buf, "rcu")) {
        rcu_barrier();
        return 0;
    }
    if (!strncmp(buf, "fault ", 6)) {
        int fault;
        if (kstrtoint(buf + 6, 10, &fault) || fault < 0 || fault > 3)
            return -EINVAL;
        WRITE_ONCE(fnat_fault, fault);
        return 0;
    }
    if (!sysfs_streq(buf, "refresh")) {'''),
    ('seq_printf(seq, "generation=', r'''
    for_each_possible_cpu(i) {
        struct test_stats *s = per_cpu_ptr(&fnat_counts, i);
        seq_printf(seq, "COST cpu=%d ct=%llu first_busy=%llu port_busy=%llu gso=%llu nonlinear=%llu",
                   i, s->ct, s->first_busy, s->port_busy, s->gso, s->nonlinear);
#define SHOW(field) seq_printf(seq, " " #field "=%llu " #field "_ns=%llu", \
                               s->field.calls, s->field.time)
        SHOW(lookup); SHOW(route); SHOW(rewrite); SHOW(alloc); SHOW(release); SHOW(resize);
#undef SHOW
        seq_putc(seq, '\n');
    }
    seq_printf(seq, "generation=''')
], '''
void ip_vs_fnat_release(struct ip_vs_conn *cp, bool rollback)
{
    u64 start = ktime_get_ns();

    test_release(cp, rollback);
    ADD(release.time, ktime_get_ns() - start);
    COUNT(release.calls);
}
''')
emit()
