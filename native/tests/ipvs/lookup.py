#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Generate a disposable Clang overlay for the two-lane IPVS ring benchmark.

Each worker receives half the handshake frames. The peer waits for all
handshakes before injecting data, so the boundary is between RX bursts.
Use built-in IPVS and ukdpdk. Never time the instrumented image.
"""
import json
from pathlib import Path
import sys

if len(sys.argv) != 3:
    sys.exit('usage: lookup.py KSRC OUT')
root, out = (Path(p).resolve() for p in sys.argv[1:])
out.mkdir(parents=True, exist_ok=True)
files = []
header = r'''
struct walk_counts {
    u64 frames, small, medium, large, full;
    u64 in_calls, in_nodes, in_hits, out_calls, out_nodes, out_hits;
};
struct walk_trace {
    struct walk_counts phase[2];
    unsigned int data;
};
DECLARE_PER_CPU(struct walk_trace, ipvs_walk);
#define WALK_INC(field) do { \
    struct walk_trace *_w = this_cpu_ptr(&ipvs_walk); \
    _w->phase[_w->data].field++; \
} while (0)
'''


def overlay(path, text):
    original = root / path
    target = out / original.name
    target.write_text(text)
    files.append({'type': 'file', 'name': str(original), 'external-contents': str(target)})


def inject(text, anchor, insert):
    if text.count(anchor) != 1:
        raise ValueError(f'expected exactly one {anchor!r}')
    return text.replace(anchor, anchor + insert)


driver = 'drivers/net/ukdpdk/ukdpdk.c'
source = inject((root / driver).read_text(), '#include <uk_runtime_abi.h>', header + r'''
DEFINE_PER_CPU(struct walk_trace, ipvs_walk);
static unsigned int walk_prefill;
core_param(walk_prefill, walk_prefill, uint, 0444);
''')
source = inject(source, 'if (b->received) {', r'''
        struct walk_trace *w = this_cpu_ptr(&ipvs_walk);
        struct walk_counts *c;

        w->data = w->phase[0].frames >= walk_prefill;
        c = &w->phase[w->data];
        c->frames += b->received;
        if (b->received <= 4) c->small++;
        else if (b->received <= 15) c->medium++;
        else if (b->received < UK_DPDK_BURST) c->large++;
        else c->full++;
''')
overlay(driver, source)

conn = 'net/netfilter/ipvs/ip_vs_conn.c'
source = inject((root / conn).read_text(), '#include <net/ip_vs.h>', header)
for direction, start, end in [
        ('in', '__ip_vs_conn_in_get(const ', 'struct ip_vs_conn *ip_vs_conn_in_get('),
        ('out', 'struct ip_vs_conn *ip_vs_conn_out_get(', 'ip_vs_conn_out_get_proto(struct')]:
    i = source.index(start)
    j = source.index(end, i)
    part = inject(source[i:j], 'rcu_read_lock();', f'\n\tWALK_INC({direction}_calls);')
    part = inject(part, 'hlist_bl_for_each_entry_rcu(hn, e, head, node) {',
                  f'\n\t\t\t\tWALK_INC({direction}_nodes);')
    if direction == 'in':
        part = inject(part, '/* HIT */', '\n\t\t\t\t\t\tWALK_INC(in_hits);')
    else:
        part = inject(part, '\nout:', '\n\tif (cp) WALK_INC(out_hits);')
    source = source[:i] + part + source[j:]
overlay(conn, source)

ctl = 'net/netfilter/ipvs/ip_vs_ctl.c'
source = inject((root / ctl).read_text(), '#include <net/ip_vs.h>', header)
source = inject(source, '/* Info for conns */', r'''
    for_each_possible_cpu(i) {
        struct walk_trace *w = per_cpu_ptr(&ipvs_walk, i);
        int phase;

        for (phase = 0; phase < 2; phase++) {
            struct walk_counts *c = &w->phase[phase];

            if (!c->frames) continue;
            seq_printf(seq, "WALK cpu=%d data=%d frames=%llu small=%llu medium=%llu large=%llu full=%llu "
                       "in_calls=%llu in_nodes=%llu in_hits=%llu out_calls=%llu out_nodes=%llu out_hits=%llu\n",
                       i, phase, c->frames, c->small, c->medium, c->large, c->full,
                       c->in_calls, c->in_nodes, c->in_hits, c->out_calls, c->out_nodes, c->out_hits);
        }
    }
''')
overlay(ctl, source)
config = out / 'lookup.json'
config.write_text(json.dumps({'version': 0, 'use-external-names': False, 'roots': files}))
for f in files:
    extra = ' -I$(KW_INCLUDE)' if f['name'].endswith('/ukdpdk.c') else ''
    print(f"CFLAGS_{Path(f['name']).stem}.o=-ivfsoverlay {config}{extra}")
