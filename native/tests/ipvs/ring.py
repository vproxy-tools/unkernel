#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Closed two-port IPVS test. Run ring.sh first to build the test DLL."""
import argparse
import csv
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import tempfile
import time

# CPUs, isolated workers, dpdk0 RX/TX, dpdk1 RX/TX
LAYOUT = {
    'local': (4, '2-3', '2', '3', '3', '2'),
    'cross': (4, '2-3', '2', '2', '3', '3'),
    'shared': (4, '2-3', '2-3', '2-3', '2-3', '2-3'),
    'partial': (5, '2-4', '2-3', '3', '3', '2,4'),
    'split': (6, '2-5', '2-3', '4-5', '2-3', '4-5'),
}


def guest(path, lanes, servers=2, workload='open'):
    native = path in ('fnat', 'notrack', 'tracked')
    direct = path in ('dr', 'tun')
    proto = 'udp' if workload in ('udp', 'forward') or (direct and workload != 'tcp') else 'tcp'
    method = path if direct else 'pool-only' if native else 'nat'
    s = """set -eu
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 0 >/proc/sys/net/ipv4/conf/all/send_redirects
for p in dpdk0 dpdk1; do
    ip link set $p up
    echo 0 >/proc/sys/net/ipv4/conf/$p/send_redirects
done
c=/u/fnatctl
"""
    if path in ('miss', 'snat', 'notrack', 'tracked'):
        s += """echo 1 >/proc/sys/net/ipv4/vs/conntrack
echo 1572864 >/proc/sys/net/netfilter/nf_conntrack_max
"""
    for lane in range(lanes):
        front, back = 2 * lane, 2 * lane + 1
        s += f"""ip addr add 10.{front}.0.1/24 dev dpdk{lane}
ip addr add 10.{back}.0.1/24 dev dpdk{1-lane}
ip addr add 10.{front}.0.100/32 dev lo
"""
        if native:
            s += f"$c pool dpdk{1-lane} 10.{back}.0.32 200 128\n"
        elif path in ('snat', 'miss'):
            s += f"$c pool lo 10.{back}.0.32 0 128\n"
        s += f"""$c service {proto} 10.{front}.0.100 9000
for rs in {'2 3' if servers == 2 else '2'}; do
    $c dest {proto} 10.{front}.0.100 9000 10.{back}.0.$rs {9000 if direct else 9001} {method}
done
$c list {proto} 10.{front}.0.100 9000
"""
    if native:
        s += 'echo refresh >/proc/net/ip_vs_fnat\n'
    drain = ''
    if workload == 'close':
        drain = """
i=0
while grep -E 'tcp .* (active|pending)=[1-9]' /proc/net/ip_vs_fnat >/dev/null; do
    i=$((i+1))
    test "$i" -lt 40
    sleep 1
done
grep -E '^Conns:[[:space:]]+0$' /proc/net/ip_vs_status
sleep 3
echo DRAIN seconds=$i buckets=$(awk '/^Conn buckets:/ {print $3}' /proc/net/ip_vs_status)
grep '^COST ' /proc/net/ip_vs_fnat | sed 's/^COST /AFTER /' || true
"""
    return s + f"""/u/ring-guest init {lanes} {path}
params=/sys/module/ip_vs/parameters
if test -r "$params/conn_tab_fixed"; then
    echo TABLE fixed=$(cat "$params/conn_tab_fixed") bits=$(cat "$params/conn_tab_bits")
fi
if test -r "$params/conn_pool_size"; then
    echo POOL configured=$(cat "$params/conn_pool_size")
fi
head -n1 /proc/net/ip_vs
echo 1 >/m/go
until test -f /m/done; do sleep 0.1; done
grep -E 'Slab|MemAvailable|MemFree' /proc/meminfo
echo OBJECT bytes=$(cat /sys/kernel/slab/ip_vs_conn/object_size) slot=$(cat /sys/kernel/slab/ip_vs_conn/slab_size)
cat /proc/net/ip_vs
cat /proc/net/ip_vs_stats_percpu
if test -e /proc/net/ip_vs_fnat; then cat /proc/net/ip_vs_fnat; fi
if test -e /proc/sys/net/netfilter/nf_conntrack_count; then
    echo CTCOUNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
    cat /proc/net/stat/nf_conntrack
fi
/u/ring-guest done {lanes} {path}
{drain}
if test -r "$params/conn_pool_size"; then
    sed -n -e '/^WALK /p' -e 's/^Conn pool:[[:space:]]*/RESERVE /p' /proc/net/ip_vs_status
fi
ip link set dpdk0 down
ip link set dpdk1 down
echo DONE
"""


def verify(text, n, path, lanes, layout, page, duplicate, servers=2, workload='open', passes=0):
    closing, udp = workload == 'close', workload == 'udp'
    outgoing = n + (n//2 if closing else 0)
    base = n * (2 if udp else 4 if duplicate else 3) + (3*n//2 if closing else 0)
    one_way = path in ('dr', 'tun') or workload == 'forward'
    if one_way:
        udp = workload != 'tcp'
        base, outgoing = (n if udp else 2*n), 0
    replies = 0 if one_way else n*passes
    frames = base + n*passes + replies

    def fields(prefix):
        return [{k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', row)}
                for row in text.splitlines() if row.startswith(prefix)]

    assert 'DPDK final arena_refs=0 munmap=0' in text and 'DPDK EAL cleanup=0' in text
    assert '\nDONE\n' in text and not re.search('WARNING:|BUG:|Kernel panic|CPS invalid', text)
    assert ('Guest RAM HugeTLB page=2MiB' in text) == (page == '2M')
    samples = fields('CPS count=')
    c = samples[-1]
    f, = fields('FULLNAT verified=')
    assert f['verified'] == c['count'] == n and c['frames'] == base and not c['bad']
    steady = fields('STEADY frames=')
    if passes:
        assert len(steady) == 1 and steady[0]['frames'] == frames - base and not steady[0]['bad']
    assert c['lane0'] == n // lanes and c['lane1'] == n - n // lanes
    assert c['rs2'] + c['rs3'] == n
    if servers == 1:
        assert c['rs2'] == n
    elif not duplicate:
        assert c['rs2'] == c['rs3'] == n // 2
    native = path in ('fnat', 'tracked', 'notrack')
    states = re.findall(r'^  -> \w+:\w+\s+(\w+)\s+1\s+(\d+)\s+(\d+)', text, re.M)
    assert len(states) == servers*lanes
    for m, active, inactive in states:
        assert m == {'dr': 'Route', 'tun': 'Tunnel'}.get(path, 'FullNat' if native else 'Masq')
        assert int(active if udp or closing else inactive) == 0
        if not (duplicate or closing):
            assert int(active) + int(inactive) == n // (servers*lanes)
    total = sum(int(a)+int(i) for _, a, i in states)
    if closing:
        assert total <= n and len(fields('DRAIN seconds=')) == 1
    else:
        assert total == n
    if native:
        used = sum(s['active'] for s in fields('lip=') if 'active' in s)
        assert used <= n if closing else used == n
        assert f['ips0'] == 128 and f['ips1'] == (128 if lanes == 2 else 0)
        for key in ('exhausted', 'unavailable', 'refresh_failed', 'route_failed', 'rollbacks'):
            assert not fields('exhausted=')[0][key]
    ct = fields('CTCOUNT=')
    if ct:
        assert ct[0]['CTCOUNT'] == (n if path in ('snat', 'miss') else 0)
        rows = text[re.search(r'^entries +clashres ', text, re.M).start():].splitlines()
        keys = rows[0].split()
        for line in rows[1:1+LAYOUT[layout][0]]:
            counters = dict(zip(keys, (int(v, 16) for v in line.split())))
            assert not any(counters[k] for k in ('insert_failed', 'drop', 'early_drop'))
    if path in ('snat', 'miss', 'tracked', 'notrack'):
        assert ct
        rules = fields('RULE target=SNAT')
        assert len(rules) == lanes
        assert all(r['hits'] == (n // lanes if path == 'snat' else 0)
                   and r['bytes'] == r['hits'] * 40 for r in rules)
        if path == 'notrack':
            raw = fields('RULE target=NOTRACK')
            assert len(raw) == 2*lanes and sum(r['hits'] for r in raw) == frames
    ports = {}
    for i in range(2):
        queues = fields(f'STATS dpdk{i} ')
        assert queues
        for key in ('rx', 'tx', 'direct', 'ring', 'full', 'wrong', 'short', 'drops'):
            ports[f'p{i}_{key}'] = sum(q[key] for q in queues)
        for name, keys in [('tx', ('completed', 'retired')), ('shared', ('returned', 'retired'))]:
            qs = fields(f'DPDK {name} port={i} ')
            assert qs
            for key in keys:
                ports[f'p{i}_{name}_{key}'] = sum(q[key] for q in qs)
        assert ports[f'p{i}_rx'] == ports[f'p{i}_shared_returned'] + ports[f'p{i}_shared_retired']
        assert ports[f'p{i}_tx'] == ports[f'p{i}_tx_completed'] + ports[f'p{i}_tx_retired']
    stats = fields('STATS dpdk')
    assert sum(s['tx'] for s in stats) == sum(s['rx'] for s in stats) == frames
    direct, ring = (sum(s[k] for s in stats) for k in ('direct', 'ring'))
    assert direct + ring == frames
    if layout == 'partial':
        assert direct and ring
    else:
        assert (direct if layout in ('local', 'shared') else ring) == frames
    assert not any(s[k] for s in stats for k in ('wrong', 'full', 'short', 'drops'))
    tx = fields('DPDK tx port=')
    rx = fields('DPDK shared port=')
    assert sum(s['completed'] + s['retired'] for s in tx) == frames
    assert not any(s[k] for s in tx for k in ('errors', 'copied', 'rejected', 'close'))
    assert sum(s['delivered'] for s in rx) == sum(s['returned'] + s['retired'] for s in rx) == frames
    assert not any(s['errors'] or s['close'] for s in rx)
    assert not any(s['callbacks'] for s in fields('DPDK worker='))
    per_cpu = [[int(v, 16) for v in row.split()] for row in
               re.findall(r'^ *[0-9]+ +((?:[A-F0-9]+ +){4}[A-F0-9]+) *$', text, re.M)]
    assert len(per_cpu) == LAYOUT[layout][0]
    data_bytes = (40 if udp else 48) * n * passes
    assert [sum(v) for v in zip(*per_cpu)] == [
        n, base-outgoing+n*passes, outgoing+replies,
        40*(base-outgoing)+data_bytes, 40*outgoing+(0 if one_way else data_bytes)]
    start, end = re.findall(r'IP Virtual Server version .*?\(size=(\d+)\)', text)
    intervals = {}
    prev_count = prev_ns = 0
    for sample in samples:
        intervals['interval_'+str(sample['count'])] = round(
            (sample['count'] - prev_count) * 1e9 / (sample['ns'] - prev_ns))
        prev_count, prev_ns = sample['count'], sample['ns']
    objects = fields('OBJECT bytes=')
    drain = fields('DRAIN seconds=')
    costs = fields('AFTER cpu=') or fields('COST cpu=')
    totals = {k: sum(s[k] for s in costs) for k in costs[0] if k != 'cpu'} if costs else {}
    if costs:
        if path == 'notrack':
            assert totals['ct'] == 0
        if path == 'tracked':
            assert totals['ct'] >= n
        if closing:
            assert totals['release'] == n
    table = re.search(r'^TABLE fixed=([YN]) bits=(\d+)$', text, re.M)
    fixed = table[1] == 'Y' if table else None
    if fixed:
        assert int(start) == int(end) == 1 << int(table[2])
    elif fixed is False:
        assert int(start) == 256 and int(end) <= 1 << int(table[2])
    if closing:
        assert drain[0]['buckets'] == (int(start) if fixed else 256)
    configured = fields('POOL configured=')
    size = configured[0]['configured'] if configured else None
    counters = fields('RESERVE size=')
    pool = dict.fromkeys(('free', 'pending', 'gets', 'puts', 'refills', 'steals', 'misses'), '')
    if size:
        stats, = counters
        assert stats.pop('size') == size and stats.keys() == pool.keys()
        assert not stats['misses'] and not stats['pending'] and stats['gets'] == n
        assert stats['puts'] == (n if closing else 0)
        assert stats['free'] == size - n + stats['puts']
        pool.update(stats)
    else:
        assert not counters
    return dict(pool_size=size, **{'pool_' + k: v for k, v in pool.items()},
                cps=c['cps'], connections=n, frames=frames, direct=direct, ring=ring,
                rx_exhausted=sum(s['exhausted'] for s in rx),
                free_kib=int(re.search(r'MemFree:\s+(\d+)', text)[1]),
                object_bytes=objects[0]['bytes'] if objects else '',
                slot_bytes=objects[0]['slot'] if objects else '',
                steady_pps=steady[0]['pps'] if steady else '',
                drain_seconds=drain[0]['seconds'] if drain else '',
                drained_buckets=drain[0]['buckets'] if drain else '',
                conflicts=sum(s['conflicts'] for s in fields('lip=') if 'active' in s),
                buckets_start=start, buckets_end=end, table_fixed=fixed,
                table_bits=int(table[2]) if table else None,
                cpu_connections='/'.join(str(row[0]) for row in per_cpu),
                worker_polls='/'.join(str(row['polls']) for row in fields('DPDK worker=')),
                remapped=f['remapped'], ips0=f['ips0'], ips1=f['ips1'],
                slab_kib=int(re.search(r'Slab:\s+(\d+)', text)[1]),
                peer_cpu_pct=round(100*fields('PEER cpu_ns=')[0]['cpu_ns'] /
                                   (c['ns'] + (steady[0]['ns'] if steady else 0)), 2),
                retries=(steady[0] if steady else c)['retry'], ct_count=ct[0]['CTCOUNT'] if ct else 'off',
                **{'cps_'+str(a['count']): a['cps'] for a in samples}, **intervals, **ports, **totals)


def timed_guest(cmd, env, case, timeout=90):
    """Measure only the part between the peer's go and done files."""
    log = case/'guest.log'
    print(log, flush=True)
    with log.open('w') as stream, subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, env=env, stdout=stream, stderr=subprocess.STDOUT) as p:
        def wait_for(name):
            while not (case/name).exists() and p.poll() is None:
                if time.monotonic() > deadline:
                    raise TimeoutError(log)
                time.sleep(.005)
            if not (case/name).exists():
                raise RuntimeError(f'Guest exited before {name}, see {log}')

        def clocks(tids):
            try:
                return [int(Path(f'/proc/{p.pid}/task/{tid}/schedstat').read_text().split()[0])
                        for tid in tids]
            except FileNotFoundError:
                # A short test may finish between the readiness check and sampling.
                return []

        deadline = time.monotonic() + timeout
        try:
            wait_for('go')
            tids = re.findall(r'DPDK vcpu=\d+ tid=(\d+) cpu=\d+ role=(?:main|registered)',
                              log.read_text(errors='replace'))
            start = time.monotonic_ns()
            before = clocks(tids)
            wait_for('done')
            after = clocks(tids) if p.poll() is None else []
            elapsed = time.monotonic_ns() - start
            if p.wait(timeout=max(.1, deadline-time.monotonic())):
                raise RuntimeError(f'Guest failed, see {log}')
        finally:
            if p.poll() is None:
                p.kill()
    return '/'.join(f'{100*(b-a)/elapsed:.2f}' for a, b in zip(before, after))


def run(args, path, lanes, layout, page, bits, size):
    cpus, workers, rx0, tx0, rx1, tx1 = LAYOUT[layout]
    base = args.out.resolve()
    case = Path(tempfile.mkdtemp(prefix=f'{path}-{lanes}-{layout}-{page}-', dir=base))
    off = path.endswith('off')
    kernel = args.off_kernel if off else args.noct_kernel if path == 'noct' else args.kernel
    mode = {'noct': 'fnat', 'off': 'nat'}.get(path, path.removesuffix('-off'))
    params = f' ip_vs.conn_tab_bits={bits}' if bits is not None else ''
    if size is not None:
        params += f' ip_vs.conn_pool_size={size}'
    if getattr(args, 'lookup_stats', False):
        initial = 1 if args.workload == 'forward' else 2 if mode in ('dr', 'tun') else 3
        params += f' walk_prefill={initial * args.count // 2}'
    if args.table_mode != 'default':
        params += f' ip_vs.conn_tab_fixed={int(args.table_mode == "fixed")}'
    cmd = [os.getenv('UK_IPVS_HOST', 'native/build/unkernel'),
           '--dll', str(base/'ring-build/Release/libunkernel.so'),
           '--kernel', kernel, '--initrd', os.getenv('UK_IPVS_INITRD', 'native/build/base.cpio'),
           '--distro', 'none', '--cpus', str(cpus), '--memory', '1024', '--hugepages', page,
           '--no-net', '--user', 'root', '--dpdk-workers', workers, '--boot-log',
           '--dpdk-port', f'ring:pair0,rx-workers={rx0},tx-workers={tx0}',
           '--dpdk-port', f'ring:pair1,rx-workers={rx1},tx-workers={tx1}',
           '--cmdline', 'console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none '
                        'nf_conntrack.hashsize=524288' + params,
           '--mount', f'{base}/probe:/u:ro', '--mount', f'{case}:/m', '--exec',
           guest(mode, lanes, args.servers, args.workload)]
    env = dict(os.environ, VSDIR=str(case), VSWIN=str(args.window), VSPOOL='128',
               VSFLOWS=str(args.count), VSMODE='tcp' if lanes == 1 else 'dual', VSPATH=mode,
               VSDUP=str(int(args.duplicate_syn)), VSLOAD=args.workload, VSPASSES=str(args.passes))
    log = case/'guest.log'
    workers_pct = timed_guest(cmd, env, case, 150)
    text = log.read_text(errors='replace')
    row = verify(text, args.count, mode, lanes, layout, page, args.duplicate_syn, args.servers,
                 args.workload, args.passes)
    diagnostic = getattr(args, 'lookup_stats', False)
    walks = re.findall(r'^WALK (.*)$', text, re.M)
    assert bool(walks) == diagnostic, 'use --lookup-stats only with a lookup.py image'
    if diagnostic:
        samples = [dict((k, int(v)) for k, v in re.findall(r'(\w+)=(\d+)', w)) for w in walks]
        assert len(samples) == 4
        for phase, prefix, frames in ((0, 'new', initial * args.count),
                                      (1, 'data', row['frames'] - initial * args.count)):
            active = [s for s in samples if s['data'] == phase]
            assert {s['cpu'] for s in active} == {2, 3}
            assert all(s['frames'] == frames // 2 for s in active)
            for key in ('frames', 'small', 'medium', 'large', 'full',
                        'in_calls', 'in_nodes', 'in_hits', 'out_calls', 'out_nodes', 'out_hits'):
                row[f'{prefix}_{key}'] = sum(s[key] for s in active)
        assert row['data_in_hits'] + row['data_out_hits'] == row['data_frames']
    if size is not None:
        assert row['pool_size'] == size
    if args.table_mode != 'default':
        assert row['table_fixed'] == (args.table_mode == 'fixed')
    if bits is not None and row['table_fixed'] is not None:
        assert row['table_bits'] == bits, 'Guest clamped conn_tab_bits, check RAM size'
    if path == 'noct':
        assert row['ct_count'] == 'off'
    if off:
        assert 'generation=' not in text
    print(row, flush=True)
    return dict(path=path, lanes=lanes, layout=layout, pages=page, window=args.window,
                directory=case.name, servers=args.servers, worker_cpu_pct=workers_pct,
                workload=args.workload, passes=args.passes, **row)


def main():
    if not __debug__:
        raise RuntimeError('Verification requires Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('--paths', nargs='+', default=['fnat'],
                        choices=['nat', 'miss', 'snat', 'fnat', 'tracked', 'notrack', 'noct', 'off',
                                 'dr', 'dr-off', 'tun', 'tun-off'])
    parser.add_argument('--noct-kernel')
    parser.add_argument('--off-kernel')
    parser.add_argument('--servers', type=int, default=2, choices=[1, 2])
    parser.add_argument('--pool-size', nargs='+', type=int, default=[None],
                        help='compare ip_vs.conn_pool_size values (0 for on-demand SLUB)')
    parser.add_argument('--lookup-stats', action='store_true',
                        help='collect per-phase counters from an instrumented lookup.py kernel')
    parser.add_argument('--table-bits', nargs='+', type=int, default=[None],
                        help='ip_vs.conn_tab_bits values to sweep (default: kernel setting)')
    parser.add_argument('--table-mode', choices=['default', 'fixed', 'dynamic'], default='default')
    parser.add_argument('--workload', choices=['open', 'tcp', 'udp', 'forward', 'close'], default='open',
                        help='forward: one-way UDP, udp: round trips, tcp: handshake and data')
    parser.add_argument('--passes', type=int, default=2, help='data passes per flow (direct returns bypass the director)')
    parser.add_argument('--layouts', nargs='+', choices=LAYOUT, default=['local', 'cross'])
    parser.add_argument('--lanes', type=int, nargs='+', choices=[1, 2], default=[1, 2])
    parser.add_argument('--pages', nargs='+', choices=['off', '2M'], default=['off'])
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--count', type=int, default=100000)
    parser.add_argument('--window', type=int, default=96)
    parser.add_argument('--duplicate-syn', action='store_true',
                        help='submit each SYN to two RX queues and require identical translations')
    args = parser.parse_args()
    if args.lookup_stats and (args.layouts != ['local'] or args.lanes != [2] or
                              args.workload not in ('tcp', 'forward') or
                              set(args.paths) - {'nat', 'dr', 'tun', 'fnat'}):
        parser.error('--lookup-stats requires two local lanes and TCP or one-way UDP')
    if any(s is not None and s != 0 and not args.count <= s <= 0xffffffff for s in args.pool_size):
        parser.error('--pool-size must be zero or provide at least --count objects')
    if any(b is not None and not 8 <= b <= 27 for b in args.table_bits):
        parser.error('--table-bits must be between 8 and 27')
    if args.workload != 'open':
        allowed = {'fnat', 'noct'}
        if args.workload != 'close':
            allowed.update(('nat', 'off'))
        if args.workload in ('forward', 'tcp'):
            allowed.update(('dr', 'tun', 'dr-off', 'tun-off'))
        if args.duplicate_syn or set(args.paths) - allowed:
            parser.error(f'{args.workload} requires paths from {sorted(allowed)} without duplicate SYNs')
    if args.workload in ('open', 'close'):
        args.passes = 0
    elif not 1 <= args.passes <= 1000:
        parser.error('passes must be between 1 and 1000')
    if ('noct' in args.paths and not args.noct_kernel) or (
            any(p.endswith('off') for p in args.paths) and not args.off_kernel):
        parser.error('noct and off require --noct-kernel and --off-kernel respectively')
    if args.duplicate_syn and (set(args.paths) != {'fnat'} or
                               set(args.layouts) - {'shared', 'split'}):
        parser.error('--duplicate-syn requires fnat and --layouts shared and/or split')
    if not 10000 <= args.count <= 1000000 or args.count % 4 or not 1 <= args.window <= 128 or args.rounds < 1:
        parser.error('count must be divisible by 4 and in [10000, 1000000], window in [1, 128], rounds positive')
    kernel = 'vmlinux-hybrid-smp.elf' if platform.machine() == 'x86_64' else 'vmlinux-smp.elf'
    args.kernel = os.getenv('UK_IPVS_KERNEL', 'native/build/'+kernel)
    cases = [(p, l, t, h, b, s) for l in args.lanes for t in args.layouts
             for h in args.pages for b in args.table_bits for p in args.paths for s in args.pool_size]
    values = {key: [] for key in cases}
    with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', dir=args.out, delete=False) as out:
        print('Results', out.name, flush=True)
        writer = None
        for r in range(args.rounds):
            for case in cases[::(-1 if r % 2 else 1)]:
                row = run(args, *case)
                values[case].append(row)
                if writer is None:
                    writer = csv.DictWriter(out, fieldnames=list(row))
                    writer.writeheader()
                writer.writerow(row)
                out.flush()
    for key, rows in values.items():
        udp = args.workload in ('forward', 'udp') or (
            key[0].startswith(('tun', 'dr')) and args.workload != 'tcp')
        for column, metric in [('cps', 'flows/s' if udp else 'cps'), ('steady_pps', 'pps')]:
            rates = [r[column] for r in rows if r[column] != '']
            if rates:
                print(*key, metric, 'median', statistics.median(rates), 'min', min(rates), 'max', max(rates))


if __name__ == '__main__':
    main()
