#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare four cumulative IPVS builds on the same two-worker ring peer."""
import argparse
import csv
import hashlib
from pathlib import Path
import random
import re
from statistics import median

import ring


def schedule(rounds):
    # Each stage occupies each position once and follows every other stage
    # once per four-round block, separately for each protocol and method.
    orders = [(0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1)]
    cases = [(w, p) for w in ('tcp', 'forward') for p in ('nat', 'dr', 'tun', 'fnat')]
    rng = random.Random(20261230)
    for start in range(1, rounds + 1, 4):
        plans = {case: rng.sample(orders, 4) for case in cases}
        for i in range(4):
            for case in rng.sample(cases, len(cases)):
                for pos, stage in enumerate(plans[case][i], 1):
                    yield start + i, pos, stage, *case


def summarize(rows):
    """Show medians and compare each stage with the same rounds of its predecessor."""
    print('workload path metric P0 P1 P2 P3 P1/P0 P2/P1 P3/P2 P3/P0 (change,wins)')
    for work in ('tcp', 'forward'):
        for path in ('nat', 'dr', 'tun', 'fnat'):
            case = [r for r in rows if r['workload'] == work and r['path'] == path]
            for metric in ('cps', 'steady_pps'):
                samples = [[int(r[metric]) for r in case if r['stage'] == f'P{i}'] for i in range(4)]
                rates = list(map(median, samples))
                changes = []
                for i, j in ((1, 0), (2, 1), (3, 2), (3, 0)):
                    wins = sum(a > b for a, b in zip(samples[i], samples[j]))
                    changes.append(f'{rates[i]/rates[j]-1:+.1%} ({wins}/{len(samples[i])})')
                print(work, path, metric, *rates, *changes)


def read_samples(path):
    with path.open() as src:
        return list(csv.DictReader(line for line in src if not line.startswith('#')))


def main():
    if not __debug__:
        raise RuntimeError('Verification requires Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path, help='prepared ring.sh test directory')
    parser.add_argument('results', type=Path, help='CSV file, resume if present')
    parser.add_argument('images', nargs=4, type=Path, help='uninstrumented P0, P1, P2, P3 kernels')
    parser.add_argument('--rounds', type=int, default=8)
    args = parser.parse_args()
    if args.rounds <= 0 or args.rounds % 4:
        parser.error('use complete four-round blocks')
    images = [hashlib.sha256(p.read_bytes()).hexdigest() for p in args.images]
    if len(set(images)) != 4:
        parser.error('four different kernels required')
    previous = read_samples(args.results) if args.results.exists() else []
    if len(previous) > args.rounds * 32:
        parser.error('results exceed the requested number of rounds')
    with args.results.open('a', newline='') as out:
        writer = None
        for index, (r, pos, stage, work, path) in enumerate(schedule(args.rounds)):
            key = dict(round=r, position=pos, stage=f'P{stage}', workload=work, path=path,
                       image_sha256=images[stage])
            if index < len(previous):
                assert all(previous[index][k] == str(v) for k, v in key.items()), 'incompatible CSV'
                continue
            print(index + 1, r, pos, stage, work, path, flush=True)
            config = argparse.Namespace(out=args.out, kernel=str(args.images[stage]),
                                        table_mode='fixed', workload=work, count=1000000,
                                        passes=6 if work == 'tcp' and path in ('nat', 'fnat') else 12,
                                        window=48, duplicate_syn=False, servers=2)
            row = ring.run(config, path, 2, 'local', 'off', 21, 1250000)
            assert row['cpu_connections'] == '0/0/500000/500000'
            assert row['object_bytes'] == 296 and row['slot_bytes'] == 320
            assert row['direct'] == row['frames'] and not row['conflicts']
            log = (args.out / row['directory'] / 'guest.log').read_text(errors='replace')
            row['new_ns'] = int(re.search(r'^CPS count=1000000 ns=(\d+)', log, re.M)[1])
            row['steady_ns'] = int(re.search(r'^STEADY frames=12000000 ns=(\d+)', log, re.M)[1])
            sample = {**key, **row}
            if writer is None:
                if previous:
                    assert list(previous[0]) == list(sample)
                writer = csv.DictWriter(out, fieldnames=list(sample), lineterminator='\n')
                if not out.tell():
                    out.write('# SPDX-License-Identifier: GPL-2.0-or-later\n')
                    out.write('# Copyright (C) 2026 unkernel contributors\n')
                    writer.writeheader()
            writer.writerow(sample)
            out.flush()
    summarize(read_samples(args.results))


if __name__ == '__main__':
    main()
