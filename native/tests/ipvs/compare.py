#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2027 unkernel contributors
"""Compare two prepared IPVS ring builds using paired one-million-flow trials.

Use ring.sh for each checkout with a separate UK_IPVS_OUT. Pass those
directories in order (linked, plugin), followed by a new results CSV.
Set UK_IPVS_KERNEL, UK_IPVS_HOST and UK_IPVS_INITRD to the same absolute
paths for both builds. Reuse the CSV only to resume the same experiment.
"""
import argparse
import csv
import hashlib
import os
from pathlib import Path
import platform
import random
import re
from statistics import median

import ring


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('results', type=Path)
    parser.add_argument('--rounds', type=int, default=8)
    parser.add_argument('--tcp-fnat-only', action='store_true', help='repeat the TCP FNAT pair in isolation')
    args = parser.parse_args()
    if not __debug__ or args.rounds < 2 or args.rounds % 2:
        parser.error('enable assertions and use a positive even number of paired rounds')
    kernel = os.environ['UK_IPVS_KERNEL']
    versions = {'before': args.before.resolve(), 'after': args.after.resolve()}
    builds = {v: root / 'ring-build/Release' for v, root in versions.items()}
    images = {v: digest(lib / 'libunkernel.so') for v, lib in builds.items()}
    images['after'] += '/' + digest(builds['after'] / 'libunkernel_dpdk.so')
    for probe in ('fnatctl', 'ring-guest'):
        assert digest(args.before/'probe'/probe) == digest(args.after/'probe'/probe)
    common = dict(arch=platform.machine(), kernel=digest(kernel), host=digest(os.environ['UK_IPVS_HOST']),
                  initrd=digest(os.environ['UK_IPVS_INITRD']))
    cases = [(work, path) for work in ('tcp', 'forward') for path in ('nat', 'dr', 'tun', 'fnat')]
    order = {case: i for i, case in enumerate(cases)}
    if args.tcp_fnat_only:
        cases = [('tcp', 'fnat')]
    rng = random.Random(20270103)
    data = []
    if args.results.exists():
        with args.results.open() as src:
            data = list(csv.DictReader(line for line in src if not line.startswith('#')))
        if len(data) > args.rounds * len(cases) * 2:
            parser.error('results exceed requested rounds')
    with args.results.open('a', newline='') as out:
        writer = None
        index = 0
        for r in range(1, args.rounds + 1):
            for work, path in rng.sample(cases, len(cases)):
                reverse = (r + order[work, path]) % 2 == 0
                for pos, version in enumerate(reversed(versions) if reverse else versions, 1):
                    key = dict(round=r, position=pos, version=version, workload=work, path=path,
                               **common, libraries=images[version])
                    index += 1
                    if index <= len(data):
                        assert all(data[index-1][k] == str(v) for k, v in key.items())
                        continue
                    print(index, r, version, work, path, flush=True)
                    root = versions[version]
                    cfg = argparse.Namespace(out=root, kernel=kernel, table_mode='fixed',
                                             count=1000000, workload=work, duplicate_syn=False,
                                             window=48, servers=2,
                                             passes=6 if work == 'tcp' and path in ('nat', 'fnat') else 12)
                    row = ring.run(cfg, path, 2, 'local', 'off', 21, 1250000)
                    assert row['cpu_connections'] == '0/0/500000/500000'
                    assert row['direct'] == row['frames'] and not row['conflicts']
                    log = (root/row['directory']/'guest.log').read_text(errors='replace')
                    row['new_ns'] = int(re.search(r'^CPS count=1000000 ns=(\d+)', log, re.M)[1])
                    row['steady_ns'] = int(re.search(r'^STEADY frames=12000000 ns=(\d+)', log, re.M)[1])
                    sample = {**key, **row}
                    if writer is None:
                        if data:
                            assert list(data[0]) == list(sample)
                        writer = csv.DictWriter(out, fieldnames=sample, lineterminator='\n')
                        if not out.tell():
                            out.write('# SPDX-License-Identifier: GPL-2.0-or-later\n')
                            out.write('# Copyright (C) 2027 unkernel contributors\n')
                            writer.writeheader()
                    data.append(sample)
                    writer.writerow(sample)
                    out.flush()
    assert len(data) == index
    for work, path in cases:
        for metric in ('cps', 'steady_pps'):
            a, b = [[int(row[metric]) for row in data if row['workload'] == work
                     and row['path'] == path and row['version'] == v] for v in versions]
            changes = [y/x-1 for x, y in zip(a, b)]
            print(work, path, metric, median(a), median(b), f'{median(b)/median(a)-1:+.2%}',
                  'paired', f'{median(changes):+.2%}', 'wins', sum(c > 0 for c in changes))


if __name__ == '__main__':
    main()
