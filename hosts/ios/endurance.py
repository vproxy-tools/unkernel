#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check complete device logs and summarize changes while running and after teardown."""
from pathlib import Path
import re
from statistics import median
import sys


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def summarize(phase, rows):
    def span(field, unit=1):
        values = [row[field] / unit for row in rows]
        return f'{min(values):g}..{max(values):g} (first {values[0]:g}, last {values[-1]:g})'

    print(f'{phase} n={len(rows)} footprint MiB {span("footprint", 1 << 20)} '
          f'process mappings {span("mappings")} arena mappings {span("arena_maps")}')


def check(directory, mode, rounds):
    log = (directory / (mode + '.log')).read_text()
    markers = re.findall(r'^(START model=|LOADED Kernel|LOADED UKHost|INITIALIZED Go|PASS \w+|RESULT \d+)', log, re.M)
    require(markers == ['START model=', 'LOADED Kernel', 'LOADED UKHost', 'INITIALIZED Go',
                        'PASS ' + mode, 'RESULT 0'], f'{mode}: incomplete run or wrong load order')
    rows = {'before': [], 'live': [], 'closed': []}
    events = []
    for line in log.splitlines():
        if line.startswith('SAMPLE '):
            _, phase, *fields = line.split()
            record = {k: int(v, 0) for k, v in (pair.split('=') for pair in fields)}
            rows[phase].append(record)
            require(record['round'] == len(rows[phase]), f'{mode}: missing {phase} sample')
            if phase == 'closed':
                require(not any(record[k] for k in ('arena', 'cpus', 'views', 'io', 'io_views')),
                        f'{mode}: references left after shutdown')
            else:
                require(record['arena'] and record['cpus'] == 2, f'{mode}: missing VM or CPU')
            if phase != 'live':
                events.append(phase)
        elif 'canary OK' in line:
            events.append('canary')
        elif line == 'SHUTDOWN poweroff halt=0 err=<nil>':
            events.append('halt')
    require(events == ['before', 'canary', 'halt', 'closed'] * rounds,
            f'{mode}: missing or out-of-order shutdown evidence')
    closed = rows['closed']
    summarize(mode + ' closed', closed)
    require(len({r['arena_maps'] for r in closed}) == 1, f'{mode}: residual arena mappings changed')
    before = rows['before']
    if mode == 'stress':
        times = re.findall(r'^MIXED iteration=(\d+) seconds=([0-9.]+)', log, re.M)
        require(times and [int(i) for i, _ in times] == list(range(1, len(rows['live']) + 1))
                and float(times[-1][1]) >= 1800, 'incomplete 30 minute mixed load')
        print(f'{times[-1][0]} mixed iterations in {times[-1][1]} s')
        summarize('stress live', rows['live'])
    else:
        rates = re.findall(r'^RATE enabled=(true|false) mib_per_sec=([0-9.]+)', log, re.M)
        require([flag for flag, _ in rates] == ['true', 'false'] * (rounds // 2), 'missing rate')
        for row, (flag, _) in zip(before, rates):
            require(bool(row['batches']) == (flag == 'true'), 'report configuration mismatch')
        on, off = [median(float(v) for f, v in rates if f == flag) for flag in ('true', 'false')]
        print(f'32 MiB SHA-256 median MiB/s on={on:.3f} off={off:.3f} change={100*(on/off-1):+.2f}%')
    batches = sum(r['batches'] for r in before)
    ns = sum(r['report_ns'] for r in before)
    require(batches and ns and sum(r['bytes'] for r in before), f'{mode}: no remaps')
    print(f'{mode} {batches} batches, mean report time {ns / batches / 1000:.2f} us')


if __name__ == '__main__':
    check(Path(sys.argv[1]), 'stress', 1)
    check(Path(sys.argv[1]), 'cycles', 20)
