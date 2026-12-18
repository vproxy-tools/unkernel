#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
from pathlib import Path
import re
from statistics import median
import sys

drops = {}
for name in ('map', 'observe', 'off', 'cluster', 'up-partial', 'smp-partial'):
    log = (Path(sys.argv[1]) / (name + '.log')).read_text()
    samples = re.findall(r'^SAMPLE (released|after) (\d+)', log, re.M)
    if [phase for phase, _ in samples] != ['released', 'after'] * 3:
        raise SystemExit(f'{name}: missing or out-of-order samples')
    delta = [(int(a[1]) - int(b[1])) / 1048576 for a, b in zip(samples[::2], samples[1::2])]
    drops[name] = median(delta)
    print(name, delta, 'median MiB', drops[name])
if drops['map'] < 64 or drops['map'] <= max(drops['observe'], drops['off']):
    raise SystemExit('insufficient footprint drop')
