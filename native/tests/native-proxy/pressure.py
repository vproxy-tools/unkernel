# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Observe Native transport pressure without releasing any wait from the Host."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from limits import counters, idle, out, task_env

empty = ('active_windows', 'queued_requests', 'queued_controls', 'waiting_space')
live = empty + ('bindings', 'pool_bytes', 'pending_requests', 'awaiting_replies', 'private_bytes',
                'cached_bytes')
totals = ('thread_creates', 'thread_failures', 'reexecs', 'transfers', 'transfer_bytes',
          'guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes', 'prepared_calls')
script = """
set -ex
ip link set lo up
/rx/pressure guest {limit} {cpus} >/obs/events
cat /obs/events
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
cat /proc/kw_native_maps
cat /proc/kw_native_transport
"""


def phases(limit, guest):
    pipes = min(32, limit - 2)
    result = {'baseline': (1, 0), 'full': (limit, 0), 'reused': (limit, 0)}
    for name in ('empty', 'full-pipes', 'mixed'):
        result[name] = (pipes + 1, pipes)
    result['local'] = (11, 10)
    if guest:
        result['worknet'] = (11, 10)
    return result


def expected(stages):
    lines = []
    for name, (tasks, sleeping) in stages.items():
        lines.extend((f'HOLD {name} {tasks} {sleeping}', f'GO {name}'))
    return lines + ['PASS-PRESSURE']


def direct(app, limit):
    result = subprocess.run([app.resolve(), 'direct', str(limit), '0'],
                            capture_output=True, timeout=45, text=True)
    if result.returncode or result.stdout.splitlines() != expected(phases(limit, False)):
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    print('PASS', os.uname().machine, 'direct Linux pressure', limit)


def observe(proc, path, stages, cpus):
    # The CLI buffers stdout until Exec returns. Follow the probe's
    # redirected file on the Host instead. Discard samples that
    # cross a phase change or include the marker's own write request.
    deadline = time.monotonic() + 120
    valid, last = {}, {}
    while proc.poll() is None:
        if time.monotonic() >= deadline:
            raise AssertionError(('watchdog', last))
        time.sleep(.01)
        lines = path.read_text().splitlines()
        if not lines or not lines[-1].startswith('HOLD '):
            continue
        fields = lines[-1].split()
        if len(fields) != 4 or fields[1] not in stages:
            continue
        name = fields[1]
        tasks, waiting = stages[name]
        # sysfs fields are separate reads. The observer's final Guest
        # procfs check can start before GO appears. Require two matching
        # samples a tick apart with no intervening transfer.
        sample = counters(live + ('transfers',))
        if path.read_text().splitlines() != lines:
            continue
        stable = last.get(name) == sample
        last[name] = sample
        assert 0 <= sample['cached_bytes'] <= 8 * 68 * 1024, sample
        if (stable and sample['bindings'] == tasks and sample['pool_bytes'] == 0
                and not any(sample[k] for k in empty)
                and sample['pending_requests'] == sample['awaiting_replies'] == waiting):
            valid[name] = sample['private_bytes']
    return valid, last


def check(cpus, limit):
    idle()
    before = counters(totals)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    stages = phases(limit, True)
    log = out / f'pressure-{cpus}-{limit}.log'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'rx').mkdir()
        (root / 'obs').mkdir()
        events = root / 'obs/events'
        events.touch()
        shutil.copy(out / 'pressure', root / 'rx')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/rx:/rx:rx', '--syscall-netns=worknet',
               '--syscall-mount', f'{root}/obs:/obs:rw',
               '--no-net', '--timeout', '105s', '--exec', script.format(limit=limit, cpus=cpus)]
        env = task_env(limit)
        with log.open('wb') as stdout, (root / 'err').open('wb') as stderr:
            with subprocess.Popen(cmd, stdout=stdout, stderr=stderr, env=env) as proc:
                try:
                    valid, last = observe(proc, events, stages, cpus)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
        lines = log.read_text().splitlines()
        error = (root / 'err').read_bytes()
        with log.open('ab') as stream:
            stream.write(error)
    idle()
    wanted = expected(stages) + ['tasks 0', 'slots 0', 'buffers 0', 'pending 0', 'runtime_objects 0', '0']
    if proc.returncode or lines[:len(wanted)] != wanted:
        raise AssertionError((proc.returncode, lines, error[-2000:]))
    assert valid.keys() == stages.keys(), ('missing idle samples', stages.keys() - valid.keys(), last)
    # The original writers have already handed their input to the Guest.
    assert not any(valid[k] for k in ('baseline', 'full', 'reused', 'full-pipes')), valid
    assert valid['empty'] == 2 * valid['mixed'] == stages['empty'][1] * 68 * 1024, valid
    transport = {key: int(value) for key, value in (line.split() for line in lines[len(wanted):])}
    for key in ('tasks', 'active_windows', 'queued', 'in_call', 'sleeping', 'waiters',
                'buffer_bytes', 'private_bytes'):
        assert not transport[key], transport
    for cpu in range(cpus):
        assert not transport[f'cpu{cpu}_active'], transport
    assert transport['transfers'] and transport['transfer_bytes'], transport
    assert 0 < transport['cached_bytes'] <= cpus * 68 * 1024, transport
    end = counters(live)
    assert not any(end.values()), end
    after = counters(totals)
    delta = {key: after[key] - before[key] for key in totals}
    # The mixed phase forks one additional child for a multi-round exec.
    assert delta['thread_creates'] == limit + sum(n for _, n in stages.values()) + 1, delta
    assert delta['reexecs'] == 1, delta
    assert delta['thread_failures'] == 1, delta
    # fork copies the pipe ends and socket pair without new installs.
    # The child closes them explicitly or through CLOEXEC.
    inherited = 2 * stages['mixed'][1] + 2
    assert delta['guest_installs'] == delta['guest_closes'] - inherited > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    assert delta['transfers'] and delta['transfer_bytes'] and delta['prepared_calls'], delta
    for key in ('transfers', 'transfer_bytes'):
        assert delta[key] == transport[key], (delta, transport)
    peaks = counters(('peak_private_bytes', 'longest_transfer_ns'))
    print('PASS', kernel, 'limit', limit, 'Host private bytes during waits', valid,
          'Host totals', delta, 'module peaks', peaks, 'Guest', transport)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'pressure')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128), default=128)
    args = parser.parse_args()
    direct(args.direct or out / 'pressure', args.task_limit)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, args.task_limit)
