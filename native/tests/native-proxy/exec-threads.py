# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise native group exec, cross-mode rejection and post-join handoffs."""
import argparse
import itertools
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out, task_env

cases = (list(itertools.product(('native',), ('initial', 'child'),
                                ('leader', 'worker', 'nonleader', 'joined'))) +
         list(itertools.product(('emu',), ('initial', 'child'), ('nonleader', 'joined'))))


def output(target, mode):
    if target == 'emu' and mode == 'nonleader':
        return b'NONLEADER-REJECTED\n'
    return f'{target.upper()}-THREAD\n'.encode()


def prepare(folder):
    root = Path(folder)
    for name in ('start', 'busy'):
        shutil.copy(out / 'exec-threads', root / name)
    script = root / 'handoff'
    script.write_text('#!/bin/sh\nexit 99\n')
    script.chmod(0o755)
    return root


def direct():
    with tempfile.TemporaryDirectory() as folder:
        root = prepare(folder)
        (root / 'data').write_text('payload\n')
        with (root / 'busy').open('r+b'):
            for target, origin, mode in cases:
                cmd = [root / 'start', root / 'busy', mode, target, origin]
                result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=10)
                assert result.returncode == (53 if origin == 'initial' else 0), result
                want = output(target, mode)
                assert result.stdout == want, result
    print('PASS direct Linux exec-threads harness')


def check(cpus, limit):
    idle()
    before = counters(('reexecs', 'reexec_failures', 'emu_waits', 'reexec_emu',
                       'thread_creates', 'runtime_opens', 'runtime_closes'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    script = 'set -ex\nexport UK_GUEST=1\ncd /tmp\necho payload >data\n'
    expected = b''
    for target, origin, mode in cases:
        script += f'status=0\n/rx/start /rx/busy {mode} {target} {origin} || status=$?\n'
        script += f'test "$status" = {53 if origin == "initial" else 0}\n'
        expected += output(target, mode)
    # Run more handoffs than there are slots in a single guest process.
    rounds = limit + 4
    script += f"""
        REMAIN={rounds - 1} /rx/start /rx/busy joined emu child
        for i in 1 2 3 4 5 6 7 8 9 10; do
            if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
            sleep 0.1
        done
        cat /proc/kw_native_stats
    """
    expected += b'EMU-THREAD\n' * rounds
    with tempfile.TemporaryDirectory() as folder:
        root = prepare(folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}:/rx:rx', '--timeout', '90s',
               '--no-net', '--exec', script]
        with (root / 'busy').open('r+b'):
            env = task_env(limit)
            result = subprocess.run(cmd, capture_output=True, timeout=105, env=env)
        (out / f'exec-threads-{cpus}.log').write_bytes(result.stdout + result.stderr)
        expected += b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1500:]))
    idle()
    after = counters(before)
    delta = {name: after[name] - before[name] for name in before}
    assert delta['reexecs'] == 8 and delta['emu_waits'] + delta['reexec_emu'] == 2 + rounds, delta
    assert delta['reexec_failures'] >= 20, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    print('PASS', kernel, 'native group exec, cross-mode rejection and post-join exec', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128), default=16)
    args = parser.parse_args()
    direct()
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, args.task_limit)
