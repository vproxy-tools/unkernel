# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check interruption, concurrent dup3 during fork and exec, and failed Host creation."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out, task_env


def reference():
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run([out / 'process-races'], cwd=work, capture_output=True, timeout=20)
        assert not result.returncode and result.stdout == b'PASS-PROCESS-RACES\n', result
        print('PASS direct Linux fork and exec snapshots and wait4')


def check(cpus, rollback):
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures', 'runtime_opens', 'runtime_closes',
             'reexecs', 'reexec_failures')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    mode = 'rollback' if rollback else ''
    trees = '' if rollback else '/work/process-races writer | /work/process-races reader'
    script = f"""
        set -ex
        cd /tmp
        {trees}
        /work/process-races {mode}
        for i in 1 2 3 4 5 6 7 8 9 10; do
            if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
            sleep 0.1
        done
        cat /proc/kw_native_stats
    """
    with tempfile.TemporaryDirectory() as work:
        shutil.copy(out / 'process-races', work)
        cmd = ['prlimit', '--nproc=1:1', '--'] if rollback else []
        cmd += [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
                '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
                '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
                '--timeout', '40s', '--no-net', '--syscall-mount', f'{work}:/work:rx',
                '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=55, env=task_env(16))
        (out / f'process-{mode or "races"}-{cpus}.log').write_bytes(result.stdout + result.stderr)
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    expected = [] if rollback else [b'PASS-TREES']
    assert not result.returncode and result.stdout.splitlines() == expected + [
        b'PASS-PROCESS-RACES', b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0'
    ], (result.returncode, result.stdout, result.stderr[-1500:], delta)
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 25, delta
    if rollback:
        assert delta['thread_reports'] == delta['thread_failures'] == 24, delta
        assert not delta['thread_creates'], delta
    else:
        assert delta['thread_reports'] >= delta['thread_creates'] == 28, delta
        assert not delta['reexecs'], delta
    print('PASS', kernel, 'process', mode or 'races', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    reference()
    if not args.direct:
        for cpu in ([args.cpus] if args.cpus else (1, 2)):
            for failed in (True, False):
                check(cpu, failed)
