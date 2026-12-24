# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check Native process creation, waiting, resource sharing and slot recovery."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
mkdir /tmp/family
cd /tmp/family
/rx/process guest {limit}
test "$(cat nested)" = ABC
test "$(cat data)" = abc
test ! -e pages
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats && test "$(cat /proc/kw_native_maps)" = 0; then
        break
    fi
    sleep 0.1
done
cat /proc/kw_native_stats
cat /proc/kw_native_maps
"""


def direct(app, limit):
    with tempfile.TemporaryDirectory() as folder:
        result = subprocess.run([app.resolve(), 'direct', str(limit)], cwd=folder,
                                capture_output=True, timeout=20)
        if result.returncode or result.stdout != b'PASS-PROCESS\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        root = Path(folder)
        assert (root / 'nested').read_bytes() == b'ABC'
        assert (root / 'data').read_bytes() == b'abc' and not (root / 'pages').exists()
    print('PASS', os.uname().machine, 'direct Linux processes and inheritance', limit)


def check(cpus, limit):
    from limits import counters, idle, task_env
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures',
             'runtime_opens', 'runtime_closes', 'guest_maps', 'guest_drops', 'guest_faults')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'process', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx',
               '--timeout', '60s', '--no-net', '--exec', script.format(limit=limit)]
        env = task_env(limit)
        result = subprocess.run(cmd, capture_output=True, timeout=75, env=env)
        (out / f'process-{cpus}-{limit}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-PROCESS', b'tasks 0', b'slots 0', b'buffers 0',
                b'pending 0', b'runtime_objects 0', b'0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    # limit - 1 blocked children and one recovery, two wait cases, two private
    # clone variants, vfork, one mapping and two nested forks. x64 adds two raw calls.
    children = limit + (10 if os.uname().machine == 'x86_64' else 8)
    assert delta['thread_creates'] == delta['thread_reports'] == children, delta
    assert delta['thread_failures'] == 6, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 10, delta
    assert delta['guest_maps'] == delta['guest_drops'] > 0 and delta['guest_faults'] >= 3, delta
    print('PASS', kernel, 'Native processes and inheritance', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'process')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128))
    args = parser.parse_args()
    for limit in ([args.task_limit] if args.task_limit else (16, 128)):
        direct(args.direct or out / 'process', limit)
        if not args.direct:
            for count in ([args.cpus] if args.cpus else (1, 2)):
                check(count, limit)
