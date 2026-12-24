# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise all task bindings and measure fixed-work, parallel file and UDP I/O."""
import argparse
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

from limits import idle, counters, out, task_env


def check(cpus, limit, queue, app):
    counts = [1, 4, 16] if limit == 16 else [1, 4, 16, 64, 128]
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        shutil.copy(app, root / 'parallel')
        if cpus:
            kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
            cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
                   '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
                   '--cpus', str(cpus), '--user', 'root', '--distro', 'none',
                   '--syscall-mount', f'{root}:/work:x', '--syscall-netns=worknet',
                   '--no-net', '--timeout', '90s', '--exec', f'cd /work && ./parallel guest {limit}']
        else:
            cmd = [root / 'parallel', 'direct', str(limit)]
        if cpus:
            idle()
            names = ('guest_installs', 'guest_closes', 'thread_creates', 'thread_failures')
            before = counters(names)
        env = task_env(limit, queue)
        proc = subprocess.run(cmd, cwd=root, capture_output=True, timeout=105, env=env)
        if cpus:
            (out / f'parallel-{cpus}.log').write_bytes(proc.stdout + proc.stderr)
        if proc.returncode:
            raise AssertionError((proc.returncode, proc.stdout, proc.stderr[-900:]))
        if cpus:
            idle()
            after = counters(before)
            delta = {k: after[k] - before[k] for k in before}
            # One UDP socket per worker, plus the namespace and file.
            assert delta['guest_installs'] == delta['guest_closes'] == 2 + sum(counts), delta
            assert delta['thread_creates'] == 1 + sum(n - 1 for n in counts), delta
            assert delta['thread_failures'] == 1, delta
        with (root / 'parallel.data').open('rb') as f:
            for i in range(1024):
                assert f.read(16384) == i.to_bytes(4, 'little') + bytes([i % limit + 1]) * 16380, i
            assert f.read(1) == b''
        rows = [tuple(map(int, line.split())) for line in proc.stdout.splitlines()]
        assert [row[0] for row in rows] == counts
        for threads, write, read, udp in rows:
            print(f'PASS {os.uname().machine} cpus={cpus} threads={threads}, '
                  f'pwrite {16e9/write:.1f}, pread {16e9/read:.1f}, UDP {1e9/udp:.2f} MiB/s',
                  flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'parallel')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128), default=16)
    parser.add_argument('--queue-limit', type=int, default=2)
    args = parser.parse_args()
    if not 1 <= args.queue_limit <= args.task_limit:
        parser.error('--queue-limit must be between 1 and --task-limit')
    check(0, args.task_limit, args.queue_limit, args.direct or out / 'parallel')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, args.task_limit, args.queue_limit, out / 'parallel')
