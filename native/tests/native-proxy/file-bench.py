# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Measure the mounted application's end-to-end path and cached file I/O."""
from pathlib import Path
import os
import shutil
import statistics
import subprocess
import tempfile

from limits import idle, out

block = bytes((i + i // 256) & 255 for i in range(65536))


def run(cpus, root):
    path = root / f'data-{cpus}'
    name = f'file-bench-{cpus}'
    if cpus:
        kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}:/work:x', '--timeout', '60s', '--no-net',
               '--exec', f'mkdir /tmp/q && cd /tmp/q && /work/bench /work/{path.name}']
    else:
        cmd = [root / 'bench', path]
    idle()
    proc = subprocess.run(cmd, cwd=root, timeout=75, capture_output=True)
    (out / f'{name}.log').write_bytes(proc.stdout + proc.stderr)
    if proc.returncode:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr[-600:]))
    times = [tuple(map(int, line.split())) for line in proc.stdout.splitlines()]
    assert len(times) == 5 and all(len(row) == 3 and min(row) > 0 for row in times), times
    assert path.read_bytes() == block * 128
    idle()
    cwd, write, read = map(statistics.median, zip(*times))
    print(f'PASS {os.uname().machine} {name} median of 5, getcwd {cwd/1e6:.2f} us, '
          f'pwrite {8e9/write:.1f} MiB/s, pread {8e9/read:.1f} MiB/s')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        shutil.copy(out / 'file-bench', root / 'bench')
        for cpus in (0, 1, 2):
            run(cpus, root)
