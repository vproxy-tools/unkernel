# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""One process or VM per workload. Verify payloads before reporting timings."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out


def run(root, cpus, kind, size):
    app = root / 'io-bench'
    if cpus:
        kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}:/work:x', '--timeout', '90s', '--no-net',
               '--syscall-netns=worknet', '--exec', f'cd /work && ./io-bench mounted bench-{kind}']
    else:
        cmd = [app, 'direct', f'bench-{kind}']
    idle()
    before = counters(('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes'))
    proc = subprocess.run(cmd, cwd=root, timeout=105, capture_output=True)
    (out / f'io-bench-{kind}-{cpus}.log').write_bytes(proc.stdout + proc.stderr)
    if proc.returncode or not proc.stdout.startswith(b'PERF '):
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr[-900:]))
    idle()
    after = counters(before)
    delta = {k: after[k] - before[k] for k in before}
    for prefix in ('guest_installs', 'runtime_opens'):
        closes = prefix.split('_')[0] + '_closes'
        assert delta[prefix] == delta[closes] and bool(delta[prefix]) == bool(cpus), delta
    fields = dict(x.split('=') for x in proc.stdout.decode().split()[1:])
    samples, nbytes, ns, p50, p95 = (int(fields[x]) for x in ('samples', 'bytes', 'ns', 'p50', 'p95'))
    assert nbytes == size and samples == (1024 if size == 65536 else 4096)
    assert 0 < p50 <= p95 <= ns
    print(f'PASS {os.uname().machine} cpus={cpus} {kind} {size} B, '
          f'{samples * size * 1e9 / 2**20 / ns:.2f} MiB/s, '
          f'p50 {p50 / 1000:.2f} us, p95 {p95 / 1000:.2f} us', flush=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        shutil.copy(out / 'io-bench', root)
        for cpus in (0, 1, 2):
            (root / 'perf.bin').write_bytes(b'\x5a' * (16 << 20))
            for kind, size in [('udp', 1024), ('tcp', 4096), ('read', 65536), ('write', 65536)]:
                run(root, cpus, kind, size)
            assert (root / 'perf.bin').read_bytes() == b'\x6b' * (16 << 20)
