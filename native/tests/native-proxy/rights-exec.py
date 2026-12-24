# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify SCM_RIGHTS MSG_CTRUNC on EMU->Native receive and EOPNOTSUPP on Native->EMU send."""
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out


def check(cpus):
    idle()
    before = counters(('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes'))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        root.chmod(0o755)
        for name in ('rights-parent', 'rights-child', 'helper'):
            shutil.copy(out / name, root)
        (root / 'payload').write_bytes(b'01234')
        kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}:/rx:rx', '--syscall-mount', f'{root}:/data:r',
               '--timeout', '35s', '--no-net', '--exec',
               '/data/helper unpriv /data/rights-parent']
        result = subprocess.run(cmd, capture_output=True, timeout=45)
        (out / f'rights-exec-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout != b'PASS-RIGHTS-EXEC\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(before)
    delta = {k: after[k] - before[k] for k in before}
    assert delta['guest_installs'] == delta['guest_closes'] >= 2, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 1, delta
    print('PASS', cpus, 'vCPUs, EMU/Native SCM_RIGHTS MSG_CTRUNC and EOPNOTSUPP', delta)


if __name__ == '__main__':
    for count in (1, 2):
        check(count)
