# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check signals to isolated process groups containing EMU and Native receivers."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
/plain/sender /rx/receiver forwarded
/rx/controller native /rx/receiver /plain/sender
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def direct(binaries):
    sender = 'emu-groups-controller'
    # The sender creates another independent session before starting any
    # receiver. Neither its caller nor any preexisting process is targeted.
    result = subprocess.run([binaries / sender, binaries / 'emu-groups-native'],
                            capture_output=True, timeout=25, start_new_session=True)
    permission = b'PASS-PERMISSIONS\n' if not os.geteuid() else b''
    if result.returncode or result.stdout != permission + b'PASS-GROUPS\n':
        raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    result = subprocess.run([binaries / sender, 'native', binaries / 'emu-groups-native',
                             binaries / sender], capture_output=True, timeout=25,
                            start_new_session=True)
    assert not result.returncode and result.stdout == b'PASS-NATIVE-GROUPS\n', result
    print('PASS', os.uname().machine, 'direct Linux process group signals',
          'including permissions' if permission else '(unprivileged)')


def check(cpus):
    from limits import counters, idle
    idle()
    before = counters(('guest_signals', 'thread_creates', 'thread_reports', 'thread_failures', 'reexecs', 'emu_waits'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'rx').mkdir()
        (root / 'plain').mkdir()
        shutil.copy(out / 'emu-groups', root / 'plain/sender')
        shutil.copy(out / 'emu-groups-native', root / 'rx/receiver')
        shutil.copy(out / 'emu-groups-controller', root / 'rx/controller')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/rx:/rx:rx', '--syscall-mount', f'{root}/plain:/plain:r',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'emu-groups-{cpus}.log').write_bytes(result.stdout + result.stderr)
        expected = b'PASS-PERMISSIONS\nPASS-GROUPS\nPASS-NATIVE-GROUPS\ntasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(before)
    delta = {key: after[key] - before[key] for key in before}
    # Four USR signals to Native receivers, two to the returning child, and SIGTERM. The
    # unprivileged sender can only reach the matching EMU group member.
    assert delta == dict(guest_signals=7, thread_creates=8, thread_reports=8, reexecs=2, emu_waits=3,
                         thread_failures=0), delta
    print('PASS', kernel, 'mixed EMU and Native process groups', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
