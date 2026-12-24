# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise TCP and UDP message syscalls across Linux and both Guest namespaces."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
ip link set lo up
/rx/messages guest
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def direct(app):
    result = subprocess.run([app.resolve(), 'direct'], capture_output=True, timeout=15)
    if result.returncode or result.stdout != b'PASS-MESSAGES-LOCAL\n':
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    print('PASS', os.uname().machine, 'direct Linux sendmsg/recvmsg and batches')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes',
             'thread_creates', 'thread_reports', 'thread_failures', 'cancellations')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'messages', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--syscall-netns=worknet',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'messages-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-MESSAGES-LOCAL', b'PASS-MESSAGES-WORKNET', b'tasks 0', b'slots 0',
                b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] == delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    # Interrupt one recvmsg and one recvmmsg call in each namespace.
    assert delta['thread_creates'] == delta['thread_reports'] == delta['cancellations'] == 4, delta
    assert not delta['thread_failures'], delta
    print('PASS', kernel, 'sendmsg/recvmsg and batches', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'messages')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'messages')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
