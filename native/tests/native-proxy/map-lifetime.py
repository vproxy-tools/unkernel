# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Keep two VMs mapped simultaneously, kill one runtime and drain the other."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from limits import counters, idle, out

script = r"""
set -ex
cd /tmp
mount -o remount,bind,noexec /data /data
mkfifo input
exec 3<>input
/rx/map-lifetime "$label" <&3 3>&- >stage &
child=$!
wait_for() {
    while ! test "$(cat stage 2>/dev/null)" = "$1"; do
        kill -0 "$child" || { wait "$child"; exit 90; }
        sleep 0.05
    done
}
wait_for a
test "$(cat /proc/kw_native_maps)" = 129
echo ready >/sync/ready
while ! test -e /sync/resume; do sleep 0.05; done
printf a >&3
wait_for ab
while test "$(cat /proc/kw_native_maps)" != 0; do sleep 0.05; done
printf b >&3
wait "$child"
exec 3>&-
echo PASS-LIFETIME
"""


def launch(root, label, cpus):
    root.mkdir()
    for folder in ('bin', 'data', 'sync'):
        (root / folder).mkdir()
    shutil.copy(out / 'map-lifetime', root / 'bin')
    (root / 'data/pages').write_bytes(b''.join(
        (label.encode() + bytes([i])).ljust(4096, b'\0') for i in range(129)))
    kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
    cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
           '--syscall-mount', f'{root}/bin:/rx:rx',
           '--syscall-mount', f'{root}/data:/data:r',
           '--syscall-mount', f'{root}/sync:/sync:rw',
           '--timeout', '45s', '--no-net', '--exec', f'label={label}\n' + script]
    with (out / f'map-lifetime-{cpus}-{label}.log').open('wb') as log:
        return subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)


def teardown(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def check(cpus):
    idle()
    names = ('guest_maps', 'guest_drops', 'guest_faults', 'active_maps')
    before = counters(names)
    with tempfile.TemporaryDirectory(dir='/tmp') as folder, ExitStack() as stack:
        root = Path(folder)
        procs = {}
        for label in ('a', 'b'):
            proc = launch(root / label, label, cpus)
            stack.callback(teardown, proc)
            procs[label] = proc
        deadline = time.monotonic() + 30
        for label, proc in procs.items():
            while not (root / label / 'sync/ready').exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    log = out / f'map-lifetime-{cpus}-{label}.log'
                    raise AssertionError((proc.returncode, log.read_bytes()[-1200:]))
                time.sleep(.05)
        assert counters(('sessions',))['sessions'] == 2
        procs['b'].kill()
        assert procs['b'].wait(timeout=10) == -9
        (root / 'a/sync/resume').touch()
        result = procs['a'].wait(timeout=30)
        log = (out / f'map-lifetime-{cpus}-a.log').read_bytes()
        if result or b'PASS-LIFETIME' not in log.splitlines():
            raise AssertionError((result, log[-1200:]))
    idle()
    after = counters(names)
    assert not after['active_maps'], after
    assert after['guest_maps'] - before['guest_maps'] >= 258, after
    assert after['guest_drops'] - before['guest_drops'] >= 129, after
    assert after['guest_faults'] - before['guest_faults'] >= 130, after
    print('PASS', cpus, 'vCPUs, simultaneous mmap, runtime death and bulk unmap')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    for count in ([args.cpus] if args.cpus else (1, 2)):
        check(count)
