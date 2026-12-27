# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify lazy Guest file mappings on UP and SMP, or use --direct [ELF] on Linux."""
import argparse
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import tempfile

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'

script = r"""
set -ex
marker() {
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if grep -qx "$1" /tmp/status; then return; fi
        sleep 0.1
    done
    cat /tmp/status
    exit 91
}
released() {
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if test "$(cat /proc/kw_native_maps)" = 0; then return; fi
        sleep 0.1
    done
    cat /proc/kw_native_maps
    exit 92
}
mkfifo /tmp/events
exec 3<>/tmp/events
for kind in local kwfile; do
    if test "$kind" = local; then root=/tmp; else root=/rw; fi
    mkdir "$root/normal" "$root/bus"
    cd "$root/normal"
    : >/tmp/status
    /rx/maps "$kind" <&3 3>&- >/tmp/status &
    job=$!
    marker held
    # Only Guest-local mappings require a proxy token.
    if test "$kind" = local; then test "$(cat /proc/kw_native_maps)" -gt 0
    else test "$(cat /proc/kw_native_maps)" = 0
    fi
    printf A >&3
    marker clear
    released
    printf B >&3
    status=0
    wait "$job" || status=$?
    test "$status" = 64
    test "$(cat source)" = new
    released
    cd "$root/bus"
    status=0
    /rx/maps bus 3>&- >/tmp/status || status=$?
    test "$status" = 135
    test "$(cat /tmp/status)" = edge
    released
done
exec 3>&-
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
echo PASS-MAPS
"""


def verify(folder):
    source = folder / 'normal/source'
    assert source.read_bytes() == b'new'
    expected = bytes((offset * 37 + offset // 4096 * 19 + 11) & 255
                     for offset in range(3 * 4096 - 9, 3 * 4096 + 23))
    assert (folder / 'normal/copy').read_bytes() == expected
    assert not (folder / 'bus/source').exists()


def direct(app):
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        for mode, subdir, status, output in [('local', 'normal', 64, b'held\nclear\n'),
                                              ('bus', 'bus', -signal.SIGBUS, b'edge\n')]:
            (root / subdir).mkdir()
            result = subprocess.run([app.resolve(), mode], input=b'AB', cwd=root / subdir,
                                    capture_output=True, timeout=15)
            if result.returncode != status or result.stdout != output:
                raise AssertionError((mode, result.returncode, result.stdout, result.stderr))
        verify(root)
        print('PASS', os.uname().machine, 'direct Linux file mappings and SIGBUS')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_maps', 'guest_faults', 'guest_drops', 'host_backed_mmaps', 'active_maps')
    before = counters(names)
    assert not before['active_maps'], before
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'bin').mkdir()
        (root / 'rw').mkdir()
        shutil.copy(out / 'maps', root / 'bin')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{root}/rw:/rw:rw',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'maps-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0', b'PASS-MAPS']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
        verify(root / 'rw')
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    # Each backend has four concurrent maps, a mapping left for normal
    # exit, and one left for fatal signal cleanup. Both I/O directions fault.
    assert delta['guest_maps'] == delta['guest_drops'] >= 6, delta
    assert delta['guest_faults'] >= 6, delta
    assert delta['host_backed_mmaps'] >= 7, delta
    assert not after['active_maps'], after
    print('PASS', kernel, 'Guest file mappings', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'maps')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    direct(args.direct or out / 'maps')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
