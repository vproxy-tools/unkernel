# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check ELF routing by caller, filesystem and machine in Hybrid."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out


def check(cpus):
    idle()
    before = counters(('reexecs', 'reexec_emu', 'emu_waits'))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shutil.copy(out / 'stage-exec', root / 'stage')
        disk = root / 'data.ext4'
        subprocess.run(['mkfs.ext4', '-q', '-F', disk, '32M'], check=True)
        kernel = 'vmlinux.elf' if cpus == 1 else 'vmlinux-smp.elf'
        script = r"""
            set -ex
            mkdir /ram /disk /blocked
            mount -t tmpfs none /ram
            mount -t tmpfs -o noexec none /blocked
            mount -t ext4 /dev/wda /disk
            cp /rx/stage /ram/stage
            cp /rx/stage /disk/stage
            cp /rx/stage /blocked/stage
            /rx/stage /blocked/stage deny
            /rx/stage /ram/stage
            /rx/stage /disk/stage
            /rx/stage /p9/stage
            /rx/stage memfd
            echo '#!/ram/stage ok' >/ram/script
            chmod 755 /ram/script
            /rx/stage /ram/script
        """
        # AArch64 is also the emulator ISA. An EMU caller stays emulated,
        # and an export without :x cannot promote a file to Native.
        arm = os.uname().machine == 'aarch64'
        if arm:
            script += '/ram/stage /ram/stage\n/rx/stage /plain/stage\n'
        else:
            script += 'cp /bin/busybox /ram/emu\n/rx/stage emu\n'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--disk', disk, '--syscall-mount', f'{root}:/rx:rx',
               '--syscall-mount', f'{root}:/plain:ro', '--mount', f'{root}:/p9:ro',
               '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        expected = b'STAGED\n' * 7 if arm else b'STAGED\n' * 5 + b'EMU\n'
        assert result.returncode == 0 and result.stdout == expected, result
    idle()
    after = counters(before)
    delta = {key: after[key] - before[key] for key in before}
    assert delta['reexecs'] == 5 and delta['reexec_emu'] + delta['emu_waits'] == 1, delta
    print('PASS', kernel, 'tmpfs, ext4, 9P, memfd, shebang and noexec')


def policy(cpus, backend):
    idle()
    before = counters(('reexecs', 'reexec_emu', 'emu_waits'))
    kernel = 'vmlinux.elf' if cpus == 1 else 'vmlinux-smp.elf'
    cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
           '--no-net', '--syscall-mount', f'{out}:/rx:rx', '--tmpfs-backend', backend]
    for mode in ('auto', 'native', 'emu', 'noexec'):
        cmd += ['--mount', f'type=tmpfs,target=/{mode},exec={mode}']
    script = r"""
        set -ex
        for dir in /auto /native /emu /noexec; do
            cp /rx/stage-exec "$dir/stage"
            chmod 755 "$dir/stage"
            cp /bin/busybox "$dir/busybox"
            chmod 755 "$dir/busybox"
        done
        /rx/stage-exec /auto/stage
        /rx/stage-exec /native/stage
        /rx/stage-exec /noexec/stage deny
        echo '#!/bin/sh' >/noexec/script
        chmod 755 /noexec/script
        /rx/stage-exec /noexec/script deny
        /emu/busybox echo EMULATED
        /auto/busybox echo AUTO
        /native/stage ok
    """
    if os.uname().machine == 'aarch64':
        # Same ISA: the EMU caller stays emulated on the auto mount.
        script += '/auto/stage /auto/stage\n/rx/stage-exec /emu/stage\n'
        expected = b'STAGED\nSTAGED\nEMULATED\nAUTO\nSTAGED\nSTAGED\nSTAGED\n'
    else:
        # Neither a foreign native-only file nor an emu-only x86-64 ELF
        # may silently switch to the other loader.
        script += 'if /native/busybox true 2>/dev/null; then exit 1; fi\n'
        script += 'if /emu/stage ok 2>/dev/null; then exit 2; fi\n/auto/stage ok\n'
        expected = b'STAGED\nSTAGED\nEMULATED\nAUTO\nSTAGED\nSTAGED\n'
    result = subprocess.run([*cmd, '--exec', script], capture_output=True, timeout=60)
    assert result.returncode == 0 and result.stdout == expected, result
    idle()
    after = counters(before)
    delta = {key: after[key] - before[key] for key in before}
    assert delta['reexecs'] == 2, delta
    assert delta['reexec_emu'] + delta['emu_waits'] == int(os.uname().machine == 'aarch64'), delta
    if backend == 'guest':
        # The staged loader must not need an unrelated :x file export.
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--no-net', '--mount', f'{out}:/p9:ro', '--tmpfs-backend=guest',
               '--tmpfs-exec=native', '--exec',
               'set -e; cp /p9/stage-exec /tmp/stage; chmod 755 /tmp/stage; /tmp/stage /tmp/stage']
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        assert result.returncode == 0 and result.stdout == b'STAGED\n', result
        idle()
        assert counters(before)['reexecs'] == after['reexecs'] + 1
    print('PASS', kernel, backend, 'tmpfs auto, native, emu, noexec')


for cores in (1, 2):
    check(cores)
    for backing in ('guest', 'host'):
        policy(cores, backing)
