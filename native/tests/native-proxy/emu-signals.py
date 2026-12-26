# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Send process-directed signals from EMU to a Native child using its Guest PID."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
modes = ('interrupt', 'restart', 'permission', 'blocked', 'ignore', 'term', 'kill', 'leader')
script = """
set -ex
/plain/sender /rx/receiver forwarded
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def expected(cases):
    return b''.join(f'PASS-{case}\n'.encode() for case in cases)


def direct(binaries):
    sender = 'emu-signals-reference' if os.uname().machine == 'x86_64' else 'emu-signals'
    # The permission probe drops the sender's credentials in a separate
    # process. The Guest suite always starts as root and exercises it.
    cases = [case for case in modes if case != 'permission' or not os.geteuid()]
    result = subprocess.run([binaries / sender, binaries / 'emu-signals-native'],
                            capture_output=True, timeout=20)
    if result.returncode or result.stdout != expected(cases):
        raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    print('PASS', os.uname().machine, 'direct Linux signals', *cases)


def check(cpus):
    from limits import counters, idle
    idle()
    before = counters(('guest_signals', 'cancellations', 'thread_creates', 'thread_reports'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'rx').mkdir()
        (root / 'plain').mkdir()
        shutil.copy(out / 'emu-signals', root / 'plain/sender')
        shutil.copy(out / 'emu-signals-native', root / 'rx/receiver')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/rx:/rx:rx', '--syscall-mount', f'{root}/plain:/plain:r',
               '--timeout', '60s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=75)
        (out / f'emu-signals-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != expected(modes) + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(before)
    delta = {name: after[name] - before[name] for name in before}
    # Signal-zero probes and rejected calls do not count. The interrupt,
    # restart and leader cases must all interrupt an in-flight read.
    assert delta['guest_signals'] == 7 and delta['cancellations'] >= 3, delta
    assert delta['thread_creates'] == delta['thread_reports'] == 1, delta
    print('PASS', kernel, 'EMU to Native SI_USER with unified si_pid', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
