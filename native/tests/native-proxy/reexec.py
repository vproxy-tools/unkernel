# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise Native image replacement, argument staging and rollback on UP and SMP."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
modes = ('exec', 'dir', 'empty', 'chain', 'script', 'rollback', 'vfork', 'spawn')
expected = b''.join(f'PASS-{mode}\n'.encode() for mode in modes)
script = "modes='" + ' '.join(modes) + "'\n" + r"""
set -ex
for mode in $modes; do
    mkdir "$mode"
    (
        cd "$mode"
        printf I >input
        if ! "$root/reexec" "$kind" "$root" "$mode" 2>error; then
            cat error >&2
            exit 91
        fi
        test "$(cat report)" = ran
        test "$(cat error)" = target
        test ! -e unauthorized
    )
    echo "PASS-$mode"
done
"""
cleanup = """
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats && test "$(cat /proc/kw_native_maps)" = 0; then
        break
    fi
    sleep 0.1
done
cat /proc/kw_native_stats
cat /proc/kw_native_maps
"""


def prepare(folder, app, guest):
    root = Path(folder) / 'bin'
    root.mkdir()
    shutil.copy(app, root / 'reexec')
    shutil.copy(app.parent / 'reexec-target', root / 'target')
    shutil.copy(app.parent / 'reexec-step', root / 'step')
    if guest:
        shutil.copy(app.parent / 'reexec-denied', root / 'denied')
    (root / 'links').mkdir()
    (root / 'links/next').symlink_to('../target')
    (root / 'start').symlink_to('links/next')
    (root / 'broken').write_bytes(b'\x7fELF')
    (root / 'broken').chmod(0o755)
    interpreter = '/rx/start' if guest else root / 'start'
    (root / 'script').write_text(f'#!{interpreter} script option\n')
    (root / 'script').chmod(0o755)
    return root


def direct(app, limit):
    with tempfile.TemporaryDirectory() as folder:
        root = prepare(folder, app, False)
        setup = 'kind=direct; root=$1\n'
        result = subprocess.run(['sh', '-c', setup + script, 'sh', root], cwd=folder,
                                env=dict(os.environ, UK_NATIVE_TASK_LIMIT=str(limit)),
                                capture_output=True, timeout=20)
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    print('PASS', os.uname().machine, 'direct Linux', *modes)


def check(cpus, limit):
    from limits import counters, idle, task_env
    idle()
    names = ('runtime_opens', 'runtime_closes', 'thread_creates', 'thread_reports',
             'reexecs', 'reexec_failures')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = prepare(folder, out / 'reexec', True)
        setup = 'set -e; mkdir /tmp/reexec; cd /tmp/reexec; kind=guest; root=/rx\n'
        setup += f'export UK_NATIVE_TASK_LIMIT={limit}\n'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}:/rx:rx',
               '--timeout', '60s', '--no-net', '--exec', setup + script + cleanup]
        env = task_env(limit)
        result = subprocess.run(cmd, capture_output=True, timeout=75, env=env)
        (out / f'reexec-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n0\n'
        if result.returncode or result.stdout != expected + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    # Holders occupy every other slot during the two replacements,
    # plus the empty-argv, vfork and posix_spawn children.
    assert delta['thread_creates'] == limit + len(modes) + 1, delta
    # Some glibc versions first attempt clone3 with CLONE_CLEAR_SIGHAND
    # before retrying posix_spawn with legacy clone.
    assert delta['thread_reports'] in (limit + len(modes) + 1, limit + len(modes) + 2), delta
    assert delta['reexecs'] == 2 * len(modes) + 1, delta
    # Four invalid addresses, E2BIG, five path/flag errors, denied loader
    # and an unsupported transition to the emulated shell.
    assert delta['reexec_failures'] == 12, delta
    print('PASS', kernel, *modes, delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'reexec')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128), default=16)
    args = parser.parse_args()
    direct(args.direct or out / 'reexec', args.task_limit)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, args.task_limit)
