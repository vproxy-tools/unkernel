# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Fill all slots with vfork waiters in two VMs. Destroy one while the other waits."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from limits import counters, idle, out, task_env

script = """
set -ex
cd /tmp
mkfifo input
exec 3<>input
/rx/waiter-lifetime TASK_LIMIT <&3 3>&- &
child=$!
while ! test -e /sync/resume; do
    kill -0 "$child" || { wait "$child"; exit 90; }
    sleep 0.05
done
printf G >&3
wait "$child"
exec 3>&-
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def launch(root, cpus, log, limit):
    root.mkdir()
    (root / 'bin').mkdir()
    (root / 'sync').mkdir()
    shutil.copy(out / 'waiter-lifetime', root / 'bin')
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    cmd = ['prlimit', '--nofile=96:96', '--', out / 'unkernel',
           '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
           '--syscall-mount', f'{root}/bin:/rx:rx', '--syscall-mount', f'{root}/sync:/sync:rw',
           '--timeout', '120s', '--no-net', '--exec', script.replace('TASK_LIMIT', str(limit))]
    env = task_env(limit)
    with log.open('wb') as stream:
        return subprocess.Popen(cmd, stdout=stream, stderr=subprocess.STDOUT, env=env)


def teardown(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def check(cpus, limit):
    idle()
    names = ('sessions', 'bindings', 'emu_waits', 'thread_creates', 'reexec_failures')
    before = counters(names)
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        root = Path(folder)
        logs = [out / f'waiter-lifetime-{cpus}-{i}.log' for i in 'ab']
        a = launch(root / 'a', cpus, logs[0], limit)
        stack.callback(teardown, a)
        b = launch(root / 'b', cpus, logs[1], limit)
        stack.callback(teardown, b)
        deadline = time.monotonic() + 90
        for proc, name, log in zip((a, b), 'ab', logs):
            while not (root / name / 'sync/ready').exists():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError((proc.returncode, log.read_bytes()[-1400:]))
                time.sleep(.02)
        both = counters(names)
        assert both['sessions'] == 2 and both['bindings'] == 2 * limit, both
        b.kill()
        assert b.wait(timeout=15) == -9
        deadline = time.monotonic() + 5
        while counters(('sessions', 'bindings')) != dict(sessions=1, bindings=limit):
            assert time.monotonic() < deadline, counters(names)
            time.sleep(.02)
        (root / 'a/sync/resume').touch()
        result = a.wait(timeout=25)
        log = logs[0].read_bytes()
        assert not result and b'WAITERS-REAPED' in log.splitlines(), (result, log[-1400:])
        assert b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n' in log, log[-1400:]
    idle()
    after = counters(names)
    delta = {name: after[name] - before[name] for name in names}
    assert delta == dict(sessions=0, bindings=0, emu_waits=2 * limit, thread_creates=2 * limit,
                         reexec_failures=2), delta
    print('PASS', cpus, 'vCPUs, simultaneous vfork waiters and runtime death', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    parser.add_argument('--task-limit', type=int, choices=(16, 128), default=16)
    args = parser.parse_args()
    for count in ([args.cpus] if args.cpus else (1, 2)):
        check(count, args.task_limit)
