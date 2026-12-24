# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check session configuration and rollback after Guest thread reservation."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
params = Path('/sys/module/unkernel/parameters')


def task_env(limit, queue=2):
    return dict(os.environ, UK_NATIVE_TASK_LIMIT=str(limit), UK_NATIVE_QUEUE_LIMIT=str(queue))


def counters(names):
    return {key: int((params / key).read_text()) for key in names}


def idle():
    for _ in range(200):
        data = counters(('sessions', 'bindings', 'streams', 'pending_requests', 'active_maps'))
        if not any(data.values()):
            return
        time.sleep(.01)
    raise AssertionError(data)


def configuration():
    idle()
    with tempfile.TemporaryDirectory() as folder:
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / 'vmlinux.elf', '--initrd', out.parent / 'base.cpio',
               '--cpus', '1', '--distro', 'none', '--user', 'root', '--no-net',
               '--timeout', '15s', '--syscall-mount', f'{folder}:/work:rx',
               '--exec', 'head -n 2 /proc/kw_native_transport']
        for tasks, queue, expected in [(None, None, 4096), ('1', '1', 1), ('262144', '2', 262144),
                                      ('0', '1', 0), ('262145', '1', 0), ('32', '0', 0),
                                      ('32', '33', 0), ('-1', '2', 0), ('3x', '1', 0)]:
            env = os.environ.copy()
            for key, value in [('UK_NATIVE_TASK_LIMIT', tasks), ('UK_NATIVE_QUEUE_LIMIT', queue)]:
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            res = subprocess.run(cmd, capture_output=True, timeout=25, env=env, text=True)
            if expected:
                assert not res.returncode and res.stdout == f'task_limit {expected}\nwindows 1\n', res
            else:
                assert res.returncode and not res.stdout and '(-22)' in res.stderr, res
            idle()
    print('PASS native task and queue configuration')


def check(cpus):
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    # The privileged runtime is exempt from RLIMIT_NPROC. The unprivileged
    # launcher can exec but the kernel must reject a second thread.
    script = r"""
        set -e
        status=0
        /work/threads rollback > /tmp/out || status=$?
        test "$status" = 49
        test "$(cat /tmp/out)" = rollback
        for i in 1 2 3 4 5; do
            stats=$(cat /proc/kw_native_stats)
            if ! echo "$stats" | grep -q '[1-9]'; then break; fi
            sleep 0.1
        done
        echo "$stats"
    """
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'threads', folder)
        cmd = ['prlimit', '--nproc=1:1', '--', out / 'unkernel',
               '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--timeout', '30s', '--no-net', '--syscall-mount', f'{folder}:/work:rx',
               '--exec', script]
        res = subprocess.run(cmd, capture_output=True, timeout=45, env=task_env(16))
    idle()
    after = counters(names)
    changes = {key: after[key] - before[key] for key in names}
    assert res.returncode == 0 and res.stdout.splitlines() == [
        b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0'
    ], (res.returncode, res.stdout, res.stderr, changes)
    assert changes == dict(thread_creates=0, thread_reports=24, thread_failures=24), changes
    print('PASS', kernel, 'Host rollback, all resources released', changes)


if __name__ == '__main__':
    configuration()
    for count in (1, 2):
        check(count)
