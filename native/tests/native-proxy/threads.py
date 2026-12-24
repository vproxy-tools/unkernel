# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check the mounted thread probe on UP and SMP, or run --direct [ELF] on Linux."""
import argparse
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import tempfile
import time

from limits import counters, idle, task_env

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'

# Keep stdin open but empty until another thread has written its marker.
# Use the same checks on unmodified Linux, including the leader-first status.
script = r"""
set -ex
mkfifo input
exec 3<>input
run() {
    status=0
    "$app" "$1" $direct <&3 3>&- >output 2>error || status=$?
    cat error >&2
    test "$status" = "$2"
    test "$(cat output)" = "$3"
}
run basic 42 joined
test "$(cat error)" = shared
run quick 43 retried
run leader 47 last
run group 45 waiting
run signal 139 waiting

: >output
"$app" io $direct <&3 3>&- >output 2>error &
job=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    if grep -qx waiting output; then break; fi
    sleep 0.1
done
grep -qx waiting output
printf 'payload!' >&3
status=0
wait "$job" || status=$?
test "$status" = 44
test "$(cat output)" = "waiting
payload!"
test ! -s error
exec 3>&-

# Reuse more than a single session's worth of task slots. A later launch
# must still get fresh descriptors after earlier children closed stderr.
for round in 1 2 3 4 5 6; do
    jobs=
    for i in 1 2 3; do
        "$app" basic $direct >o$i 2>e$i &
        jobs="$jobs $!"
    done
    for job in $jobs; do
        status=0
        wait "$job" || status=$?
        test "$status" = 42
    done
    for i in 1 2 3; do
        test "$(cat o$i)" = joined
        test "$(cat e$i)" = shared
    done
done
if test -z "$direct"; then
    clean() {
        cat /proc/kw_native_stats >stats
        for key in tasks slots buffers pending runtime_objects; do
            grep -qx "$key 0" stats || return 1
        done
    }
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if clean; then break; fi
        sleep 0.1
    done
    clean || { cat stats; exit 91; }
    cat stats
fi
echo PASS-THREADS
"""


def run(cmd, cwd=None, log=None):
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=60, env=task_env(16))
    if log:
        log.write_bytes(result.stdout + result.stderr)
    if result.returncode or b'PASS-THREADS' not in result.stdout:
        raise AssertionError((result.returncode, result.stdout[-400:], result.stderr[-1500:]))


def direct(app):
    app = app.resolve()
    with tempfile.TemporaryDirectory() as folder:
        run(['sh', '-c', 'app=$1; direct=direct\n' + script, 'sh', app], cwd=folder)
    # No arguments selects the explicit launcher's two blocked reads.
    with subprocess.Popen([app], stdin=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and proc.poll() is None:
                tasks = list(Path(f'/proc/{proc.pid}/task').glob('*/status'))
                if len(tasks) == 2 and all('State:\tS ' in task.read_text() for task in tasks):
                    break
                time.sleep(0.01)
            else:
                raise AssertionError('both readers did not block')
        finally:
            proc.kill()
        assert proc.wait(timeout=5) == -signal.SIGKILL
    print('PASS', os.uname().machine, 'direct Linux threads')


def check(cpus):
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures')
    before = counters(names)
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'threads', folder)
        kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--timeout', '45s', '--no-net',
               '--exec', 'cd /tmp; app=/rx/threads; direct=\n' + script]
        run(cmd, log=out / f'threads-{cpus}.log')
        idle()
        after = counters(names)
        changes = {name: after[name] - before[name] for name in names}
        # 2 basic + 24 quick + 1 leader + 6 I/O/group/signal + 18 * 2 basic.
        # Each quick iteration also attempts an invalid clone3 stack first.
        assert changes == dict(thread_creates=69, thread_reports=69, thread_failures=24), changes
        print('PASS', kernel, 'native threads', changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'threads')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if args.direct:
        direct(args.direct)
    else:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
