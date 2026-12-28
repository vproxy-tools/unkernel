#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run with cached Alpine and the native module loaded."""
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from undocker import CLI, IMAGE, alive, run, wait_for


def cli(*args, code=0):
    p = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=20)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p


def check(cpus):
    opts = ['--cpus', str(cpus)]
    name = f'ud-control-{os.getpid()}-{cpus}'
    cache = Path(os.environ.get('XDG_CACHE_HOME') or Path.home() / '.cache')
    logs = cache / 'unkernel/undocker/logs'
    pids = []

    def start(*cmd, flags=(), named=True):
        target = ['--name', name] if named else []
        pid = run(*opts, '-d', *target, *flags, IMAGE, *cmd).stdout.strip()
        pids.append(pid)
        return pid

    for arg in ['--net=bridge', '--network=bridge', '--tmpfs-exec=native']:
        run(*opts, arg, IMAGE, 'true', code=125)
    p = run(*opts, '-i', IMAGE, 'cat', stdin='pipes\n')
    assert p.stdout == 'pipes\n'
    p = run(*opts, '-it', '--net=nat', IMAGE, 'sh', '-ec',
            'test -t 0 && test -t 1 && test -t 2; read msg; echo TTY-$msg; exit 17',
            stdin='hello\n', code=17)
    assert 'TTY-hello' in p.stdout, p

    try:
        pid = start('sh', flags=['-dit'])
        wait_for(lambda: '# ' in cli('logs', name).stdout)
        assert cli('exec', name, 'echo', 'ok').stdout == 'ok\n'
        assert pid in cli('ps', '-q').stdout.splitlines()
        rows = [s.split() for s in cli('ps').stdout.splitlines() if name in s]
        assert len(rows) == 1 and rows[0][:3] == [pid, name, IMAGE] and rows[0][-1] == 'nat', rows
        cli('stop', '--signal', 'SIGKILL', '-t', '30', name)
        assert not alive(int(pid)) and pid not in cli('ps', '-q').stdout.splitlines()
        assert '# ' in cli('logs', pid).stdout

        old = pid
        pid = start('sh', '-c', 'trap "echo received" USR1; trap "echo graceful; exit 0" TERM; '
                    'echo one; echo two >&2; echo ready; while :; do sleep .05; done')
        out, err = logs / name / 'stdout.log', logs / name / 'stderr.log'
        wait_for(lambda: 'ready' in out.read_text() and 'two' in err.read_text())
        assert out.stat().st_mode & 0o777 == 0o600 and out.parent.stat().st_mode & 0o777 == 0o700
        assert cli('logs', name).stdout == 'one\nready\n'
        assert cli('logs', name).stderr == 'two\n'
        assert cli('logs', '--tail=0', pid).stdout == ''
        assert '# ' in cli('logs', old).stdout
        cli('stop', '--signal=bogus', name, code=125)
        cli('kill', '-s', '0', pid, code=125)
        cli('kill', '-s', 'USR1', name)
        wait_for(lambda: 'received' in out.read_text())
        assert cli('logs', '--tail', '1', name).stdout == 'received\n'
        follower = subprocess.Popen([CLI, 'logs', '--tail', '1', '-f', name],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            cli('stop', '--timeout=5', pid)
            text, errors = follower.communicate(timeout=5)
            assert follower.returncode == 0 and text.endswith('graceful\n') and not errors, (text, errors)
        finally:
            if follower.poll() is None:
                follower.kill()
                follower.wait()
        assert not alive(int(pid))
        assert cli('logs', '--tail=1', name).stdout == 'graceful\n'
        cli('stop', name, code=125)

        with tempfile.TemporaryDirectory() as d:
            custom = Path(d, 'out')
            custom.write_text('old\n')
            pid = start('sh', '-c', 'trap "echo bye; exit" USR2; echo discard >&2; echo waiting; '
                        'while :; do sleep .05; done', flags=['--stdout', custom, '--stderr', '/dev/null'])
            wait_for(lambda: 'waiting' in custom.read_text())
            cli('stop', '-s', str(int(signal.SIGUSR2)), name)
            p = cli('logs', pid)
            assert p.stdout == 'waiting\nbye\n' and not p.stderr, p
            assert custom.read_text() == 'old\nwaiting\nbye\n'

        pid = start('sh', '-c', 'trap "" TERM; echo ignore; exec sleep 60')
        wait_for(lambda: 'ignore' in out.read_text())
        before = time.monotonic()
        cli('stop', '-t', '1', name)
        assert 0.9 <= time.monotonic() - before < 8 and not alive(int(pid))
        pid = start('cat', flags=['-di'])
        other = start('sleep', '60', named=False)
        assert alive(int(pid))
        cli('kill', name, other)
        assert not alive(int(pid)) and not alive(int(other))
        print(f'PASS undocker control {cpus=} NAT, PTY, ps, logs, signal delivery and forced shutdown')
    finally:
        for pid in pids:
            if alive(int(pid)):
                os.kill(int(pid), signal.SIGTERM)
                wait_for(lambda: not alive(int(pid)))


if __name__ == '__main__':
    for n in (1, 2):
        check(n)
