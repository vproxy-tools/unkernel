#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise the native OCI CLI. Pull alpine:latest once before running offline."""

import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

CLI = Path(__file__).resolve().parents[2] / 'build/undocker'
IMAGE = 'alpine:latest'


def run(*args, code=0, stdin='', timeout=45):
    p = subprocess.run([CLI, 'run', '--pull=never', *args], input=stdin,
                       capture_output=True, text=True, timeout=timeout)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p


def wait_for(ready, seconds=15):
    until = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > until:
            raise AssertionError('timed out waiting for background VM')
        time.sleep(0.05)


def alive(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().split()[2] != 'Z'
    except FileNotFoundError:
        return False


def check(cpus):
    opts = ['--cpus', str(cpus)]
    p = run(*opts, '--network=none', '-e', 'FOO=bar', '-w', '/app',
            '--entrypoint', '/bin/sh', IMAGE, '-c',
            'echo "$$ $FOO $PWD"; read v; echo "$v" >&2; touch /dirty; exit 42',
            code=42, stdin='from stdin\n')
    assert (p.stdout, p.stderr) == ('1 bar /app\n', 'from stdin\n'), p
    p = run(*opts, IMAGE, 'sh', '-ec',
            'echo out >/dev/stdout; echo err >>/dev/stderr; '
            'exec 2>/dev/stderr; echo again >/dev/stderr')
    assert (p.stdout, p.stderr) == ('out\n', 'err\nagain\n'), p
    run(*opts, '--read-only', IMAGE, 'sh', '-ec',
        'test ! -e /dirty; ! touch /new; grep -q 10.0.2.3 /etc/resolv.conf')
    p = run(*opts, '--user', 'nobody:nobody', IMAGE, 'sh', '-ec',
            'id -u; id -g; ! cat /etc/shadow; ! touch /denied; touch /tmp/ok')
    assert p.stdout == '65534\n65534\n', p
    with tempfile.TemporaryDirectory() as private:
        Path(private, 'file').write_text('private')
        run(*opts, '-v', f'{private}:/private:ro', '--user', 'nobody:nobody',
            IMAGE, 'sh', '-ec', 'test -d /private; ! cat /private/file')
    p = run(*opts, '-u', '20000:30000', IMAGE, 'sh', '-ec',
            'id -u; id -g; echo "$USER $HOME"')
    assert p.stdout == '20000\n30000\n20000 /\n', p
    run(*opts, '-u', '100:4294967295', IMAGE, 'id', code=126)
    run(*opts, '--pull=never', 'invalid.local/test:no-such-image', code=125)
    run(*opts, '--network=host', '-p', '3000:80', IMAGE, 'true', code=125)

    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        out, err = Path(tmp, 'out'), Path(tmp, 'err')
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(15)
        p = run(*opts, '--network=host', '-d', '--stdout', out, '--stderr', err,
                IMAGE, 'sh', '-ec',
                f'echo hello | nc 127.0.0.1 {listener.getsockname()[1]}; '
                'echo stderr >&2; exec sleep 60')
        pid = int(p.stdout)
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                assert conn.recv(64) == b'hello\n'
                conn.sendall(b'from host\n')
            wait_for(lambda: out.read_text() == 'from host\n' and err.read_text() == 'stderr\n')
            assert alive(pid)
        finally:
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: not alive(pid))
    print(f'PASS P4 OCI {cpus=} user/group, isolation, stdin, status, host network and detached logs')


if __name__ == '__main__':
    for n in (1, 2):
        check(n)
