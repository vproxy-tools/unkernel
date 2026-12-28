#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Start Redis through the image entrypoint and connect from a second VM."""

import os
import platform
from pathlib import Path
import signal
import socket
import subprocess
import tempfile

from undocker import CLI, alive, run, wait_for

IMAGE = 'redis:7-alpine'


def check(cpus):
    opts = ['--cpus', str(cpus), '--network=host']
    if platform.machine() == 'aarch64':
        # Other checks depend on the guest's overcommit policy.
        p = subprocess.run([CLI, 'run', '--pull=never', *opts, IMAGE,
                            'redis-server', '--check-system'],
                           capture_output=True, text=True, timeout=45)
        assert '[madvise-free-fork-bug]...OK' in p.stdout, p
    # Exercise the same identity change as the upstream entrypoint.
    cmd = 'id -u; id -g; grep ^CapEff /proc/self/status'
    p = run(*opts, '--entrypoint', '/bin/setpriv', IMAGE, '--reuid', 'redis',
            '--regid', 'redis', '--clear-groups', '/bin/sh', '-c', cmd)
    assert p.stdout.split() == ['999', '1000', 'CapEff:', '0000000000000000'], p
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = str(s.getsockname()[1])
    with tempfile.TemporaryDirectory() as tmp:
        out, err = Path(tmp, 'out'), Path(tmp, 'err')
        pid = int(run(*opts, '-d', '--stdout', out, '--stderr', err, IMAGE,
                      'redis-server', '--bind', '127.0.0.1', '--port', port,
                      '--save', '', '--appendonly', 'no').stdout)
        try:
            wait_for(lambda: not alive(pid) or 'Ready to accept connections' in out.read_text())
            assert alive(pid), (out.read_text(), err.read_text())
            cli = [*opts, IMAGE, 'redis-cli', '--raw', '-h', '127.0.0.1', '-p', port]
            for command, expected in [('PING', 'PONG'), ('SET answer 41', 'OK'),
                                      ('INCR answer', '42'), ('GET answer', '42')]:
                p = run(*cli, *command.split())
                assert p.stdout.strip() == expected, (command, p)
            run(*cli, 'SHUTDOWN', 'NOSAVE')
            wait_for(lambda: not alive(pid))
        finally:
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: not alive(pid))
    print(f'PASS P5 Redis {cpus=} default entrypoint, setpriv, PING, SET, INCR, GET, SHUTDOWN')


if __name__ == '__main__':
    for n in (1, 2):
        check(n)
