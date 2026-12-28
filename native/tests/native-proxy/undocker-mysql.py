#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Initialize MySQL using the image entrypoint, query it over TCP and through undocker exec."""

import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import tempfile

from undocker import CLI, alive, run, wait_for

IMAGE = os.environ.get('UK_TEST_MYSQL_IMAGE', 'mysql:8.4')


def check(cpus, stop=False):
    opts = ['--cpus', str(cpus)]
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = str(s.getsockname()[1])
    with tempfile.TemporaryDirectory() as tmp:
        out, err = Path(tmp, 'out'), Path(tmp, 'err')
        # Supply a per-test password through the environment, never argv.
        password = secrets.token_hex(24)
        os.environ.update(MYSQL_ROOT_PASSWORD=password, MYSQL_PWD=password)
        # Use the stock entrypoint and CMD, including the gosu re-exec,
        # /var/run symlink, temporary daemon, default port and socket.
        mounts = []
        if cpus == 2:
            data = Path(tmp, 'data')
            data.mkdir(mode=0o700)
            mounts = ['--mount', f'type=bind,src={data},target=/var/lib/mysql']
        pid = int(run(*opts, *mounts, '-d', '--stdout', out, '--stderr', err, '--memory', '1024',
                      '-p', f'127.0.0.1:{port}:3306', '--env', 'MYSQL_ROOT_PASSWORD', IMAGE).stdout)
        try:
            # The entrypoint runs a temporary local-only server before TCP.
            def ready():
                return not alive(pid) or any('ready for connections' in line and
                                             'port: 3306 ' in line
                                             for line in err.read_text().splitlines())
            wait_for(ready, seconds=180)
            assert alive(pid), err.read_text()[-1500:]
            cli = [*opts, '--network=host', '-e', 'MYSQL_PWD', IMAGE]
            tcp = ['--protocol=TCP', '-h127.0.0.1', '-P' + port, '-uroot']
            run(*cli, 'mysql', *tcp, '-e', 'CREATE DATABASE uk; CREATE TABLE uk.test (v INT); '
                'INSERT INTO uk.test VALUES (41); UPDATE uk.test SET v=v+1')
            result = run(*cli, 'mysql', *tcp, '-NBe', 'SELECT v FROM uk.test')
            assert result.stdout.strip() == '42', result
            def sql(statement):
                local = subprocess.run([CLI, 'exec', '--env', 'MYSQL_PWD', str(pid),
                                        'mysql', '-uroot', '-NBe', statement],
                                       capture_output=True, text=True, timeout=30)
                assert local.returncode == 0, local
                return local.stdout.strip()

            assert sql('SELECT v FROM uk.test') == '42'
            if stop:
                subprocess.run([CLI, 'stop', '--signal=SIGTERM', '--timeout=40', str(pid)],
                               check=True, timeout=50)
            elif cpus == 1:
                # The SQL reply precedes PID 1 exit. Local mysqladmin can
                # still be waiting for the pid file when the VM halts.
                sql('SHUTDOWN')
            else:
                run(*cli, 'mysqladmin', *tcp, 'shutdown')
            wait_for(lambda: not alive(pid), seconds=45)
            assert 'Shutdown complete' in err.read_text()
            if mounts:
                assert (data / 'uk/test.ibd').stat().st_uid == os.geteuid()
        finally:
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: not alive(pid))
            del os.environ['MYSQL_ROOT_PASSWORD'], os.environ['MYSQL_PWD']
    if stop:
        print(f'PASS undocker stop {cpus=} MySQL SIGTERM and clean shutdown')
    else:
        print(f'PASS MySQL {cpus=} stock entrypoint, TCP and exec socket SELECT 42, shutdown')


if __name__ == '__main__':
    for n in (1, 2):
        check(n)
    check(2, stop=True)
