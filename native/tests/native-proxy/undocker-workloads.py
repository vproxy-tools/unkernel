#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""P2 workloads. Pull the four images before testing. Only --apk needs networking."""

import argparse
import os
from pathlib import Path
import signal
import socket
import tempfile

from undocker import alive, run, wait_for


def nginx():
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp, 'error.log')
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        pid = int(run('-d', '-p', f'127.0.0.1:{port}:80', '--stderr', log, 'nginx:alpine').stdout)
        try:
            def get_index():
                assert alive(pid), log.read_text()[-1500:]
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=2) as client:
                        client.sendall(b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
                        data = bytearray()
                        while chunk := client.recv(8192):
                            data.extend(chunk)
                        return b'200 OK' in data and b'Welcome to nginx!' in data
                except OSError:
                    return False

            wait_for(get_index)
        finally:
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: not alive(pid))
    print('PASS Nginx HTTP response through a published TCP port')


def tools(apk):
    p = run('--network=none', 'python:3.13-slim', 'sh', '-ec',
            'dpkg --version >/dev/null; python -c "print(42)"')
    assert p.stdout == '42\n', p
    print('PASS Debian dpkg and Python')
    p = run('--network=none', '--memory=1024', '--tmpfs-backend=host',
            '-e', 'GOMAXPROCS=1', '-e', 'GOCACHE=/tmp/gocache',
            'golang:1.26-alpine', 'sh', '-ec',
            'printf "package main\\nfunc main(){println(42)}\\n" >/tmp/main.go; '
            'go run -p=1 /tmp/main.go && echo done')
    assert p.stdout == 'done\n' and p.stderr.strip() == '42', p
    print('PASS Go compile, link and run from host tmpfs')
    if apk:
        p = run('--network=host', 'alpine:latest', 'sh', '-ec',
                'apk update && apk add curl && curl --version', timeout=240)
        assert 'curl ' in p.stdout, p
        print('PASS Alpine apk update, install and run curl')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--apk', action='store_true', help='also test a live Alpine package installation')
    args = parser.parse_args()
    tools(args.apk)
    nginx()
