# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Kill one of two runtimes while five independent waits are in progress."""
from contextlib import ExitStack
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from limits import counters, idle, out


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def launch(stack, root, cpus, port):
    root.mkdir()
    shutil.copy(out / 'wait-lifetime', root)
    kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
    cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
           '--syscall-mount', f'{root}:/work:x', '--syscall-netns=worknet', '--no-net',
           '--timeout', '60s', '--exec', f'/work/wait-lifetime {root.name} {port}']
    log = out / f'wait-lifetime-{cpus}-{root.name}.log'
    with log.open('wb') as stream:
        proc = subprocess.Popen(cmd, stdout=stream, stderr=subprocess.STDOUT)
    stack.callback(stop, proc)
    return proc


def wait_for(count, root):
    until = time.monotonic() + 15
    expected = dict(sessions=count, bindings=count * 6, pending_requests=count * 5)
    while time.monotonic() < until:
        state = counters(expected)
        if state == expected and all((root / label / 'progress').exists() for label in 'ab'):
            for label in 'ab':
                assert (root / label / 'progress').read_bytes() == label.encode() * 65536
            return
        time.sleep(.02)
    raise AssertionError((state, expected))


def check(cpus):
    idle()
    with tempfile.TemporaryDirectory(dir='/tmp') as folder, ExitStack() as stack:
        root = Path(folder)
        server = stack.enter_context(socket.socket())
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        server.settimeout(15)
        server.bind(('127.0.0.1', 0))
        server.listen(16)
        a, b = [launch(stack, root / label, cpus, server.getsockname()[1]) for label in 'ab']
        peers = {}
        for _ in range(10):
            conn = stack.enter_context(server.accept()[0])
            conn.settimeout(10)
            label, index = conn.recv(2, socket.MSG_WAITALL)
            assert (label, index) not in peers
            peers[label, index] = conn
        wait_for(2, root)
        b.kill()
        assert b.wait(timeout=10) == -9
        wait_for(1, root)
        for index in range(5):
            conn = peers[ord('b'), index]
            while data := conn.recv(65536):
                assert index == 4 and data == b'b' * len(data)
        # Release each reader separately. The writer remains blocked.
        for index in (3, 2, 1, 0):
            conn = peers[ord('a'), index]
            byte = bytes([ord('a') + index])
            conn.sendall(byte)
            assert conn.recv(1) == byte
        with peers[ord('a'), 4].makefile('rb') as source:
            assert source.read(2**21 + 1) == b'a' * 2**21
        result = a.wait(timeout=15)
        log = (out / f'wait-lifetime-{cpus}-a.log').read_bytes()
        if result or b'PASS-WAIT-LIFETIME' not in log.splitlines():
            raise AssertionError((result, log[-1200:]))
    idle()
    print('PASS', cpus, 'vCPUs, concurrent waits, file progress, TCP backpressure and runtime death')


if __name__ == '__main__':
    for count in (1, 2):
        check(count)
