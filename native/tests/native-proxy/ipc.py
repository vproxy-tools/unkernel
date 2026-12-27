#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Cross the kwfilefs boundary with real Linux peers, without a host IP network."""
import array
import errno
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

here = Path(__file__).resolve().parent
build = here.parents[1] / 'build'
out = build / 'native-proxy'


def wait_open(p, path, flags):
    until = time.monotonic() + 10
    while time.monotonic() < until and p.poll() is None:
        try:
            return os.open(path, flags | os.O_NONBLOCK)
        except OSError as ex:
            if ex.errno not in (errno.ENXIO, errno.ENOENT):
                raise
            time.sleep(.01)
    raise TimeoutError(path)


def exchange(root, cmd):
    os.mkfifo(root / 'from-host')
    with socket.socket(socket.AF_UNIX) as stream, \
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as seq:
        for listener, name in [(stream, 'stream'), (seq, 'seq')]:
            listener.bind(str(root / name))
            listener.listen()
            listener.settimeout(.1)
        with tempfile.TemporaryFile() as log, subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as p:
            try:
                for listener in (stream, seq):
                    until = time.monotonic() + 12
                    while p.poll() is None and time.monotonic() < until:
                        try:
                            peer, _ = listener.accept()
                            break
                        except socket.timeout:
                            pass
                    else:
                        raise TimeoutError('guest connect')
                    with peer:
                        peer.settimeout(5)
                        assert peer.recv(3) == b'abc'
                        peer.sendall(b'def')
                with socket.socket(socket.AF_UNIX) as peer:
                    peer.settimeout(5)
                    for _ in range(500):
                        try:
                            peer.connect(str(root / 'listener'))
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            if p.poll() is not None:
                                raise
                            time.sleep(.01)
                    rights = array.array('i', [1])
                    peer.sendmsg([b'hi'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
                    assert peer.recv(8) == b'ok' and peer.recv(1) == b''
                fd = wait_open(p, root / 'from-host', os.O_WRONLY)
                assert os.write(fd, b'fifo') == 4
                os.close(fd)
                fd = wait_open(p, root / 'to-host', os.O_RDONLY)
                try:
                    for _ in range(500):
                        try:
                            data = os.read(fd, 4)
                            if data:
                                assert data == b'pipe'
                                break
                        except BlockingIOError:
                            pass
                        time.sleep(.01)
                    else:
                        raise TimeoutError('fifo write')
                finally:
                    os.close(fd)
                assert p.wait(8) == 0
                log.seek(0)
                assert b'PASS-IPC' in log.read()
            except BaseException:
                p.kill()
                p.wait()
                log.seek(0)
                print(log.read()[-1600:].decode(errors='replace'))
                raise


def check(cpus, mode, probe):
    kernel = 'vmlinux.elf' if cpus == 1 else 'vmlinux-smp.elf'
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / 'probe').write_bytes(probe.read_bytes())
        (root / 'probe').chmod(0o755)
        cli = build / 'unkernel-go'
        common = ['--no-net', '--cpus', str(cpus), '--dll', build / 'libunkernel.so']
        if mode == 'only':
            cmd = [cli, *common, '--kernel', build / kernel, '--native-only', '--no-tty-daemon',
                   '--stdio=pipes', '--syscall-mount', f'{root}:/:x', '--syscall-mount',
                   f'{root}:/ipc:x', '--', '/probe']
        else:
            flag = 'x' if mode == 'native' else 'rw'
            cmd = [cli, *common, '--kernel', out / kernel, '--initrd', build / 'base.cpio',
                   '--distro', 'none', '--user', 'root', '--syscall-mount', f'{root}:/ipc:{flag}',
                   '--exec', '/ipc/probe']
        exchange(root, cmd)
        print('PASS IPC', os.uname().machine, kernel, mode, flush=True)


def cross(cpus, d):
    kernel = 'vmlinux.elf' if cpus == 1 else 'vmlinux-smp.elf'
    with tempfile.TemporaryDirectory() as folder:
        shared = Path(folder)
        common = [build / 'unkernel-go', '--no-net', '--cpus', str(cpus),
                  '--dll', build / 'libunkernel.so', '--syscall-mount', f'{shared}:/ipc:rw']
        hybrid = [*common, '--kernel', out / kernel, '--initrd', build / 'base.cpio',
                  '--distro', 'none', '--user', 'root', '--syscall-mount', f'{d}:/native:rx',
                  '--syscall-mount', f'{d}:/emu:r', '--exec']
        script = 'set -e; /emu/emu server & p=$!; /native/native client; wait $p'
        p = subprocess.run([*hybrid, script], capture_output=True, timeout=40)
        assert not p.returncode and p.stdout.count(b'PASS-CROSS') == 2, (p.stdout, p.stderr[-600:])
        only = [*common, '--kernel', build / kernel, '--native-only', '--stdio=pipes',
                '--no-tty-daemon', '--syscall-mount', f'{d}:/:rx', '--', '/native', 'server']
        with subprocess.Popen(only, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as server:
            try:
                p = subprocess.run([*hybrid, '/emu/emu client'], capture_output=True, timeout=35)
                assert not p.returncode and b'PASS-CROSS' in p.stdout, (p.stdout, p.stderr[-600:])
                log = server.communicate(timeout=10)[0]
                assert not server.returncode and b'PASS-CROSS' in log, log[-600:]
            finally:
                if server.poll() is None:
                    server.kill()
    print('PASS IPC', os.uname().machine, kernel, 'Native and EMU, same and separate VMs')


if __name__ == '__main__':
    for cpus in (1, 2):
        for mode in ('only', 'native', 'emu'):
            check(cpus, mode, out / 'ipc' / ('emu' if mode == 'emu' else 'native'))
        cross(cpus, out / 'ipc')
