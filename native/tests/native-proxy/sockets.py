# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise Guest and Host TCP/UDP, setns and process and thread inheritance."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
from select import select
import shutil
import socket
import subprocess
import tempfile
from threading import Event

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
ip link set lo up
/plain/helper unpriv /rx/sockets "$mode" 4 %s %s
/plain/helper unpriv /rx/sockets "$mode" 6 %s %s
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def serve(endpoints, done):
    seen = []
    while True:
        # Drain unexpected datagrams too, including any sent after setns back.
        ready, _, _ = select(endpoints, [], [], .05)
        if not ready and done.is_set():
            return seen
        for sock in ready:
            if sock.type == socket.SOCK_STREAM:
                conn, _ = sock.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile('rb') as stream:
                        data = stream.read(64)
                    conn.sendall(data)
            else:
                data, addr = sock.recvfrom(64)
                sock.sendto(data, addr)
            seen.append((sock.family, sock.type, data))


@contextmanager
def peers(enabled=True):
    with ExitStack() as stack:
        endpoints, ports, expected = [], [], []
        for family, address in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = stack.enter_context(socket.socket(family, kind))
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, 0))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                endpoints.append(sock)
                ports.append(str(sock.getsockname()[1]))
            for role in (b'inherited', b'child', b'parent-closed', b'retained'):
                expected.extend([(family, socket.SOCK_STREAM, role),
                                 (family, socket.SOCK_DGRAM, role)])
        done = Event()
        with ThreadPoolExecutor(max_workers=1) as executor:
            server = executor.submit(serve, endpoints, done)
            try:
                yield tuple(ports)
            finally:
                done.set()
            seen = server.result()
            assert seen == (expected if enabled else []), seen


def direct(app):
    with peers() as ports:
        for family, pair in [('4', ports[:2]), ('6', ports[2:])]:
            result = subprocess.run([app.resolve(), 'direct', family, *pair],
                                    capture_output=True, timeout=15)
            if result.returncode or result.stdout != f'PASS-SOCKETS-{family}\n'.encode():
                raise AssertionError((result.returncode, result.stdout, result.stderr))
    print('PASS', os.uname().machine, 'direct Linux IPv4 and IPv6 TCP/UDP')


def check(cpus, enabled):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes',
             'thread_creates', 'thread_reports', 'thread_failures')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    mode = 'guest' if enabled else 'disabled'
    with tempfile.TemporaryDirectory() as folder, peers(enabled) as ports:
        os.chmod(folder, 0o755)
        shutil.copy(out / 'helper', folder)
        shutil.copy(out / 'sockets', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--syscall-mount', f'{folder}:/plain:r',
               '--timeout', '45s', '--no-net', '--exec', f'mode={mode}\n' + script % ports]
        if enabled:
            cmd.append('--syscall-netns=hostnet')
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'sockets-{mode}-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-SOCKETS-4', b'PASS-SOCKETS-6', b'tasks 0', b'slots 0',
                b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    # Two families and two namespaces, each with four local TCP descriptors
    # including accept and dup, plus two UDP descriptors and the Host probes.
    # Each fork inherits two sockets and both pipe ends. Parent and child
    # independently close each of these four numbers.
    inherited = 8 if enabled else 0
    assert delta['guest_installs'] == delta['guest_closes'] - inherited >= 2 * (2 if enabled else 1) * 6, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    assert delta['thread_creates'] == delta['thread_reports'] == (4 if enabled else 0), delta
    assert not delta['thread_failures'], delta
    print('PASS', kernel, 'TCP/UDP sockets and network namespaces', mode, delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'sockets')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'sockets')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, False)
            check(count, True)
