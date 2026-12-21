# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise UDP association, datagram boundaries and ICMP through the Host ABI."""
import ctypes as c
import select
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from events import (DONTWAIT, IN, MORE, NOSIGNAL, OUT, PEEK, READY, TRUNC, VM,
                    arm, request, wait_contexts)
from handles import Address, Request, lib, ptr

ERR = 8
connect = lib.uk_host_socket_connect
getopt = lib.uk_host_socket_getopt
for fn in (connect, getopt):
    fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64


def peer():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    sock.bind(('127.0.0.1', 0))
    return sock


def address(endpoint):
    if not endpoint:
        return Address()
    ip, port = endpoint
    addr = Address(2, socket.htons(port))
    addr.ip[:4] = socket.inet_aton(ip)
    return addr


class Datagram(VM):
    def __init__(self):
        super().__init__()
        self.token = self.first_socket(2)
        self.start(self.token)

    def name(self, remote=False):
        req = request(7, self.token, value=remote)
        assert lib.uk_host_socket_getname(self.ctx, req) == 0
        addr = req.result_address
        assert addr.family == 2 and not addr.scope
        return socket.inet_ntoa(bytes(addr.ip[:4])), socket.ntohs(addr.port)

    def associate(self, endpoint):
        req = request(6, self.token, addr=address(endpoint))
        rc = connect(self.ctx, req)
        assert rc == 0 and req.mask == OUT, (rc, req.mask)
        if endpoint:
            assert self.name(True) == endpoint
        else:
            assert lib.uk_host_socket_getname(self.ctx, request(7, self.token, value=1)) == -107

    def send(self, data, dest=None, flags=0):
        buf = c.create_string_buffer(data) if data else None
        req = request(9, self.token, addr=address(dest), length=len(data), flags=flags,
                      input=c.addressof(buf) if buf else None)
        return lib.uk_host_socket_send(self.ctx, req)

    def receive(self, source, data, size, flags=0):
        # Guard both short receives and the unused tail of a full buffer.
        buf = c.create_string_buffer(b'\xa5' * (size + 1), size + 1) if size else None
        req = request(10, self.token, length=size, flags=flags,
                      output=c.addressof(buf) if buf else None)
        n = lib.uk_host_socket_recv(self.ctx, req)
        assert n == req.copied == min(len(data), size), (n, req.copied, len(data))
        assert req.packet_len == len(data) and bytes(req.result_address) == bytes(address(source))
        if size:
            assert buf[:n] == data[:n]
            assert buf[n:] == b'\xa5' * (size + 1 - n)
        return req.mask

    def probe(self, length, mask):
        req = request(11, self.token)
        assert lib.uk_host_socket_readable_bytes(self.ctx, req) == length
        assert req.mask == mask, (req.mask, mask)

    def error(self):
        value = c.c_int(-1)
        req = request(12, self.token, protocol=1, option=4, output=c.addressof(value), length=4)
        assert getopt(self.ctx, req) == 0 and not req.mask & ERR
        assert req.copied == 4 and not req.result_value
        return value.value


def datagrams():
    vm = Datagram()
    try:
        with peer() as first, peer() as second:
            one, two = first.getsockname(), second.getsockname()
            vm.probe(0, OUT)
            assert not vm.name()[1]
            assert vm.send(b'') == -89
            vm.associate(one)
            local = vm.name()
            assert local[1] and vm.send(b'') == 0
            assert first.recvfrom(10) == (b'', local)
            assert vm.send(bytes(65508)) == -90
            assert connect(vm.ctx, request(6, vm.token, addr=Address(0, 1))) == -22
            rc = vm.send(b'x', two)
            if rc == 1:
                assert second.recvfrom(10) == (b'x', local)
            else:
                assert sys.platform == 'darwin' and rc in (-106, -95)
            assert vm.name(True) == one and vm.send(b'first') == 5
            assert first.recvfrom(10) == (b'first', local)

            second.sendto(b'filtered', local)
            packets = (b'', b'abcd', b'xyz')
            for data in packets:
                first.sendto(data, local)
            mask = OUT
            for data in packets:
                if not mask & IN:
                    assert vm.take(READY, vm.token).edges == IN
                vm.probe(len(data), IN | OUT)
                for size in (0, 1, 8):
                    assert vm.receive(one, data, size, PEEK) == IN | OUT
                    vm.probe(len(data), IN | OUT)
                mask = vm.receive(one, data, 1 if len(data) == 4 else 0)
            assert mask == OUT
            vm.probe(0, OUT)

            # The host reports both lengths so the guest can derive MSG_TRUNC.
            data = bytes(range(256)) * 16
            first.sendto(data, local)
            vm.take(READY, vm.token)
            assert vm.receive(one, data, 65536, PEEK) == IN | OUT
            vm.probe(len(data), IN | OUT)
            assert vm.receive(one, data, 17) == OUT
            vm.probe(0, OUT)
            assert lib.uk_host_socket_recv(vm.ctx, request(10, vm.token)) == -11

            vm.associate(None)
            after = vm.name()
            assert after[0] in ('0.0.0.0', local[0])
            assert vm.send(b'x') == -89 and vm.send(b'next', two) == 4
            message, source = second.recvfrom(10)
            assert message == b'next' and source[1] == vm.name()[1]
            second.sendto(b'ok', source)
            vm.take(READY, vm.token)
            assert vm.receive(two, b'ok', 10) == OUT
            vm.associate(two)
            assert vm.send(b'again') == 5 and second.recvfrom(10) == (b'again', vm.name())
    finally:
        vm.finish()


def more():
    vm = Datagram()
    try:
        with peer() as first, peer() as second:
            one, two = first.getsockname(), second.getsockname()
            for flags in (PEEK, DONTWAIT, NOSIGNAL):
                assert vm.send(b'x', one, flags) == -95
            for flags in (TRUNC, DONTWAIT, MORE):
                assert lib.uk_host_socket_recv(vm.ctx, request(10, vm.token, flags=flags)) == -95
            buf = c.create_string_buffer(65537)
            req = request(10, vm.token, length=len(buf), output=c.addressof(buf))
            assert lib.uk_host_socket_recv(vm.ctx, req) == -90
            assert vm.send(b'x', flags=MORE) == -89

            # The first fragment fixes the destination. Each call reports only
            # its own byte count, even when the final fragment is empty.
            assert vm.send(b'one', one, MORE) == 3
            assert vm.send(b'-two', flags=MORE) == 4
            assert not select.select([first, second], [], [], 0.05)[0]
            assert vm.send(b'-three', two) == 6
            assert first.recv(32) == b'one-two-three'
            assert vm.send(b'', two, MORE) == 0
            assert vm.send(b'next') == 4
            assert second.recv(32) == b'next'

            vm.associate(one)
            assert vm.send(b'connected', flags=MORE) == 9
            assert vm.send(b'') == 0
            assert first.recv(32) == b'connected'
            # The fragments each fit, but the IPv4 payload would exceed 65507.
            assert vm.send(bytes(32768), flags=MORE) == 32768
            assert vm.send(bytes(32740)) == -90
            assert vm.send(b'fresh') == 5
            assert first.recv(32) == b'fresh'

            assert vm.send(b'discard', flags=MORE) == 7
            vm.close(vm.token)
            assert not select.select([first, second], [], [], 0.05)[0]
    finally:
        vm.finish()


def unreachable(consumer):
    vm = Datagram()
    try:
        with peer() as sock:
            closed = sock.getsockname()
        if consumer == 'none':
            assert vm.send(b'x', closed) == 1
            assert not vm.irq.wait(0.05)
            vm.probe(0, OUT)
        else:
            vm.associate(closed)
            if consumer == 'send':
                assert arm(vm.ctx, request(14, vm.token, flags=OUT)) == 0
            assert vm.send(b'x') == 1
            if sys.platform == 'win32' and not vm.irq.wait(0.5):
                print(f'No Windows ICMP response for {consumer}', flush=True)
                sys.exit(75)
            vm.wait()
            vm.probe(0, ERR | OUT)
            vm.probe(0, ERR | OUT)
            if consumer == 'option':
                assert vm.error() == 111
            elif consumer == 'send':
                assert vm.send(b'y') == -111
            else:
                req = request(10, vm.token, flags=PEEK if consumer == 'peek' else 0)
                assert lib.uk_host_socket_recv(vm.ctx, req) == -111
            # Reading the old ring entry must not reinstate the consumed error.
            ev, = vm.ctx.events.read()
            assert ev.token == vm.token and ev.kind == READY
            assert ev.mask == ERR | OUT and ev.edges == ERR
        assert vm.error() == 0 and lib.uk_host_socket_recv(vm.ctx, request(10, vm.token)) == -11
        vm.associate(None)
        assert vm.send(b'z', closed) == 1 and not vm.irq.wait(0.05)
        assert not vm.error() and lib.uk_host_socket_recv(vm.ctx, request(10, vm.token)) == -11
    finally:
        vm.finish()


def icmp_once():
    for first in ('none', 'option', 'recv', 'peek', 'send'):
        unreachable(first)
    wait_contexts()


def windows_unreachable(commands):
    # Each probe owns its sockets and has a fresh process on every attempt.
    # Only an explicit missing-ICMP exit (75) can reset the streak.
    deadline = time.monotonic() + 120
    streak = attempts = 0

    def probe(cmd):
        return subprocess.run(cmd, timeout=max(0, deadline - time.monotonic()),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    with ThreadPoolExecutor(len(commands)) as pool:
        while (start := time.monotonic()) < deadline:
            attempts += 1
            try:
                results = list(pool.map(probe, commands))
            except subprocess.TimeoutExpired:
                break
            missing = []
            for result in results:
                if result.returncode == 75:
                    missing.append(result.args[0])
                elif result.returncode:
                    sys.stderr.buffer.write(result.stdout)
                    result.check_returncode()
            if time.monotonic() >= deadline:
                break
            streak = 0 if missing else streak + 1
            detail = f', no ICMP: {", ".join(missing)}' if missing else ''
            print(f'Windows UDP unreachable attempt {attempts}: {streak}/3{detail}', flush=True)
            if streak == 3:
                for result in results:
                    for line in result.stdout.splitlines():
                        if line.startswith((b'PASS ', b'AFD UDP:')):
                            print(line.decode())
                print('PASS Windows UDP unreachable (3 consecutive rounds)', flush=True)
                return
            time.sleep(max(0, min(deadline, start + 1) - time.monotonic()))
    raise SystemExit(f'FAIL Windows UDP unreachable: {streak}/3 after {attempts} attempts in 120 s')


def main():
    host = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else None
    if mode == '--icmp-once':
        icmp_once()
        return
    if mode not in (None, '--split-udp', '--udp-unreachable'):
        raise SystemExit(f'Unknown UDP test mode: {mode}')
    if mode != '--udp-unreachable':
        datagrams()
        more()
        wait_contexts()
        print('PASS Host UDP association, MSG_MORE, 0/4/3 queue and truncation', flush=True)
    if mode == '--split-udp':
        return
    if sys.platform != 'win32':
        icmp_once()
        print('PASS Host UDP ICMP error delivery')
        return
    commands = [[sys.executable, '-B', __file__, host, '--icmp-once']]
    if mode == '--udp-unreachable' and len(sys.argv) > 3:
        afd, guest, up, smp, initrd = sys.argv[3:]
        commands.extend([[afd, '--udp-unreachable'],
                         [guest, up, smp, initrd, '--udp-unreachable']])
    windows_unreachable(commands)


if __name__ == '__main__':
    main()
