# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check TCP readiness and operation results independently of guest scheduling."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import ctypes as c
import os
import socket
import struct
import sys

from events import (DONTWAIT, IN, MORE, NOSIGNAL, OUT, PEEK, READY, TRUNC, VM,
                    arm, request, wait_contexts)
from handles import Address, Request, create, inspect, lib, no_free_fds, ptr, u64

ERR, HUP, RDHUP = 8, 16, 8192
count = lib.uk_host_socket_connect_count
count.argtypes = [ptr, u64]
connect = lib.uk_host_socket_connect
listen = lib.uk_host_socket_listen
accept = lib.uk_host_socket_accept
shutdown = lib.uk_host_socket_shutdown
getopt = lib.uk_host_socket_getopt
setopt = lib.uk_host_socket_setopt
for fn in (connect, listen, accept, shutdown, getopt, setopt):
    fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64


def address(port):
    addr = Address(2, socket.htons(port))
    addr.ip[:4] = socket.inet_aton('127.0.0.1')
    return addr


def error(vm):
    value = c.c_int(-1)
    req = request(12, vm.token, protocol=1, option=4, output=c.addressof(value), length=4)
    assert getopt(vm.ctx, req) == 0 and not (req.mask & ERR)
    assert req.copied == 4 and not req.result_value
    return value.value


def ready(vm, bits):
    while True:
        ev = vm.take(READY, vm.token)
        if ev.mask & bits == bits:
            return ev


@contextmanager
def client():
    vm = VM()
    try:
        vm.token = vm.first_socket()
        vm.start(vm.token, initial=0)
        assert count(vm.ctx, vm.token) == 0
        with socket.socket() as server:
            server.settimeout(5)
            server.bind(('127.0.0.1', 0))
            vm.connect = request(6, vm.token, addr=address(server.getsockname()[1]))
            yield vm, server
        assert count(vm.ctx, vm.token) == 1
    finally:
        vm.finish()


def refused(first):
    with client() as (vm, server):
        # Darwin drops SYNs to bound, non-listening sockets. Close it
        # there so loopback sends a refusal. Delay reading the ring.
        if sys.platform == 'darwin':
            server.close()
        ctx, token = vm.ctx, vm.token
        assert connect(ctx, vm.connect) == -115
        vm.wait()
        byte = c.c_ubyte()
        if first == 'connect':
            assert connect(ctx, vm.connect) == -111
        elif first == 'send':
            req = request(9, token, input=c.addressof(byte), length=1)
            assert lib.uk_host_socket_send(ctx, req) == -111
        elif first == 'recv':
            req = request(10, token, output=c.addressof(byte), length=1)
            assert lib.uk_host_socket_recv(ctx, req) == -111
        else:
            assert error(vm) == 111
        assert error(vm) == 0
        ev, = ctx.events.read()
        assert ev.kind == READY and ev.token == token
        assert ev.edges & ERR and ev.mask & ERR and ev.mask & HUP
        if first in ('send', 'recv'):
            assert ev.seq < req.seq
        assert error(vm) == 0


def established(vm, server):
    server.listen()
    assert connect(vm.ctx, vm.connect) in (0, -115)
    peer, local = server.accept()
    peer.settimeout(10)
    ready(vm, OUT)
    assert connect(vm.ctx, vm.connect) == 0 and not error(vm)
    for which, addr in enumerate((local, server.getsockname())):
        name = request(7, vm.token, value=which)
        assert lib.uk_host_socket_getname(vm.ctx, name) == 0
        assert bytes(name.result_address) == bytes(address(addr[1]))
    assert lib.uk_host_socket_recv(vm.ctx, request(10, vm.token)) == 0
    assert lib.uk_host_socket_send(vm.ctx, request(9, vm.token)) == 0
    return peer


def bulk_write():
    # Non-repeating chunk boundaries expose duplicate or skipped prefixes
    # when a nonblocking write only accepts part of the supplied buffer.
    data = bytes(range(251)) * 4096
    buf = c.create_string_buffer(data)
    with client() as (vm, server):
        with established(vm, server) as peer:
            pos = 0
            for size, nodelay in ((65535, 0), (65536, 1), (131072, 0), (524289, 0)):
                val = c.c_int(nodelay)
                opt = dict(protocol=6, option=1, length=c.sizeof(val))
                req = request(13, vm.token, input=c.addressof(val), **opt)
                assert setopt(vm.ctx, req) == 0
                end = pos + size
                while pos < end:
                    req = request(9, vm.token, input=c.addressof(buf) + pos, length=end - pos)
                    n = lib.uk_host_socket_send(vm.ctx, req)
                    val.value = -1
                    check = request(12, vm.token, output=c.addressof(val), **opt)
                    assert getopt(vm.ctx, check) == 0 and val.value == nodelay
                    if n == -11:
                        ready(vm, OUT)
                        continue
                    assert 0 < n <= end - pos, n
                    left = n
                    while left:
                        chunk = peer.recv(left)
                        assert chunk and chunk == data[pos:pos + len(chunk)]
                        pos += len(chunk)
                        left -= len(chunk)
            assert error(vm) == 0


def half_close():
    with client() as (vm, server):
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        with established(vm, server) as peer:
            ctx, token = vm.ctx, vm.token
            peer.sendall(b'tail')
            peer.shutdown(socket.SHUT_WR)
            ev = ready(vm, RDHUP | IN)
            assert ev.edges & RDHUP and not ev.mask & (HUP | ERR)
            assert lib.uk_host_socket_readable_bytes(ctx, request(11, token)) == 4
            buf = c.create_string_buffer(128 * 1024)
            for flags, length in ((PEEK, 4), (0, 4), (0, 0)):
                req = request(10, token, output=c.addressof(buf), length=len(buf), flags=flags)
                assert lib.uk_host_socket_recv(ctx, req) == length
                assert req.copied == req.packet_len == length and buf[:4] == b'tail'
            # Stop consuming the reverse stream until a write really blocks.
            req = request(9, token, input=c.addressof(buf), length=len(buf))
            sent = 0
            while sent < 32 * 1024 * 1024:
                n = lib.uk_host_socket_send(ctx, req)
                if n == -11:
                    if not req.mask & OUT:
                        break
                else:
                    assert n > 0
                    sent += n
            else:
                raise AssertionError('could not apply TCP backpressure')
            assert req.mask & RDHUP and not req.mask & HUP
            while sent:
                chunk = peer.recv(min(sent, 65536))
                assert chunk
                sent -= len(chunk)
            ready(vm, OUT | RDHUP)
            assert lib.uk_host_socket_send(ctx, req) > 0
            how = request(8, token, value=1)
            assert shutdown(ctx, how) == 0 and how.mask & HUP
            assert lib.uk_host_socket_send(ctx, req) == -32


def local_half_close():
    with client() as (vm, server):
        with established(vm, server) as peer:
            how = request(8, vm.token, value=1)
            assert shutdown(vm.ctx, how) == 0
            assert how.mask & OUT and not how.mask & (RDHUP | HUP | IN | ERR)
            assert peer.recv(1) == b''
            peer.sendall(b'answer')
            peer.shutdown(socket.SHUT_WR)
            ready(vm, IN | RDHUP | HUP)
            buf = c.create_string_buffer(6)
            req = request(10, vm.token, output=c.addressof(buf), length=len(buf))
            assert lib.uk_host_socket_recv(vm.ctx, req) == 6 and buf.raw == b'answer'
            assert lib.uk_host_socket_recv(vm.ctx, req) == 0 and error(vm) == 0


def reset():
    with client() as (vm, server):
        with established(vm, server) as peer:
            linger = struct.pack('HH' if os.name == 'nt' else 'ii', 1, 0)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        ready(vm, ERR | HUP)
        assert error(vm) == 104 and error(vm) == 0


def rebind():
    vm = VM()
    try:
        token = vm.first_socket()
        vm.start(token, initial=0)
        # An unconnected stream checks the signed length without touching the buffer.
        byte = c.c_char()
        for op, call, field, error in ((9, lib.uk_host_socket_send, 'input', -32),
                                       (10, lib.uk_host_socket_recv, 'output', -107)):
            req = request(op, token, length=(1 << 31) - 1)
            setattr(req, field, c.addressof(byte))
            assert call(vm.ctx, req) == error
            req.length += 1
            assert call(vm.ctx, req) == -90
            for flag in (DONTWAIT, MORE, NOSIGNAL if op == 9 else TRUNC):
                assert call(vm.ctx, request(op, token, flags=flag)) == -95
        assert accept(vm.ctx, request(2, token)) == -22
        for backlog in (-1, 1 << 31):
            assert listen(vm.ctx, request(5, token, value=backlog)) == -22
        assert listen(vm.ctx, request(5, token, value=8)) == 0
        name = request(7, token)
        assert lib.uk_host_socket_getname(vm.ctx, name) == 0
        addr = name.result_address
        assert addr.port and bytes(addr) == bytes(Address(2, addr.port))
        assert not name.mask and name.seq
        other = create(vm.ctx)
        bind = request(4, other, addr=addr)
        assert lib.uk_host_socket_bind(vm.ctx, bind) in ((-98, -13) if os.name == 'nt' else (-98,))
        vm.close(token)
        assert accept(vm.ctx, request(2, token)) == -9
        assert lib.uk_host_socket_bind(vm.ctx, bind) == 0
        assert listen(vm.ctx, request(5, other, value=8)) == 0
        vm.close(other)
        udp = create(vm.ctx, 2)
        assert listen(vm.ctx, request(5, udp, value=8)) == -95
        assert accept(vm.ctx, request(2, udp)) == -95
    finally:
        vm.finish()


def server():
    vm = VM()
    try:
        listener = vm.token = vm.first_socket()
        vm.start(listener, initial=0)
        local = vm.bind(listener)
        for backlog in (4, 8):
            req = request(5, listener, value=backlog)
            assert listen(vm.ctx, req) == 0 and req.seq and not req.mask
        seq = req.seq
        for _ in range(80):
            req = request(2, listener)
            assert accept(vm.ctx, req) == -11 and not req.result_token
            assert req.seq > seq and not req.mask
            seq = req.seq
        # Darwin dequeues the pending connection before reporting EMFILE.
        # Give that failed accept its own peer and check both survivors.
        with (socket.create_connection(local, 5) if sys.platform == 'darwin' else nullcontext()), \
                socket.create_connection(local, 5) as first, socket.create_connection(local, 5) as second:
            ev = vm.take(READY, listener)
            assert ev.seq > seq and ev.edges == ev.mask == IN
            bad = request(2, listener, flags=1)
            assert accept(vm.ctx, bad) == -22 and bad.mask == IN and bad.seq > ev.seq
            spares = [create(vm.ctx, 2) for _ in range(96)]
            if os.name == 'posix':
                with no_free_fds():
                    req = request(2, listener)
                    assert accept(vm.ctx, req) == -24 and not req.result_token
                    assert req.mask == IN and req.seq > bad.seq
                    seq = req.seq
            assert inspect(vm.ctx, listener) == len(spares) + 1
            for peer, level in ((first, IN), (second, 0)):
                req = request(2, listener)
                assert accept(vm.ctx, req) == 0 and req.seq > seq and req.mask == level
                seq = req.seq
                child = req.result_token
                while spares:
                    vm.close(spares.pop())
                assert child != listener and inspect(vm.ctx, child) == 2
                # No events before the guest publishes its own child mapping.
                for direction, addr in enumerate((local, peer.getsockname())):
                    name = request(7, child, value=direction)
                    assert lib.uk_host_socket_getname(vm.ctx, name) == 0 and not name.seq
                    assert bytes(name.result_address) == bytes(address(addr[1]))
                req = request(14, child, flags=IN | OUT)
                assert arm(vm.ctx, req) == 0 and req.seq == 1 and req.mask == OUT
                peer.sendall(b's')
                assert vm.take(READY, child).edges == IN
                buf = c.c_ubyte()
                req = request(10, child, output=c.addressof(buf), length=1)
                assert lib.uk_host_socket_recv(vm.ctx, req) == 1 and buf.value == ord('s')
                assert lib.uk_host_socket_send(vm.ctx, request(9, child, input=c.addressof(buf), length=1)) == 1
                assert peer.recv(1) == b's'
                vm.close(child)
        # The last successful ACCEPT cleared IN and rearmed immediately.
        # A new connection needs no intervening EAGAIN to trigger its edge.
        with socket.create_connection(local, 5) as third:
            ev = vm.take(READY, listener)
            assert ev.seq > seq and ev.edges == ev.mask == IN
            requests = [request(2, listener), request(2, listener)]
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda r: accept(vm.ctx, r), requests))
            assert sorted(results) == [-11, 0]
            assert all(r.seq > ev.seq and not r.mask for r in requests)
            child = requests[results.index(0)].result_token
            assert inspect(vm.ctx, child) == 2
            vm.close(listener)
            assert inspect(vm.ctx, child) == 1
            vm.close(child)
            assert third.recv(1) == b''
        assert inspect(vm.ctx, 0) == 0
    finally:
        vm.finish()


with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(refused, ('connect', 'send', 'recv', 'option')))
bulk_write()
half_close()
local_half_close()
reset()
rebind()
server()
wait_contexts()
print('PASS Host TCP connect, single error delivery, FIN with data, reverse backpressure and reset')
print('PASS Host TCP listen, accept queue rearm, child sockets and rebind')
