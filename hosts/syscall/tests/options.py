# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify Linux option numbers against real host sockets and TCP peers."""
from contextlib import contextmanager
import ctypes as c
import os
import socket
import sys

from events import IN, OUT, READY, VM, arm, request, wait_contexts
from handles import Address, Request, create, lib, ptr

SOL, TCP = 1, 6
REUSEADDR, ERROR, SNDBUF, RCVBUF, KEEPALIVE, LINGER, REUSEPORT = 2, 4, 7, 8, 9, 13, 15
NODELAY = 1
BROADCAST = 6  # Linux SOL_SOCKET number, different on Winsock and Darwin
getopt = lib.uk_host_socket_getopt
setopt = lib.uk_host_socket_setopt
listen = lib.uk_host_socket_listen
accept = lib.uk_host_socket_accept
connect = lib.uk_host_socket_connect
for fn in (getopt, setopt, listen, accept, connect):
    fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64


def option(vm, token, name, value=None, level=SOL, error=0):
    get = value is None
    linger = level == SOL and name == LINGER
    buf = (c.c_int32 * (2 if linger else 1))(value or 0)
    req = request(12 if get else 13, token, protocol=level, option=name, length=c.sizeof(buf))
    if get:
        req.output = c.addressof(buf)
    else:
        req.input = c.addressof(buf)
    rc = (getopt if get else setopt)(vm.ctx, req)
    assert rc == error, (level, name, value, rc, error)
    assert req.copied == (c.sizeof(buf) if get and not error else 0)
    assert not req.result_value and (not linger or buf[1] == 0)
    return buf[0]


@contextmanager
def endpoint(kind=1):
    vm = VM()
    try:
        token = vm.first_socket(kind)
        vm.start(token, initial=0 if kind == 1 else OUT)
        yield vm, token
    finally:
        vm.finish()


def roundtrip(kind):
    with endpoint(kind) as (vm, token):
        # The native kernel may clamp or double a requested buffer size.
        with socket.socket(type=socket.SOCK_STREAM if kind == 1 else socket.SOCK_DGRAM) as ref:
            for name, native in ((SNDBUF, socket.SO_SNDBUF), (RCVBUF, socket.SO_RCVBUF)):
                ref.setsockopt(socket.SOL_SOCKET, native, 32768)
                expected = ref.getsockopt(socket.SOL_SOCKET, native)
                option(vm, token, name, 32768)
                assert option(vm, token, name) == expected
                if sys.platform.startswith('linux'):
                    ref.setsockopt(socket.SOL_SOCKET, native, -1)
                    option(vm, token, name, -1)
                    assert option(vm, token, name) == ref.getsockopt(socket.SOL_SOCKET, native)
                else:
                    option(vm, token, name, -1, error=-22)
        portable_udp = kind == 2 and not sys.platform.startswith('linux')
        for level, name in ((SOL, REUSEADDR), (SOL, KEEPALIVE), (SOL, LINGER), (TCP, NODELAY)):
            if (kind == 2 and level == TCP) or (portable_udp and name == REUSEADDR):
                option(vm, token, name, 1, level, -92)
                error = -92
                if sys.platform.startswith('linux'):
                    with socket.socket(type=socket.SOCK_DGRAM) as ref:
                        try:
                            ref.getsockopt(level, name)
                        except OSError as exc:
                            error = -exc.errno
                        else:
                            raise AssertionError("UDP unexpectedly accepted TCP_NODELAY")
                option(vm, token, name, None, level, error)
                continue
            for state in (1, 0):
                option(vm, token, name, state, level)
                assert option(vm, token, name, level=level) == (0 if portable_udp else state)
        unsupported = [(SOL, 65535)]
        if not sys.platform.startswith('linux'):
            unsupported.extend([(SOL, REUSEPORT), (TCP, 2), (255, 1)])
        for level, name in unsupported:
            option(vm, token, name, None, level, -92)
            option(vm, token, name, 1, level, -92)
        option(vm, token, ERROR, 1, error=-92)
        value = c.c_int32(1)
        malformed = request(13, token, protocol=SOL, option=REUSEADDR,
                            input=c.addressof(value), length=c.sizeof(value))
        malformed.size -= 1
        assert setopt(vm.ctx, malformed) == -22
        assert getopt(vm.ctx, request(12, token, protocol=SOL, option=ERROR, value=1)) == -22
        assert setopt(vm.ctx, request(13, token, protocol=SOL, option=LINGER, flags=1)) == -22
        vm.close(token)
        option(vm, token, RCVBUF, 8192, error=-9)


def broadcast(vm, token, call):
    one = bytes(c.c_int(1))
    assert call(SOL, BROADCAST) == bytes(4)
    call(SOL, BROADCAST, one[:1], error=-22)
    assert call(SOL, BROADCAST) == bytes(4)
    call(SOL, BROADCAST, bytes(c.c_int(-1)))
    assert call(SOL, BROADCAST) == one
    assert call(SOL, BROADCAST, size=1) == one[:1]
    assert call(SOL, BROADCAST, size=0) == b''

    # Confine the probe to 127/8. Darwin routes the directed broadcast
    # through lo0 but does not deliver it to a local wildcard listener.
    assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=address(0))) == 0
    with socket.socket(type=socket.SOCK_DGRAM) as receiver:
        receiver.bind(('0.0.0.0', 0))
        receiver.settimeout(3)
        dst = address(receiver.getsockname()[1])
        dst.ip[:4] = socket.inet_aton('127.255.255.255')
        payload = c.create_string_buffer(b'kw-broadcast')

        def send():
            req = request(9, token, addr=dst, length=len(payload.value), input=c.addressof(payload))
            return lib.uk_host_socket_send(vm.ctx, req)

        assert send() == len(payload.value)
        if sys.platform != 'darwin':
            data, source = receiver.recvfrom(128)
            assert data == payload.value and source[0] == '127.0.0.1'
        call(SOL, BROADCAST, bytes(4))
        assert call(SOL, BROADCAST) == bytes(4)
        if sys.platform.startswith('linux'):
            assert send() == -13  # EACCES


def byte_options(kind):
    with endpoint(kind) as (vm, token):
        def call(level, name, data=None, size=4, error=0):
            get = data is None
            n = size if get else len(data)
            buf = c.create_string_buffer(n + 1)
            if not get:
                buf.raw = data + b'!'
            else:
                buf[n] = b'!'
            req = request(12 if get else 13, token, protocol=level, option=name,
                          length=n)
            if n:
                if get:
                    req.output = c.addressof(buf)
                else:
                    req.input = c.addressof(buf)
            rc = (getopt if get else setopt)(vm.ctx, req)
            assert rc == error, (level, name, n, rc, error)
            assert buf[n] == b'!' and req.copied <= n
            if not get or error:
                assert not req.copied
            return buf.raw[:req.copied]

        one = bytes(c.c_int(1))
        for n in (0, 1, 3, 4, 5, 64, 65, 65536, 131072):
            assert call(SOL, ERROR, size=n) == bytes(min(n, 4))
            assert call(SOL, LINGER, size=n) == bytes(min(n, 8))
        for op, fn, field in ((12, getopt, 'output'), (13, setopt, 'input')):
            value = c.c_int(0)
            req = request(op, token, protocol=SOL, option=KEEPALIVE, length=1 << 31)
            setattr(req, field, c.addressof(value))
            assert fn(vm.ctx, req) == -90
        call(SOL, KEEPALIVE, one[:3], error=-22)
        call(SOL, KEEPALIVE, one + bytes(131072 - len(one)))
        expected = one if kind == 1 or sys.platform.startswith('linux') else bytes(4)
        for n in (0, 1, 3, 4, 65, 131072):
            assert call(SOL, KEEPALIVE, size=n) == expected[:n]
        call(SOL, LINGER, one, error=-22)
        call(SOL, LINGER, one * 2, error=-95)
        call(SOL, LINGER, bytes(4) + one)
        assert call(SOL, LINGER, size=8) == bytes(8)
        if kind == 2:
            broadcast(vm, token, call)
            # A zero UDP_ENCAP disables encapsulation. No tunnel is needed.
            if sys.platform.startswith('linux'):
                call(17, 100, bytes(4))
                assert call(17, 100) == bytes(4)
            else:
                call(17, 100, bytes(4), error=-92)
                call(17, 100, error=-92)
            call(17, 104, one)  # UDP_GRO needs segment metadata on every host
            assert call(17, 104) == bytes(4)
            vm.close(token)
            return
        if not sys.platform.startswith('linux'):
            call(SOL, BROADCAST, one, error=-92)
            call(SOL, BROADCAST, error=-92)
        call(SOL, 26, one, error=-92)  # SO_ATTACH_FILTER carries a pointer
        call(SOL, 50, one, error=-92)  # SO_ATTACH_BPF needs a host fd
        call(SOL, 77, error=-92)  # SO_PEERPIDFD would create a host fd
        call(0, 64, one, error=-92)  # IPT_SO_SET_REPLACE embeds a pointer
        call(41, 64, one, error=-92)  # IP6T_SO_SET_REPLACE
        call(0, 41, size=32, error=-92)  # IP_MSFILTER needs a selector
        call(41, 32, size=32, error=-92)  # IPV6_FLOWLABEL_MGR
        call(TCP, 41, size=256, error=-92)  # TCP_AO_GET_KEYS
        call(TCP, 35, size=128, error=-92)  # TCP_ZEROCOPY_RECEIVE maps host memory
        call(TCP, 17, bytes(c.c_int(2)), error=-22)
        call(SOL, 53, one)
        call(SOL, 53, error=-92)
        call(TCP, 3, one)
        if sys.platform.startswith('linux'):
            # Compare the actual kernel's result, including optional features
            # and errors for nonstandard levels and high option numbers.
            with socket.socket() as ref:
                for level, name in ((SOL, 29), (SOL, 40), (0, 8), (6, 36)):
                    ref.setsockopt(level, name, one)
                    call(level, name, one)
                    assert call(level, name) == ref.getsockopt(level, name, 4)
                for level, name in ((TCP, 19), (TCP, 31), (0, 80), (255, 1), (282, 1)):
                    try:
                        expected = ref.getsockopt(level, name, 4)
                    except OSError as exc:
                        call(level, name, error=-exc.errno)
                    else:
                        assert call(level, name) == expected
            assert call(TCP, 3) == one
            assert call(TCP, 3, size=1) == one[:1]
            assert len(call(SOL, 57, size=8)) == 8  # SO_COOKIE
            assert len(call(TCP, 11, size=65536)) > 32  # TCP_INFO
            assert call(TCP, 11, size=0) == b''
            call(TCP, 13, b'kw_no_such_cc', error=-2)  # ENOENT, not generic EIO
            call(0, 2, b'\x29')  # IP_TTL accepts a single byte
            assert call(0, 2) == bytes(c.c_int(41))
        else:
            call(SOL, 40, one)
            assert call(SOL, 40) == bytes(4)
            for level, name in ((SOL, 29), (0, 8), (TCP, 36), (0, 80), (282, 1)):
                call(level, name, one, error=-92)
                call(level, name, error=-92)
            assert call(TCP, 3) == bytes(4)
            assert call(TCP, 3, size=1) == bytes(1)
            call(TCP, 11, size=256, error=-92)
            call(SOL, 46, bytes(c.c_int(-1)), error=-22)
        for bad in (dict(length=5), dict(value=1), dict(flags=1 << 30)):
            fields = dict(protocol=TCP, option=3)
            fields.update(bad)
            assert setopt(vm.ctx, request(13, token, **fields)) == -22
        vm.close(token)


def address(port):
    addr = Address(2, socket.htons(port))
    addr.ip[:4] = socket.inet_aton('127.0.0.1')
    return addr


def abortive(enabled):
    with endpoint() as (vm, listener):
        option(vm, listener, REUSEADDR, 1)
        local = vm.bind(listener)
        assert listen(vm.ctx, request(5, listener, value=4)) == 0
        # Even with the guest reuse option, a second listener cannot take
        # this address. Windows never enables the native SO_REUSEADDR.
        other = create(vm.ctx)
        option(vm, other, REUSEADDR, 1)
        bind = request(4, other, addr=address(local[1]))
        rc = lib.uk_host_socket_bind(vm.ctx, bind)
        assert rc == -98 or (os.name == 'nt' and rc == -13)
        vm.close(other)
        with socket.create_connection(local, 5) as peer:
            vm.take(READY, listener)
            req = request(2, listener)
            assert accept(vm.ctx, req) == 0
            child = req.result_token
            assert arm(vm.ctx, request(14, child, flags=IN | OUT)) == 0
            assert option(vm, child, REUSEADDR) == 1
            option(vm, child, LINGER, enabled)
            assert option(vm, child, LINGER) == enabled
            vm.close(child)
            try:
                assert peer.recv(1) == b'' and not enabled
            except ConnectionResetError:
                assert enabled


def pending_error():
    with endpoint() as (vm, token):
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            dest = address(unused.getsockname()[1])
        assert connect(vm.ctx, request(6, token, addr=dest)) == -115
        assert vm.take(READY, token).mask & 8
        option(vm, token, 65535, error=-92)
        option(vm, token, ERROR, 0, error=-92)
        option(vm, token, REUSEADDR)
        assert option(vm, token, ERROR) == 111
        assert option(vm, token, ERROR) == 0


roundtrip(1)
roundtrip(2)
byte_options(1)
byte_options(2)
abortive(0)
abortive(1)
pending_error()
wait_contexts()
print('PASS Host socket option readback, rejection, exclusive bind, linger FIN/RST and SO_ERROR')
