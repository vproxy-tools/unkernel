# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise IPv6 wire addresses, dual-stack sockets and scope checks."""
from contextlib import contextmanager
import ctypes as c
import errno
import socket
import sys

from events import IN, OUT, READY, VM, arm, request, wait_contexts
from handles import Address, Request, create, inspect, lib, ptr

V4, V6, MAPPED = '127.0.0.1', '::1', '::ffff:127.0.0.1'
listen = lib.uk_host_socket_listen
accept = lib.uk_host_socket_accept
connect = lib.uk_host_socket_connect
getopt = lib.uk_host_socket_getopt
setopt = lib.uk_host_socket_setopt
for fn in (listen, accept, connect, getopt, setopt):
    fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64


def addr(ip, port=0, scope=0):
    v6 = ':' in ip
    wire = Address(10 if v6 else 2, socket.htons(port), scope)
    data = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, ip)
    wire.ip[:len(data)] = data
    return wire


def name(vm, token, peer=False):
    req = request(7, token, value=peer)
    assert lib.uk_host_socket_getname(vm.ctx, req) == 0
    return req.result_address


def only(vm, token, value=None, error=0):
    data = c.c_int(value or 0)
    if value is not None:
        req = request(13, token, protocol=41, option=26, input=c.addressof(data), length=4)
        assert setopt(vm.ctx, req) == error
        if error:
            return
    data.value = -1
    req = request(12, token, protocol=41, option=26, output=c.addressof(data), length=4)
    assert getopt(vm.ctx, req) == error
    assert error or req.copied == 4
    return data.value


@contextmanager
def endpoint(kind):
    vm = VM()
    try:
        token = vm.first_socket(kind, family=10)
        vm.start(token, initial=0 if kind == 1 else OUT)
        assert bytes(name(vm, token)) == bytes(addr('::'))
        assert only(vm, token) == 0
        yield vm, token
    finally:
        vm.finish()


def invalid():
    with endpoint(2) as (vm, token):
        v4 = create(vm.ctx, 2)
        error = -92
        if sys.platform.startswith('linux'):
            with socket.socket(type=socket.SOCK_DGRAM) as ref:
                try:
                    ref.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY)
                except OSError as exc:
                    error = -exc.errno
                else:
                    raise AssertionError("IPv4 unexpectedly accepted IPV6_V6ONLY")
        only(vm, v4, error=error)
        assert lib.uk_host_socket_bind(vm.ctx, request(4, v4, addr=addr(V6))) == -97
        assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=addr(V4))) == -22
        assert lib.uk_host_socket_create(vm.ctx, request(1, type=2, addr=addr(V6))) == -22
        invalid = [(addr(V6, scope=1), -22), (addr(MAPPED, scope=1), -22),
                   (addr('fe80::1'), -22), (addr('fe80::1', scope=0xffffffff), -19),
                   (addr('ff02::1', scope=0xffffffff), -19), (Address(99), -97)]
        for address, error in invalid:
            assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=address)) == error
            assert connect(vm.ctx, request(6, token, addr=address)) == error
        assert bytes(name(vm, token)) == bytes(addr('::'))
        assert only(vm, token, 1) == 1
        assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=addr(MAPPED))) == -22
        assert connect(vm.ctx, request(6, token, addr=addr(MAPPED, 1))) == -101
        assert connect(vm.ctx, request(6, token, addr=addr(V4, 1))) == -97
        assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=addr('::'))) == 0
        only(vm, token, 0, error=-22)
        port = socket.ntohs(name(vm, token).port)
        assert port
        assert lib.uk_host_socket_bind(vm.ctx, request(4, v4, addr=addr(V4, port))) == 0
        assert lib.uk_host_socket_send(vm.ctx, request(9, token, addr=addr(V4, port))) == -101


def scope():
    # Only bind. No multicast packets leave the process. Compare to the OS
    # because some systems disallow binding the group address itself.
    index = next(i for i, key in socket.if_nameindex() if key in ('lo', 'lo0', 'loopback_0'))
    for ip in ('ff02::1', 'fe80::1'):
        with endpoint(2) as (vm, token):
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as ref:
                ref.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                try:
                    ref.bind((ip, 0, 0, index))
                    expected = 0
                    native = ref.getsockname()
                except OSError as e:
                    expected = {errno.EADDRNOTAVAIL: -99, 10049: -99,
                                errno.EACCES: -13, 10013: -13, errno.EINVAL: -22}[e.errno]
            req = request(4, token, addr=addr(ip, scope=index))
            rc = lib.uk_host_socket_bind(vm.ctx, req)
            assert rc == expected, (ip, index, rc, expected)
            if not rc:
                local = name(vm, token)
                assert local.port and bytes(local) == bytes(addr(native[0], socket.ntohs(local.port), native[3]))


def send(vm, token, address, data):
    buf = c.create_string_buffer(data)
    req = request(9, token, addr=address, length=len(data), input=c.addressof(buf))
    assert lib.uk_host_socket_send(vm.ctx, req) == len(data)


def receive(vm, token, data, source=None):
    assert vm.take(READY, token).edges == IN
    buf = c.create_string_buffer(len(data))
    req = request(10, token, output=c.addressof(buf), length=len(buf))
    assert lib.uk_host_socket_recv(vm.ctx, req) == len(data) and buf.raw == data
    if source:
        assert bytes(req.result_address) == bytes(source)


def datagrams():
    with endpoint(2) as (vm, token):
        assert lib.uk_host_socket_bind(vm.ctx, request(4, token, addr=addr('::'))) == 0
        port = socket.ntohs(name(vm, token).port)
        # A single wildcard socket must demultiplex both families.
        for family, ip, wire in ((socket.AF_INET6, V6, V6), (socket.AF_INET, V4, MAPPED)):
            with socket.socket(family, socket.SOCK_DGRAM) as peer:
                peer.settimeout(5)
                peer.bind((ip, 0))
                source = addr(wire, peer.getsockname()[1])
                peer.sendto(b'in', (ip, port))
                receive(vm, token, b'in', source)
                send(vm, token, source, b'back')
                assert peer.recvfrom(10)[0] == b'back'
                send(vm, token, addr(ip, peer.getsockname()[1]), b'explicit')
                assert peer.recvfrom(10)[0] == b'explicit'


def connected(family, ip, wire):
    with endpoint(2) as (vm, token), socket.socket(family, socket.SOCK_DGRAM) as peer:
        peer.settimeout(5)
        peer.bind((ip, 0))
        target = addr(ip, peer.getsockname()[1])
        source = addr(wire, peer.getsockname()[1])
        assert connect(vm.ctx, request(6, token, addr=target)) == 0
        assert bytes(name(vm, token, True)) == bytes(source)
        send(vm, token, Address(), b'connected')
        data, local = peer.recvfrom(10)
        assert data == b'connected' and bytes(name(vm, token)) == bytes(addr(wire, local[1]))
        peer.sendto(b'answer', local)
        receive(vm, token, b'answer', source)
        assert connect(vm.ctx, request(6, token)) == 0
        assert lib.uk_host_socket_getname(vm.ctx, request(7, token, value=1)) == -107
        assert lib.uk_host_socket_send(vm.ctx, request(9, token)) == -89
        send(vm, token, target, b'after')
        data, local = peer.recvfrom(10)
        assert data == b'after' and name(vm, token).port == socket.htons(local[1])


def streams():
    with endpoint(1) as (vm, listener):
        assert listen(vm.ctx, request(5, listener, value=4)) == 0
        port = socket.ntohs(name(vm, listener).port)
        for ip, wire in ((V6, V6), (V4, MAPPED)):
            with socket.create_connection((ip, port), 5) as client:
                assert vm.take(READY, listener).edges == IN
                req = request(2, listener)
                assert accept(vm.ctx, req) == 0 and not req.mask
                child = req.result_token
                assert inspect(vm.ctx, child) == 2
                assert bytes(name(vm, child)) == bytes(addr(wire, port))
                assert bytes(name(vm, child, True)) == bytes(addr(wire, client.getsockname()[1]))
                assert arm(vm.ctx, request(14, child, flags=IN | OUT)) == 0
                client.sendall(b'c')
                receive(vm, child, b'c')
                send(vm, child, Address(), b's')
                assert client.recv(1) == b's'
                vm.close(child)


def client(family, ip, wire):
    with endpoint(1) as (vm, token), socket.socket(family) as server:
        server.settimeout(5)
        server.bind((ip, 0))
        server.listen()
        target = addr(wire, server.getsockname()[1])
        req = request(6, token, addr=target)
        assert connect(vm.ctx, req) in (0, -115)
        with server.accept()[0] as accepted:
            assert vm.take(READY, token).edges == OUT
            assert connect(vm.ctx, req) == 0
            assert bytes(name(vm, token, True)) == bytes(target)
            assert bytes(name(vm, token)) == bytes(addr(wire, accepted.getpeername()[1]))


invalid()
scope()
datagrams()
streams()
for args in ((socket.AF_INET6, V6, V6), (socket.AF_INET, V4, MAPPED)):
    connected(*args)
    client(*args)
wait_contexts()
print('PASS Host IPv6, dual-stack TCP and UDP, mapped peers, scope, V6ONLY and disconnect')
