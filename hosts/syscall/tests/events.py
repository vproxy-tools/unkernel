# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise ARM, IRQ, the shared ring and teardown through the actual desktop library."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import socket
import threading
import time

from handles import (CLOSED, INIT, READY, Address, Irq, Request, context, create,
                     detach, inspect, lib, os_count, ptr, stop, u32)

IN, OUT = 1, 4
# Linux MSG_* values are independent of the host's socket constants.
PEEK, TRUNC, DONTWAIT, NOSIGNAL, MORE = 2, 32, 64, 0x4000, 0x8000
arm = lib.uk_host_socket_arm
monitor = lib.uk_host_socket_monitor
inject = lib.uk_host_socket_fail_start
contexts = lib.uk_host_socket_contexts
contexts.argtypes, contexts.restype = [], u32
arm.argtypes, arm.restype = [ptr, c.POINTER(Request)], c.c_int64
monitor.argtypes = [ptr]
inject.argtypes = [ptr, c.c_int32]


def request(op, token=0, **kwargs):
    return Request(c.sizeof(Request), 1, op, token, **kwargs)


def wait_contexts(expected=0):
    deadline = time.monotonic() + 5
    while contexts() != expected:
        assert time.monotonic() < deadline, (contexts(), expected)
        time.sleep(0.001)


class VM:
    def __init__(self, index=0):
        self.irq = threading.Event()
        self.destroyed = threading.Event()
        self.destroy_on_irq = False
        self.masks = []
        self.callback = Irq(self.notify)
        self.ctx = context(notify=self.callback, index=index)

    def notify(self, cookie, mask):
        self.masks.append(mask)
        if self.destroy_on_irq:
            self.finish()
        self.irq.set()

    def finish(self):
        stop(self.ctx)
        detach(self.ctx)
        self.destroyed.set()

    def wait(self):
        assert self.irq.wait(5), 'missing notification'
        self.irq.clear()
        assert self.masks[-1] == 1 << 15

    def events(self, limit=1):
        ring = self.ctx.events
        if not ring.more:
            self.wait()
        while not (items := ring.read(limit)):
            if not ring.more:
                self.wait()
        assert all(not e.reserved for e in items)
        return items

    def take(self, kind, token=0):
        event, = self.events()
        assert (event.kind, event.token) == (kind, token), (event.kind, event.token, kind, token)
        return event

    def first_socket(self, kind=1, family=2, error=0):
        create(self.ctx, kind, family=family, error=-115)
        self.take(INIT)
        return create(self.ctx, kind, family=family, error=error)

    def start(self, token, failure=0, initial=OUT):
        req = request(14, token, flags=IN | OUT)
        assert monitor(self.ctx) == 0
        if failure:
            assert inject(self.ctx, failure) == 0
        assert arm(self.ctx, req) == -115
        self.take(INIT)
        assert monitor(self.ctx) == (failure or 1)
        assert arm(self.ctx, req) == failure
        if not failure:
            assert req.seq and req.mask == initial

    def close(self, token):
        rc = lib.uk_host_socket_close(self.ctx, request(3, token))
        assert rc in (0, 1) and inspect(self.ctx, token) == -9
        if rc:
            self.take(CLOSED, token)

    def bind(self, token):
        addr = Address(2)
        addr.ip[:4] = socket.inet_aton('127.0.0.1')
        assert lib.uk_host_socket_bind(self.ctx, request(4, token, addr=addr)) == 0
        name = request(7, token)
        assert lib.uk_host_socket_getname(self.ctx, name) == 0
        return '127.0.0.1', socket.ntohs(name.result_address.port)


def check_edges():
    vm = VM()
    ctx = vm.ctx
    create(ctx, 2, error=-115)
    # Direct use may race the provider task. It must never initialize a
    # second provider or use its partially initialized state.
    direct = request(1, addr=Address(2), type=2)
    rc = lib.uk_host_socket_create(ctx, direct)
    assert rc in (-115, 0)
    vm.take(INIT)
    if not rc:
        vm.close(direct.result_token)
    token = create(ctx, 2)
    assert arm(ctx, request(14, token, flags=8)) == -22
    assert arm(ctx, request(14, 0, flags=IN)) == -9
    vm.start(token)
    addr = vm.bind(token)
    seq = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        for data in (b'', b'payload') * 10:
            peer.sendto(data, addr)
            ev = vm.take(READY, token)
            assert ev.seq > seq and ev.edges == IN and ev.mask == IN | OUT
            peek = request(10, token, flags=PEEK)
            assert lib.uk_host_socket_recv(ctx, peek) == 0
            assert peek.seq > ev.seq and peek.mask & IN and peek.packet_len == len(data)
            recv = request(10, token)
            assert lib.uk_host_socket_recv(ctx, recv) == 0
            assert recv.seq > peek.seq and recv.mask == OUT
            assert lib.uk_host_socket_recv(ctx, recv) == -11 and recv.mask == OUT
            seq = recv.seq
    vm.close(token)
    assert inspect(ctx, 0) == 0 and monitor(ctx) == 1
    vm.finish()


def check_parallel():
    vm = VM()
    tokens = [vm.first_socket(2)] + [create(vm.ctx, 2) for _ in range(7)]

    def register(token):
        return arm(vm.ctx, request(14, token, flags=IN | OUT))

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(register, tokens))
        assert -115 in results and set(results) <= {-115, 0}
        vm.take(INIT)
        assert not any(pool.map(register, tokens))
    assert monitor(vm.ctx) == 1
    # A published edge is immutable, even if a synchronous receive has
    # already supplied the consumer with a newer sequence and mask.
    addresses = [vm.bind(token) for token in tokens]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        for addr in addresses:
            peer.sendto(b'x', addr)
        vm.wait()
        deadline = time.monotonic() + 5
        for token in tokens:
            probe = request(11, token)
            while lib.uk_host_socket_readable_bytes(vm.ctx, probe) != 1:
                assert time.monotonic() < deadline
                time.sleep(0.001)
        vm.ctx.events.wait_count(len(tokens))
        recv = request(10, tokens[0])
        assert lib.uk_host_socket_recv(vm.ctx, recv) == 0 and recv.mask == OUT
        # A second edge for this token must not overwrite the published first.
        peer.sendto(b'y', addresses[0])
        vm.ctx.events.wait_count(len(tokens) + 1)
        remaining = set(tokens)
        for event in vm.ctx.events.read(len(tokens)):
            assert event.kind == READY and event.edges == IN and event.mask == IN | OUT
            remaining.remove(event.token)
            if event.token == tokens[0]:
                assert event.seq < recv.seq
        assert not remaining and vm.ctx.events.more
        latest = vm.take(READY, tokens[0])
        assert latest.seq > recv.seq and latest.edges == IN and latest.mask == IN | OUT
        assert not vm.ctx.events.more
    assert len(vm.masks) == 3
    # Stop with active subscriptions. No further ring access required.
    vm.finish()


def check_competing_io():
    vm = VM()
    token = vm.first_socket(2)
    vm.start(token)
    addr = vm.bind(token)
    barrier = threading.Barrier(3, timeout=5)

    def receive():
        buf = c.c_ubyte()
        req = request(10, token, output=c.addressof(buf), length=1)
        barrier.wait()
        rc = lib.uk_host_socket_recv(vm.ctx, req)
        return rc, req.seq, req.mask, buf.value

    def send():
        req = request(9, token, addr=dest, input=c.addressof(byte), length=1)
        barrier.wait()
        assert lib.uk_host_socket_send(vm.ctx, req) == 1 and req.mask & OUT
        return req.seq

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, ThreadPoolExecutor(3) as pool:
        peer.bind(('127.0.0.1', 0))
        peer.settimeout(5)
        dest = Address(2, socket.htons(peer.getsockname()[1]))
        dest.ip[:4] = socket.inet_aton('127.0.0.1')
        seq = 0
        for i in range(32):
            byte = c.c_ubyte(i)
            peer.sendto(bytes(byte), addr)
            ev = vm.take(READY, token)
            assert ev.seq > seq and ev.edges == IN and ev.mask == IN | OUT
            # A recheck while readable observes the level without inventing
            # a second rising edge. Exactly one reader can consume this byte.
            req = request(14, token, flags=IN | OUT)
            assert arm(vm.ctx, req) == 0 and req.mask == IN | OUT
            left, right, writer = pool.submit(receive), pool.submit(receive), pool.submit(send)
            miss, hit = sorted((left.result(), right.result()))
            sent = writer.result()
            assert peer.recvfrom(2) == (bytes(byte), addr)
            assert miss[0] == -11 and hit[0] == 1 and hit[3] == i
            assert miss[2] == hit[2] == OUT and miss[1] > hit[1] > req.seq
            assert sent > req.seq and sent not in (miss[1], hit[1])
            seq = max(miss[1], sent)
    assert len(vm.masks) == 34
    vm.close(token)
    vm.finish()


def check_callback_release(provider):
    vm = VM()
    if provider:
        vm.destroy_on_irq = True
        create(vm.ctx, 2, error=-115)
    else:
        token = vm.first_socket(2)
        vm.start(token)
        addr = vm.bind(token)
        vm.destroy_on_irq = True
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.sendto(b'x', addr)
            assert vm.destroyed.wait(5), 'event thread did not finish detach'
    assert vm.destroyed.wait(5), 'callback joined itself'
    vm.wait()


if __name__ == '__main__':
    check_edges()
    check_parallel()
    check_competing_io()
    wait_contexts()
    before = os_count()
    vm = VM()
    vm.start(vm.first_socket(2), failure=-12)
    vm.finish()
    check_callback_release(True)
    check_callback_release(False)
    for _ in range(20):
        vm = VM()
        token = vm.first_socket(2)
        assert arm(vm.ctx, request(14, token, flags=IN | OUT)) == -115
        vm.finish()
    # Shutdown during startup or from inside the IRQ defers OS cleanup.
    wait_contexts()
    deadline = time.monotonic() + 5
    while os_count() != before and time.monotonic() < deadline:
        time.sleep(0.01)
    assert os_count() == before, (before, os_count())
    print('PASS Host lazy ARM, IRQ, UDP one-shot rearm, failure and concurrent teardown')
