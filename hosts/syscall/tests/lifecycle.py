# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Stress teardown using real socket monitors and the Host table lifecycle."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import faulthandler
import os
import socket
import threading
import time

from events import CLOSED, IN, INIT, OUT, READY, VM, arm, contexts, request, wait_contexts
from handles import allow_many_handles, create, inspect, lib, os_count, posix_sockets, stop, u32

VMS, SOCKETS = 4, 81


def endpoints():
    if os.name == 'posix':
        return len(posix_sockets())
    # The Windows owner tables count bound IPv4 endpoints only. Each row
    # ends in the PID. TCP_TABLE_OWNER_PID_ALL also includes listeners.
    api = c.windll.iphlpapi
    total = 0
    for get, kind, width in ((api.GetExtendedTcpTable, 5, 6), (api.GetExtendedUdpTable, 1, 3)):
        size = u32()
        data = None
        while True:
            rc = get(data, c.byref(size), False, socket.AF_INET, kind, 0)
            if not rc:
                break
            assert rc == 122, rc  # ERROR_INSUFFICIENT_BUFFER
            data = (u32 * ((size.value + 3) // 4))()
        total += sum(data[i * width] == os.getpid() for i in range(1, data[0] + 1))
    return total


def pop(vm):
    vm.irq.clear()
    events = vm.ctx.events.read()
    return events[0] if events else None


def startup(pool):
    entered, release, returned = threading.Event(), threading.Event(), threading.Event()

    class Paused(VM):
        def notify(self, cookie, mask):
            self.masks.append(mask)
            entered.set()
            if release.wait(5):
                returned.set()

    vm = Paused()
    create(vm.ctx, 2, error=-115)
    try:
        # Hold the initializer inside the provider notification while the
        # first ARM queues a second task. Stop cannot wait for this callback.
        assert entered.wait(5) and pop(vm).kind == INIT
        token = create(vm.ctx, 2)
        req = request(14, token, flags=IN | OUT)
        assert arm(vm.ctx, req) == -115
        pool.submit(stop, vm.ctx).result(timeout=2)
        assert arm(vm.ctx, req) == -108
        create(vm.ctx, 2, error=-108)
        finished = pool.submit(vm.finish)
        assert not vm.destroyed.wait(0.02)
    finally:
        release.set()
    finished.result(timeout=5)
    wait_contexts()
    assert returned.is_set() and vm.masks == [1 << 15]


def nested():
    from handles import Request, ptr

    listen, accept, shutdown = lib.uk_host_socket_listen, lib.uk_host_socket_accept, lib.uk_host_socket_shutdown
    for fn in (listen, accept, shutdown):
        fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64
    HUP, RDHUP = 16, 8192
    calls = []

    class Inner(VM):
        def notify(self, cookie, mask):
            if calls:
                calls.append(threading.get_ident())
                outer.finish()
            super().notify(cookie, mask)

    class Outer(VM):
        def notify(self, cookie, mask):
            calls.append(threading.get_ident())
            if shutdown(inner.ctx, request(8, token, value=1)) == 0:
                super().notify(cookie, mask)

    inner, outer = Inner(), Outer()
    inner.start(inner.first_socket(), initial=0)

    def until_ready(fn, req):
        deadline = time.monotonic() + 5
        while (rc := fn(inner.ctx, req)) == -11:
            assert time.monotonic() < deadline
            time.sleep(0.001)
        assert rc == 0, rc

    # Confirm the FIN on the same socket before its first ARM. With the
    # read side finished and no writes pending, the monitor has no data or
    # FIN subscription that could race the synchronous shutdown notification.
    listener = create(inner.ctx)
    addr = inner.bind(listener)
    assert listen(inner.ctx, request(5, listener, value=1)) == 0
    with socket.create_connection(addr, 5) as peer:
        peer.shutdown(socket.SHUT_WR)
        req = request(2, listener)
        until_ready(accept, req)
        token = req.result_token
        byte = c.c_ubyte()
        until_ready(lib.uk_host_socket_recv, request(10, token, output=c.addressof(byte), length=1))
        req = request(14, token, flags=IN | OUT)
        assert arm(inner.ctx, req) == 0 and req.mask == IN | OUT | RDHUP
        # The outer callback shuts down the other half. The inner callback
        # must release the outer VM before returning to this same thread.
        create(outer.ctx, 2, error=-115)
        outer.wait()
        assert outer.destroyed.is_set() and len(calls) == 2 and calls[0] == calls[1]
        assert inner.take(READY, token).edges == HUP
    inner.finish()
    wait_contexts()


def reuse():
    vm = VM()
    old = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        for i in range(64):
            token = create(vm.ctx, 2) if old else vm.first_socket(2)
            if not old:
                vm.start(token)
            else:
                assert old != token
                assert arm(vm.ctx, request(14, old, flags=IN)) == -9
                assert arm(vm.ctx, request(14, token, flags=IN | OUT)) == 0
            addr = vm.bind(token)
            if i % 2:
                peer.sendto(b'x', addr)
            rc = lib.uk_host_socket_close(vm.ctx, request(3, token))
            assert rc in (0, 1) and inspect(vm.ctx, token) == -9
            if rc:
                # A new socket must survive delivery of the old CLOSE_DONE.
                spare = create(vm.ctx, 2)
                assert spare != token and inspect(vm.ctx, token) == -9
                deadline = time.monotonic() + 5
                while True:
                    ev = pop(vm)
                    if not ev:
                        assert vm.irq.wait(deadline - time.monotonic())
                        continue
                    assert ev.token == token
                    if ev.kind == CLOSED:
                        break
                    assert ev.kind == READY and ev.edges == IN
                assert inspect(vm.ctx, spare) == 1
                vm.close(spare)
            # An edge published before a synchronous close remains in the ring.
            while ev := pop(vm):
                assert not rc and ev.kind == READY and ev.token == token and ev.edges == IN
            assert inspect(vm.ctx, 0) == 0
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(addr)
            old = token
    vm.finish()
    wait_contexts()


def parallel(pool, peer, failure=False):
    barrier = threading.Barrier(VMS, timeout=5)

    def start(vm):
        barrier.wait()
        first = vm.first_socket(2)
        vm.start(first, failure=-12 if failure else 0)
        vm.tokens = [first]
        if not failure:
            for _ in range(SOCKETS - 1):
                token = create(vm.ctx, 2)
                assert arm(vm.ctx, request(14, token, flags=IN | OUT)) == 0
                vm.tokens.append(token)
            for token in vm.tokens[::3]:
                peer.sendto(b'x', vm.bind(token))
            vm.wait()

    def activity(vm):
        barrier.wait()
        if not failure:
            for token in vm.tokens[2::3]:
                assert arm(vm.ctx, request(14, token, flags=IN)) in (0, -108)
                assert lib.uk_host_socket_close(vm.ctx, request(3, token)) in (0, 1)

    def halt(vm):
        barrier.wait()
        stop(vm.ctx)
        assert arm(vm.ctx, request(14, vm.tokens[0], flags=IN)) == -108
        create(vm.ctx, 2, error=-108)

    def finish(vm):
        vm.finish()
        return len(vm.masks)

    vms = [VM() for _ in range(VMS)]
    before = endpoints()
    list(pool.map(start, vms))
    assert contexts() == VMS
    live = VMS * (1 if failure else SOCKETS)
    assert len({token for vm in vms for token in vm.tokens}) == live
    # All three backends wake without an additional control connection.
    bound = 0 if failure else VMS * len(range(0, SOCKETS, 3))
    delta = endpoints() - before
    assert delta == (bound if os.name == 'nt' else live), (delta, live, bound)
    active = os_count()
    if not failure:
        # Mix data, pending polls and pending CLOSE_DONE without reading the ring.
        for vm in vms:
            for token in vm.tokens[1::3]:
                assert lib.uk_host_socket_close(vm.ctx, request(3, token)) in (0, 1)
    barrier = threading.Barrier(2 * VMS, timeout=5)
    activity_calls = [pool.submit(activity, vm) for vm in vms]
    halt_calls = [pool.submit(halt, vm) for vm in vms]
    # Wait for all business calls and request_stop before detach.
    for task in activity_calls + halt_calls:
        task.result()
    masks = list(pool.map(finish, vms))
    wait_contexts()
    assert masks == [len(vm.masks) for vm in vms]
    # A later round must not count a leftover endpoint as part of its
    # baseline. The VM contexts include asynchronous cleanup after detach.
    remaining = endpoints()
    assert remaining == before, (before, remaining)
    return active


if __name__ == '__main__':
    allow_many_handles()
    faulthandler.dump_traceback_later(45, exit=True)
    assert not contexts()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.1', 0))
        # Initialize both TCP and UDP providers before the baseline. A Python
        # worker also acquires Win32 handles on its first Winsock call.
        # Take both measurements with the pool joined.
        nested()
        with ThreadPoolExecutor(8) as pool:
            parallel(pool, peer)
        before = os_count()
        with ThreadPoolExecutor(8) as pool:
            startup(pool)
            nested()
            reuse()
            for _ in range(5):
                assert parallel(pool, peer, failure=True) >= before + VMS
                active = parallel(pool, peer)
                assert active >= before + VMS * SOCKETS
        deadline = time.monotonic() + 5
        while os_count() != before and time.monotonic() < deadline:
            time.sleep(0.01)
        after = os_count()
        assert before == after, (before, active, after)
    faulthandler.cancel_dump_traceback_later()
    print(f'PASS Host startup, nested detach, stale tokens, concurrent stop, '
          f'contexts={contexts()}, handles={before}/{active}/{after}')
