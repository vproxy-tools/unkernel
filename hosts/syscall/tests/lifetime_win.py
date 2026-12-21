# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Drive simultaneous AFD and file workloads through one real Windows IOCP."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import faulthandler
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import threading

from events import CLOSED, IN, READY, arm, request, wait_contexts
from file import (BEFORE_DELIVERY, CAPACITY, FILE, FILE_IRQ, GATED, LIMIT, SOCKET,
                  SOCKET_IRQ, gate, inspect, wait_count)
from file_win import check, exclusive
from handles import create, lib, os_count
from paths import OBJECTS
from read_win import INFLIGHT, PACKETS
from reads import READ
from writes import APPEND, RDWR, WRITE, WriteVM


def socket_events(vm, kind, tokens):
    remaining = set(tokens)
    while remaining:
        for e in vm.events(7):
            assert e.kind == kind and e.token in remaining
            remaining.remove(e.token)
            if kind == READY:
                assert e.edges == IN and e.mask & IN
            else:
                assert not e.edges and not e.mask
    assert not vm.ctx.events.count()


def close_network(vm, tokens):
    pending = []
    for token in tokens:
        rc = lib.uk_host_socket_close(vm.ctx, request(3, token))
        assert rc in (0, 1)
        if rc:
            pending.append(token)
    if pending:
        socket_events(vm, CLOSED, pending)
    return len(pending)


def endpoints(vm, count, first=False):
    result = {}
    for i in range(count):
        token = vm.first_socket(2) if first and not i else create(vm.ctx, 2)
        result[token] = vm.bind(token)
        if first and not i:
            vm.start(token)
        else:
            assert not arm(vm.ctx, request(14, token, flags=IN))
    return result


def receive(vm, tokens, tag):
    socket_events(vm, READY, tokens)
    buf = c.create_string_buffer(9)
    for token in tokens:
        req = request(10, token, output=c.addressof(buf), length=len(buf))
        assert lib.uk_host_socket_recv(vm.ctx, req) == len(buf)
        assert buf.raw == bytes([tag]) + token.to_bytes(8, 'little')


def send(peer, sockets, tag):
    for token, addr in sockets.items():
        packet = bytes([tag]) + token.to_bytes(8, 'little')
        assert peer.sendto(packet, addr) == len(packet)


def submit(vm, token, base, expected):
    pending = {}
    # Preserve a read-only prefix, then write disjoint records. No result
    # ordering is implied by worker, file or completion queue scheduling.
    for i in range(inspect(vm.ctx, CAPACITY)):
        if i % 2:
            data = (base + i).to_bytes(4, 'little') * 128
            ident = vm.put(WRITE, token, data, offset=len(expected))
            expected.extend(data)
            pending[ident] = (len(data), b'')
        else:
            off = (base + i) % 256
            ident = vm.issue(READ, 512, token=token, offset=off)
            pending[ident] = (512, bytes(expected[off:off + 512]))
    return pending


def collect(vm, pending):
    while pending:
        ident, rc, data = vm.take()
        assert (rc, data) == pending.pop(ident)
    assert not inspect(vm.ctx, INFLIGHT)
    assert not vm.ctx.files.count()


def pressure(path, rounds):
    vm = WriteVM(FILE | SOCKET)
    vm.pressure()
    ctx = vm.ctx
    expected = bytearray(bytes(range(256)) * 4)
    path.write_bytes(expected)
    token = vm.open(path, flags=RDWR)
    sockets = endpoints(vm, 24, first=True)
    check(vm, 1, 1, 1, 1)
    assert inspect(ctx, CAPACITY) == 8 and inspect(ctx, LIMIT) == 2
    barrier = threading.Barrier(2, timeout=5)

    def network():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            for turn in range(rounds):
                send(peer, sockets, 2 * turn)
                barrier.wait()  # Both queues are busy before either starts draining.
                receive(vm, sockets, 2 * turn)
                # Closing a subset interrupts pending polls. Immediately
                # replace the sockets while file requests continue.
                retired = list(sockets)[:6]
                close_network(vm, retired)
                for old in retired:
                    del sockets[old]
                replacements = endpoints(vm, len(retired))
                assert set(replacements).isdisjoint(retired)
                sockets.update(replacements)
                send(peer, sockets, 2 * turn + 1)
                receive(vm, sockets, 2 * turn + 1)
                barrier.wait()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(network)
        try:
            for turn in range(rounds):
                jobs = submit(vm, token, 64 * turn, expected)
                barrier.wait()
                collect(vm, jobs)
                for batch in range(1, 8):
                    collect(vm, submit(vm, token, 64 * turn + batch * 8, expected))
                barrier.wait()
        except threading.BrokenBarrierError:
            future.result()
            raise
        future.result()
    assert inspect(ctx, PACKETS) == 64 * rounds
    assert all(mask and not mask & ~(FILE_IRQ | SOCKET_IRQ) for mask in vm.masks)
    assert any(mask & FILE_IRQ for mask in vm.masks) and any(mask & SOCKET_IRQ for mask in vm.masks)
    check(vm, 1, 1, 1, 1)
    # Last file closes while every socket still owns an AFD request.
    vm.close_file(token)
    assert not (inspect(ctx, OBJECTS) - 1)
    exclusive(path)
    assert path.read_bytes() == expected
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        send(peer, sockets, 254)
        receive(vm, sockets, 254)
    close_network(vm, sockets)
    vm.finish()
    wait_contexts()


def sockets_first(path):
    vm = WriteVM(FILE | SOCKET)
    vm.pressure()
    ctx = vm.ctx
    sockets = endpoints(vm, 16, first=True)
    expected = bytearray(bytes(range(256)) * 4)
    path.write_bytes(expected)
    token = vm.open(path, flags=RDWR | APPEND)
    check(vm, 1, 1, 1, 1)
    assert not gate(ctx, BEFORE_DELIVERY)
    try:
        jobs = submit(vm, token, 0, expected)
        wait_count(ctx, GATED, 8)
        # Only a held completion still owns a submission slot.
        vm.issue(READ, 1, token=token, error=-11)
        assert inspect(ctx, INFLIGHT) == 8 and inspect(ctx, PACKETS) == 8
        # First ARM submits immediately. No readiness has intervened, so
        # each original request needs a matching asynchronous close.
        assert close_network(vm, sockets) == len(sockets)
        assert inspect(ctx, GATED) == 8
        assert not ctx.files.count()
    finally:
        assert not gate(ctx, 0)
    collect(vm, jobs)
    assert vm.read(token, 0, len(expected)) == expected
    assert inspect(ctx, PACKETS) == 9
    vm.close_file(token)
    exclusive(path)
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    faulthandler.dump_traceback_later(45, exit=True)
    with TemporaryDirectory() as tmp:
        leaf = Path(tmp) / 'pressure'
        pressure(leaf, 1)  # Initialize Winsock and Python thread handles.
        before = os_count()
        pressure(leaf, 16)
        sockets_first(leaf)
        after = os_count()
        assert before == after, (before, after)
        print(f'PASS Windows IOCP 1024 file packets, 768 UDP deliveries, both last closes, handles {before}/{after}')
    faulthandler.cancel_dump_traceback_later()
