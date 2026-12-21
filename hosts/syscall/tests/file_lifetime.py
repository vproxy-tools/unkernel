# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise final close, cancellation and detached file jobs under shared load."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes as c
import faulthandler
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import threading
import time

from concurrency import CREATE, starts
from events import IN, READY, contexts, request, wait_contexts
from file import (BEFORE_DELIVERY, BEFORE_IO, BUSY, CANCEL, DONE, FILE, GATED, LIMIT,
                  SOCKET, cancel, file_request, gate, inspect, wait_count)
from handles import MANY, allow_many_handles, lib, no_free_fds, os_count
from paths import CLOSE, CLOSING, DIRECTORY, OBJECTS, calls, target
from writes import AFTER_APPEND, APPEND, RDWR, TRUNC, UPDATE_POS, WRITE, WriteVM

BEFORE_CLOSE = 5
HANDLE_PEAK = 19
ORDINARY = APPEND | UPDATE_POS

if os.name == 'nt':
    from file_win import exclusive
else:
    def exclusive(path, busy=False):
        # Advisory flock cannot detect arbitrary open descriptions. Check
        # the device and inode of every live process descriptor instead.
        wanted = path.stat()
        count = 0
        for name in os.listdir('/dev/fd'):
            try:
                count += os.path.samestat(os.fstat(int(name)), wanted)
            except OSError:
                pass  # The enumeration handle is already closed.
        assert count == int(busy), (path, count, busy)
        if not busy:
            with path.open('r+b'):
                pass


@contextmanager
def paused_close(ctx):
    # Keep this watchdog independent of both I/O paths. A timeout may
    # unblock the tested operation but can never count as progress.
    expired = threading.Event()

    def timeout():
        expired.set()
        gate(ctx, 0)

    assert not gate(ctx, BEFORE_CLOSE)
    watchdog = threading.Timer(10, timeout)
    watchdog.start()
    try:
        yield
    finally:
        watchdog.cancel()
        watchdog.join()
        assert not gate(ctx, 0)
        assert not expired.is_set(), 'timed out waiting for progress before final CLOSE'


def pressure(root):
    # Grow several independent tables and keep them live across final close.
    allow_many_handles()
    common, last = root / 'common', root / 'last'
    common.write_bytes(b'shared')
    last.write_bytes(b'held')
    vms = [WriteVM(FILE | SOCKET) for _ in range(8)]
    owner = vms[0]
    token = owner.open(last, flags=RDWR | APPEND)
    files = set()
    count = MANY // len(vms)
    for vm in vms:
        files.update(vm.open(common) for _ in range(count))
        assert (inspect(vm.ctx, OBJECTS) - 1) == count + (vm is owner)
        assert inspect(vm.ctx, HANDLE_PEAK) >= count
    assert len(files) == MANY and token not in files
    extra = WriteVM()
    assert inspect(extra.ctx, HANDLE_PEAK) == (4 if os.name == 'nt' else 2), inspect(extra.ctx, HANDLE_PEAK)
    ctx = owner.ctx
    with paused_close(ctx):
        ident = owner.send(CLOSE, token=token)
        wait_count(ctx, GATED, 1)
        exclusive(last, busy=True)
        other = extra.open(common)
        udp = owner.first_socket(2)
        assert len(files | {other, udp, token}) == MANY + 3
        extra.send(CLOSE, token=token, error=-9)
        owner.send(CLOSE, token=other, error=-9)
        owner.send(CLOSE, token=udp, error=-9)
        assert lib.uk_host_socket_close(ctx, request(3, token)) == -9
        assert inspect(ctx, CLOSING) == 1 and not inspect(ctx, DONE)
    assert owner.result() == (ident, 0, 0, 0, 0)
    exclusive(last)
    extra.close_file(other)
    assert inspect(extra.ctx, HANDLE_PEAK) == (7 if os.name == 'nt' else 4), inspect(extra.ctx, HANDLE_PEAK)
    extra.finish()
    wait_contexts(len(vms))
    owner.close(udp)
    owner.close_file(owner.open(last, flags=RDWR | APPEND))
    exclusive(last)
    for vm in vms:
        vm.finish()
    wait_contexts()


def provider_start(root):
    path = root / 'provider'
    path.write_bytes(b'warmup')
    vm = WriteVM(FILE | SOCKET)
    for _ in range(96):
        vm.open(path)
    assert not starts(vm.ctx, CREATE)
    attempts = 0
    if os.name == 'posix':
        # Report each failed initialization once, then allow a fresh attempt.
        with no_free_fds():
            for attempts in (1, 2):
                vm.first_socket(2, error=-24)
                assert starts(vm.ctx, CREATE) == attempts
    token = vm.first_socket(2)
    assert starts(vm.ctx, CREATE) == attempts + 1
    assert inspect(vm.ctx, HANDLE_PEAK) == 4 + 97 * (2 if os.name == 'nt' else 1)
    vm.close(token)
    vm.finish()
    wait_contexts()
    vm = WriteVM(SOCKET)
    assert not inspect(vm.ctx, HANDLE_PEAK)
    vm.close(vm.first_socket(2))
    assert inspect(vm.ctx, HANDLE_PEAK) == 3
    vm.finish()
    wait_contexts()


def traffic(vm, udp, address, barrier):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.settimeout(5)
        peer.bind(('127.0.0.1', 0))
        for i in range(24):
            barrier.wait()
            data = b'udp' + bytes([i])
            assert peer.sendto(data, address) == len(data)
            assert vm.take(READY, udp).edges == IN
            buf = c.create_string_buffer(len(data))
            req = request(10, udp, output=c.addressof(buf), length=len(buf))
            assert lib.uk_host_socket_recv(vm.ctx, req) == len(data)
            assert buf.raw == data
            reply = request(9, udp, addr=req.result_address, input=c.addressof(buf), length=len(buf))
            assert lib.uk_host_socket_send(vm.ctx, reply) == len(data)
            assert peer.recvfrom(32) == (data, address)


def delayed(root):
    vm = WriteVM(FILE | SOCKET)
    ctx = vm.ctx
    udp = vm.first_socket(2)
    vm.start(udp)
    address = vm.bind(udp)
    path = root / 'delayed'
    token = vm.create(path, RDWR | APPEND | TRUNC)
    assert vm.write(token, b'pending', flags=ORDINARY) == 7
    with paused_close(ctx):
        closing = vm.send(CLOSE, token=token)
        wait_count(ctx, GATED, 1)
        assert cancel(ctx, file_request(CANCEL, closing)) == -114
        vm.send(CLOSE, token=token, error=-9)
        exclusive(path, busy=True)
        other = vm.create(root / 'independent')
        # Neither side can finish its workload before the other starts.
        barrier = threading.Barrier(2, timeout=5)
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(traffic, vm, udp, address, barrier)
            for i in range(24):
                barrier.wait()
                data = bytes([i]) * 4096
                vm.write(other, data, offset=i * len(data))
                assert vm.read(other, i * len(data), len(data)) == data
                assert inspect(ctx, GATED) == 1
            task.result(timeout=5)
        vm.close_file(other)  # Only the first close is held.
        vm.close(udp)
        assert inspect(ctx, BUSY) == inspect(ctx, CLOSING) == (inspect(ctx, OBJECTS) - 1) == 1
        assert not ctx.files.count()
    assert vm.result() == (closing, 0, 0, 0, 0)
    exclusive(path)
    assert path.read_bytes() == b'pending'
    directory = root / 'empty'
    directory.mkdir()
    token = vm.open(directory, flags=DIRECTORY)
    with paused_close(ctx):
        closing = vm.send(CLOSE, token=token)
        wait_count(ctx, GATED, 1)
        assert (inspect(ctx, OBJECTS) - 1) == 1 and not inspect(ctx, DONE)
    assert vm.result() == (closing, 0, 0, 0, 0)
    directory.rmdir()
    vm.finish()
    wait_contexts()


def races(root):
    vm = WriteVM()
    vm.pressure()
    path = root / 'races'
    ctx = vm.ctx
    limit = inspect(ctx, LIMIT)
    with ThreadPoolExecutor(4) as pool:
        for turn in range(16):
            token = vm.create(path, RDWR | APPEND | TRUNC)
            assert not gate(ctx, BEFORE_IO)
            try:
                pending = {}
                for i in range(limit + 1):
                    data = bytes([turn, i])
                    ident = vm.put(WRITE, token, data, flags=ORDINARY)
                    pending[ident] = data
                wait_count(ctx, GATED, limit)
                # Two independent CLOSE submissions, queued cancellation
                # and a worker taking the same job all compete.
                barrier = threading.Barrier(4, timeout=5)

                def compete(call, arg):
                    barrier.wait()
                    return call(ctx, arg)

                closes = {}
                for _ in range(2):
                    req = target(CLOSE, vm.next_id, token=token)
                    vm.next_id += 1
                    closes[req.id] = pool.submit(compete, calls[CLOSE], req)
                revoke = pool.submit(compete, cancel, file_request(CANCEL, ident))
                release = pool.submit(compete, gate, 0)
                assert not release.result(timeout=5)
                results = {k: f.result(timeout=5) for k, f in closes.items()}
                assert sorted(results.values()) == [-9, 0], results
                closing = next(k for k, rc in results.items() if rc == 0)
                rc = revoke.result(timeout=5)
                if not rc:
                    del pending[ident]
                else:
                    assert rc == -114
            finally:
                assert not gate(ctx, 0)
            order = []
            while pending:
                got, count, obj, end, flags = vm.result()
                assert (count, obj, flags) == (2, 0, 0)
                order.append((end, pending.pop(got)))
            assert vm.result() == (closing, 0, 0, 0, 0)
            exclusive(path)
            assert sorted(end for end, _ in order) == list(range(2, 2 * len(order) + 1, 2))
            assert path.read_bytes() == b''.join(data for _, data in sorted(order))
            assert not inspect(ctx, BUSY) and not (inspect(ctx, OBJECTS) - 1)
            assert not ctx.files.count()
    vm.finish()
    wait_contexts()


def rebuild(root, stage):
    old = WriteVM(FILE | SOCKET)
    ctx = old.ctx
    old.start(old.first_socket(2))
    path = root / 'old'
    token = old.create(path, RDWR | APPEND | TRUNC)
    assert not gate(ctx, stage)
    try:
        if stage != BEFORE_CLOSE:
            old.put(WRITE, token, b'old', flags=ORDINARY)
        old.send(CLOSE, token=token)
        wait_count(ctx, GATED, 1)
        exclusive(path, busy=True)
        shutdown = threading.Thread(target=old.finish, daemon=True)
        shutdown.start()
        shutdown.join(5)
        assert old.destroyed.is_set() and not shutdown.is_alive()
        assert inspect(ctx, GATED) == (inspect(ctx, OBJECTS) - 1) == 1
        before = list(old.masks)
        # Reuse request IDs before the previous VM's worker can release
        # its handles. Its token must stay stale.
        fresh = WriteVM(FILE | SOCKET)
        assert contexts() == 2
        new = fresh.create(root / 'new', RDWR | APPEND | TRUNC)
        assert new != token
        fresh.send(CLOSE, token=token, error=-9)
        assert fresh.write(new, b'new', flags=ORDINARY) == 3
        assert fresh.read(new, 0, 32) == b'new'
        assert inspect(ctx, GATED) == 1
    finally:
        assert not gate(ctx, 0)
    wait_contexts(1)
    exclusive(path)
    expected = b'old' if stage in (AFTER_APPEND, BEFORE_DELIVERY) else b''
    assert path.read_bytes() == expected and before == old.masks
    assert not fresh.ctx.files.count()
    assert fresh.read(new, 0, 32) == b'new'
    fresh.close_file(new)
    fresh.finish()
    wait_contexts()


if __name__ == '__main__':
    faulthandler.dump_traceback_later(45, exit=True)
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        delayed(root)  # Initialize providers before counting process handles.
        before = os_count()
        provider_start(root)
        pressure(root)
        delayed(root)
        races(root)
        for stage in (BEFORE_IO, BEFORE_DELIVERY, AFTER_APPEND, BEFORE_CLOSE):
            rebuild(root, stage)
        # A detached thread may still be returning to the OS after its
        # last Host context reference has been released.
        deadline = time.monotonic() + 5
        while os_count() != before and time.monotonic() < deadline:
            time.sleep(0.01)
        after = os_count()
        assert not contexts() and before == after, (before, after)
    faulthandler.cancel_dump_traceback_later()
    print(f'PASS Host final close, multiple VMs, cancellation, network and rebuild, handles {before}/{after}')
