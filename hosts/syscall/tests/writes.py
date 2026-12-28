# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify native file mutations and ownership at the Host queue boundary."""
import ctypes as c
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from file import (BEFORE_IO, BUSY, CANCEL, CAPACITY, GATED, LIMIT,
                  IO_SIZE, SOCKET, STARTED, cancel, file_request, gate, inspect,
                  invoke, ops, retained, submit_io, wait_contexts, wait_count)
from handles import no_free_fds, os_count
from paths import CLOSE, DIRECTORY, NOFOLLOW, OBJECTS, OPEN, UNKNOWN, target
from reads import READ, ReadVM

CREATE, WRITE, TRUNCATE, FSYNC = 2, 5, 6, 7
WRONLY, RDWR, TRUNC, APPEND, EXCL, CREAT, SYNC, DSYNC = 8, 16, 32, 64, 128, 256, 512, 1024
UPDATE_POS, END_UNKNOWN = 4096, 8192
AFTER_APPEND = 4
calls = {CREATE: invoke(ops.create), WRITE: invoke(ops.write),
         TRUNCATE: invoke(ops.truncate), FSYNC: invoke(ops.fsync)}


class WriteVM(ReadVM):
    def put(self, op, token=0, data=None, offset=0, flags=0, error=0, uid=0, gid=0, **kwargs):
        req = target(op, self.next_id, token=token, flags=flags, **self.relative(**kwargs))
        self.next_id += 1
        req.offset, req.uid, req.gid = offset, uid, gid
        if data is not None:
            payload = c.create_string_buffer(data)
            req.input, req.length = c.addressof(payload), len(data)
        if op == WRITE and data is not None:
            rc = submit_io(calls[op], self.ctx, req, payload)
        else:
            rc = calls[op](self.ctx, req)
        assert rc == error, (op, token, offset, flags, rc, error)
        if hasattr(req, 'storage'):
            c.memset(req.storage, 0xa5, len(req.storage))
        return req.id

    def result(self):
        ident, rc, token, end, flags, data = self.completion()
        assert ident and not data and (rc >= 0 or not (token or end or flags))
        return ident, rc, token, end, flags

    def create(self, path, flags=RDWR, mode=0o600, dir=0, error=0, uid=0, gid=0):
        ident = self.put(CREATE, path=path, flags=flags | CREAT, mode=mode, dir=dir, uid=uid, gid=gid)
        got, rc, token, end, flags = self.result()
        assert (got, rc, bool(token), end, flags) == (ident, error, not error, 0, 0), (path, rc)
        return token

    def write(self, token, data, offset=0, flags=0, error=0):
        ident = self.put(WRITE, token, data, offset, flags)
        got, rc, obj, end, status = self.result()
        assert (got, rc, obj, status) == (ident, error or len(data), 0, 0), (got, rc, end, status)
        assert bool(end) == bool(not error and flags & UPDATE_POS)
        return end

    def sync(self, token, flags=0, error=0):
        ident = self.put(FSYNC, token, flags=flags)
        actual = self.result()
        assert actual == (ident, error, 0, 0, 0), actual

    def truncate(self, size, token=0, path=None, dir=0, error=0):
        ident = self.put(TRUNCATE, token, path=path, dir=dir, offset=size)
        actual = self.result()
        assert actual == (ident, error, 0, 0, 0), actual


def invalid(root):
    leaf = root / 'absent'
    vm = WriteVM(SOCKET)
    vm.put(CREATE, path=leaf, flags=CREAT | RDWR, error=-95)
    vm.put(WRITE, UNKNOWN, b'a', error=-95)
    vm.put(TRUNCATE, path=leaf, error=-95)
    vm.put(FSYNC, UNKNOWN, error=-95)
    vm.finish()
    vm = WriteVM()
    vm.send(OPEN, path=leaf, flags=WRONLY | RDWR, error=-22)
    vm.send(OPEN, path=leaf, flags=WRONLY | CREAT, error=-95)
    vm.put(CREATE, path=leaf, flags=RDWR, error=-22)
    vm.put(CREATE, path=leaf, flags=CREAT | DIRECTORY, error=-22)
    vm.put(CREATE, path=leaf, flags=CREAT, mode=0o10000, error=-22)
    vm.put(CREATE, path=leaf, flags=CREAT | TRUNC, error=-95)
    vm.put(CREATE, path=leaf, flags=CREAT | UPDATE_POS, error=-95)
    vm.put(CREATE, token=UNKNOWN, flags=CREAT, error=-22)
    vm.put(TRUNCATE, path=leaf, flags=NOFOLLOW, error=-22)
    vm.put(TRUNCATE, path=leaf, offset=1 << 63, error=-22)
    vm.put(FSYNC, UNKNOWN, flags=SYNC, error=-22)
    vm.put(FSYNC, path=leaf, error=-22)
    vm.put(WRITE, data=b'a', path=leaf, error=-22)
    vm.put(WRITE, UNKNOWN, b'a', offset=1 << 63, error=-22)
    for data in (None, b''):
        vm.put(WRITE, UNKNOWN, data, error=-22)
    req = target(WRITE, 1, token=UNKNOWN)
    buf = c.create_string_buffer(1)
    req.input, req.length = c.addressof(buf), 1 << 31
    assert submit_io(calls[WRITE], vm.ctx, req, buf) == -22
    for flags in (UPDATE_POS, TRUNC, END_UNKNOWN, APPEND | EXCL, 1 << 31):
        vm.put(WRITE, UNKNOWN, b'a', flags=flags, error=-22)
    assert inspect(vm.ctx, STARTED) and not leaf.exists()
    leaf.write_bytes(b'original')
    directory = vm.open(root, flags=DIRECTORY)
    vm.put(WRITE, directory, b'a', error=-21)
    vm.put(TRUNCATE, directory, error=-21)
    ro = vm.open(leaf)
    vm.put(WRITE, ro, b'a', error=-9)
    vm.put(TRUNCATE, ro, error=-22)
    wo = vm.open(leaf, flags=WRONLY)
    vm.issue(READ, 1, token=wo, error=-9)
    vm.close_file(wo)
    vm.put(WRITE, wo, b'a', error=-9)
    vm.put(FSYNC, wo, error=-9)
    assert leaf.read_bytes() == b'original'
    vm.finish()
    wait_contexts()


def mutate(root):
    vm = WriteVM()
    source = root / 'source'
    source.mkdir()
    directory = vm.open(source, flags=DIRECTORY)
    moved = root / 'moved'
    source.rename(moved)
    leaf = moved / '目标'
    token = vm.create(leaf.name, RDWR | EXCL, 0o640, directory)
    if os.name != 'nt':
        assert not (leaf.stat().st_mode & 0o137)
    payload = bytes(range(256)) * 4096 + b'end'
    vm.write(token, payload)
    vm.sync(token)
    assert vm.read(token, 0, len(payload)) == leaf.read_bytes() == payload
    vm.create(leaf, flags=WRONLY | EXCL | TRUNC, error=-17)
    existing = vm.create(leaf, flags=0)
    assert vm.read(existing, 0, len(payload)) == payload
    vm.close_file(existing)
    vm.truncate(3, path=leaf.name, dir=directory)
    assert vm.read(token, 0, 5) == payload[:3]
    vm.truncate(6, token)
    vm.write(token, b'!', offset=5)
    vm.sync(token, DSYNC)
    assert leaf.read_bytes() == payload[:3] + bytes(2) + b'!'
    vm.close_file(token)
    for sync in (SYNC, DSYNC):
        wo = vm.open(leaf, flags=WRONLY | TRUNC | APPEND | sync)
        assert not leaf.stat().st_size
        vm.write(wo, b'abc', flags=sync)
        vm.write(wo, b'd', flags=APPEND)
        vm.write(wo, b'X', offset=1)
        assert vm.write(wo, b'Y', offset=999, flags=APPEND | UPDATE_POS | sync) == 5
        vm.close_file(wo)
        assert leaf.read_bytes() == b'aXcdY'
    token = vm.create(leaf, flags=RDWR | TRUNC)
    assert vm.read(token, 0, 1) == b''
    vm.write(token, b'abc')
    if sys.platform.startswith('linux'):
        assert vm.write(token, b'!', flags=APPEND | UPDATE_POS | DSYNC) == 4
        vm.write(token, b'Z', offset=1, flags=SYNC)
        assert leaf.read_bytes() == b'aZc!'
    else:
        vm.write(token, b'!', flags=APPEND | UPDATE_POS | DSYNC, error=-95)
        assert leaf.read_bytes() == b'abc'
    if os.name != 'nt':
        link = root / 'link'
        link.symlink_to(leaf)
        vm.create(link, flags=WRONLY | NOFOLLOW | TRUNC, error=-40)
        vm.create(link, flags=RDWR | EXCL, error=-17)
        assert leaf.read_bytes().startswith(b'a')
        # Sparse file; do not allocate or transfer 4 GiB.
        offset = (1 << 32) + 17
        vm.write(token, b'high', offset=offset)
        assert vm.write(token, b'!', flags=APPEND | UPDATE_POS) == offset + 5
        assert vm.read(token, offset - 1, 8) == b'\0high!'
    vm.close_file(token)
    vm.close_file(directory)
    vm.finish()
    wait_contexts()


def interleaved(root):
    vm = WriteVM()
    vm.pressure()  # Fill a bounded queue on every round, including on large hosts.
    ctx = vm.ctx
    leaf = root / 'append'
    first = vm.create(leaf, flags=WRONLY | APPEND)
    second = vm.open(leaf, flags=RDWR)
    update = APPEND | UPDATE_POS
    assert not gate(ctx, AFTER_APPEND)
    try:
        pending = vm.put(WRITE, first, b'first', flags=update)
        wait_count(ctx, GATED, 1)
        assert vm.write(second, b'second', flags=update) == 11
        assert leaf.read_bytes() == b'firstsecond'
    finally:
        assert not gate(ctx, 0)
    assert vm.result() == (pending, 5, 0, 5, 0)
    # Include same-open writers and independent descriptions. Neither
    # submission order nor completion order necessarily follows file order.
    expected = b'firstsecond'
    for turn in range(12):
        pending = {}
        for i in range(inspect(ctx, CAPACITY)):
            chunk = bytes([turn, i]) * (i + 1)
            ident = vm.put(WRITE, first if i % 3 else second, chunk, flags=update)
            pending[ident] = chunk
        ends = []
        while pending:
            ident, rc, token, end, flags = vm.result()
            chunk = pending.pop(ident)
            assert (rc, token, flags) == (len(chunk), 0, 0)
            ends.append((end, chunk))
        for end, chunk in sorted(ends):
            expected += chunk
            assert len(expected) == end
        assert leaf.read_bytes() == expected
    vm.close_file(first)
    vm.close_file(second)
    vm.finish()
    wait_contexts()


def many_readers(root):
    vm = WriteVM()
    leaf = root / 'full'
    missing = root / 'missing'
    leaf.write_bytes(b'original')
    readers = {vm.open(leaf) for _ in range(96)}
    if os.name == 'posix':
        with no_free_fds():
            vm.create(missing, error=-24)
            vm.open(leaf, flags=WRONLY | TRUNC, error=-24)
            vm.truncate(1, path=leaf, error=-24)
    assert len(readers) == (inspect(vm.ctx, OBJECTS) - 1) == 96
    assert not missing.exists() and leaf.read_bytes() == b'original'
    vm.close_file(vm.create(missing))
    vm.truncate(1, path=leaf)
    assert vm.read(readers.pop(), 0, 8) == leaf.read_bytes() == b'o'
    vm.close_file(vm.open(leaf, flags=WRONLY | TRUNC))
    assert vm.read(readers.pop(), 0, 8) == leaf.read_bytes() == b''
    vm.finish()
    wait_contexts()


def pressure(root):
    vm = WriteVM()
    vm.pressure()
    ctx = vm.ctx
    leaf = root / 'pressure'
    token = vm.create(leaf)
    assert not gate(ctx, BEFORE_IO)
    try:
        capacity = inspect(ctx, CAPACITY)
        chunks = [bytes([i]) * IO_SIZE for i in range(capacity)]
        ids = [vm.put(WRITE, token, chunk, i * IO_SIZE) for i, chunk in enumerate(chunks)]
        wait_count(ctx, GATED, inspect(ctx, LIMIT))
        vm.put(WRITE, token, b'full', error=-11)
        closing = vm.send(CLOSE, token=token)
        vm.put(WRITE, token, b'late', error=-9)
        assert not cancel(ctx, file_request(CANCEL, ids.pop()))
        assert len(retained) == len(ids)
        assert inspect(ctx, BUSY) == capacity
        assert not leaf.stat().st_size
    finally:
        assert not gate(ctx, 0)
    while ids:
        ident, rc, obj, end, flags = vm.result()
        assert (rc, obj, end, flags) == (IO_SIZE, 0, 0, 0)
        ids.remove(ident)
    assert vm.result() == (closing, 0, 0, 0, 0)
    assert not retained
    assert not (inspect(ctx, OBJECTS) - 1) and leaf.read_bytes() == b''.join(chunks[:-1])
    vm.finish()
    wait_contexts()


def stop_queue(root):
    vm = WriteVM()
    vm.pressure()
    ctx = vm.ctx
    leaf = root / 'stop-queue'
    token = vm.create(leaf)
    capacity, workers = inspect(ctx, CAPACITY), inspect(ctx, LIMIT)
    assert capacity > workers
    assert not gate(ctx, BEFORE_IO)
    try:
        for i in range(capacity):
            if i % 2:
                vm.issue(READ, 1, token=token)
            else:
                vm.put(WRITE, token, b'x')
        wait_count(ctx, GATED, workers)
        assert len(retained) == capacity
        vm.finish()
        assert len(retained) == workers
    finally:
        assert not gate(ctx, 0)
    wait_contexts()
    assert not retained and not leaf.stat().st_size


def stopped(root):
    vm = WriteVM()
    ctx = vm.ctx
    leaf = root / 'stop'
    token = vm.create(leaf)
    assert not gate(ctx, AFTER_APPEND)
    try:
        ident = vm.put(WRITE, token, b'once', flags=APPEND | UPDATE_POS)
        wait_count(ctx, GATED, 1)
        assert cancel(ctx, file_request(CANCEL, ident)) == -114
        vm.send(CLOSE, token=token)
        assert inspect(ctx, BUSY) == 2
        vm.finish()
        before = list(vm.masks)
        assert len(retained) == 1
        assert (inspect(ctx, OBJECTS) - 1) == inspect(ctx, GATED) == 1
    finally:
        assert not gate(ctx, 0)
    wait_contexts()
    assert before == vm.masks and leaf.read_bytes() == b'once'
    assert not retained


def short_write(root):
    # Lower only this test process's soft file-size limit to induce a
    # real short append followed by EFBIG. Restore it before any logging.
    import resource
    import signal
    vm = WriteVM()
    leaf = root / 'short'
    token = vm.create(leaf)
    saved = resource.getrlimit(resource.RLIMIT_FSIZE)
    handler = signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (3, saved[1]))
        ident = vm.put(WRITE, token, b'abcdef', flags=APPEND | UPDATE_POS)
        assert vm.result() == (ident, 3, 0, 3, 0)
        vm.write(token, b'again', flags=APPEND | UPDATE_POS, error=-27)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, saved)
        signal.signal(signal.SIGXFSZ, handler)
    assert leaf.read_bytes() == b'abc'
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        invalid(root)
        mutate(root)
        before = os_count()
        interleaved(root)
        many_readers(root)
        pressure(root)
        stop_queue(root)
        stopped(root)
        if sys.platform.startswith('linux'):
            short_write(root)
        after = os_count()
        assert before == after, (before, after)
    print(f'PASS Host create, truncate, write, sync, concurrent append and close, handles {before}/{after}')
