# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise positioned reads and compare Host metadata with independent OS calls."""
from collections import namedtuple
import ctypes as c
import os
from pathlib import Path
import socket
import stat
from struct import Struct
from tempfile import TemporaryDirectory
import threading

from file import (BEFORE_IO, BUSY, CANCEL, CAPACITY, EXPORT_HANDLES, DONE, FILE,
                  FILE_IRQ, GATED, IO_SIZE, LIMIT, SOCKET, SOCKET_IRQ, STARTED, cancel,
                  file_request, gate, inspect, invoke, ops, retained, submit_io,
                  wait_contexts, wait_count)
from handles import os_count
from paths import CLOSE, DIRECTORY, NOFOLLOW, UNKNOWN, Peer, target

READ, STAT, READLINK = 4, 9, 10
calls = {READ: invoke(ops.read), STAT: invoke(ops.stat), READLINK: invoke(ops.readlink)}
metadata = Struct('=5Q4q10I')
Stat = namedtuple('Stat', 'dev ino_lo ino_hi size blocks atime mtime ctime btime '
                  'atime_ns mtime_ns ctime_ns btime_ns mode uid gid nlink blksize mask')
assert metadata.size == 112


READDIR = 8


def query(op, ident, capacity, offset=0, **kwargs):
    req = target(op, ident, **kwargs)
    req.length, req.offset = capacity, offset
    return req


class ReadVM(Peer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.buffers = {}

    def issue(self, op, capacity, offset=0, error=0, **kwargs):
        req = query(op, self.next_id, capacity, offset, **self.relative(**kwargs))
        self.next_id += 1
        if op in (READ, READDIR):
            buf = c.create_string_buffer(b'\xa5' * (capacity + 2), capacity + 2)
            req.output = c.addressof(buf) + 1
            rc = submit_io(calls[op], self.ctx, req, buf)
            if not rc:
                self.buffers[req.id] = buf
        else:
            rc = calls[op](self.ctx, req)
        assert rc == error, (op, kwargs, rc, error)
        if hasattr(req, 'storage'):
            c.memset(req.storage, 0xa5, len(req.storage))
        return req.id

    def take(self, kind=None, token=0):
        if kind is not None:
            return super().take(kind, token)
        ident, result, token, end, flags, inline = self.completion()
        assert ident and not (token or end or flags)
        if ident in self.buffers:
            data = self.buffers.pop(ident)
            assert not inline and c.addressof(data) not in retained
            n = max(0, result)
            assert n <= len(data) - 2 and data[0] == b'\xa5'
            assert data[n + 1:] == b'\xa5' * (len(data) - n - 1)
            return ident, result, data[1:n + 1]
        return ident, result, inline

    def data(self, op, capacity, error=0, **kwargs):
        ident = self.issue(op, capacity, **kwargs)
        got, result, data = self.take()
        assert (got, result) == (ident, error or len(data)), (op, got, result, error)
        assert len(data) <= capacity and not (error and data)
        return data

    def read(self, token, offset, capacity):
        return self.data(READ, capacity, token=token, offset=offset)

    def stat(self, **kwargs):
        ident = self.issue(STAT, metadata.size, **kwargs)
        got, result, data = self.take()
        assert (got, result, len(data)) == (ident, 0, metadata.size), (kwargs, got, result)
        item = Stat(*metadata.unpack(data))
        assert item.mask in (0x7ff, 0xfff) and item.blksize
        assert max(item.atime_ns, item.mtime_ns, item.ctime_ns, item.btime_ns) < 10**9
        assert item.mask & 0x800 or not (item.btime or item.btime_ns)
        return item


def invalid(root, leaf):
    vm = ReadVM(SOCKET)
    vm.issue(READ, 1, token=UNKNOWN, error=-95)
    vm.issue(STAT, metadata.size, path=leaf, error=-95)
    vm.issue(READLINK, 1, path=leaf, error=-95)
    vm.finish()
    vm = ReadVM()
    req = query(READ, 1, 1, token=UNKNOWN)
    buf = c.create_string_buffer(1)
    req.output = c.addressof(buf)
    assert calls[READ](vm.ctx, req) == -22  # No retained reference.
    req.output = None
    assert submit_io(calls[READ], vm.ctx, req, buf) == -22  # No destination.
    req.output = c.addressof(buf)
    req.length = 1 << 31
    assert submit_io(calls[READ], vm.ctx, req, buf) == -22
    vm.issue(READ, 0, token=UNKNOWN, error=-22)
    for capacity in (0, 4096):
        vm.issue(READLINK, capacity, path=leaf, error=-22)
    for capacity in (metadata.size - 1, metadata.size + 1):
        vm.issue(STAT, capacity, path=root, error=-22)
    vm.issue(READ, 1, token=UNKNOWN, offset=1 << 63, error=-22)
    vm.issue(READ, 1, token=UNKNOWN, flags=1, error=-22)
    vm.issue(READ, 1, path=leaf, error=-22)
    vm.issue(STAT, metadata.size, path=leaf, flags=DIRECTORY, error=-22)
    vm.issue(READLINK, 1, path=leaf, flags=NOFOLLOW, error=-22)
    vm.issue(READLINK, 1, token=UNKNOWN, error=-22)
    vm.issue(READ, 1, token=UNKNOWN, error=-9)
    assert inspect(vm.ctx, STARTED)
    directory = vm.open(root, flags=DIRECTORY)
    vm.issue(READ, 1, token=directory, error=-21)
    vm.close_file(directory)
    vm.issue(STAT, metadata.size, token=directory, error=-9)
    vm.finish()
    wait_contexts()


def identity(item):
    return item.dev, item.ino_lo, item.ino_hi


def attributes(root, leaf, contents):
    alias = root / 'alias'
    os.link(leaf, alias)
    vm = ReadVM()
    by_path = vm.stat(path=leaf)
    native = leaf.stat()
    assert stat.S_ISREG(by_path.mode) and by_path.size == native.st_size
    assert by_path.nlink == native.st_nlink == 2
    assert by_path.mtime * 10**9 + by_path.mtime_ns == native.st_mtime_ns
    if os.name != 'nt':
        assert identity(by_path) == (native.st_dev, native.st_ino, 0)
        assert by_path.mode == native.st_mode and by_path.blocks == native.st_blocks
        assert (by_path.uid, by_path.gid) == (native.st_uid, native.st_gid)
    assert identity(vm.stat(path=alias)) == identity(by_path)
    assert inspect(vm.ctx, EXPORT_HANDLES) == 1
    directory = vm.open(root, flags=DIRECTORY)
    assert stat.S_ISDIR(vm.stat(token=directory).mode)
    assert identity(vm.stat(path=leaf.name, dir=directory)) == identity(by_path)
    assert identity(vm.stat(token=vm.root_token)) == identity(vm.stat(path=vm.root))
    token = vm.open(leaf)
    assert identity(vm.stat(token=token)) == identity(by_path)
    vm.data(READLINK, 100, path=leaf, error=-22)
    # Replacing the original spelling must not retarget the open token.
    moved = root / 'moved'
    leaf.rename(moved)
    leaf.write_bytes(b'other')
    assert identity(vm.stat(path=leaf)) != identity(by_path)
    assert identity(vm.stat(path=moved)) == identity(vm.stat(token=token)) == identity(by_path)
    assert vm.read(token, 0, 32) == contents[:32]
    if os.name != 'nt':
        link = root / 'symbolic'
        link.symlink_to(alias.name)
        vm.data(STAT, metadata.size, path=link, error=-40)
        item = vm.stat(path=link, flags=NOFOLLOW)
        assert stat.S_ISLNK(item.mode) and item.size == len(alias.name)
        assert identity(item) == (link.lstat().st_dev, link.lstat().st_ino, 0)
        assert vm.data(READLINK, 4095, path=link) == os.fsencode(alias.name)
        assert vm.data(READLINK, 2, path=link.name, dir=directory) == b'al'
        moved.unlink()
        alias.unlink()
        assert vm.stat(token=token).nlink == 0
        assert vm.read(token, 8, 7) == contents[8:15]
        vm.data(STAT, metadata.size, path=link, error=-40)
    vm.close_file(token)
    vm.close_file(directory)
    vm.finish()
    wait_contexts()


def positioned(leaf, contents):
    vm = ReadVM()
    token = vm.open(leaf)
    for offset in (9, IO_SIZE, 17, len(contents) - 2, len(contents), (1 << 32) + 9):
        assert vm.read(token, offset, IO_SIZE) == contents[offset:offset + IO_SIZE]
    ident = vm.issue(READ, IO_SIZE, token=token)
    wait_count(vm.ctx, DONE, 1)
    assert vm.buffers[ident][1:-1] == contents[:IO_SIZE]  # Visible before releasing head.
    assert vm.ctx.files.count() == 1
    assert vm.take() == (ident, IO_SIZE, contents[:IO_SIZE])
    vm.close_file(token)
    vm.issue(READ, 1, token=token, error=-9)
    vm.finish()
    wait_contexts()
    if os.name != 'nt':
        # Windows tests create the equivalent sparse file with FSCTL_SET_SPARSE.
        offset = (1 << 32) + 4097
        sparse = leaf.with_name('sparse')
        with sparse.open('wb') as stream:
            stream.seek(offset)
            stream.write(b'offset')
        vm = ReadVM()
        token = vm.open(sparse)
        assert vm.stat(token=token).size == offset + 6
        assert vm.read(token, offset - 1, 32) == b'\0offset'
        vm.close_file(token)
        vm.finish()
        wait_contexts()


def concurrent(leaf, contents):
    vm = ReadVM()
    vm.pressure()
    ctx = vm.ctx
    token = vm.open(leaf)
    assert not gate(ctx, BEFORE_IO)
    try:
        jobs = {}
        for i in range(inspect(ctx, CAPACITY)):
            offset = i * 1337
            ident = vm.issue(READ, IO_SIZE, token=token, offset=offset)
            jobs[ident] = contents[offset:offset + IO_SIZE]
        wait_count(ctx, GATED, inspect(ctx, LIMIT))
        vm.issue(READ, 1, token=token, error=-11)
        closing = vm.send(CLOSE, token=token)
        vm.issue(READ, 1, token=token, error=-9)
        ident, _ = jobs.popitem()
        assert not cancel(ctx, file_request(CANCEL, ident))
        assert not ctx.files.count()
    finally:
        assert not gate(ctx, 0)
    while jobs:
        ident, result, data = vm.take()
        assert result == len(data) and data == jobs.pop(ident)
    assert vm.take() == (closing, 0, b'')
    assert not inspect(ctx, BUSY)
    vm.finish()
    wait_contexts()


def shared_notifications(leaf):
    entered, release = threading.Event(), threading.Event()
    errors = []

    class Paused(ReadVM):
        pause = notifying = False

        def notify(self, cookie, mask):
            if self.notifying:
                errors.append('overlapping callbacks')
            self.notifying = True
            if self.pause:
                self.pause = False
                entered.set()
                if not release.wait(5):
                    errors.append('release timed out')
            super().notify(cookie, mask)
            self.notifying = False

    vm = Paused(FILE | SOCKET)
    udp = vm.first_socket(2)
    vm.start(udp)
    address = vm.bind(udp)
    vm.pause = True
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.sendto(b'x', address)
        try:
            assert entered.wait(5)
            # Work can finish during a callback, but notification must
            # wait for that callback to return and then recheck both queues.
            ids = {vm.issue(STAT, metadata.size, path=leaf) for _ in range(4)}
            wait_count(vm.ctx, DONE, len(ids))
            assert not vm.file_irq.is_set()
        finally:
            release.set()
        vm.wait_file()
        assert vm.masks[:4] == [SOCKET_IRQ] * 3 + [FILE_IRQ], vm.masks
        while ids:
            ident, result, data = vm.take()
            assert not result and len(data) == metadata.size
            ids.remove(ident)
    vm.finish()
    wait_contexts()
    assert not errors, errors


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        leaf = root / 'data 读取'
        contents = os.urandom(IO_SIZE * 2 + 19)
        leaf.write_bytes(contents)
        invalid(root, leaf)
        positioned(leaf, contents)
        shared_notifications(leaf)
        before = os_count()
        concurrent(leaf, contents)
        attributes(root, leaf, contents)
        after = os_count()
        assert before == after, (before, after)
    print(f'PASS Host positioned reads, short reads, EOF, metadata identity and links, handles {before}/{after}')
