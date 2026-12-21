# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check directory batches, rewind, handle-relative lookup and cursor lifetime."""
from collections import namedtuple
import ctypes as c
import os
from pathlib import Path
import stat
from struct import Struct
import sys
from tempfile import TemporaryDirectory

from file import (BEFORE_DELIVERY, BEFORE_IO, CANCEL, DONE, GATED, SOCKET,
                  cancel, file_request, gate, inspect, invoke, ops, retained, submit_io,
                  wait_contexts, wait_count)
from handles import os_count
from paths import CHDIR, CLOSE, DIRECTORY, NOFOLLOW, OBJECTS, UNKNOWN
from reads import READDIR, ReadVM, calls, identity, query

BATCH = 4096
calls[READDIR] = invoke(ops.readdir)
header = Struct('=4Q2I')
Entry = namedtuple('Entry', 'cookie dev ino_lo ino_hi type name')


def decode(data, offset):
    result = []
    p = 0
    while p < len(data):
        cookie, dev, lo, hi, size, kind = header.unpack_from(data, p)
        assert cookie == offset + len(result) + 1 and size
        p += header.size
        name = data[p:p + size]
        assert len(name) == size and b'\0' not in name and b'/' not in name
        result.append(Entry(cookie, dev, lo, hi, kind, name))
        p += size
        assert data[p:p + (-p % 8)] == bytes(-p % 8)
        p += -p % 8
    assert p == len(data)
    return result


class DirVM(ReadVM):
    def batch(self, token, offset=0, error=0):
        data = self.data(READDIR, BATCH, offset=offset, token=token, error=error)
        return decode(data, offset)

    def entries(self, token, offset=0):
        result = []
        while batch := self.batch(token, offset):
            result.extend(batch)
            offset = batch[-1].cookie
        return result


def empty(root):
    vm = DirVM(SOCKET)
    vm.issue(READDIR, BATCH, token=UNKNOWN, error=-95)
    vm.finish()
    vm = DirVM()
    token = vm.open(root)
    req = query(READDIR, 100, BATCH, token=token)
    assert calls[READDIR](vm.ctx, req) == -22
    buf = c.create_string_buffer(BATCH)
    req.output, req.length = c.addressof(buf), 1 << 31
    assert submit_io(calls[READDIR], vm.ctx, req, buf) == -22
    for size in (0, BATCH - 1):
        vm.issue(READDIR, size, token=token, error=-22)
    vm.issue(READDIR, BATCH, path=root, error=-22)
    vm.issue(READDIR, BATCH, token=token, flags=DIRECTORY, error=-22)
    vm.issue(READDIR, BATCH, token=token, offset=1 << 63, error=-22)
    cwd = vm.exchange(CHDIR, token=token)[0]
    vm.issue(READDIR, BATCH, token=cwd, error=-9)
    vm.close_file(cwd)
    initial = vm.entries(token)
    assert len(initial) == 2 and {e.name for e in initial} == {b'.', b'..'}
    assert all(e.type == 4 for e in initial)
    assert vm.batch(token, 1) == initial[1:]
    assert not vm.batch(token, 2)
    assert not vm.batch(token, 3)
    assert vm.entries(token) == initial
    vm.close_file(token)
    vm.issue(READDIR, BATCH, token=token, error=-9)
    vm.finish()
    wait_contexts()


def populate(root):
    (root / 'sub').mkdir()
    (root / '项目-🎵').touch()
    (root / ('long-' + 'x' * 207)).touch()
    for i in range(211):
        (root / f'file-{i:03}').touch()
    if os.name != 'nt':
        (root / 'link').symlink_to('sub', target_is_directory=True)
    if sys.platform.startswith('linux'):
        # Host POSIX names need not decode as UTF-8.
        with open(os.fsencode(root) + b'/raw-\xff', 'wb'):
            pass


def records(root):
    vm = DirVM()
    first, second = vm.open(root, flags=DIRECTORY), vm.open(root)
    assert first != second
    # Publication releases the retained buffer before the consumer advances head.
    ident = vm.issue(READDIR, BATCH, token=first)
    wait_count(vm.ctx, DONE, 1)
    assert not retained and vm.buffers[ident][1:9] == (1).to_bytes(8, sys.byteorder)
    assert vm.ctx.files.count() == 1
    got, rc, data = vm.take()
    assert got == ident and rc == len(data) > 0
    start = decode(data, 0)
    assert vm.batch(first) == vm.batch(second) == start
    # Reopening the old name must now see an entirely different directory.
    moved = root.rename(root.with_name('moved'))
    root.mkdir()
    replacement = vm.open(root)
    assert {e.name for e in vm.entries(replacement)} == {b'.', b'..'}
    vm.close_file(replacement)
    items = start + vm.entries(first, start[-1].cookie)
    names = {b'.', b'..', *os.listdir(os.fsencode(moved))}
    assert len(items) == len(names) > 2 * len(start)
    assert {entry.name for entry in items} == names
    assert vm.entries(second, len(start)) == items[len(start):]
    for item in items:
        if item.name == b'..':
            parent = vm.exchange(CHDIR, path='..', dir=first)[0]
            info = vm.stat(token=parent)
            vm.close_file(parent)
        else:
            info = vm.stat(path=item.name, dir=first, flags=NOFOLLOW)
        assert identity(info) == identity(item), (item, info)
        assert item.type == stat.S_IFMT(info.mode) >> 12, (item, info)
    assert not vm.batch(first, len(items)) and not vm.batch(first, len(items))
    assert not vm.batch(first, (1 << 63) - 1)
    for pos in (1, len(start) - 1, len(start), len(start) + 1, len(items) - 1, 0):
        batch = vm.batch(first, pos)
        assert batch and items[pos:pos + len(batch)] == batch
    assert vm.entries(first) == items
    for size in (4097, 8192, 131109):
        data = vm.data(READDIR, size, token=first)
        batch = decode(data, 0)
        assert batch == items[:len(batch)]
        if size == 131109:
            assert len(data) > BATCH and batch == items
    regular = vm.open('file-000', first)
    vm.issue(READDIR, BATCH, token=regular, error=-20)
    vm.close_file(regular)
    vm.close_file(second)
    vm.close_file(first)
    assert not (inspect(vm.ctx, OBJECTS) - 1)
    vm.finish()
    wait_contexts()
    return moved, items


def far_seek(root):
    root.mkdir()
    offset = 4100
    for i in range(offset):
        (root / str(i)).touch()
    vm = DirVM()
    token = vm.open(root)
    assert not gate(vm.ctx, BEFORE_IO)
    try:
        ident = vm.issue(READDIR, BATCH, token=token, offset=offset)
        wait_count(vm.ctx, GATED, 1)
        assert cancel(vm.ctx, file_request(CANCEL, ident)) == -114
        assert c.addressof(vm.buffers[ident]) in retained
    finally:
        assert not gate(vm.ctx, 0)
    assert vm.take() == (ident, -125, b'')
    # Jump beyond 4096 unseen entries, then replay from the beginning.
    tail = vm.entries(token, offset)
    assert len(tail) == 2 and vm.entries(token)[offset:] == tail
    vm.close_file(token)
    vm.finish()
    wait_contexts()


def concurrent(root, items):
    vm = DirVM()
    vm.pressure()
    ctx = vm.ctx
    token = vm.open(root, flags=DIRECTORY)
    assert not gate(ctx, BEFORE_IO)
    try:
        jobs = {vm.issue(READDIR, BATCH, token=token, offset=pos): pos
                for pos in (0, 5, len(items), 2, 117, 0, 81, 13)}
        wait_count(ctx, GATED, 2)
        closing = vm.send(CLOSE, token=token)
        vm.issue(READDIR, BATCH, token=token, error=-9)
        ident, _ = jobs.popitem()
        assert not cancel(ctx, file_request(CANCEL, ident))
        assert c.addressof(vm.buffers.pop(ident)) not in retained
    finally:
        assert not gate(ctx, 0)
    while jobs:
        ident, rc, data = vm.take()
        assert rc == len(data)
        pos = jobs.pop(ident)
        batch = decode(data, pos)
        assert bool(batch) == (pos < len(items))
        assert batch == items[pos:pos + len(batch)]
    assert vm.take() == (closing, 0, b'')
    again = vm.open(root)
    vm.issue(READDIR, BATCH, token=token, error=-9)
    assert not gate(ctx, BEFORE_DELIVERY)
    try:
        vm.issue(READDIR, BATCH, token=again)
        wait_count(ctx, GATED, 1)
        vm.finish()
        assert (inspect(ctx, OBJECTS) - 1) == 1 and len(retained) == 1
    finally:
        assert not gate(ctx, 0)
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / 'original'
        root.mkdir()
        empty(root)
        populate(root)
        before = os_count()
        moved, items = records(root)
        concurrent(moved, items)
        far_seek(root.with_name('large'))
        assert not retained
        after = os_count()
        assert before == after, (before, after)
    print(f'PASS Host READDIR {len(items)} entries, far seeks, cancellation, rename and cursor sharing, handles {before}/{after}')
