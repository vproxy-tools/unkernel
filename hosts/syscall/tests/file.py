# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise file submissions, IRQ handoff and detached cleanup through the Host ABI."""
import ctypes as c
import os
from pathlib import Path
import socket
from struct import Struct
from tempfile import TemporaryDirectory
import threading
import time

from events import IN, OUT, READY, VM, contexts, monitor, request, wait_contexts
from handles import (Export, RING_SIZE, Irq, Ring, context, create, detach, lib, load, no_free_fds,
                     os_count, ptr, stop, u32, u64)
from syscall_ffi import check_group

SOCKET, FILE = 1, 2
SOCKET_IRQ, FILE_IRQ = 1 << 15, 1 << 16
GETCWD, SYMLINK, RING, CANCEL = 18, 19, 20, 21
AT_ROOT, READ_ONLY = 0x10000, 0x20000
MAX_INLINE = 4096
IO_SIZE = 64 * 1024
COMPLETION = Struct('=QqQQII')
(STARTED, QUEUED, RUNNING, DONE, GATED, FULL, CANCELLED,
 DISCARDED, EXPORT_HANDLES, CAPACITY, LIMIT, BUSY, LIVE) = range(13)
BEFORE_IO, BEFORE_DELIVERY = 1, 2


class Target(c.Structure):
    _fields_ = [('kind', u32), ('token', u64), ('dir_token', u64),
                ('path', ptr), ('path_len', u64)]


Release = c.CFUNCTYPE(None, ptr)
retained = {}


@Release
def release(handle):
    if retained.pop(handle, None) is None:
        os.abort()  # A duplicate release cannot be raised through ctypes.


class FileRequest(c.Structure):
    _fields_ = [
        ('size', u32), ('group', u32), ('op', u32),
        ('token', u64), ('id', u64), ('input', ptr), ('output', ptr), ('length', u64),
        ('target', Target * 2), ('offset', u64), ('flags', u32), ('mode', u32),
        ('uid', u32), ('gid', u32), ('limit', u64), ('input_len', u64), ('handle', ptr), ('release', Release), ('reserved', u64 * 6),
    ]


assert c.sizeof(Target) == 40 and Target.token.offset == 8 and COMPLETION.size == 40
assert c.sizeof(FileRequest) == 240 and FileRequest.handle.offset == 176
ops = check_group(lib, 'file', 'open create close read write truncate fsync readdir stat '
                  'readlink access chmod chown mkdir unlink rename chdir getcwd symlink ring cancel link statfs utimens', 208)
invoke = c.CFUNCTYPE(c.c_int64, ptr, c.POINTER(FileRequest))
submit, file_ring, cancel = map(invoke, (ops.getcwd, ops.ring, ops.cancel))
inspect = lib.uk_host_file_inspect
gate = lib.uk_host_file_gate
fail_start = lib.uk_host_file_fail_start
for fn in (inspect, gate, fail_start):
    fn.argtypes, fn.restype = [ptr, c.c_int32 if fn == fail_start else u32], c.c_int32


def file_request(op, ident=0, **kwargs):
    return FileRequest(size=c.sizeof(FileRequest), group=FILE, op=op, id=ident, **kwargs)


def submit_io(fn, ctx, req, buf):
    handle = c.addressof(buf)
    assert handle not in retained
    retained[handle] = buf
    req.handle, req.release = handle, release
    rc = fn(ctx, req)
    if rc:
        assert retained.pop(handle) is buf  # Rejection leaves ownership with the caller.
    return rc


def cwd(ctx, ident, capacity=MAX_INLINE):
    req = file_request(GETCWD, ident, length=capacity)
    req.target[0].kind = 2
    req.target[0].token = getattr(ctx, 'root_token', 1)
    return req


def wait_count(ctx, field, expected):
    deadline = time.monotonic() + 5
    while (actual := inspect(ctx, field)) != expected:
        assert time.monotonic() < deadline, (field, actual, expected)
        time.sleep(0.001)


def completion(record):
    ident, result, token, end, size, flags = COMPLETION.unpack_from(record)
    assert ident and size <= MAX_INLINE
    return ident, result, token, end, flags, bytes(record[COMPLETION.size:COMPLETION.size + size])


def cwd_result(ctx):
    record, = ctx.files.read()
    ident, result, token, end, flags, data = completion(record)
    assert not (token or end or flags) and len(data) == max(0, result)
    return ident, result, data


def encoded(path):
    return (b'' if path == Path('.') else os.fsencode(path.as_posix())) + b'\0'


def expect(ctx, ident, path):
    data = encoded(path.relative_to(ctx.root))
    actual = cwd_result(ctx)
    assert actual == (ident, len(data), data), (actual, path)


def export_request(export_id=1):
    req = file_request(1, 0xfedcba9876, flags=1)
    req.target[0].kind, req.target[0].token = 3, export_id
    return req


class FileVM(VM):
    def pressure(self):
        assert not gate(self.ctx, 6)  # UK_FILE_TEST_PRESSURE
        assert inspect(self.ctx, LIMIT) == 2 and inspect(self.ctx, CAPACITY) == 8

    def __init__(self, groups, index=0, register=True, root=None, exports=None):
        self.irq = threading.Event()
        self.file_irq = threading.Event()
        self.destroyed = threading.Event()
        self.destroy_on_irq = False
        self.masks = []
        self.callback = Irq(self.notify)
        self.root = root or Path.cwd()
        self.ctx = context(groups, self.callback, exports=exports or [Export(1, os.fsencode(self.root), 0)])
        self.ctx.root = self.root
        if groups & FILE:
            entry = c.c_ubyte * (COMPLETION.size + MAX_INLINE)
            self.ctx.files = Ring(self.ctx, file_ring, file_request(RING), entry, index)
            if register:
                assert self.ctx.files.register() == 0
        assert not self.masks and not monitor(self.ctx)
        if register and groups & FILE:
            self.open_root()

    def open_root(self, export_id=1, read_only=False):
        req = export_request(export_id)
        assert not invoke(ops.open)(self.ctx, req)
        self.wait_file()
        ident, rc, token, end, flags, data = self.completion()
        assert ident == req.id and not rc and token and not end and not data
        assert flags == (1 | AT_ROOT | (READ_ONLY if read_only else 0) | (0x40000 if os.name == "nt" else 0))
        if export_id == 1:
            self.root_token = self.ctx.root_token = token
        self.masks.clear()
        return token

    def completion(self):
        ring = self.ctx.files
        while not (records := ring.read()):
            if not ring.more:
                self.wait_file()
        return completion(records[0])

    def notify(self, cookie, mask):
        self.masks.append(mask)
        if self.destroy_on_irq:
            self.finish()
            return
        if mask & FILE_IRQ:
            self.file_irq.set()
        if mask & SOCKET_IRQ:
            self.irq.set()

    def wait_file(self):
        assert self.file_irq.wait(5), self.masks
        self.file_irq.clear()

    def wait(self):
        assert self.irq.wait(5), self.masks
        self.irq.clear()


def lazy():
    before = os_count()
    vm = FileVM(SOCKET)
    assert submit(vm.ctx, cwd(vm.ctx, 1)) == -95
    assert file_ring(vm.ctx, file_request(RING)) == -95
    assert not inspect(vm.ctx, STARTED) and not inspect(vm.ctx, EXPORT_HANDLES)
    assert not vm.masks and os_count() == before
    vm.finish()
    vm = FileVM(FILE, register=False)
    ctx = vm.ctx
    assert submit(ctx, cwd(ctx, 1)) == -22
    ctx.files.check_registration()
    create(ctx, error=-95)
    assert not inspect(ctx, STARTED) and inspect(ctx, EXPORT_HANDLES) == 1
    assert os_count() == before + 1
    for name, value in [('size', 223), ('group', SOCKET), ('op', RING),
                        ('token', 1), ('id', 0), ('length', MAX_INLINE + 1), ('flags', 1)]:
        req = cwd(ctx, 1)
        setattr(req, name, value)
        assert submit(ctx, req) == -22, name
    req = cwd(ctx, 1)
    req.target[0].dir_token = 1
    assert submit(ctx, req) == -22
    req = cwd(ctx, 1)
    req.target[1].kind = 1
    assert submit(ctx, req) == -22
    req = cwd(ctx, 1)
    req.output = c.addressof(req)
    assert submit(ctx, req) == -22
    assert cancel(ctx, file_request(CANCEL)) == -22
    assert cancel(ctx, file_request(CANCEL, 1)) == -114
    assert not ctx.files.count()
    assert not inspect(ctx, STARTED) and not inspect(ctx, BUSY) and not vm.masks
    assert not fail_start(ctx, -13) and invoke(ops.open)(ctx, export_request()) == -13
    assert not inspect(ctx, STARTED) and not inspect(ctx, BUSY) and inspect(ctx, EXPORT_HANDLES) == 1
    assert not fail_start(ctx, 0)
    vm.open_root()
    assert not submit(ctx, cwd(ctx, 1))
    vm.wait_file()
    expect(ctx, 1, Path.cwd())
    assert not monitor(ctx) and set(vm.masks) == {FILE_IRQ}
    vm.finish()
    wait_contexts()


def snapshot(root):
    initial, moved = root / 'cwd 测试', root / 'moved'
    initial.mkdir()
    vm = FileVM(FILE, root=initial)
    ctx = vm.ctx
    initial.rename(moved)
    initial.mkdir()
    ctx.root = moved
    assert not submit(ctx, cwd(ctx, 1))
    vm.wait_file()
    expect(ctx, 1, moved)
    assert not submit(ctx, cwd(ctx, 2, 1))
    vm.wait_file()
    assert inspect(ctx, EXPORT_HANDLES) == 1 and inspect(ctx, DONE) == 1
    assert cancel(ctx, file_request(CANCEL, 2)) == -114
    assert not submit(ctx, cwd(ctx, 2))
    wait_count(ctx, DONE, 2)
    expect(ctx, 2, moved)
    expect(ctx, 2, moved)
    assert not submit(ctx, cwd(ctx, 3, 0))
    vm.wait_file()
    assert cwd_result(ctx) == (3, -34, b'')
    assert not inspect(ctx, BUSY) and not monitor(ctx)
    vm.finish()
    wait_contexts()


def cwd_with_sockets():
    vm = FileVM(SOCKET | FILE)
    ctx = vm.ctx
    tokens = [vm.first_socket(2)] + [create(ctx, 2) for _ in range(95)]
    assert len(set(tokens)) == 96 and inspect(ctx, EXPORT_HANDLES) == 1
    assert not submit(ctx, cwd(ctx, 2))
    vm.wait_file()
    expect(ctx, 2, Path.cwd())
    vm.finish()
    wait_contexts()


def saturation():
    vm = FileVM(FILE, index=0xfffffff0)
    ctx = vm.ctx
    limit, capacity = inspect(ctx, LIMIT), inspect(ctx, CAPACITY)
    assert limit == 128 and limit < capacity <= 4096 and not gate(ctx, BEFORE_IO)
    other = FileVM(FILE)
    base = 0xfedcba9800000000
    ids = range(base, base + capacity)
    try:
        for ident in ids:
            req = cwd(ctx, ident)
            assert not submit(ctx, req)
            c.memset(c.byref(req), 0, c.sizeof(req))  # SUBMIT borrows only until return.
            if ident == base + limit - 1:
                wait_count(ctx, GATED, limit)
        assert inspect(ctx, STARTED) == inspect(ctx, LIVE) == inspect(ctx, RUNNING) == limit
        assert inspect(ctx, QUEUED) == capacity - limit and inspect(ctx, EXPORT_HANDLES) == 1
        assert submit(ctx, cwd(ctx, ids.stop)) == -11 and inspect(ctx, FULL) == 1
        assert not vm.masks
        # A second VM can submit even while this one owns all workers.
        assert not submit(other.ctx, cwd(other.ctx, 1))
        assert inspect(other.ctx, QUEUED) == 1 and not inspect(other.ctx, LIVE)
        assert cancel(ctx, file_request(CANCEL, base)) == -114
        assert not cancel(ctx, file_request(CANCEL, ids[-1]))
        vm.wait_file()  # Capacity became available without completing any work.
        assert inspect(ctx, CANCELLED) == 1 and inspect(ctx, BUSY) == capacity - 1
        assert not ctx.files.count()
        assert not submit(ctx, cwd(ctx, ids.stop))
    finally:
        assert not gate(ctx, 0)
    other.wait_file()
    expect(other.ctx, 1, Path.cwd())
    other.finish()
    vm.wait_file()
    wait_count(ctx, DONE, capacity)
    ring = ctx.files
    assert inspect(ctx, EXPORT_HANDLES) == 1 and ring.count() == RING_SIZE
    assert load(ring.tail) < load(ring.head)  # Both counters started just below wraparound.
    # Publication frees submission slots. Fill those too without releasing head.
    extra = range(ids.stop + 1, ids.stop + 1 + RING_SIZE)
    for ident in extra:
        assert not submit(ctx, cwd(ctx, ident))
    wait_count(ctx, DONE, capacity + RING_SIZE)
    assert submit(ctx, cwd(ctx, extra.stop)) == -11
    remaining = set(ids[:-1]) | {ids.stop} | set(extra)
    data = encoded(Path('.'))
    assert load(ring.waiting) == 1 and not ring.kicks
    retry = True
    while remaining:
        ident, result, payload = cwd_result(ctx)
        assert (result, payload) == (len(data), data)
        remaining.remove(ident)
        if retry:
            retry = False
            assert ring.kicks and not submit(ctx, cwd(ctx, extra.stop))
            remaining.add(extra.stop)
            wait_count(ctx, DONE, capacity + RING_SIZE)
    assert ring.kicks and not ring.count() and not load(ring.waiting)
    assert not inspect(ctx, BUSY) and not monitor(ctx)
    vm.finish()
    wait_contexts()
    print(f'File queue {capacity} requests, {limit} workers, cancel and retry OK')


def mixed():
    vm = FileVM(FILE | SOCKET)
    ctx = vm.ctx
    token = vm.first_socket(2)
    vm.start(token)
    address = vm.bind(token)
    assert inspect(ctx, STARTED) and inspect(ctx, EXPORT_HANDLES) == 1

    def receive():
        assert vm.take(READY, token).edges == IN
        buf = c.c_char()
        req = request(10, token, output=c.addressof(buf), length=1)
        assert lib.uk_host_socket_recv(ctx, req) == 1 and buf.value == b'x'
        assert req.mask == OUT

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        for ident, stage in enumerate((BEFORE_IO, BEFORE_DELIVERY), 1):
            assert not gate(ctx, stage)
            try:
                assert not submit(ctx, cwd(ctx, ident))
                wait_count(ctx, GATED, 1)
                assert not inspect(ctx, DONE) and not vm.file_irq.is_set()
                assert peer.sendto(b'x', address) == 1
                assert vm.irq.wait(5)
                assert not ctx.files.count()
                if stage == BEFORE_IO:
                    receive()
                assert inspect(ctx, GATED) == 1
            finally:
                assert not gate(ctx, 0)
            vm.wait_file()
            expect(ctx, ident, Path.cwd())
            if stage == BEFORE_DELIVERY:
                receive()
    assert vm.masks == [SOCKET_IRQ] * 3 + [FILE_IRQ, SOCKET_IRQ, FILE_IRQ], vm.masks
    vm.close(token)
    vm.finish()
    wait_contexts()


def delayed_stop():
    vm = FileVM(FILE | SOCKET)
    vm.pressure()
    ctx = vm.ctx
    vm.start(vm.first_socket(2))
    assert not gate(ctx, BEFORE_DELIVERY)
    finished = threading.Event()

    def shutdown():
        stop(ctx)
        assert submit(ctx, cwd(ctx, 1000)) == -108
        assert ctx.files.kick() == -108
        detach(ctx)
        finished.set()

    try:
        workers = inspect(ctx, LIMIT)
        for ident in range(1, workers + 2):
            assert not submit(ctx, cwd(ctx, ident))
        wait_count(ctx, GATED, workers)
        assert inspect(ctx, QUEUED) == 1 and inspect(ctx, EXPORT_HANDLES) == 1
        thread = threading.Thread(target=shutdown, daemon=True)
        thread.start()
        assert finished.wait(5), 'stop or detach waited for blocked file workers'
        thread.join()
        # Only the diagnostic gate keeps this detached context accessible.
        assert contexts() == 1 and inspect(ctx, GATED) == workers
        assert inspect(ctx, DISCARDED) == 1 and not inspect(ctx, QUEUED)
        other = FileVM(FILE)
        assert not submit(other.ctx, cwd(other.ctx, 1))
        other.wait_file()
        expect(other.ctx, 1, Path.cwd())
        other.finish()
        wait_contexts(1)
    finally:
        assert not gate(ctx, 0)
    wait_contexts()
    assert vm.masks == [SOCKET_IRQ] * 2, vm.masks
    assert not ctx.files.count() and not ctx.events.count()


def callback_release():
    vm = FileVM(FILE)
    vm.destroy_on_irq = True
    assert not submit(vm.ctx, cwd(vm.ctx, 1))
    assert vm.destroyed.wait(5), 'file callback waited for itself'
    wait_contexts()
    assert vm.masks == [FILE_IRQ]


if __name__ == '__main__':
    lazy()
    with TemporaryDirectory() as root:
        snapshot(Path(root).resolve())
    cwd_with_sockets()
    saturation()
    mixed()
    delayed_stop()
    callback_release()
    before = os_count()
    for _ in range(3):
        mixed()
        delayed_stop()
        callback_release()
    after = os_count()
    assert before == after, (before, after)
    print(f'PASS Host file snapshot, shared ring, independent IRQs and deferred cleanup, handles {before}/{after}')
