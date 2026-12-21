# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise the Host library directly, without a kernel, device, or network peer."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
from queue import Queue
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'native/tests'))
from syscall_ffi import Table, header, ptr, u32

u64 = c.c_uint64
Irq = c.CFUNCTYPE(None, ptr, u32)
MANY = 320
READY, CLOSED, INIT = 1, 2, 3
RING_SIZE = 64
MASK = (1 << 32) - 1


class Event(c.Structure):
    _fields_ = [('kind', u32), ('mask', u32), ('token', u64), ('seq', u64),
                ('edges', u32), ('reserved', u32)]


class Export(c.Structure):
    _fields_ = [('id', u64), ('path', c.c_char_p), ('read_only', u32)]


class Env(c.Structure):
    _fields_ = header + [('groups', u32), ('reserved', u32), ('irq', Irq), ('cookie', ptr),
                         ('exports', c.POINTER(Export)), ('export_count', u32)]


class Address(c.Structure):
    _fields_ = [('family', c.c_uint16), ('port', c.c_uint16), ('scope', u32),
                ('ip', c.c_ubyte * 16)]


class Request(c.Structure):
    _fields_ = [
        ('size', u32), ('group', u32), ('op', u32),
        ('token', u64), ('id', u64), ('input', ptr), ('output', ptr), ('length', u64),
        ('addr', Address), ('type', u32), ('protocol', u32), ('flags', u32),
        ('option', u32), ('value', c.c_int64), ('other_args', c.c_byte * 56),
        ('result_address', Address), ('result_token', u64), ('seq', u64),
        ('mask', u32), ('copied', u32), ('packet_len', u32),
        ('result_value', c.c_int64),
    ]


assert c.sizeof(Request) == 224 and Request.result_token.offset == 184
assert (Request.copied.offset, Request.packet_len.offset, Request.result_value.offset) == (204, 208, 216)
lib = c.CDLL(str(Path(sys.argv[1]).resolve()))
table = Table()
assert lib.uk_host_syscalls_init(c.byref(table), c.sizeof(table)) == 0
attach = c.CFUNCTYPE(c.c_int32, c.POINTER(Env), c.POINTER(ptr))(table.attach)
stop = c.CFUNCTYPE(None, ptr)(table.request_stop)
detach = c.CFUNCTYPE(None, ptr)(table.detach)
inspect = lib.uk_host_socket_inspect
inspect.argtypes, inspect.restype = [ptr, u64], c.c_int32
load = lib.uk_host_test_load
exchange = lib.uk_host_test_exchange
load.argtypes, load.restype = [ptr], u32
exchange.argtypes, exchange.restype = [ptr, u32], u32
socket_ring = lib.uk_host_socket_ring
for fn in (socket_ring, lib.uk_host_socket_create, lib.uk_host_socket_close, lib.uk_host_socket_bind,
           lib.uk_host_socket_getname, lib.uk_host_socket_send, lib.uk_host_socket_recv,
           lib.uk_host_socket_readable_bytes):
    fn.argtypes, fn.restype = [ptr, c.POINTER(Request)], c.c_int64
notifications = Queue()
irq = Irq(lambda _, mask: notifications.put(mask))


class Ring:
    """Single consumer of a registered socket or file ring."""
    def __init__(self, ctx, call, request, entry, index=0):
        self.ctx, self.call, self.request = ctx.value, call, request
        self.size = 16 + RING_SIZE * c.sizeof(entry)
        self.storage = (u64 * (self.size // 8))()
        self.head = c.addressof(self.storage)
        self.tail, self.waiting, self.armed = self.head + 4, self.head + 8, self.head + 12
        self.entry = entry
        self.entries = (entry * RING_SIZE).from_buffer(self.storage, 16)
        exchange(self.head, index)
        exchange(self.tail, index)
        exchange(self.armed, 1)
        self.more = False
        self.kicks = 0

    def register(self):
        req = type(self.request).from_buffer_copy(self.request)
        req.output, req.length = self.head, self.size
        return self.call(self.ctx, req)

    def kick(self):
        return self.call(self.ctx, self.request)

    def check_registration(self):
        assert self.kick() == -22
        for name, value in (('length', self.size - 1), ('length', self.size + 1),
                            ('output', self.head + 1), ('output', None), ('input', self.head),
                            ('token', 1), ('id', 1), ('flags', 1)):
            req = type(self.request).from_buffer_copy(self.request)
            req.output, req.length = self.head, self.size
            setattr(req, name, value)
            assert self.call(self.ctx, req) == -22, name
        for field, value in ((self.tail, 1), (self.waiting, 1), (self.armed, 0)):
            old = exchange(field, value)
            assert self.register() == -22
            exchange(field, old)
        assert self.register() == 0 and self.register() == -16

    def count(self):
        count = (load(self.tail) - load(self.head)) & MASK
        assert count <= RING_SIZE
        return count

    def wait_count(self, expected):
        deadline = time.monotonic() + 5
        while (count := self.count()) != expected:
            assert time.monotonic() < deadline, (count, expected)
            time.sleep(0.001)

    def read(self, limit=1):
        head = load(self.head)
        count = min(limit, self.count())
        # The producer can reuse each slot immediately after we release head.
        items = [self.entry.from_buffer_copy(self.entries[(head + i) % RING_SIZE])
                 for i in range(count)]
        if count:
            previous = head
            head = (head + count) & MASK
            assert exchange(self.head, head) == previous
            if load(self.waiting):
                assert self.kick() == 0
                self.kicks += 1
        self.more = head != load(self.tail)
        if not self.more:
            # Both exchanges are sequentially consistent. Recheck after arming
            # so a producer racing this transition cannot strand an entry.
            exchange(self.armed, 1)
            self.more = head != load(self.tail)
        return items


def context(groups=1, notify=irq, index=0, register=True, exports=None):
    env = Env(c.sizeof(Env), groups, 0, notify)
    if groups & 2:
        roots = exports or [Export(1, os.fsencode(Path.cwd()), 0)]
        env.exports = (Export * len(roots))(*roots)
        env.export_count = len(roots)
    ctx = ptr()
    assert attach(env, c.byref(ctx)) == 0 and inspect(ctx, 0) == 0
    if groups & 1:
        ctx.events = Ring(ctx, socket_ring, Request(c.sizeof(Request), 1, 15), Event, index)
        if register:
            assert ctx.events.register() == 0
    return ctx


def create(ctx, kind=1, protocol=0, family=2, flags=0, error=0):
    req = Request(c.sizeof(Request), 1, 1, addr=Address(family), type=kind,
                  protocol=protocol, flags=flags)
    rc = lib.uk_host_socket_create(ctx, c.byref(req))
    assert rc == error, (rc, error)
    if error:
        assert not req.result_token
    else:
        assert 0 < req.result_token < (1 << 64) - 1 and inspect(ctx, req.result_token) > 0
    return req.result_token


def initialize(ctx):
    create(ctx, error=-115)
    assert notifications.get(timeout=5) == 1 << 15
    event, = ctx.events.read()
    assert event.kind == INIT and not event.token
    assert not ctx.events.count() and not inspect(ctx, 0)


def close(ctx, token, error=0):
    req = Request(c.sizeof(Request), 1, 3, token)
    assert lib.uk_host_socket_close(ctx, c.byref(req)) == error
    assert inspect(ctx, token) == -9


def os_count():
    if os.name == 'nt':
        count = u32()
        assert c.windll.kernel32.GetProcessHandleCount(ptr(-1), c.byref(count))
        return count.value
    return len(os.listdir('/dev/fd'))


def posix_sockets():
    fds = set()
    for name in os.listdir('/dev/fd'):
        fd = int(name)
        try:
            if stat.S_ISSOCK(os.fstat(fd).st_mode):
                fds.add(fd)
        except OSError:
            pass  # The descriptor used to enumerate /dev/fd has closed.
    return fds


def allow_many_handles():
    if os.name == 'posix':
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        needed = MANY + 64  # Leave room for the monitor, peers and Python.
        if hard != resource.RLIM_INFINITY:
            needed = min(needed, hard)
        if soft != resource.RLIM_INFINITY and soft < needed:
            resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))


@contextmanager
def no_free_fds():
    # Make the next OS open fail without allocating up to the system limit.
    import resource
    limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (3, limits[1]))
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, limits)


def check_posix(ctx):
    with no_free_fds():
        for _ in range(MANY):
            create(ctx, error=-24)
    assert inspect(ctx, 0) == 0
    before = posix_sockets()
    tokens = [create(ctx), create(ctx, 2)]
    fds = posix_sockets() - before
    assert len(fds) == 2
    for fd in fds:
        assert not os.get_blocking(fd) and not os.get_inheritable(fd)
    # Disable subprocess descriptor cleanup so only FD_CLOEXEC keeps these
    # sockets out of the child.
    probe = """
import os, stat, sys
for fd in sys.argv[1:]:
    try:
        assert not stat.S_ISSOCK(os.fstat(int(fd)).st_mode)
    except OSError:
        pass
"""
    subprocess.run([sys.executable, '-c', probe, *map(str, fds)], close_fds=False, check=True)
    for token in tokens:
        close(ctx, token)


def check_unbound(ctx):
    token = create(ctx, 2)
    name = Request(c.sizeof(Request), 1, 7, token)
    probe = Request(c.sizeof(Request), 1, 11, token)
    recv = Request(c.sizeof(Request), 1, 10, token)
    send = Request(c.sizeof(Request), 1, 9, token)
    bind = Request(c.sizeof(Request), 1, 4, token, addr=Address(2, 0, 1))
    assert lib.uk_host_socket_bind(ctx, bind) == -22  # IPv4 has no scope
    name.value = 1
    assert lib.uk_host_socket_getname(ctx, name) == -107
    name.value = 0
    assert lib.uk_host_socket_readable_bytes(ctx, probe) == 0
    assert lib.uk_host_socket_getname(ctx, name) == 0
    assert bytes(name.result_address) == bytes(Address(2))
    # FIONREAD must not bind an unbound UDP socket. A real receive does,
    # even when the caller passes zero capacity and gets EAGAIN.
    assert lib.uk_host_socket_recv(ctx, recv) == -11
    assert lib.uk_host_socket_getname(ctx, name) == 0 and name.result_address.port
    # Even a failed send without a destination can autobind on Linux.
    assert lib.uk_host_socket_send(ctx, send) == -89
    close(ctx, token)
    assert lib.uk_host_socket_recv(ctx, recv) == -9


def cycle(_):
    for i in range(250):
        token = create(ctx, 1 + i % 2)
        close(ctx, token)
        close(ctx, token, -9)


if __name__ == '__main__':
    for size, reserved in ((c.sizeof(Env) - 1, 0), (c.sizeof(Env), 1)):
        out = ptr()
        assert attach(Env(size, 1, reserved, irq), c.byref(out)) == -22 and not out

    denied = context(2)
    create(denied, error=-95)
    assert socket_ring(denied, Request(c.sizeof(Request), 1, 15)) == -95
    stop(denied)
    detach(denied)

    ctx = context(register=False)
    create(ctx, error=-22)
    ctx.events.check_registration()
    create(ctx, family=99, error=-97)
    create(ctx, kind=3, error=-95)
    create(ctx, protocol=17, error=-93)
    create(ctx, flags=1, error=-22)
    create(ctx, flags=1 << 31, error=-22)
    initialize(ctx)
    if os.name != 'nt':
        check_posix(ctx)
    check_unbound(ctx)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(cycle, range(8)))
    assert inspect(ctx, 0) == 0
    stop(ctx)
    assert ctx.events.kick() == -108
    detach(ctx)

    # Winsock and the thread pool have warmed up. Check actual OS handle
    # counts before and after detach with many unclosed sockets.
    allow_many_handles()
    stale = set()
    for _ in range(3):
        before = os_count()
        ctx = context()
        initialize(ctx)
        tokens = {create(ctx, 1 + i % 2) for i in range(MANY)}
        assert len(tokens) == inspect(ctx, 0) == MANY and tokens.isdisjoint(stale)
        for token in stale:
            assert inspect(ctx, token) == -9
        stale.update(tokens)
        active = os_count()
        assert active >= before + MANY
        stop(ctx)
        detach(ctx)
        after = os_count()
        assert after == before, (before, active, after)
        print(f'Host sockets {MANY}, OS counts {before}/{active}/{after}')
    assert notifications.empty()
    print('PASS Host socket flags, rollback, concurrency and cleanup')
