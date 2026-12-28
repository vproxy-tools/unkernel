# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise Host paths and handle lifetimes independently of the guest VFS."""
import ctypes as c
import os
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
import sys
import threading

from file import (BEFORE_DELIVERY, BEFORE_IO, BUSY, CANCEL, CAPACITY, EXPORT_HANDLES,
                  DONE, FILE, GATED, GETCWD, AT_ROOT, LIMIT, MAX_INLINE, STARTED,
                  FileVM, cancel, encoded, export_request, file_request, gate, inspect, invoke,
                  ops, submit, wait_contexts, wait_count)
from handles import Export, MANY, allow_many_handles, os_count

OPEN, CLOSE, ACCESS, CHDIR = 1, 3, 11, 17
UNKNOWN = 0xfedcba9876543210  # Used only with an empty VM.
DIRECTORY, NOFOLLOW, EACCESS = 1, 2, 2048
OBJECTS, CLOSING = 13, 14
calls = {OPEN: invoke(ops.open), CLOSE: invoke(ops.close), ACCESS: invoke(ops.access),
         CHDIR: invoke(ops.chdir), GETCWD: submit}


def target(op, ident, path=None, dir=0, token=0, flags=0, mode=0):
    req = file_request(op, ident, flags=flags, mode=mode,
                       length=MAX_INLINE if op == GETCWD else 0)
    t = req.target[0]
    t.kind, t.token, t.dir_token = 2 if token else 1, token, dir
    if path is not None:
        data = os.fsencode(path.as_posix() if isinstance(path, Path) else path)
        # No trailing NUL in the ABI, and this memory can change after SUBMIT.
        req.storage = c.create_string_buffer(data, len(data))
        t.path, t.path_len = c.addressof(req.storage), len(data)
    return req


class Peer(FileVM):
    def __init__(self, groups=FILE, root=None, exports=None):
        super().__init__(groups, root=root or Path(gettempdir()).resolve(), exports=exports)
        self.next_id = 1

    def relative(self, path=None, dir=0, **kwargs):
        # Fixture paths are expressed in the host test directory. Send
        # only their unnormalized suffix and the VM's pinned root token.
        if not dir and path is not None and hasattr(self, "root_token"):
            text = os.fsdecode(path)
            if isinstance(path, Path):
                text = path.as_posix()
            prefixes = [self.root.as_posix()]
            if self.root == Path(gettempdir()).resolve():
                prefixes.append(Path(gettempdir()).as_posix())
            for prefix in prefixes:
                if text == prefix or text.startswith(prefix + "/"):
                    path, dir = text[len(prefix)+1:] or ".", self.root_token
                    break
        return dict(path=path, dir=dir, **kwargs)

    def send(self, op, error=0, **kwargs):
        req = target(op, self.next_id, **self.relative(**kwargs))
        self.next_id += 1
        rc = calls[op](self.ctx, req)
        assert rc == error, (op, kwargs, rc, error)
        if hasattr(req, 'storage'):
            c.memset(req.storage, 0xa5, len(req.storage))
        return req.id

    def receive(self):
        ident, result, token, end, flags, data = self.completion()
        assert ident and not end and len(data) == max(result, 0)
        flags &= ~AT_ROOT
        assert flags in (0, DIRECTORY) and (not result or not (token or flags))
        return ident, result, token, flags, data

    def exchange(self, op, error=0, **kwargs):
        ident = self.send(op, **kwargs)
        got, rc, token, flags, data = self.receive()
        assert (got, rc) == (ident, error), (op, kwargs, got, rc, ident, error)
        assert bool(token) == (op in (OPEN, CHDIR) and not error)
        if not error and (op == CHDIR or kwargs.get('flags', 0) & DIRECTORY):
            assert flags == DIRECTORY
        return token, flags, data

    def open(self, path, dir=0, flags=0, error=0):
        return self.exchange(OPEN, error, path=path, dir=dir, flags=flags)[0]

    def access(self, path=None, dir=0, token=0, mode=0, flags=0, error=0):
        self.exchange(ACCESS, error, path=path, dir=dir, token=token, mode=mode, flags=flags)

    def close_file(self, token):
        self.exchange(CLOSE, token=token)

    def check_cwd(self, path, token=0):
        data = encoded(path.relative_to(self.root))
        assert self.exchange(GETCWD, len(data), token=token or self.root_token)[2] == data


def boundaries(root):
    base = root / 'export'
    base.mkdir()
    child = base / 'child'
    child.mkdir()
    (child / 'test').write_bytes(b'data')
    vm = Peer(root=base, exports=[Export(1, os.fsencode(base), 0),
                                 Export(2, os.fsencode(base), 1)])
    assert calls[OPEN](vm.ctx, export_request(99)) == -13
    ro = vm.open_root(2, read_only=True)
    for flags in (8, 16, 32):
        vm.send(OPEN, path='child/test', dir=ro, flags=flags, error=-30)
    vm.exchange(CHDIR, path='..', dir=vm.root_token, error=-13)
    for suffix in ('../test', 'child/..', 'child//../test'):
        vm.send(OPEN, path=suffix, dir=vm.root_token, error=-13)
    directory = vm.open(child)
    moved = root / 'export-other'
    child.rename(moved)
    vm.exchange(CHDIR, path='..', dir=directory, error=-116)
    vm.exchange(GETCWD, token=directory, error=-116)
    vm.close_file(vm.open('test', directory))
    moved.rename(child)
    vm.close_file(directory)
    base.rename(root / 'relocated')
    base.mkdir()
    vm.close_file(vm.open('child/test', vm.root_token))
    vm.close_file(vm.open('child/test', ro))
    assert (root / 'relocated' / 'child' / 'test').read_bytes() == b'data'
    vm.finish()
    wait_contexts()


def lookup(root, leaf):
    old = Path.cwd()
    try:
        os.chdir(root)
        vm = Peer(root=root)
    finally:
        os.chdir(old)
    ctx = vm.ctx
    vm.send(CLOSE, token=UNKNOWN, error=-9)
    vm.send(CLOSE, token=1 << 63, error=-9)
    vm.send(OPEN, path=leaf, dir=vm.root_token, error=-22)
    vm.send(OPEN, path='relative', error=-22)
    vm.send(OPEN, path=b'bad\0path', dir=vm.root_token, error=-22)
    vm.send(OPEN, path=b'x' * 4096, dir=vm.root_token, error=-36)
    for flags in (256, 1 << 31):
        vm.send(OPEN, path=leaf, flags=flags, error=-95)
    assert inspect(ctx, STARTED)
    vm.send(OPEN, path=leaf, flags=32, error=-95)
    assert vm.exchange(OPEN, path=root)[1] == DIRECTORY
    vm.access(leaf, mode=4)
    vm.open(leaf, flags=DIRECTORY, error=-20)
    vm.open(leaf.as_posix() + '/', error=-20)
    vm.access(root / 'absent', error=-2)
    assert inspect(ctx, EXPORT_HANDLES) == 1
    vm.check_cwd(root)
    assert inspect(ctx, EXPORT_HANDLES) == 1
    vm.access(token=vm.root_token, mode=1, flags=EACCESS)
    regular = vm.open(leaf.name, vm.root_token, flags=4 | 64 | 128 | 512 | 1024)
    vm.access(token=regular, mode=4)
    vm.send(CHDIR, token=regular, error=-20)
    vm.send(GETCWD, token=regular, error=-20)
    vm.send(OPEN, path='.', dir=regular, error=-20)
    vm.close_file(regular)
    replacement = vm.open(leaf)
    assert regular != replacement
    vm.send(CLOSE, token=regular, error=-9)
    vm.send(ACCESS, token=regular, error=-9)
    foreign = Peer()
    foreign.send(CLOSE, token=replacement, error=-9)
    foreign.finish()
    vm.close_file(replacement)
    if os.name == 'nt':
        vm.send(OPEN, path='C:relative', dir=vm.root_token, error=-22)
        vm.send(OPEN, path='//server/share', error=-22)
    else:
        link = root / 'link'
        link.symlink_to(leaf)
        vm.open(link, flags=NOFOLLOW, error=-40)
        vm.open(link, error=-40)
        fifo = root / 'fifo'
        os.mkfifo(fifo)
        if sys.platform == 'linux':
            vm.close_file(vm.open(fifo))
        else:
            vm.open(fifo, error=-95)
    assert Path.cwd() == old and leaf.read_bytes() == b'unchanged'
    vm.finish()  # Deliberately leave the first directory open.
    wait_contexts()


def rename(root, leaf):
    parent = root / 'before'
    parent.mkdir()
    (parent / 'child').write_bytes(b'x')
    vm = Peer()
    base = vm.open(root, flags=DIRECTORY)
    directory = vm.exchange(CHDIR, path='before', dir=base)[0]
    copy = vm.exchange(CHDIR, token=directory)[0]
    assert len({base, directory, copy}) == 3
    vm.close_file(base)
    vm.close_file(directory)
    after = root / 'after'
    parent.rename(after)
    parent.mkdir()
    vm.check_cwd(after, copy)
    vm.close_file(vm.open('./child', copy))
    vm.send(OPEN, path='../' + leaf.name, dir=copy, error=-13)
    parent_fd = vm.exchange(CHDIR, path='..', dir=copy)[0]
    vm.close_file(vm.open(leaf.name, parent_fd))
    vm.close_file(parent_fd)
    vm.access('child', dir=copy, mode=4)
    vm.access(token=copy, mode=1)
    vm.close_file(copy)
    assert inspect(vm.ctx, EXPORT_HANDLES) == 1 and not (inspect(vm.ctx, OBJECTS) - 1)
    vm.finish()
    wait_contexts()


def saturated_close(root, leaf):
    vm = Peer()
    vm.pressure()
    ctx = vm.ctx
    directory = vm.open(root, flags=DIRECTORY)
    capacity = inspect(ctx, CAPACITY)
    assert not gate(ctx, BEFORE_IO)
    try:
        ids = [vm.send(OPEN, path=leaf.name, dir=directory) for _ in range(capacity)]
        wait_count(ctx, GATED, inspect(ctx, LIMIT))
        vm.send(OPEN, path=leaf, error=-11)
        closing = vm.send(CLOSE, token=directory)
        vm.send(CLOSE, token=directory, error=-9)
        vm.send(ACCESS, token=directory, error=-9)
        assert cancel(ctx, file_request(CANCEL, ids[0])) == -114
        assert cancel(ctx, file_request(CANCEL, closing)) == -114
        assert not cancel(ctx, file_request(CANCEL, ids.pop()))
        assert inspect(ctx, CLOSING) == 1 and inspect(ctx, BUSY) == capacity
        assert (inspect(ctx, OBJECTS) - 1) == 1 and not inspect(ctx, DONE)
    finally:
        assert not gate(ctx, 0)
    # Publication retires the directory and makes child tokens live even
    # before this consumer advances the ring head.
    wait_count(ctx, DONE, capacity)
    assert not inspect(ctx, CLOSING) and (inspect(ctx, OBJECTS) - 1) == len(ids)
    opened = []
    while ids:
        ident, rc, token, flags, _ = vm.receive()
        assert ident in ids and not rc and not flags and token and token not in opened
        ids.remove(ident)
        opened.append(token)
    assert vm.receive() == (closing, 0, 0, 0, b'')
    assert not inspect(ctx, CLOSING) and (inspect(ctx, OBJECTS) - 1) == len(opened)
    for token in opened:
        vm.close_file(token)
    vm.finish()
    wait_contexts()


def delayed_stop(leaf, stage):
    vm = Peer()
    ctx = vm.ctx
    token = vm.open(leaf)
    assert not gate(ctx, stage)
    try:
        vm.send(CLOSE, token=token)
        vm.send(OPEN, path=leaf)
        wait_count(ctx, GATED, 2)
        assert (inspect(ctx, OBJECTS) - 1) == 1
        before = list(vm.masks)
        thread = threading.Thread(target=vm.finish, daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive() and inspect(ctx, GATED) == 2
    finally:
        assert not gate(ctx, 0)
    wait_contexts()
    assert vm.masks == before


def cancel_race(root, leaf):
    vm = Peer()
    vm.pressure()
    ctx = vm.ctx
    for _ in range(8):
        directory = vm.open(root, flags=DIRECTORY)
        assert not gate(ctx, BEFORE_IO)
        blockers = {vm.send(ACCESS, path=leaf) for _ in range(inspect(ctx, LIMIT))}
        wait_count(ctx, GATED, len(blockers))
        child = vm.send(OPEN, path=leaf.name, dir=directory)
        closing = vm.send(CLOSE, token=directory)
        # Race signal cancellation with a worker taking the only reference
        # delaying CLOSE. Exactly one side owns the final result.
        thread = threading.Thread(target=gate, args=(ctx, 0))
        thread.start()
        rc = cancel(ctx, file_request(CANCEL, child))
        thread.join()
        assert rc in (0, -114)
        wanted = blockers | {closing}
        if rc:
            wanted.add(child)
        opened = 0
        while wanted:
            ident, result, token, flags, _ = vm.receive()
            assert ident in wanted and not result and not flags
            wanted.remove(ident)
            if ident == child:
                assert token and closing in wanted
                opened = token
            else:
                assert not token
        if opened:
            vm.close_file(opened)
        assert not (inspect(ctx, OBJECTS) - 1) and not inspect(ctx, BUSY)
    vm.finish()
    wait_contexts()


def many_closes(leaf):
    allow_many_handles()
    vm = Peer()
    tokens = {vm.open(leaf) for _ in range(MANY)}
    assert len(tokens) == (inspect(vm.ctx, OBJECTS) - 1) == MANY
    assert not gate(vm.ctx, BEFORE_IO)
    try:
        ids = {vm.send(CLOSE, token=t) for t in tokens}
        assert inspect(vm.ctx, CLOSING) == inspect(vm.ctx, BUSY) == MANY
        for ident in (min(ids), max(ids)):
            assert calls[ACCESS](vm.ctx, target(ACCESS, ident, **vm.relative(path=leaf))) == -114
            assert cancel(vm.ctx, file_request(CANCEL, ident)) == -114
        # CLOSE has independent capacity. Ordinary requests can still queue.
        ids.add(vm.send(ACCESS, path=leaf))
        assert inspect(vm.ctx, BUSY) == MANY + 1
    finally:
        assert not gate(vm.ctx, 0)
    while ids:
        ident, result, token, flags, _ = vm.receive()
        assert not (result or token or flags)
        ids.remove(ident)
    assert not inspect(vm.ctx, CLOSING) and not (inspect(vm.ctx, OBJECTS) - 1)
    replacement = vm.open(leaf)
    assert replacement not in tokens
    for token in tokens:
        vm.send(CLOSE, token=token, error=-9)
    vm.close_file(replacement)
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        leaf = root / 'source 文件'
        leaf.write_bytes(b'unchanged')
        boundaries(root)
        lookup(root, leaf)
        rename(root, leaf)
        before = os_count()
        saturated_close(root, leaf)
        cancel_race(root, leaf)
        many_closes(leaf)
        for stage in (BEFORE_IO, BEFORE_DELIVERY):
            delayed_stop(leaf, stage)
        after = os_count()
        assert before == after, (before, after)
        leaf.rename(root / 'released')
    print(f'PASS Host export-relative paths, cwd references, close reservation and stop, handles {before}/{after}')
