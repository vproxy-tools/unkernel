# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check chmod and chown through the Host queue against native file identities."""
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory

from file import (BEFORE_IO, CANCEL, GATED, LIMIT, SOCKET, STARTED, cancel,
                  file_request, gate, inspect, invoke, ops, wait_contexts, wait_count)
from handles import os_count
from paths import CHDIR, CLOSE, DIRECTORY, NOFOLLOW, UNKNOWN
from reads import identity
from writes import WriteVM, calls

CHMOD, CHOWN = 12, 13
KEEP = (1 << 32) - 1
calls.update({CHMOD: invoke(ops.chmod), CHOWN: invoke(ops.chown)})


class AttrVM(WriteVM):
    def chmod(self, mode, path=None, token=0, dir=0, flags=0, error=0):
        ident = self.put(CHMOD, token, mode=mode, path=path, dir=dir, flags=flags)
        actual = self.result()
        assert actual == (ident, error, 0, 0, 0), (actual, path, token, mode)

    def chown(self, uid, gid, path=None, token=0, dir=0, flags=0, error=0):
        ident = self.put(CHOWN, token, uid=uid, gid=gid, path=path, dir=dir, flags=flags)
        actual = self.result()
        assert actual == (ident, error, 0, 0, 0), (actual, path, token, uid, gid)


def invalid(root):
    vm = AttrVM(SOCKET)
    for op in (CHMOD, CHOWN):
        vm.put(op, path=root, error=-95)
    vm.finish()
    vm = AttrVM()
    for op in (CHMOD, CHOWN):
        vm.put(op, error=-22)
        vm.put(op, token=UNKNOWN, error=-9)
        vm.put(op, path=root, flags=DIRECTORY, error=-22)
        vm.put(op, path=root, offset=1, error=-22)
        vm.put(op, path=root, data=b'!', error=-22)
    vm.put(CHMOD, path=root, mode=0o10000, error=-22)
    vm.put(CHMOD, path=root, uid=1, error=-22)
    vm.put(CHOWN, path=root, mode=1, error=-22)
    assert inspect(vm.ctx, STARTED)
    vm.chmod(0o700, root / 'absent', error=-2)
    vm.chown(KEEP, KEEP, root / 'absent', error=-2)
    vm.finish()
    wait_contexts()


def verify(vm, name, expected, **kwargs):
    item = vm.stat(**kwargs)
    assert stat.S_IMODE(item.mode) == expected, (name, oct(item.mode), oct(expected))
    assert identity(item) == identity(vm.stat(path=name))
    if os.name != 'nt':
        native = name.stat()
        assert (item.mode, item.uid, item.gid) == (native.st_mode, native.st_uid, native.st_gid)
    return item


def attributes(root):
    parent = root / 'before'
    parent.mkdir()
    old = Path.cwd()
    try:
        os.chdir(parent)
        vm = AttrVM()
    finally:
        os.chdir(old)
    selected = vm.open(parent, flags=DIRECTORY)
    vm.chmod(0o751, token=selected)
    original = verify(vm, parent, 0o751, token=selected)
    assert stat.S_ISDIR(original.mode)
    vm.chown(KEEP, original.gid, token=selected)
    directory = vm.open(parent, flags=DIRECTORY)
    cwd = vm.exchange(CHDIR, token=directory)[0]
    moved = root / 'after'
    parent.rename(moved)
    vm.chmod(0o711, token=cwd, flags=NOFOLLOW)
    verify(vm, moved, 0o711, token=directory)
    vm.chmod(0o700, token=directory)
    verify(vm, moved, 0o700, token=selected)
    leaf = moved / '权限'
    leaf.write_bytes(b'payload')
    token = vm.open(leaf)
    vm.chmod(0o641, path=leaf.name, dir=directory, flags=NOFOLLOW)
    item = verify(vm, leaf, 0o641, token=token)
    assert stat.S_ISREG(item.mode)
    uid, gid = (1234, 2345) if os.name == 'nt' else (item.uid, item.gid)
    vm.chown(uid, KEEP, path=leaf.name, dir=directory)
    got = vm.stat(token=token)
    assert (got.uid, got.gid) == (uid, item.gid)
    vm.chown(KEEP, gid, token=token, flags=NOFOLLOW)
    got = vm.stat(path=leaf)
    assert (got.uid, got.gid) == (uid, gid)
    vm.chown(KEEP, KEEP, path=leaf)
    vm.chmod(0o4751, path=leaf)
    got = verify(vm, leaf, 0o4751, token=token)
    assert (got.uid, got.gid) == (uid, gid)
    renamed = root / 'renamed'
    leaf.rename(renamed)
    leaf.write_bytes(b'replacement')
    vm.chmod(0o644, path=leaf)
    vm.chown(uid, gid, token=token)
    if sys.platform != 'darwin':
        verify(vm, renamed, 0o751, token=token)
    vm.chmod(0o000, token=token)
    vm.chmod(0o631, path=renamed)
    vm.chmod(0o710, token=token)
    verify(vm, renamed, 0o710, token=token)
    verify(vm, leaf, 0o644, path=leaf)
    assert vm.read(token, 0, 64) == b'payload'
    for obj in (token, directory, cwd):
        vm.close_file(obj)
        vm.put(CHMOD, obj, mode=0o600, error=-9)
        vm.put(CHOWN, obj, uid=uid, gid=gid, error=-9)
    vm.finish()
    wait_contexts()


def links(root):
    leaf, link, fifo = root / 'leaf', root / 'link', root / 'fifo'
    leaf.write_bytes(b'data')
    link.symlink_to(leaf.name)
    os.mkfifo(fifo)
    vm = AttrVM()
    leaf.chmod(0o660)
    vm.chmod(0o777, path=link, error=-40)
    verify(vm, leaf, 0o660, path=leaf)
    vm.chmod(0o700, path=link, flags=NOFOLLOW, error=0 if sys.platform == 'darwin' else -95)
    if sys.platform == 'darwin':
        assert stat.S_IMODE(link.lstat().st_mode) == 0o700
    assert stat.S_IMODE(leaf.stat().st_mode) == 0o660
    leaf.unlink()
    vm.chown(KEEP, link.lstat().st_gid, path=link, flags=NOFOLLOW)
    vm.chown(KEEP, KEEP, path=link, error=-40)
    before = fifo.stat()
    if sys.platform == 'linux':
        vm.chmod(0o777, path=fifo)
        vm.chown(KEEP, KEEP, path=fifo)
        assert fifo.is_fifo() and stat.S_IMODE(fifo.stat().st_mode) == 0o777
        assert os.path.samestat(before, fifo.stat())
    else:
        vm.chmod(0o777, path=fifo, error=-95)
        vm.chown(KEEP, KEEP, path=fifo, error=-95)
        assert before == fifo.stat()
    vm.finish()
    wait_contexts()


def deferred(root):
    vm = AttrVM()
    vm.pressure()
    leaf = root / 'deferred'
    leaf.write_bytes(b'held')
    token = vm.open(leaf)
    ctx = vm.ctx
    assert not gate(ctx, BEFORE_IO)
    try:
        pending = {vm.put(CHMOD, token, mode=0o641) for _ in range(inspect(ctx, LIMIT))}
        wait_count(ctx, GATED, len(pending))
        skipped = vm.put(CHMOD, token, mode=0o666)
        closing = vm.send(CLOSE, token=token)
        assert not cancel(ctx, file_request(CANCEL, skipped))
        vm.put(CHMOD, token, mode=0o777, error=-9)
    finally:
        assert not gate(ctx, 0)
    while pending:
        ident, rc, obj, end, flags = vm.result()
        pending.remove(ident)
        assert not (rc or obj or end or flags)
    assert vm.result() == (closing, 0, 0, 0, 0)
    verify(vm, leaf, 0o641, path=leaf)
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        invalid(root)
        before = os_count()
        attributes(root)
        if os.name != 'nt':
            links(root)
        deferred(root)
        after = os_count()
        assert before == after, (before, after)
    print(f'PASS Host chmod, chown, nofollow, cwd, renamed tokens and close, handles {before}/{after}')
