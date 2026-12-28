# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise two-path ownership, atomic moves and removal through the Host ABI."""
from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

from attrs import AttrVM
from file import (BEFORE_IO, BUSY, CANCEL, EXPORT_HANDLES, GATED, LIMIT, SOCKET, STARTED, SYMLINK,
                  cancel, file_request, gate, inspect, invoke, ops, wait_contexts, wait_count)
from handles import os_count
from paths import CLOSE, DIRECTORY, NOFOLLOW, OBJECTS, UNKNOWN, target
from reads import identity
from writes import APPEND, EXCL, RDWR, calls

MKDIR, UNLINK, RENAME = 14, 15, 16
NOREPLACE, EXCHANGE = 0x4000, 0x8000
calls.update({MKDIR: invoke(ops.mkdir), UNLINK: invoke(ops.unlink), RENAME: invoke(ops.rename)})


class MoveVM(AttrVM):
    def expect(self, ident, error):
        actual = self.result()
        assert actual == (ident, error, 0, 0, 0), (actual, ident, error)

    def mkdir(self, path, mode=0o700, dir=0, uid=0, gid=0, error=0):
        ident = self.put(MKDIR, path=path, mode=mode, dir=dir, uid=uid, gid=gid)
        self.expect(ident, error)

    def unlink(self, path, dir=0, flags=0, error=0):
        self.expect(self.put(UNLINK, path=path, dir=dir, flags=flags), error)

    def move(self, path, path2, dir=0, dir2=0, flags=0, error=0):
        req = target(RENAME, self.next_id, flags=flags, **self.relative(path, dir))
        dest = target(RENAME, self.next_id, **self.relative(path2, dir2))
        self.next_id += 1
        req.target[1] = dest.target[0]
        rc = calls[RENAME](self.ctx, req)
        assert rc == error, (path, path2, rc, error)
        for owner in (req, dest):
            if hasattr(owner, 'storage'):
                c.memset(owner.storage, 0xa5, len(owner.storage))
        return req.id

    def rename(self, path, path2, dir=0, dir2=0, flags=0, error=0):
        self.expect(self.move(path, path2, dir, dir2, flags), error)


def links(root):
    vm = MoveVM()
    flags = 0x40000 if os.name == 'nt' else 0
    create = invoke(ops.symlink)
    folder = root / 'syms'
    folder.mkdir()
    (folder / 'file').write_bytes(b'target')

    def request(name, text):
        req = target(SYMLINK, vm.next_id, flags=flags, **vm.relative(folder / name))
        vm.next_id += 1
        data = os.fsencode(text)
        req.text = c.create_string_buffer(data)
        t = req.target[1]
        t.kind, t.path, t.path_len = 4, c.addressof(req.text), len(data)
        return req

    for text in ('', 'bad\0suffix', 'a' * 4096):
        assert create(vm.ctx, request('bad', text)) == -22
    for field, value in [('kind', 1), ('token', 1), ('dir_token', vm.root_token)]:
        req = request('bad', 'file')
        setattr(req.target[1], field, value)
        assert create(vm.ctx, req) == -22
    req = request('bad', 'file')
    req.flags = DIRECTORY
    assert create(vm.ctx, req) == -22
    assert not (folder / 'bad').is_symlink()
    for name, text in [('relative', '../syms/file'), ('absolute', '/etc/os-release')]:
        req = request(name, text)
        assert not create(vm.ctx, req)
        c.memset(req.text, 0xa5, len(req.text))
        c.memset(req.storage, 0xa5, len(req.storage))
        vm.expect(req.id, 0)
        assert os.readlink(folder / name).replace('\\', '/') == text
        req = request(name, text)
        assert not create(vm.ctx, req)
        vm.expect(req.id, -17)
    assert (folder / 'relative').read_bytes() == b'target'
    vm.finish()
    wait_contexts()


def invalid(root):
    vm = MoveVM(SOCKET)
    leaf = root / 'absent'
    vm.put(MKDIR, path=leaf, error=-95)
    vm.put(UNLINK, path=leaf, error=-95)
    vm.move(root, leaf, error=-95)
    vm.finish()
    vm = MoveVM()
    for op in (MKDIR, UNLINK, RENAME):
        vm.put(op, token=UNKNOWN, error=-22)
        vm.put(op, dir=vm.root_token, error=-22)
        vm.put(op, path=leaf, flags=NOFOLLOW, error=-22)
    vm.put(MKDIR, path=leaf, mode=0o10000, error=-22)
    vm.put(UNLINK, path=leaf, mode=1, error=-22)
    vm.put(RENAME, path=leaf, error=-22)
    vm.move(leaf, None, dir2=vm.root_token, error=-22)
    vm.move(leaf, leaf, flags=NOREPLACE | EXCHANGE, error=-22)
    vm.move(leaf, leaf, flags=1, error=-22)
    vm.move(leaf, leaf, dir2=vm.root_token, error=-22)
    vm.move(leaf, b'a\0b', dir2=vm.root_token, error=-22)
    vm.move(leaf, 'x' * 4096, dir2=vm.root_token, error=-36)
    vm.move(leaf, 'x', dir2=UNKNOWN, error=-9)
    assert inspect(vm.ctx, STARTED) and not leaf.exists()
    vm.finish()
    wait_contexts()


def removed(root):
    vm = MoveVM()
    parent = root / '目录'
    vm.mkdir(parent, 0o751, uid=1234, gid=2345)
    vm.mkdir(parent, error=-17)
    directory = vm.open(parent, flags=DIRECTORY)
    info = vm.stat(token=directory)
    assert stat.S_ISDIR(info.mode)
    if os.name == 'nt':
        assert (stat.S_IMODE(info.mode), info.uid, info.gid) == (0o751, 1234, 2345)
    else:
        assert info.mode == parent.stat().st_mode and not info.mode & 0o026
    name = '文件'
    old = vm.create(name, RDWR | APPEND, dir=directory)
    vm.write(old, b'old')
    vm.unlink(parent, error=-21)
    vm.unlink(parent, flags=DIRECTORY, error=-39)
    vm.unlink(name, directory, DIRECTORY, error=-20)
    before = identity(vm.stat(token=old))
    vm.unlink(name, directory)
    assert not (parent / name).exists()
    vm.unlink(name, directory, error=-2)
    new = vm.create(name, RDWR | EXCL, dir=directory)
    vm.write(new, b'new')
    vm.chmod(0o644, token=new)
    vm.chmod(0o701, token=old)
    old_info, new_info = vm.stat(token=old), vm.stat(token=new)
    assert identity(old_info) == before != identity(new_info)
    assert stat.S_IMODE(old_info.mode) == 0o701 and stat.S_IMODE(new_info.mode) == 0o644
    assert vm.read(old, 0, 8) == b'old' and vm.read(new, 0, 8) == b'new'
    vm.close_file(old)
    vm.close_file(new)
    vm.unlink(name, directory)
    vm.close_file(directory)
    vm.unlink(parent, flags=DIRECTORY)
    assert not parent.exists() and inspect(vm.ctx, EXPORT_HANDLES) == 1
    vm.finish()
    wait_contexts()


def replace(root):
    vm = MoveVM()
    source, dest = root / 'src', root / 'dst'
    source.write_bytes(b'source')
    dest.write_bytes(b'dest')
    original = vm.open(source)
    victim = vm.open(dest)
    first = identity(vm.stat(token=original))
    second = identity(vm.stat(token=victim))
    vm.rename(source, source)
    vm.rename(source, dest, flags=NOREPLACE, error=-17)
    assert source.read_bytes() == b'source' and dest.read_bytes() == b'dest'
    if os.name == 'nt':
        vm.rename(source, dest, flags=EXCHANGE, error=-95)
    else:
        vm.rename(source, dest, flags=EXCHANGE)
        assert identity(vm.stat(path=source)) == second
        assert identity(vm.stat(path=dest)) == first
        vm.rename(dest, source, flags=EXCHANGE)
    assert identity(vm.stat(path=source)) == first and identity(vm.stat(path=dest)) == second
    vm.rename(source, dest)
    assert not source.exists() and identity(vm.stat(path=dest)) == first
    assert vm.read(victim, 0, 64) == b'dest' and vm.read(original, 0, 64) == b'source'
    vm.rename(dest, source, flags=NOREPLACE)
    assert not dest.exists() and source.read_bytes() == b'source'
    vm.close_file(victim)
    vm.close_file(original)
    vm.unlink(source)
    vm.finish()
    wait_contexts()


def relative(root):
    cwd = root / 'cwd'
    cwd.mkdir()
    old = Path.cwd()
    try:
        os.chdir(cwd)
        vm = MoveVM()
    finally:
        os.chdir(old)
    selected = vm.open(cwd, flags=DIRECTORY)
    vm.mkdir('left', dir=selected)
    vm.mkdir('right', dir=selected)
    # Windows permits moving an open directory but can reject a move
    # when a descendant is open. Move the cached cwd first.
    vm.rename(cwd, root / 'updated')
    cwd = root / 'updated'
    left = vm.open('left', selected, DIRECTORY)
    right = vm.open('right', selected, DIRECTORY)
    vm.rename('left', 'moved', selected, selected)
    (cwd / 'moved' / 'a').write_bytes(b'stable')
    vm.rename('a', 'b', left, selected)
    vm.rename('b', 'c', selected, right)
    vm.rename('c', 'd', right, right)
    vm.rename('d', 'e', right, left)
    vm.rename('e', root / 'absolute', dir=left)
    vm.rename(root / 'absolute', 'done', dir2=right)
    assert (cwd / 'right' / 'done').read_bytes() == b'stable'
    vm.close_file(left)
    vm.close_file(right)
    vm.finish()
    wait_contexts()


def held(root, same, revoke):
    vm = MoveVM()
    vm.pressure()
    ctx = vm.ctx
    left, right = root / 'left', root / 'right'
    left.mkdir()
    right.mkdir()
    source = left / 'source'
    dest = (left if same else right) / 'dest'
    source.write_bytes(b'queued')
    a = vm.open(left, flags=DIRECTORY)
    b = a if same else vm.open(right, flags=DIRECTORY)
    regular = vm.open(source)
    # A failed second lookup must not leave the first directory pinned.
    vm.move('source', 'dest', a, regular, error=-20)
    vm.close_file(regular)
    vm.move('source', 'dest', a, regular, error=-9)
    assert not gate(ctx, BEFORE_IO)
    try:
        expected = set()
        if revoke:
            expected = {vm.put(MKDIR, path=root / str(i), mode=0o700)
                        for i in range(inspect(ctx, LIMIT))}
            wait_count(ctx, GATED, len(expected))
        moving = vm.move('source', 'dest', a, b, NOREPLACE)
        if not revoke:
            wait_count(ctx, GATED, 1)
        closes = {vm.send(CLOSE, token=token) for token in {a, b}}
        vm.move('source', 'dest', a, b, error=-9)
        if revoke:
            assert not cancel(ctx, file_request(CANCEL, moving))
        else:
            assert cancel(ctx, file_request(CANCEL, moving)) == -114
            expected.add(moving)
        assert inspect(ctx, BUSY) == len(expected) + len(closes)
    finally:
        assert not gate(ctx, 0)
    while expected or closes:
        ident, rc, token, end, flags = vm.result()
        assert not (rc or token or end or flags)
        if ident in closes:
            assert moving not in expected
            closes.remove(ident)
        else:
            expected.remove(ident)
    assert not (inspect(ctx, OBJECTS) - 1) and not inspect(ctx, BUSY)
    assert source.exists() == revoke and dest.exists() != revoke
    assert (source if revoke else dest).read_bytes() == b'queued'
    vm.finish()
    wait_contexts()


@contextmanager
def second_volume(root):
    if sys.platform == 'darwin':
        # The normal temporary directories all share the APFS data volume.
        with TemporaryDirectory(dir=root) as scratch:
            mount = Path(scratch) / 'volume'
            mount.mkdir()
            image = Path(scratch) / 'scratch.dmg'
            subprocess.run(['hdiutil', 'create', '-quiet', '-size', '16m', '-fs', 'HFS+',
                            '-volname', 'uk-file-test', '-layout', 'NONE', image], check=True)
            subprocess.run(['hdiutil', 'attach', '-quiet', '-nobrowse', '-mountpoint', mount, image],
                           check=True)
            try:
                yield mount
            finally:
                subprocess.run(['hdiutil', 'detach', '-quiet', mount], check=True)
    else:
        other = next(path for path in map(Path, ('/dev/shm', '/tmp', '/var/tmp'))
                     if path.is_dir() and path.stat().st_dev != root.stat().st_dev and
                     os.access(path, os.W_OK | os.X_OK))
        with TemporaryDirectory(dir=other) as tmp:
            yield Path(tmp)


def cross_exports(root, other):
    from handles import Export
    vm = MoveVM(root=root, exports=[Export(1, os.fsencode(root), 0),
                                    Export(2, os.fsencode(other), 0)])
    vm.second = vm.open_root(2)
    return vm


def posix(root):
    vm = MoveVM()
    leaf, link, moved = root / 'leaf', root / 'link', root / 'moved'
    leaf.write_bytes(b'target')
    link.symlink_to(leaf)
    vm.rename(link, moved)
    assert moved.is_symlink()
    vm.unlink(moved)
    assert not moved.is_symlink() and leaf.read_bytes() == b'target'
    os.link(leaf, link)
    vm.rename(leaf, link)
    assert leaf.samefile(link)
    fifo = root / 'fifo'
    os.mkfifo(fifo)
    if sys.platform == 'linux':
        vm.rename(fifo, moved)
        assert moved.is_fifo() and not fifo.exists()
        vm.unlink(moved)
        assert not moved.exists()
        os.mkfifo(fifo)
        vm.rename(link, fifo)
        assert fifo.samefile(leaf) and not link.exists()
    else:
        vm.unlink(fifo, error=-95)
        vm.rename(fifo, moved, error=-95)
        vm.rename(leaf, fifo, error=-95)
        assert fifo.is_fifo() and leaf.samefile(link)
    with second_volume(root) as other:
        assert root.stat().st_dev != other.stat().st_dev
        dest = other / 'cross'
        dest.write_bytes(b'untouched')
        across = cross_exports(root, other)
        across.move(leaf, dest.name, dir2=across.second, error=-18)
        across.finish()
        assert dest.read_bytes() == b'untouched' and leaf.read_bytes() == b'target'
        print(f'PASS {sys.platform} cross-volume EXDEV, source and destination preserved')
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        links(root)
        invalid(root)
        removed(root)
        before = os_count()
        replace(root)
        relative(root)
        for same in (False, True):
            for revoke in (False, True):
                with TemporaryDirectory(dir=root) as case:
                    held(Path(case), same, revoke)
        if os.name != 'nt':
            posix(root)
        after = os_count()
        assert before == after, (before, after)
    print(f'PASS Host unlink, recreate, atomic rename and dual-directory cancellation, handles {before}/{after}')
