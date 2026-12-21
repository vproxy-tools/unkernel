# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify Windows namespace mutations, sharing, volume and handle boundaries."""
import _winapi
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import threading

from file import wait_contexts
from file_win import check, kernel
from handles import os_count, ptr
from moves import MoveVM, NOREPLACE
from paths import DIRECTORY, NOFOLLOW
from reads import identity
from writes import APPEND, EXCL, RDWR, UPDATE_POS, WRONLY


def links(root):
    vm = MoveVM()
    container = root / 'container'
    target = container / 'target'
    vm.mkdir(container)
    vm.mkdir(target.as_posix() + '/', 0o3751, uid=321, gid=456)
    info = vm.stat(path=target)
    assert (info.mode, info.uid, info.gid) == (stat.S_IFDIR | 0o3751, 321, 456)
    marker = target / 'keep'
    marker.write_bytes(b'untouched')
    junction = root / 'junction'
    _winapi.CreateJunction(str(target), str(junction))
    directory = vm.open(root, flags=DIRECTORY)
    vm.mkdir('junction/created', dir=directory, error=-40)
    assert not (target / 'created').exists()
    before = identity(vm.stat(path=junction, flags=NOFOLLOW))
    vm.unlink(junction, flags=DIRECTORY, error=-20)
    vm.unlink(junction.as_posix() + '/', flags=DIRECTORY, error=-20)
    renamed = root / 'renamed'
    vm.rename(junction, renamed)
    assert identity(vm.stat(path=renamed, flags=NOFOLLOW)) == before
    vm.unlink(renamed)
    assert not renamed.exists() and marker.read_bytes() == b'untouched'
    # Never traverse a final link during replacement or deletion.
    link = root / 'symlink'
    try:
        link.symlink_to(marker)
    except OSError as exc:
        if exc.winerror != 1314:
            raise
    else:
        source = root / 'source'
        source.write_bytes(b'new file')
        vm.rename(source, link)
        assert not link.is_symlink() and link.read_bytes() == b'new file'
        vm.unlink(link)
        link.symlink_to('missing')
        vm.unlink(link)
        assert not link.is_symlink() and marker.read_bytes() == b'untouched'
    for path in ('..', 'container/..'):
        vm.move(path, 'must-not-move', directory, directory, error=-13)
    for path in ('.', 'container/.'):
        vm.rename(path, 'must-not-move', directory, directory, error=-16)
        vm.unlink(path, directory, DIRECTORY, error=-22 if path.endswith('/.') or path == '.' else -39)
    vm.move(marker, 'file:stream', dir2=directory, error=-22)
    vm.rename(marker, 'NUL', dir2=directory, error=-95)
    vm.rename(marker, 'new/', dir2=directory, error=-20)
    vm.rename(marker, target, error=-21)
    vm.rename(target, marker, error=-20)
    assert marker.read_bytes() == b'untouched'
    check(vm)
    vm.finish()
    wait_contexts()


def shared(root):
    vm = MoveVM()
    a, b, alias = root / 'first', root / 'second', root / 'alias'
    a.write_bytes(b'first')
    b.write_bytes(b'second')
    os.link(a, alias)
    vm.rename(a, alias)
    vm.rename(a, alias, flags=NOREPLACE, error=-17)
    assert a.samefile(alias) and a.stat().st_nlink == 2
    vm.unlink(alias)

    # This native reader deliberately withholds FILE_SHARE_DELETE.
    fd = kernel.CreateFileW(str(a), 0x80000000, 3, None, 3, 0, None)
    assert fd != ptr(-1).value, c.get_last_error()
    try:
        vm.unlink(a, error=-13)
        vm.rename(a, alias, error=-13)
        vm.rename(b, a, error=-13)
        assert a.read_bytes() == b'first' and b.read_bytes() == b'second'
    finally:
        assert kernel.CloseHandle(fd)
    victim = vm.open(a, flags=RDWR | APPEND)
    vm.rename(b, a)
    vm.chmod(0o671, token=victim)
    vm.chown(3345, 6789, token=victim)
    assert vm.write(victim, b'!', flags=APPEND | UPDATE_POS) == 6
    assert vm.read(victim, 0, 16) == b'first!'
    assert a.read_bytes() == b'second' and vm.stat(path=a).uid == 65534
    vm.unlink(a)
    current = vm.create(a, flags=RDWR | EXCL)
    vm.write(current, b'recreated')
    assert vm.stat(token=victim).uid == 3345
    assert vm.stat(token=victim).nlink == 0
    assert a.read_bytes() == b'recreated'
    vm.close_file(current)
    vm.close_file(victim)
    vm.finish()
    wait_contexts()


def many_readers(root):
    vm = MoveVM()
    item = root / 'readers'
    item.write_bytes(b'unchanged')
    dest = root / 'readers-dest'
    vm.open(item, flags=WRONLY | APPEND)
    readers = [vm.open(item) for _ in range(96)]
    vm.mkdir(dest)
    vm.rename(item, dest, error=-21)
    assert item.read_bytes() == b'unchanged' and dest.is_dir()
    vm.unlink(dest, flags=DIRECTORY)
    vm.rename(item, dest)
    assert dest.read_bytes() == b'unchanged' and not item.exists()
    vm.unlink(dest)
    assert not dest.exists()
    for token in (readers[0], readers[-1]):
        assert vm.read(token, 0, 16) == b'unchanged'
    vm.finish()
    wait_contexts()


def competing(root):
    # The destination may appear after it was inspected. The rename
    # primitive still has to reject exactly one of the two callers.
    a, b = MoveVM(), MoveVM()
    gate = threading.Barrier(2, timeout=5)
    left, right, dest = root / 'left', root / 'right', root / 'winner'

    def attempt(vm, path):
        gate.wait()
        ident = vm.move(path, dest, flags=NOREPLACE)
        got, rc, token, end, flags = vm.result()
        assert got == ident and not (token or end or flags)
        return rc

    with ThreadPoolExecutor(max_workers=1) as pool:
        for _ in range(24):
            left.write_bytes(b'L')
            right.write_bytes(b'R')
            future = pool.submit(attempt, a, left)
            second = attempt(b, right)
            first = future.result()
            assert sorted([first, second]) == [-17, 0], (first, second)
            assert left.exists() == bool(first) and right.exists() == bool(second)
            assert dest.read_bytes() == (b'L' if not first else b'R')
            dest.unlink()
    a.finish()
    b.finish()
    wait_contexts()


def cross_volume(root):
    build = Path(__file__).resolve().parents[3] / 'vendor' / 'build'
    with TemporaryDirectory(dir=build) as tmp:
        other = Path(tmp)
        from moves import cross_exports
        vm = cross_exports(root, other)
        source = root / 'cross'
        target = other / 'cross'
        source.write_bytes(b'source volume')
        target.write_bytes(b'target volume')
        vm.move(source, target.name, dir2=vm.second, error=-18)
        vm.move('cross', 'absent', vm.root_token, vm.second, flags=NOREPLACE, error=-18)
        assert not (other / 'absent').exists()
        assert source.read_bytes() == b'source volume' and target.read_bytes() == b'target volume'
        print(f'PASS Windows cross-export EXDEV {root.drive} to {other.drive}')
        vm.finish()
        wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        before = os_count()
        links(root)
        shared(root)
        many_readers(root)
        competing(root)
        cross_volume(root)
        after = os_count()
        assert before == after, (before, after)
        print(f'PASS Windows name changes, links, sharing, NOREPLACE, handles {before}/{after}')
