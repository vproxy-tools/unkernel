# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check Windows creation EAs, write packets and synchronous append position."""
import ctypes as c
import msvcrt
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory
import threading

from events import IN, READY, request
from file import (CANCEL, DONE, FILE, GATED, SOCKET, cancel, file_request, gate,
                  inspect, wait_contexts, wait_count)
from file_win import FAIL_FILE, FAIL_PORT, check, exclusive, fail, kernel
from handles import lib, os_count, u32
from paths import CLOSE, DIRECTORY, NOFOLLOW, OBJECTS
from read_win import AFTER_SUBMISSION, CANCEL_IO, EARLY, INFLIGHT, PACKETS
from writes import (AFTER_APPEND, APPEND, DSYNC, EXCL, RDWR, SYNC, TRUNC,
                    UPDATE_POS, WRITE, WRONLY, WriteVM)

ORDINARY = APPEND | UPDATE_POS


def creation(root):
    vm = WriteVM()
    directory = vm.open(root, flags=DIRECTORY)
    for i, access in enumerate((0, WRONLY, RDWR)):
        path = root / f'新建-{i}'
        token = vm.create(path, access | EXCL, mode=0o6751, uid=0xfedcba98, gid=765)
        info = vm.stat(token=token)
        assert (info.mode, info.uid, info.gid) == (stat.S_IFREG | 0o6751, 0xfedcba98, 765)
        vm.close_file(token)
        other = vm.create(path.name, access, mode=0, dir=directory, uid=3, gid=4)
        same = vm.stat(token=other)
        assert (same.mode, same.uid, same.gid) == (info.mode, info.uid, info.gid)
        vm.close_file(other)
    untouched = root / 'native'
    untouched.write_bytes(b'old')
    old = vm.stat(path=untouched)
    token = vm.create('native', WRONLY | TRUNC, dir=directory)
    current = vm.stat(token=token)
    assert current.size == 0
    assert (current.mode, current.uid, current.gid) == (old.mode, old.uid, old.gid)
    vm.close_file(token)
    # Write-through is an open-time property. An unsupported per-operation
    # request must never submit a packet or acquire an append handle.
    token = vm.open(untouched, flags=WRONLY)
    for flags in (SYNC, DSYNC, SYNC | ORDINARY, DSYNC | APPEND):
        vm.write(token, b'x', flags=flags, error=-95)
    assert not inspect(vm.ctx, PACKETS) and untouched.read_bytes() == b''
    vm.close_file(token)
    for mode in (SYNC, DSYNC):
        token = vm.open(untouched, flags=WRONLY | mode | TRUNC)
        vm.write(token, b'one', flags=mode)
        assert vm.write(token, b'two', flags=mode | ORDINARY) == 6
        vm.sync(token, DSYNC)
        vm.close_file(token)
        assert untouched.read_bytes() == b'onetwo'
    vm.finish()
    wait_contexts()


def links(root):
    victim = root / 'victim'
    victim.write_bytes(b'keep')
    symlink = root / 'link'
    try:
        symlink.symlink_to(victim.name)
    except OSError as exc:
        if exc.winerror == 1314:
            return
        raise
    directory = root / 'dirlink'
    directory.symlink_to('.', target_is_directory=True)
    dangling = root / 'dangling'
    dangling.symlink_to('new-target')
    vm = WriteVM()
    for link in symlink, directory, dangling:
        vm.create(link, flags=WRONLY | TRUNC | NOFOLLOW, error=-40)
        vm.create(link, flags=WRONLY | TRUNC | EXCL, error=-17)
    assert victim.read_bytes() == b'keep' and not dangling.exists()
    vm.create(dangling, mode=0o640, error=-40)
    assert not (root / 'new-target').exists()
    vm.finish()
    wait_contexts()


def interleave(root):
    path = root / 'interleave'
    path.write_bytes(b'abc')
    vm = WriteVM(FILE | SOCKET)
    ctx = vm.ctx
    first = vm.open(path, flags=WRONLY | APPEND)
    second = vm.open(path, flags=RDWR)  # Late append handle acquisition.
    udp = vm.first_socket(2)
    addr = vm.bind(udp)
    vm.start(udp)
    check(vm, 1, 2, 1, 1)
    moved = path.rename(root / 'moved')
    path.write_bytes(b'untouched')
    assert not gate(ctx, AFTER_APPEND)
    try:
        ident = vm.put(WRITE, first, b'12345', flags=ORDINARY)
        wait_count(ctx, GATED, 1)
        assert moved.read_bytes() == b'abc12345'
        assert not inspect(ctx, INFLIGHT) and not inspect(ctx, PACKETS)
        assert cancel(ctx, file_request(CANCEL, ident)) == -114
        assert vm.write(second, b'ABCDEFG', flags=ORDINARY) == 15
        assert not inspect(ctx, PACKETS)
        vm.write(second, b'6789', offset=23, flags=APPEND)
        assert inspect(ctx, PACKETS) == 1
        assert vm.read(second, 0, 32) == b'abc12345ABCDEFG6789'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.sendto(b'x', addr)
            assert vm.take(READY, udp).edges == IN
            assert not lib.uk_host_socket_recv(ctx, request(10, udp))
        vm.close(udp)
        assert not inspect(ctx, CANCEL_IO) and inspect(ctx, PACKETS) == 2
        assert inspect(ctx, GATED) == 1
        assert not ctx.files.count()
    finally:
        assert not gate(ctx, 0)
    assert vm.result() == (ident, 5, 0, 8, 0)
    assert vm.write(first, b'xy', flags=ORDINARY) == 21
    vm.close_file(second)
    vm.close_file(first)
    exclusive(moved)
    assert path.read_bytes() == b'untouched' and moved.read_bytes() == b'abc12345ABCDEFG6789xy'
    vm.finish()
    wait_contexts()


def many_readers(path):
    path.write_bytes(b'base')
    vm = WriteVM()
    for reason in FAIL_PORT, FAIL_FILE:
        assert not fail(vm.ctx, reason)
        vm.open(path, flags=WRONLY | APPEND | TRUNC, error=-5)
        assert not (inspect(vm.ctx, OBJECTS) - 1) and path.read_bytes() == b'base'
        exclusive(path)
    assert not fail(vm.ctx, 0)
    late = vm.open(path, flags=WRONLY)
    early = vm.open(path, flags=WRONLY | APPEND)
    readers = [vm.open(path) for _ in range(96)]
    # Fail association after opening the append and EA handles, with the
    # IOCP already running. Truncation must still be deferred.
    assert not fail(vm.ctx, FAIL_FILE)
    vm.open(path, flags=WRONLY | APPEND | TRUNC, error=-5)
    assert not fail(vm.ctx, 0)
    assert (inspect(vm.ctx, OBJECTS) - 1) == len(readers) + 2
    assert path.read_bytes() == b'base'
    vm.close_file(vm.create(path.with_suffix('.new'), flags=WRONLY | APPEND))
    assert vm.write(early, b'1', flags=ORDINARY) == 5
    vm.write(late, b'2', flags=APPEND)  # Positioned EOF needs no additional handle.
    assert vm.write(late, b'3', flags=ORDINARY) == 7
    assert vm.read(readers[-1], 0, 8) == b'base123'
    vm.close_file(early)
    vm.close_file(late)
    for token in readers:
        vm.close_file(token)
    exclusive(path)
    assert path.read_bytes() == b'base123'
    vm.finish()
    wait_contexts()


def early_completion(path):
    vm = WriteVM()
    token = vm.create(path)
    ctx = vm.ctx
    assert not gate(ctx, AFTER_SUBMISSION)
    ident = vm.put(WRITE, token, b'written once', flags=APPEND)
    try:
        wait_count(ctx, EARLY, 1)
        wait_count(ctx, GATED, 1)
        closing = vm.send(CLOSE, token=token)
        assert inspect(ctx, INFLIGHT) == 1 and not inspect(ctx, DONE)
        assert cancel(ctx, file_request(CANCEL, ident)) == -114
        exclusive(path, busy=True)
    finally:
        assert not gate(ctx, 0)
    assert vm.result() == (ident, 12, 0, 0, 0)
    assert vm.result() == (closing, 0, 0, 0, 0)
    assert inspect(ctx, PACKETS) == 1 and not inspect(ctx, INFLIGHT)
    assert not ctx.files.count()
    exclusive(path)
    assert path.read_bytes() == b'written once'
    vm.finish()
    wait_contexts()


def high_offset(path):
    offset = (1 << 32) + 19
    with path.open('wb') as stream:
        count = u32()
        fd = msvcrt.get_osfhandle(stream.fileno())
        assert kernel.DeviceIoControl(fd, 0x900c4, None, 0, None, 0, c.byref(count), None)
    vm = WriteVM()
    token = vm.open(path, flags=RDWR)
    vm.truncate(offset, token=token)
    assert vm.write(token, b'AB', flags=ORDINARY) == offset + 2
    vm.write(token, b'CD', flags=APPEND)
    vm.write(token, b'x', offset=offset + 1)
    assert vm.read(token, offset, 8) == b'AxCD'
    assert vm.read(token, 19, 4) == bytes(4)
    vm.finish()
    wait_contexts()


def detached(path):
    vm = WriteVM()
    token = vm.create(path, flags=WRONLY | APPEND)
    ctx = vm.ctx
    assert not gate(ctx, AFTER_APPEND)
    try:
        vm.put(WRITE, token, b'final', flags=ORDINARY)
        wait_count(ctx, GATED, 1)
        vm.send(CLOSE, token=token)
        assert not inspect(ctx, INFLIGHT) and not inspect(ctx, DONE)
        masks = list(vm.masks)
        thread = threading.Thread(target=vm.finish, daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive()
        exclusive(path, busy=True)
    finally:
        assert not gate(ctx, 0)
    wait_contexts()
    exclusive(path)
    assert path.read_bytes() == b'final' and vm.masks == masks


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        warmup = root / 'warmup'
        warmup.mkdir()
        interleave(warmup)
        before = os_count()
        creation(root)
        links(root)
        interleave(root)
        many_readers(root / 'readers')
        early_completion(root / 'early')
        high_offset(root / 'sparse')
        detached(root / 'detached')
        after = os_count()
        assert before == after, (before, after)
        print(f'PASS Windows creation EA, append positions, IOCP, stop, handles {before}/{after}')
