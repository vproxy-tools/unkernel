# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check Windows metadata, directory scans, links and the shared completion port."""
import _winapi
import ctypes as c
import msvcrt
import os
from pathlib import Path
import socket
import stat
import struct
from tempfile import TemporaryDirectory
import threading

from dirs import DirVM
from events import IN, READY, request
from file import (BEFORE_DELIVERY, CANCEL, DONE, FILE, GATED, SOCKET, cancel,
                  file_request, gate, inspect, wait_contexts, wait_count)
from file_win import check, exclusive, kernel
from handles import lib, os_count, ptr, u32
from paths import CHDIR, CLOSE, DIRECTORY, NOFOLLOW
from reads import READ, READLINK, STAT, ReadVM, identity, metadata

AFTER_SUBMISSION = 3
INFLIGHT, EARLY, CANCEL_IO, PACKETS = range(15, 19)
set_ea = c.WinDLL('ntdll').NtSetEaFile
set_ea.argtypes = [ptr, ptr, ptr, u32]
kernel.DeviceIoControl.argtypes = [ptr, u32, ptr, u32, ptr, u32, ptr, ptr]
kernel.GetFileInformationByHandleEx.argtypes = [ptr, u32, ptr, u32]


def attributes(path, **fields):
    # Independent native fixtures. The Host implementation only reads EAs.
    fd = kernel.CreateFileW(str(path), 16, 7, None, 3, 0x02000000, None)
    assert fd != ptr(-1).value, c.get_last_error()
    try:
        for name, value in fields.items():
            if isinstance(value, int):
                value = struct.pack('<I', value)
            key = b'$' + name.encode('ascii')
            record = struct.pack('<IBBH', 0, 0, len(key), len(value)) + key + b'\0' + value
            io = (ptr * 2)()
            rc = set_ea(fd, io, record, len(record))
            assert not rc, hex(rc & 0xffffffff)
        info = (c.c_uint64 * 3)()
        assert kernel.GetFileInformationByHandleEx(fd, 18, info, c.sizeof(info))
        return tuple(info)
    finally:
        assert kernel.CloseHandle(fd)


def ea(root):
    vm = ReadVM()
    for folder in (False, True):
        path = root / ('directory' if folder else 'file')
        if folder:
            path.mkdir()
        else:
            path.touch()
        expected = (stat.S_IFDIR if folder else stat.S_IFREG) | 0o6751
        native = attributes(path, OTHER=b'preserve')
        item = vm.stat(path=path)
        assert identity(item) == native
        assert (item.uid, item.gid) == (65534, 65534) and item.mode & 0o600 == 0o600
        if not folder:
            path.chmod(0o444)
            try:
                assert not vm.stat(path=path).mode & 0o222
            finally:
                path.chmod(0o666)
        token = vm.open(path)
        attributes(path, LXUID=0xf1234567)
        partial = vm.stat(token=token)
        assert (partial.mode, partial.uid, partial.gid) == (item.mode, 0xf1234567, 65534)
        path = path.rename(path.with_suffix('.moved'))
        attributes(path, LXMOD=expected, LXGID=3456)
        for item in vm.stat(path=path), vm.stat(token=token):
            assert identity(item) == native
            assert (item.mode, item.uid, item.gid) == (expected, 0xf1234567, 3456)
        attributes(path, LXGID=b'bad')
        vm.data(STAT, metadata.size, token=token, error=-5)
        attributes(path, LXGID=123, LXMOD=0o600)
        vm.data(STAT, metadata.size, path=path, error=-5)
        vm.close_file(token)
    assert not inspect(vm.ctx, PACKETS)
    check(vm, 1, 1)
    vm.finish()
    wait_contexts()


def links(root):
    vm = DirVM()
    directory = vm.open(root, flags=DIRECTORY)
    target = root / 'sub-目录'
    target.mkdir()
    junction = root / 'junction'
    _winapi.CreateJunction(str(target), str(junction))
    cases = [(junction, target.as_posix())]
    symlink = root / 'symlink'
    try:
        symlink.symlink_to(target.name, target_is_directory=True)
    except OSError as exc:
        if exc.winerror != 1314:
            raise
    else:
        cases.append((symlink, target.name))
    listing = {entry.name: entry for entry in vm.entries(directory)}
    for path, expected in cases:
        raw = expected.encode('utf-8')
        info = vm.stat(path=path, flags=NOFOLLOW)
        item = listing[os.fsencode(path.name)]
        assert item.type == 10 and identity(item) == identity(info)
        assert stat.S_ISLNK(info.mode) and info.size == len(raw), (info, raw)
        vm.data(STAT, metadata.size, path=path, error=-40)
        assert identity(vm.stat(path=target)) != identity(info)
        for size in (1, len(raw) - 1, len(raw), 4095):
            assert vm.data(READLINK, size, path=path.name, dir=directory) == raw[:size]
        vm.open(path, flags=NOFOLLOW, error=-40)
    target.rmdir()
    for path, expected in cases:
        assert vm.data(READLINK, 4095, path=path) == expected.encode('utf-8')
        vm.data(STAT, metadata.size, path=path, error=-40)
    check(vm)
    vm.finish()
    wait_contexts()


def directories(root):
    vm = DirVM()
    volume = vm.open(vm.root, flags=DIRECTORY)
    dots = vm.batch(volume)[:2]
    assert [item.name for item in dots] == [b'.', b'..']
    volume_id = identity(vm.stat(token=volume))
    assert all(item.type == 4 and identity(item) == volume_id for item in dots)
    assert vm.batch(volume)[:2] == dots
    vm.close_file(volume)

    # The names span several native pages and contain supplementary
    # characters, distinct Unicode normalizations and >255 UTF-8 bytes.
    folder = root / '目录'
    folder.mkdir()
    names = ['café', 'cafe\u0301', '音乐🎵' * 32] + [f'项目-{i:03}-🎵' for i in range(120)]
    for name in names:
        (folder / name).touch()
    os.link(folder / names[0], folder / 'alias')
    (folder / 'empty').mkdir()
    a = vm.open(folder)
    b = vm.open(folder, flags=DIRECTORY)
    before = os_count()
    first = vm.batch(a)
    assert first and len(first) < len(names)
    moved = folder.rename(root / '改名')
    folder.mkdir()
    (folder / 'replacement').touch()
    items = first + vm.entries(a, first[-1].cookie)
    assert vm.entries(b) == items and vm.entries(a, 1) == items[1:]
    assert vm.batch(b, first[-1].cookie - 1)[0] == first[-1]
    assert vm.batch(a) == first
    assert os_count() == before
    expected = {os.fsencode(name) for name in names} | {b'.', b'..', b'empty', b'alias'}
    assert len(items) == len(expected) and {item.name for item in items} == expected
    for item in items:
        if item.name == b'..':
            parent = vm.exchange(CHDIR, path='..', dir=a)[0]
            info = vm.stat(token=parent)
            vm.close_file(parent)
        else:
            info = vm.stat(path=item.name, dir=a, flags=NOFOLLOW)
        assert item.type == info.mode >> 12 and identity(item) == identity(info)
    vm.check_cwd(moved.resolve(), b)
    check(vm)
    vm.close_file(a)
    vm.finish()  # The remaining cursor still owns buffered entries.
    wait_contexts()


def sparse(path):
    data = b'actual bytes above four GiB'
    offset = (1 << 32) + 13
    with path.open('wb') as stream:
        handle = msvcrt.get_osfhandle(stream.fileno())
        count = u32()
        assert kernel.DeviceIoControl(handle, 0x900c4, None, 0, None, 0, c.byref(count), None)
        stream.seek(offset)
        stream.write(data)
    vm = ReadVM()
    token = vm.open(path)
    assert vm.stat(token=token).size == offset + len(data)
    assert vm.read(token, 13, len(data)) == bytes(len(data))
    assert vm.read(token, offset, 65536) == data
    assert vm.read(token, offset + len(data), 1) == b''
    assert 2 <= inspect(vm.ctx, PACKETS) <= 3
    vm.finish()
    wait_contexts()


def early(path):
    vm = ReadVM()
    token = vm.open(path)
    ctx = vm.ctx
    assert not gate(ctx, AFTER_SUBMISSION)
    ident = vm.issue(READ, 10, token=token)
    wait_count(ctx, GATED, 1)
    wait_count(ctx, EARLY, 1)
    assert cancel(ctx, file_request(CANCEL, ident)) == -114
    closing = vm.send(CLOSE, token=token)
    assert inspect(ctx, INFLIGHT) == 1 and not inspect(ctx, DONE)
    assert not inspect(ctx, CANCEL_IO)
    exclusive(path, busy=True)
    assert not gate(ctx, 0)
    assert vm.take() == (ident, 10, path.read_bytes()[:10])
    assert vm.take() == (closing, 0, b'')
    exclusive(path)
    assert not inspect(ctx, INFLIGHT) and inspect(ctx, PACKETS) == 1
    assert not ctx.files.count()
    vm.finish()
    wait_contexts()


def progress(path):
    vm = ReadVM(FILE | SOCKET)
    ctx = vm.ctx
    token = vm.open(path)
    udp = vm.first_socket(2)
    addr = vm.bind(udp)
    vm.start(udp)
    check(vm, 1, 1, 1, 1)
    data = path.read_bytes()
    # Fill all file slots with held results. Network delivery must continue.
    assert not gate(ctx, BEFORE_DELIVERY)
    jobs = {vm.issue(READ, 1, offset=i, token=token): data[i:i + 1] for i in range(8)}
    wait_count(ctx, GATED, 8)
    assert inspect(ctx, PACKETS) == 8
    started = threading.Event()
    done = threading.Event()
    counts = []

    def loopback():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            while not done.is_set() or len(counts) < 32:
                peer.sendto(b'x', addr)
                assert vm.take(READY, udp).edges == IN
                assert not lib.uk_host_socket_recv(ctx, request(10, udp))
                counts.append(1)
                started.set()

    thread = threading.Thread(target=loopback, daemon=True)
    thread.start()
    assert started.wait(5)
    assert not gate(ctx, 0)
    while jobs:
        ident, result, value = vm.take()
        assert result == 1 and value == jobs.pop(ident)
    for i in range(128):
        assert vm.read(token, i, 1024) == data[i:i + 1024]
    done.set()
    thread.join(5)
    assert not thread.is_alive() and len(counts) >= 32
    vm.close(udp)
    assert inspect(ctx, PACKETS) == 136
    vm.finish()
    wait_contexts()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        leaf = root / 'data'
        leaf.write_bytes(bytes(range(256)) * 32)
        progress(leaf)  # Warm up Winsock process-wide handles.
        before = os_count()
        ea(root)
        links(root)
        directories(root)
        sparse(root / 'sparse')
        early(leaf)
        progress(leaf)
        after = os_count()
        assert before == after, (before, after)
        print(f'PASS Windows EA, links, directory IDs, sparse reads, early IOCP, UDP progress, handles {before}/{after}')
