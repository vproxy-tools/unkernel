# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise Windows path resolution and the per-VM IOCP shared with AFD."""
from concurrent.futures import ThreadPoolExecutor
import _winapi
import ctypes as c
import os
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory
import threading

from events import IN, READY, request
from file import (BEFORE_DELIVERY, BEFORE_IO, EXPORT_HANDLES, FILE, GATED, SOCKET, STARTED,
                  gate, inspect, wait_contexts, wait_count)
from handles import lib, os_count, ptr, u32
from paths import CHDIR, DIRECTORY, NOFOLLOW, OBJECTS, OPEN, Peer

state = lib.uk_host_iocp_inspect
fail = lib.uk_host_iocp_fail
for fn in (state, fail):
    fn.argtypes, fn.restype = [ptr, u32], c.c_int32
STARTS, ASSOCIATIONS, RUNNING, AFD, WINSOCK = range(5)
FAIL_PORT, FAIL_FILE, FAIL_AFD = 1, 2, 4

kernel = c.WinDLL('kernel32', use_last_error=True)
kernel.CreateFileW.argtypes = [c.c_wchar_p, u32, u32, ptr, u32, u32, ptr]
kernel.CreateFileW.restype = ptr
kernel.CloseHandle.argtypes = [ptr]


def exclusive(path, busy=False):
    # An open Host reader must conflict with a second, unshared reader.
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle == ptr(-1).value:
        error = c.get_last_error()
        assert busy and error == 32, (busy, error)  # ERROR_SHARING_VIOLATION
    else:
        assert kernel.CloseHandle(handle)
        assert not busy


def check(vm, starts=0, files=0, afd=0, winsock=0):
    actual = tuple(state(vm.ctx, key) for key in (STARTS, ASSOCIATIONS, RUNNING, AFD, WINSOCK))
    expected = (starts, files, starts, afd, winsock)
    assert actual == expected, (actual, expected)


def paths(root, leaf):
    vm = Peer(root=root)
    check(vm)
    base = vm.open(root, flags=DIRECTORY)
    vm.check_cwd(root, base)
    vm.access(leaf, mode=4)
    vm.access(token=base, mode=1)
    vm.open(leaf.as_posix() + '/', error=-20)
    vm.open(leaf.name + '/.', dir=base, error=-20)
    for prefix in ('missing', leaf.name):
        vm.send(OPEN, path=prefix + '/../' + leaf.name, dir=base, error=-13)
    vm.open(b'bad\xff', dir=base, error=-84)
    for path in ('NUL', 'CON.txt', 'com1', 'lpt2.cfg', 'AUX'):
        vm.open(path, dir=base, error=-95)
    for path in ('//./pipe/test', '//?/C:/test', '//server/share'):
        vm.send(OPEN, path=path, error=-22)
    vm.send(OPEN, path=leaf.name + ':stream', dir=base, error=-22)
    vm.send(OPEN, path='C:relative', dir=base, error=-22)
    vm.send(OPEN, path='\\device', dir=base, error=-22)
    assert inspect(vm.ctx, EXPORT_HANDLES) == 1
    check(vm)
    vm.send(OPEN, path=root.anchor, dir=base, error=-22)
    vm.exchange(CHDIR, path='..', dir=base, error=-13)
    vm.send(OPEN, path=leaf.as_posix()[2:], dir=base, error=-22)
    token = vm.open('./' + leaf.name, dir=base)
    check(vm, 1, 1)
    exclusive(leaf, busy=True)
    moved = root / 'other'
    leaf.rename(moved)
    vm.access(token=token, mode=4)
    vm.open(leaf, error=-2)
    vm.close_file(token)
    exclusive(moved)
    moved.rename(leaf)
    try:
        leaf.chmod(stat.S_IREAD)
        vm.access(leaf, mode=2, error=-13)
    finally:
        leaf.chmod(stat.S_IWRITE)
    vm.close_file(base)
    vm.finish()
    wait_contexts()


def traversal(root):
    destination = root / 'destination'
    child = destination / 'child'
    child.mkdir(parents=True)
    (destination / 'marker').write_bytes(b'X')
    junction = root / 'junction'
    _winapi.CreateJunction(str(child), str(junction))
    vm = Peer()
    base = vm.open(root, flags=DIRECTORY)
    vm.open(junction, flags=NOFOLLOW, error=-40)
    vm.open('junction/marker', dir=base, error=-40)
    vm.send(OPEN, path='junction/../marker', dir=base, error=-13)
    check(vm)
    # Keep the base live across growth and fail after opening intermediates.
    spare = [vm.open('.', dir=base, flags=DIRECTORY) for _ in range(96)]
    vm.open('destination/child/absent', dir=base, error=-2)
    assert (inspect(vm.ctx, OBJECTS) - 1) == len(spare) + 1
    vm.close_file(vm.open('destination/marker', dir=base))
    for token in spare:
        vm.close_file(token)
    vm.close_file(vm.open('destination/marker', dir=base))
    vm.close_file(base)
    assert not (inspect(vm.ctx, OBJECTS) - 1)
    vm.finish()
    wait_contexts()
    junction.rmdir()


def rollback(leaf):
    vm = Peer(SOCKET)
    check(vm)
    vm.start(vm.first_socket(2))
    check(vm, 1, 0, 1, 1)
    assert not inspect(vm.ctx, STARTED)
    vm.finish()
    wait_contexts()

    vm = Peer(FILE | SOCKET)
    for problem in (FAIL_PORT, FAIL_FILE):
        assert not fail(vm.ctx, problem)
        vm.open(leaf, error=-5)
        assert not (inspect(vm.ctx, OBJECTS) - 1)
        check(vm)
        exclusive(leaf)
    assert not fail(vm.ctx, 0)
    first = vm.open(leaf)
    check(vm, 1, 1)
    assert not fail(vm.ctx, FAIL_AFD)
    token = vm.first_socket(2)
    vm.start(token, failure=-5)
    check(vm, 1, 1, 0, 1)
    vm.access(token=first, mode=4)
    second = vm.open(leaf)
    check(vm, 1, 2, 0, 1)
    vm.close_file(first)
    exclusive(leaf, busy=True)
    vm.close_file(second)
    exclusive(leaf)
    vm.finish()
    wait_contexts()

    vm = Peer(FILE | SOCKET)
    assert not fail(vm.ctx, FAIL_AFD)
    vm.start(vm.first_socket(2), failure=-5)
    check(vm, 0, 0, 0, 1)
    vm.close_file(vm.open(leaf))
    check(vm, 1, 1, 0, 1)
    vm.finish()
    wait_contexts()

    # Exercise the existing network startup failure hook on a port
    # already owned by a file. It must not shut down the shared consumer.
    vm = Peer(FILE | SOCKET)
    token = vm.open(leaf)
    vm.start(vm.first_socket(2), failure=-12)
    vm.close_file(vm.open(leaf))
    check(vm, 1, 2, 0, 1)
    vm.close_file(token)
    vm.finish()
    wait_contexts()


def exchange(vm, token):
    address = vm.bind(token)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        assert peer.sendto(b'P', address) == 1
        assert vm.take(READY, token).edges == IN
        byte = c.c_char()
        req = request(10, token, output=c.addressof(byte), length=1)
        assert lib.uk_host_socket_recv(vm.ctx, req) == 1 and byte.value == b'P'


def shared(leaf, order):
    vm = Peer(FILE | SOCKET)
    if order == 'file':
        fd = vm.open(leaf)
        check(vm, 1, 1)
        token = vm.first_socket(2)
        vm.start(token)
    elif order == 'network':
        token = vm.first_socket(2)
        vm.start(token)
        check(vm, 1, 0, 1, 1)
        assert inspect(vm.ctx, STARTED)
        assert not fail(vm.ctx, FAIL_FILE)
        vm.open(leaf, error=-5)
        check(vm, 1, 0, 1, 1)
        exclusive(leaf)
        assert not fail(vm.ctx, 0)
        fd = vm.open(leaf)
    else:
        token = vm.first_socket(2)
        assert not gate(vm.ctx, BEFORE_IO)
        ident = vm.send(OPEN, path=leaf)
        wait_count(vm.ctx, GATED, 1)
        check(vm, 0, 0, 0, 1)
        barrier = threading.Barrier(2, timeout=5)

        def start_network():
            barrier.wait()
            vm.start(token)

        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(start_network)
            barrier.wait()
            assert not gate(vm.ctx, 0)
            got, rc, fd, flags, data = vm.receive()
            assert (got, rc, flags, data) == (ident, 0, 0, b'') and fd
            task.result()
    check(vm, 1, 1, 1, 1)
    vm.close_file(fd)
    exclusive(leaf)
    exchange(vm, token)
    vm.close(token)
    vm.close_file(vm.open(leaf))
    check(vm, 1, 2, 1, 1)
    vm.finish()
    wait_contexts()


def deferred(leaf):
    vm = Peer(FILE | SOCKET)
    vm.start(vm.first_socket(2))
    assert not gate(vm.ctx, BEFORE_DELIVERY)
    try:
        vm.send(OPEN, path=leaf)
        wait_count(vm.ctx, GATED, 1)
        check(vm, 1, 1, 1, 1)
        before = list(vm.masks)
        thread = threading.Thread(target=vm.finish, daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive() and state(vm.ctx, RUNNING) == 1
        exclusive(leaf, busy=True)
    finally:
        assert not gate(vm.ctx, 0)
    wait_contexts()
    assert vm.masks == before
    exclusive(leaf)


if __name__ == '__main__':
    assert os.name == 'nt'
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        leaf = root / 'input 文件'
        leaf.write_bytes(b'unchanged')
        paths(root, leaf)
        traversal(root)
        shared(leaf, 'concurrent')
        deferred(leaf)
        before = os_count()
        rollback(leaf)
        shared(leaf, 'file')
        shared(leaf, 'network')
        for _ in range(16):
            shared(leaf, 'concurrent')
            deferred(leaf)
        after = os_count()
        assert after == before, (before, after)
        assert leaf.read_bytes() == b'unchanged'
    print(f'PASS Windows paths, exclusive reopen, shared IOCP startup and rollback, handles {before}/{after}')
