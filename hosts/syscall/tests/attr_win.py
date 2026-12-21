# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Validate DrvFS EA updates and optional bidirectional WSL interoperability."""
import _winapi
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import os
from pathlib import Path
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import threading

from attrs import AttrVM, KEEP
from file import inspect, wait_contexts
from file_win import exclusive, kernel
from handles import os_count, ptr, u32
from paths import NOFOLLOW
from read_win import PACKETS, attributes

ICACLS = Path(os.environ['SystemRoot']) / 'System32' / 'icacls.exe'


def native_eas(path):
    query = c.WinDLL('ntdll').NtQueryEaFile
    query.argtypes = [ptr, ptr, ptr, u32, c.c_ubyte, ptr, u32, ptr, c.c_ubyte]
    handle = kernel.CreateFileW(str(path), 8, 7, None, 3, 0x02000000, None)
    assert handle != ptr(-1).value, c.get_last_error()
    try:
        io = (c.c_size_t * 2)()
        buf = c.create_string_buffer(4096)
        status = query(handle, io, buf, len(buf), False, None, 0, None, True)
        assert not status, hex(status & 0xffffffff)
        result = {}
        pos = 0
        while True:
            step, flags, length, size = struct.unpack_from('<IBBH', buf, pos)
            start = pos + 8
            key = buf[start:start + length]
            start += length + 1
            assert start + size <= io[1] and key not in result
            result[key] = buf[start:start + size]
            if not step:
                return result
            pos += step
    finally:
        assert kernel.CloseHandle(handle)


def partial(root):
    path = root / 'partial'
    path.write_bytes(b'unchanged')
    attributes(path, LXDEV=b'12345678', OTHER=b'unchanged', LXUID=321)
    native = native_eas(path)
    vm = AttrVM()
    token = vm.open(path)
    vm.chown(KEEP, 0xfedcba98, token=token)
    native[b'$LXGID'] = struct.pack('<I', 0xfedcba98)
    assert native_eas(path) == native
    for mode, cleared in ((0o6755, 0o755), (0o6754, 0o754), (0o6744, 0o2744)):
        vm.chmod(mode, token=token)
        vm.chown(KEEP, KEEP, path=path)
        native[b'$LXMOD'] = struct.pack('<I', stat.S_IFREG | cleared)
        assert native_eas(path) == native
    vm.chown(0, KEEP, token=token)
    native[b'$LXUID'] = bytes(4)
    assert native_eas(path) == native
    attributes(path, LXUID=b'bad')
    invalid = native_eas(path)
    vm.chmod(0o600, token=token, error=-5)
    vm.chown(KEEP, 0, path=path, error=-5)
    assert native_eas(path) == invalid
    assert not inspect(vm.ctx, PACKETS)
    vm.finish()
    wait_contexts()
    assert path.read_bytes() == b'unchanged'


def nofollow(root):
    target = root / 'target'
    target.mkdir()
    link = root / 'junction'
    _winapi.CreateJunction(str(target), str(link))
    try:
        vm = AttrVM()
        original = vm.stat(path=target)
        vm.chmod(0o2751, path=link, error=-40)
        vm.chown(100, 200, path=link, error=-40)
        vm.chmod(0o510, path=link, flags=NOFOLLOW)
        vm.chown(300, 400, path=link, flags=NOFOLLOW)
        info = vm.stat(path=link, flags=NOFOLLOW)
        assert (info.mode, info.uid, info.gid) == (stat.S_IFLNK | 0o510, 300, 400)
        info = vm.stat(path=target)
        assert (info.mode, info.uid, info.gid) == (original.mode, original.uid, original.gid)
        vm.finish()
        wait_contexts()
    finally:
        link.rmdir()


def denied(root):
    # Apply a single deny ACE only to this new fixture. Opening a reader
    # must still work. Retrying after the ACE is removed uses the same fd.
    path = root / 'denied'
    path.write_bytes(b'readable')
    cmd = [str(ICACLS), str(path)]
    vm = AttrVM()
    subprocess.run(cmd + ['/deny', '*S-1-1-0:(WEA)'], check=True, stdout=subprocess.PIPE)
    try:
        token = vm.open(path)
        assert vm.read(token, 0, 8) == b'readable'
        old = vm.stat(token=token)
        vm.chmod(0o620, token=token, error=-13)
        vm.chown(123, 456, path=path, error=-13)
        now = vm.stat(token=token)
        assert (now.mode, now.uid, now.gid) == (old.mode, old.uid, old.gid)
    finally:
        subprocess.run(cmd + ['/remove:d', '*S-1-1-0'], check=True, stdout=subprocess.PIPE)
    vm.chmod(0o620, token=token)
    assert vm.stat(path=path).mode == stat.S_IFREG | 0o620
    vm.finish()
    wait_contexts()


def race(root):
    # A stale chown read must never overwrite a concurrent chmod via a
    # different VM and hard link. Both legal serializations produce 0751.
    path = root / 'race'
    alias = root / 'alias'
    path.touch()
    os.link(path, alias)
    one, two = AttrVM(), AttrVM()
    token = one.open(path)
    other = two.open(alias)
    path.rename(root / 'moved')
    path.write_bytes(b'replacement')
    barrier = threading.Barrier(2, timeout=5)

    def owner(n):
        barrier.wait()
        two.chown(n, KEEP, token=other)

    with ThreadPoolExecutor(max_workers=1) as pool:
        for n in range(40):
            one.chmod(0o6755, token=token)
            future = pool.submit(owner, n)
            barrier.wait()
            one.chmod(0o751, token=token)
            future.result()
            result = one.stat(token=token)
            assert (result.mode, result.uid) == (stat.S_IFREG | 0o751, n)
    assert one.stat(path=path).uid == 65534
    one.finish()
    two.finish()
    wait_contexts()
    exclusive(alias)


def interoperability(distro):
    def wsl(*args):
        cmd = ['wsl.exe', '--distribution', distro, '--exec', *args]
        return subprocess.check_output(cmd, encoding='utf-8', timeout=30).strip()

    # Opt in only on a local volume already mounted with DrvFS metadata.
    build = Path(__file__).resolve().parents[3] / 'vendor' / 'build'
    with TemporaryDirectory(dir=build) as tmp:
        root = Path(tmp)
        mount = wsl('wslpath', '-a', str(root))
        uid, gid = int(wsl('id', '-u')), int(wsl('id', '-g'))
        vm = AttrVM(root=root)
        for name, mode, user, group in [('file', 0o640, 1234, 2345), ('dir', 0o751, 2234, 3345)]:
            path = root / name
            if name == 'file':
                path.touch()
            else:
                path.mkdir()
            token = vm.open(path)
            vm.chmod(mode, token=token)
            vm.chown(user, group, path=path)
            guest = f'{mount}/{name}'
            actual = wsl('stat', '-c', '%a %u %g', guest)
            assert actual == f'{mode:o} {user} {group}', (actual, distro, mount)
            vm.chmod(0o700, path=path)
            vm.chown(KEEP, 9876, token=token)
            assert wsl('stat', '-c', '%a %u %g', guest) == f'700 {user} 9876'
            vm.close_file(token)

            reverse = root / f'linux-{name}'
            if name == 'file':
                reverse.touch()
            else:
                reverse.mkdir()
            token = vm.open(reverse)
            guest = f'{mount}/linux-{name}'
            wsl('chmod', '4751' if name == 'file' else '701', guest)
            wsl('chown', f'{uid}:{gid}', guest)
            info = vm.stat(token=token)
            expected = stat.S_IFREG | 0o751 if name == 'file' else stat.S_IFDIR | 0o701
            assert (info.mode, info.uid, info.gid) == (expected, uid, gid), info
            assert native_eas(reverse)[b'$LXMOD'] == struct.pack('<I', expected)
            vm.close_file(token)
        vm.finish()
        wait_contexts()
        print(f'PASS Windows to WSL and WSL to Windows file and directory EAs, {distro}, {uid}:{gid}')


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Warm up the process-wide handles Python uses to start a child.
        subprocess.run([str(ICACLS), '/?'], check=True, stdout=subprocess.PIPE)
        before = os_count()
        partial(root)
        nofollow(root)
        denied(root)
        race(root)
        after = os_count()
        assert before == after, (before, after)
        print(f'PASS Windows partial EAs, links, denied access and cross-VM updates, handles {before}/{after}')
    if distro := os.environ.get('UK_TEST_WSL'):
        interoperability(distro)
