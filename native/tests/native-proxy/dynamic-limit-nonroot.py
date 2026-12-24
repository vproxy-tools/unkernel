# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify dynamic task slot allocation (up to 262144) and non-root execution.

Can be run as an unprivileged (non-root) user when unkernel.ko is loaded with
uid=<user_uid> (or gid=<user_gid> mode=0660).
"""
import argparse
import fcntl
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import time

from limits import counters, idle, out


def check_zero_leaks():
    idle()
    transport = counters(('waiting_space', 'awaiting_replies', 'queued_controls',
                          'queued_requests', 'active_windows', 'pool_bytes',
                          'private_bytes', 'cached_bytes', 'bindings', 'sessions',
                          'streams', 'pending_requests', 'active_maps'))
    assert not any(transport.values()), transport


def stage_share(share: Path, kernel_name: str):
    share.mkdir(mode=0o755, exist_ok=True)
    os.chmod(share, 0o755)
    for src, name, mode in (
        (out / 'unkernel', 'unkernel', 0o755),
        (out / 'build/Release/libunkernel.so', 'libunkernel.so', 0o755),
        (out / kernel_name, kernel_name, 0o755),
        (out.parent / 'base.cpio', 'base.cpio', 0o644),
        (out / 'nest-workload', 'nest-workload', 0o755),
        (out / 'high-threads', 'high-threads', 0o755),
        (out / 'nested-nonroot-check', 'nested-nonroot-check', 0o755),
    ):
        dst = share / name
        shutil.copy2(src, dst)
        os.chmod(dst, mode)


def run_high_threads(cpus: int, count: int, task_limit=None):
    check_zero_leaks()
    kernel_name = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, kernel_name)
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / kernel_name),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none',
            '--cpus', str(cpus),
            '--memory', '256',
            '--user', 'root',
            '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '45s',
            '--exec', f'head -n 2 /proc/kw_native_transport && /u/high-threads {count}',
        ]
        env = os.environ.copy()
        if task_limit is None:
            env.pop('UK_NATIVE_TASK_LIMIT', None)
            env.pop('UK_NATIVE_QUEUE_LIMIT', None)
            expected_limit = 4096
        else:
            env['UK_NATIVE_TASK_LIMIT'] = str(task_limit)
            env['UK_NATIVE_QUEUE_LIMIT'] = str(min(task_limit, 4096))
            expected_limit = task_limit
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
        assert res.returncode == 0, (res.returncode, res.stdout[-1500:], res.stderr[-1500:])
        assert f'task_limit {expected_limit}' in res.stdout, res.stdout
        assert f'HIGH_THREADS_OK count={count}' in res.stdout, res.stdout
    check_zero_leaks()
    who = f'uid={os.geteuid()}'
    print(f'PASS dynamic-slots {os.uname().machine} ({who}) cpus={cpus} '
          f'task_limit={expected_limit} concurrent_threads={count}')


def run_nested_go():
    """Run U0 -> U1 -> U2 -> nest-workload using default task_limit (no env override)."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        (share / 'u2.sh').write_text(
            '#!/bin/sh\nset -e\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 192 --user root --no-net '
            '--syscall-mount /u:/u:rx --timeout 45s '
            '--exec "echo NEST_U2_OK && /u/nest-workload"\n'
        )
        os.chmod(share / 'u2.sh', 0o755)
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none',
            '--cpus', '1',
            '--memory', '320',
            '--user', 'root',
            '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '65s',
            '--exec',
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 256 --user root --no-net '
            '--syscall-mount /u:/u:rx --timeout 55s --exec "sh /u/u2.sh"',
        ]
        env = os.environ.copy()
        env.pop('UK_NATIVE_TASK_LIMIT', None)
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=80)
        assert res.returncode == 0, (res.returncode, res.stdout[-2000:], res.stderr[-2000:])
        assert 'NEST_U2_OK' in res.stdout and 'WORKLOAD_ALL_OK hash=13fa2c5afbdcdef0' in res.stdout, (
            res.stdout[-2000:])
    check_zero_leaks()
    print(f'PASS nested Go CLI U0->U1->U2 {os.uname().machine} (uid={os.geteuid()}, default task_limit)')


def run_interactive_pty_u1():
    """Verify interactive PTY U0 -> U1 works under non-root."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 28, 96, 0, 0))
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none', '--cpus', '1', '--memory', '256',
            '--user', 'root', '--no-net',
            '--syscall-mount', f'{share}:/u:rx', '--timeout', '45s',
        ]
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        buf = bytearray()

        def wait_for(marker: bytes, timeout: float = 20.0):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if marker in buf:
                    return
                r, _, _ = select.select([master], [], [], 0.2)
                if r:
                    try:
                        chunk = os.read(master, 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    except OSError:
                        break
            raise AssertionError(f'Timed out waiting for {marker!r}; tail={bytes(buf[-1000:])!r}')

        try:
            time.sleep(1.0)
            os.write(master, b'/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
                             b'--distro none --cpus 1 --memory 192 --user root --no-net '
                             b'--syscall-mount /u:/u:rx --timeout 30s\r')
            time.sleep(1.5)
            os.write(master, b'echo NONROOT_PTY_U1 && stty size && poweroff -f\r')
            wait_for(b'NONROOT_PTY_U1')
            wait_for(b'28 96', timeout=10)
            time.sleep(0.8)
            os.write(master, b'poweroff -f\r')
            rc = proc.wait(timeout=15)
            assert rc == 0, (rc, bytes(buf[-1000:]))
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    check_zero_leaks()
    print(f'PASS interactive PTY U0->U1 {os.uname().machine} (uid={os.geteuid()})')


def run_nested_nonroot_all_layers():
    """Verify zero-root at every layer with default cmdline: Host non-root -> U0 -> U1 (uid=1000) -> U2 (uid=1000)."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        (share / 'u2_nonroot.sh').write_text(
            '#!/bin/sh\nset -e\n'
            'echo "U1_LAUNCHER_UID=$(id -u)"\n'
            'test "$(id -u)" = "1000"\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 192 --user root --no-net '
            '--syscall-mount /u:/u:rx --timeout 45s '
            '--exec "echo ZERO_ROOT_U2_OK && /u/nest-workload"\n'
        )
        os.chmod(share / 'u2_nonroot.sh', 0o755)
        (share / 'u1_nonroot.sh').write_text(
            '#!/bin/sh\nset -e\n'
            'echo "U0_LAUNCHER_UID=$(id -u)"\n'
            'test "$(id -u)" = "1000"\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 256 --user root --no-net '
            '--syscall-mount /u:/u:rx --timeout 55s '
            '--exec "/u/nested-nonroot-check --auth-check 1000 1000 && '
            '/u/nested-nonroot-check --as-uid 1000 1000 /bin/sh /u/u2_nonroot.sh"\n'
        )
        os.chmod(share / 'u1_nonroot.sh', 0o755)
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none',
            '--cpus', '1',
            '--memory', '320',
            '--user', 'root',
            '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '75s',
            '--exec',
            '/u/nested-nonroot-check --auth-check 1000 1000 && '
            '/u/nested-nonroot-check --as-uid 1000 1000 /bin/sh /u/u1_nonroot.sh',
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        assert res.returncode == 0, (res.returncode, res.stdout[-2000:], res.stderr[-2000:])
        assert res.stdout.count('NESTED_AUTH_OK uid=1000 gid=1000') == 2, res.stdout[-2000:]
        assert 'U0_LAUNCHER_UID=1000' in res.stdout, res.stdout[-2000:]
        assert 'U1_LAUNCHER_UID=1000' in res.stdout, res.stdout[-2000:]
        assert 'ZERO_ROOT_U2_OK' in res.stdout, res.stdout[-2000:]
        assert 'WORKLOAD_ALL_OK hash=13fa2c5afbdcdef0' in res.stdout, res.stdout[-2000:]
    check_zero_leaks()
    print(f'PASS zero-root all-layers (default cmdline) U0->U1(uid=1000)->U2(uid=1000) {os.uname().machine} (host uid={os.geteuid()})')


def run_nested_runtime_chown():
    """Verify runtime chown /proc/unkernel inside U0 transfers authorization to another uid."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        (share / 'u1_chown.sh').write_text(
            '#!/bin/sh\nset -e\n'
            'test "$(id -u)" = "2000"\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 192 --user root --no-net '
            '--syscall-mount /u:/u:rx --timeout 40s '
            '--exec "echo CHOWN_NEST_OK"\n'
        )
        os.chmod(share / 'u1_chown.sh', 0o755)
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none', '--cpus', '1', '--memory', '256',
            '--user', 'root', '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '55s',
            '--exec',
            'chown 2000:2000 /proc/unkernel && '
            '/u/nested-nonroot-check --auth-check 2000 2000 && '
            '/u/nested-nonroot-check --as-uid 2000 2000 /bin/sh /u/u1_chown.sh',
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=70)
        assert res.returncode == 0, (res.returncode, res.stdout[-2000:], res.stderr[-2000:])
        assert 'NESTED_AUTH_OK uid=2000 gid=2000' in res.stdout, res.stdout
        assert 'CHOWN_NEST_OK' in res.stdout, res.stdout
    check_zero_leaks()
    print(f'PASS nested runtime chown /proc/unkernel (uid=2000) {os.uname().machine} (host uid={os.geteuid()})')


def run_big_exec_and_5gib_ram():
    """Verify dynamic execve buffer growth (512 KiB argv) and >4 GiB guest RAM (5120 MiB)."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none', '--cpus', '1', '--memory', '5120',
            '--user', 'root', '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '45s',
            '--exec',
            'awk \'/MemTotal:/ {print "MEM_KB=" $2}\' /proc/meminfo && '
            '/u/nested-nonroot-check --exec-big 524288',
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        assert res.returncode == 0, (res.returncode, res.stdout[-1500:], res.stderr[-1500:])
        mem_kb = 0
        for line in res.stdout.splitlines():
            if line.startswith('MEM_KB='):
                mem_kb = int(line.split('=', 1)[1])
        assert mem_kb > 4_800_000, (mem_kb, res.stdout)
        assert 'BIG_EXEC_OK args=16 bytes=524288' in res.stdout, res.stdout
    check_zero_leaks()
    print(f'PASS >4GiB RAM (MemTotal={mem_kb // 1024} MiB) & dynamic 512 KiB execve {os.uname().machine}')


def run_too_many_disks_rejected():
    """Verify Go CLI rejects > 16 attached disks with an explicit error."""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        img = root / 'd.img'
        img.write_bytes(b'\x00' * 4096)
        cmd = [
            str(out / 'unkernel'),
            '--dll', str(out / 'build/Release/libunkernel.so'),
            '--kernel', str(out / 'vmlinux.elf'),
            '--initrd', str(out.parent / 'base.cpio'),
            '--distro', 'none', '--no-net',
        ]
        for _ in range(17):
            cmd.extend(['--disk', f'{img}:ro'])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode != 0, (res.returncode, res.stdout, res.stderr)
        assert 'too many disks' in res.stderr, res.stderr
    print(f'PASS >16 disks explicitly rejected {os.uname().machine}')


def run_crash_sigkill():
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        marker = root / 'marker'
        marker.mkdir(mode=0o777)
        os.chmod(marker, 0o777)
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none', '--cpus', '1', '--memory', '256',
            '--user', 'root', '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--syscall-mount', f'{marker}:/m:rw',
            '--timeout', '45s',
            '--exec', '/u/nest-workload --sleep > /m/u0.log 2>&1',
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            log = marker / 'u0.log'
            saw = False
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if log.is_file() and 'WORKLOAD_SLEEPING' in log.read_text(errors='ignore'):
                    saw = True
                    break
                time.sleep(0.1)
            assert saw, 'never reached WORKLOAD_SLEEPING'
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    check_zero_leaks()
    print(f'PASS SIGKILL teardown {os.uname().machine} (uid={os.geteuid()}, zero leaks)')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--require-nonroot', action='store_true')
    ap.add_argument('--threads', type=int, default=300)
    args = ap.parse_args()

    if args.require_nonroot:
        assert os.geteuid() != 0, 'Expected non-root execution (--require-nonroot)'

    run_high_threads(1, args.threads, task_limit=None)
    run_high_threads(2, args.threads, task_limit=None)
    run_high_threads(1, args.threads, task_limit=262144)
    run_nested_go()
    run_nested_nonroot_all_layers()
    run_nested_runtime_chown()
    run_big_exec_and_5gib_ram()
    run_too_many_disks_rejected()
    run_interactive_pty_u1()
    run_crash_sigkill()
    print(f'PASS dynamic-limit-nonroot ALL ({os.uname().machine}, uid={os.geteuid()})')
