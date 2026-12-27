#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify P1 Native-Only mode: embedded kwbox init + tty serve, unified kernel,
pipes stdio, exit status passthrough, extra mounts, foreign ELF rejection, and FROM scratch."""

import argparse
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile


def read_counters():
    base = Path('/sys/module/unkernel/parameters')
    out = {}
    for p in base.iterdir():
        try:
            out[p.name] = int(p.read_text().strip())
        except Exception:
            pass
    return out


def make_foreign_elf(path: Path):
    """Create a minimal ELF64 header for the opposite architecture (x86_64 <-> aarch64)."""
    mach = platform.machine()
    foreign_e_machine = 183 if mach in ('x86_64', 'amd64') else 62
    # Minimal 64-byte ELF64 header + 1 PT_LOAD phdr (56 bytes) + 4 bytes code
    ehdr = struct.pack(
        '<4sBBBBB7sHHIQQQIHHHHHH',
        b'\x7fELF', 2, 1, 1, 0, 0, b'\x00' * 7,
        2, foreign_e_machine, 1,
        0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0,
    )
    phdr = struct.pack(
        '<IIQQQQQQ',
        1, 5, 0, 0x400000, 0x400000, 124, 124, 0x1000,
    )
    path.write_bytes(ehdr + phdr + b'\x00\x00\x00\x00')
    path.chmod(0o755)


def make_scratch_app(path: Path):
    """Build a minimal freestanding static host-arch ELF that writes stdout/stderr and exits 7."""
    # Check if zig or gcc is available to compile a 10-line static binary with zero libc deps.
    src = r"""
#include <sys/syscall.h>
static long sc3(long nr, long a0, long a1, long a2) {
    long r;
#ifdef __x86_64__
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    r = x0;
#endif
    return r;
}
void _start(void) {
    long pid = sc3(SYS_getpid, 0, 0, 0);
    if (pid == 1)
        sc3(SYS_write, 1, (long)"SCRATCH_PID1_OK\n", 16);
    else
        sc3(SYS_write, 1, (long)"SCRATCH_BAD_PID\n", 16);
    sc3(SYS_write, 2, (long)"SCRATCH_ERR\n", 12);
    sc3(SYS_exit_group, 7, 0, 0);
    for (;;) {}
}
"""
    cfile = path.with_suffix('.c')
    cfile.write_text(src)
    cc = shutil.which('gcc') or shutil.which('clang') or shutil.which('cc')
    assert cc, 'need C compiler to build scratch test binary'
    subprocess.run(
        [cc, '-O2', '-static', '-nostdlib', '-fno-stack-protector', str(cfile), '-o', str(path)],
        check=True,
    )
    cfile.unlink()
    path.chmod(0o755)


def check_counters(before, label, expect_hb=True):
    after = read_counters()
    d_runtime = after.get('runtime_opens', 0) - before.get('runtime_opens', 0)
    d_hb = after.get('host_backed_mmaps', 0) - before.get('host_backed_mmaps', 0)
    d_faults = after.get('guest_faults', 0) - before.get('guest_faults', 0)
    d_reexec_emu = after.get('reexec_emu', 0) - before.get('reexec_emu', 0)
    assert d_runtime == 0, f'{label}: Host /lib leak! runtime_opens=+{d_runtime}'
    if expect_hb:
        assert d_hb > 0, f'{label}: Expected host_backed_mmaps > 0, got {d_hb}'
    assert d_faults == 0, f'{label}: Expected guest_faults == 0, got {d_faults}'
    assert d_reexec_emu == 0, f'{label}: Expected reexec_emu == 0, got {d_reexec_emu}'
    assert after.get('bindings', 0) == 0, f'{label}: leaked bindings {after}'
    assert after.get('sessions', 0) == 0, f'{label}: leaked sessions {after}'
    assert after.get('pidns_active', 0) == 0, f'{label}: leaked pidns {after}'
    return d_hb


def test_distro_direct_pipes(cli, dll, kernel, rootfs_dir, distro_kind, cpus, readonly, extra_sc, extra_9p, foreign_dir):
    before = read_counters()
    mode = 'rx' if readonly else 'x'
    # Verify untouched rootfs (no test script written inside rootfs_dir!)
    dyn_check = 'apk --version >/dev/null; ' if distro_kind == 'musl' else 'dpkg --version >/dev/null; '
    script = (
        'set -e; '
        'test "$$" -eq 1; '
        'test "$(hostname)" = "p1-host"; '
        'test "$(pwd)" = "/tmp"; '
        'test "$P1_ENV" = "hello_p1"; '
        'test -r /proc/self/maps; '
        'test -d /sys/fs/cgroup; '
        'test -d /dev/pts; '
        + dyn_check +
        'test "$(cat /extra/hello.txt)" = "from_syscall_mount"; '
        'test "$(cat /p9/hello.txt)" = "from_9p_mount"; '
        # Foreign-arch ELF must fail (never enter kwemu!)
        'if /foreign/badelf 2>/dev/null; then exit 99; fi; '
        'echo "DIRECT_STDOUT_' + distro_kind + '"; '
        'echo "DIRECT_STDERR_' + distro_kind + '" >&2; '
        'exit 42'
    )
    cmd = [
        str(cli),
        '--dll', str(dll),
        '--kernel', str(kernel),
        '--cpus', str(cpus),
        '--native-only',
        '--no-net',
        '--stdio', 'pipes',
        '--hostname', 'p1-host',
        '--workdir', '/tmp',
        '-e', 'P1_ENV=hello_p1',
        '--syscall-mount', f'{rootfs_dir}:/:{mode}',
        '--syscall-mount', f'{extra_sc}:/extra:ro',
        '--syscall-mount', f'{foreign_dir}:/foreign:rx',
        '--mount', f'{extra_9p}:/p9:ro',
        '--', '/bin/sh', '-c', script,
    ]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    out = res.stdout.decode('utf-8', 'replace')
    err = res.stderr.decode('utf-8', 'replace')
    if res.returncode != 42 or out != f'DIRECT_STDOUT_{distro_kind}\n' or err != f'DIRECT_STDERR_{distro_kind}\n':
        print(f'STDOUT: {out!r}', file=sys.stderr)
        print(f'STDERR: {err!r}', file=sys.stderr)
        raise AssertionError(
            f'direct pipes {distro_kind} cpus={cpus} ro={readonly} failed: rc={res.returncode}'
        )
    d_hb = check_counters(before, f'direct-pipes-{distro_kind}-c{cpus}-ro{readonly}')
    print(f'PASS p1-direct-pipes distro={distro_kind} cpus={cpus} ro={readonly} rc=42 hb=+{d_hb}')


def test_distro_user_drop(cli, dll, kernel, rootfs_dir, distro_kind, cpus):
    before = read_counters()
    cmd = [
        str(cli),
        '--dll', str(dll),
        '--kernel', str(kernel),
        '--cpus', str(cpus),
        '--native-only',
        '--no-net',
        '--stdio', 'pipes',
        '-u', '65534:65534',
        '--syscall-mount', f'{rootfs_dir}:/:rx',
        '--', '/bin/sh', '-c', 'echo "$(id -u):$(id -g)"',
    ]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    out = res.stdout.decode('utf-8', 'replace').strip()
    if res.returncode != 0 or out != '65534:65534':
        raise AssertionError(f'user drop {distro_kind} failed: rc={res.returncode} out={out!r} err={res.stderr!r}')
    check_counters(before, f'user-drop-{distro_kind}-c{cpus}', expect_hb=(distro_kind == 'glibc'))
    print(f'PASS p1-user-drop distro={distro_kind} cpus={cpus} uid:gid={out}')


def test_distro_idle_exec(cli, dll, kernel, rootfs_dir, distro_kind, cpus, extra_sc, extra_9p):
    """Test --pid1-mode idle + background in-memory kwbox tty serve + vm.Exec + vm.Shutdown."""
    before = read_counters()
    dyn_check = 'apk --version >/dev/null; ' if distro_kind == 'musl' else 'dpkg --version >/dev/null; '
    exec_cmd = (
        'set -e; '
        + dyn_check +
        'test "$(cat /extra/hello.txt)" = "from_syscall_mount"; '
        'test "$(cat /p9/hello.txt)" = "from_9p_mount"; '
        'echo "IDLE_EXEC_OK_' + distro_kind + '"'
    )
    cmd = [
        str(cli),
        '--dll', str(dll),
        '--kernel', str(kernel),
        '--cpus', str(cpus),
        '--native-only',
        '--no-net',
        '--pid1-mode', 'idle',
        '--syscall-mount', f'{rootfs_dir}:/:rx',
        '--syscall-mount', f'{extra_sc}:/extra:ro',
        '--mount', f'{extra_9p}:/p9:ro',
        '--exec', exec_cmd,
    ]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    out = res.stdout.decode('utf-8', 'replace').strip()
    if res.returncode != 0 or out != f'IDLE_EXEC_OK_{distro_kind}':
        raise AssertionError(
            f'idle exec {distro_kind} cpus={cpus} failed: rc={res.returncode} out={out!r} err={res.stderr.decode("utf-8", "replace")}'
        )
    d_hb = check_counters(before, f'idle-exec-{distro_kind}-c{cpus}')
    print(f'PASS p1-idle-exec distro={distro_kind} cpus={cpus} hb=+{d_hb}')


def test_exit_policy(args, kernel, cpus):
    for action, expected in [('panic', 253), ('poweroff', 47)]:
        res = subprocess.run([
            args.cli, '--dll', args.dll, '--kernel', kernel, '--cpus', str(cpus),
            '--no-net', '--stdio', 'pipes', '--init-exit', action,
            '--syscall-mount', f'{args.musl_rootfs}:/:rx', '--', '/bin/sh', '-c', 'exit 47',
        ], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        assert res.returncode == expected, res
    print(f'PASS Native-Only PID 1 cpus={cpus} panic and poweroff')


def test_custom_interp(args, kernel, cpus):
    # Keep PT_INTERP the same length. A second copy with a relative path
    # must fail even when the corresponding file exists in the working dir.
    src = Path(args.musl_rootfs)
    loader, = (src / 'lib').glob('ld-musl-*.so.1')
    original = f'/lib/{loader.name}'.encode()
    app = (src / 'bin/busybox').read_bytes()
    assert app.count(original) == 1
    with tempfile.TemporaryDirectory(prefix='uk-interp-') as tmp:
        root = Path(tmp)
        for name in ('alt', 'xlib', 'relative'):
            (root / name).mkdir()
        for name in ('alt', 'xlib'):
            shutil.copy(loader, root / name)
        for path, prefix in [('busybox', b'/alt/'), ('relative/busybox', b'xlib/')]:
            exe = root / path
            exe.write_bytes(app.replace(original, prefix + loader.name.encode()))
            exe.chmod(0o755)
        before = read_counters()
        res = subprocess.run([
            args.cli, '--dll', args.dll, '--kernel', kernel, '--cpus', str(cpus),
            '--no-net', '--stdio', 'pipes', '--syscall-mount', f'{root}:/:rx',
            '--syscall-mount', f'{root}:/plain:ro',
            '--', '/busybox', 'sh', '-c',
            'test -x /plain/busybox || exit 1; /plain/busybox true && exit 2; '
            '/relative/busybox true && exit 3; /busybox echo CUSTOM_OK',
        ], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        assert res.returncode == 0 and res.stdout == b'CUSTOM_OK\n', res
        check_counters(before, 'custom-interp', expect_hb=False)
        print(f'PASS custom absolute and relative PT_INTERP cpus={cpus}')


def test_scratch_rootfs(cli, dll, kernel, cpus):
    """Test FROM scratch RootFS: ZERO /bin/sh, ZERO libc, ZERO kwbox on disk."""
    before = read_counters()
    with tempfile.TemporaryDirectory(prefix='uk-p1-scratch-') as tmp:
        root = Path(tmp) / 'scratch'
        (root / 'proc').mkdir(parents=True)
        (root / 'dev').mkdir(parents=True)
        make_scratch_app(root / 'app')

        cmd = [
            str(cli),
            '--dll', str(dll),
            '--kernel', str(kernel),
            '--cpus', str(cpus),
            '--native-only',
            '--no-net',
            '--stdio', 'pipes',
            '--syscall-mount', f'{root}:/:rx',
            '--', '/app',
        ]
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        out = res.stdout.decode('utf-8', 'replace')
        err = res.stderr.decode('utf-8', 'replace')
        if res.returncode != 7 or out != 'SCRATCH_PID1_OK\n' or err != 'SCRATCH_ERR\n':
            raise AssertionError(
                f'scratch cpus={cpus} failed: rc={res.returncode} out={out!r} err={err!r}'
            )
    check_counters(before, f'scratch-c{cpus}', expect_hb=False)
    print(f'PASS p1-scratch cpus={cpus} rc=7 stdout=SCRATCH_PID1_OK stderr=SCRATCH_ERR')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cli', required=True)
    p.add_argument('--dll', required=True)
    p.add_argument('--up', required=True)
    p.add_argument('--smp', required=True)
    p.add_argument('--musl-rootfs', required=True)
    p.add_argument('--glibc-rootfs', required=True)
    args = p.parse_args()

    with tempfile.TemporaryDirectory(prefix='uk-p1-extra-') as tmp:
        extra_sc = Path(tmp) / 'extra_sc'
        extra_sc.mkdir()
        (extra_sc / 'hello.txt').write_text('from_syscall_mount')

        extra_9p = Path(tmp) / 'extra_9p'
        extra_9p.mkdir()
        (extra_9p / 'hello.txt').write_text('from_9p_mount')

        foreign_dir = Path(tmp) / 'foreign'
        foreign_dir.mkdir()
        make_foreign_elf(foreign_dir / 'badelf')

        for cpus, krn in [(1, args.up), (2, args.smp)]:
            for kind, rfs in [('musl', args.musl_rootfs), ('glibc', args.glibc_rootfs)]:
                test_distro_direct_pipes(args.cli, args.dll, krn, rfs, kind, cpus, True, extra_sc, extra_9p, foreign_dir)
                test_distro_direct_pipes(args.cli, args.dll, krn, rfs, kind, cpus, False, extra_sc, extra_9p, foreign_dir)
                test_distro_user_drop(args.cli, args.dll, krn, rfs, kind, cpus)
                test_distro_idle_exec(args.cli, args.dll, krn, rfs, kind, cpus, extra_sc, extra_9p)
            test_custom_interp(args, krn, cpus)
            test_exit_policy(args, krn, cpus)
            test_scratch_rootfs(args.cli, args.dll, krn, cpus)

    print('ALL P1 NATIVE-ONLY TESTS PASSED!')


if __name__ == '__main__':
    main()
