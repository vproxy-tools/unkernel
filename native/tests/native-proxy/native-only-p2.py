#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify P2 Native-Only mode: rootless credential virtualization (xattr + mem fallback),
/tmp executable & memfd_create+fexecve (UKN_STAGE_MEMFD), a user-supplied /tmp, and
3-layer nested Native-Only (U0 -> U1 -> U2) across musl and glibc, UP and SMP."""

import argparse
import os
from pathlib import Path
import platform
import select
import shutil
import time
import struct
import subprocess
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
    mach = platform.machine()
    foreign_e_machine = 183 if mach in ('x86_64', 'amd64') else 62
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


def build_static_helpers(out_dir: Path):
    """Build a shared-memory test and two libc-free ELF helpers:
    1) static_hello: prints 'STATIC_MEMFD_OK\\n' and exits 19
    2) memfd_exec: reads argv[1] into memfd_create() and runs execveat(AT_EMPTY_PATH)
       with argv[1..] (works identically on musl and glibc rootfs!).
    """
    cc = shutil.which('gcc') or shutil.which('clang') or shutil.which('cc')
    assert cc, 'need C compiler to build P2 test helpers'

    subprocess.run([cc, '-static', '-Wall', '-Werror', '-O2',
                    Path(__file__).with_name('host-tmpfs.c'), '-o', out_dir / 'host-tmpfs'], check=True)
    hello_src = r"""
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
    sc3(SYS_write, 1, (long)"STATIC_MEMFD_OK\n", 16);
    sc3(SYS_exit_group, 19, 0, 0);
    for (;;) {}
}
"""
    hello_c = out_dir / 'static_hello.c'
    hello_bin = out_dir / 'static_hello'
    hello_c.write_text(hello_src)
    subprocess.run(
        [cc, '-O2', '-static', '-nostdlib', '-fno-stack-protector', str(hello_c), '-o', str(hello_bin)],
        check=True,
    )
    hello_c.unlink()
    hello_bin.chmod(0o755)

    runner_src = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <unistd.h>

static long sc5(long nr, long a0, long a1, long a2, long a3, long a4) {
    long r;
#ifdef __x86_64__
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    r = x0;
#endif
    return r;
}

static void die(int code, const char *msg, long len) {
    sc5(SYS_write, 2, (long)msg, len, 0, 0);
    sc5(SYS_exit_group, code, 0, 0, 0, 0);
    for (;;) {}
}

void c_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    if (argc < 2)
        die(2, "usage: memfd_exec BIN [ARGS...]\n", 32);

    long sfd = sc5(SYS_openat, AT_FDCWD, (long)argv[1], O_RDONLY | O_CLOEXEC, 0, 0);
    if (sfd < 0)
        die(3, "open failed\n", 12);

    long mfd = sc5(SYS_memfd_create, (long)"uk-p2-memfd", MFD_CLOEXEC, 0, 0, 0);
    if (mfd < 0)
        die(4, "memfd_create failed\n", 20);

    static char buf[32768];
    for (;;) {
        long n = sc5(SYS_read, sfd, (long)buf, sizeof(buf), 0, 0);
        if (n < 0)
            die(5, "read failed\n", 12);
        if (n == 0)
            break;
        long off = 0;
        while (off < n) {
            long w = sc5(SYS_write, mfd, (long)(buf + off), n - off, 0, 0);
            if (w <= 0)
                die(6, "write failed\n", 13);
            off += w;
        }
    }
    sc5(SYS_close, sfd, 0, 0, 0, 0);

    sc5(SYS_execveat, mfd, (long)"", (long)(argv + 1), (long)envp, AT_EMPTY_PATH);
    die(7, "execveat failed\n", 16);
}

#ifdef __x86_64__
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call c_main\n"
);
#else
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl c_main\n"
);
#endif
"""
    runner_c = out_dir / 'memfd_exec.c'
    runner_bin = out_dir / 'memfd_exec'
    runner_c.write_text(runner_src)
    subprocess.run(
        [cc, '-O2', '-static', '-nostdlib', '-fno-stack-protector', str(runner_c), '-o', str(runner_bin)],
        check=True,
    )
    runner_c.unlink()
    runner_bin.chmod(0o755)
    return hello_bin, runner_bin


def check_counters(before, label, allow_runtime_fd=False, expect_hb=False, allow_guest_faults=False):
    after = read_counters()
    d_runtime_open = after.get('runtime_opens', 0) - before.get('runtime_opens', 0)
    d_runtime_close = after.get('runtime_closes', 0) - before.get('runtime_closes', 0)
    d_hb = after.get('host_backed_mmaps', 0) - before.get('host_backed_mmaps', 0)
    d_faults = after.get('guest_faults', 0) - before.get('guest_faults', 0)
    d_reexec_emu = after.get('reexec_emu', 0) - before.get('reexec_emu', 0)
    if allow_runtime_fd:
        assert d_runtime_open == d_runtime_close, (
            f'{label}: runtime FD leak! opens=+{d_runtime_open} closes=+{d_runtime_close}'
        )
    else:
        assert d_runtime_open == 0, f'{label}: Host /lib leak! runtime_opens=+{d_runtime_open}'
    if expect_hb:
        assert d_hb > 0, f'{label}: Expected host_backed_mmaps > 0, got {d_hb}'
    if not allow_guest_faults:
        assert d_faults == 0, f'{label}: Expected guest_faults == 0, got {d_faults}'
    assert d_reexec_emu == 0, f'{label}: Expected reexec_emu == 0, got {d_reexec_emu}'
    assert after.get('bindings', 0) == 0, f'{label}: leaked bindings {after}'
    assert after.get('sessions', 0) == 0, f'{label}: leaked sessions {after}'
    assert after.get('pidns_active', 0) == 0, f'{label}: leaked pidns {after}'
    assert after.get('pidns_created', 0) == after.get('pidns_reclaimed', 0), (
        f'{label}: pidns mismatch created={after.get("pidns_created")} reclaimed={after.get("pidns_reclaimed")}'
    )
    return d_hb


def host_supports_user_xattr(dir_path: Path) -> bool:
    probe = dir_path / '.xattr_probe'
    probe.write_bytes(b'x')
    try:
        os.setxattr(probe, 'user.unkernel.probe', b'1')
        return True
    except OSError:
        return False
    finally:
        try:
            probe.unlink()
        except OSError:
            pass


def test_rootless_creds(cli, dll, kernel, rootfs_dir, distro_kind, cpus, work_dir: Path):
    # 1. Verify :rx root-squash (host uid=1000 -> guest 0:0)
    before = read_counters()
    cmd = [
        cli, '--native-only', '--no-net', '--no-tty-daemon',
        '--memory', '256', '--cpus', str(cpus),
        '--stdio=pipes', '--rootfs-idmap=auto',
        '--dll', dll, '--kernel', kernel,
        '--syscall-mount', f'{rootfs_dir}:/:rx',
        '--', '/bin/sh', '-c',
        'set -e; u=$(stat -c "%u:%g" /bin/sh); e=$(stat -c "%u:%g" /etc/passwd); '
        'echo "RX_CRED=$u,$e"; test "$u" = "0:0"; test "$e" = "0:0"',
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    assert p.returncode == 0, f'rx rootless ({distro_kind} {cpus}vCPU) rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
    assert 'RX_CRED=0:0,0:0' in p.stdout, p.stdout
    check_counters(before, f'rootless-rx-{distro_kind}-{cpus}')

    # 2. Verify writable :x rootless chown/chmod/SUID/0000/symlink-memfallback + restart persistence
    rw_root = work_dir / f'rw-{distro_kind}-{cpus}'
    shutil.copytree(rootfs_dir, rw_root, symlinks=True)
    xattr_ok = host_supports_user_xattr(rw_root)
    try:
        before = read_counters()
        script1 = (
            'set -e; '
            'echo "secret-data" > /p2_cred_file; '
            'test "$(stat -c "%u:%g" /p2_cred_file)" = "0:0"; '
            'chown 1000:1000 /p2_cred_file; '
            'test "$(stat -c "%u:%g" /p2_cred_file)" = "1000:1000"; '
            'chown 0:0 /p2_cred_file; '
            'test "$(stat -c "%u:%g" /p2_cred_file)" = "0:0"; '
            'chmod 4755 /p2_cred_file; '
            'test "$(stat -c "%a" /p2_cred_file)" = "4755"; '
            'chmod 2750 /p2_cred_file; '
            'test "$(stat -c "%a" /p2_cred_file)" = "2750"; '
            'chmod 0000 /p2_cred_file; '
            'test "$(stat -c "%a" /p2_cred_file)" = "0"; '
            'test "$(cat /p2_cred_file)" = "secret-data"; '
            'chmod 0644 /p2_cred_file; '
            'ln -s /p2_cred_file /p2_cred_link; '
            'chown -h 1000:1000 /p2_cred_link; '
            'test "$(stat -c "%u:%g" /p2_cred_link)" = "1000:1000"; '
            'mkdir /p2_cred_dir; chmod 1777 /p2_cred_dir; '
            'test "$(stat -c "%a" /p2_cred_dir)" = "1777"; '
            'echo "persist" > /p2_persist; '
            'chown 1234:5678 /p2_persist; '
            'chmod 4750 /p2_persist; '
            'test "$(stat -c "%u:%g:%a" /p2_persist)" = "1234:5678:4750"; '
            'echo "RW_CRED_OK"'
        )
        cmd1 = [
            cli, '--native-only', '--no-net', '--no-tty-daemon',
            '--memory', '256', '--cpus', str(cpus),
            '--stdio=pipes', '--rootfs-idmap=on',
            '--dll', dll, '--kernel', kernel,
            '--syscall-mount', f'{rw_root}:/:x',
            '--', '/bin/sh', '-c', script1,
        ]
        p1 = subprocess.run(cmd1, capture_output=True, text=True, timeout=45)
        assert p1.returncode == 0, f'rw rootless ({distro_kind} {cpus}vCPU) rc={p1.returncode}\nout={p1.stdout}\nerr={p1.stderr}'
        assert 'RW_CRED_OK' in p1.stdout, p1.stdout
        check_counters(before, f'rootless-rw-{distro_kind}-{cpus}')

        if xattr_ok:
            # Verify persistence across VM restart via user.unkernel.cred xattr
            before2 = read_counters()
            cmd2 = [
                cli, '--native-only', '--no-net', '--no-tty-daemon',
                '--memory', '256', '--cpus', str(cpus),
                '--stdio=pipes', '--rootfs-idmap=on',
                '--dll', dll, '--kernel', kernel,
                '--syscall-mount', f'{rw_root}:/:rx',
                '--', '/bin/sh', '-c',
                'set -e; v=$(stat -c "%u:%g:%a" /p2_persist); echo "PERSIST=$v"; test "$v" = "1234:5678:4750"',
            ]
            p2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=45)
            assert p2.returncode == 0, f'xattr persist ({distro_kind} {cpus}vCPU) rc={p2.returncode}\nout={p2.stdout}\nerr={p2.stderr}'
            assert 'PERSIST=1234:5678:4750' in p2.stdout, p2.stdout
            check_counters(before2, f'rootless-persist-{distro_kind}-{cpus}')
    finally:
        # Ensure writable bits before rmtree
        subprocess.run(['chmod', '-R', 'u+w', str(rw_root)], stderr=subprocess.DEVNULL)
        shutil.rmtree(rw_root, ignore_errors=True)

    print(f'[PASS] rootless-creds ({distro_kind:5s}, {cpus}vCPU, xattr_persist={xattr_ok})')


def test_tmpfs_and_memfd_exec(cli, dll, kernel, rootfs_dir, distro_kind, cpus, helpers_dir: Path):
    before = read_counters()
    base = [
        cli, '--no-net', '--no-tty-daemon', '--memory', '256', '--cpus', str(cpus),
        '--stdio=pipes', '--dll', dll, '--kernel', kernel,
        '--syscall-mount', f'{rootfs_dir}:/:rx',
        '--syscall-mount', f'{helpers_dir}:/helpers:rx', '--', '/bin/sh', '-ec',
    ]
    script = """
        for dir in /tmp /run /dev/shm; do
            grep -q " $dir kwfilefs rw,nosuid,nodev" /proc/mounts
            mode=1777
            if test "$dir" = /run; then mode=755; fi
            test "$(stat -c '%u:%g:%a' "$dir")" = "0:0:$mode"
            set -- $(stat -f -c '%t %b %S' "$dir")
            test "$1" = 1021994
            test "$(($2 * $3))" -eq 268435456
            mkdir "$dir/sub"
            cd "$dir/sub"
            test "$(/bin/pwd)" = "$dir/sub"
            mkfifo fifo
            test -p fifo
        done
        cp -L /bin/echo /tmp/echo
        test "$(/tmp/echo DYNAMIC)" = DYNAMIC
        cp /helpers/static_hello /tmp/static_hello
        rc=0
        out=$(/tmp/static_hello) || rc=$?
        test "$rc:$out" = "19:STATIC_MEMFD_OK"
        /helpers/host-tmpfs
        echo HOST_TMPFS_OK
    """
    p = subprocess.run(base + [script], capture_output=True, text=True, timeout=45)
    assert p.returncode == 0 and 'HOST_TMPFS_OK' in p.stdout, p
    check_counters(before, f'tmpfs-host-{distro_kind}-{cpus}')
    if distro_kind == 'musl':
        before = read_counters()
        with subprocess.Popen(base + ['touch /tmp/private; echo READY; exec sleep 60'],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as first:
            try:
                assert select.select([first.stdout], [], [], 25)[0]
                assert first.stdout.readline().strip() == 'READY'
                p = subprocess.run(base + ['test ! -e /tmp/private'], capture_output=True, timeout=25)
                assert p.returncode == 0, p
            finally:
                first.kill()
                first.communicate(timeout=10)
        for _ in range(100):
            if not read_counters().get('sessions'):
                break
            time.sleep(.05)
        check_counters(before, f'tmpfs-isolation-{cpus}')

    # Explicit --tmpfs-backend=guest: dynamic ELF in /tmp, static ELF in /tmp,
    #    memfd_create+execveat(AT_EMPTY_PATH) for BOTH dynamic & static ELFs,
    #    shebang script in /tmp, and foreign ELF rejection in /tmp.
    before = read_counters()
    script = (
        'set -e; '
        'grep -q " /tmp tmpfs " /proc/mounts; '
        'src_echo=$([ -e /bin/echo ] && echo /bin/echo || echo /usr/bin/echo); '
        'cp -L "$src_echo" /tmp/echo; chmod 755 /tmp/echo; '
        'out_dyn=$(/tmp/echo DYN_TMPFS_OK); test "$out_dyn" = "DYN_TMPFS_OK"; '
        'cp /helpers/static_hello /tmp/static_hello; chmod 755 /tmp/static_hello; '
        'rc=0; out_st=$(/tmp/static_hello) || rc=$?; '
        'test "$rc" -eq 19; test "$out_st" = "STATIC_MEMFD_OK"; '
        'out_mfd_dyn=$(/helpers/memfd_exec /tmp/echo MEMFD_DYN_OK); '
        'test "$out_mfd_dyn" = "MEMFD_DYN_OK"; '
        'rc=0; out_mfd_st=$(/helpers/memfd_exec /helpers/static_hello) || rc=$?; '
        'test "$rc" -eq 19; test "$out_mfd_st" = "STATIC_MEMFD_OK"; '
        'printf "#!/bin/sh\\necho SHEBANG_TMP_OK\\n" > /tmp/run.sh; chmod 755 /tmp/run.sh; '
        'test "$(/tmp/run.sh)" = "SHEBANG_TMP_OK"; '
        'cp /helpers/foreign_elf /tmp/foreign_elf; chmod 755 /tmp/foreign_elf; '
        'if /tmp/foreign_elf 2>/dev/null; then exit 99; fi; '
        'echo "TMPFS_MEMFD_ALL_OK"'
    )
    cmd = [
        cli, '--native-only', '--no-net', '--no-tty-daemon',
        '--memory', '256', '--cpus', str(cpus),
        '--stdio=pipes', '--tmpfs-backend=guest',
        '--dll', dll, '--kernel', kernel,
        '--syscall-mount', f'{rootfs_dir}:/:rx',
        '--syscall-mount', f'{helpers_dir}:/helpers:rx',
        '--', '/bin/sh', '-c', script,
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    assert p.returncode == 0, f'tmpfs-shmem ({distro_kind} {cpus}vCPU) rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
    assert 'TMPFS_MEMFD_ALL_OK' in p.stdout, p.stdout
    check_counters(before, f'tmpfs-shmem-{distro_kind}-{cpus}')

    # A caller-supplied execution directory overrides only /tmp.
    before = read_counters()
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp).chmod(0o1777)
        cmd = [
            cli, '--no-net', '--no-tty-daemon', '--memory', '256', '--cpus', str(cpus),
            '--stdio=pipes', '--tmpfs-backend=guest', '--dll', dll, '--kernel', kernel,
            '--syscall-mount', f'{rootfs_dir}:/:rx', '--syscall-mount', f'{tmp}:/tmp:x',
            '--tmpfs-exec=noexec',
            '--mount', 'type=tmpfs,target=/other,backend=host,exec=native',
            '--mount', 'type=tmpfs,target=/blocked,backend=host',
            '--', '/bin/sh', '-ec',
            'grep -q " /tmp kwfilefs " /proc/mounts; grep -q " /other kwfilefs " /proc/mounts; '
            'grep -q " /run tmpfs " /proc/mounts; test "$(stat -c %a /tmp)" = 1777; '
            'src_echo=$([ -e /bin/echo ] && echo /bin/echo || echo /usr/bin/echo); '
            'cp -L "$src_echo" /tmp/echo; chmod 755 /tmp/echo; /tmp/echo OK >/tmp/out; '
            'for d in /blocked /run; do cp /tmp/echo "$d/echo"; chmod 755 "$d/echo"; '
            'if "$d/echo" FAIL 2>/dev/null; then exit 1; else test "$?" = 126; fi; done; '
            'cp /tmp/echo /other/echo; chmod 755 /other/echo; /other/echo HOST_OK',
        ]
        ps = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        assert ps.returncode == 0 and ps.stdout == 'HOST_OK\n', ps
        assert Path(tmp, 'out').read_text() == 'OK\n'
    check_counters(before, f'tmpfs-dir-{distro_kind}-{cpus}')
    print(f'[PASS] tmpfs+memfd ({distro_kind:5s}, {cpus}vCPU, host + guest + directory)')


def test_nested_3layer(cli, dll, kernel, glibc_rootfs: Path, musl_rootfs: Path, cpus, nest_bin: Path, inner='glibc'):
    """U1 runs the CLI linked against its own rootfs libc to start U2."""
    inner_bin = '/nest/bin/musl' if inner == 'musl' else '/nest/bin'
    before = read_counters()

    u2_script = (
        'set -e; '
        'test "$$" -eq 1; '
        'id_line=$(grep -m1 "^ID=" /etc/os-release); '
        'echo "U2_OK pid=$$ $id_line"; '
        'exit 42'
    )
    u1_cmd = (
        f'/nest/bin/unkernel-go --native-only --no-net --no-tty-daemon '
        f'--memory 256 --cpus {cpus} --stdio=pipes '
        f'--dll /nest/bin/libunkernel.so --kernel /nest/bin/{Path(kernel).name} '
        f'--syscall-mount /nest/musl:/:rx '
        f'-- /bin/sh -c {shlex_quote(u2_script)}'
    )
    u1_script = (
        'set -e; '
        'test "$$" -eq 1; '
        'rc=0; '
        f'{u1_cmd} || rc=$?; '
        'echo "U1_GOT_RC=$rc"; '
        'test "$rc" -eq 42; '
        'exit 42'
    )
    u0_cmd = (
        f'/nest/bin/unkernel-go --native-only --no-net --no-tty-daemon '
        f'--memory 384 --cpus {cpus} --stdio=pipes '
        f'--dll /nest/bin/libunkernel.so --kernel /nest/bin/{Path(kernel).name} '
        f'--syscall-mount /nest/{inner}:/:rx '
        f'--syscall-mount {inner_bin}:/nest/bin:rx '
        f'--syscall-mount /nest/musl:/nest/musl:rx '
        f'-- /bin/sh -c {shlex_quote(u1_script)}'
    )
    u0_script = (
        'set -e; '
        'test "$$" -eq 1; '
        'rc=0; '
        f'{u0_cmd} || rc=$?; '
        'echo "U0_GOT_RC=$rc"; '
        'test "$rc" -eq 42; '
        'exit 42'
    )

    cmd = [
        cli, '--native-only', '--no-net', '--no-tty-daemon',
        '--memory', '512', '--cpus', str(cpus),
        '--stdio=pipes',
        '--dll', dll, '--kernel', kernel,
        '--syscall-mount', f'{glibc_rootfs}:/:rx',
        '--syscall-mount', f'{nest_bin}:/nest/bin:rx',
        '--syscall-mount', f'{glibc_rootfs}:/nest/glibc:rx',
        '--syscall-mount', f'{musl_rootfs}:/nest/musl:rx',
        '--', '/bin/sh', '-c', u0_script,
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    assert p.returncode == 42, (
        f'nested-3layer ({cpus}vCPU) rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
    )
    assert 'U2_OK pid=1 ID=alpine' in p.stdout, p.stdout
    assert 'U1_GOT_RC=42' in p.stdout, p.stdout
    assert 'U0_GOT_RC=42' in p.stdout, p.stdout
    d_hb = check_counters(before, f'nested-3layer-{cpus}',
                          allow_runtime_fd=True, expect_hb=True, allow_guest_faults=True)
    print(f'[PASS] nested-3layer U0(glibc)->U1({inner})->U2(musl) ({cpus}vCPU, hb_mmaps=+{d_hb})')


def shlex_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cli', required=True)
    ap.add_argument('--dll', required=True)
    ap.add_argument('--up', required=True)
    ap.add_argument('--smp', required=True)
    ap.add_argument('--musl-rootfs', required=True)
    ap.add_argument('--glibc-rootfs', required=True)
    ap.add_argument('--musl-host', type=Path, help='also test U1 on musl using this directory of musl-linked unkernel-go and libunkernel.so')
    args = ap.parse_args()

    musl_rootfs = Path(args.musl_rootfs).resolve()
    glibc_rootfs = Path(args.glibc_rootfs).resolve()

    with tempfile.TemporaryDirectory(prefix='uk-p2-test-') as td:
        work = Path(td)
        helpers = work / 'helpers'
        helpers.mkdir()
        build_static_helpers(helpers)
        make_foreign_elf(helpers / 'foreign_elf')

        nest_bin = work / 'nest-bin'
        nest_bin.mkdir()
        shutil.copy2(args.cli, nest_bin / 'unkernel-go')
        shutil.copy2(args.dll, nest_bin / 'libunkernel.so')
        shutil.copy2(args.up, nest_bin / Path(args.up).name)
        shutil.copy2(args.smp, nest_bin / Path(args.smp).name)

        if args.musl_host:
            inner = nest_bin / 'musl'
            inner.mkdir()
            for name in ('unkernel-go', 'libunkernel.so'):
                shutil.copy2(args.musl_host / name, inner / name)
            for kernel in (args.up, args.smp):
                shutil.copy2(kernel, inner / Path(kernel).name)

        for kernel, cpus in [(args.up, 1), (args.smp, 2)]:
            for kind, rfs in [('musl', musl_rootfs), ('glibc', glibc_rootfs)]:
                test_rootless_creds(args.cli, args.dll, kernel, rfs, kind, cpus, work)
                test_tmpfs_and_memfd_exec(args.cli, args.dll, kernel, rfs, kind, cpus, helpers)
            for inner in (('glibc', 'musl') if args.musl_host else ('glibc',)):
                test_nested_3layer(args.cli, args.dll, kernel, glibc_rootfs, musl_rootfs, cpus, nest_bin, inner)

    print('=== ALL P2 NATIVE-ONLY TESTS PASSED ===')


if __name__ == '__main__':
    main()
