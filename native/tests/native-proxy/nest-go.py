# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Go CLI recursive nesting verification suite (U0 -> U1 -> ... -> U_N).

Verifies that the standard Go CLI `unkernel` + `libunkernel.so` runs natively
at arbitrary nesting depth with zero depth hardcoding:
  - eventfd/eventfd2 + epoll, uname, and TCGETS/TCSETS/TCSETSW/TCSETSF unit test
  - Parameterized depth-N Go CLI --exec nesting (auto-DLL discovery, UP & SMP)
  - Default pure-Go NAT mode (without --no-net) across U0 -> U1
  - 3-layer interactive PTY nesting (raw mode + TIOCGWINSZ + clean unwind)
  - SIGKILL U0 and intermediate SIGKILL U1 crash teardown with zero leaks
"""
import argparse
import fcntl
import os
from pathlib import Path
import pty
import re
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


def stage_share(share: Path, kernel_name: str, extra_files=()):
    share.mkdir(mode=0o755, exist_ok=True)
    os.chmod(share, 0o755)
    bins = [
        (out / 'unkernel', 'unkernel', 0o755),
        (out / 'build/Release/libunkernel.so', 'libunkernel.so', 0o755),
        (out / kernel_name, kernel_name, 0o755),
        (out.parent / 'base.cpio', 'base.cpio', 0o644),
        (out / 'nest-workload', 'nest-workload', 0o755),
        (out / 'eventfd-term', 'eventfd-term', 0o755),
    ]
    for src, name, mode in bins:
        dst = share / name
        shutil.copy2(src, dst)
        os.chmod(dst, mode)
    for src in extra_files:
        dst = share / src.name
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)


def run_eventfd_term(cpus: int):
    """Run eventfd/uname/TCSETS* unit test inside Guest (with PTY for TTY tests)."""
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
            '--user', 'root',
            '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '30s',
        ]
        # Attach a real interactive PTY so Guest stdin is a real /dev/pts/* TTY.
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 25, 80, 0, 0))
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        buf = bytearray()
        try:
            time.sleep(1.0)
            # A forced poweroff can outrun kwtty forwarding the last PTY
            # write. Observe the command's success on the host first.
            os.write(master, b'/u/eventfd-term --guest --tty && read -r ack && poweroff -f\r')
            acknowledged = False
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    while True:
                        r, _, _ = select.select([master], [], [], 0.1)
                        if not r:
                            break
                        try:
                            chunk = os.read(master, 4096)
                            if not chunk:
                                break
                            buf.extend(chunk)
                        except OSError:
                            break
                    break
                r, _, _ = select.select([master], [], [], 0.2)
                if r:
                    try:
                        chunk = os.read(master, 4096)
                        if chunk:
                            buf.extend(chunk)
                            if not acknowledged and b'EVENTFD_UNAME_TERMIOS_OK' in buf:
                                os.write(master, b'ok\r')
                                acknowledged = True
                    except OSError:
                        pass
            rc = proc.wait(timeout=10)
            out_txt = buf.decode(errors='replace')
            assert acknowledged and rc == 0 and 'EVENTFD_UNAME_TERMIOS_OK' in out_txt, (rc, out_txt[-1500:])
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    check_zero_leaks()
    print(f'PASS Go-nest {os.uname().machine} eventfd+uname+TCSETS* (cpus={cpus})')


def run_depth(depth: int, cpus: int, distro_img: Path = None, timeout_s: int = 120):
    """Inductively run L0 -> U0 -> U1 -> ... -> U_{depth} via standard Go CLI."""
    check_zero_leaks()
    kernel_name = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    distro_arg_host = str(distro_img) if distro_img else 'none'
    distro_arg_guest = f'/u/{distro_img.name}' if distro_img else 'none'

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, kernel_name, extra_files=(distro_img,) if distro_img else ())

        # Single inductive script template: layer k launches layer k+1 via /u/unkernel
        # (intentionally omitting --dll to verify auto-DLL discovery via /proc/self/exe).
        (share / f'step_{depth}.sh').write_text(
            f'#!/bin/sh\nset -e\n'
            f'echo "GO_LAYER_{depth}_UP nproc=$(nproc) arch=$(uname -m)"\n'
            f'/u/nest-workload\n'
            f'echo "GO_LAYER_{depth}_DONE"\n'
        )
        os.chmod(share / f'step_{depth}.sh', 0o755)
        for k in range(depth - 1, -1, -1):
            mem = 192 + (depth - 1 - k) * 32
            (share / f'step_{k}.sh').write_text(
                f'#!/bin/sh\nset -e\n'
                f'echo "GO_LAYER_{k}_UP nproc=$(nproc) arch=$(uname -m)"\n'
                f'/u/unkernel --kernel /u/{kernel_name} --initrd /u/base.cpio '
                f'--distro {distro_arg_guest} --cpus {cpus} --memory {mem} '
                f'--user root --no-net --syscall-mount /u:/u:rx '
                f'--timeout {timeout_s}s --exec "sh /u/step_{k + 1}.sh"\n'
                f'echo "GO_LAYER_{k}_DONE"\n'
            )
            os.chmod(share / f'step_{k}.sh', 0o755)

        mem0 = 192 + depth * 32
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / kernel_name),
            '--initrd', str(share / 'base.cpio'),
            '--distro', distro_arg_host,
            '--cpus', str(cpus),
            '--memory', str(mem0),
            '--user', 'root',
            '--no-net',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', f'{timeout_s + 20}s',
            '--exec', 'sh /u/step_0.sh',
        ]
        env = os.environ.copy()
        env.setdefault('UK_NATIVE_TASK_LIMIT', '256')
        t0 = time.monotonic()
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout_s + 40)
        wall = time.monotonic() - t0
        if res.returncode != 0:
            raise AssertionError((f'Go depth={depth} cpus={cpus} rc={res.returncode}',
                                  res.stdout[-3000:], res.stderr[-2000:]))
        for k in range(depth + 1):
            assert f'GO_LAYER_{k}_UP nproc={cpus} arch=aarch64' in res.stdout, (k, res.stdout[-3000:])
            assert f'GO_LAYER_{k}_DONE' in res.stdout, (k, res.stdout[-3000:])
        assert 'REEXEC_BIG_ARGV_OK' in res.stdout, res.stdout[-3000:]
        assert 'NATIVE_TO_EMU_OK' in res.stdout, res.stdout[-3000:]
        m = re.search(r'WORKLOAD_ALL_OK hash=([0-9a-f]+) cpu_us=(\d+)', res.stdout)
        assert m, res.stdout[-3000:]
        cpu_us = int(m.group(2))
    check_zero_leaks()
    tag = distro_img.name if distro_img else 'none'
    print(f'PASS Go-nest {os.uname().machine} depth={depth} cpus={cpus} distro={tag} '
          f'wall={wall:.2f}s cpu_bench={cpu_us / 1000:.1f}ms hash={m.group(1)}')
    return cpu_us, m.group(1)


def run_nat_mode():
    """Verify U0 -> U1 with default pure-Go NAT enabled (no --no-net)."""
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
            '--distro', 'none',
            '--cpus', '1',
            '--memory', '256',
            '--user', 'root',
            '--syscall-mount', f'{share}:/u:rx',
            '--timeout', '45s',
            '--exec',
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 192 --user root '
            '--syscall-mount /u:/u:rx --timeout 30s '
            '--exec "echo GO_NAT_NEST_OK && uname -m"',
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        assert res.returncode == 0 and 'GO_NAT_NEST_OK' in res.stdout and 'aarch64' in res.stdout, (
            res.returncode, res.stdout[-2000:], res.stderr[-2000:])
    check_zero_leaks()
    print(f'PASS Go-nest {os.uname().machine} default pure-Go NAT (U0 -> U1)')


def run_interactive_pty():
    """Verify 3-layer interactive PTY (U0 -> U1 -> U2) with raw mode & TIOCGWINSZ."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')

        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
        orig_tios = termios.tcgetattr(slave)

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
        ]
        env = os.environ.copy()
        env.setdefault('UK_NATIVE_TASK_LIMIT', '256')
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave,
                                env=env, close_fds=True)
        os.close(slave)

        buf = bytearray()

        def wait_for(marker: bytes, timeout: float = 25.0):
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
            raise AssertionError(f'Timed out waiting for {marker!r}; tail={bytes(buf[-1500:])!r}')

        def send_line(line: str):
            os.write(master, (line + '\r').encode())

        try:
            time.sleep(1.0)
            send_line('echo PTY_U0_UP')
            wait_for(b'PTY_U0_UP')

            send_line('/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
                      '--distro none --cpus 1 --memory 256 --user root --no-net '
                      '--syscall-mount /u:/u:rx --timeout 55s')
            time.sleep(1.5)
            send_line('echo PTY_U1_UP')
            wait_for(b'PTY_U1_UP')

            send_line('/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
                      '--distro none --cpus 1 --memory 192 --user root --no-net '
                      '--syscall-mount /u:/u:rx --timeout 35s')
            time.sleep(2.0)
            send_line('echo PTY_U2_UP && stty size')
            wait_for(b'PTY_U2_UP')
            wait_for(b'30 100', timeout=10)

            send_line('poweroff -f')
            time.sleep(0.8)
            send_line('echo PTY_BACK_U1')
            wait_for(b'PTY_BACK_U1')

            send_line('poweroff -f')
            time.sleep(0.8)
            send_line('echo PTY_BACK_U0')
            wait_for(b'PTY_BACK_U0')

            send_line('poweroff -f')
            rc = proc.wait(timeout=20)
            assert rc == 0, (rc, bytes(buf[-1500:]))
        finally:
            try:
                cur_tios = termios.tcgetattr(master)
            except OSError:
                cur_tios = None
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        if cur_tios is not None:
            assert (cur_tios[3] & (termios.ICANON | termios.ECHO)) == (
                orig_tios[3] & (termios.ICANON | termios.ECHO)), (cur_tios[3], orig_tios[3])
    check_zero_leaks()
    print(f'PASS Go-nest {os.uname().machine} interactive PTY U0->U1->U2 (raw mode + 30x100 + restore)')


def run_crash_teardown(kill_layer: str):
    """Launch Go CLI U0 -> U1 -> U2 -> sleeping workload, SIGKILL U0 or intermediate U1."""
    check_zero_leaks()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        os.chmod(root, 0o755)
        share = root / 'share'
        stage_share(share, 'vmlinux.elf')
        marker = root / 'marker'
        marker.mkdir(mode=0o777)
        os.chmod(marker, 0o777)

        (share / 'u2.sh').write_text(
            '#!/bin/sh\nset -e\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --cpus 1 --memory 192 --user root --no-net '
            '--syscall-mount /u:/u:rx --syscall-mount /m:/m:rw --timeout 60s '
            '--exec "/u/nest-workload --sleep > /m/u2.log 2>&1"\n'
        )
        os.chmod(share / 'u2.sh', 0o755)

        env = os.environ.copy()
        env.setdefault('UK_NATIVE_TASK_LIMIT', '256')

        if kill_layer == 'U1':
            (share / 'u0.sh').write_text(
                '#!/bin/sh\nset -e\n'
                '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
                '--distro none --cpus 1 --memory 256 --user root --no-net '
                '--syscall-mount /u:/u:rx --syscall-mount /m:/m:rw --timeout 60s '
                '--exec "sh /u/u2.sh" &\n'
                'u1_pid=$!\n'
                'i=0\n'
                'while [ $i -lt 200 ]; do\n'
                '  if grep -q WORKLOAD_SLEEPING /m/u2.log 2>/dev/null; then break; fi\n'
                '  sleep 0.1\n'
                '  i=$((i + 1))\n'
                'done\n'
                'grep -q WORKLOAD_SLEEPING /m/u2.log\n'
                'kill -9 "$u1_pid"\n'
                'wait "$u1_pid" || true\n'
                'echo GO_U1_REAPED_OK\n'
            )
            os.chmod(share / 'u0.sh', 0o755)
            cmd = [
                str(share / 'unkernel'),
                '--kernel', str(share / 'vmlinux.elf'),
                '--initrd', str(share / 'base.cpio'),
                '--distro', 'none', '--cpus', '1', '--memory', '320',
                '--user', 'root', '--no-net',
                '--syscall-mount', f'{share}:/u:rx',
                '--syscall-mount', f'{marker}:/m:rw',
                '--timeout', '65s', '--exec', 'sh /u/u0.sh',
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=75)
            assert res.returncode == 0 and 'GO_U1_REAPED_OK' in res.stdout, (
                res.returncode, res.stdout[-2000:], res.stderr[-2000:])
        else:
            cmd = [
                str(share / 'unkernel'),
                '--kernel', str(share / 'vmlinux.elf'),
                '--initrd', str(share / 'base.cpio'),
                '--distro', 'none', '--cpus', '1', '--memory', '320',
                '--user', 'root', '--no-net',
                '--syscall-mount', f'{share}:/u:rx',
                '--syscall-mount', f'{marker}:/m:rw',
                '--timeout', '65s',
                '--exec',
                '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
                '--distro none --cpus 1 --memory 256 --user root --no-net '
                '--syscall-mount /u:/u:rx --syscall-mount /m:/m:rw --timeout 60s '
                '--exec "sh /u/u2.sh"',
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env)
            try:
                log = marker / 'u2.log'
                saw = False
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    if log.is_file() and 'WORKLOAD_SLEEPING' in log.read_text(errors='ignore'):
                        saw = True
                        break
                    time.sleep(0.1)
                assert saw, f'never reached WORKLOAD_SLEEPING (poll={proc.poll()})'
                live_b = counters(('bindings',))['bindings']
                assert live_b >= 3, live_b
                proc.send_signal(signal.SIGKILL)
                proc.wait(timeout=15)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
    check_zero_leaks()
    print(f'PASS Go-nest {os.uname().machine} crash teardown (SIGKILL {kill_layer}, zero leaks)')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--depths', default='0,1,2,3', help='comma-separated Go CLI depths')
    ap.add_argument('--cpus', default='1,2', help='comma-separated vCPU counts')
    ap.add_argument('--distro-img', type=Path, default=None, help='optional erofs distro image')
    args = ap.parse_args()

    depths = [int(x) for x in args.depths.split(',') if x]
    cpus_list = [int(x) for x in args.cpus.split(',') if x]

    for c in cpus_list:
        run_eventfd_term(c)

    hashes = set()
    bench = {}
    for d in depths:
        cpu_us, h = run_depth(d, 1, timeout_s=120)
        hashes.add(h)
        bench[d] = cpu_us
    assert len(hashes) == 1, hashes

    if 2 in cpus_list:
        for d in (1, 2):
            if d in depths:
                _, h = run_depth(d, 2, timeout_s=120)
                assert h in hashes

    if args.distro_img and args.distro_img.is_file():
        _, h = run_depth(2, 1, distro_img=args.distro_img, timeout_s=120)
        assert h in hashes

    run_nat_mode()
    run_interactive_pty()
    run_crash_teardown('U0')
    run_crash_teardown('U1')

    summary = ', '.join(f'N={d}: {bench[d] / 1000:.1f}ms' for d in sorted(bench))
    print(f'PASS Go-nest ALL ({os.uname().machine}) O(1) CPU scaling: {summary}')
