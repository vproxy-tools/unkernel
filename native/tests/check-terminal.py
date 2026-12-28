# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run with CLI and libunkernel paths from the repo root. Windows uses pywinpty."""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

windows = sys.platform == 'win32'
if windows:
    from winpty import PtyProcess
else:
    import fcntl
    import struct
    import termios


def terminal(cmd, shutdown, direct=False, force=False):
    size = (31, 101)
    if windows:
        proc = PtyProcess.spawn(cmd, dimensions=size)
        read = proc.read
        send = proc.write
        resize = proc.setwinsize
    else:
        master, slave = os.openpty()
        original = termios.tcgetattr(slave)

        def resize(rows, cols):
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))

        resize(*size)
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave)

        def read():
            return os.read(master, 4096).decode(errors='replace')

        def send(text):
            os.write(master, text.encode())

    output = ''
    start = 0

    def collect():
        nonlocal output
        try:
            while chunk := read():
                output += chunk
        except (EOFError, OSError):
            pass

    def expect(pattern):
        nonlocal start
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            m = re.search(pattern, output[start:])
            if m:
                start += m.end()
                return m
            time.sleep(.02)
        raise AssertionError((cmd, pattern, output[-600:]))

    thread = threading.Thread(target=collect, daemon=True)
    thread.start()
    try:
        expect('# ')
        send('stty size; echo PID=$$; echo kept >/tmp/marker\r')
        expect('31 101')
        pid = expect(r'PID=(\d+)')[1]
        expect('# ')
        resize(39, 113)
        if not windows:
            proc.send_signal(signal.SIGWINCH)
        send('while true; do stty size; sleep 1; done\r')
        expect('39 113')
        send('\x03')
        expect('# ')
        if force:
            subprocess.run([cmd[0], 'stop', '-s', 'SIGKILL', str(proc.pid)],
                           check=True, timeout=10, stdout=subprocess.PIPE)
        else:
            send('exit 7\r')
        if direct:
            assert pid == '1', output[-600:]
        else:
            expect('# ')
            send('stty size; echo NEW=$$-$(cat /tmp/marker)\r')
            expect('39 113')
            assert expect(r'NEW=(\d+)-kept')[1] != pid
            expect('# ')
            send(shutdown)
        expected = 137 if force else (7 if direct else 0)
        if windows:
            deadline = time.monotonic() + 10
            while proc.isalive() and time.monotonic() < deadline:
                time.sleep(.05)
            assert not proc.isalive() and proc.exitstatus == expected, output[-600:]
        else:
            assert proc.wait(timeout=10) == expected, output[-600:]
            # macOS marks pending input for reprocessing on return to canonical mode.
            restored = termios.tcgetattr(slave)
            restored[3] &= ~getattr(termios, 'PENDIN', 0)
            original[3] &= ~getattr(termios, 'PENDIN', 0)
            assert restored == original
    finally:
        if windows:
            proc.close(force=True)
        else:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(slave)
            os.close(master)
        thread.join(timeout=2)


cli, library = (str(Path(p).resolve()) for p in sys.argv[1:])
for cpus in (1, 2):
    args = [cli, '--dll', library, '--no-net', '--timeout', '30s',
            '--cpus', str(cpus), '--distro', 'none']
    for console in (False, True):
        terminal(args + (['--console'] if console else []),
                 'poweroff -f\r' if cpus == 1 else '\x1d')
        print(f'PASS cpus={cpus} console={console} input, resize, Ctrl-C, respawn and exit', flush=True)
    for command in (['--exec', 'exit 23'], ['sh', '-c', 'exit 23']):
        result = subprocess.run(args + command, stdin=subprocess.DEVNULL, timeout=20)
        assert result.returncode == 23, (command, result.returncode)
    print(f'PASS cpus={cpus} command exit codes', flush=True)

    terminal([*args, '--stdio', 'pty', '--no-tty-daemon', '--', '/bin/sh', '-i'],
             None, direct=True)
    print(f'PASS Hybrid cpus={cpus} PID 1 terminal, resize, Ctrl-C and exit', flush=True)
    if os.environ.get('UK_P1_MUSL_ROOTFS'):
        root = os.environ['UK_P1_MUSL_ROOTFS']
        terminal([*args, '--syscall-mount', f'{root}:/:rx', '--stdio', 'pty',
                  '--no-tty-daemon', '--', '/bin/sh', '-i'], None, direct=True)
        print(f'PASS cpus={cpus} PID 1 terminal, resize, Ctrl-C and exit', flush=True)
    if not windows and os.environ.get('UK_TEST_UNDOCKER'):
        cmd = [os.environ['UK_TEST_UNDOCKER'], 'run', '--pull=never', '--net=none',
               '--cpus', str(cpus), '-it', 'alpine', 'sh', '-i']
        terminal(cmd, None, direct=True)
        terminal(cmd, None, direct=True, force=True)
        print(f'PASS undocker run -it cpus={cpus} PID 1, resize, Ctrl-C, exit and SIGKILL', flush=True)
