# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check socketpair, pipes and descriptor passing across Linux and both Guest networks."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
ip link set lo up
mkdir /tmp/rights
cd /tmp/rights
/rx/rights guest %s
test "$(cat data)" = abcdef
(ulimit -n 16 && /rx/rights guest limit)
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


@contextmanager
def peer():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        yield str(listener.getsockname()[1])
        listener.settimeout(3)
        with listener.accept()[0] as conn:
            conn.settimeout(3)
            with conn.makefile('rb') as stream:
                assert stream.read(64) == b'passed'
        listener.setblocking(False)
        try:
            extra, addr = listener.accept()
        except BlockingIOError:
            return
        extra.close()
        raise AssertionError(('unexpected Host connection', addr))


def direct(app):
    with tempfile.TemporaryDirectory() as folder:
        result = subprocess.run([app.resolve(), 'direct', '0'], cwd=folder,
                                capture_output=True, timeout=15)
        if result.returncode or result.stdout != b'PASS-RIGHTS\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        assert (Path(folder) / 'data').read_bytes() == b'abcdef'
        result = subprocess.run([app.resolve(), 'direct', 'limit'], cwd=folder,
                                capture_output=True, timeout=15)
        if result.returncode or result.stdout != b'PASS-RIGHTS-LIMIT\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
    print('PASS', os.uname().machine, 'direct Linux socketpair and pipes')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'rights', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--syscall-netns=worknet',
               '--timeout', '45s', '--no-net', '--exec', script % '0']
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'rights-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-RIGHTS', b'PASS-RIGHTS-LIMIT', b'tasks 0', b'slots 0', b'buffers 0',
                b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] == delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 1, delta
    print('PASS', kernel, 'socketpair, pipes and SCM_RIGHTS rejection', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'rights')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'rights')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
