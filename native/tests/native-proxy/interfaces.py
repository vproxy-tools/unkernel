# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Use --clients DIR with native alpine/{busybox,getent} and debian/getent."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out


interfaces = """
set -ex
/rx/interfaces
"""

dns = r"""
test ! -e /etc/resolv.conf
echo 'no resolver configured'
config() {
    printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$dns_ip" > /etc/resolv.conf
}
client() {
    nsenter --net=/run/netns/worknet /plain/helper unpriv "$@"
}
config
client /rx/alpine/getent ahostsv4 alpine.test
client /rx/debian/getent ahostsv4 debian.test
echo 'options use-vc' >> /etc/resolv.conf
client /rx/debian/getent ahostsv4 debian.test
config
client /rx/alpine/busybox wget -q -O - "http://app.test:$http_port/ok"
echo
"""


def run(cpus, root, script):
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
           '--syscall-mount', f'{root}:/rx:rx', '--syscall-mount', f'{root}:/plain:r',
           '--syscall-netns=worknet', '--timeout', '45s', '--no-net', '--exec', script]
    result = subprocess.run(cmd, capture_output=True, timeout=60)
    (out / f'interfaces-{cpus}.log').write_bytes(result.stdout + result.stderr)
    if result.returncode or not result.stdout.startswith(b'PASS-INTERFACES\n'):
        raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    return result.stdout


def check(cpus, clients):
    idle()
    before = counters(('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes'))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        root.chmod(0o755)
        for name in ('interfaces', 'helper'):
            shutil.copy(out / name, root)
        if clients is None:
            run(cpus, root, interfaces)
        else:
            for name in ('alpine/getent', 'debian/getent', 'alpine/busybox'):
                path = root / name
                path.parent.mkdir(mode=0o755, exist_ok=True)
                shutil.copy(clients / name, path)
                path.chmod(0o755)
            with subprocess.Popen([out / 'dns-peer'], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True) as peer:
                try:
                    ip, port = peer.stdout.readline().split()
                    script = interfaces + f'dns_ip={ip}\nhttp_port={port}\n' + dns
                    data = run(cpus, root, script)
                    assert b'no resolver configured\n' in data and data.endswith(b'kw-ok-42\n'), data
                    assert sum(s.split()[:1] == [b'127.0.0.1'] for s in data.splitlines()) >= 3, data
                    log = peer.communicate('q', timeout=5)[0]
                    (out / f'dns-peer-{cpus}.log').write_text(log)
                    assert peer.returncode == 0, log
                    print(log.strip())
                finally:
                    if peer.poll() is None:
                        peer.kill()
    idle()
    after = counters(before)
    delta = {key: after[key] - before[key] for key in before}
    assert delta['guest_installs'] > 0
    assert delta['runtime_opens'] == delta['runtime_closes'] >= (5 if clients else 1), delta
    print('PASS', cpus, 'vCPUs, Guest interfaces and network namespaces', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clients', type=Path)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    for count in ([args.cpus] if args.cpus else (1, 2)):
        check(count, args.clients)
