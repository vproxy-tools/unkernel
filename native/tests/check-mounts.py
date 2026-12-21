# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run from the repository root with the Go CLI and runtime library paths."""
import base64
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(script, *options, distro='alpine', user='root', reject=False):
    command = [sys.argv[1], '--dll', sys.argv[2], '--cpus', str(cpus),
               '--timeout', '40s', '--user', user, '--distro', distro, '--no-net']
    encoded = base64.b64encode(('set -ex\n' + script + '\necho TEST-PASS\n').encode()).decode()
    command += ['--exec', f'echo {encoded} | base64 -d | sh', *options]
    result = subprocess.run(command, capture_output=True, timeout=60)
    if reject:
        assert result.returncode and b'TEST-PASS' not in result.stdout, (options, result)
    elif result.returncode or b'TEST-PASS' not in result.stdout:
        raise AssertionError((options, result.returncode, result.stdout, result.stderr))
    return result.stdout


def identities(root):
    for name in ('one', 'two'):
        (root / name).touch()
    seen = {}
    for order in ('one two', 'two one'):
        output = run(f"cd /work && stat -c 'inode %n %i' {order}",
                     f'--syscall-mount={root}:/work:ro', distro='none')
        ids = {name.decode(): int(ino) for tag, name, ino in
               (line.split() for line in output.splitlines() if line.startswith(b'inode '))}
        assert set(ids) == {'one', 'two'} and ids['one'] != ids['two'], output
        assert not seen or seen == ids, (seen, ids)
        seen = ids
        for name, ino in ids.items():
            native = (root / name).stat().st_ino
            if sys.platform != 'win32' or 0 < native < 1 << 63:
                assert ino == native, (name, native, ino)
            else:
                assert 1 << 63 <= ino < 1 << 64, (name, native, ino)


def network():
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, ThreadPoolExecutor(1) as pool:
        tcp.bind(('127.0.0.1', 0))
        udp.bind(('127.0.0.1', 0))
        tcp.listen()
        tcp.settimeout(3)
        udp.settimeout(12)

        def reply():
            data, peer = udp.recvfrom(32)
            assert data == b'udp\n'
            udp.sendto(b'ack\n', peer)

        response = pool.submit(reply)
        send = f'bash -c "echo host > /dev/tcp/127.0.0.1/{tcp.getsockname()[1]}"'
        datagram = (f"bash -c 'exec 4<>/dev/udp/127.0.0.1/{udp.getsockname()[1]} && "
                    "echo udp >&4 && test \"$(timeout 6 dd bs=32 count=1 <&4)\" = ack'")
        run(f"""
            test "$(id -u)" = 1000
            grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
            test "$(ls /run/netns)" = hostnet
            enter() {{ nsenter --net=/run/netns/hostnet "$@"; }}
            if {send}; then exit 11; fi
            enter {send}
            enter {datagram}
            if enter ip link add denied type dummy; then exit 12; fi
            if enter mount -t tmpfs tmpfs /tmp; then exit 13; fi
            if enter unshare -n true; then exit 14; fi
            if enter ip link show host_syscall0; then exit 15; fi
            if {send}; then exit 16; fi
        """, '--syscall-netns=hostnet', distro='debian', user='1000')
        with tcp.accept()[0] as conn:
            assert conn.makefile('rb').readline() == b'host\n'
        response.result()
        run(f"""
            test "$(ls /run/netns)" = worknet
            if kwbox syscall-netns worknet; then exit 20; fi
            ip netns add plain
            ip -n plain link set lo up
            plain() {{ nsenter --net=/run/netns/plain "$@"; }}
            ip link add host_syscall0 type dummy
            if {send}; then exit 21; fi
            ip link set host_syscall0 netns plain
            ip -n plain link set host_syscall0 name temporary
            ip -n plain link set temporary name host_syscall0
            if plain {send}; then exit 22; fi
            if ip -n plain link add host_syscall0 type dummy; then exit 23; fi
            ip -n plain link del host_syscall0
            if plain {send}; then exit 24; fi
            ip link add host_syscall0 netns plain type dummy
            ip -n plain link set host_syscall0 name renamed
            ip -n plain link set renamed netns 1
            plain {send}
            if {send}; then exit 25; fi
            ip netns del plain
            ip netns add plain
            ip -n plain link set lo up
            if plain {send}; then exit 26; fi
        """, '--syscall-netns=worknet', distro='debian')
        with tcp.accept()[0] as conn:
            assert conn.makefile('rb').readline() == b'host\n'


def create_links(root):
    direct = f'--syscall-mount={root}:/work'
    readonly = f'--syscall-mount={root}:/refs:ro'
    (root / 'lib').mkdir()
    (root / 'lib/file').write_bytes(b'linked')
    (root / 'loop').symlink_to('loop')
    (root / 'broken').symlink_to('absent')
    run("""
        mkdir /work/bin
        cd /work
        ln -s lib/file relative
        ln -s ../lib/file bin/up
        ln -s lib directory
        ln -s directory/file chain
        ln -s /etc/os-release absolute
        ln -s /etc guestdir
        ln -s /refs/lib/file cross
        ln -s ../relative directory/inside
        test "$(readlink relative)" = lib/file
        test "$(readlink bin/up)" = ../lib/file
        test "$(readlink absolute)" = /etc/os-release
        test "$(cat chain)" = linked
        test "$(cat directory/inside)" = linked
        test "$(cat cross)" = linked
        cmp absolute guestdir/os-release
        if ln -s /work/lib/file /refs/denied; then exit 32; fi
        test ! -L /refs/denied
    """, direct, readonly, distro='debian')
    if os.name == 'nt':
        run("""
            if ln -s missing /work/dangling; then exit 33; fi
            if ln -s loop /work/loop-link; then exit 34; fi
            if ln -s broken /work/broken-link; then exit 35; fi
            test ! -L /work/dangling
            test ! -L /work/loop-link
            test ! -L /work/broken-link
        """, direct)
    else:
        run("""
            ln -s missing /work/dangling
            test -L /work/dangling
            test ! -e /work/dangling
            ln -s loop /work/loop-link
            test -L /work/loop-link
            test "$(readlink /work/dangling)" = missing
        """, direct)
    for name in ('relative', 'chain', 'bin/up', 'directory/inside'):
        assert (root / name).read_bytes() == b'linked'
    assert (root / 'directory').is_dir()
    assert os.readlink(root / 'absolute') == '/etc/os-release'
    if os.name == 'nt':
        assert os.readlink(root / 'relative') == r'lib\file'
        for distro in sys.argv[3:]:
            subprocess.run(['wsl.exe', '-d', distro, '--', 'sh', '-ec', """
                test "$(readlink relative)" = lib/file
                test "$(readlink bin/up)" = ../lib/file
                test "$(readlink absolute)" = /etc/os-release
                test "$(cat chain)" = linked
                test "$(cat bin/up)" = linked
                test "$(cat directory/inside)" = linked
                cmp absolute /etc/os-release
                cmp guestdir/os-release /etc/os-release
            """], cwd=root, check=True, timeout=60)
            print(f'PASS guest-created NTFS links in {distro}')


def links(root):
    (root / 'bin').mkdir(exist_ok=True)
    (root / 'lib').mkdir(exist_ok=True)
    (root / 'start').symlink_to('alias/show')
    (root / 'alias').symlink_to('bin', target_is_directory=True)
    (root / 'lib/libc.so.6').symlink_to('libc-real')
    (root / 'cycle').symlink_to('cycle')
    (root / 'bin/back').symlink_to('../lib', target_is_directory=True)
    (root / 'guest').symlink_to('/etc/os-release')
    (root / 'missing').symlink_to('absent')
    direct = f'--syscall-mount={root}:/work'
    run("""
        cp /usr/bin/readlink /work/bin/show
        chmod 755 /work/bin/show
        cp /lib/aarch64-linux-gnu/libc.so.6 /work/lib/libc-real
        test "$(readlink /work/start)" = alias/show
        cmp /work/guest /etc/os-release
        test ! -e /work/missing
        test ! -e /work/cycle
        test -f /work/alias/back/libc.so.6
        test "$(readlink /work/alias/back)" = ../lib
        echo ok >/work/missing
        test "$(cat /work/absent)" = ok
        rm /work/missing
        test -f /work/absent
        cd /work/alias
        test "$(pwd -P)" = /work/bin
        test "$(./show /proc/self/exe)" = /work/bin/show
        chmod 644 show
        if /work/start /proc/self/exe; then exit 30; fi
        chmod 755 show
        mount -o remount,noexec /work
        if /work/start /proc/self/exe; then exit 31; fi
    """, direct, distro='debian')
    run("""
        export LD_LIBRARY_PATH='$ORIGIN/../lib'
        LD_TRACE_LOADED_OBJECTS=1 /work/start | grep -F 'libc.so.6 => /work/bin/../lib/libc.so.6'
        test "$(/work/start /proc/self/exe)" = /work/bin/show
    """, direct + ':ro', distro='debian', user='1000')


def mounts(root):
    direct = f'--syscall-mount={root}:/work'
    readonly = f'--syscall-mount={root}:/refs:ro'
    p9 = f'--mount={root}:/share'
    (root / 'input').write_bytes(b'host')
    run("""
        test ! -e /run/netns/hostnet
        if nsenter --net=/proc/self/ns/net true; then exit 1; fi
        test "$(cat /work/input)" = host
    """, direct, user='1000', distro='debian')
    run("""
        grep -q ' /work kwfilefs rw' /proc/mounts
        grep -q ' /refs kwfilefs ro' /proc/mounts
        grep -q ' /share 9p ' /proc/mounts
        nsenter --net=/run/netns/hostnet ip link show lo
        if kwbox syscall-mount 99 /bad; then exit 2; fi
        if echo bad >/refs/input; then exit 3; fi
        if mkdir /refs/bad; then exit 4; fi
        test "$(cat /work/input)" = host
        mkdir /work-other
        echo guest >/work-other/input
        mkdir -p /work/x/a
        ln -s /work/x /tmp/to-work
        echo new >/tmp/to-work/a/q
        cp /work/x/a/q /work/clone
        mv /work/clone /work/output
        ls /work
        test "$(cat /refs/output)" = new
        test "$(cat /share/output)" = new
        echo changed >/share/input
        test "$(cat /work/input)" = changed
        cd /work/x/a
        test "$(pwd -P)" = /work/x/a
        cd ../..
        test "$(pwd -P)" = /work
        cd ..
        test "$(pwd -P)" = /
        test ! -e /work/missing/..
        test "$(cat /work/x/../../work-other/input)" = guest
        exec 4</work/x/a/q
        if umount /work; then exit 5; fi
        umount -l /work
        test ! -e /work/x/a/q
        test "$(cat <&4)" = new
        exec 4<&-
        kwbox syscall-mount 1 /work
        rm -rf /work/x
        umount /work
    """, direct, readonly, p9, '--syscall-netns=hostnet')
    assert (root / 'input').read_bytes() == b'changed\n'
    assert (root / 'output').read_bytes() == b'new\n'
    assert not (root / 'x').exists()
    for args in [('--syscall-netns',), ('--syscall-netns=',), ('--syscall-netns=..',),
                 ('--syscall-netns=a/b',), (direct, direct), (direct, f'--mount={root}:/work'),
                 (direct, f'--syscall-mount={root}:/work/nested'),
                 (direct, f'--syscall-mount={root}/input:/bad')]:
        run('true', *args, reject=True)


for cpus in (1, 2):
    run('test ! -e /run/netns/hostnet', distro='none')
    run('test -r /run/netns/hostnet && nsenter --net=/run/netns/hostnet ip link show lo',
        '--syscall-netns=hostnet', distro='none')
    with TemporaryDirectory() as tmp:
        identities(Path(tmp).resolve())
    network()
    with TemporaryDirectory() as tmp:
        mounts(Path(tmp).resolve())
    with TemporaryDirectory() as tmp:
        links(Path(tmp).resolve())
    with TemporaryDirectory() as tmp:
        create_links(Path(tmp).resolve())
    print(f'PASS Go CLI cpus={cpus} netns, kwfilefs, symlinks, ELF, 9P and startup errors')
