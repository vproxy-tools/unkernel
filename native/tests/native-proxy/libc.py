# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare mounted static libc probes with native Linux, or use --direct [DIR]."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'
libraries = ('libc-glibc', 'libc-musl')
cases = {
    'start': (51, '', ''),
    'stdio': (52, 'echo: guest input\neof\n', 'stderr marker\n'),
    'pthread': (53, 'joined detached cleaned\n', 'signal\n'),
    'group': (54, '', ''),
    'interrupt': (56, 'EINTR\n', 'signal\n'),
    'restart': (57, 'restarted\n', 'signal\n'),
    'limit': (55, 'EAGAIN\n', ''),
}

# Run exactly the same shell redirections on Linux and in the guest. Only
# release the blocked read after observing the targeted handler's write.
script = r"""
set -ex
export UK_LIBC='test value'
printf 'guest input\ntail' >input
mkfifo pipe
exec 3<>pipe
for lib in libc-glibc libc-musl; do
    for mode in $modes; do
        status=0
        case $mode in
            interrupt|restart)
                : >error
                "$root/$lib" "$mode" 'two words' <&3 3>&- >output 2>error &
                job=$!
                for i in 1 2 3 4 5 6 7 8 9 10; do
                    if grep -qx signal error; then break; fi
                    sleep 0.1
                done
                if ! grep -qx signal error; then
                    cat output error
                    kill -KILL "$job" || true
                    wait "$job" || true
                    exit 91
                fi
                printf X >&3
                wait "$job" || status=$?
                ;;
            *)
                $prefix "$root/$lib" "$mode" 'two words' <input 3>&- >output 2>error || status=$?
                ;;
        esac
        printf '%s %s %d\n' "$lib" "$mode" "$status"
        cat output
        echo '[stderr]'
        cat error
    done
done
exec 3>&-
"""

cleanup = r"""
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def expected(modes):
    result = ''
    for lib in libraries:
        for mode in modes:
            status, output, error = cases[mode]
            result += (f'{lib} {mode} {status}\nctor\nmain {mode}\n{output}'
                       f'atexit\ndtor\n[stderr]\n{error}')
    return result.encode()


def run(cmd, wanted, log=None, **kwargs):
    result = subprocess.run(cmd, capture_output=True, timeout=60, **kwargs)
    if log:
        log.write_bytes(result.stdout + result.stderr)
    if result.returncode or result.stdout != wanted:
        raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    return result.stdout


def direct(folder, modes, limited):
    # Linux exempts root from RLIMIT_NPROC. Run the reference with the same
    # unprivileged identity as the launcher when the harness runs as root.
    opts = {}
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        for lib in libraries:
            shutil.copy(folder / lib, root / lib)
        if os.geteuid() == 0:
            os.chown(root, 65534, 65534)
            opts = dict(user=65534, group=65534, extra_groups=())
        prefix = 'prlimit --nproc=1:1 --' if limited else ''
        setup = f"root=.; modes='{' '.join(modes)}'; prefix='{prefix}'\n"
        data = run(['sh', '-c', setup + script], expected(modes), cwd=root, **opts)
        print('PASS', os.uname().machine, 'direct glibc and musl', *modes)
        return data


def check(cpus, modes, limited, reference):
    from limits import counters, idle
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures', 'cancellations')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        for lib in libraries:
            shutil.copy(out / lib, folder)
        setup = f"cd /tmp; root=/rx; modes='{' '.join(modes)}'; prefix=\n"
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--timeout', '45s', '--no-net',
               '--exec', setup + script + cleanup]
        if limited:
            cmd = ['prlimit', '--nproc=1:1', '--', *cmd]
        log = out / f"libc-{cpus}{'-limit' if limited else ''}.log"
        run(cmd, reference + b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n', log)
    idle()
    after = counters(names)
    changes = {key: after[key] - before[key] for key in names}
    # Each libc starts three workers, a group-exit thread and two readers.
    # In the limited run all four attempts per libc must reach the Host.
    wanted = (0, 8, 8, 0) if limited else (12, 12, 0, 4)
    assert tuple(changes.values()) == wanted, changes
    print('PASS', kernel, 'glibc and musl', changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    for limited in (False, True):
        modes = [name for name in cases if (name == 'limit') == limited]
        reference = direct(args.direct or out, modes, limited)
        if not args.direct:
            for count in ([args.cpus] if args.cpus else (1, 2)):
                check(count, modes, limited, reference)
