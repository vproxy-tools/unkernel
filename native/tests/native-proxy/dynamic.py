# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare dynamic glibc and musl with Linux. Both system loaders must be present."""
import argparse
import os
from pathlib import Path
import shutil
import tempfile

import libc

out = libc.out
libraries = ('libc-dynamic', 'libc-musl-dynamic')
apps = (*libraries, 'dynamic')
stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'

# Preserve libc.py's input, signal handshake and output capture for the
# dynamically linked version of the same application.
libc_script = libc.script.replace(' '.join(libc.libraries), ' '.join(libraries))
load = r"""
printf 'dynamic input\n' >input
status=0
"$root/dynamic" load <input >output 2>error || status=$?
printf 'load %d\n' "$status"
cat output
cat error
"""
loaded = b'load 61\nctor\necho: dynamic input\natexit\ndtor\nlibm\n'

policy = r"""
printf guest >libm.so.6
status=0
/rx/dynamic policy >output 2>error || status=$?
printf 'policy %d\n' "$status"
cat output
cat error
"""
denied = b'policy 62\nctor\ndenied\natexit\ndtor\n'

# Use an emulated execveat caller to observe errno directly. Only this
# isolated guest receives the alias of the real system interpreter.
reject = r"""
set -ex
status=0
/plain/helper try /rx/bad-interp >output 2>error || status=$?
test "$status" = 13
test ! -s output
test ! -s error
echo rejected
"""


def command(limited, direct):
    modes = [name for name in libc.cases if (name == 'limit') == limited]
    prefix = 'prlimit --nproc=1:1 --' if direct and limited else ''
    setup = f"root={'.' if direct else '/rx'}; modes='{' '.join(modes)}'; prefix='{prefix}'\n"
    return setup + libc_script + ('' if limited else load)


def reference(folder, limited):
    wanted = b''
    for lib in libraries:
        for mode, (status, output, error) in libc.cases.items():
            if (mode == 'limit') == limited:
                wanted += (f'{lib} {mode} {status}\nctor\nmain {mode}\n{output}'
                           f'atexit\ndtor\n[stderr]\n{error}').encode()
    if not limited:
        wanted += loaded
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        for app in apps:
            shutil.copy(folder / app, root / app)
        opts = {}
        if os.geteuid() == 0:
            os.chown(root, 65534, 65534)
            opts = dict(user=65534, group=65534, extra_groups=())
        result = libc.run(['sh', '-c', command(limited, True)], wanted, cwd=root, **opts)
    print('PASS', os.uname().machine, 'direct dynamic glibc and musl', 'limit' if limited else 'load')
    return result


def check(cpus, test, wanted):
    from limits import counters, idle
    idle()
    names = ('runtime_opens', 'runtime_closes', 'thread_creates', 'thread_reports',
             'thread_failures', 'cancellations')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        if test == 'reject':
            shutil.copy(out / 'helper', folder)
            shutil.copy(out / 'bad-interp', folder)
            script = reject
        else:
            for app in apps:
                shutil.copy(out / app, folder)
            script = command(test == 'limit', False)
            if test == 'load':
                script += policy
                wanted += denied
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx', '--timeout', '45s', '--no-net',
               '--exec', 'cd /tmp\n' + script + libc.cleanup]
        if test == 'reject':
            cmd += ['--syscall-mount', f'{folder}:/plain:ro']
        if test == 'limit':
            cmd = ['prlimit', '--nproc=1:1', '--', *cmd]
        libc.run(cmd, wanted + stats, out / f'dynamic-{test}-{cpus}.log')
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    if test == 'reject':
        assert not any(delta.values()), delta
    else:
        # Runtime opens include libc, the cache and dlopen dependencies.
        # There are also 18 cross-thread opens and one left open on exit.
        assert delta['runtime_opens'] == delta['runtime_closes'], delta
        assert delta['runtime_opens'] >= (1 if test == 'limit' else 19), delta
        # Six workers per libc plus three concurrent library readers.
        expected = (0, 8, 8, 0) if test == 'limit' else (15, 15, 0, 4)
        assert tuple(delta[key] for key in names[2:]) == expected, delta
    print('PASS', kernel, 'dynamic', test, delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    results = {test: reference(args.direct or out, test == 'limit') for test in ('load', 'limit')}
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count, 'reject', b'rejected\n')
            for name, result in results.items():
                check(count, name, result)
