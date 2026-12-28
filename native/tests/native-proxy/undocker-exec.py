#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run commands inside a live instance and observe PID 1 shutdown."""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

from undocker import CLI, IMAGE, alive, run, wait_for


def execute(*args, code=0, stdin=''):
    p = subprocess.run([CLI, 'exec', *args], input=stdin, capture_output=True,
                       text=True, timeout=25)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p


def check(cpus):
    name = f'uk-test-{os.getpid()}-{cpus}'
    opts = ['--cpus', str(cpus), '--network=none', '--name', name]
    # An orphan with inherited stdio must not prolong the VM.
    run(*opts, IMAGE, 'sh', '-c', 'sleep 90 & echo done; exit 37',
        code=37, timeout=15)
    with tempfile.TemporaryDirectory() as tmp:
        out, err, env = (Path(tmp, f) for f in ('out', 'err', 'env'))
        env.write_text('# comment\nGREETING=hello world\nCHANGE=first\n')
        pid = int(run(*opts, '-d', '--stdout', out, '--stderr', err,
                      '--env-file', env, '--env', 'CHANGE=second', '-w', '/app',
                      '--mount', f'type=bind,src={tmp},dst=/shared',
                      '--mount', 'type=tmpfs,target=/volatile',
                      '--entrypoint', '/bin/sh', IMAGE, '-ec',
                      'echo "$$:$GREETING:$CHANGE" > /shared/starting; mv /shared/starting /shared/ready; '
                      'grep -q " /volatile kwfilefs rw,nosuid,nodev" /proc/mounts; '
                      'test "$(stat -f -c %t /volatile)" = 1021994; '
                      'echo private >/volatile/token; '
                      'while [ ! -f /volatile/stop ]; do sleep 0.1; done; sleep 0.5; echo done').stdout)
        try:
            wait_for(lambda: Path(tmp, 'ready').exists() or not alive(pid))
            assert alive(pid), err.read_text()
            assert Path(tmp, 'ready').read_text() == '1:hello world:second\n'
            run(*opts, IMAGE, 'true', code=125)
            p = execute('-i', '--env', 'CHANGE=third', name, 'sh', '-ec',
                        'read msg; echo "$GREETING:$CHANGE:$PWD:$msg"; '
                        'cat /volatile/token >&2; exit 42', code=42, stdin='input\n')
            assert (p.stdout, p.stderr) == ('hello world:third:/app:input\n', 'private\n'), p
            p = execute('-u', '20000:30000', '-w', '/tmp', str(pid), 'sh', '-ec',
                        'id -u; id -g; echo "$PWD:$CHANGE"')
            assert p.stdout == '20000\n30000\n/tmp:second\n', p
            # The runtime owns all backing files, but sticky-directory rules
            # use guest IDs, including the target of a rename.
            execute(name, 'sh', '-ec', 'echo owner >/tmp/protected; chmod 666 /tmp/protected')
            execute('-u', '20000:30000', name, 'sh', '-ec',
                    'touch /tmp/mine; test "$(stat -c %u:%g /tmp/mine)" = 20000:30000; '
                    'if rm /tmp/protected || mv /tmp/protected /tmp/other || '
                    'mv -f /tmp/mine /tmp/protected; then exit 1; fi; '
                    'mv /tmp/mine /tmp/moved; rm /tmp/moved; '
                    'test "$(cat /tmp/protected)" = owner')
            p = execute('-it', name, 'sh', '-ec', 'test -t 0; echo pty')
            assert 'pty' in p.stdout, p
            p = execute(name, 'sh', '-ec', 'echo written >/shared/result; cat /shared/ready')
            assert p.stdout == '1:hello world:second\n'
            assert Path(tmp, 'result').read_text() == 'written\n'
            child = subprocess.Popen([CLI, 'exec', name, 'sh', '-c',
                                      'touch /shared/session; exec sleep 90'],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                wait_for(lambda: Path(tmp, 'session').exists())
                execute(str(pid), 'touch', '/volatile/stop')
                wait_for(lambda: not alive(pid))
                child.communicate(timeout=5)
                assert child.returncode != 0, "lost session reported success"
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            assert out.read_text() == 'done\n', (out.read_text(), err.read_text())
            execute(name, 'true', code=125)
            run(*opts, '--mount', f'src={tmp},dst=/tmp', '--tmpfs', '/extra',
                '--mount', f'src={tmp},dst=/run',
                '--mount', 'type=tmpfs,dst=/empty,readonly', IMAGE, 'sh', '-ec',
                'test -f /tmp/result; echo override >/tmp/override; '
                'test "$(stat -f -c %t /extra)" = 1021994; test ! -e /extra/token; '
                'touch /extra/write; if touch /empty/write; then exit 1; fi')
            assert not Path(tmp, 'lock').exists()
            run(*opts, '--mount', f'src={tmp},dst=/tmp/nested', IMAGE, 'sh', '-ec',
                'grep -q " /tmp kwfilefs " /proc/mounts; cat /tmp/nested/override; '
                'echo nested >/tmp/nested/test')
            assert Path(tmp, 'test').read_text() == 'nested\n'
            assert Path(tmp, 'override').read_text() == 'override\n'
            run(*opts, '--mount', f'src={tmp},destination=/share,readonly',
                IMAGE, 'sh', '-ec', 'test -f /share/result; ! touch /share/new')
        finally:
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: not alive(pid))
    cache = Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache'))
    volume = cache / 'unkernel/oci/volumes' / name
    assert not volume.exists()
    try:
        mounted = ['--mount', f'type=volume,src={name},target=/var/lib/test']
        run(*opts, *mounted, IMAGE, 'sh', '-ec',
            'echo stored >/var/lib/test/data; chown 20000:30000 /var/lib/test/data')
        p = run(*opts, *mounted, IMAGE, 'sh', '-ec',
                'cat /var/lib/test/data; stat -c %u:%g /var/lib/test/data')
        assert p.stdout == 'stored\n20000:30000\n', p
    finally:
        if volume.exists():
            shutil.rmtree(volume)
    print(f'PASS undocker exec {cpus=} pipes, PTY, IDs, mounts, PID 1 shutdown')


if __name__ == '__main__':
    for n in (1, 2):
        check(n)
