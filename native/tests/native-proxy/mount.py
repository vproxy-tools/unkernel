# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run as the authorized runtime user with the module loaded and Go CLI built."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'

script = r"""
set -ex
mode() {
    expected=$1
    shift
    output=$("$@")
    test "$output" = "$expected"
}
fails() {
    errno=$1
    shift
    status=0
    "$@" || status=$?
    test "$status" = "$errno"
}
for d in /plain /rw /ro /r; do mode emu "$d/helper"; done
/plain/helper proc-fault
if test -f /plain/same-arch; then
    mode emu /plain/hard
    mode native /rx/helper
else
    fails 8 /plain/helper try /plain/hard
fi
for d in /rx /x /rwx; do mode native "$d/probe"; done
for d in /ro /r /rx; do if echo denied > "$d/denied"; then exit 90; fi; done
for d in /plain /rw /x /rwx; do echo ok > "$d/${d#/}.test"; done
ln -s /rx/probe /tmp/in
ln -s /plain/in /tmp/chain
ln -s /rx /tmp/tools
for f in /tmp/in /tmp/chain /tmp/tools/probe /rx/hard /rx/relative; do
    mode native "$f"
done
mode emu /rx/out
mode emu /rx/sh -c 'echo emu'
mode emu /rx/script
mode native /plain/script-native
mode native /plain/helper dir probe
mode native /plain/helper fd /tmp/chain
printf 0123456789012345678901234567890123456789012345678901 >/tmp/inherited
mode native /plain/helper inherit /tmp/chain
mkfifo /tmp/control
exec 4<>/tmp/control
/rx/probe hold <&4 4>&- >/tmp/holding &
holder=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    if test -s /tmp/holding; then break; fi
    sleep 0.1
done
test "$(cat /tmp/holding)" = ready
/plain/helper umount /held
printf x >&4
wait "$holder"
exec 4>&-
mode emu /plain/helper fd /rx/out
(
    while ! test -e /x/opened; do :; done
    mv /x/new /x/before
    echo ready > /x/replaced
) &
changer=$!
mode native /plain/helper replace /x/before
wait "$changer"
fails 40 /plain/helper nofollow /tmp/in
fails 40 /plain/helper try /rx/loop
fails 2 /plain/helper try /rx/broken
fails 13 /plain/helper try /rx/nox
fails 8 /plain/helper try /rx/wrong
fails 13 /plain/helper try /rx/rootonly
fails 26 /plain/helper try /rx/writing
mode native /rx/probe
export UK_TEST='value with spaces'
status=0
/rx/probe 'two words' '' 2>/tmp/err || status=$?
test "$status" = 42
test "$(cat /tmp/err)" = err
status=0
printf 12345678901ab | /rx/mount-io >/tmp/output 2>/tmp/error || status=$?
test "$status" = 42
test "$(cat /tmp/output)" = 12345678901
test "$(cat /tmp/error)" = marker
printf 'hello world' > /tmp/stream-in
/rx/streams < /tmp/stream-in > /tmp/stream-out
test "$(cat /tmp/stream-out)" = 'hello world+'
for i in 1 2 3 4 5 6 7 8; do /rx/probe >/tmp/o$i & done
wait
for i in 1 2 3 4 5 6 7 8; do test "$(cat /tmp/o$i)" = native; done
mount -o remount,bind,noexec /rx /rx
fails 13 /plain/helper try /rx/probe
mode native /x/probe
echo PASS-MOUNT
"""


def check(cpus):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        if os.uname().machine == 'aarch64':
            (root / 'same-arch').touch()
        for name in ('mount-io', 'helper', 'probe', 'streams'):
            shutil.copy(out / name, root / name)
        for name, rights in [('nox', 0o644), ('rootonly', 0o700), ('before', 0o755),
                             ('writing', 0o755)]:
            shutil.copy(out / 'probe', root / name)
            (root / name).chmod(rights)
        wrong = bytearray((out / 'probe').read_bytes())
        wrong[18:20] = (183 if os.uname().machine == 'x86_64' else 62).to_bytes(2, 'little')
        (root / 'wrong').write_bytes(wrong)
        (root / 'wrong').chmod(0o755)
        (root / 'new').write_bytes(b'replaced')
        (root / 'marker').write_bytes(b'held')
        (root / 'hard').hardlink_to(root / 'probe')
        for name, dest in [('relative', 'probe'), ('in', '/rx/relative'), ('out', '/plain/helper'),
                           ('sh', '/bin/sh'), ('loop', 'loop'), ('broken', 'missing')]:
            (root / name).symlink_to(dest)
        for name, body in [('script', '#!/bin/sh\necho emu\n'),
                           ('script-native', '#!/rx/probe\n')]:
            (root / name).write_text(body)
            (root / name).chmod(0o755)
        kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--timeout', '45s', '--no-net', '--exec', script]
        for mode in ('', 'rw', 'ro', 'r', 'rx', 'x', 'rwx'):
            cmd += ['--syscall-mount', f"{root}:/{mode or 'plain'}" + (':' + mode if mode else '')]
        cmd += ['--syscall-mount', f'{root}:/held:r']
        # Existing writers must block exec. Both successful exec and
        # failed permission checks must release their temporary pins.
        with (root / 'writing').open('r+b'):
            res = subprocess.run(cmd, capture_output=True, timeout=60)
        for name in ('probe', 'rootonly'):
            with (root / name).open('r+b'):
                pass
        (out / f'mount-{cpus}.log').write_bytes(res.stdout + res.stderr)
        if res.returncode or b'PASS-MOUNT' not in res.stdout:
            raise AssertionError((res.returncode, res.stdout[-400:], res.stderr[-900:]))
        assert (root / 'before').read_bytes() == b'replaced'
        assert not (root / 'denied').exists()
        for name in ('plain', 'rw', 'x', 'rwx'):
            assert (root / f'{name}.test').read_bytes() == b'ok\n'
        print('PASS', kernel, 'native mount execution')


for count in (1, 2):
    check(count)
