# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check Guest file descriptors and shared offsets, or run --direct [ELF] on Linux."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'

script = r"""
set -ex
if test "$mode" = guest; then mkdir -p "$localdir"; fi
cd "$localdir"
printf local >name
printf abcdef >source
(ulimit -n 32 && "$app" exhausted "$rw")
test ! -e "$rw/never"
exec 3<source 7>report
dd bs=1 count=1 <&3 >/dev/null 2>/dev/null
printf shell- >&7
status=0
"$app" "$mode" "$localdir" "$rw" "$ro" <&3 >&7 3<&- 7>&- 2>error || status=$?
cat error >&2
test "$status" = 63
test "$(cat error)" = errors
test "$(cat <&3)" = def
printf '%s' -done >&7
exec 3<&- 7>&-
test "$(cat report)" = shell-native-done
test "$(cat made)" = created
test "$(cat result)" = 'abXYef!'
test "$(cat "$rw/result")" = 'abXYef!'
if test "$mode" = guest; then
    test "$(cat "$ro/result")" = 'abXYef!'
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
        sleep 0.1
    done
    cat /proc/kw_native_stats
fi
echo PASS-FILES
"""


def run(cmd, log=None, **kwargs):
    result = subprocess.run(cmd, capture_output=True, timeout=60, **kwargs)
    wanted = b'PASS-FILES\n'
    if log:
        log.write_bytes(result.stdout + result.stderr)
        wanted = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n' + wanted
    if result.returncode or result.stdout != wanted:
        raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))


def prepare(root, app):
    root.chmod(0o755)
    (root / 'bin').mkdir()
    shutil.copy(app, root / 'bin/files')
    (root / 'bin/files').chmod(0o755)
    (root / 'rw').mkdir()
    (root / 'rw/name').write_bytes(b'export')
    (root / 'local').mkdir()


def verify(root):
    assert (root / 'rw/result').read_bytes() == b'abXYef!'
    assert (root / 'rw/name').read_bytes() == b'export'
    assert not (root / 'rw/denied').exists()
    assert not (root / 'rw/never').exists()


def direct(app):
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        prepare(root, app)
        # Direct Linux uses permissions to make writes fail with EACCES.
        # A read-only Guest export of the same writable directory gives EROFS.
        ro = root / 'ro'
        ro.mkdir()
        (ro / 'name').write_bytes(b'export')
        (ro / 'name').chmod(0o444)
        ro.chmod(0o555)
        opts = {}
        if os.geteuid() == 0:
            for name in ('local', 'rw'):
                os.chown(root / name, 65534, 65534)
            opts = dict(user=65534, group=65534, extra_groups=())
        setup = 'mode=direct; localdir=$1/local; app=$1/bin/files; rw=$1/rw; ro=$1/ro\n'
        try:
            run(['sh', '-c', setup + script, 'sh', folder], **opts)
        finally:
            ro.chmod(0o755)
        verify(root)
        print('PASS', os.uname().machine, 'direct Linux files')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes',
             'thread_creates', 'thread_reports', 'thread_failures')
    before = counters(names)
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        prepare(root, out / 'files')
        # The absolute path is identical on both sides. The Guest must never
        # see this directory, even when a lookup in its own directory fails.
        local = root / 'local'
        (local / 'name').write_bytes(b'host')
        (local / 'host-only').write_bytes(b'host-only')
        setup = f'mode=guest; localdir={local}; app=/rx/files; rw=/rw; ro=/ro\n'
        kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{root}/rw:/rw:rw',
               '--syscall-mount', f'{root}/rw:/ro:r',
               '--timeout', '45s', '--no-net', '--exec', setup + script]
        run(cmd, log=out / f'files-{cpus}.log')
        verify(root)
        assert {p.name: p.read_bytes() for p in local.iterdir()} == {
            'name': b'host', 'host-only': b'host-only'}
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] > 0 and delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    assert delta['thread_creates'] == delta['thread_reports'] == 2, delta
    assert not delta['thread_failures'], delta
    print('PASS', kernel, 'Guest files', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'files')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'files')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
