# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Additional shared libraries are read-only and private to native execution."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from limits import idle, out

probe = r"""
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern int answer(void);
int main(int argc, char **argv)
{
    if (argc == 1) {
        execl("/rx/probe", "probe", "again", NULL);
        return 1;
    }
    void *lib = dlopen("libextra.so", RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    int (*extra)(void) = dlsym(lib, "extra");
    if (!extra || open("/tmp/vendor/libanswer.so.1", O_WRONLY) >= 0 ||
        open("/tmp/vendor/liboutside.so", O_RDONLY) >= 0 ||
        open("/tmp/vendor/libtext.so", O_RDONLY) >= 0)
        return 3;
    printf("%d %d %s\n", answer(), extra(), getenv("LD_LIBRARY_PATH"));
    return 0;
}
"""


lookup = r"""
#include <fcntl.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        putchar(open(argv[i], O_RDONLY) >= 0 ? '1' : '0');
    putchar('\n');
    return 0;
}
"""


def build(path, code, *args):
    subprocess.run(['cc', '-O2', '-Wall', '-Werror', '-x', 'c', '-', *args, '-o', path],
                   input=code, text=True, check=True)


def check(cpus, root):
    kernel = 'vmlinux.elf' if cpus == 1 else 'vmlinux-smp.elf'
    cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
           '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
           '--cpus', str(cpus), '--distro', 'none', '--no-net', '--user', 'root',
           '--syscall-mount', f'{root}/app:/rx:rx']
    # Probe exact loader paths, including two names for the same host libc.
    arch = platform.machine()
    libc = f'/lib/{arch}-linux-gnu/libc.so.6'
    command = f'/rx/lookup {libc} /usr{libc} /etc/ld.so.cache /custom/libc.so.6'
    mapped = f'{root}/libc:/custom'
    for rules, expected in [
            ([], '1110'),
            (['-/etc/ld.so.cache'], '1100'),
            (['-/lib', mapped], '0111'),
            ([mapped, '-/custom'], '1110'),
            ([mapped, '-', mapped], '0001'),
            (['-', mapped, '-/custom', mapped], '0001')]:
        result = subprocess.run([*cmd, *(f'--native-lib={rule}' for rule in rules),
                                 '--exec', command], capture_output=True, text=True, timeout=35)
        assert result.returncode == 0 and result.stdout == expected + '\n', (rules, result)
        idle()
    result = subprocess.run([*cmd, '--native-lib', mapped, '--native-lib', '-',
                             '--exec', '/rx/lookup'], capture_output=True, text=True, timeout=35)
    assert result.returncode != 0 and 'libc.so.6' in result.stderr, result
    idle()

    vendor, extra = f'{root}/lib:/tmp/vendor', str(root / 'extra')
    for first, second, value, path in [
            (vendor, extra, 42, f'/tmp/vendor:{extra}'),
            (extra, vendor, 17, f'{extra}:/tmp/vendor')]:
        # The emulator sees the guest's colliding file. Native startup and
        # dlopen see the mapped libraries even after native-to-native exec.
        script = """
            set -e
            mkdir /tmp/vendor
            echo GUEST >/tmp/vendor/libanswer.so.1
            export LD_LIBRARY_PATH=/existing
            /rx/probe
            cat /tmp/vendor/libanswer.so.1
            echo "$LD_LIBRARY_PATH"
        """
        result = subprocess.run([*cmd, '--native-lib', first, '--native-lib', second,
                                 '--exec', script], capture_output=True, text=True, timeout=35)
        assert result.returncode == 0, result
        assert result.stdout == f'{value} 9 {path}:/existing\nGUEST\n/existing\n', result
        idle()
    result = subprocess.run([*cmd, '--native-lib', vendor, '--native-lib', root / 'missing',
                             '--exec', 'true'], capture_output=True, text=True, timeout=25)
    assert result.returncode != 0 and 'native-lib' in result.stderr, result
    idle()
    print(f'PASS native-lib cpus={cpus} search order, removal, reset, dlopen, exec, isolation and rollback')


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    app, lib, extra = (root / name for name in ('app', 'lib', 'extra'))
    for d in (app, lib, extra):
        d.mkdir()
    (root / 'libc').mkdir()
    shutil.copyfile(f'/lib/{platform.machine()}-linux-gnu/libc.so.6', root / 'libc/libc.so.6')
    build(app / 'lookup', lookup)
    for d, value in [(lib, 42), (extra, 17)]:
        build(d / 'libanswer.so.1.0', f'int answer(void){{return {value};}}',
              '-shared', '-fPIC', '-Wl,-soname,libanswer.so.1')
        (d / 'libanswer.so.1').symlink_to('libanswer.so.1.0')
    build(extra / 'libextra.so', 'int extra(void){return 9;}', '-shared', '-fPIC')
    build(app / 'probe', probe, f'-L{lib}', '-l:libanswer.so.1', '-ldl')
    (lib / 'text').write_text('private')
    (lib / 'libtext.so').symlink_to('text')
    (lib / 'liboutside.so').symlink_to('../extra/libextra.so')
    for cpus in (1, 2):
        check(cpus, root)
