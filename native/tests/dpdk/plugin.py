#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2027 unkernel contributors
"""Verify Linux plugin loading with the same CLI, runtime and SMP kernel."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cli', type=Path)
    parser.add_argument('runtime', type=Path)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('initrd', type=Path)
    parser.add_argument('--no-dpdk', action='store_true',
                        help='expect a missing librte dependency in an isolated environment')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lib = root / 'runtime'
        lib.mkdir()
        dll = lib / 'libunkernel.so'
        plugin = lib / 'libunkernel_dpdk.so'
        shutil.copyfile(args.runtime, dll)
        deps = subprocess.check_output(['readelf', '-d', dll], text=True)
        require('librte_' not in deps and plugin.name not in deps, deps)
        cmd = [str(args.cli.resolve()), '--dll', str(dll), '--kernel', str(args.kernel.resolve()),
               '--initrd', str(args.initrd.resolve()), '--cpus', '4', '--memory', '1024',
               '--distro', 'none', '--user', 'root', '--no-net', '--exec',
               'ls /sys/class/net; echo GUEST-OK']
        opts = ['--dpdk-workers', '2-3', '--dpdk-port', 'ring:pair0', '--dpdk-port', 'ring:pair1']

        def run(name, flags=(), error=None):
            env = dict(os.environ, LD_DEBUG='libs,files', LD_DEBUG_OUTPUT=str(root / name))
            result = subprocess.run(cmd + list(flags), cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors='replace', timeout=40)
            text = result.stdout
            trace = ''.join(p.read_text(errors='replace') for p in root.glob(name + '.*'))
            require('libunkernel.so' in trace, 'glibc loader trace unavailable')
            if error:
                require(result.returncode and error in text and 'GUEST-OK' not in text, text)
            else:
                require(not result.returncode and 'GUEST-OK' in text, text)
            if not flags:
                require(plugin.name not in trace and 'librte_' not in trace, trace[-2000:])
                require('dpdk0' not in text and 'DPDK vcpu=' not in text, text)
            elif not error:
                require(str(plugin) in trace and 'librte_eal.so' in trace, trace[-2000:])
                require(all(s in text for s in ('dpdk0', 'dpdk1', 'DPDK EAL cleanup=0',
                                                'DPDK final arena_refs=0 munmap=0')), text)
            print('PASS', name, flush=True)

        # Even a valid plugin in the working directory must not be picked up.
        shutil.copyfile(args.plugin, root / plugin.name)
        run('absent')
        run('missing-plugin', opts, plugin.name)
        shutil.copyfile(args.plugin, plugin)
        run('installed-unused')
        if args.no_dpdk:
            run('missing-dependency', opts, 'librte_')
        else:
            run('enabled', opts)
        stub = ['cc', '-shared', '-fPIC', '-x', 'c', '-', '-o', plugin]
        subprocess.run(stub, check=True, input=b'int unrelated;\n')
        run('missing-entry', opts, 'incompatible plugin')
        subprocess.run(stub, check=True, input=b"""
            struct uk_dpdk_ops { unsigned version; };
            const struct uk_dpdk_ops *uk_dpdk_plugin_init(void) {
                static const struct uk_dpdk_ops ops = { ~0U };
                return &ops;
            }
        """)
        run('invalid-unused')
        run('invalid-abi', opts, 'incompatible plugin')


if __name__ == '__main__':
    main()
