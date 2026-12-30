# kernel/

Linux 7.3 built as one wasm module (`arch/wasm`, grown from Joel Severin's
linux-wasm port), with the kwemu aarch64 CPU (`src/`, contract in
`include/kw_emu.h`) linked in to run unmodified aarch64 user space, and the
bundle that carries it with the base initramfs (the guest side is in the
top-level `guest/`, its README.md). The overview is the top-level README.md; the
reference for changing anything here is in `.agents/` (start at
[.agents/kernel.md](../.agents/kernel.md)).

| Path | What |
| --- | --- |
| `build.sh` | every kernel-side build step (below) |
| `patches/llvm/` | the wasm-ld patches (.agents/toolchain.md) |
| `tools/` | `bundle.mjs` (the bundle), `kwdiff.mjs` (the UP-to-SMP patch), `kwsparse.mjs`, `fake-llvm/` (Kbuild's toolchain wrapper), `env.sh` (host tools and the build helpers) |

## Linux source

Wasm and Native builds share a Git clone of
[unkernel-linux](https://github.com/vproxy-tools/unkernel-linux/tree/linux-7.3.4)
outside the project. The first build clones `LINUX_BRANCH` and checks out the
exact `LINUX_COMMIT` from `build.sh`. The default path is
`~/.cache/unkernel/src/unkernel-linux`. Set `XDG_CACHE_HOME` to change the
cache root or `LINUX_REPO` to use a mirror. A matching checkout works offline.
When the pin changes, the build fetches any missing commits. It only switches
the cached checkout if it is clean and has a detached HEAD.

```sh
kernel/build.sh source                 # prepare just the source and print its path
git -C "$(kernel/build.sh source)" rev-parse HEAD
KSRC="$HOME/unkernel-linux" KW_BUILD="$HOME/unkernel-out" kernel/build.sh kernel
```

For development, we recommend cloning the upstream `linux-7.3.4` branch
to `~/unkernel-linux` or reusing an existing checkout. You can edit it
directly and point `KSRC` at it. The build uses local edits and leaves
the branch and files alone. Keep both copies of `kw_emu.h` in sync.

Both repositories support local development, commits and history cleanup
without pushing. To test a local `LINUX_COMMIT`, point `LINUX_REPO` at a
checkout containing that revision on the configured branch. When publishing,
verify a fresh build can fetch the pin without either override.

## Build

`./setup.sh` (repository root) checks the prerequisites and runs `zig
build` and `kernel/build.sh all`. Steps, each on its own:

| Step | Output |
| --- | --- |
| `toolchain` | `wasm-ld` from LLVM 22.1.8 with `patches/llvm/` (clang 22 comes from the system; .agents/toolchain.md) |
| `source` | the external Linux checkout used by all kernel builds |
| `binaryen` | Binaryen 133 in `vendor/toolchain/binaryen` (`lower` fetches it if needed) |
| `kernel` | the UP kernel `vendor/build/kernel/vmlinux` (wasm64) with kwemu from `zig-out/lib/libkwemu.a`, then `lower` and the bundle; the quick loop |
| `native` | the Native UP x86_64 or AArch64 PIE kernel `native/build/vmlinux.elf` or `vmlinux-hybrid.elf` on x86-64 with `KW_NATIVE_HYBRID=1`. Emulation builds include `native/build/base.cpio`; see [native/README.md](../native/README.md) |
| `native-smp` | the Native SMP x86_64 or AArch64 PIE kernel `native/build/vmlinux-smp.elf` or `vmlinux-hybrid-smp.elf` on x86-64 with `KW_NATIVE_HYBRID=1`; see [native/README.md](../native/README.md) |
| `smp` | the SMP kernel in `vendor/build/kernel-smp`, then the bundle with its patch |
| `lower` | `vmlinux32.wasm`, the 32-bit-memory build every host runs |
| `datadisk` | `vendor/build/disk/kwdata.kwsparse.gz`, the data disk template |
| `base` | the base initramfs `vendor/build/initramfs/base.cpio` and `base-test.cpio` (`guest/build.sh base`) and the bundle `vendor/build/bundle/unkernel.wasm` (kernel, base initramfs, command line, template, SMP patch), also copied to `web/kernel/`; `KW_BASE_OUT=dir` writes all three to dir and copies nothing |
| `distro [NAME...]` | the distro images `vendor/build/distro/NAME.{erofs,ext4}`, their ids `NAME.id` and the index `distros.json` (`guest/build.sh distro`) |
| `all` | all of the above |
| `stats` | `vendor/build/bundle/unkernel-stats.wasm`, kwemu with exit counters (`--stats`; not in `all`) |

`kernel`, `smp`, `lower` and `datadisk` refresh the bundle when
`base.cpio` exists, and `distros.json` (its ABI and base id) when there are
images. `KSRC`, `KOUT`, `KOUT_SMP` and `KW_BUILD` build another tree or into
another output root; the header of `build.sh` lists every variable.
Downloads are pinned (`build.sh`, `tools/env.sh`, `guest/**/pins.sh`).

## Run

```sh
node js/cli.ts                                                    # Alpine on the bundle; Ctrl-] quits; --help lists options
node js/cli.ts --native                                           # Alpine on the Native backend (native/README.md)
node js/cli.ts --distro debian                                    # Debian; --distro none: the base shell
node js/cli.ts --append "console=hvc0 rdinit=/usr/bin/kwtest"     # kernel tests as /init (no distro)
node js/cli.ts --cpus 2 --append "console=hvc0 rdinit=/usr/bin/kwtest"   # the same on the SMP kernel
node js/cli.ts --kernel vendor/build/kernel/vmlinux --append "console=hvc0 rdinit=/usr/bin/kwtest"   # the wasm64 build (with base.cpio)
node js/cli.ts --data /tmp/kwdata.img                             # with the data disk at /data (changes persist)
```

Which tests to run for a change: .agents/testing.md.
