# native/

Native UP/SMP backend for unkernel on Windows x86_64 and Linux x86_64: runs the
same Linux 7.3 kernel (`arch/wasm` built with `CONFIG_KW_NATIVE=y` as a
standalone x86_64 PIE) and `kwemu` aarch64 user-space CPU directly as native
host code inside `libunkernel.dll` / `libunkernel.so`, driven from Node.js 24
through a pure C Node-API addon (`hosts/node/`) or from Go (`hosts/go/`) while
reusing the existing `js/core/` device stack (block, NetStack, WebTransport,
vsock, 9P, shm, display, sound, camera, serial, Bluetooth, USB).

Design, memory model and milestone verification status are in
[NATIVE_PLAN.md](../NATIVE_PLAN.md).

| Path | What |
| --- | --- |
| `native/build.mjs` | cross-platform build and test entry point (below) |
| `native/CMakeLists.txt` | builds `libunkernel.dll` / `libunkernel.so` (`memory/`, `runtime/`, `arch/win64_x86_64.asm`, `arch/linux_x86_64.S`, zero WASM/V8/Node/libuv deps) and C smoke tests (`uk_m0_test`, `uk_m1_test`) |
| `native/tools/gen_device_abi.mjs` | generates the 64 device import wrappers (`include/uk_device_ids.h`, `native/generated/native_devices.c`, `js/core/native-devices.ts`, `hosts/go/internal/abi/device_abi_gen.go`) |
| `include/` | C ABI headers (`unkernel.h`, `uk_device_req.h`, `uk_device_ids.h`, `uk_runtime_abi.h`) |
| `hosts/node/` | pure C Node-API v8 + `libuv` addon (`unkernel_node.node`) |
| `hosts/go/` | Go Native Host SDK and standalone CLI (`unkernel.exe` / `unkernel`); see [hosts/go/README.md](../hosts/go/README.md) |
| `js/node/native.ts` | Node.js `NativeRuntime` adapter wired into `createKernel({ native: true })` and `js/cli.ts --native` |
| `kernel/build.sh` (`native`, `native-smp`) | builds `native/build/vmlinux.elf`, `native/build/vmlinux-smp.elf`, and `native/build/base.cpio` on Linux / WSL2 |

## Prerequisites

Host binaries (`libunkernel.dll` / `libunkernel.so`, `unkernel_node.node`, and
`unkernel.exe` / `unkernel`) can be built natively on **Windows** or **Linux**;
the Linux kernel (`vmlinux.elf` / `vmlinux-smp.elf`) and initramfs (`base.cpio`)
are built on **Linux / WSL2**.

- **Windows (for `dll`, `node`, and `go`)**:
  - Visual Studio 2022 (MSVC `cl` + `ml64` + CMake >= 3.24)
  - Node.js >= 24 (`node-gyp` header/import-lib cache in `%LOCALAPPDATA%\node-gyp\Cache\<version>\`; if absent, run `npx node-gyp install` or set `NODE_INCLUDE_DIR` / `NODE_LIB`)
  - Go (`GOTOOLCHAIN=auto`, builds with `CGO_ENABLED=0`, no `gcc`/MinGW required; needed only for `go` / `test-go`)
- **Linux or WSL2 (for `dll`, `node`, `go`, and `kernel`)**:
  - For host binaries (`dll`, `node`, `go`): GCC/Clang, CMake >= 3.24, Node.js >= 24 (headers from `<node-prefix>/include/node` or `~/.cache/node-gyp/<version>/include/node`), and Go (`GOTOOLCHAIN=auto`).
  - For `kernel` / `kernel-smp`: Zig 0.16, Clang >= 21, LLD, `llvm-nm`/`llvm-ar`/`llvm-objcopy`, `make`, `gcc`, `flex`, `bison`, `bc`, `perl`, `e2fsprogs` (`mke2fs`). On Windows, install a **WSL2** distro (auto-detected; override with `WSL_DISTRO`).
  - Keep the Linux kernel source tree and Kbuild output on WSL2's native `ext4` filesystem (not `/mnt/c` or `/mnt/d`): `kernel/build.sh native` automatically uses `~/.cache/unkernel` when invoked from `/mnt/*`, or honors `KSRC=` and `KW_BUILD=`.

Check prerequisites on Windows or Linux:

```sh
node native/build.mjs check
```

## Build

Run all steps (incremental) or each step on its own:

| Step | Command | Where it runs | Output |
| --- | --- | --- | --- |
| `check` | `node native/build.mjs check` | Windows / Linux | verifies Node, CMake, N-API cache, and WSL2/Linux kernel toolchain |
| `dll` | `pnpm build:native:dll` (`node native/build.mjs dll`) | Windows / Linux | `native/build/{win64,unix}/Release/libunkernel.{dll,so}`, `uk_m0_test`, `uk_m1_test` |
| `node` | `pnpm build:native:node` (`node native/build.mjs node`) | Windows / Linux | `hosts/node/build/[unix/]Release/unkernel_node.node` (+ copied `libunkernel.{dll,so}`) |
| `go` | `pnpm build:native:go` (`node native/build.mjs go`) | Windows (`CGO_ENABLED=0`) / Linux (`CGO_ENABLED=1`) | `native/build/unkernel.exe` / `native/build/unkernel` (see [hosts/go/README.md](../hosts/go/README.md)) |
| `kernel` | `pnpm build:native:kernel` (`node native/build.mjs kernel`) | Linux, or WSL2 from Windows | `native/build/vmlinux.elf`, `native/build/base.cpio` |
| `kernel-smp` | `node native/build.mjs kernel-smp` | Linux, or WSL2 from Windows | `native/build/vmlinux-smp.elf` |
| `abi` | `pnpm build:native:abi` (`node native/build.mjs abi`) | Windows / Linux | regenerates `include/uk_device_ids.h`, `native/generated/native_devices.c`, `js/core/native-devices.ts`, `hosts/go/internal/abi/device_abi_gen.go` |
| `all` | `pnpm build:native` (`node native/build.mjs all`) | Windows + WSL2 / Linux | `dll` + `node` + `kernel` + `kernel-smp` |
| `test` | `pnpm test:native` (`node native/build.mjs test`) | Windows / Linux | runs M2–M5 and `test/api.test.ts` on the Native backend |
| `test-go` | `pnpm test:native:go` (`node native/build.mjs test-go`) | Windows / Linux | runs `transport` and `hosts/go` test suites |

### Building `vmlinux.elf` / `vmlinux-smp.elf` directly on Linux or WSL2

Because Linux Kbuild and Zig `libkwemu.a` build on Linux, you can also run
`kernel/build.sh native` (UP + `base.cpio`) and `kernel/build.sh native-smp`
(SMP) directly inside Linux or your WSL2 shell (make sure `zig` 0.16 is on
`PATH`, e.g. `source ~/.bashrc`):

```sh
# Inside Linux / WSL2
cd /path/to/unkernel
kernel/build.sh native
kernel/build.sh native-smp

# Or point to an existing Linux kernel tree / build cache on WSL2 ext4:
KSRC=~/.cache/unkernel/src/linux-wasm-kernel \
KW_BUILD=~/.cache/unkernel/build \
kernel/build.sh native
```

When invoking `node native/build.mjs kernel` from Windows, a WSL2 distro is
selected automatically (override with `WSL_DISTRO`, `KSRC`, or `KW_BUILD` if needed):

```powershell
node native/build.mjs kernel
```

### Changing device imports or kernel patches

1. If you edit `native/tools/gen_device_abi.mjs`, run `node native/build.mjs abi`
   and copy `native/generated/native_devices.c` into `$KSRC/arch/wasm/kernel/native_devices.c`.
2. Commit kernel changes on branch `kw-arm64-user` in `$KSRC` and export patches
   with `kernel/build.sh patches`.
3. Rebuild the kernel with `node native/build.mjs kernel` (or `kernel/build.sh native` in WSL2).

### Environment variables (`native/build.mjs`)

- `CMAKE`: path to `cmake` (auto-detected from `PATH` or Visual Studio 2022).
- `CONFIG`: `Release` (default) or `Debug`.
- `WSL_DISTRO`: override the auto-detected WSL2 distro on Windows.
- `KSRC`, `KW_BUILD`: Linux/WSL2 paths forwarded to `kernel/build.sh native`.
- `NODE_INCLUDE_DIR`, `NODE_LIB`: override Node.js N-API headers / `node.lib`.

## Run

```sh
node js/cli.ts --native                                # Alpine (vendor/build/distro/alpine.erofs)
node js/cli.ts --native --cpus 4                       # 4-vCPU SMP (vmlinux-smp.elf)
node js/cli.ts --native --distro debian                # Debian (vendor/build/distro/debian.erofs)
node js/cli.ts --native --distro none                  # base shell only
node js/cli.ts --native --data data.img --mem 512      # persistent ext4 data disk, 512 MiB RAM
pnpm unkernel:native                                   # shorthand for node js/cli.ts --native
```

Distro images (`alpine.erofs`, `debian.erofs`) and the data disk template
(`kwdata.kwsparse.gz`) live in `vendor/build/` — the same paths used by the
WASM build (`kernel/build.sh distro`, `kernel/build.sh datadisk`, or downloaded
automatically by `js/cli.ts`).

## Test and benchmark

```sh
pnpm test:native                                       # M2 + M3 + M4 + M5 + full api.test.ts (concurrency=4)
pnpm test:native:go                                    # transport + hosts/go (G0-G3) test suites
node --expose-gc --test test/native-m2.test.ts         # M2: console, Ctrl-C, SIGWINCH, UK_EXIT_BUSY, 50-cycle GC
node --test --test-force-exit test/native-m3.test.ts   # M3: Alpine, Debian, NetStack, WebTransport, 9P, kwtty, kwtest
node --expose-gc --test test/native-m4.test.ts         # M4: shared-lib deps, 6 concurrent VMs, 48-VM leak soak
node --expose-gc --test test/native-m5.test.ts         # M5: Native SMP (2/4/16 CPUs, kwtest smp, virtqueue, soak, Wisp)
pnpm bench:native                                      # M4 interleaved benchmark: Native vs WASM interp vs WASM JIT
```
