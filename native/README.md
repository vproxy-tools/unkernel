# native/

The Native backend runs on Windows x86_64, Linux x86_64 and AArch64, and
Apple Silicon macOS. It loads Linux 7.3 (`arch/wasm` with `CONFIG_KW_NATIVE=y`)
as a freestanding PIE for the host CPU. The default x86-64 build runs Native-Only.
AArch64 and x86-64 Hybrid builds include kwemu for unmodified AArch64 Linux binaries.
On Linux, [native syscall forwarding](../NATIVE_SYSCALL.md) also supports
trusted static and dynamically linked ELF programs for the host CPU,
including glibc and musl programs using pthreads. With the kernel module loaded, the Go
CLI defaults to 4096 native tasks per VM across all `--syscall-mount`
exports marked `rx`, `x` or `rwx`. Task bindings, launch records and event
queues are allocated dynamically on demand (O(live tasks) memory
regardless of the configured ceiling). Each thread and each live emulation
waiter uses one binding. Loading `unkernel.ko` requires root once, while running `unkernel` does not:
pass `uid=<UID> [gid=<GID>] [mode=0600|0660]` when loading `unkernel.ko`
(defaults: `uid=0 gid=0 mode=0600`) to authorize a regular user or group to
open `/proc/unkernel` without `sudo`. Inside a nested guest VM, the built-in `/proc/unkernel` relay supports the same
authorization via kernel command-line parameters (`unkernel.uid=<UID>
unkernel.gid=<GID> unkernel.mode=0600`) or runtime `chown`/`chmod` on
`/proc/unkernel`; the Go CLI's `DefaultCmdline` passes
`unkernel.uid=1000 unkernel.gid=1000 unkernel.mode=0600` so the default guest
`user` (uid 1000) can nest without `sudo`. A privileged launcher drops root
credentials before executing a program from an export.

Set `UK_NATIVE_TASK_LIMIT` to a decimal value from 1 to 262144 before
creating the VM. `UK_NATIVE_QUEUE_LIMIT` limits queued submissions and
defaults to the task limit. It accepts values from 1 to that limit.
Running or blocked calls consume no queue space. The hot path exchanges
requests, replies, and inline data slices via `UKN_EXCHANGE` (no shared window
pool and no hot-path `poll()`), falling back to `UKN_TRANSFER` only for
60–64 KiB overflow slices. Active calls hold one 68 KiB transport frame directly
for pure kernel-mode syscalls (temporary guest user mappings remain only for
legacy file ops and partial-fault paths). The host caches up to eight idle 68 KiB buffers per session and
the guest caches one per vCPU. A cache miss allocates a new buffer without
waiting for another call to return its buffer.
The guest kernel also provides a built-in `/proc/unkernel` endpoint using
Direct Session Delegation (`UKN_DELEGATE_SESSION` + `UKN_RESOLVE_EXEC` with a
shared root `ukn_quota`) so nested unkernel instances run intra-layer native
syscalls in O(1) and cross-layer `kwfilefs`/`exec` in O(N) to arbitrary depth.
Install the matching v9 module, runtime and kernel.

The proxy routes ordinary files, directories and inherited descriptors through
the guest VFS, including local files, 9P shares and syscall mounts. Approved
system libraries use read-only host files, represented in the guest by
read-only anonymous placeholder files (`anon_inode:[uk-native-runtime]`).
Private mappings of local guest files fault in pages on demand. Exported
regular files can also use host-backed private and non-executable shared
mappings. Both kinds survive closing the descriptor.
IPv4 and IPv6 TCP and UDP sockets follow the guest thread's network
namespace, including direct networking through `--syscall-netns`.
Native applications can wait on guest files, sockets and `eventfd` descriptors
with `poll`, `select` and `epoll`. The first two also handle host runtime files.
Interactive terminal `TCGETS`/`TCSETS*`/`TIOCGWINSZ` ioctls and `uname` are
proxied to the guest so full interactive Go CLI `unkernel` instances can also
nest recursively.
Unix sockets, socket pairs and pipes live in the guest; native tasks do not
send or receive descriptors via `SCM_RIGHTS` (pure emulated processes still do).
Native processes can fork, wait for children, and copy their descriptor tables
(independent processes cannot share FD tables, and `CLOSE_RANGE_UNSHARE` is
rejected on shared tables). Each child consumes a task binding. Within one
native launch tree, process IDs and directed signals use host identities.
Each mounted launch starts a separate host session. Group signals from
native programs select processes in that launch tree by host process
group. Emulated senders use guest process groups. Both routes follow
the target across exec, including a return to emulation.
`sendfile` and `splice` support local guest files, pipes and TCP sockets.
`execve` and `execveat` involving a native task (including after `vfork`)
require a single-threaded thread-group leader with a private descriptor table;
multithreaded parents can still `fork` or `posix_spawn` a child to exec across
either mode. Pending descriptor installs can cause `EBUSY`.
Cross-mode exec (`EMU -> Native` and `Native -> EMU`) inherits only guest
stdio descriptors (`0..2`, no non-CLOEXEC extra descriptors or host runtime
descriptors), requires no live or unreaped children and no pending signals,
and returns `EOPNOTSUPP` before commit so callers can clean up and retry.
Native children returning to emulation use the module's built-in immutable
`shmem` waiter image to preserve a native parent's wait relationship until the
emulated process exits. With a guest parent the host image exits at handoff
after pre-commit confirmation.
Emulated callers can signal a native process by its guest PID or
through a guest pidfd, including process group delivery. Thread-directed
pidfd signals and custom signal data for native targets return
`EOPNOTSUPP`. A native parent can signal a child across execs using the
PID returned at creation.
Signals forwarded into a native launch tree report `SI_USER` with
`si_pid = 0`. The host module requires a verifiable `kill_pid_info` entry
to deliver them without exposing the runtime's PID.
Shared mappings of guest files still require guest emulation.

Node.js 24 uses the C Node-API addon and the existing JS device stack. The Go
SDK and CLI load the same library with their own device stack.

Design, memory model and milestone verification status are in
[NATIVE_PLAN.md](../NATIVE_PLAN.md).

| Path | What |
| --- | --- |
| `native/build.mjs` | cross-platform build and test entry point (below) |
| `native/CMakeLists.txt` | builds `libunkernel.{dll,so,dylib}` (`memory/`, `runtime/`, `arch/`, zero WASM/V8/Node/libuv deps) and C smoke tests (`uk_m0_test`, `uk_m1_test`) |
| `native/tools/gen_device_abi.mjs` | generates the 64 device import wrappers (`include/uk_device_ids.h`, `native/generated/native_devices.c`, `js/core/native-devices.ts`, `hosts/go/internal/abi/device_abi_gen.go`) |
| `include/` | C ABI headers (`unkernel.h`, `uk_device_req.h`, `uk_device_ids.h`, `uk_runtime_abi.h`) |
| `hosts/node/` | pure C Node-API v8 + `libuv` addon (`unkernel_node.node`) |
| `hosts/go/` | Go Native Host SDK and standalone CLI (`unkernel.exe` / `unkernel`); see [hosts/go/README.md](../hosts/go/README.md) |
| `js/node/native.ts` | Node.js `NativeRuntime` adapter wired into `createKernel({ native: true })` and `js/cli.ts --native` |
| `kernel/build.sh` (`native`, `native-smp`) | builds the selected UP and SMP images and, for emulation, `native/build/base.cpio` on Linux / WSL2 |

## Apple Silicon and OrbStack

Run the following commands from the repository root. Use macOS 14.4 or newer
with recent Xcode Command Line Tools (including `os/os_sync_wait_on_address.h`),
CMake 3.24+, an arm64 Node.js 24+ distribution with headers and support for
local addons, pnpm and Go 1.26 with cgo. Start OrbStack and use its Docker
context. The [Dockerfile](Dockerfile) installs Clang/LLD, Zig 0.16, Node 24,
Go 1.26 and the guest build and test tools in a Linux arm64 image.

### macOS host

```sh
docker context show                     # orbstack
node native/build.mjs check
native/linux-arm64.sh image             # automatic if the image is absent
node native/build.mjs all               # local dylib + addon, UP/SMP via Docker
node native/build.mjs go                # local Go CLI
node native/build.mjs fixtures           # Alpine, Debian and data disk template
node native/build.mjs deps               # pnpm + arm64 WebTransport prebuild
native/build/unkernel --distro alpine --cpus 4 --exec 'uname -m && nproc'
node native/build.mjs test-c
node native/build.mjs test
node native/build.mjs test-go
```

### Linux arm64 host in Docker

Only Docker and the source checkout are needed on the Mac for this path.
The [wrapper](linux-arm64.sh) runs the same build and test entry points
inside OrbStack. Use `exec` for an arbitrary command in the build environment.

```sh
native/linux-arm64.sh all
native/linux-arm64.sh go
native/linux-arm64.sh fixtures
native/linux-arm64.sh deps
native/linux-arm64.sh exec native/build/unkernel --distro alpine --cpus 4 --exec 'uname -m && nproc'
native/linux-arm64.sh test-c
native/linux-arm64.sh test
native/linux-arm64.sh test-go
```

The wrapper mounts the checkout at `/src`. Linux host artifacts go under
`native/build/linux-arm64/` and `hosts/node/build/linux-arm64/` on the Mac.
macOS uses `native/build/unix/Release/libunkernel.dylib` and
`hosts/node/build/unix/Release/unkernel_node.node`. Only the AArch64
`vmlinux.elf`, `vmlinux-smp.elf`, `base.cpio` and M0 test image are copied
back to `native/build/`. The same kernels work with Linux's 4 KiB and
macOS's 16 KiB host pages. Guest pages are 4 KiB on both. Rebuild the
kernels when changing CPU architecture.

The first build clones the [pinned Linux source](../kernel/README.md#linux-source).
Docker volumes keep the checkout (`/work/home/.cache/unkernel/src/unkernel-linux`), build tree
(`/work/build`), tool caches and Linux `node_modules` separate from macOS.
Set `UK_ARM64_CACHE` to select another volume prefix (defaults to a name
derived from the checkout path), `UK_ARM64_IMAGE` to change the image name
or `JOBS` to limit Kbuild parallelism. Run `image` again after Dockerfile
changes. The build switches the cached checkout when the pin changes.

`fixtures` downloads checksum-pinned release images when absent and preserves
local distro builds. `deps` installs and verifies the optional QUIC addon on
arm64. The network tests need internet access. Go builds the TAP server
for Linux. The Node WebTransport test can also use a prebuilt
`vendor/build/unkernel-net-server` for the target architecture if Go is absent.
Only the Linux network tests and the temporary TAP container used by macOS
request `NET_ADMIN` and `/dev/net/tun`. OrbStack publishes the TAP server's
UDP ports 14433–14435 on macOS loopback. Use the build script to run the full tests
so the helper starts and stops automatically.

## Other host prerequisites

- **Windows (for `dll`, `node`, and `go`)**:
  - Visual Studio 2022 (MSVC `cl` + `ml64` + CMake >= 3.24)
  - Node.js >= 24 (`node-gyp` header/import-lib cache in `%LOCALAPPDATA%\node-gyp\Cache\<version>\`; if absent, run `npx node-gyp install` or set `NODE_INCLUDE_DIR` / `NODE_LIB`)
  - Go (`GOTOOLCHAIN=auto`, builds with `CGO_ENABLED=0`, no `gcc`/MinGW required; needed for Go and to build the WebTransport test server)
- **Linux or WSL2 (for `dll`, `node`, `go`, and `kernel`)**:
  - For host binaries (`dll`, `node`, `go`): GCC/Clang, CMake >= 3.24, Node.js >= 24 (headers from `<node-prefix>/include/node` or `~/.cache/node-gyp/<version>/include/node`), and Go (`GOTOOLCHAIN=auto`).
  - For `kernel` / `kernel-smp` install Zig 0.16, Clang >= 21, LLD, `llvm-nm`/`llvm-ar`/`llvm-objcopy`, `make`, `gcc`, `flex`, `bison`, `bc`, `perl`, `e2fsprogs` (`mke2fs`), `pahole` >= 1.22, `libelf-dev` and `zlib1g-dev`. On Windows, install these in **WSL2** (auto-detected, override with `WSL_DISTRO`).
  - Keep the Linux kernel source tree and Kbuild output on WSL2's native `ext4` filesystem (not `/mnt/c` or `/mnt/d`): `kernel/build.sh native` automatically uses `~/.cache/unkernel` when invoked from `/mnt/*`, or honors `KSRC=` and `KW_BUILD=`.

Check prerequisites from the repository root.

```sh
node native/build.mjs check
```

## Build

Run all steps (incremental) or each step on its own:

| Step | Command | Where it runs | Output |
| --- | --- | --- | --- |
| `check` | `node native/build.mjs check` | Windows / Linux / macOS | verifies Node, CMake, N-API cache, and host tools |
| `dll` | `pnpm build:native:dll` (`node native/build.mjs dll`) | Windows / Linux / macOS | `native/build/{win64,unix}/Release/libunkernel.{dll,so,dylib}`, `uk_m0_test`, `uk_m1_test` |
| `node` | `pnpm build:native:node` (`node native/build.mjs node`) | Windows / Linux / macOS | `hosts/node/build/[unix/]Release/unkernel_node.node` (+ copied `libunkernel.{dll,so,dylib}`) |
| `go` | `pnpm build:native:go` (`node native/build.mjs go`) | Windows (`CGO_ENABLED=0`) / Linux and macOS (`CGO_ENABLED=1`) | `native/build/unkernel.exe` / `native/build/unkernel` (see [hosts/go/README.md](../hosts/go/README.md)) |
| `kernel` | `pnpm build:native:kernel` (`node native/build.mjs kernel`) | Linux, WSL2 or Docker | UP kernel and, for emulation, `native/build/base.cpio` |
| `kernel-smp` | `node native/build.mjs kernel-smp` | Linux, WSL2 or Docker | `native/build/vmlinux-smp.elf` or `native/build/vmlinux-hybrid-smp.elf` |
| `abi` | `pnpm build:native:abi` (`node native/build.mjs abi`) | Windows / Linux / macOS | regenerates `include/uk_device_ids.h`, `native/generated/native_devices.c`, `js/core/native-devices.ts`, `hosts/go/internal/abi/device_abi_gen.go` |
| `all` | `pnpm build:native` (`node native/build.mjs all`) | Windows + WSL2 / Linux / macOS + Docker | `dll` + `node` + `kernel` + `kernel-smp` |
| `fixtures` | `node native/build.mjs fixtures` | Linux, WSL2 or Docker | prepares distro images and an empty ext4 template |
| `test-c` | `node native/build.mjs test-c` | Windows / Linux / macOS | M0 stack switches and relocation checks, ABI, shell and IRQ tests on UP and two-CPU SMP |
| `test` | `pnpm test:native` (`node native/build.mjs test`) | Windows / Linux / macOS | runs M2–M5 and `test/api.test.ts` on the Native backend |
| `test-go` | `pnpm test:native:go` (`node native/build.mjs test-go`) | Windows / Linux / macOS | runs `transport` and `hosts/go` test suites |

### Building `vmlinux.elf` / `vmlinux-smp.elf` directly on Linux or WSL2

On Linux or WSL2, x86-64 builds omit kwemu by default. For Hybrid, Node or
Windows, set `KW_NATIVE_HYBRID=1` for both UP
and SMP. The Hybrid images use the arm64 syscall table and UAPI layouts.
They are named `vmlinux-hybrid.elf` and `vmlinux-hybrid-smp.elf` on x86-64.
The default x86-64 images use the x86-64 table and layouts and require
Native-Only mode. Hybrid builds require Zig 0.16 and the UP build produces
`base.cpio`. The full Linux regression suite uses both builds. On x86-64,
`node native/build.mjs all` builds both by default.

```sh
# Inside Linux / WSL2
cd /path/to/unkernel
export KW_NATIVE_HYBRID=1
kernel/build.sh native
kernel/build.sh native-smp

# Or point to an existing Linux kernel tree / build cache on WSL2 ext4:
KSRC=~/unkernel-linux \
KW_BUILD=~/.cache/unkernel/build \
kernel/build.sh native
```

When invoking `node native/build.mjs kernel` from Windows, a WSL2 distro is
selected automatically (override with `WSL_DISTRO`, `KSRC`, or `KW_BUILD` if needed):

```powershell
node native/build.mjs kernel
```

### Changing device imports or Linux source

In Linux or WSL2, we recommend cloning [unkernel-linux](https://github.com/vproxy-tools/unkernel-linux/tree/linux-7.3.4)
to `~/unkernel-linux` or reusing that checkout. You can edit it directly.
Run `export KSRC="$HOME/unkernel-linux"` to build with your local changes.

1. If you edit `native/tools/gen_device_abi.mjs`, run `node native/build.mjs abi`
   and copy `native/generated/native_devices.c` into `$KSRC/arch/wasm/kernel/native_devices.c`.
2. Rebuild with `node native/build.mjs kernel` or `kernel/build.sh native` in WSL2.
3. Commit in `unkernel-linux` as needed. Pushes can wait until the feature
   is stable. Once the commit is available on the upstream `linux-7.3.4`
   branch, update `LINUX_COMMIT` in `kernel/build.sh` and rebuild with `KSRC` unset.

### Environment variables (`native/build.mjs`)

- `CMAKE`: path to `cmake` (auto-detected from `PATH` or Visual Studio 2022).
- `CONFIG`: `Release` (default) or `Debug`.
- `WSL_DISTRO`: override the auto-detected WSL2 distro on Windows.
- `LINUX_REPO` selects a mirror of the kernel repository.
- `KSRC`, `KW_BUILD`: Linux/WSL2 paths forwarded to `kernel/build.sh native`.
- `NODE_INCLUDE_DIR`, `NODE_LIB`: override Node.js N-API headers / `node.lib`.

## Run

```sh
node js/cli.ts --native                                # Alpine (vendor/build/distro/alpine.erofs)
node js/cli.ts --native --cpus 4                       # 4-vCPU SMP with emulation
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
