# hosts/go/

Go Native Host SDK and standalone CLI (`unkernel.exe` / `unkernel`) for Windows
x86_64, Linux x86_64 and AArch64, and macOS AArch64. On Windows it loads `libunkernel.dll` via zero-`cgo`
Win32 `syscall.LazyDLL`; on Linux and macOS it loads `libunkernel.so` or `libunkernel.dylib` via
`dlopen`/`dlsym` (`cgo` trampoline for SMP-safe cross-thread callbacks). It
boots the external native Linux 7.3 kernel (plus `base.cpio` for initramfs boot) with a pure-Go device stack and no Node.js, V8, or libuv
dependency:

- **Runtime & FFI** (`internal/abi/`, `internal/runtime/`): static process-level
  callbacks (`syscall.NewCallback` on Windows, `cgo` trampoline on Unix), UP &
  multi-core SMP lifecycle, re-entrancy guards, panic isolation across FFI, and
  idempotent `Close()`.
- **Storage** (`internal/disk/`): `kwblk` raw disk images (read-write and `:ro`)
  and automatic persistent ext4 data disk initialization from
  `kwdata.kwsparse.gz`.
- **Console, vsock & TTY** (`internal/vsock/`, `internal/kwtty/`): `hvc0`
  console, `kwvsock` transport, interactive PTY with raw terminal mode and
  resize polling (`OpenPTY` / `Interactive`), non-interactive `Exec`, graceful
  `Shutdown`, and guest TCP `ConnectGuest`.
- **Networking** (`internal/netdev/`):
  - Built-in pure-Go gVisor IPv4 NAT (`internal/netdev/nat/`) with DHCP, DNS
    relay, TCP port forwarding (`--port`), and default-deny host loopback
    policy (`--allow-host-loopback`).
  - HTTP/3 WebTransport L2 Ethernet bridge (`internal/netdev/webtransport/`)
    sharing the zero-dependency `transport/framing` module with `server/`.
  - Pluggable `NetDevice` interface for custom L2 backends.
- **Host filesystem** (`internal/fs9p/`): 9P2000.L over `kwvsock:564` with
  `ExportRouter` and Go 1.26 `os.Root` directory sandboxing (`--mount` /
  `VM.Mount`).

Architecture and milestone details are in [NATIVE_PLAN.md](../../NATIVE_PLAN.md).

## Layout

| Path | What |
| --- | --- |
| `go.mod` | Go module `unkernel-host` (`go 1.26.0`, replaces `unkernel-transport => ../../transport`) |
| `config.go`, `unkernel.go` | Public Go SDK (`Config`, `Start`, `VM`, `Mount`, `Exec`, `OpenPTY`, `Interactive`, `ConnectGuest`, `Shutdown`, `Wait`, `Close`) |
| `cmd/unkernel/main.go` | Standalone `unkernel` CLI |
| `internal/abi/` | Dynamic loader (`lib_windows.go` zero-`cgo`, `lib_unix.go` + `bridge_unix.c` `dlopen`), C ABI structs (`types.go`), generated device IDs (`device_abi_gen.go`) |
| `internal/runtime/` | Per-VM runtime state, callback dispatch, arena access, lifecycle management |
| `internal/disk/` | File-backed block devices and `.kwsparse.gz` unpacking |
| `internal/vsock/`, `internal/kwtty/` | `kwvsock` multiplexing, `kwtty` PTY/Exec/Connect protocol, Windows console raw mode + polling (`term_windows.go`) and Unix raw mode + `SIGWINCH` (`term_unix.go`) |
| `internal/netdev/` | `kwnet` bridge, pure-Go gVisor NAT (`nat/`), HTTP/3 WebTransport client (`webtransport/`) |
| `internal/fs9p/` | 9P2000.L server, `ExportRouter`, and `os.Root`-sandboxed filesystem |
| `../../transport/` | Shared zero-dependency framing protocol (`transport/framing`) used by `hosts/go` and `server/` |

## Prerequisites

- **Go**: `hosts/go/go.mod` declares `go 1.26.0` (needed for `os.Root`,
  `webtransport-go`, `gvisor`, and `p9`). Any recent Go installation with
  `GOTOOLCHAIN=auto` (the default) automatically fetches and invokes Go 1.26+.
  Windows builds use `CGO_ENABLED=0` (no `gcc`/MinGW required); Linux and macOS builds use
  `CGO_ENABLED=1` with system `gcc`/`clang` for `dlopen` and SMP pthread
  callbacks.
- **Native runtime & kernel artifacts** (see [native/README.md](../../native/README.md)
  for host prerequisites and the OrbStack build):
  - `native/build/win64/Release/libunkernel.dll` (Windows) or `native/build/unix/Release/libunkernel.{so,dylib}` (Linux, macOS)
  - `native/build/vmlinux[-smp].elf` for Native-Only and both modes on arm64.
    x86-64 Hybrid uses `native/build/vmlinux-hybrid[-smp].elf`. More than
    one CPU selects the SMP image.
  - `native/build/base.cpio`
- **Optional guest images** (same paths as the WASM/Node builds):
  - `vendor/build/distro/alpine.erofs` (default `--distro alpine`) or
    `debian.erofs` (`kernel/build.sh distro`)
  - `vendor/build/disk/kwdata.kwsparse.gz` (`kernel/build.sh datadisk`, used
    when `--data` points to a new file)

Check prerequisites from the repo root:

```sh
node native/build.mjs check
```

## Build

### Using the repo build script

From the repository root:

```sh
pnpm build:native:dll             # native/build/{win64,unix}/Release/libunkernel.{dll,so,dylib}
export KW_NATIVE_HYBRID=1         # x86-64 defaults to Native-Only without kwemu
pnpm build:native:kernel          # UP Hybrid kernel + base.cpio (via WSL2/Linux)
node native/build.mjs kernel-smp  # SMP Hybrid kernel (needed for --cpus > 1)
pnpm build:native:go              # native/build/unkernel.exe (Windows) or native/build/unkernel (Linux, macOS)
```

`pnpm build:native:go` is shorthand for `node native/build.mjs go`: it builds
`libunkernel` first if absent, then builds the CLI with `CGO_ENABLED=0` on
Windows and `CGO_ENABLED=1` on Linux and macOS. On Linux this also builds the
[undocker OCI CLI](../../NATIVE_ONLY.md) in `native/build/`.

### Direct build (without Node.js)

If you only want to build the shared library, kernels, and Go binary directly:

**Windows (PowerShell, VS2022 / CMake >= 3.24):**

```powershell
# 1. Build libunkernel.dll
cmake -S native -B native/build/win64 -A x64
cmake --build native/build/win64 --config Release

# 2. Build the Hybrid UP/SMP kernels and base.cpio (inside WSL2)
#    KW_NATIVE_HYBRID=1 kernel/build.sh native
#    KW_NATIVE_HYBRID=1 kernel/build.sh native-smp

# 3. Build the Go CLI (pure Go, zero cgo)
Push-Location hosts/go
$env:CGO_ENABLED = "0"
go build -o ..\..\native\build\unkernel.exe .\cmd\unkernel
Pop-Location
```

**Apple Silicon macOS and Linux in OrbStack**

See the [arm64 instructions](../../native/README.md#apple-silicon-and-orbstack)
for the shared kernel build, separate host binaries and TAP network tests.
Run `node native/build.mjs test-go` on macOS or `native/linux-arm64.sh test-go`
in OrbStack to include the live WebTransport bridge.

**Linux (GCC/Clang, CMake >= 3.24):**

```sh
# 1. Build libunkernel.so
cmake -S native -B native/build/unix -DCMAKE_BUILD_TYPE=Release
cmake --build native/build/unix

# 2. Build the Hybrid UP/SMP kernels and base.cpio
export KW_NATIVE_HYBRID=1
kernel/build.sh native
kernel/build.sh native-smp

# 3. Build the Go CLI (cgo required for dlopen + SMP pthread callbacks)
(cd hosts/go && CGO_ENABLED=1 go build -o ../../native/build/unkernel ./cmd/unkernel)
```

### Artifact auto-discovery and standalone layout

When paths are not passed explicitly, `hosts/go` discovers runtime files in
order:

1. **`libunkernel.dll` / `libunkernel.so` / `libunkernel.dylib`**: `Config.DLLPath` / `--dll`, then
   `UNKERNEL_SO` (Unix) / `UNKERNEL_DLL` env var, then `<exe-dir>/libunkernel.{dll,so,dylib}`,
   then walking parent directories for `native/build/win64/Release/libunkernel.dll`
   (Windows) or `native/build/unix/Release/libunkernel.{so,dylib}` (Linux, macOS).
2. **Kernel image and `base.cpio`**: `--kernel` /
   `--initrd`, then walking parent directories for `native/build/<name>`, then
   `<exe-dir>/<name>`.
3. **Distro & data template**: walking parent directories for
   `vendor/build/distro/<name>.{erofs,ext4}` and
   `vendor/build/disk/kwdata.kwsparse.gz`, then `<exe-dir>/<basename>`.

To run `unkernel.exe` / `unkernel` outside the repository, place the CLI binary,
`libunkernel.dll` / `libunkernel.so` / `libunkernel.dylib`, the corresponding UP or SMP kernel image,
`base.cpio`, and optionally `alpine.erofs` in the same directory (or pass
`--dll`, `--kernel`, `--initrd`, `--distro`).

## Run the CLI

Examples below use Windows PowerShell; on Linux or macOS replace `.\native\build\unkernel.exe`
with `./native/build/unkernel` (and use Unix paths for `--mount`).

```powershell
# Interactive Alpine shell with built-in pure-Go NAT
.\native\build\unkernel.exe

# 4-vCPU SMP with 1 GiB RAM and boot log on stderr
.\native\build\unkernel.exe --cpus 4 --memory 1024 --boot-log

# Run a single command non-interactively and exit with its status code
.\native\build\unkernel.exe --exec "uname -a && nproc"

# Persistent ext4 data disk and host directory 9P mounts
.\native\build\unkernel.exe --data .\data.img --mount C:\work:/mnt/work --mount C:\refs:/mnt/refs:ro

# Forward host TCP port 18080 to guest port 8080 (NAT mode)
.\native\build\unkernel.exe --port 127.0.0.1:18080:8080

# Attach eth0 to an HTTP/3 WebTransport L2 bridge instead of NAT
.\native\build\unkernel.exe --wt https://172.20.0.1:4433/net --wt-hash <sha256-base64-or-hex>

# Base initramfs shell directly on hvc0 without networking
.\native\build\unkernel.exe --distro none --no-net --console
```

### Interactive terminal

With no command on an initramfs boot, the CLI opens a login shell over `kwtty`. When the shell
exits (including `exit 7` or Ctrl-D), the CLI opens a fresh login shell in
the same VM. Mounts and running services stay up. With `--console`, the CLI
connects the keyboard and screen directly to `hvc0` and guest init handles
shell restarts. Both modes forward Ctrl-C to the guest and track terminal size.

Use `poweroff` for a clean shutdown or Ctrl-] to stop the VM immediately.
A bare initramfs program or `--exec` runs once and returns its exit status.
With either root, `--init PROGRAM` or `-- PROGRAM [ARGS...]` launches the
program as PID 1. An interactive invocation with an exported root defaults to
`/bin/sh` as PID 1.
The SDK's `VM.Interactive` still opens a single session.

Run the [terminal checks](../../native/tests/check-terminal.py) from the repo
root with the CLI and library paths as arguments. The checks use a Unix PTY or
Windows ConPTY (Python package `pywinpty`) and both kernel images.

### Native shared libraries

In Hybrid mode on Linux, supply trusted library directories alongside the
executable mount. For example, the following command runs a native program
with libraries from two directories.

```sh
unkernel --syscall-mount ./bin:/tools:rx \
  --native-lib ./vendor/lib:/opt/vendor/lib --native-lib /opt/local/lib \
  --exec '/tools/app'
```

The SDK accepts the same strings in `Config.NativeLibs`. Each active mapping
must have a unique absolute target. Omitting it uses the absolute host directory name.
Native exec prepends the targets to `LD_LIBRARY_PATH` in the given order.
Entries are processed from left to right. To remove a mapping such as
`./vendor/lib:/opt/vendor/lib`, use `--native-lib=-/opt/vendor/lib`.
You can then add a new mapping at the same target.

Use `--native-lib=-/lib` to
remove earlier mappings at or below `/lib` and stop automatic host lookups
there, including architecture subdirectories. This matches the requested
path, so `/lib64` and `/usr/lib` remain separate. Use
`--native-lib=-/etc/ld.so.cache` to disable the host cache alone.

Use `--native-lib=-` to clear earlier entries and disable all automatic
host library lookups, including the cache. Add the replacement directories
after it, for example `--native-lib=- --native-lib ./libs:/opt/lib`.
Supply all required libraries, including libc for dynamically linked programs.
The host still supplies the ELF interpreter. These options control host
library access and leave existing guest files and environment values intact.

Each mapping serves read-only `.so` and numerically versioned `.so.N` files
directly in that directory, including SONAME links within it. Register
subdirectories separately. The directories are private to native programs
and do not mount files into the emulated filesystem. Native-Only uses its
own root and rejects this option.

### Direct host networking and files

The native runtime library includes both syscall implementations. The CLI
registers only the groups selected below. The guest applies
these settings before starting services. Only 9P mounts need vsock for
file access. For initramfs boot an explicit `/run` must be writable because
the initramfs stores boot state there and moves it to the final root.

```sh
unkernel --syscall-netns=hostnet --syscall-mount ./src:/work --syscall-mount ./doc:/refs:ro
# Inside the guest
nsenter --net=/run/netns/hostnet sh
ls /work /refs
```

The default shell stays in the initial network namespace. In a VM with
direct networking enabled, ordinary users can join **any network namespace
whose nsfs fd they can obtain**. This grants no permission to create network
devices or mounts. New TCP and UDP sockets in the selected namespace use
the host stack. Existing sockets keep their original backend. DNS settings
and the guest interface list remain local to the guest.

Use `Config.SyscallNetNS` and `Config.SyscallMounts` in the SDK. Each export
pins a host directory. The guest can use ordinary file and directory calls
under that mount and run dynamically linked AArch64 Linux programs. The
guest can create and follow symlinks. Absolute targets resolve from the
guest root. Windows requires an existing target to select the NTFS link
type and returns `ENOENT` for a missing target. Relative links can also
be used from Windows and WSL. Private file mappings support ELF loading.
Shared mappings and nested mounts below an export remain unsupported. See the
[host syscall design](../../HOST_SYSCALL.md) for details.

### CLI flags

| Flag | Default | Description |
| --- | --- | --- |
| `--dll` | auto | Path to `libunkernel.dll` / `libunkernel.so` / `libunkernel.dylib` |
| `--kernel` | auto | Override automatic kernel selection |
| `--initrd` | auto | Path to `base.cpio` |
| `--distro` | `alpine` | Distro root image: `alpine`, `debian`, `none`, or a file path |
| `--data` | `""` | Persistent read-write ext4 data disk image (created if missing) |
| `--data-template` | auto | Optional `kwsparse.gz` template for initializing a new `--data` disk |
| `--disk` | — | Attach extra block image `FILE` or `FILE:ro` (repeatable) |
| `--host-net=init\|netns:NAME` | — | Enable host TCP/UDP in the initial namespace or publish a named namespace |
| `--init-exit=panic\|poweroff` | By mode | Choose what happens when PID 1 exits. System init from an initramfs defaults to panic. Other modes default to poweroff. |
| `--pid1-mode` | By command | Choose `direct` for a program, `idle` for a launcher awaiting commands or `system` for the root's init. Without a command the SDK selects `system` with an initramfs and `idle` with an exported root. |
| `--init` | — | Program for direct PID 1 |
| `--stdio` | `console` | Direct PID 1 streams. Both `pipes` (separate outputs) and `pty` (merged outputs) require vsock and work without the tty daemon. |
| `--workdir` | `/` | Initial working directory for direct PID 1 |
| `--syscall-netns=NAME` | — | Publish host TCP/UDP under `/run/netns/NAME` |
| `--syscall-mount` | — | Export `HOST_DIR:/guest/path[:MODE]` via kwfilefs (repeatable). An export at `/` skips the initrd and distro disk. Use an AArch64 root for Hybrid or a host-architecture root for Native-Only. Use `rw` (default), `ro` or `r` for emulation. On Linux with the native proxy, `rx` (read-only) and `x` or `rwx` (writable) enable native execution from trusted exports. |
| `--native-lib` | — | Add `HOST_DIR[:GUEST_DIR]` to the search path of Hybrid native programs on Linux (repeatable). |
| `--hostname` | Guest default | Set the guest hostname |
| `--env`, `-e` | — | Supply a KEY=VALUE default for commands and direct PID 1 (repeatable) |
| `--mount` | — | Mount host directory via 9P: `HOST_DIR:/guest/path[:ro]` (repeatable) |
| `--cpus` | `1` | Guest vCPU count (`> 1` auto-selects the SMP image for the chosen mode) |
| `--memory` | `512` | Guest RAM in MiB (max `4096`) |
| `--cmdline` | `DefaultCmdline` | Override Linux kernel command line |
| `--user` | `""` | Guest user for direct PID 1, PTY and `--exec` sessions |
| `--exec` | `""` | Run a command via `kwtty` (`sh -c ...`), print output, shut down, and exit |
| `--console` | `false` | Attach keyboard, output and window size directly to the `hvc0` console |
| `--boot-log` | `false` | Stream complete `hvc0` log lines to `stderr` until interactive PTY/exec starts |
| `--timeout` | `0` | Optional overall timeout (e.g. `60s`) |
| `--wt` | `""` | HTTP/3 WebTransport L2 bridge URL |
| `--wt-hash` | `""` | SHA-256 certificate hash for self-signed WebTransport server (base64 or hex) |
| `--wt-insecure` | `false` | Skip TLS verification for WebTransport server (dev only) |
| `--no-net` | `false` | Disable networking (otherwise pure-Go NAT is enabled when `--wt` is unset) |
| `--port` | — | Forward host TCP port to guest: `[HOST:]HOSTPORT:GUESTPORT` (repeatable, NAT mode) |
| `--allow-host-loopback` | `false` | Allow guest NAT traffic to reach host loopback addresses |
| `--ipv6` | `false` | Enable IPv6 SLAAC (`fd00:10:0:2::/64`), NAT66 TCP/UDP, and `AAAA` DNS |

Positional arguments after flags are passed as the command to run in the
interactive PTY session (defaulting to the guest login shell).

## Go SDK usage

Import `unkernel-host` (e.g. via a local `replace` pointing to `hosts/go`):

```go
ctx := context.Background()
vm, err := unkernel.Start(ctx, unkernel.Config{
	Distro:    "alpine",
	CPUs:      2,
	MemoryMiB: 512,
	NAT:       &unkernel.NATConfig{},
	Mounts: []unkernel.MountConfig{
		{HostPath: `C:\work`, GuestPath: "/mnt/work"},
	},
})
if err != nil {
	log.Fatal(err)
}
defer vm.Close()

res, err := vm.Exec(ctx, "sh", []string{"-c", "uname -a && ls /mnt/work"})
if err != nil {
	log.Fatal(err)
}
os.Stdout.Write(res.Stdout)

shutCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
defer cancel()
_, _ = vm.Shutdown(shutCtx)
```

## Testing

Run both `transport` and `hosts/go` test suites (`CGO_ENABLED=0` on Windows,
`CGO_ENABLED=1` for `hosts/go` on Linux and macOS):

```sh
pnpm test:native:go            # shorthand for: node native/build.mjs test-go
```

Or invoke `go test` directly:

```powershell
# Windows (PowerShell)
$env:CGO_ENABLED = "0"
go -C transport test ./...
go -C hosts/go test -v ./internal/abi ./internal/fs9p   # fast unit tests (no VM boot)
go -C hosts/go test ./...                                # full G0-G3 suite (requires libunkernel + kernels + alpine.erofs)
```

```sh
# Linux
CGO_ENABLED=0 go -C transport test ./...
CGO_ENABLED=1 go -C hosts/go test -v ./internal/abi ./internal/fs9p
CGO_ENABLED=1 go -C hosts/go test ./...
```

Tests that exercise Debian skip automatically if `vendor/build/distro/debian.erofs`
is not present.

## Updating the device ABI

If you change device imports in `native/tools/gen_device_abi.mjs`, regenerate
all bindings—including `hosts/go/internal/abi/device_abi_gen.go`—with:

```sh
node native/build.mjs abi
```
