# hosts/go/

Zero-`cgo` Go Native Host SDK and standalone CLI (`unkernel`) for Windows
x86_64. It loads `libunkernel.dll` directly via Win32 `syscall.LazyDLL`, boots
the external native Linux 7.3 kernel (`vmlinux.elf` / `vmlinux-smp.elf` +
`base.cpio`), and provides a pure-Go device stack with no Node.js, V8, libuv,
or C toolchain dependency at Go build time:

- **Runtime & FFI** (`internal/abi/`, `internal/runtime/`): static process-level
  Win32 callbacks, UP & multi-core SMP lifecycle, re-entrancy guards, panic
  isolation across FFI, and idempotent `Close()`.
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
| `internal/abi/` | Zero-`cgo` Win32 loader (`lib_windows.go`), C ABI structs (`types.go`), generated device IDs (`device_abi_gen.go`) |
| `internal/runtime/` | Per-VM runtime state, callback dispatch, arena access, lifecycle management |
| `internal/disk/` | File-backed block devices and `.kwsparse.gz` unpacking |
| `internal/vsock/`, `internal/kwtty/` | `kwvsock` multiplexing, `kwtty` PTY/Exec/Connect protocol, Windows console raw mode |
| `internal/netdev/` | `kwnet` bridge, pure-Go gVisor NAT (`nat/`), HTTP/3 WebTransport client (`webtransport/`) |
| `internal/fs9p/` | 9P2000.L server, `ExportRouter`, and `os.Root`-sandboxed filesystem |
| `../../transport/` | Shared zero-dependency framing protocol (`transport/framing`) used by `hosts/go` and `server/` |

## Prerequisites

- **Go**: `hosts/go/go.mod` declares `go 1.26.0` (needed for `os.Root`,
  `webtransport-go`, `gvisor`, and `p9`). Any recent Go installation with
  `GOTOOLCHAIN=auto` (the default) automatically fetches and invokes Go 1.26+.
  All builds and tests use `CGO_ENABLED=0` (no `gcc`/MinGW required).
- **Native runtime & kernel artifacts** (see [native/README.md](../../native/README.md)
  for MSVC and WSL2/Linux prerequisites):
  - `native/build/win64/Release/libunkernel.dll`
  - `native/build/vmlinux.elf` (UP) and `native/build/vmlinux-smp.elf` (SMP,
    auto-selected when `--cpus > 1`)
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
pnpm build:native:dll         # native/build/win64/Release/libunkernel.dll
pnpm build:native:kernel      # native/build/vmlinux.elf + base.cpio (via WSL2/Linux)
node native/build.mjs kernel-smp  # native/build/vmlinux-smp.elf (needed for --cpus > 1)
pnpm build:native:go          # native/build/unkernel.exe (builds DLL first if absent)
```

`pnpm build:native:go` is shorthand for `node native/build.mjs go` and produces
`native/build/unkernel.exe` with `CGO_ENABLED=0`.

### Direct build (without Node.js)

If you only want to build the DLL, kernel, and Go binary directly:

```powershell
# 1. Build libunkernel.dll (Windows, VS2022 / CMake >= 3.24)
cmake -S native -B native/build/win64 -A x64
cmake --build native/build/win64 --config Release

# 2. Build native/build/vmlinux.elf, vmlinux-smp.elf, and base.cpio (inside WSL2/Linux)
#    kernel/build.sh native
#    kernel/build.sh native-smp

# 3. Build the Go CLI (pure Go, zero cgo)
Push-Location hosts/go
$env:CGO_ENABLED = "0"
go build -o ..\..\native\build\unkernel.exe .\cmd\unkernel
Pop-Location
```

### Artifact auto-discovery and standalone layout

When paths are not passed explicitly, `hosts/go` discovers runtime files in
order:

1. **`libunkernel.dll`**: `Config.DLLPath` / `--dll`, then `UNKERNEL_DLL` env
   var, then `<exe-dir>/libunkernel.dll`, then walking parent directories for
   `native/build/win64/Release/libunkernel.dll`.
2. **`vmlinux.elf` / `vmlinux-smp.elf` & `base.cpio`**: `--kernel` /
   `--initrd`, then walking parent directories for `native/build/<name>`, then
   `<exe-dir>/<name>`.
3. **Distro & data template**: walking parent directories for
   `vendor/build/distro/<name>.{erofs,ext4}` and
   `vendor/build/disk/kwdata.kwsparse.gz`, then `<exe-dir>/<basename>`.

To run `unkernel.exe` outside the repository, place `unkernel.exe`,
`libunkernel.dll`, `vmlinux.elf` (and/or `vmlinux-smp.elf`), `base.cpio`, and
optionally `alpine.erofs` in the same directory (or pass `--dll`, `--kernel`,
`--initrd`, `--distro`).

## Run the CLI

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

### CLI flags

| Flag | Default | Description |
| --- | --- | --- |
| `--dll` | auto | Path to `libunkernel.dll` |
| `--kernel` | auto | Path to `vmlinux.elf` or `vmlinux-smp.elf` |
| `--initrd` | auto | Path to `base.cpio` |
| `--distro` | `alpine` | Distro root image: `alpine`, `debian`, `none`, or a file path |
| `--data` | `""` | Persistent read-write ext4 data disk image (created if missing) |
| `--data-template` | auto | Optional `kwsparse.gz` template for initializing a new `--data` disk |
| `--disk` | — | Attach extra block image `FILE` or `FILE:ro` (repeatable) |
| `--mount` | — | Mount host directory via 9P: `HOST_DIR:/guest/path[:ro]` (repeatable) |
| `--cpus` | `1` | Guest vCPU count (`> 1` auto-selects `vmlinux-smp.elf`) |
| `--memory` | `512` | Guest RAM in MiB (max `4096`) |
| `--cmdline` | `DefaultCmdline` | Override Linux kernel command line |
| `--user` | `""` | Guest user for PTY / `--exec` sessions |
| `--exec` | `""` | Run a command via `kwtty` (`sh -c ...`), print output, shut down, and exit |
| `--console` | `false` | Attach directly to `hvc0` console instead of `kwtty` PTY |
| `--boot-log` | `false` | Stream complete `hvc0` log lines to `stderr` until interactive PTY/exec starts |
| `--timeout` | `0` | Optional overall timeout (e.g. `60s`) |
| `--wt` | `""` | HTTP/3 WebTransport L2 bridge URL |
| `--wt-hash` | `""` | SHA-256 certificate hash for self-signed WebTransport server (base64 or hex) |
| `--wt-insecure` | `false` | Skip TLS verification for WebTransport server (dev only) |
| `--no-net` | `false` | Disable networking (otherwise pure-Go NAT is enabled when `--wt` is unset) |
| `--port` | — | Forward host TCP port to guest: `[HOST:]HOSTPORT:GUESTPORT` (repeatable, NAT mode) |
| `--allow-host-loopback` | `false` | Allow guest NAT traffic to reach host loopback addresses |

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

Run both `transport` and `hosts/go` tests with `CGO_ENABLED=0`:

```sh
pnpm test:native:go            # shorthand for: node native/build.mjs test-go
```

Or invoke `go test` directly:

```powershell
$env:CGO_ENABLED = "0"
go -C transport test ./...
go -C hosts/go test -v ./internal/abi ./internal/fs9p   # fast unit tests (no VM boot)
go -C hosts/go test ./...                                # full G0-G3 suite (requires DLL + kernels + alpine.erofs)
```

Tests that exercise Debian skip automatically if `vendor/build/distro/debian.erofs`
is not present.

## Updating the device ABI

If you change device imports in `native/tools/gen_device_abi.mjs`, regenerate
all bindings—including `hosts/go/internal/abi/device_abi_gen.go`—with:

```sh
node native/build.mjs abi
```
