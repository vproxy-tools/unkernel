// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"io"

	"unkernel-host/internal/disk"
	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/netdev"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/netdev/webtransport"
	"unkernel-host/internal/runtime"
)

// ExitReason classifies how a VM exited.
type ExitReason = runtime.ExitReason

const (
	ExitPoweroff = runtime.ExitPoweroff
	ExitHalt     = runtime.ExitHalt
	ExitReboot   = runtime.ExitReboot
	ExitPanic    = runtime.ExitPanic
	ExitStopped  = runtime.ExitStopped
	ExitError    = runtime.ExitError
)

// ExitResult describes the terminal state of a VM run.
type ExitResult = runtime.ExitResult

// BlockStats reports block I/O statistics.
type BlockStats = disk.Stats

// NetStats reports kwnet frame statistics.
type NetStats = netdev.Stats

// NetDevice is a pluggable L2 Ethernet device backend for kwnet (eth0).
type NetDevice = netdev.Device

// WebTransportConfig configures an HTTP/3 WebTransport L2 Ethernet bridge.
type WebTransportConfig = webtransport.Options

// NATConfig configures the built-in pure-Go gVisor IPv4 NAT stack.
type NATConfig = nat.Options

// PortForward maps a host TCP listen address to a guest TCP port.
type PortForward = nat.PortForward

// ExecOptions configures a VM.Exec invocation.
type ExecOptions struct {
	Cwd       string
	User      string
	Env       map[string]string
	Stdin     []byte
	MaxBuffer int
}

// ExecResult holds stdout, stderr, and exit status from VM.Exec.
type ExecResult = kwtty.ExecResult

// PTYOptions configures an interactive PTY session.
type PTYOptions = kwtty.PTYOptions

// PTYSession is an active interactive PTY session over kwtty.
type PTYSession = kwtty.Session

// PTYExitStatus reports how a PTY session terminated.
type PTYExitStatus = kwtty.ExitStatus

// ErrReentrantClose is returned when Close is invoked synchronously inside a VM callback.
var ErrReentrantClose = runtime.ErrReentrantClose

// ErrVMClosed is returned when operating on a closed VM.
var ErrVMClosed = runtime.ErrVMClosed

// DiskConfig attaches an image file as a kwblk device (/dev/wdX).
type DiskConfig struct {
	Path     string
	ReadOnly bool
}

// MountConfig exports a host directory via 9P or kwfilefs.
type MountConfig struct {
	HostPath  string
	GuestPath string
	ReadOnly  bool
	// NativeExec permits native ELF execution from a trusted SyscallMounts export.
	NativeExec bool
}

// DefaultCmdline is the default Linux kernel command line when Config.Cmdline is empty.
// It matches the bundled WASM kernel command line and disables fallback virtual/tunnel
// interfaces (bond0, ifb0/1, tunl0, gre0, sit0, ip6tnl0, etc.).
const DefaultCmdline = "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none unkernel.uid=1000 unkernel.gid=1000 unkernel.mode=0600"

// Config configures a native unkernel VM instance.
type Config struct {
	// DLLPath optionally overrides the path to libunkernel.dll / libunkernel.so.
	DLLPath string
	// KernelPath is the path to external vmlinux.elf / vmlinux-smp.elf.
	// If empty, Start locates native/build/vmlinux[-smp].elf automatically.
	KernelPath string
	// InitrdPath is the path to base.cpio (mutually exclusive with InitrdBytes).
	InitrdPath string
	// InitrdBytes provides an in-memory initrd image.
	InitrdBytes []byte
	// Distro attaches a read-only distro root image ("alpine", "debian", or a file path).
	Distro string
	// DataDisk attaches a persistent read-write ext4 data disk image (created from DataTemplate if absent).
	DataDisk string
	// DataTemplate overrides the gzipped kwsparse template used to initialize a missing DataDisk.
	DataTemplate string
	// Disks attaches additional block devices in order.
	Disks []DiskConfig
	// Mounts configures host directories mounted into the guest via 9P2000.L (os.Root sandbox).
	Mounts []MountConfig
	// SyscallMounts exports directories via kwfilefs. Requires guest setup over vsock.
	SyscallMounts []MountConfig
	// SyscallNetNS publishes host TCP/UDP in /run/netns/NAME. Empty disables it.
	SyscallNetNS string
	// WebTransport attaches an HTTP/3 WebTransport L2 bridge as eth0.
	WebTransport *WebTransportConfig
	// NAT attaches the built-in pure-Go gVisor IPv4 NAT stack as eth0.
	NAT *NATConfig
	// NetDevice attaches a custom L2 Ethernet NetDevice as eth0 (takes precedence over NAT/WebTransport).
	NetDevice NetDevice
	// DisableVsock disables kwvsock (default false: vsock is enabled for kwtty/Exec/9P).
	DisableVsock bool
	// Cmdline is the Linux kernel command line (default DefaultCmdline).
	Cmdline string
	// MemoryMiB sets guest RAM size in MiB (default 256, max 65536).
	MemoryMiB uint64
	// CPUs sets guest vCPU count (default 1; > 1 selects vmlinux-smp.elf when KernelPath is empty).
	CPUs uint32
	// ForceHighArena requires the guest RAM arena to be mapped above 4 GiB.
	ForceHighArena bool
	// DisablePageReporting disables free-page reporting on iOS.
	DisablePageReporting bool
	// NativeOnly runs all userspace natively without kwemu or base.cpio.
	// Automatically enabled when a SyscallMounts entry targets "/".
	NativeOnly bool
	// Init sets the PID 1 executable path in NativeOnly mode.
	Init string
	// InitArgs sets PID 1 arguments in NativeOnly mode (excluding Init when Init != "").
	InitArgs []string
	// PID1Mode selects "direct" (default when Init/InitArgs given) or "idle" in NativeOnly mode.
	PID1Mode string
	// Workdir sets PID 1's initial working directory in NativeOnly mode.
	Workdir string
	// Env sets PID 1 KEY=VALUE environment entries in NativeOnly mode.
	Env []string
	// User sets PID 1's user ("uid", "uid:gid", "name", or "name:group") in NativeOnly mode.
	User string
	// Hostname sets the guest hostname in NativeOnly mode.
	Hostname string
	// Stdio selects "console" (default) or "pipes" (clean AF_VSOCK:1023 streams) in NativeOnly mode.
	Stdio string
	// HostNet configures host networking in NativeOnly mode: "", "init", or "netns:NAME".
	HostNet string
	// NoTTYDaemon disables the background in-memory kwbox tty serve daemon in NativeOnly mode.
	NoTTYDaemon bool
	// RootfsIDMap controls rootless credential virtualization on the "/" export:
	// "" or "auto" (default: enabled when host euid != 0), "on", or "off".
	RootfsIDMap string
	// TmpfsExec selects how executables on /tmp run in NativeOnly mode:
	// "" or "shmem" (default: Guest tmpfs + universal UKN_EXEC_MEMFD fallback), or "scratch" (per-VM writable host scratch dir exported at /tmp:x).
	TmpfsExec string
	// Stdin, Stdout, Stderr attach PID 1 streams when Stdio == "pipes" in NativeOnly mode.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// ConsoleOut receives guest hvc0 console output.
	ConsoleOut io.Writer
	// OnConsoleOutput is an optional callback for raw console chunks.
	OnConsoleOutput func([]byte)
	// OnPanicOutput is an optional callback for kernel panic log output.
	OnPanicOutput func([]byte)
	// ConsoleRows and ConsoleCols set initial hvc0 terminal dimensions (default 24x80).
	ConsoleRows uint16
	ConsoleCols uint16
}
