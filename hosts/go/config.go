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
	// RootlessMap stores guest permissions and ownership in user xattrs.
	RootlessMap bool
	// Tmpfs creates an empty memory mount at GuestPath in SyscallMounts.
	Tmpfs bool
	// TmpfsBackend overrides Config.TmpfsBackend for this mount.
	TmpfsBackend string
	// TmpfsExec overrides the ELF policy for this temporary mount.
	TmpfsExec string
}

// DefaultCmdline is the default Linux kernel command line when Config.Cmdline is empty.
// It matches the bundled WASM kernel command line and disables fallback virtual/tunnel
// interfaces (bond0, ifb0/1, tunl0, gre0, sit0, ip6tnl0, etc.).
const DefaultCmdline = "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none unkernel.uid=1000 unkernel.gid=1000 unkernel.mode=0600"

// Config configures a native unkernel VM instance.
type Config struct {
	// DLLPath optionally overrides the path to libunkernel.dll / libunkernel.so.
	DLLPath string
	// KernelPath overrides automatic selection by CPU count and execution mode.
	// If empty, Start locates native/build/vmlinux[-hybrid][-smp].elf automatically.
	KernelPath string
	// A SyscallMount at "/" takes precedence over InitrdPath, InitrdBytes and Distro.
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
	// SyscallMounts exports directories via kwfilefs. Distro setup uses vsock.
	SyscallMounts []MountConfig
	// NativeLibs configures Hybrid native libraries in order. HOST_DIR[:GUEST_DIR]
	// adds a mapping, -DIR removes a target tree and - clears all mappings
	// and automatic host library lookups. These entries are private to native exec.
	NativeLibs []string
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
	// HugePages requests Linux host backing for RAM beyond the kernel image.
	// "" or "off" keeps host defaults, "thp" advises transparent huge pages.
	// "2M", "512M" and "1G" require the specified HugeTLB size.
	HugePages string
	// CPUs sets guest vCPU count (default 1; > 1 selects an SMP image).
	CPUs uint32
	// DPDK reserves Linux SMP worker vCPUs. The embedding process must
	// start on management CPUs only. The CLI sets this up automatically.
	DPDK    *DPDKConfig
	appCPUs string
	// ForceHighArena requires the guest RAM arena to be mapped above 4 GiB.
	ForceHighArena bool
	// AllowBPFJIT permits a desktop guest to enable its BPF JIT via sysctl.
	AllowBPFJIT bool
	// DisablePageReporting disables free-page reporting on iOS.
	DisablePageReporting bool
	// NativeOnly runs all userspace natively without kwemu or base.cpio.
	// Enabled by a root SyscallMount with NativeExec. Without NativeExec the
	// exported root uses Hybrid with embedded AArch64 kwbox and no initrd.
	NativeOnly bool
	// Init sets the direct PID 1 executable path.
	Init string
	// InitArgs sets direct PID 1 arguments (excluding Init when Init != "").
	InitArgs []string
	// PID1Mode selects "direct" (default with an initial command), "idle" or "system".
	// Without a command an exported root defaults to idle and an initramfs to system.
	PID1Mode string
	// Workdir sets the direct PID 1 working directory.
	Workdir string
	// Env supplies KEY=VALUE defaults for Exec, OpenPTY and direct PID 1.
	Env []string
	// User selects the direct PID 1 user ("uid", "uid:gid", "name", or "name:group").
	User string
	// Hostname sets the guest hostname.
	Hostname string
	// Stdio selects "console" (default), "pipes" or "pty" for direct PID 1.
	Stdio string
	// InitExit selects "panic" (initramfs system default) or "poweroff" (other modes)
	// when the last thread of PID 1 exits.
	InitExit string
	// HostNet configures host networking: "", "init", or "netns:NAME".
	HostNet string
	// NoTTYDaemon disables the kwbox tty server started by the launcher. Distro services are independent.
	NoTTYDaemon bool
	// RootfsIDMap controls rootless credential virtualization on the "/" export:
	// "" or "auto" (default: enabled when host euid != 0), "on", or "off".
	RootfsIDMap string
	// TmpfsBackend selects "host" (one private tmpfs per VM) or "guest".
	// "" and "auto" use host in Native-Only and guest in Hybrid.
	TmpfsBackend string
	// TmpfsExec selects "auto" (default), "native", "emu" or "noexec".
	// Legacy "host" and "shmem" select a backend instead.
	TmpfsExec string
	// Stdin, Stdout, Stderr attach PID 1 streams. A PTY merges output.
	// A streaming caller owns Stdin and must unblock reads on early exit.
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
