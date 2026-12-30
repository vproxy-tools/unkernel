// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package abi

type Export struct {
	ID          uint64
	Path        string
	ReadOnly    bool
	NativeExec  bool
	RootFS      bool
	RootlessMap bool
}

type NativeLib struct {
	Host, Target string // Empty Host excludes Target from automatic host library lookup.
}

type Syscalls struct {
	NativeLibs  []NativeLib
	NativeStage bool // allow native staging without an executable host export
	Network     bool
	Exports     []Export
}

func (s Syscalls) Enabled() bool { return s.Network || len(s.Exports) != 0 }

// ExitKind mirrors uk_exit_kind_t in include/unkernel.h.
type ExitKind uint32

const (
	ExitIdle  ExitKind = 1
	ExitYield ExitKind = 2
	ExitHalt  ExitKind = 3
	ExitBusy  ExitKind = 4
	ExitError ExitKind = 5
)

// Exit mirrors uk_exit_t (16 bytes).
type Exit struct {
	Kind      uint32
	ExitCode  int32
	TimeoutNS int64
}

// DeviceReq mirrors uk_device_req_t (88 bytes).
type DeviceReq struct {
	DeviceID uint32
	OpID     uint32
	Argc     uint32
	Flags    uint32
	Args     [8]uint64
	Result   int64
}

// HostOps mirrors uk_host_ops_t (80 bytes).
type HostOps struct {
	UserData       uintptr
	Notify         uintptr
	ClockMonotonic uintptr
	ClockRealtime  uintptr
	RandomGet      uintptr
	ConsoleWrite   uintptr
	ConsoleRead    uintptr
	ConsoleSize    uintptr
	PanicWrite     uintptr
	DeviceCall     uintptr
}

// CreateParams holds Go-friendly parameters for uk_create.
type CreateParams struct {
	DPDK        *DPDKConfig
	Syscalls    Syscalls
	NrCPUs      uint32
	MemoryBytes uint64
	KernelPath  string
	InitrdPath  string
	InitrdBytes []byte
	BootSpec    []byte
	Cmdline     string
	Ops         HostOps
	Flags       uint32
}

// DPDKConfig mirrors uk_dpdk_config_t. It contains no Go pointers.
type DPDKConfig struct {
	Workers     uint64
	HostCPU     [16]uint16
	Ports       uint32
	DMA         uint32
	PortWorkers [2]uint64
	RXWorkers   [2]uint64
	TXWorkers   [2]uint64
}

// Config mirrors uk_config_t (96 bytes).
type Config struct {
	ABIVersion  uint32
	NrCPUs      uint32
	MemoryBytes uint64
	KernelPath  *byte
	InitrdPath  *byte
	InitrdBytes *byte
	InitrdLen   uint64
	Cmdline     *byte
	Ops         *HostOps
	Flags       uint32
	Reserved    uint32
	BootSpec    *byte
	BootSpecLen uint64
	DPDK        *DPDKConfig
}

// Memory and config flag constants from include/unkernel.h.
const (
	MaxMemoryBytes         uint64 = 64 * 1024 * 1024 * 1024
	CfgFlagForceHighArena  uint32 = 1 << 0
	CfgFlagNoPageReporting uint32 = 1 << 1
	CfgFlagCIdleWait       uint32 = 1 << 2
	CfgFlagNativeOnly      uint32 = 1 << 3
	CfgFlagNativeStage     uint32 = 1 << 4
	CfgFlagBPFJIT          uint32 = 1 << 5
	CfgFlagHuge2M          uint32 = 1 << 7
	CfgFlagHuge512M        uint32 = 1 << 8
	CfgFlagHuge1G          uint32 = 1 << 9
	CfgFlagTHP             uint32 = 1 << 10
)

// Linux negative errno values returned across the device/host ABI.
const (
	ErrnoEIO        int64 = -5
	ErrnoEFAULT     int64 = -14
	ErrnoEBUSY      int64 = -16
	ErrnoENODEV     int64 = -19
	ErrnoEINVAL     int64 = -22
	ErrnoEROFS      int64 = -30
	ErrnoENOSYS     int64 = -38
	ErrnoEOPNOTSUPP int64 = -95
)

// Host IRQ bit indices in wasm_host_irqs.
const (
	IRQConsole    uint32 = 1
	IRQNet        uint32 = 2
	IRQBlock      uint32 = 3
	IRQSync       uint32 = 4
	IRQInput      uint32 = 5
	IRQVsock      uint32 = 6
	IRQShm        uint32 = 7
	IRQSnapshot   uint32 = 8
	IRQVirtio     uint32 = 10
	IRQDropCaches uint32 = 11
)

// Handlers receives callbacks invoked by libunkernel on CPU 0's Central Stack
// (except OnNotify, which may be called from any secondary CPU or host thread).
type Handlers interface {
	OnNotify()
	OnConsoleWrite(srcGPA, length uint64) int64
	OnConsoleRead(dstGPA, length uint64) int64
	OnConsoleSize() uint32
	OnPanicWrite(srcGPA, length uint64)
	OnDeviceCall(req *DeviceReq) int32
	OnCallbackPanic(callback string, recovered any, stack []byte)
}
