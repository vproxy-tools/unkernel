// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package abi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Library wraps a process-resident libunkernel.dll loaded via LazyDLL (zero cgo).
type Library struct {
	path string

	pCreate             *syscall.LazyProc
	pCreateWithSyscalls *syscall.LazyProc
	pInitAll            *syscall.LazyProc
	pRequestStop        *syscall.LazyProc
	pDestroy            *syscall.LazyProc
	pArenaRetain        *syscall.LazyProc
	pArenaRelease       *syscall.LazyProc
	pArenaRetainRWSlice *syscall.LazyProc
	pArenaReleaseHandle *syscall.LazyProc
	pIRQWordOffset      *syscall.LazyProc
	pLinuxBanner        *syscall.LazyProc
	pResumeOut          *syscall.LazyProc
	pRaiseIRQMask       *syscall.LazyProc
	pAtomicLoadU16      *syscall.LazyProc
	pAtomicStoreU16     *syscall.LazyProc
	pAtomicLoadU32      *syscall.LazyProc
	pAtomicStoreU32     *syscall.LazyProc
	pAtomicAndU32       *syscall.LazyProc
}

var (
	libMu      sync.Mutex
	loadedLibs = make(map[string]*Library)

	k32            = syscall.NewLazyDLL("kernel32.dll")
	pGetCurrentTID = k32.NewProc("GetCurrentThreadId")
)

// GetCurrentThreadID returns the calling Win32 OS thread ID.
func GetCurrentThreadID() uint32 {
	r, _, _ := pGetCurrentTID.Call()
	return uint32(r)
}

// FindDefaultDLL locates libunkernel.dll using UNKERNEL_DLL, executable dir,
// or walking parent directories for native/build/win64/Release/libunkernel.dll.
func FindDefaultDLL() string {
	if env := os.Getenv("UNKERNEL_DLL"); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "libunkernel.dll")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for {
			cand := filepath.Join(dir, "native", "build", "win64", "Release", "libunkernel.dll")
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "libunkernel.dll"
}

// Load loads libunkernel.dll and keeps it resident for the process lifetime.
func Load(dllPath string) (*Library, error) {
	if dllPath == "" {
		dllPath = FindDefaultDLL()
	}
	if abs, err := filepath.Abs(dllPath); err == nil {
		if _, err := os.Stat(abs); err == nil {
			dllPath = abs
		}
	}

	libMu.Lock()
	defer libMu.Unlock()

	if lib, ok := loadedLibs[dllPath]; ok {
		return lib, nil
	}

	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load %s: %w", dllPath, err)
	}

	lib := &Library{
		path:                dllPath,
		pCreateWithSyscalls: dll.NewProc("uk_create_with_syscalls"),
		pInitAll:            dll.NewProc("uk_host_syscalls_init_all"),
		pCreate:             dll.NewProc("uk_create"),
		pRequestStop:        dll.NewProc("uk_request_stop"),
		pDestroy:            dll.NewProc("uk_destroy"),
		pArenaRetain:        dll.NewProc("uk_arena_retain"),
		pArenaRelease:       dll.NewProc("uk_arena_release"),
		pArenaRetainRWSlice: dll.NewProc("uk_arena_retain_rw_slice"),
		pArenaReleaseHandle: dll.NewProc("uk_arena_release_handle"),
		pIRQWordOffset:      dll.NewProc("uk_irq_word_offset"),
		pLinuxBanner:        dll.NewProc("uk_linux_banner"),
		pResumeOut:          dll.NewProc("uk_resume_out"),
		pRaiseIRQMask:       dll.NewProc("uk_raise_irq_mask"),
		pAtomicLoadU16:      dll.NewProc("uk_atomic_load_u16"),
		pAtomicStoreU16:     dll.NewProc("uk_atomic_store_u16"),
		pAtomicLoadU32:      dll.NewProc("uk_atomic_load_u32"),
		pAtomicStoreU32:     dll.NewProc("uk_atomic_store_u32"),
		pAtomicAndU32:       dll.NewProc("uk_atomic_and_u32"),
	}

	required := []*syscall.LazyProc{
		lib.pCreate, lib.pCreateWithSyscalls, lib.pInitAll, lib.pRequestStop, lib.pDestroy,
		lib.pArenaRetain, lib.pArenaRelease,
		lib.pArenaRetainRWSlice, lib.pArenaReleaseHandle,
		lib.pIRQWordOffset, lib.pLinuxBanner,
		lib.pResumeOut, lib.pRaiseIRQMask,
		lib.pAtomicLoadU16, lib.pAtomicStoreU16,
		lib.pAtomicLoadU32, lib.pAtomicStoreU32, lib.pAtomicAndU32,
	}
	for _, p := range required {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("resolve %s in %s: %w", p.Name, dllPath, err)
		}
	}

	loadedLibs[dllPath] = lib
	return lib, nil
}

// Path returns the resolved path of the loaded DLL.
func (l *Library) Path() string { return l.path }

// --- Process-wide static syscall.NewCallback registration & integer VM ID table ---

var (
	vmTableMu sync.RWMutex
	vmTable   = make(map[uintptr]Handlers)
	nextVMID  atomic.Uint64

	cbOnce         sync.Once
	cbNotify       uintptr
	cbConsoleWrite uintptr
	cbConsoleRead  uintptr
	cbConsoleSize  uintptr
	cbPanicWrite   uintptr
	cbDeviceCall   uintptr
)

// RegisterHandler assigns a unique non-zero integer VM ID to h.
// Never pass Go pointers directly across the DLL boundary; pass this ID as user_data.
func RegisterHandler(h Handlers) uintptr {
	id := uintptr(nextVMID.Add(1))
	vmTableMu.Lock()
	vmTable[id] = h
	vmTableMu.Unlock()
	return id
}

// UnregisterHandler removes the VM ID after uk_destroy has completed.
func UnregisterHandler(id uintptr) {
	vmTableMu.Lock()
	delete(vmTable, id)
	vmTableMu.Unlock()
}

func lookupHandler(id uintptr) Handlers {
	vmTableMu.RLock()
	h := vmTable[id]
	vmTableMu.RUnlock()
	return h
}

func int64ToUintptr(v int64) uintptr {
	return uintptr(uint64(v))
}

func initStaticCallbacks() {
	cbOnce.Do(func() {
		cbNotify = syscall.NewCallback(func(ud uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return 0
			}
			defer func() {
				if r := recover(); r != nil {
					h.OnCallbackPanic("notify", r, debug.Stack())
					ret = 0
				}
			}()
			h.OnNotify()
			return 0
		})

		cbConsoleWrite = syscall.NewCallback(func(ud, srcGPA, length uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return length
			}
			defer func() {
				if r := recover(); r != nil {
					h.OnCallbackPanic("console_write", r, debug.Stack())
					ret = int64ToUintptr(ErrnoEIO)
				}
			}()
			return int64ToUintptr(h.OnConsoleWrite(uint64(srcGPA), uint64(length)))
		})

		cbConsoleRead = syscall.NewCallback(func(ud, dstGPA, length uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return 0
			}
			defer func() {
				if r := recover(); r != nil {
					h.OnCallbackPanic("console_read", r, debug.Stack())
					ret = int64ToUintptr(ErrnoEIO)
				}
			}()
			return int64ToUintptr(h.OnConsoleRead(uint64(dstGPA), uint64(length)))
		})

		cbConsoleSize = syscall.NewCallback(func(ud uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return uintptr((24 << 16) | 80)
			}
			defer func() {
				if r := recover(); r != nil {
					h.OnCallbackPanic("console_size", r, debug.Stack())
					ret = uintptr((24 << 16) | 80)
				}
			}()
			return uintptr(h.OnConsoleSize())
		})

		cbPanicWrite = syscall.NewCallback(func(ud, srcGPA, length uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return 0
			}
			defer func() {
				if r := recover(); r != nil {
					h.OnCallbackPanic("panic_write", r, debug.Stack())
					ret = 0
				}
			}()
			h.OnPanicWrite(uint64(srcGPA), uint64(length))
			return 0
		})

		cbDeviceCall = syscall.NewCallback(func(ud, reqPtr uintptr) (ret uintptr) {
			h := lookupHandler(ud)
			if h == nil {
				return int64ToUintptr(ErrnoENODEV)
			}
			if reqPtr == 0 {
				return int64ToUintptr(ErrnoEFAULT)
			}
			// reqPtr points to a struct uk_device_req inside C-allocated guest arena memory.
			req := *(**DeviceReq)(unsafe.Pointer(&reqPtr))
			defer func() {
				if r := recover(); r != nil {
					req.Result = ErrnoEIO
					h.OnCallbackPanic("device_call", r, debug.Stack())
					ret = int64ToUintptr(ErrnoEIO)
				}
			}()
			return int64ToUintptr(int64(h.OnDeviceCall(req)))
		})
	})
}

// DefaultHostOps builds a uk_host_ops_t wired to the static callbacks for vmID.
// ClockMonotonic, ClockRealtime, and RandomGet are left 0 (NULL) to use
// libunkernel.dll's native Win32 fast paths.
func DefaultHostOps(vmID uintptr) HostOps {
	initStaticCallbacks()
	return HostOps{
		UserData:     vmID,
		Notify:       cbNotify,
		ConsoleWrite: cbConsoleWrite,
		ConsoleRead:  cbConsoleRead,
		ConsoleSize:  cbConsoleSize,
		PanicWrite:   cbPanicWrite,
		DeviceCall:   cbDeviceCall,
	}
}

func cStringBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

func cStringFromBuf(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// CreateParams holds Go-friendly parameters for uk_create.
type CreateParams struct {
	Syscalls    Syscalls
	NrCPUs      uint32
	MemoryBytes uint64
	KernelPath  string
	InitrdPath  string
	InitrdBytes []byte
	Cmdline     string
	Ops         HostOps
	Flags       uint32
}

// Create calls uk_create and returns the opaque uk_vm_t handle.
func (l *Library) Create(p CreateParams) (uintptr, error) {
	if p.KernelPath == "" {
		return 0, errors.New("kernel path is required")
	}
	kPath := cStringBytes(p.KernelPath)
	var iPath []byte
	var iPathPtr *byte
	if p.InitrdPath != "" {
		iPath = cStringBytes(p.InitrdPath)
		iPathPtr = &iPath[0]
	}
	var iBytesPtr *byte
	var iBytesLen uint64
	if len(p.InitrdBytes) > 0 {
		iBytesPtr = &p.InitrdBytes[0]
		iBytesLen = uint64(len(p.InitrdBytes))
	}
	var cmdBytes []byte
	var cmdPtr *byte
	if p.Cmdline != "" {
		cmdBytes = cStringBytes(p.Cmdline)
		cmdPtr = &cmdBytes[0]
	}

	ops := p.Ops
	cfg := Config{
		ABIVersion:  PublicABIVersion,
		NrCPUs:      p.NrCPUs,
		MemoryBytes: p.MemoryBytes,
		KernelPath:  &kPath[0],
		InitrdPath:  iPathPtr,
		InitrdBytes: iBytesPtr,
		InitrdLen:   iBytesLen,
		Cmdline:     cmdPtr,
		Ops:         &ops,
		Flags:       p.Flags,
	}

	errBuf := make([]byte, 512)
	var vm uintptr
	if p.Syscalls.Enabled() {
		var err error
		vm, err = l.createSyscalls(&cfg, p.Syscalls, errBuf)
		if err != nil {
			return 0, err
		}
	} else {
		vm, _, _ = l.pCreate.Call(uintptr(unsafe.Pointer(&cfg)), uintptr(unsafe.Pointer(&errBuf[0])), uintptr(len(errBuf)))
	}
	runtime.KeepAlive(kPath)
	runtime.KeepAlive(iPath)
	runtime.KeepAlive(p.InitrdBytes)
	runtime.KeepAlive(cmdBytes)
	runtime.KeepAlive(&ops)
	runtime.KeepAlive(&cfg)
	runtime.KeepAlive(errBuf)

	if vm == 0 {
		msg := cStringFromBuf(errBuf)
		if msg == "" {
			msg = "uk_create failed"
		}
		return 0, errors.New(msg)
	}
	return vm, nil
}

// RequestStop calls uk_request_stop (thread-safe).
func (l *Library) RequestStop(vm uintptr) {
	if vm == 0 {
		return
	}
	l.pRequestStop.Call(vm)
}

// Destroy calls uk_destroy.
func (l *Library) Destroy(vm uintptr) {
	if vm == 0 {
		return
	}
	l.pDestroy.Call(vm)
}

// ArenaRetain calls uk_arena_retain and returns the raw base address, size, rwStart, and zero-copy byte slice.
func (l *Library) ArenaRetain(vm uintptr) (base uintptr, size uint64, rwStart uint64, mem []byte, err error) {
	if vm == 0 {
		return 0, 0, 0, nil, errors.New("nil vm handle")
	}
	r, _, _ := l.pArenaRetain.Call(
		vm,
		uintptr(unsafe.Pointer(&size)),
		uintptr(unsafe.Pointer(&rwStart)),
	)
	if r == 0 || size == 0 {
		return 0, 0, 0, nil, errors.New("uk_arena_retain returned NULL")
	}
	basePtr := *(**byte)(unsafe.Pointer(&r))
	mem = unsafe.Slice(basePtr, int(size))
	return r, size, rwStart, mem, nil
}

// ArenaRelease calls uk_arena_release on the base address previously retained.
func (l *Library) ArenaRelease(base uintptr) {
	if base == 0 {
		return
	}
	l.pArenaRelease.Call(base)
}

// ArenaRetainRWSlice calls uk_arena_retain_rw_slice for a bounds-checked RW subslice.
func (l *Library) ArenaRetainRWSlice(vm uintptr, offset, length uint64) (slice []byte, handle uintptr, err error) {
	if vm == 0 || length == 0 {
		return nil, 0, errors.New("invalid rw slice request")
	}
	r, _, _ := l.pArenaRetainRWSlice.Call(
		vm,
		uintptr(offset),
		uintptr(length),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r == 0 || handle == 0 {
		return nil, 0, fmt.Errorf("rw slice [%#x..%#x) rejected by arena bounds", offset, offset+length)
	}
	ptr := *(**byte)(unsafe.Pointer(&r))
	return unsafe.Slice(ptr, int(length)), handle, nil
}

// ArenaReleaseHandle releases a handle obtained from ArenaRetainRWSlice.
func (l *Library) ArenaReleaseHandle(handle uintptr) {
	if handle == 0 {
		return
	}
	l.pArenaReleaseHandle.Call(handle)
}

// IRQWordOffset returns __pa(&wasm_host_irqs) once registered by the guest kernel.
func (l *Library) IRQWordOffset(vm uintptr) uint64 {
	if vm == 0 {
		return 0
	}
	r, _, _ := l.pIRQWordOffset.Call(vm)
	return uint64(r)
}

// LinuxBanner returns the guest kernel banner string if registered.
func (l *Library) LinuxBanner(vm uintptr) string {
	if vm == 0 {
		return ""
	}
	r, _, _ := l.pLinuxBanner.Call(vm)
	if r == 0 {
		return ""
	}
	ptr := *(**byte)(unsafe.Pointer(&r))
	raw := unsafe.Slice(ptr, 512)
	return cStringFromBuf(raw)
}

// ResumeOut drives CPU 0 via uk_resume_out (must be called on CPU 0's locked OS thread).
func (l *Library) ResumeOut(vm uintptr) Exit {
	var out Exit
	if vm == 0 {
		out.Kind = uint32(ExitError)
		out.ExitCode = -1
		return out
	}
	l.pResumeOut.Call(vm, uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&out)
	return out
}

// RaiseIRQMask atomically ORs irqMask into wasm_host_irqs and notifies CPU 0.
func (l *Library) RaiseIRQMask(vm uintptr, irqMask uint32) {
	if vm == 0 || irqMask == 0 {
		return
	}
	l.pRaiseIRQMask.Call(vm, uintptr(irqMask))
}

// AtomicLoadU16 performs an acquire atomic 16-bit load at guest GPA.
func (l *Library) AtomicLoadU16(vm uintptr, gpa uint64) uint16 {
	r, _, _ := l.pAtomicLoadU16.Call(vm, uintptr(gpa))
	return uint16(r)
}

// AtomicStoreU16 performs a release atomic 16-bit store at guest GPA.
func (l *Library) AtomicStoreU16(vm uintptr, gpa uint64, val uint16) {
	l.pAtomicStoreU16.Call(vm, uintptr(gpa), uintptr(val))
}

// AtomicLoadU32 performs an acquire atomic 32-bit load at guest GPA.
func (l *Library) AtomicLoadU32(vm uintptr, gpa uint64) uint32 {
	r, _, _ := l.pAtomicLoadU32.Call(vm, uintptr(gpa))
	return uint32(r)
}

// AtomicStoreU32 performs a release atomic 32-bit store at guest GPA.
func (l *Library) AtomicStoreU32(vm uintptr, gpa uint64, val uint32) {
	l.pAtomicStoreU32.Call(vm, uintptr(gpa), uintptr(val))
}

// AtomicAndU32 performs an atomic bitwise AND at guest GPA and returns the previous value.
func (l *Library) AtomicAndU32(vm uintptr, gpa uint64, mask uint32) uint32 {
	r, _, _ := l.pAtomicAndU32.Call(vm, uintptr(gpa), uintptr(mask))
	return uint32(r)
}

// Matches uk_syscall.h on Win64. The runtime copies the configuration
// during creation.
type fileExport struct {
	id       uint64
	path     *byte
	readOnly uint32
}
type socketTable struct {
	size uint32
	ops  [15]uintptr
}
type fileTable struct {
	size, count uint32
	exports     *fileExport
	ops         [21]uintptr
}
type syscallTable struct {
	size                 uint32
	attach, stop, detach uintptr
	socket               *socketTable
	file                 *fileTable
}

func (l *Library) createSyscalls(cfg *Config, calls Syscalls, errBuf []byte) (uintptr, error) {
	var table syscallTable
	if rc, _, _ := l.pInitAll.Call(uintptr(unsafe.Pointer(&table))); int32(rc) != 0 {
		return 0, fmt.Errorf("uk_host_syscalls_init_all failed (%d)", int32(rc))
	}
	if table.socket == nil || table.socket.size != uint32(unsafe.Sizeof(*table.socket)) ||
		table.file == nil || table.file.size != uint32(unsafe.Sizeof(*table.file)) {
		return 0, errors.New("invalid built-in syscall table")
	}
	if !calls.Network {
		table.socket = nil
	}
	if len(calls.Exports) > 0 {
		files := *table.file
		exports := make([]fileExport, len(calls.Exports))
		for i, item := range calls.Exports {
			if item.NativeExec {
				return 0, errors.New("native execution requires a Linux host")
			}
			exports[i] = fileExport{id: item.ID, path: &cStringBytes(item.Path)[0]}
			if item.ReadOnly {
				exports[i].readOnly = 1
			}
		}
		files.exports = &exports[0]
		files.count = uint32(len(exports))
		table.file = &files
	} else {
		table.file = nil
	}
	vm, _, _ := l.pCreateWithSyscalls.Call(uintptr(unsafe.Pointer(cfg)), uintptr(unsafe.Pointer(&table)), uintptr(unsafe.Pointer(&errBuf[0])), uintptr(len(errBuf)))
	runtime.KeepAlive(&table)
	return vm, nil
}
