// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package abi

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../include
#cgo ios CFLAGS: -DUK_IOS
#cgo linux LDFLAGS: -ldl
#include <stdlib.h>
#include "bridge_unix.h"
*/
import "C"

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

// Library wraps a process-resident libunkernel.so/.dylib loaded dynamically via dlopen.
type Library struct {
	path string
	raw  C.uk_unix_lib_t
}

var (
	libMu      sync.Mutex
	loadedLibs = make(map[string]*Library)
)

// GetCurrentThreadID returns the calling OS thread ID (Linux gettid / macOS pthread_threadid_np).
func GetCurrentThreadID() uint32 {
	return uint32(C.uk_unix_current_tid())
}

func defaultLibFilename() string {
	if runtime.GOOS == "darwin" {
		return "libunkernel.dylib"
	}
	return "libunkernel.so"
}

// FindDefaultDLL locates libunkernel.so/.dylib using UNKERNEL_SO / UNKERNEL_DLL,
// executable dir, or walking parent directories for native/build/unix/Release/libunkernel.so.
func FindDefaultDLL() string {
	if env := os.Getenv("UNKERNEL_SO"); env != "" {
		return env
	}
	if env := os.Getenv("UNKERNEL_DLL"); env != "" {
		return env
	}
	libName := defaultLibFilename()
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), libName)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for {
			for _, rel := range []string{
				filepath.Join("native", "build", "unix", "Release", libName),
				filepath.Join("native", "build", "unix", "Debug", libName),
				filepath.Join("native", "build", "unix", libName),
			} {
				cand := filepath.Join(dir, rel)
				if _, err := os.Stat(cand); err == nil {
					return cand
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return libName
}

// Load loads libunkernel.so/.dylib and keeps it resident for the process lifetime.
func Load(dllPath string) (*Library, error) {
	if runtime.GOOS == "ios" {
		dllPath = "static"
	} else if dllPath == "" {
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

	cPath := C.CString(dllPath)
	defer C.free(unsafe.Pointer(cPath))

	var raw C.uk_unix_lib_t
	var errBuf [512]C.char
	if C.uk_unix_load(cPath, &raw, &errBuf[0], C.size_t(len(errBuf))) != 0 {
		return nil, fmt.Errorf("load %s: %s", dllPath, C.GoString(&errBuf[0]))
	}

	lib := &Library{
		path: dllPath,
		raw:  raw,
	}
	loadedLibs[dllPath] = lib
	return lib, nil
}

// Path returns the resolved path of the loaded shared library.
func (l *Library) Path() string { return l.path }

// --- Process-wide static callback dispatch & integer VM ID table ---

var (
	vmTableMu sync.RWMutex
	vmTable   = make(map[uintptr]Handlers)
	nextVMID  atomic.Uint64
)

// RegisterHandler assigns a unique non-zero integer VM ID to h.
// Never pass Go pointers directly across the FFI boundary; pass this ID as user_data.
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
	traceCallback()
	vmTableMu.RLock()
	h := vmTable[id]
	vmTableMu.RUnlock()
	return h
}

//export ukGoNotify
func ukGoNotify(ud C.uintptr_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			h.OnCallbackPanic("notify", r, debug.Stack())
		}
	}()
	h.OnNotify()
}

//export ukGoConsoleWrite
func ukGoConsoleWrite(ud C.uintptr_t, srcGPA C.uint64_t, length C.uint64_t) (ret C.int64_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return C.int64_t(length)
	}
	defer func() {
		if r := recover(); r != nil {
			h.OnCallbackPanic("console_write", r, debug.Stack())
			ret = C.int64_t(ErrnoEIO)
		}
	}()
	return C.int64_t(h.OnConsoleWrite(uint64(srcGPA), uint64(length)))
}

//export ukGoConsoleRead
func ukGoConsoleRead(ud C.uintptr_t, dstGPA C.uint64_t, length C.uint64_t) (ret C.int64_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return 0
	}
	defer func() {
		if r := recover(); r != nil {
			h.OnCallbackPanic("console_read", r, debug.Stack())
			ret = C.int64_t(ErrnoEIO)
		}
	}()
	return C.int64_t(h.OnConsoleRead(uint64(dstGPA), uint64(length)))
}

//export ukGoConsoleSize
func ukGoConsoleSize(ud C.uintptr_t) (ret C.uint32_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return C.uint32_t((24 << 16) | 80)
	}
	defer func() {
		if r := recover(); r != nil {
			h.OnCallbackPanic("console_size", r, debug.Stack())
			ret = C.uint32_t((24 << 16) | 80)
		}
	}()
	return C.uint32_t(h.OnConsoleSize())
}

//export ukGoPanicWrite
func ukGoPanicWrite(ud C.uintptr_t, srcGPA C.uint64_t, length C.uint64_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			h.OnCallbackPanic("panic_write", r, debug.Stack())
		}
	}()
	h.OnPanicWrite(uint64(srcGPA), uint64(length))
}

//export ukGoDeviceCall
func ukGoDeviceCall(ud C.uintptr_t, reqPtr C.uintptr_t) (ret C.int32_t) {
	h := lookupHandler(uintptr(ud))
	if h == nil {
		return C.int32_t(ErrnoENODEV)
	}
	if reqPtr == 0 {
		return C.int32_t(ErrnoEFAULT)
	}
	// reqPtr points to struct uk_device_req inside C-allocated guest Arena memory.
	p := uintptr(reqPtr)
	req := *(**DeviceReq)(unsafe.Pointer(&p))
	defer func() {
		if r := recover(); r != nil {
			req.Result = ErrnoEIO
			h.OnCallbackPanic("device_call", r, debug.Stack())
			ret = C.int32_t(ErrnoEIO)
		}
	}()
	return C.int32_t(h.OnDeviceCall(req))
}

// DefaultHostOps builds a HostOps carrying the VM ID for Create().
// ClockMonotonic, ClockRealtime, and RandomGet stay 0 (NULL) to use
// libunkernel.so's native POSIX/Linux fast paths.
func DefaultHostOps(vmID uintptr) HostOps {
	return HostOps{
		UserData: vmID,
	}
}

// Create calls uk_create and returns the opaque uk_vm_t handle.
func (l *Library) Create(p CreateParams) (uintptr, error) {
	if p.KernelPath == "" {
		return 0, errors.New("kernel path is required")
	}

	cKernel := C.CString(p.KernelPath)
	defer C.free(unsafe.Pointer(cKernel))

	var cInitrdPath *C.char
	if p.InitrdPath != "" {
		cInitrdPath = C.CString(p.InitrdPath)
		defer C.free(unsafe.Pointer(cInitrdPath))
	}

	var cInitrdBytes *C.uint8_t
	var cInitrdLen C.uint64_t
	if len(p.InitrdBytes) > 0 {
		buf := C.CBytes(p.InitrdBytes)
		defer C.free(buf)
		cInitrdBytes = (*C.uint8_t)(buf)
		cInitrdLen = C.uint64_t(len(p.InitrdBytes))
	}

	var bootSpec *C.uint8_t
	if len(p.BootSpec) != 0 {
		data := C.CBytes(p.BootSpec)
		defer C.free(data)
		bootSpec = (*C.uint8_t)(data)
	}

	var cCmdline *C.char
	if p.Cmdline != "" {
		cCmdline = C.CString(p.Cmdline)
		defer C.free(unsafe.Pointer(cCmdline))
	}

	var errBuf [512]C.char
	var exports *C.uk_file_export_t
	var network C.int
	if p.Syscalls.Enabled() {
		if p.Syscalls.Network {
			network = 1
		}
		if n := len(p.Syscalls.Exports); n > 0 {
			exports = (*C.uk_file_export_t)(C.calloc(C.size_t(n), C.sizeof_uk_file_export_t))
			if exports == nil {
				return 0, errors.New("cannot allocate file exports")
			}
			defer C.free(unsafe.Pointer(exports))
			list := unsafe.Slice(exports, n)
			for i, exp := range p.Syscalls.Exports {
				list[i].id = C.uint64_t(exp.ID)
				list[i].host_path = C.CString(exp.Path)
				defer C.free(unsafe.Pointer(list[i].host_path))
				if exp.ReadOnly {
					list[i].read_only = C.UK_FILE_EXPORT_READ_ONLY
				}
				if exp.NativeExec {
					list[i].read_only |= C.UK_FILE_EXPORT_NATIVE_EXEC
				}
				if exp.RootFS {
					list[i].read_only |= C.UK_FILE_EXPORT_ROOTFS
				}
				if exp.RootlessMap {
					list[i].read_only |= C.UK_FILE_EXPORT_ROOTLESS_MAP
				}
			}
		}
	}
	vm := C.uk_unix_create(
		&l.raw,
		network, exports, C.uint32_t(len(p.Syscalls.Exports)),
		C.uint32_t(p.NrCPUs),
		C.uint64_t(p.MemoryBytes),
		cKernel,
		cInitrdPath,
		cInitrdBytes,
		cInitrdLen,
		bootSpec, C.uint64_t(len(p.BootSpec)),
		cCmdline,
		C.uintptr_t(p.Ops.UserData),
		C.uint32_t(p.Flags),
		(*C.uk_dpdk_config_t)(unsafe.Pointer(p.DPDK)),
		&errBuf[0],
		C.uint64_t(len(errBuf)),
	)
	if vm == 0 {
		msg := C.GoString(&errBuf[0])
		if msg == "" {
			msg = "uk_create failed"
		}
		return 0, errors.New(msg)
	}
	for _, lib := range p.Syscalls.NativeLibs {
		host, target := C.CString(lib.Host), C.CString(lib.Target)
		rc := C.uk_unix_add_native_lib(&l.raw, vm, host, target)
		C.free(unsafe.Pointer(host))
		C.free(unsafe.Pointer(target))
		if rc < 0 {
			l.Destroy(uintptr(vm))
			return 0, fmt.Errorf("native-lib %q at %q: %w", lib.Host, lib.Target, syscall.Errno(-rc))
		}
	}
	return uintptr(vm), nil
}

// RequestStop calls uk_request_stop (thread-safe).
func (l *Library) RequestStop(vm uintptr) {
	if vm == 0 {
		return
	}
	C.uk_unix_request_stop(&l.raw, C.uintptr_t(vm))
}

// Destroy calls uk_destroy.
func (l *Library) Destroy(vm uintptr) {
	if vm == 0 {
		return
	}
	C.uk_unix_destroy(&l.raw, C.uintptr_t(vm))
}

// ArenaRetain calls uk_arena_retain and returns the raw base address, size, rwStart, and zero-copy byte slice.
func (l *Library) ArenaRetain(vm uintptr) (base uintptr, size uint64, rwStart uint64, mem []byte, err error) {
	if vm == 0 {
		return 0, 0, 0, nil, errors.New("nil vm handle")
	}
	var cSize, cRW C.uint64_t
	r := uintptr(C.uk_unix_arena_retain(&l.raw, C.uintptr_t(vm), &cSize, &cRW))
	size = uint64(cSize)
	rwStart = uint64(cRW)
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
	C.uk_unix_arena_release(&l.raw, C.uintptr_t(base))
}

// ArenaRetainRWSlice calls uk_arena_retain_rw_slice for a bounds-checked RW subslice.
func (l *Library) ArenaRetainRWSlice(vm uintptr, offset, length uint64) (slice []byte, handle uintptr, err error) {
	if vm == 0 || length == 0 {
		return nil, 0, errors.New("invalid rw slice request")
	}
	var cHandle C.uintptr_t
	r := uintptr(C.uk_unix_arena_retain_rw_slice(&l.raw, C.uintptr_t(vm), C.uint64_t(offset), C.uint64_t(length), &cHandle))
	handle = uintptr(cHandle)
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
	C.uk_unix_arena_release_handle(&l.raw, C.uintptr_t(handle))
}

// IRQWordOffset returns __pa(&wasm_host_irqs) once registered by the guest kernel.
func (l *Library) IRQWordOffset(vm uintptr) uint64 {
	if vm == 0 {
		return 0
	}
	return uint64(C.uk_unix_irq_word_offset(&l.raw, C.uintptr_t(vm)))
}

// LinuxBanner returns the guest kernel banner string if registered.
func (l *Library) LinuxBanner(vm uintptr) string {
	if vm == 0 {
		return ""
	}
	p := C.uk_unix_linux_banner(&l.raw, C.uintptr_t(vm))
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

// ResumeOut drives CPU 0 via uk_resume_out (must be called on CPU 0's locked OS thread).
func (l *Library) ResumeOut(vm uintptr) Exit {
	if vm == 0 {
		return Exit{Kind: uint32(ExitError), ExitCode: -1}
	}
	var cOut C.uk_exit_t
	C.uk_unix_resume_out(&l.raw, C.uintptr_t(vm), &cOut)
	return Exit{
		Kind:      uint32(cOut.kind),
		ExitCode:  int32(cOut.exit_code),
		TimeoutNS: int64(cOut.timeout_ns),
	}
}

// RaiseIRQMask atomically ORs irqMask into wasm_host_irqs and notifies CPU 0.
func (l *Library) RaiseIRQMask(vm uintptr, irqMask uint32) {
	if vm == 0 || irqMask == 0 {
		return
	}
	C.uk_unix_raise_irq_mask(&l.raw, C.uintptr_t(vm), C.uint32_t(irqMask))
}

// AtomicLoadU16 performs an acquire atomic 16-bit load at guest GPA.
func (l *Library) AtomicLoadU16(vm uintptr, gpa uint64) uint16 {
	return uint16(C.uk_unix_atomic_load_u16(&l.raw, C.uintptr_t(vm), C.uint64_t(gpa)))
}

// AtomicStoreU16 performs a release atomic 16-bit store at guest GPA.
func (l *Library) AtomicStoreU16(vm uintptr, gpa uint64, val uint16) {
	C.uk_unix_atomic_store_u16(&l.raw, C.uintptr_t(vm), C.uint64_t(gpa), C.uint16_t(val))
}

// AtomicLoadU32 performs an acquire atomic 32-bit load at guest GPA.
func (l *Library) AtomicLoadU32(vm uintptr, gpa uint64) uint32 {
	return uint32(C.uk_unix_atomic_load_u32(&l.raw, C.uintptr_t(vm), C.uint64_t(gpa)))
}

// AtomicStoreU32 performs a release atomic 32-bit store at guest GPA.
func (l *Library) AtomicStoreU32(vm uintptr, gpa uint64, val uint32) {
	C.uk_unix_atomic_store_u32(&l.raw, C.uintptr_t(vm), C.uint64_t(gpa), C.uint32_t(val))
}

// AtomicAndU32 performs an atomic bitwise AND at guest GPA and returns the previous value.
func (l *Library) AtomicAndU32(vm uintptr, gpa uint64, mask uint32) uint32 {
	return uint32(C.uk_unix_atomic_and_u32(&l.raw, C.uintptr_t(vm), C.uint64_t(gpa), C.uint32_t(mask)))
}
