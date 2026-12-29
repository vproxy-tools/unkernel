// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"unkernel-host/internal/abi"
)

// KernelName selects the guest user ABI independently of the host ELF machine.
func KernelName(cpus int, nativeOnly bool) string {
	name := "vmlinux"
	if runtime.GOARCH == "amd64" && !nativeOnly {
		name += "-hybrid"
	}
	if cpus > 1 {
		name += "-smp"
	}
	return name + ".elf"
}

// ErrReentrantClose is returned if Close is called synchronously from inside
// a host callback running on CPU 0's Central Stack.
var ErrReentrantClose = errors.New("unkernel: cannot call Close synchronously inside a VM callback")

// ErrVMClosed is returned when an operation is attempted on a closing or closed VM.
var ErrVMClosed = errors.New("unkernel: vm is closed")

// ExitReason classifies how a VM terminated.
type ExitReason int

const (
	ExitPoweroff ExitReason = iota + 1
	ExitHalt
	ExitReboot
	ExitPanic
	ExitStopped
	ExitError
)

func (r ExitReason) String() string {
	switch r {
	case ExitPoweroff:
		return "poweroff"
	case ExitHalt:
		return "halt"
	case ExitReboot:
		return "reboot"
	case ExitPanic:
		return "panic"
	case ExitStopped:
		return "stopped"
	case ExitError:
		return "error"
	default:
		return "unknown"
	}
}

// ExitResult describes the terminal outcome of a VM run.
type ExitResult struct {
	Reason   ExitReason
	Code     int32
	Err      error
	PanicLog string
}

// DeviceHandler handles a single uk_device_req_t synchronously on CPU 0's Central Stack.
// Returning 0 tells libunkernel to forward req.Result (64-bit) to the guest;
// returning a negative errno overrides the guest return value.
type DeviceHandler func(vm *VM, req *abi.DeviceReq) int32

// Options configures a runtime VM instance.
type Options struct {
	Syscalls             abi.Syscalls
	DLLPath              string
	KernelPath           string
	InitrdPath           string
	InitrdBytes          []byte
	BootSpec             []byte
	Cmdline              string
	MemoryBytes          uint64
	HugePages            string
	CPUs                 uint32
	DPDK                 *abi.DPDKConfig
	ForceHighArena       bool
	AllowBPFJIT          bool
	DisablePageReporting bool
	NativeOnly           bool
	ConsoleOut           io.Writer
	OnConsoleOutput      func([]byte)
	OnPanicOutput        func([]byte)
	ConsoleRows          uint16
	ConsoleCols          uint16
	DeviceHandlers       map[uint32]DeviceHandler
	BeforeBoot           func(*VM)
}

// VM owns one libunkernel instance, its CPU 0 OS thread loop, refcounted Arena,
// console buffers, and device dispatch table.
type VM struct {
	lib    *abi.Library
	vmID   uintptr
	handle uintptr

	arenaBase    uintptr
	arenaSize    uint64
	arenaRWStart uint64
	arena        []byte

	ctx        context.Context
	cancel     context.CancelFunc
	stopCh     chan struct{}
	stopOnce   sync.Once
	notifyCh   chan struct{}
	cpu0Done   chan struct{}
	cpu0TID    atomic.Uint32
	inCallback atomic.Bool

	closing       atomic.Bool
	callerStopped atomic.Bool
	exited        atomic.Bool
	irqsDisabled  atomic.Bool

	irqWordOffset atomic.Uint64
	pendingIRQs   atomic.Uint32
	bannerOnce    sync.Once
	banner        atomic.Value // string

	consoleMu      sync.Mutex
	consoleIn      []byte
	consoleOut     io.Writer
	onConsoleOut   func([]byte)
	onPanicOut     func([]byte)
	panicBuf       bytes.Buffer
	consoleSizeVal atomic.Uint32

	devMu      sync.RWMutex
	devHandler map[uint32]DeviceHandler

	stopHooksMu sync.Mutex
	stopHooks   []func()

	cbErrMu     sync.Mutex
	callbackErr error

	resultMu sync.Mutex
	result   ExitResult

	closeOnce sync.Once
}

func hugePageFlag(mode string) (uint32, error) {
	switch strings.ToLower(mode) {
	case "", "off":
		return 0, nil
	case "thp":
		return abi.CfgFlagTHP, nil
	case "2m":
		return abi.CfgFlagHuge2M, nil
	case "512m":
		return abi.CfgFlagHuge512M, nil
	case "1g":
		return abi.CfgFlagHuge1G, nil
	default:
		return 0, fmt.Errorf("unkernel: invalid hugepages %q (expected off, thp, 2M, 512M or 1G)", mode)
	}
}

// Start loads libunkernel (if not already loaded), creates the VM, retains its
// Arena, and launches the dedicated CPU 0 goroutine locked to an OS thread.
func Start(parentCtx context.Context, opts Options) (*VM, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if opts.KernelPath == "" {
		return nil, errors.New("unkernel: kernel path is required")
	}
	if opts.MemoryBytes == 0 {
		opts.MemoryBytes = 256 * 1024 * 1024
	}
	if opts.MemoryBytes > abi.MaxMemoryBytes {
		return nil, fmt.Errorf("unkernel: memory %d exceeds %d GiB limit", opts.MemoryBytes, abi.MaxMemoryBytes>>30)
	}
	if opts.CPUs == 0 {
		opts.CPUs = 1
	}

	pageFlag, err := hugePageFlag(opts.HugePages)
	if err != nil {
		return nil, err
	}
	lib, err := abi.Load(opts.DLLPath)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	rows := opts.ConsoleRows
	cols := opts.ConsoleCols
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}

	vm := &VM{
		lib:          lib,
		ctx:          ctx,
		cancel:       cancel,
		stopCh:       make(chan struct{}),
		notifyCh:     make(chan struct{}, 1),
		cpu0Done:     make(chan struct{}),
		consoleOut:   opts.ConsoleOut,
		onConsoleOut: opts.OnConsoleOutput,
		onPanicOut:   opts.OnPanicOutput,
		devHandler:   make(map[uint32]DeviceHandler, len(opts.DeviceHandlers)),
	}
	vm.consoleSizeVal.Store((uint32(rows) << 16) | uint32(cols))
	for id, fn := range opts.DeviceHandlers {
		if fn != nil {
			vm.devHandler[id] = fn
		}
	}

	vm.vmID = abi.RegisterHandler(vm)
	ops := abi.DefaultHostOps(vm.vmID)

	flags := abi.CfgFlagCIdleWait | pageFlag
	if opts.ForceHighArena {
		flags |= abi.CfgFlagForceHighArena
	}
	if opts.AllowBPFJIT {
		flags |= abi.CfgFlagBPFJIT
	}

	if opts.DisablePageReporting {
		flags |= abi.CfgFlagNoPageReporting
	}
	if opts.Syscalls.NativeStage {
		flags |= abi.CfgFlagNativeStage
	}
	if opts.NativeOnly {
		flags |= abi.CfgFlagNativeOnly
	}
	handle, err := lib.Create(abi.CreateParams{
		Syscalls:    opts.Syscalls,
		NrCPUs:      opts.CPUs,
		DPDK:        opts.DPDK,
		MemoryBytes: opts.MemoryBytes,
		KernelPath:  opts.KernelPath,
		InitrdPath:  opts.InitrdPath,
		InitrdBytes: opts.InitrdBytes,
		BootSpec:    opts.BootSpec,
		Cmdline:     opts.Cmdline,
		Ops:         ops,
		Flags:       flags,
	})
	if err != nil {
		abi.UnregisterHandler(vm.vmID)
		cancel()
		return nil, err
	}
	vm.handle = handle

	base, size, rwStart, mem, err := lib.ArenaRetain(handle)
	if err != nil {
		lib.Destroy(handle)
		abi.UnregisterHandler(vm.vmID)
		cancel()
		return nil, err
	}
	vm.arenaBase = base
	vm.arenaSize = size
	vm.arenaRWStart = rwStart
	vm.arena = mem

	if opts.BeforeBoot != nil {
		opts.BeforeBoot(vm)
	}

	stopCancelWatch := context.AfterFunc(ctx, func() {
		vm.requestStopByCaller()
	})

	go vm.cpu0Loop(stopCancelWatch)
	return vm, nil
}

// SetDeviceHandler installs or replaces a handler for a device ID.
func (vm *VM) SetDeviceHandler(deviceID uint32, h DeviceHandler) {
	vm.devMu.Lock()
	if h == nil {
		delete(vm.devHandler, deviceID)
	} else {
		vm.devHandler[deviceID] = h
	}
	vm.devMu.Unlock()
}

// RegisterStopHook adds a cleanup hook executed during Close() after CPU 0 has
// exited uk_resume_out and before uk_destroy(). Hooks run in LIFO order.
func (vm *VM) RegisterStopHook(fn func()) {
	if fn == nil {
		return
	}
	vm.stopHooksMu.Lock()
	vm.stopHooks = append(vm.stopHooks, fn)
	vm.stopHooksMu.Unlock()
}

// Context returns the VM's internal context, cancelled on Close().
func (vm *VM) Context() context.Context { return vm.ctx }

// IsClosing reports whether Close() has begun or the VM has exited.
func (vm *VM) IsClosing() bool {
	return vm.closing.Load() || vm.exited.Load()
}

// ArenaBase returns the host virtual address of the guest RAM arena.
func (vm *VM) ArenaBase() uintptr { return vm.arenaBase }

// ArenaSize returns the total guest RAM arena size in bytes.
func (vm *VM) ArenaSize() uint64 { return vm.arenaSize }

// ArenaRWStart returns the first writable GPA after the Guard/RX/RO sections.
func (vm *VM) ArenaRWStart() uint64 { return vm.arenaRWStart }

// LinuxBanner returns the guest kernel banner once registered.
func (vm *VM) LinuxBanner() string {
	if v := vm.banner.Load(); v != nil {
		return v.(string)
	}
	if vm.handle != 0 && !vm.closing.Load() {
		if b := vm.lib.LinuxBanner(vm.handle); b != "" {
			vm.banner.Store(b)
			return b
		}
	}
	return ""
}

// SliceRO returns a read-only view into guest RAM, rejecting the Guard region [0..0x10000).
func (vm *VM) SliceRO(gpa, length uint64) ([]byte, bool) {
	const guardEnd = 0x10000
	if vm.arena == nil || gpa < guardEnd || gpa > vm.arenaSize || length > vm.arenaSize-gpa {
		return nil, false
	}
	return vm.arena[gpa : gpa+length], true
}

// SliceRW returns a writable view into guest RAM within [rwStart..arenaSize).
func (vm *VM) SliceRW(gpa, length uint64) ([]byte, bool) {
	if vm.arena == nil || gpa < vm.arenaRWStart || gpa > vm.arenaSize || length > vm.arenaSize-gpa {
		return nil, false
	}
	return vm.arena[gpa : gpa+length], true
}

// RetainBlock holds the writable portion of a live kwblk request against
// host remapping. Linux owns the allocation until the completion is reaped.
func (vm *VM) RetainBlock(gpa, length uint64) (uintptr, error) {
	if runtime.GOOS != "ios" || length == 0 {
		return 0, nil
	}
	if gpa > vm.arenaSize || length > vm.arenaSize-gpa {
		return 0, errors.New("block view outside guest RAM")
	}
	if gpa+length <= vm.arenaRWStart {
		return 0, nil
	}
	if gpa < vm.arenaRWStart {
		length -= vm.arenaRWStart - gpa
		gpa = vm.arenaRWStart
	}
	_, h, err := vm.lib.ArenaRetainRWSlice(vm.handle, gpa, length)
	return h, err
}

func (vm *VM) RetainView(gpa, length uint64) ([]byte, uintptr, error) {
	return vm.lib.ArenaRetainRWSlice(vm.handle, gpa, length)
}

func (vm *VM) ReleaseBlock(h uintptr) {
	vm.lib.ArenaReleaseHandle(h)
}

// CopyFromGuest safely copies [gpa..gpa+length) out of the guest Arena.
func (vm *VM) CopyFromGuest(gpa, length uint64) ([]byte, bool) {
	src, ok := vm.SliceRO(gpa, length)
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(src))
	copy(cp, src)
	return cp, true
}

// WriteToGuest safely writes src into [gpa..gpa+len(src)) inside the RW Arena region.
func (vm *VM) WriteToGuest(gpa uint64, src []byte) bool {
	dst, ok := vm.SliceRW(gpa, uint64(len(src)))
	if !ok {
		return false
	}
	copy(dst, src)
	return true
}

// AtomicLoadU16 reads a 16-bit value atomically from guest RW memory.
func (vm *VM) AtomicLoadU16(gpa uint64) uint16 {
	if vm.irqsDisabled.Load() || vm.handle == 0 {
		return 0
	}
	return vm.lib.AtomicLoadU16(vm.handle, gpa)
}

// AtomicStoreU16 stores a 16-bit value atomically into guest RW memory.
func (vm *VM) AtomicStoreU16(gpa uint64, val uint16) {
	if vm.irqsDisabled.Load() || vm.handle == 0 {
		return
	}
	vm.lib.AtomicStoreU16(vm.handle, gpa, val)
}

// AtomicLoadU32 reads a 32-bit value atomically from guest RW memory.
func (vm *VM) AtomicLoadU32(gpa uint64) uint32 {
	if vm.irqsDisabled.Load() || vm.handle == 0 {
		return 0
	}
	return vm.lib.AtomicLoadU32(vm.handle, gpa)
}

// AtomicStoreU32 stores a 32-bit value atomically into guest RW memory.
func (vm *VM) AtomicStoreU32(gpa uint64, val uint32) {
	if vm.irqsDisabled.Load() || vm.handle == 0 {
		return
	}
	vm.lib.AtomicStoreU32(vm.handle, gpa, val)
}

// WriteConsole queues input bytes for the guest's hvc0 console and raises IRQConsole.
func (vm *VM) WriteConsole(p []byte) error {
	if vm.IsClosing() {
		return ErrVMClosed
	}
	if len(p) == 0 {
		return nil
	}
	vm.consoleMu.Lock()
	vm.consoleIn = append(vm.consoleIn, p...)
	vm.consoleMu.Unlock()
	vm.RaiseIRQ(abi.IRQConsole)
	return nil
}

// ResizeConsole updates the console dimensions and notifies the guest via IRQConsole.
func (vm *VM) ResizeConsole(rows, cols uint16) {
	if rows == 0 || cols == 0 {
		return
	}
	vm.consoleSizeVal.Store((uint32(rows) << 16) | uint32(cols))
	if !vm.IsClosing() {
		vm.RaiseIRQ(abi.IRQConsole)
	}
}

// RaiseIRQ sets a single host IRQ bit (0..31) and wakes CPU 0.
func (vm *VM) RaiseIRQ(bit uint32) {
	if bit >= 32 {
		return
	}
	vm.RaiseIRQMask(1 << bit)
}

// RaiseIRQMask sets a bitmask of host IRQs and wakes CPU 0.
// Safe to call from any goroutine; becomes a no-op once Close() disables IRQs.
func (vm *VM) RaiseIRQMask(mask uint32) {
	if mask == 0 || vm.irqsDisabled.Load() {
		return
	}
	if vm.irqWordOffset.Load() == 0 {
		vm.syncKernelReg()
	}
	if vm.irqWordOffset.Load() == 0 {
		for {
			old := vm.pendingIRQs.Load()
			if vm.pendingIRQs.CompareAndSwap(old, old|mask) {
				break
			}
		}
		vm.OnNotify()
		return
	}
	if vm.irqsDisabled.Load() {
		return
	}
	vm.lib.RaiseIRQMask(vm.handle, mask)
}

func (vm *VM) syncKernelReg() {
	if vm.irqsDisabled.Load() || vm.handle == 0 {
		return
	}
	if vm.irqWordOffset.Load() == 0 {
		off := vm.lib.IRQWordOffset(vm.handle)
		if off != 0 {
			vm.irqWordOffset.Store(off)
			if pending := vm.pendingIRQs.Swap(0); pending != 0 {
				vm.lib.RaiseIRQMask(vm.handle, pending)
			}
		}
	}
	vm.bannerOnce.Do(func() {
		if b := vm.lib.LinuxBanner(vm.handle); b != "" {
			vm.banner.Store(b)
		}
	})
}

func (vm *VM) requestStopByCaller() {
	if !vm.exited.Load() {
		vm.callerStopped.Store(true)
	}
	vm.stopOnce.Do(func() {
		close(vm.stopCh)
	})
	if !vm.irqsDisabled.Load() && vm.handle != 0 {
		vm.lib.RequestStop(vm.handle)
	}
	vm.OnNotify()
}

// RequestStop asynchronously asks the VM to stop without blocking.
// Safe to call from inside a synchronous host callback.
func (vm *VM) RequestStop() {
	vm.requestStopByCaller()
}

// ResumeOnceForTest invokes uk_resume_out directly (intended for verifying
// UK_EXIT_BUSY re-entrancy rejection inside callbacks).
func (vm *VM) ResumeOnceForTest() abi.Exit {
	if vm.handle == 0 {
		return abi.Exit{Kind: uint32(abi.ExitError), ExitCode: -1}
	}
	return vm.lib.ResumeOut(vm.handle)
}

// Done closes after the final callback and exit result have been published.
func (vm *VM) Done() <-chan struct{} { return vm.cpu0Done }

// Wait blocks until the VM exits or ctx is cancelled.
func (vm *VM) Wait(ctx context.Context) (ExitResult, error) {
	if ctx == nil {
		<-vm.cpu0Done
		vm.resultMu.Lock()
		res := vm.result
		vm.resultMu.Unlock()
		return res, nil
	}
	select {
	case <-vm.cpu0Done:
		vm.resultMu.Lock()
		res := vm.result
		vm.resultMu.Unlock()
		return res, nil
	case <-ctx.Done():
		return ExitResult{}, ctx.Err()
	}
}

// Close stops the VM (if still running), joins CPU 0 and all device hooks,
// destroys the native VM handle, unregisters the VM ID, and releases the Arena.
// Close is strictly idempotent and must NOT be called synchronously from inside
// a callback on CPU 0.
func (vm *VM) Close() error {
	if vm.inCallback.Load() && abi.GetCurrentThreadID() == vm.cpu0TID.Load() {
		vm.closing.Store(true)
		vm.requestStopByCaller()
		return ErrReentrantClose
	}

	vm.closeOnce.Do(func() {
		// 1. Reject new operations and record caller-initiated stop if not yet exited.
		vm.closing.Store(true)
		if !vm.exited.Load() {
			vm.callerStopped.Store(true)
		}

		// 2. Cancel context and signal stop channel.
		vm.cancel()
		vm.stopOnce.Do(func() {
			close(vm.stopCh)
		})

		// 3. Signal libunkernel to exit CPU 0 and kick secondary CPUs.
		if vm.handle != 0 {
			vm.lib.RequestStop(vm.handle)
		}
		vm.OnNotify()

		// 4. Wait for CPU 0 to exit uk_resume_out completely.
		<-vm.cpu0Done

		// 5. Disable further IRQs and stop/wait for all device goroutines.
		vm.irqsDisabled.Store(true)
		vm.stopHooksMu.Lock()
		hooks := vm.stopHooks
		vm.stopHooks = nil
		vm.stopHooksMu.Unlock()
		for i := len(hooks) - 1; i >= 0; i-- {
			hooks[i]()
		}

		// 6. Destroy native VM (synchronously joins secondary CPUs; VM ID still valid).
		if vm.handle != 0 {
			vm.lib.Destroy(vm.handle)
			vm.handle = 0
		}

		// 7. Unregister integer VM ID.
		abi.UnregisterHandler(vm.vmID)

		// 8. Release Arena reference and clear slice.
		vm.arena = nil
		if vm.arenaBase != 0 {
			vm.lib.ArenaRelease(vm.arenaBase)
			vm.arenaBase = 0
		}
	})
	return nil
}

func (vm *VM) recordCallbackError(err error) {
	vm.cbErrMu.Lock()
	if vm.callbackErr == nil {
		vm.callbackErr = err
	}
	vm.cbErrMu.Unlock()
}

func (vm *VM) getCallbackError() error {
	vm.cbErrMu.Lock()
	err := vm.callbackErr
	vm.cbErrMu.Unlock()
	return err
}

func (vm *VM) finish(res ExitResult) {
	vm.consoleMu.Lock()
	res.PanicLog = vm.panicBuf.String()
	vm.consoleMu.Unlock()

	vm.resultMu.Lock()
	vm.result = res
	vm.resultMu.Unlock()
	vm.exited.Store(true)
}

func (vm *VM) classifyHalt(ex abi.Exit) ExitResult {
	if cbErr := vm.getCallbackError(); cbErr != nil {
		return ExitResult{Reason: ExitError, Code: ex.ExitCode, Err: cbErr}
	}
	if ex.ExitCode == 0 && (ex.TimeoutNS>>32) == 1 {
		ws := uint32(ex.TimeoutNS)
		sig := ws & 0x7f
		var code int32
		if sig != 0 {
			code = int32(128 + sig)
		} else {
			code = int32((ws >> 8) & 0xff)
		}
		return ExitResult{Reason: ExitPoweroff, Code: code}
	}
	switch ex.ExitCode {
	case 0:
		if vm.callerStopped.Load() {
			return ExitResult{Reason: ExitStopped, Code: 0}
		}
		return ExitResult{Reason: ExitPoweroff, Code: 0}
	case 1:
		return ExitResult{Reason: ExitHalt, Code: 1}
	case 2:
		return ExitResult{Reason: ExitReboot, Code: 2}
	case 253:
		return ExitResult{Reason: ExitPanic, Code: 253}
	default:
		return ExitResult{Reason: ExitPanic, Code: ex.ExitCode}
	}
}

func (vm *VM) cpu0Loop(stopCancelWatch func() bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	vm.cpu0TID.Store(abi.GetCurrentThreadID())
	defer func() {
		stopCancelWatch()
		close(vm.cpu0Done)
	}()

	var idleTimer *time.Timer
	stopTimer := func() {
		if idleTimer == nil {
			return
		}
		if !idleTimer.Stop() {
			select {
			case <-idleTimer.C:
			default:
			}
		}
	}
	defer stopTimer()

	for {
		select {
		case <-vm.stopCh:
			vm.lib.RequestStop(vm.handle)
			// One final ResumeOut sees stop_requested!=0, joins secondaries,
			// flushes secondary panic/console logs, and surfaces any secondary halt/panic code.
			exit := vm.lib.ResumeOut(vm.handle)
			vm.finish(vm.classifyHalt(exit))
			return
		default:
		}

		exit := vm.lib.ResumeOut(vm.handle)
		if vm.irqWordOffset.Load() == 0 {
			vm.syncKernelReg()
		}

		switch abi.ExitKind(exit.Kind) {
		case abi.ExitYield:
			runtime.Gosched()

		case abi.ExitIdle:
			if exit.TimeoutNS == 0 {
				continue
			}
			// Drain stale wakeup if stopCh fired.
			select {
			case <-vm.stopCh:
				continue
			default:
			}

			if exit.TimeoutNS < 0 {
				select {
				case <-vm.notifyCh:
				case <-vm.stopCh:
				}
			} else {
				d := time.Duration(exit.TimeoutNS)
				if d < time.Microsecond {
					d = time.Microsecond
				}
				if idleTimer == nil {
					idleTimer = time.NewTimer(d)
				} else {
					idleTimer.Reset(d)
				}
				select {
				case <-vm.notifyCh:
					stopTimer()
				case <-vm.stopCh:
					stopTimer()
				case <-idleTimer.C:
				}
			}

		case abi.ExitHalt:
			vm.finish(vm.classifyHalt(exit))
			return

		case abi.ExitBusy:
			vm.finish(ExitResult{
				Reason: ExitError,
				Code:   exit.ExitCode,
				Err:    errors.New("unkernel: unexpected UK_EXIT_BUSY on CPU 0 loop"),
			})
			return

		default:
			err := vm.getCallbackError()
			if err == nil {
				err = fmt.Errorf("unkernel: vm exited with error kind=%d code=%d", exit.Kind, exit.ExitCode)
			}
			vm.finish(ExitResult{Reason: ExitError, Code: exit.ExitCode, Err: err})
			return
		}
	}
}

// --- abi.Handlers implementation ---

func (vm *VM) OnNotify() {
	select {
	case vm.notifyCh <- struct{}{}:
	default:
	}
}

func (vm *VM) OnConsoleWrite(srcGPA, length uint64) int64 {
	vm.inCallback.Store(true)
	defer vm.inCallback.Store(false)

	if vm.irqWordOffset.Load() == 0 {
		vm.syncKernelReg()
	}
	if length == 0 {
		return 0
	}
	data, ok := vm.CopyFromGuest(srcGPA, length)
	if !ok {
		return abi.ErrnoEFAULT
	}
	if vm.onConsoleOut != nil {
		vm.onConsoleOut(data)
	}
	if vm.consoleOut != nil {
		_, _ = vm.consoleOut.Write(data)
	}
	return int64(len(data))
}

func (vm *VM) OnConsoleRead(dstGPA, length uint64) int64 {
	vm.inCallback.Store(true)
	defer vm.inCallback.Store(false)

	if length == 0 {
		return 0
	}
	dst, ok := vm.SliceRW(dstGPA, length)
	if !ok {
		return abi.ErrnoEFAULT
	}
	vm.consoleMu.Lock()
	if len(vm.consoleIn) == 0 {
		vm.consoleMu.Unlock()
		return 0
	}
	n := copy(dst, vm.consoleIn)
	if n == len(vm.consoleIn) {
		vm.consoleIn = vm.consoleIn[:0]
	} else {
		vm.consoleIn = append(vm.consoleIn[:0], vm.consoleIn[n:]...)
	}
	vm.consoleMu.Unlock()
	return int64(n)
}

func (vm *VM) OnConsoleSize() uint32 {
	vm.inCallback.Store(true)
	defer vm.inCallback.Store(false)
	return vm.consoleSizeVal.Load()
}

func (vm *VM) OnPanicWrite(srcGPA, length uint64) {
	vm.inCallback.Store(true)
	defer vm.inCallback.Store(false)

	if length == 0 {
		return
	}
	data, ok := vm.CopyFromGuest(srcGPA, length)
	if !ok {
		return
	}
	vm.consoleMu.Lock()
	if vm.panicBuf.Len() < 64*1024 {
		vm.panicBuf.Write(data)
	}
	vm.consoleMu.Unlock()
	if vm.onPanicOut != nil {
		vm.onPanicOut(data)
	}
}

func (vm *VM) OnDeviceCall(req *abi.DeviceReq) int32 {
	vm.inCallback.Store(true)
	defer vm.inCallback.Store(false)

	if vm.irqWordOffset.Load() == 0 {
		vm.syncKernelReg()
	}
	vm.devMu.RLock()
	h := vm.devHandler[req.DeviceID]
	vm.devMu.RUnlock()
	if h == nil {
		req.Result = abi.ErrnoENODEV
		return int32(abi.ErrnoENODEV)
	}
	return h(vm, req)
}

func (vm *VM) OnCallbackPanic(callback string, recovered any, stack []byte) {
	err := fmt.Errorf("unkernel: panic in %s callback: %v\n%s", callback, recovered, string(stack))
	vm.recordCallbackError(err)
	if vm.handle != 0 {
		vm.lib.RequestStop(vm.handle)
	}
}
