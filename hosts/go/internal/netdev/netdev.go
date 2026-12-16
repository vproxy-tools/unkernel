// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package netdev

import (
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"unkernel-host/internal/abi"
	"unkernel-host/internal/runtime"
)

// Bit fields in wasm_driver_net_init()'s return value (drivers/net/kwnet.c).
const (
	InitMTUMask    int64 = 0xffff
	InitFlagSG     int64 = 1 << 16
	InitFlagHWCSUM int64 = 1 << 17
	InitFlagTSO    int64 = 1 << 18
	InitFlagRXCSUM int64 = 1 << 19
	InitCapsFlag   int64 = 1 << 30

	maxRXQueueFrames = 4096
)

// Device is the host-side L2 Ethernet backend attached to kwnet (eth0).
type Device interface {
	// MAC returns the 6-byte guest MAC address written during kwnet init.
	MAC() [6]byte
	// InitCaps returns the kwnet capability/MTU bitmask returned by wasm_driver_net_init.
	// Return 0 for default offloads (WebTransport), or InitCapsFlag|1500 for no-offload software stacks (NAT).
	InitCaps() int64
	// Attach provides the callback to deliver inbound L2 frames to the guest.
	Attach(deliver func(frame []byte))
	// Send handles an outbound L2 frame from the guest. Must not block CPU 0.
	Send(frame []byte)
	// Close stops all background goroutines and releases resources.
	Close() error
}

// RandomMAC generates a locally-administered unicast MAC address (52:54:00:xx:xx:xx).
func RandomMAC() [6]byte {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return [6]byte{0x52, 0x54, 0x00, b[0], b[1], b[2]}
}

// ParseMAC parses a colon-separated MAC string, or returns RandomMAC if s is empty.
func ParseMAC(s string) ([6]byte, error) {
	if s == "" {
		return RandomMAC(), nil
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return [6]byte{}, fmt.Errorf("netdev: invalid MAC %q", s)
	}
	var out [6]byte
	copy(out[:], hw)
	return out, nil
}

// Stats reports kwnet frame counters.
type Stats struct {
	TxFrames  uint64
	TxBytes   uint64
	RxFrames  uint64
	RxBytes   uint64
	RxDropped uint64
}

// Host bridges abi.DevNet device calls to a Device backend.
type Host struct {
	vm     *runtime.VM
	dev    Device
	closed atomic.Bool

	rxMu    sync.Mutex
	rxQueue [][]byte

	txFrames  atomic.Uint64
	txBytes   atomic.Uint64
	rxFrames  atomic.Uint64
	rxBytes   atomic.Uint64
	rxDropped atomic.Uint64
}

// NewHost attaches dev to vm's kwnet device handler and registers cleanup on VM stop.
func NewHost(vm *runtime.VM, dev Device) *Host {
	h := &Host{
		vm:  vm,
		dev: dev,
	}
	vm.SetDeviceHandler(abi.DevNet, h.handleDeviceCall)
	vm.RegisterStopHook(h.Stop)
	return h
}

// Stats returns a snapshot of kwnet frame counters.
func (h *Host) Stats() Stats {
	return Stats{
		TxFrames:  h.txFrames.Load(),
		TxBytes:   h.txBytes.Load(),
		RxFrames:  h.rxFrames.Load(),
		RxBytes:   h.rxBytes.Load(),
		RxDropped: h.rxDropped.Load(),
	}
}

// Deliver queues an inbound L2 Ethernet frame for the guest and raises IRQNet.
func (h *Host) Deliver(frame []byte) {
	if h.closed.Load() || len(frame) < 14 {
		return
	}
	cp := append([]byte(nil), frame...)
	h.rxMu.Lock()
	if len(h.rxQueue) >= maxRXQueueFrames {
		h.rxMu.Unlock()
		h.rxDropped.Add(1)
		return
	}
	h.rxQueue = append(h.rxQueue, cp)
	h.rxMu.Unlock()

	h.rxFrames.Add(1)
	h.rxBytes.Add(uint64(len(cp)))
	h.vm.RaiseIRQ(abi.IRQNet)
}

// Stop closes the underlying network device and drops queued inbound frames.
func (h *Host) Stop() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	_ = h.dev.Close()
	h.rxMu.Lock()
	h.rxQueue = nil
	h.rxMu.Unlock()
}

func (h *Host) handleDeviceCall(vm *runtime.VM, req *abi.DeviceReq) int32 {
	switch req.OpID {
	case abi.OpNetInit:
		macGPA := req.Args[0]
		mac := h.dev.MAC()
		if !vm.WriteToGuest(macGPA, mac[:]) {
			req.Result = abi.ErrnoEFAULT
			return 0
		}
		h.dev.Attach(h.Deliver)
		req.Result = h.dev.InitCaps()
		return 0

	case abi.OpNetSend:
		bufGPA := req.Args[0]
		length := req.Args[1]
		if length == 0 {
			req.Result = 0
			return 0
		}
		// Mandatory synchronous copy out of guest memory inside callback.
		frame, ok := vm.CopyFromGuest(bufGPA, length)
		if !ok {
			req.Result = abi.ErrnoEFAULT
			return 0
		}
		h.txFrames.Add(1)
		h.txBytes.Add(length)
		if !h.closed.Load() {
			h.dev.Send(frame)
		}
		req.Result = int64(length)
		return 0

	case abi.OpNetRxLen:
		h.rxMu.Lock()
		var n int
		if len(h.rxQueue) > 0 {
			n = len(h.rxQueue[0])
		}
		h.rxMu.Unlock()
		req.Result = int64(n)
		return 0

	case abi.OpNetRecv:
		bufGPA := req.Args[0]
		maxLen := req.Args[1]
		h.rxMu.Lock()
		if len(h.rxQueue) == 0 {
			h.rxMu.Unlock()
			req.Result = 0
			return 0
		}
		frame := h.rxQueue[0]
		h.rxQueue[0] = nil
		h.rxQueue = h.rxQueue[1:]
		if len(h.rxQueue) == 0 {
			h.rxQueue = nil
		}
		h.rxMu.Unlock()

		if bufGPA != 0 {
			copyLen := uint64(len(frame))
			if copyLen > maxLen {
				copyLen = maxLen
			}
			if !vm.WriteToGuest(bufGPA, frame[:copyLen]) {
				req.Result = abi.ErrnoEFAULT
				return 0
			}
		}
		req.Result = int64(len(frame))
		return 0

	default:
		req.Result = abi.ErrnoENODEV
		return int32(abi.ErrnoENODEV)
	}
}
