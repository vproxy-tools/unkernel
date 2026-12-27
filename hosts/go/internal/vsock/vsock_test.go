// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package vsock

import (
	"testing"

	"unkernel-host/internal/runtime"
)

func TestResponseBeforeFirstWrite(t *testing.T) {
	h := &Host{vm: &runtime.VM{}, conns: make(map[connKey]*Conn), listeners: make(map[uint32]*Listener)}
	defer h.Close()
	l, err := h.Listen(1023)
	if err != nil {
		t.Fatal(err)
	}
	request := header{typ: TypeStream, op: OpRequest, dstPort: 1023, bufAlloc: 32}
	done := make(chan error, 1)
	for i := range 1000 {
		go func() {
			c, err := l.Accept()
			if err == nil {
				_, err = c.Write([]byte("OPEN"))
			}
			done <- err
		}()
		request.srcPort = uint32(2000 + i)
		h.onGuestPacket(request, nil)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(h.toGuest) != 2 || decodeHeader(h.toGuest[0]).op != OpResponse || decodeHeader(h.toGuest[1]).op != OpRW {
			t.Fatalf("incorrect handshake for port %d", request.srcPort)
		}
		h.toGuest = nil
	}
	// A full backlog must reject the next request without acknowledging it.
	for i := range listenerBacklog + 1 {
		request.srcPort = uint32(4000 + i)
		h.onGuestPacket(request, nil)
	}
	if len(h.toGuest) != listenerBacklog+1 || decodeHeader(h.toGuest[listenerBacklog]).op != OpRst {
		t.Fatal("expected a single reset on overflow")
	}
}
