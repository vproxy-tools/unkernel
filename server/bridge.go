// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type macAddr [6]byte

var zeroMAC macAddr

func (m macAddr) isMulticastOrBroadcast() bool {
	return m[0]&0x01 != 0
}

func (m macAddr) isZero() bool {
	return m == zeroMAC
}

func (m macAddr) String() string {
	return net.HardwareAddr(m[:]).String()
}

type bridgePort struct {
	id   uint64
	name string
	send func(frame []byte)
}

type fdbEntry struct {
	portID    uint64
	expiresAt time.Time
}

// l2Bridge is an IEEE 802.1D-style Layer-2 learning bridge connecting the host
// TAP interface and all active WebTransport browser sessions in a single
// broadcast domain (supporting browser <-> host and browser <-> browser).
type l2Bridge struct {
	macTTL  time.Duration
	verbose bool
	nowFn   func() time.Time

	mu     sync.RWMutex
	nextID uint64
	ports  map[uint64]*bridgePort
	fdb    map[macAddr]fdbEntry

	forwarded atomic.Uint64
	flooded   atomic.Uint64
}

func newL2Bridge(macTTL time.Duration, verbose bool) *l2Bridge {
	if macTTL <= 0 {
		macTTL = 10 * time.Minute
	}
	return &l2Bridge{
		macTTL:  macTTL,
		verbose: verbose,
		nowFn:   time.Now,
		ports:   make(map[uint64]*bridgePort),
		fdb:     make(map[macAddr]fdbEntry),
	}
}

func (b *l2Bridge) addPort(name string, send func(frame []byte)) *bridgePort {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	p := &bridgePort{
		id:   b.nextID,
		name: name,
		send: send,
	}
	b.ports[p.id] = p
	log.Printf("[bridge] port #%d (%s) attached (ports=%d)", p.id, p.name, len(b.ports))
	return p
}

func (b *l2Bridge) removePort(id uint64) {
	b.mu.Lock()
	p, ok := b.ports[id]
	if ok {
		delete(b.ports, id)
		for mac, entry := range b.fdb {
			if entry.portID == id {
				delete(b.fdb, mac)
			}
		}
	}
	remaining := len(b.ports)
	b.mu.Unlock()

	if ok {
		log.Printf("[bridge] port #%d (%s) detached (ports=%d)", p.id, p.name, remaining)
	}
}

// Forward learns the source MAC on inPort and forwards the raw Ethernet frame
// to the learned destination port (unicast) or floods to all other ports
// (broadcast, multicast, or unknown/expired unicast).
func (b *l2Bridge) Forward(inPort *bridgePort, frame []byte) {
	if len(frame) < 14 {
		return
	}
	var dst, src macAddr
	copy(dst[:], frame[0:6])
	copy(src[:], frame[6:12])
	now := b.nowFn()

	var targets []*bridgePort
	var learnedMove string
	isFlood := false

	b.mu.Lock()
	// 1. Source MAC learning (unicast non-zero only).
	if !src.isMulticastOrBroadcast() && !src.isZero() {
		prev, existed := b.fdb[src]
		if !existed || prev.portID != inPort.id || now.After(prev.expiresAt) {
			if b.verbose {
				if existed && prev.portID != inPort.id {
					learnedMove = fmt.Sprintf("moved %s: port #%d -> port #%d (%s)", src, prev.portID, inPort.id, inPort.name)
				} else {
					learnedMove = fmt.Sprintf("learned %s on port #%d (%s)", src, inPort.id, inPort.name)
				}
			}
		}
		b.fdb[src] = fdbEntry{
			portID:    inPort.id,
			expiresAt: now.Add(b.macTTL),
		}
	}

	// 2. Destination lookup.
	if dst.isMulticastOrBroadcast() {
		isFlood = true
	} else if entry, ok := b.fdb[dst]; ok {
		if now.After(entry.expiresAt) {
			delete(b.fdb, dst)
			isFlood = true
		} else if entry.portID == inPort.id {
			// Same-port hairpin: drop per 802.1D.
			b.mu.Unlock()
			return
		} else if target, exists := b.ports[entry.portID]; exists {
			targets = []*bridgePort{target}
		} else {
			delete(b.fdb, dst)
			isFlood = true
		}
	} else {
		isFlood = true
	}

	if isFlood {
		targets = make([]*bridgePort, 0, len(b.ports))
		for id, p := range b.ports {
			if id != inPort.id {
				targets = append(targets, p)
			}
		}
	}
	b.mu.Unlock()

	if learnedMove != "" {
		log.Printf("[bridge] %s (ttl=%s)", learnedMove, b.macTTL)
	}
	if len(targets) == 0 {
		return
	}
	if b.verbose {
		mode := "unicast"
		if isFlood {
			mode = fmt.Sprintf("flood(%d)", len(targets))
		}
		log.Printf("[pkt] %s", formatFrameSummary(fmt.Sprintf("%s->%s", inPort.name, mode), frame))
	}
	if isFlood {
		b.flooded.Add(1)
	} else {
		b.forwarded.Add(1)
	}
	for _, t := range targets {
		t.send(frame)
	}
}

// PruneExpired removes expired MAC entries from the forwarding database.
func (b *l2Bridge) PruneExpired() int {
	now := b.nowFn()
	b.mu.Lock()
	defer b.mu.Unlock()
	removed := 0
	for mac, entry := range b.fdb {
		if now.After(entry.expiresAt) {
			delete(b.fdb, mac)
			removed++
		}
	}
	return removed
}
