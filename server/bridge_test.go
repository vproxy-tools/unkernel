// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"testing"
	"time"
)

func makeEthFrame(dst, src macAddr) []byte {
	f := make([]byte, 60)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	f[12] = 0x08
	f[13] = 0x00
	return f
}

func TestL2BridgeLearningUnicastFloodAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	br := newL2Bridge(10*time.Minute, false)
	br.nowFn = func() time.Time { return now }

	var tapGot, b1Got, b2Got int
	pTap := br.addPort("kwtap0", func([]byte) { tapGot++ })
	pB1 := br.addPort("wt:b1", func([]byte) { b1Got++ })
	pB2 := br.addPort("wt:b2", func([]byte) { b2Got++ })

	macTap := macAddr{0x0a, 0x00, 0x00, 0x00, 0x00, 0x01}
	macB1 := macAddr{0x52, 0x54, 0x00, 0x11, 0x11, 0x11}
	macB2 := macAddr{0x52, 0x54, 0x00, 0x22, 0x22, 0x22}
	macBcast := macAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	// 1. Broadcast from Browser 1 floods to TAP + Browser 2 (never back to Browser 1), and learns macB1.
	br.Forward(pB1, makeEthFrame(macBcast, macB1))
	if tapGot != 1 || b2Got != 1 || b1Got != 0 {
		t.Fatalf("broadcast flood mismatch: tap=%d b1=%d b2=%d", tapGot, b1Got, b2Got)
	}

	// 2. Unicast from Browser 2 -> macB1 goes ONLY to Browser 1 (NOT TAP), and learns macB2.
	br.Forward(pB2, makeEthFrame(macB1, macB2))
	if tapGot != 1 || b1Got != 1 || b2Got != 1 {
		t.Fatalf("browser->browser unicast mismatch: tap=%d b1=%d b2=%d", tapGot, b1Got, b2Got)
	}

	// 3. Unicast from TAP -> macB2 goes ONLY to Browser 2 (NOT Browser 1), and learns macTap.
	br.Forward(pTap, makeEthFrame(macB2, macTap))
	if tapGot != 1 || b1Got != 1 || b2Got != 2 {
		t.Fatalf("tap->browser unicast mismatch: tap=%d b1=%d b2=%d", tapGot, b1Got, b2Got)
	}

	// 4. Same-port hairpin (Browser 1 -> macB1) is dropped.
	br.Forward(pB1, makeEthFrame(macB1, macB1))
	if tapGot != 1 || b1Got != 1 || b2Got != 2 {
		t.Fatalf("hairpin should be dropped: tap=%d b1=%d b2=%d", tapGot, b1Got, b2Got)
	}

	// 5. Advance clock past 10m MAC TTL: macB1 expires, so unicast from Browser 2 floods again.
	now = now.Add(10*time.Minute + time.Second)
	br.Forward(pB2, makeEthFrame(macB1, macB2))
	if tapGot != 2 || b1Got != 2 || b2Got != 2 {
		t.Fatalf("expired unicast should flood: tap=%d b1=%d b2=%d", tapGot, b1Got, b2Got)
	}

	// 6. Remove Browser 1 port: its learned MAC entries are flushed immediately.
	br.Forward(pB1, makeEthFrame(macB2, macB1)) // re-learn macB1
	br.removePort(pB1.id)
	br.Forward(pB2, makeEthFrame(macB1, macB2)) // should flood to TAP only (B1 gone)
	if tapGot != 3 {
		t.Fatalf("after port removal, expected flood to tap (got %d)", tapGot)
	}
}
