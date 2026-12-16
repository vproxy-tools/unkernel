// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package framing

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func TestProtocolVectors(t *testing.T) {
	// Single-frame wire vector: [0x00][payload]
	singlePayload := []byte{0xde, 0xad, 0xbe, 0xef}
	dgrams := SplitWithID(singlePayload, 100, 0x1234)
	if len(dgrams) != 1 {
		t.Fatalf("expected 1 datagram, got %d", len(dgrams))
	}
	wantSingle, _ := hex.DecodeString("00deadbeef")
	if !bytes.Equal(dgrams[0], wantSingle) {
		t.Fatalf("single wire vector = %x, want %x", dgrams[0], wantSingle)
	}

	// Chunked wire vector: [0x01][frameID u16 BE][idx u8][total u8][slice]
	// maxPayload=70 -> step=65, 100-byte payload splits into 2 chunks (65B + 35B)
	big := make([]byte, 100)
	for i := range big {
		big[i] = byte(i)
	}
	chunks := SplitWithID(big, 70, 0xabcd)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(chunks))
	}
	wantHdr0 := []byte{0x01, 0xab, 0xcd, 0x00, 0x02}
	wantHdr1 := []byte{0x01, 0xab, 0xcd, 0x01, 0x02}
	if !bytes.Equal(chunks[0][:5], wantHdr0) || len(chunks[0]) != 70 {
		t.Fatalf("chunk 0 header/len mismatch: hdr=%x len=%d", chunks[0][:5], len(chunks[0]))
	}
	if !bytes.Equal(chunks[1][:5], wantHdr1) || len(chunks[1]) != 40 {
		t.Fatalf("chunk 1 header/len mismatch: hdr=%x len=%d", chunks[1][:5], len(chunks[1]))
	}

	// Reassemble out-of-order + duplicate chunk
	r := NewReassembler()
	if got := r.Feed(chunks[1]); got != nil {
		t.Fatalf("unexpected early completion")
	}
	if got := r.Feed(chunks[1]); got != nil {
		t.Fatalf("duplicate chunk should not complete frame")
	}
	got := r.Feed(chunks[0])
	if !bytes.Equal(got, big) {
		t.Fatalf("reassembled payload mismatch")
	}
	if r.Pending() != 0 {
		t.Fatalf("expected 0 pending entries, got %d", r.Pending())
	}
}

func TestLargeEthernetAndTSOFrames(t *testing.T) {
	r := NewReassembler()
	for _, size := range []int{14, 1179, 1180, 1514, 4096, 16384, 65535} {
		frame := make([]byte, size)
		for i := range frame {
			frame[i] = byte(i*31 + 7)
		}
		dgrams := Split(frame, DefaultMaxDatagramPayload)
		if len(dgrams) == 0 {
			t.Fatalf("size %d: Split returned nil", size)
		}
		var out []byte
		for _, dg := range dgrams {
			if len(dg) > DefaultMaxDatagramPayload {
				t.Fatalf("size %d: datagram len %d exceeds max %d", size, len(dg), DefaultMaxDatagramPayload)
			}
			out = r.Feed(dg)
		}
		if !bytes.Equal(out, frame) {
			t.Fatalf("size %d: roundtrip mismatch", size)
		}
	}
}

func TestTTLExpiryAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	r := NewReassemblerWithConfig(250*time.Millisecond, 4, func() time.Time { return now })

	payload := bytes.Repeat([]byte{0x42}, 1500)
	c1 := SplitWithID(payload, 1000, 1)
	if r.Feed(c1[0]) != nil {
		t.Fatal("unexpected completion on first chunk")
	}

	// Advance past TTL: feeding second chunk starts fresh entry instead of completing stale one.
	now = now.Add(300 * time.Millisecond)
	if r.Feed(c1[1]) != nil {
		t.Fatal("stale chunk should have expired")
	}

	// Fill past maxEntries=4 and verify bounded table size.
	for id := uint16(10); id < 20; id++ {
		now = now.Add(1 * time.Millisecond)
		cs := SplitWithID(payload, 1000, id)
		_ = r.Feed(cs[0])
		if r.Pending() > 4 {
			t.Fatalf("pending=%d exceeded maxEntries=4", r.Pending())
		}
	}
}

func TestInvalidDatagramsRejected(t *testing.T) {
	r := NewReassembler()
	invalid := [][]byte{
		nil,
		{},
		{KindSingle},
		{KindChunk, 0, 1, 0, 2},        // empty chunk payload
		{KindChunk, 0, 1, 0, 1, 0xff},  // total < 2
		{KindChunk, 0, 1, 2, 2, 0xff},  // idx >= total
		{KindChunk, 0, 1, 0, 129, 0x1}, // total > MaxChunkCount
		{0x99, 0x01, 0x02},             // unknown kind
	}
	for i, dg := range invalid {
		if got := r.Feed(dg); got != nil {
			t.Fatalf("case %d: expected nil, got %x", i, got)
		}
	}
	if Split(make([]byte, 200*1024), DefaultMaxDatagramPayload) != nil {
		t.Fatal("expected nil for oversized frame > MaxChunkCount chunks")
	}
}
