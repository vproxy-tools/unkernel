// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Package framing implements opaque L2 Ethernet frame chunking and reassembly
// over unreliable QUIC/WebTransport datagrams. It depends only on the Go
// standard library so both server/ and hosts/go/ share one wire implementation.
//
// Wire format:
//   - Single datagram (fits in maxPayload - 1):
//       [0x00][raw L2 frame bytes...]
//   - Multi-datagram unreliable chunking (frames > maxPayload - 1, e.g.
//     1514B Ethernet frames or kwnet TSO frames up to 64 KiB):
//       [0x01][frameID u16 BE][chunkIdx u8][totalChunks u8][slice bytes...]
package framing

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	KindSingle byte = 0x00
	KindChunk  byte = 0x01

	SingleHdrLen = 1
	ChunkHdrLen  = 5

	DefaultMaxDatagramPayload = 1180
	MaxChunkCount             = 128
	MaxReassemblyEntries      = 64
	DefaultReassemblyTTL      = 250 * time.Millisecond
)

type chunkEntry struct {
	total     int
	received  int
	chunks    [][]byte
	totalSize int
	created   time.Time
}

// Reassembler reassembles single or chunked L2 Ethernet frames from QUIC datagrams.
// Incomplete frames expire automatically after TTL; no retransmission is performed.
type Reassembler struct {
	mu         sync.Mutex
	entries    map[uint16]*chunkEntry
	ttl        time.Duration
	maxEntries int
	nowFn      func() time.Time
}

// NewReassembler creates a Reassembler with default TTL and table capacity.
func NewReassembler() *Reassembler {
	return NewReassemblerWithConfig(DefaultReassemblyTTL, MaxReassemblyEntries, time.Now)
}

// NewReassemblerWithConfig creates a Reassembler with custom limits and clock (useful for tests).
func NewReassemblerWithConfig(ttl time.Duration, maxEntries int, nowFn func() time.Time) *Reassembler {
	if ttl <= 0 {
		ttl = DefaultReassemblyTTL
	}
	if maxEntries <= 0 {
		maxEntries = MaxReassemblyEntries
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Reassembler{
		entries:    make(map[uint16]*chunkEntry),
		ttl:        ttl,
		maxEntries: maxEntries,
		nowFn:      nowFn,
	}
}

// Feed ingests one received QUIC datagram and returns a complete L2 frame
// when ready (or nil if still waiting for more chunks or if invalid).
func (r *Reassembler) Feed(dgram []byte) []byte {
	if len(dgram) < 2 {
		return nil
	}
	switch dgram[0] {
	case KindSingle:
		return dgram[SingleHdrLen:]
	case KindChunk:
		if len(dgram) <= ChunkHdrLen {
			return nil
		}
		frameID := binary.BigEndian.Uint16(dgram[1:3])
		idx := int(dgram[3])
		total := int(dgram[4])
		if total < 2 || total > MaxChunkCount || idx >= total {
			return nil
		}
		payload := append([]byte(nil), dgram[ChunkHdrLen:]...)

		now := r.nowFn()
		r.mu.Lock()
		defer r.mu.Unlock()

		// Purge expired entries opportunistically when at capacity.
		if len(r.entries) >= r.maxEntries {
			for k, e := range r.entries {
				if now.Sub(e.created) > r.ttl {
					delete(r.entries, k)
				}
			}
			// Still full: evict oldest entry.
			if len(r.entries) >= r.maxEntries {
				var oldestKey uint16
				var oldestTime time.Time
				first := true
				for k, e := range r.entries {
					if first || e.created.Before(oldestTime) {
						oldestKey = k
						oldestTime = e.created
						first = false
					}
				}
				delete(r.entries, oldestKey)
			}
		}

		entry, ok := r.entries[frameID]
		if !ok || entry.total != total || now.Sub(entry.created) > r.ttl {
			entry = &chunkEntry{
				total:   total,
				chunks:  make([][]byte, total),
				created: now,
			}
			r.entries[frameID] = entry
		}
		if entry.chunks[idx] == nil {
			entry.chunks[idx] = payload
			entry.received++
			entry.totalSize += len(payload)
		}
		if entry.received < entry.total {
			return nil
		}
		delete(r.entries, frameID)

		out := make([]byte, entry.totalSize)
		off := 0
		for _, c := range entry.chunks {
			copy(out[off:], c)
			off += len(c)
		}
		return out
	default:
		return nil
	}
}

// Pending returns the number of currently tracked incomplete frame entries.
func (r *Reassembler) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

var nextFrameID atomic.Uint32

// Split encodes an opaque L2 frame into 1 or more QUIC datagram payloads,
// each at most maxPayload bytes. Returns nil if the frame would exceed MaxChunkCount chunks.
func Split(frame []byte, maxPayload int) [][]byte {
	return SplitWithID(frame, maxPayload, uint16(nextFrameID.Add(1)))
}

// SplitWithID encodes an opaque L2 frame using an explicit frameID (for deterministic tests).
func SplitWithID(frame []byte, maxPayload int, frameID uint16) [][]byte {
	if len(frame) == 0 {
		return nil
	}
	if maxPayload < ChunkHdrLen+64 {
		maxPayload = DefaultMaxDatagramPayload
	}
	if len(frame)+SingleHdrLen <= maxPayload {
		buf := make([]byte, SingleHdrLen+len(frame))
		buf[0] = KindSingle
		copy(buf[SingleHdrLen:], frame)
		return [][]byte{buf}
	}

	step := maxPayload - ChunkHdrLen
	total := (len(frame) + step - 1) / step
	if total > MaxChunkCount {
		return nil
	}
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * step
		end := start + step
		if end > len(frame) {
			end = len(frame)
		}
		buf := make([]byte, ChunkHdrLen+(end-start))
		buf[0] = KindChunk
		binary.BigEndian.PutUint16(buf[1:3], frameID)
		buf[3] = byte(i)
		buf[4] = byte(total)
		copy(buf[ChunkHdrLen:], frame[start:end])
		out = append(out, buf)
	}
	return out
}
