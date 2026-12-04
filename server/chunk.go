// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Opaque L2 frame transport framing over unreliable QUIC datagrams:
//   - Single datagram (fits in maxDatagramSize - 1):
//       [0x00][raw L2 frame bytes...]
//   - Multi-datagram unreliable chunking (for frames > maxDatagramSize - 1,
//     such as 1514B Ethernet frames or kwnet TSO frames up to 64 KiB):
//       [0x01][frameId u16 BE][chunkIdx u8][totalChunks u8][slice bytes...]
//
// No retransmission: if any chunk is lost, the incomplete frame expires
// automatically after chunkReassemblyTTL.
const (
	dgramKindSingle = 0x00
	dgramKindChunk  = 0x01

	singleHdrLen = 1
	chunkHdrLen  = 5

	defaultMaxDatagramPayload = 1180
	maxChunkCount             = 128
	maxReassemblyEntries      = 64
	chunkReassemblyTTL        = 250 * time.Millisecond
)

type chunkEntry struct {
	total     int
	received  int
	chunks    [][]byte
	totalSize int
	created   time.Time
}

type datagramReassembler struct {
	mu      sync.Mutex
	entries map[uint16]*chunkEntry
}

func newDatagramReassembler() *datagramReassembler {
	return &datagramReassembler{
		entries: make(map[uint16]*chunkEntry),
	}
}

// Feed ingests one received QUIC datagram and returns a complete L2 frame
// when ready (or nil if still waiting for more chunks or invalid).
func (r *datagramReassembler) Feed(dgram []byte) []byte {
	if len(dgram) < 2 {
		return nil
	}
	switch dgram[0] {
	case dgramKindSingle:
		return dgram[singleHdrLen:]
	case dgramKindChunk:
		if len(dgram) <= chunkHdrLen {
			return nil
		}
		frameID := binary.BigEndian.Uint16(dgram[1:3])
		idx := int(dgram[3])
		total := int(dgram[4])
		if total < 2 || total > maxChunkCount || idx >= total {
			return nil
		}
		payload := append([]byte(nil), dgram[chunkHdrLen:]...)

		now := time.Now()
		r.mu.Lock()
		defer r.mu.Unlock()

		// Purge expired entries opportunistically.
		if len(r.entries) >= maxReassemblyEntries {
			for k, e := range r.entries {
				if now.Sub(e.created) > chunkReassemblyTTL {
					delete(r.entries, k)
				}
			}
			// Still full: evict oldest.
			if len(r.entries) >= maxReassemblyEntries {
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
		if !ok || entry.total != total || now.Sub(entry.created) > chunkReassemblyTTL {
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

var nextServerFrameID atomic.Uint32

// splitForDatagrams encodes an opaque L2 frame into 1 or more QUIC datagram
// payloads, each at most maxPayload bytes.
func splitForDatagrams(frame []byte, maxPayload int) [][]byte {
	if maxPayload < chunkHdrLen+64 {
		maxPayload = defaultMaxDatagramPayload
	}
	if len(frame)+singleHdrLen <= maxPayload {
		buf := make([]byte, singleHdrLen+len(frame))
		buf[0] = dgramKindSingle
		copy(buf[singleHdrLen:], frame)
		return [][]byte{buf}
	}

	step := maxPayload - chunkHdrLen
	total := (len(frame) + step - 1) / step
	if total > maxChunkCount {
		return nil
	}
	frameID := uint16(nextServerFrameID.Add(1))
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * step
		end := start + step
		if end > len(frame) {
			end = len(frame)
		}
		buf := make([]byte, chunkHdrLen+(end-start))
		buf[0] = dgramKindChunk
		binary.BigEndian.PutUint16(buf[1:3], frameID)
		buf[3] = byte(i)
		buf[4] = byte(total)
		copy(buf[chunkHdrLen:], frame[start:end])
		out = append(out, buf)
	}
	return out
}
