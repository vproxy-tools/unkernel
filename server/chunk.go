// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import "unkernel-transport/framing"

const (
	dgramKindSingle           = framing.KindSingle
	dgramKindChunk            = framing.KindChunk
	defaultMaxDatagramPayload = framing.DefaultMaxDatagramPayload
)

type datagramReassembler = framing.Reassembler

func newDatagramReassembler() *datagramReassembler {
	return framing.NewReassembler()
}

func splitForDatagrams(frame []byte, maxPayload int) [][]byte {
	return framing.Split(frame, maxPayload)
}
