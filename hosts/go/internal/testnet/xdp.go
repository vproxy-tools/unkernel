// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package testnet

// The same L2 requests as the desktop and iOS fixtures. The Device API
// reports full sends and filters runt frames before they reach the driver.
type XDPPeer struct {
	Caps    int64
	deliver func([]byte)
	Sent    [][]byte
}

func (p *XDPPeer) MAC() [6]byte          { return [6]byte{2, 0, 0, 0, 0, 1} }
func (p *XDPPeer) InitCaps() int64       { return p.Caps }
func (p *XDPPeer) Attach(f func([]byte)) { p.deliver = f }
func (p *XDPPeer) Close() error          { return nil }

func (p *XDPPeer) Send(f []byte) {
	if len(f) < 22 || f[12] != 0x88 {
		return
	}
	switch f[13] {
	case 0xb5:
		if f[17] == 4 {
			p.deliver(f[22:])
			return
		}
		f[5], f[11], f[13] = 1, 2, 0xb6
		if f[18] == 0xa5 {
			size := int(f[15])<<8 | int(f[16])
			if size < 22 || size > 8192 {
				return
			}
			for i := byte(0); i < f[14]; i++ {
				frame := make([]byte, size)
				copy(frame, f)
				frame[20] = i
				p.deliver(frame)
			}
			return
		}
		p.deliver(f)
	case 0xb6, 0xbb:
		p.Sent = append(p.Sent, append([]byte(nil), f...))
	}
}
