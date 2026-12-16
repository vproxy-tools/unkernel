// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package nat

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const dnsQueryTimeout = 5 * time.Second

// handleDNSQuery resolves a single raw DNS query packet using the host's
// net.DefaultResolver (supporting Windows split DNS / VPN / hosts files) and
// returns the wire-encoded DNS reply.
// If mapProxyIP is non-nil and host DNS returns a transparent-proxy fake IP
// in 127.0.0.0/8 (other than 127.0.0.1), it is translated to a routable
// virtual IPv4 address (198.18.x.y) so guest Linux routes it through eth0
// instead of its own loopback interface.
func handleDNSQuery(parentCtx context.Context, raw []byte, gwIP [4]byte, allowHostLoopback bool, mapProxyIP func([4]byte) [4]byte) ([]byte, bool) {
	req := new(dns.Msg)
	if err := req.Unpack(raw); err != nil {
		return nil, false
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		out, err := resp.Pack()
		return out, err == nil
	}

	ctx, cancel := context.WithTimeout(parentCtx, dnsQueryTimeout)
	defer cancel()

	resolver := net.DefaultResolver
	q := req.Question[0]
	name := strings.TrimSuffix(q.Name, ".")

	// Built-in host alias if AllowHostLoopback is enabled.
	if strings.EqualFold(name, "host.unkernel.internal") || strings.EqualFold(name, "host.docker.internal") {
		if q.Qtype == dns.TypeA && allowHostLoopback {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(gwIP[0], gwIP[1], gwIP[2], gwIP[3]),
			})
		}
		out, err := resp.Pack()
		return out, err == nil
	}

	switch q.Qtype {
	case dns.TypeAAAA:
		// IPv4-only NAT stack: return NOERROR with empty AAAA answer so guests
		// immediately use IPv4 A records instead of attempting unreachable IPv6.
		out, err := resp.Pack()
		return out, err == nil

	case dns.TypeA:
		ips, err := resolver.LookupIP(ctx, "ip4", name)
		if err != nil || len(ips) == 0 {
			if fbIPs, ok := lookupIPv4Fallback(name); ok && len(fbIPs) > 0 {
				ips = fbIPs
				err = nil
			}
		}
		if err != nil {
			var dnsErr *net.DNSError
			if ok := isNotFoundDNS(err, &dnsErr); ok {
				resp.Rcode = dns.RcodeNameError
			} else {
				resp.Rcode = dns.RcodeServerFailure
			}
		} else {
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					var a4 [4]byte
					copy(a4[:], ip4)
					if a4[0] == 127 && a4 != ([4]byte{127, 0, 0, 1}) && mapProxyIP != nil {
						a4 = mapProxyIP(a4)
					}
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.IPv4(a4[0], a4[1], a4[2], a4[3]),
					})
				}
			}
		}

	case dns.TypeCNAME:
		cname, err := resolver.LookupCNAME(ctx, name)
		if err == nil && cname != "" {
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: dns.Fqdn(cname),
			})
		}

	case dns.TypeTXT:
		txts, err := resolver.LookupTXT(ctx, name)
		if err == nil && len(txts) > 0 {
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: txts,
			})
		}

	case dns.TypeMX:
		mxs, err := resolver.LookupMX(ctx, name)
		if err == nil {
			for _, mx := range mxs {
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
					Preference: mx.Pref,
					Mx:         dns.Fqdn(mx.Host),
				})
			}
		}

	case dns.TypePTR:
		if ipStr, ok := reverseIPFromPTR(name); ok {
			names, err := resolver.LookupAddr(ctx, ipStr)
			if err == nil {
				for _, n := range names {
					resp.Answer = append(resp.Answer, &dns.PTR{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
						Ptr: dns.Fqdn(n),
					})
				}
			}
		}
	}

	out, err := resp.Pack()
	if err != nil {
		return nil, false
	}
	return out, true
}

func isNotFoundDNS(err error, dst **net.DNSError) bool {
	if de, ok := err.(*net.DNSError); ok {
		*dst = de
		return de.IsNotFound
	}
	return false
}

func reverseIPFromPTR(name string) (string, bool) {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".in-addr.arpa") {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(lower, ".in-addr.arpa"), ".")
	if len(parts) != 4 {
		return "", false
	}
	return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0], true
}
