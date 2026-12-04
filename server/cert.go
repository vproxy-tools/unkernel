// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// WebTransport serverCertificateHashes requires:
//   - ECDSA (or Ed25519) key, NOT RSA
//   - Validity period <= 14 days
const maxCertLifetime = 13 * 24 * time.Hour

type certInfo struct {
	TLSCert   tls.Certificate
	SHA256    [32]byte
	HashB64   string
	HashHex   string
	NotAfter  time.Time
	CertPath  string
	KeyPath   string
}

func collectSANs(extraHosts []string) (dnsNames []string, ips []net.IP) {
	dnsSet := map[string]bool{"localhost": true}
	ipSet := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
					continue
				}
				ipSet[ip.String()] = ip
			}
		}
	}

	for _, h := range extraHosts {
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ipSet[ip.String()] = ip
		} else {
			dnsSet[h] = true
		}
	}

	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	for _, ip := range ipSet {
		ips = append(ips, ip)
	}
	return dnsNames, ips
}

func loadOrGenerateCert(certDir string, extraHosts []string) (*certInfo, error) {
	dnsNames, ips := collectSANs(extraHosts)

	var certPath, keyPath string
	if certDir != "" {
		if err := os.MkdirAll(certDir, 0o700); err != nil {
			return nil, fmt.Errorf("create cert dir: %w", err)
		}
		certPath = filepath.Join(certDir, "cert.pem")
		keyPath = filepath.Join(certDir, "key.pem")
		if info, ok := tryLoadCert(certPath, keyPath, dnsNames, ips); ok {
			return info, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Hour)
	notAfter := notBefore.Add(maxCertLifetime)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "unkernel-net-server",
			Organization: []string{"unkernel dev"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if certDir != "" {
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("write cert: %w", err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, fmt.Errorf("write key: %w", err)
		}
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse key pair: %w", err)
	}
	sum := sha256.Sum256(der)
	return &certInfo{
		TLSCert:  tlsCert,
		SHA256:   sum,
		HashB64:  base64.StdEncoding.EncodeToString(sum[:]),
		HashHex:  hex.EncodeToString(sum[:]),
		NotAfter: notAfter,
		CertPath: certPath,
		KeyPath:  keyPath,
	}, nil
}

func tryLoadCert(certPath, keyPath string, wantDNS []string, wantIPs []net.IP) (*certInfo, bool) {
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(tlsCert.Certificate) == 0 {
		return nil, false
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, false
	}
	if leaf.PublicKeyAlgorithm != x509.ECDSA {
		return nil, false
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || now.Add(24*time.Hour).After(leaf.NotAfter) {
		return nil, false
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 14*24*time.Hour {
		return nil, false
	}
	haveDNS := map[string]bool{}
	for _, d := range leaf.DNSNames {
		haveDNS[d] = true
	}
	for _, d := range wantDNS {
		if !haveDNS[d] {
			return nil, false
		}
	}
	haveIP := map[string]bool{}
	for _, ip := range leaf.IPAddresses {
		haveIP[ip.String()] = true
	}
	for _, ip := range wantIPs {
		if !haveIP[ip.String()] {
			return nil, false
		}
	}
	sum := sha256.Sum256(tlsCert.Certificate[0])
	return &certInfo{
		TLSCert:  tlsCert,
		SHA256:   sum,
		HashB64:  base64.StdEncoding.EncodeToString(sum[:]),
		HashHex:  hex.EncodeToString(sum[:]),
		NotAfter: leaf.NotAfter,
		CertPath: certPath,
		KeyPath:  keyPath,
	}, true
}
