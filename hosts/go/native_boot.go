// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"unkernel-host/internal/vsock"
)

const nativeStdioVsockPort uint32 = 1023

type nativeP9BootMount struct {
	exportName string
	guestPath  string
	readOnly   bool
}

func appendBootKV(buf *bytes.Buffer, key, val string) {
	if strings.ContainsRune(val, 0) {
		val = strings.ReplaceAll(val, "\x00", "")
	}
	buf.WriteString(key)
	buf.WriteByte('=')
	buf.WriteString(val)
	buf.WriteByte(0)
}

func buildNativeBootSpec(cfg Config, direct []MountConfig, p9Mounts []nativeP9BootMount, dataDev string) []byte {
	var buf bytes.Buffer

	var argv []string
	if cfg.Init != "" {
		argv = append(argv, cfg.Init)
		argv = append(argv, cfg.InitArgs...)
	} else if len(cfg.InitArgs) > 0 {
		argv = append(argv, cfg.InitArgs...)
	}

	mode := cfg.PID1Mode
	if mode == "" {
		if len(argv) > 0 {
			mode = "direct"
		} else {
			mode = "idle"
		}
	}
	appendBootKV(&buf, "mode", mode)

	stdio := cfg.Stdio
	if stdio == "" {
		stdio = "console"
	}
	appendBootKV(&buf, "stdio", stdio)

	if cfg.NoTTYDaemon || cfg.DisableVsock {
		appendBootKV(&buf, "tty_daemon", "0")
	} else {
		appendBootKV(&buf, "tty_daemon", "1")
	}

	if cfg.Workdir != "" {
		appendBootKV(&buf, "workdir", cfg.Workdir)
	}
	if cfg.User != "" {
		appendBootKV(&buf, "user", cfg.User)
	}
	if cfg.Hostname != "" {
		appendBootKV(&buf, "hostname", cfg.Hostname)
	}
	for _, e := range cfg.Env {
		if e != "" {
			appendBootKV(&buf, "env", e)
		}
	}
	for _, a := range argv {
		appendBootKV(&buf, "argv", a)
	}

	// Non-root kwfilefs exports (root "/" is export ID 1).
	for i, m := range direct {
		if m.GuestPath == "/" {
			continue
		}
		rw := "rw"
		if m.ReadOnly {
			rw = "ro"
		}
		appendBootKV(&buf, "syscall_mount", strconv.Itoa(i+1)+" "+m.GuestPath+" "+rw)
	}
	for _, pm := range p9Mounts {
		rw := "rw"
		if pm.readOnly {
			rw = "ro"
		}
		appendBootKV(&buf, "mount_9p", pm.exportName+" "+pm.guestPath+" "+rw)
	}
	if dataDev != "" {
		appendBootKV(&buf, "data_disk", dataDev+" /data")
	}

	if cfg.NAT != nil && cfg.NetDevice == nil && cfg.WebTransport == nil {
		guestIP := cfg.NAT.GuestIP
		if guestIP == "" {
			guestIP = "10.0.2.15"
		}
		gwIP := cfg.NAT.GatewayIP
		if gwIP == "" {
			gwIP = "10.0.2.2"
		}
		dnsIP := cfg.NAT.DNSIP
		if dnsIP == "" {
			dnsIP = "10.0.2.3"
		}
		appendBootKV(&buf, "net_ip", fmt.Sprintf("%s 255.255.255.0 %s %s", guestIP, gwIP, dnsIP))
	}

	hostNet := cfg.HostNet
	if hostNet == "" && cfg.SyscallNetNS != "" {
		hostNet = "netns:" + cfg.SyscallNetNS
	}
	if hostNet != "" {
		appendBootKV(&buf, "host_net", hostNet)
	}

	return buf.Bytes()
}

type nativeStdioServer struct {
	ln     net.Listener
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	wg     sync.WaitGroup
	once   sync.Once
}

func startNativeStdioServer(vh *vsock.Host, stdin io.Reader, stdout, stderr io.Writer) (*nativeStdioServer, error) {
	ln, err := vh.Listen(nativeStdioVsockPort)
	if err != nil {
		return nil, fmt.Errorf("unkernel: listen stdio vsock:%d: %w", nativeStdioVsockPort, err)
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	s := &nativeStdioServer{
		ln:     ln,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	}
	go s.acceptLoop()
	return s, nil
}

func (s *nativeStdioServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go s.handleConn(c)
	}
}

func (s *nativeStdioServer) handleConn(c net.Conn) {
	defer s.wg.Done()
	defer c.Close()

	var kind [1]byte
	if _, err := io.ReadFull(c, kind[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{'G'}); err != nil {
		return
	}
	switch kind[0] {
	case 'I':
		if s.stdin != nil {
			go func() {
				_, _ = io.Copy(c, s.stdin)
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
		} else if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_, _ = io.Copy(s.stdout, c)
	case 'E':
		_, _ = io.Copy(s.stderr, c)
	}
}

func (s *nativeStdioServer) Close() {
	s.once.Do(func() {
		_ = s.ln.Close()
	})
}

func (s *nativeStdioServer) WaitDrain(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		s.Close()
	}
}
