// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func appendBootKV(buf *bytes.Buffer, key, val string) {
	if strings.ContainsRune(val, 0) {
		val = strings.ReplaceAll(val, "\x00", "")
	}
	buf.WriteString(key)
	buf.WriteByte('=')
	buf.WriteString(val)
	buf.WriteByte(0)
}

// resolveBoot applies defaults to Start's private copy of Config once the
// syscall mount targets have been canonicalized and validated.
func (cfg *Config) resolveBoot(root *MountConfig) error {
	if root == nil {
		if cfg.NativeOnly {
			return errors.New("unkernel: NativeOnly mode requires a rootfs --syscall-mount HOST_DIR:/[:rx|x]")
		}
		if cfg.Cmdline == "" {
			cfg.Cmdline = DefaultCmdline
		}
	} else {
		cfg.NativeOnly = root.NativeExec
		cfg.InitrdPath, cfg.InitrdBytes, cfg.Distro = "", nil, ""
		if cfg.Cmdline == "" {
			mode := "rw"
			if root.ReadOnly {
				mode = "ro"
			}
			cfg.Cmdline = "console=hvc0 root=kwfile:1 rootfstype=kwfilefs " + mode + " bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none"
		}
	}
	hasInit := cfg.Init != "" || len(cfg.InitArgs) > 0
	if cfg.PID1Mode == "" {
		switch {
		case hasInit:
			cfg.PID1Mode = "direct"
		case root != nil:
			cfg.PID1Mode = "idle"
		default:
			cfg.PID1Mode = "system"
		}
	}
	switch cfg.PID1Mode {
	case "direct":
		if !hasInit {
			return errors.New("unkernel: direct mode requires an init program")
		}
	case "system":
		if hasInit {
			return errors.New("unkernel: system mode uses the root filesystem init, use direct for a custom command")
		}
	case "idle":
	default:
		return fmt.Errorf("unkernel: invalid PID1Mode %q", cfg.PID1Mode)
	}
	switch cfg.InitExit {
	case "":
		cfg.InitExit = "poweroff"
		if root == nil && cfg.PID1Mode == "system" {
			cfg.InitExit = "panic"
		}
	case "poweroff", "panic":
	default:
		return fmt.Errorf("unkernel: invalid InitExit %q (expected panic or poweroff)", cfg.InitExit)
	}
	if len(cfg.InitArgs) > 256 || (len(cfg.InitArgs) == 256 && cfg.Init != "") || len(cfg.Env) > 256 {
		return errors.New("unkernel: at most 256 init arguments and environment entries")
	}
	switch cfg.Stdio {
	case "":
		cfg.Stdio = "console"
	case "console":
	case "pipes", "pty":
		if cfg.DisableVsock || cfg.PID1Mode != "direct" {
			return errors.New("unkernel: pipes and pty require direct PID 1 and vsock")
		}
	default:
		return fmt.Errorf("unkernel: invalid stdio %q", cfg.Stdio)
	}
	return nil
}

func exportedRoot(direct []MountConfig) bool {
	return len(direct) != 0 && direct[0].GuestPath == "/"
}

func buildBootSpec(cfg Config, direct []MountConfig, p9Mounts []bootMount, dataDev string) ([]byte, *bootStatus) {
	var buf bytes.Buffer
	// A plain system boot may use an arbitrary rdinit without kwbox.
	// Request a handshake exactly when the launcher has work to do.
	var status *bootStatus
	if cfg.PID1Mode != "system" || len(direct) != 0 || len(p9Mounts) != 0 || cfg.SyscallNetNS != "" || cfg.Hostname != "" || cfg.DPDK != nil {
		status = &bootStatus{result: make(chan error, 1)}
		appendBootKV(&buf, "notify", "1")
	}
	if cfg.DPDK != nil {
		appendBootKV(&buf, "app_cpus", cfg.appCPUs)
	}
	if cfg.HostNet != "" {
		appendBootKV(&buf, "host_net", cfg.HostNet)
	}
	appendBootKV(&buf, "init_exit", cfg.InitExit)
	if cfg.Hostname != "" {
		appendBootKV(&buf, "hostname", cfg.Hostname)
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
		source := strconv.Itoa(i + 1)
		if m.Tmpfs {
			rw += "," + m.TmpfsExec
			if m.HostPath == "" {
				source = "tmpfs"
			} else {
				source = "tmpfs:" + source
			}
		}
		appendBootKV(&buf, "syscall_mount", source+" "+m.GuestPath+" "+rw)
	}
	for _, pm := range p9Mounts {
		rw := "rw"
		if pm.readOnly {
			rw = "ro"
		}
		appendBootKV(&buf, "mount_9p", pm.exportName+" "+pm.guestPath+" "+rw)
	}
	if status == nil {
		return buf.Bytes(), nil
	}

	appendBootKV(&buf, "mode", cfg.PID1Mode)
	appendBootKV(&buf, "stdio", cfg.Stdio)

	// The distro's system init starts its own services. Exported roots
	// rely on the launcher for the tty server and the data disk.
	hasRoot := exportedRoot(direct)
	if cfg.NoTTYDaemon || cfg.DisableVsock || (cfg.PID1Mode == "system" && !hasRoot) {
		appendBootKV(&buf, "tty_daemon", "0")
	} else {
		appendBootKV(&buf, "tty_daemon", "1")
	}

	if hasRoot && dataDev != "" {
		appendBootKV(&buf, "data_disk", dataDev+" /data")
	}
	if cfg.PID1Mode == "system" {
		return buf.Bytes(), status
	}
	if cfg.Workdir != "" {
		appendBootKV(&buf, "workdir", cfg.Workdir)
	}
	if cfg.User != "" {
		appendBootKV(&buf, "user", cfg.User)
	}
	for _, e := range cfg.Env {
		if e != "" {
			appendBootKV(&buf, "env", e)
		}
	}
	if cfg.Init != "" {
		appendBootKV(&buf, "argv", cfg.Init)
	}
	for _, a := range cfg.InitArgs {
		appendBootKV(&buf, "argv", a)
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
		appendBootKV(&buf, "net", fmt.Sprintf("static %s 255.255.255.0 %s %s", guestIP, gwIP, dnsIP))
	}

	return buf.Bytes(), status
}
