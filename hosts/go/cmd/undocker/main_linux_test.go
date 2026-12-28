// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestImageCommand(t *testing.T) {
	for _, tc := range []struct{ flags, argv []string }{
		{[]string{"image"}, []string{"/entry", "arg", "default"}},
		{[]string{"image", "--override"}, []string{"/entry", "arg", "--override"}},
		{[]string{"--entrypoint", "/other", "image"}, []string{"/other"}},
		{[]string{"--entrypoint=", "image", "sh", "-c", "true"}, []string{"sh", "-c", "true"}},
	} {
		var opt options
		cmd, err := opt.parse(append([]string{"--network", "host", "-e", "A=2", "-u", "app:db", "-w", "/run"}, tc.flags...))
		if err != nil {
			t.Fatal(err)
		}
		img := v1.ImageConfig{Entrypoint: []string{"/entry", "arg"}, Cmd: []string{"default"}, User: "root", WorkingDir: "/app", Env: []string{"A=1"}}
		if err := opt.configure(img, cmd[1:]); err != nil {
			t.Fatal(err)
		}
		c := opt.cfg
		if got := append([]string{c.Init}, c.InitArgs...); !slices.Equal(got, tc.argv) {
			t.Errorf("argv %q, want %q", got, tc.argv)
		}
		if !c.NativeOnly || c.HostNet != "init" || c.NAT != nil || c.User != "app:db" || c.Workdir != "/run" || !slices.Equal(c.Env, []string{"A=2"}) {
			t.Errorf("bad configuration: %+v", c)
		}
	}
}

func TestInvalidConfiguration(t *testing.T) {
	for _, args := range [][]string{{"--network", "bogus", "image"}, {"--net=bridge", "image"}, {"--network=bridge", "image"}, {"--tmpfs-exec=noexec", "image"}, {"-v", "x:/:ro", "image"}, {"--network=none", "-p", "1:2", "image"}, {"--cpus=0", "image"}} {
		var opt options
		if _, err := opt.parse(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	for _, img := range []v1.ImageConfig{{}, {Cmd: []string{"sh"}, WorkingDir: "relative"}, {Cmd: []string{"sh"}, Env: []string{"K=a\x00b"}}} {
		var opt options
		if err := opt.configure(img, nil); err == nil {
			t.Errorf("accepted %+v", img)
		}
	}
}

func TestMountAndEnvironment(t *testing.T) {
	t.Setenv("UK_IMPORT", "from host")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	if err := os.WriteFile(env, []byte("# comment\n A=first\nB=a=b \r\nUK_IMPORT\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var opt options
	_, err := opt.parse([]string{"--name", "test", "--env-file", env, "--env", "A=last", "-e", "UK_UNSET_FOR_TEST",
		"--mount", "type=bind,source=" + dir + ",destination=/data,readonly=true",
		"--mount", "type=tmpfs,target=/tmp,backend=guest,exec=noexec", "--mount", "type=volume,src=named,dst=/existing", "image"})
	if err != nil {
		t.Fatal(err)
	}
	if err = opt.configure(v1.ImageConfig{Cmd: []string{"id"}, Env: []string{"A=old", "UK_UNSET_FOR_TEST=old"}}, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(opt.cfg.Env, []string{"A=last", "B=a=b ", "UK_IMPORT=from host"}) {
		t.Fatal(opt.cfg.Env)
	}
	root := t.TempDir()
	if err = os.Mkdir(filepath.Join(root, "existing"), 0700); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(root, "existing", "seed")
	if err = os.WriteFile(seed, []byte("image"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = opt.prepareMounts(root); err != nil {
		t.Fatal(err)
	}
	m := opt.cfg.SyscallMounts
	if len(m) != 3 || !m[0].ReadOnly || !m[0].RootlessMap || !m[1].Tmpfs || m[1].TmpfsBackend != "guest" || m[1].TmpfsExec != "noexec" || m[2].ReadOnly {
		t.Fatal(m)
	}
	copied := filepath.Join(m[2].HostPath, "seed")
	if b, err := os.ReadFile(copied); err != nil || string(b) != "image" {
		t.Fatal(string(b), err)
	}
	if err = os.WriteFile(copied, []byte("persisted"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = volumeDir(root, "named", "/existing"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(copied); err != nil || string(b) != "persisted" {
		t.Fatal(string(b), err)
	}
	if b, err := os.ReadFile(seed); err != nil || string(b) != "image" {
		t.Fatal(string(b), err)
	}
}

func TestBadMounts(t *testing.T) {
	for _, v := range []string{"", "type=bind,target=/mnt", "src=x", "type=volume,src=..,dst=/mnt",
		"type=bind,src=dir,dst=/mnt,exec=emu", "type=tmpfs,source=dir,dst=/mnt", "src=d,dst=/", "src=x,dst=/a/../b", "src=d,target=relative",
		"src=x,source=y,target=/mnt", "src=d,target=/mnt,ro,rw", "src=d,target=/mnt,foo"} {
		var opt options
		if err := opt.mount(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	var opt options
	if err := opt.volume("d:/data"); err != nil {
		t.Fatal(err)
	}
	if err := opt.mount("src=x,dst=/data/"); err == nil {
		t.Fatal("accepted duplicate target")
	}
}

func TestRunTerminalAndNetwork(t *testing.T) {
	for _, tc := range []struct {
		args                       []string
		detached, interactive, tty bool
	}{
		{[]string{"image", "-dit"}, false, false, false},
		{[]string{"-it", "image"}, false, true, true},
		{[]string{"-dit", "image"}, true, true, true},
		{[]string{"--detach", "--interactive", "--tty", "image"}, true, true, true},
		{[]string{"-t", "image"}, false, false, true},
		{[]string{"-di", "image"}, true, true, false},
	} {
		var opt options
		args, err := opt.parse(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if err := opt.configure(v1.ImageConfig{Cmd: []string{"sh"}}, args[1:]); err != nil {
			t.Fatal(err)
		}
		if opt.detach != tc.detached || opt.interactive != tc.interactive || opt.tty != tc.tty || (opt.cfg.Stdio == "pty") != tc.tty {
			t.Fatalf("terminal mode for %v: %+v", tc.args, opt)
		}
		if opt.network != "nat" || opt.cfg.NAT == nil {
			t.Fatal("missing default NAT")
		}
	}
	var opt options
	if _, err := opt.parse([]string{"--net=nat", "-p", "8080:80", "image"}); err != nil {
		t.Fatal(err)
	}
	if ports := opt.cfg.NAT.PortForwards; len(ports) != 1 || ports[0].HostAddr != "127.0.0.1:8080" || ports[0].GuestPort != 80 {
		t.Fatal(ports)
	}
}

func TestSignals(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want int
	}{
		{"KILL", 9}, {"sigkill", 9}, {"9", 9}, {"TERM", 15}, {"SigUsr1", 10}, {"64", 64}, {"SIGBOGUS", 0}, {"0", 0}, {"-9", 0}, {"65", 0},
	} {
		if got, err := parseSignal(tc.arg); got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("parseSignal(%q) = %d, %v", tc.arg, got, err)
		}
	}
}

func TestDetachedLogIndex(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	f := filepath.Join(t.TempDir(), "combined")
	if err := os.WriteFile(f, []byte("old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o := options{stdout: f, stderr: f}
	logs, err := o.openOutput(true)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.close()
	if err := logs.publish("test"); err != nil {
		t.Fatal(err)
	}
	for i, chunk := range []string{"one\ntw", "o\n", "three", "!"} {
		dst := o.cfg.Stdout
		if i%2 == 1 {
			dst = o.cfg.Stderr
		}
		if _, err := dst.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	r := logReader{}
	defer r.close()
	r.index, err = os.Open(filepath.Join(logs.dir, "index"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.streams {
		r.streams[i], err = os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		n    int
		want string
	}{{-1, "one\ntwo\nthree!"}, {0, ""}, {1, "three!"}, {2, "two\nthree!"}} {
		pos, skip, err := r.tail(4*recordSize, tc.n)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for ; pos < 4*recordSize; pos += recordSize {
			stream, data, err := r.chunk(pos)
			if err != nil || int64(stream) != (pos/recordSize)%2 {
				t.Fatal(stream, err)
			}
			got += string(data[skip:])
			skip = 0
		}
		if got != tc.want {
			t.Fatalf("tail %d = %q", tc.n, got)
		}
	}
}
