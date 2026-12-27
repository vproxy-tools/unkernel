// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package fs9p

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"go.uber.org/goleak"
)

func TestValidateEntryName(t *testing.T) {
	bad := []string{
		"", ".", "..", "a/b", `a\b`, "bad\x00name", "file:stream",
		"trailing ", "trailing.",
		"CON", "con", "Con.txt", "PRN", "AUX.log", "NUL", "nul.bin",
		"COM1", "com9.dat", "LPT1", "lpt9.txt",
	}
	for _, n := range bad {
		if err := ValidateEntryName(n); err != linux.EINVAL {
			t.Errorf("ValidateEntryName(%q) = %v, want EINVAL", n, err)
		}
	}
	good := []string{"hello.txt", "console", "nullify", "com10", "lpt0", ".hidden", "a.b.c", "dir_1-2"}
	for _, n := range good {
		if err := ValidateEntryName(n); err != nil {
			t.Errorf("ValidateEntryName(%q) = %v, want nil", n, err)
		}
	}
}

func TestSymlinkEscapesRoot(t *testing.T) {
	cases := []struct {
		dir    string
		target string
		escape bool
	}{
		{".", "file.txt", false},
		{".", "sub/file.txt", false},
		{"sub", "../file.txt", false},
		{"sub/a", "../../file.txt", false},
		{".", "../outside.txt", true},
		{"sub", "../../outside.txt", true},
		{".", "/etc/passwd", true},
		{".", `\Windows\win.ini`, true},
		{".", `C:\Windows\win.ini`, true},
		{"sub", "../sub/../../escape", true},
	}
	for _, tc := range cases {
		if got := symlinkEscapesRoot(tc.dir, tc.target); got != tc.escape {
			t.Errorf("symlinkEscapesRoot(%q, %q) = %v, want %v", tc.dir, tc.target, got, tc.escape)
		}
	}
}

func TestRootFSSecurityAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "init.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	roFS, err := NewRootFS(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer roFS.Close()

	root, err := roFS.Attach()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Traversal blocked
	if _, _, err := root.Walk([]string{".."}); err != linux.EINVAL {
		t.Fatalf("Walk(..) = %v, want EINVAL", err)
	}
	// Reserved name blocked
	if _, _, err := root.Walk([]string{"CON.txt"}); err != linux.EINVAL {
		t.Fatalf("Walk(CON.txt) = %v, want EINVAL", err)
	}
	// Read-only blocks all mutations with EROFS
	if _, _, _, err := root.Create("new.txt", p9.ReadWrite, 0o644, 0, 0); err != linux.EROFS {
		t.Fatalf("RO Create = %v, want EROFS", err)
	}
	if _, err := root.Mkdir("sub", 0o755, 0, 0); err != linux.EROFS {
		t.Fatalf("RO Mkdir = %v, want EROFS", err)
	}
	if err := root.UnlinkAt("init.txt", 0); err != linux.EROFS {
		t.Fatalf("RO UnlinkAt = %v, want EROFS", err)
	}
	if err := root.RenameAt("init.txt", root, "x.txt"); err != linux.EROFS {
		t.Fatalf("RO RenameAt = %v, want EROFS", err)
	}
	if _, err := root.Symlink("init.txt", "link", 0, 0); err != linux.EROFS {
		t.Fatalf("RO Symlink = %v, want EROFS", err)
	}
	_, f, err := root.Walk([]string{"init.txt"})
	if err != nil {
		t.Fatalf("Walk init.txt: %v", err)
	}
	defer f.Close()
	if _, _, err := f.Open(p9.WriteOnly); err != linux.EROFS {
		t.Fatalf("RO Open(WriteOnly) = %v, want EROFS", err)
	}
}

func TestExportRouterSkipsReservedNames(t *testing.T) {
	r := &ExportRouter{exps: make(map[string]*exportEntry)}
	for _, name := range []string{"m1", "m3"} {
		if _, err := r.AddExport(name, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"m2", "m4"} {
		if got, err := r.AddExport("", nil); got != want || err != nil {
			t.Fatalf("AddExport got %q, %v, want %q", got, err, want)
		}
	}
	if _, err := r.AddExport("m1", nil); err == nil {
		t.Fatal("accepted duplicate explicit name")
	}
}

func TestExportRouterExclusiveEBUSY(t *testing.T) {
	defer goleak.VerifyNone(t)

	dir := t.TempDir()
	rfs, err := NewRootFS(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = rfs.Close()
		t.Fatal(err)
	}
	router := NewExportRouterOnListener(ln)
	defer router.Close()

	if _, err := router.AddExport("exp1", rfs); err != nil {
		t.Fatal(err)
	}

	dialAndAttach := func(aname string) (net.Conn, uint8, uint32) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if _, err := c.Write(encodeTversion(0xffff, 65536, p9VersionStr)); err != nil {
			t.Fatalf("write Tversion: %v", err)
		}
		rver, err := read9PFrame(c)
		if err != nil || rver[4] != msgRversion {
			t.Fatalf("expected Rversion, err=%v frame=%x", err, rver)
		}
		if _, err := c.Write(encodeTattach(1, 0, ^uint32(0), "root", aname, 0)); err != nil {
			t.Fatalf("write Tattach: %v", err)
		}
		resp, err := read9PFrame(c)
		if err != nil {
			t.Fatalf("read attach response: %v", err)
		}
		var errno uint32
		if resp[4] == msgRlerror && len(resp) >= 11 {
			errno = binary.LittleEndian.Uint32(resp[7:11])
		}
		return c, resp[4], errno
	}

	// 1. First connection attaches "exp1" successfully (Rattach = 105).
	c1, typ1, errno1 := dialAndAttach("exp1")
	if typ1 != 105 {
		_ = c1.Close()
		t.Fatalf("first attach got msgType=%d errno=%d, want Rattach(105)", typ1, errno1)
	}

	// 2. Second concurrent connection to "exp1" MUST fail with EBUSY (16).
	c2, typ2, errno2 := dialAndAttach("exp1")
	_ = c2.Close()
	if typ2 != msgRlerror || errno2 != errnoEBUSY {
		_ = c1.Close()
		t.Fatalf("duplicate attach got msgType=%d errno=%d, want Rlerror/EBUSY(16)", typ2, errno2)
	}
	if router.BusyRejects() != 1 {
		t.Fatalf("BusyRejects = %d, want 1", router.BusyRejects())
	}

	// 3. Unknown export fails with ENOENT (2).
	c3, typ3, errno3 := dialAndAttach("does-not-exist")
	_ = c3.Close()
	if typ3 != msgRlerror || errno3 != errnoENOENT {
		_ = c1.Close()
		t.Fatalf("unknown attach got msgType=%d errno=%d, want Rlerror/ENOENT(2)", typ3, errno3)
	}

	// 4. Close c1 -> export becomes free -> c4 attaches cleanly!
	_ = c1.Close()
	dl := time.Now().Add(3 * time.Second)
	for router.IsAttached("exp1") && time.Now().Before(dl) {
		time.Sleep(10 * time.Millisecond)
	}
	c4, typ4, errno4 := dialAndAttach("exp1")
	_ = c4.Close()
	if typ4 != 105 {
		t.Fatalf("re-attach after close got msgType=%d errno=%d, want Rattach(105)", typ4, errno4)
	}

	router.Close()
	time.Sleep(50 * time.Millisecond)
}
