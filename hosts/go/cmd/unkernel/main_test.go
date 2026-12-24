// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"testing"

	unkernel "unkernel-host"
)

func TestSyscallMountModes(t *testing.T) {
	for _, tc := range []struct {
		suffix     string
		ro, native bool
	}{
		{"", false, false},
		{":rw", false, false},
		{":r", true, false},
		{":ro", true, false},
		{":rx", true, true},
		{":x", false, true},
		{":rwx", false, true},
	} {
		spec := "C:/src:/work" + tc.suffix
		got, err := parseMountSpec("syscall-mount", spec)
		want := unkernel.MountConfig{HostPath: "C:/src", GuestPath: "/work", ReadOnly: tc.ro, NativeExec: tc.native}
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v, want %+v", spec, got, err, want)
		}
		// 9P recognizes only :ro. Other suffixes remain part of the path.
		got, err = parseMountSpec("mount", spec)
		want.NativeExec = false
		want.ReadOnly = tc.suffix == ":ro"
		if !want.ReadOnly {
			want.GuestPath += tc.suffix
		}
		if err != nil || got != want {
			t.Errorf("9P %s: got %+v, %v, want %+v", spec, got, err, want)
		}
	}
	for _, spec := range []string{":/work:x", ".:work:rx", ".:/work:", ".:/work:wx", ".:/work:ro:x"} {
		if _, err := parseMountSpec("syscall-mount", spec); err == nil {
			t.Errorf("accepted %q", spec)
		}
	}
}
