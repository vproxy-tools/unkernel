// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Package mountspec parses the CSV --mount syntax shared by both CLIs.
package mountspec

import (
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Spec struct {
	Kind, Source, Target, Backend, Exec string
	ReadOnly                            bool
}

func Parse(v string) (Spec, error) {
	if strings.ContainsAny(v, "\r\n") {
		return Spec{}, errors.New("invalid multiline mount")
	}
	fields, err := csv.NewReader(strings.NewReader(v)).Read()
	if err != nil {
		return Spec{}, err
	}
	m := Spec{Kind: "bind"}
	seen := map[string]bool{}
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		switch key {
		case "exec":
			m.Exec = value
		case "backend":
			m.Backend = value
		case "type":
			m.Kind = value
		case "source", "src":
			key, m.Source = "source", value
		case "target", "dst", "destination":
			key, m.Target = "target", value
		case "ro", "readonly", "rw":
			read := key != "rw"
			if ok {
				b, err := strconv.ParseBool(value)
				if err != nil {
					return Spec{}, err
				}
				if !b {
					read = !read
				}
			}
			key, m.ReadOnly = "readonly", read
		default:
			return Spec{}, fmt.Errorf("unknown mount option %q", key)
		}
		if seen[key] || (key != "readonly" && (!ok || value == "")) {
			return Spec{}, fmt.Errorf("invalid or duplicate mount option %q", key)
		}
		seen[key] = true
	}
	if m.Exec != "" && m.Kind != "tmpfs" {
		return Spec{}, errors.New("exec requires type=tmpfs")
	}
	if m.Backend != "" && (m.Kind != "tmpfs" || (m.Backend != "auto" && m.Backend != "guest" && m.Backend != "host")) {
		return Spec{}, errors.New("expected tmpfs backend auto, host or guest")
	}
	if m.Kind == "tmpfs" && (m.Source != "" || !strings.HasPrefix(m.Target, "/")) {
		return Spec{}, errors.New("tmpfs requires an absolute target and no source")
	}
	return m, nil
}
