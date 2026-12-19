// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Package testnet configures the external Alpine checks on desktop and iOS.
package testnet

import (
	"fmt"
	"os"
	"regexp"
)

// Alpine returns the HTTPS host and a guest command that updates the same
// repositories without changing the VM's configured mirrors.
func Alpine() (host, update string, err error) {
	host = os.Getenv("UK_TEST_ALPINE_HOST")
	if host == "" {
		return "dl-cdn.alpinelinux.org", "apk update", nil
	}
	// The test must exercise DNS. Only interpolate a plain hostname into sh.
	if !regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z]+$`).MatchString(host) {
		return "", "", fmt.Errorf("invalid UK_TEST_ALPINE_HOST %q", host)
	}
	return host, `set -e; repo=$(mktemp); trap 'rm -f "$repo"' EXIT; ` +
		`sed 's|https://dl-cdn\.alpinelinux\.org/alpine|https://` + host +
		`/alpine|g' /etc/apk/repositories >"$repo"; apk --repositories-file "$repo" update`, nil
}
