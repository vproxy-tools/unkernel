// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"flag"
	"strconv"
	"strings"
)

type terminalFlags struct {
	interactive, tty bool
}

func (t *terminalFlags) register(fs *flag.FlagSet, detach *bool) {
	fs.BoolVar(&t.interactive, "interactive", false, "forward stdin or keep it open when detached")
	fs.BoolVar(&t.interactive, "i", false, "alias for --interactive")
	fs.BoolVar(&t.tty, "tty", false, "allocate a pseudo-terminal (merges stdout and stderr)")
	fs.BoolVar(&t.tty, "t", false, "alias for --tty")
	// Register clusters with flag so parsing still stops at the image or instance.
	clusters := []string{"it", "ti"}
	if detach != nil {
		clusters = append(clusters, "di", "id", "dt", "td", "dit", "dti", "idt", "itd", "tdi", "tid")
	}
	for _, name := range clusters {
		fs.BoolFunc(name, "combine -"+strings.Join(strings.Split(name, ""), " -"), func(v string) error {
			enabled, err := strconv.ParseBool(v)
			if err != nil {
				return err
			}
			for _, c := range name {
				switch c {
				case 'd':
					*detach = enabled
				case 'i':
					t.interactive = enabled
				case 't':
					t.tty = enabled
				}
			}
			return nil
		})
	}
}
