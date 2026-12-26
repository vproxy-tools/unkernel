#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../../build/native-proxy
mkdir -p "$out"
cc -O2 -Wall -Wextra -Werror -pthread "$here/pidns.c" -o "$out/pidns-native"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror -pthread \
    "$here/pidns.c" -o "$out/pidns-emu"
