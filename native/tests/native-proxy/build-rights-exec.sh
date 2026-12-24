#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/rights-exec.c")
cc "${flags[@]}" -o "$out/rights-child"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMULATED_PARENT "${flags[@]}" -o "$out/rights-parent"
