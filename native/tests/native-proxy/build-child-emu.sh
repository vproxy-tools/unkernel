#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/child-emu.c")
cc "${flags[@]}" -o "$out/child-emu"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMU_CHILD "${flags[@]}" -o "$out/child-emu-helper"
if [[ $(uname -m) == x86_64 ]]; then
    cc -DEMU_CHILD "${flags[@]}" -o "$out/child-emu-reference"
fi
