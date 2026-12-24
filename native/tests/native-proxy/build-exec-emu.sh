#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/exec-emu.c")
cc "${flags[@]}" -o "$out/exec-emu-native"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMU_HELPER "${flags[@]}" -o "$out/exec-emu"
if [[ $(uname -m) == x86_64 ]]; then
    cc -DEMU_HELPER "${flags[@]}" -o "$out/exec-emu-reference"
fi
