#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/emu-signals.c")
cc "${flags[@]}" -pthread -o "$out/emu-signals-native"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMU_SENDER "${flags[@]}" -o "$out/emu-signals"
if [[ $(uname -m) == x86_64 ]]; then
    cc -DEMU_SENDER "${flags[@]}" -o "$out/emu-signals-reference"
fi
