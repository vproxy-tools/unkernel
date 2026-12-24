#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/exec-shared.c")
cc -pthread "${flags[@]}" -o "$out/exec-shared"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMU_IMAGE "${flags[@]}" -o "$out/exec-shared-emu"
if [[ $(uname -m) == x86_64 ]]; then
    cc -DEMU_IMAGE "${flags[@]}" -o "$out/exec-shared-reference"
fi
