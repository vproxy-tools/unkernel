#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"

build() {
    local elf="$out/libc-$1"
    shift
    "$@" -O2 -Wall -Wextra -Werror -pthread -static "$here/libc.c" -o "$elf"
    local headers
    headers=$(readelf -lW "$elf")
    if [[ $headers == *INTERP* ]]; then
        echo "$elf needs an interpreter" >&2
        exit 1
    fi
}

build glibc cc
if command -v musl-gcc >/dev/null; then
    build musl musl-gcc
else
    build musl "${ZIG:-/opt/zig/zig}" cc -target "$(uname -m)-linux-musl"
fi
