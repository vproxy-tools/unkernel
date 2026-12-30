#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Build the isolated ring test in a dedicated directory. No host interfaces.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${KSRC:=$HOME/unkernel-linux}"
: "${UK_IPVS_OUT:=$(mktemp -d)}"
out=$(realpath -m "$UK_IPVS_OUT")
mkdir -p "$out"/{include/linux,probe}
cp "$KSRC/include/uapi/linux/ip_vs.h" "$out/include/linux/"
for name in fnatctl ring-guest; do
    zig cc -target aarch64-linux-musl -static -O2 -s -Wall -Wextra -Werror \
        -I"$out/include" "native/tests/ipvs/$name.c" -o "$out/probe/$name"
done
cmake -S native -B "$out/ring-build" -DCMAKE_BUILD_TYPE=Release \
    -DUK_DPDK=ON -DCMAKE_C_FLAGS=-DUK_IPVS_RING_TEST
cmake --build "$out/ring-build" --target libunkernel -j"${JOBS:-4}"
exec python3 native/tests/ipvs/ring.py "$out" "$@"
