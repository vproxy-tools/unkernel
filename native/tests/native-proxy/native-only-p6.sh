#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/dev" "$tmp/proc"
cc -static -Wall -Wextra -Werror -O2 native/tests/native-proxy/native-locks.c -o "$tmp/locks"
for cpus in 1 2; do
    native/build/unkernel-go --no-net --no-tty-daemon --stdio pipes --cpus "$cpus" \
        --syscall-mount "$tmp:/:x" -- /locks </dev/null
done
