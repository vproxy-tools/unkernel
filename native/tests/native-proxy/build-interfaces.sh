#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror -I"$here/../../../include")
cc "${flags[@]}" -pthread "$here/dns-peer.c" -o "$out/dns-peer"
cc "${flags[@]}" "$here/interfaces.c" -o "$out/interfaces"
