#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
cc -O2 -Wall -Wextra -Werror -pthread "$here/files.c" -o "$out/files"
cc -O2 -Wall -Wextra -Werror "$here/file-bench.c" -o "$out/file-bench"
cc -O2 -Wall -Wextra -Werror "$here/io-bench.c" -o "$out/io-bench"
cc -O2 -Wall -Wextra -Werror -pthread "$here/parallel.c" -o "$out/parallel"
