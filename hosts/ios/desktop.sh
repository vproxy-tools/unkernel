#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run on each native host after kernel, kernel-smp, fixtures and deps.
# On Windows use Git Bash with Node, CMake, MSVC, Go and WSL2 available.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:-host}" in
    host)
        runner=(node native/build.mjs)
        name=$(node -p 'process.platform+"-"+process.arch')
        out=native/build ;;
    docker)
        runner=(native/linux-arm64.sh)
        name=linux-arm64
        out=native/build/linux-arm64 ;;
    *) exit 2 ;;
esac
log="${IOS_RESULTS:-$PWD/native/build/ios}/$name-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$log"
echo "$log"
if [[ $out == native/build ]]; then
    node -p 'JSON.stringify(process.versions)' >"$log/versions.json"
    go version >"$log/go-version.txt"
else
    native/linux-arm64.sh exec node -p 'JSON.stringify(process.versions)' >"$log/versions.json"
    native/linux-arm64.sh exec go version >"$log/go-version.txt"
fi
git rev-parse HEAD >"$log/revision.txt"
node -e '
    const fs = require("node:fs"), crypto = require("node:crypto");
    for (const file of process.argv.slice(1))
        console.log(crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex"), file);
' "$out"/{vmlinux.elf,vmlinux-smp.elf,base.cpio} >"$log/hashes.txt"
for target in dll node go test-c test test-go; do
    echo "$target"
    if "${runner[@]}" "$target" >"$log/$target.log" 2>&1; then
        echo "$target PASS" >>"$log/results.txt"
    else
        tail -30 "$log/$target.log"
        echo "$target FAIL" >>"$log/results.txt"
    fi
done
! grep -q FAIL "$log/results.txt"
