#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Install the optional QUIC dependency without falling back to a source
# build of Chromium's QUIC stack. These are the upstream 1.6.12 prebuilds.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$(node -p 'process.platform + "-" + process.arch')" in
    linux-arm64)
        npm install --no-save --no-package-lock --ignore-scripts --omit=dev --no-audit --no-fund \
            @fails-components/webtransport@1.6.12 @fails-components/webtransport-transport-http3-quiche@1.6.12
        asset=748198602
        sha=db344c15cd4c0f8e9825580d83e65f22708c32eabda7a02786c6b0512489af28 ;;
    darwin-arm64)
        pnpm --filter unkernel install --frozen-lockfile --ignore-scripts
        asset=748181135
        sha=0e1de09c9d13921d3f67418e2748a2165738215f81cd067d525680734235ae17 ;;
    *) echo "arm64-deps requires Linux or macOS arm64" >&2; exit 1 ;;
esac
pkg=node_modules/@fails-components/webtransport-transport-http3-quiche
test "$(node -p "require('./$pkg/package.json').version")" = 1.6.12
mkdir -p vendor/downloads
file="vendor/downloads/quiche-$asset.tar.gz"
verify() {
    node -e 'const data = require("node:fs").readFileSync(process.argv[1]);
        if (require("node:crypto").hash("sha256", data) !== process.argv[2]) process.exit(1)' "$1" "$sha"
}
if ! [[ -s "$file" ]] || ! verify "$file"; then
    curl -fsSL --retry 3 -H 'Accept: application/octet-stream' \
        "https://api.github.com/repos/fails-components/webtransport/releases/assets/$asset" -o "$file.part"
    verify "$file.part" || { echo "checksum mismatch for $file" >&2; exit 1; }
    mv "$file.part" "$file"
fi
tar -xzf "$file" -C "$pkg" build/Release/webtransport.node
node -e "require('./$pkg/build/Release/webtransport.node')"
