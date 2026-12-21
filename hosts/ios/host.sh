#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run from native/build/ios/app after packaging the SMP kernel.
set -euo pipefail
out=$PWD
root="$(cd ../../../..; pwd)"
src="$root/hosts/ios"
fw=UKHost.framework
mkdir -p "$fw"
python3 - <<'PY'
import plistlib
from pathlib import Path
info = plistlib.loads(Path('Kernel.framework/Info.plist').read_bytes())
for k in ('CFBundleName', 'CFBundleIdentifier', 'CFBundleExecutable'):
    info[k] = info[k].replace('Kernel', 'UKHost')
Path('UKHost.framework/Info.plist').write_bytes(plistlib.dumps(info))
PY
(
    cd "$root/hosts/go"
    export GOOS=ios GOARCH=arm64 CGO_ENABLED=1
    export CC="$(xcrun -sdk iphoneos -f clang) -isysroot $(xcrun -sdk iphoneos --show-sdk-path) -target arm64-apple-ios17.4"
    go build -trimpath -mod=readonly -buildmode=c-archive -o "$out/host.a" ./cmd/ukhost
)
n="$root/native"
xcrun -sdk iphoneos clang -target arm64-apple-ios17.4 -O2 -Wall -Werror -dynamiclib \
    -install_name @rpath/UKHost.framework/UKHost -DUK_IOS -I. -I"$root/include" -I"$n" \
    "$n"/memory/{elf_loader,arena,macho,report}.c "$n"/runtime/{veh,vm,syscall}.c \
    "$n/arch/unix_aarch64.S" "$src/host.c" -Wl,-exported_symbol,_uk_ios_api \
    host.a libsyscalls.a -lresolv -framework Network -framework Security -framework CoreFoundation \
    -framework Foundation -o "$fw/UKHost"

rev=020dfc4d514a93984201dc42895dc89646169dfd
if [[ ! -d ../SwiftTerm/.git ]]; then
    git init ../SwiftTerm
    git -C ../SwiftTerm fetch --depth=1 https://github.com/migueldeicaza/SwiftTerm.git "$rev"
    git -C ../SwiftTerm checkout --detach "$rev"
fi
[[ $(git -C ../SwiftTerm rev-parse HEAD) == "$rev" ]]
xcrun swiftc -parse-as-library ../SwiftTerm/Sources/SwiftTermBuildInfoGenerator/*.swift -o generate
./generate "$out/../SwiftTerm" "$out/BuildInfo.swift" "$out/Terminfo.swift"
cp ../SwiftTerm/LICENSE SwiftTerm-LICENSE.txt
cp "$root/native/build/linux-arm64/alpine.erofs" "$root/vendor/build/disk/kwdata.kwsparse.gz" .
