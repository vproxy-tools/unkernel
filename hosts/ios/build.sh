#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# TEAM=... hosts/ios/build.sh [up|smp] [--reuse-elf]
set -euo pipefail
cd "$(dirname "$0")/../.."
src="$PWD/hosts/ios"
case "${1:-smp}" in
    up) variant=up; elf=vmlinux.elf ;;
    smp) variant=smp; elf=vmlinux-smp.elf ;;
    *) exit 2 ;;
esac
if [[ ${2:-} != --reuse-elf ]]; then
    native/linux-arm64.sh kernel
    if [[ $variant == smp ]]; then native/linux-arm64.sh kernel-smp; fi
fi
mkdir -p native/build/ios/"$variant"
cd native/build/ios/"$variant"
cp ../../base.cpio .
pack=(python3 "$src/kernel.py" "../../$elf" --variant "$variant" --capacity "${CAPACITY_MIB:-4096}")
"${pack[@]}"
xcodegen generate --spec "$src/project.yml" --project-root "$PWD" --project "$PWD"
xcodebuild -project unkernel.xcodeproj -scheme unkernel -configuration Debug \
    -derivedDataPath "$PWD/Derived" -destination 'generic/platform=iOS' \
    DEVELOPMENT_TEAM="${TEAM:?Set the development team ID}" build >xcode.log || {
    tail -40 xcode.log
    exit 1
}
app=Derived/Build/Products/Debug-iphoneos/unkernel.app
codesign --verify --deep --strict "$app"
codesign --verify --strict "$app/Frameworks/Kernel.framework"
otool -L "$app/unkernel" >dependencies.txt
if grep -E '(Kernel|UKHost)\.framework' dependencies.txt; then exit 1; fi
"${pack[@]}" --verify "$app/Frameworks/Kernel.framework/Kernel"
shasum -a 256 "../../$elf" "$app/base.cpio" "$app/Frameworks/Kernel.framework/Kernel" >hashes.txt
