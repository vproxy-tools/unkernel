#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# TEAM=... hosts/ios/build.sh [up|smp|no-report] [--reuse-elf]
set -euo pipefail
cd "$(dirname "$0")/../.."
src="$PWD/hosts/ios"
case "${1:-smp}" in
    no-report) variant=no-report; elf=no-report-vmlinux.elf ;;
    up) variant=up; elf=vmlinux.elf ;;
    smp) variant=smp; elf=vmlinux-smp.elf ;;
    *) exit 2 ;;
esac
if [[ ${2:-} != --reuse-elf ]]; then
    if [[ $variant == no-report ]]; then
        native/linux-arm64.sh exec env KW_PAGE_REPORTING=0 kernel/build.sh native
        cp native/build/linux-arm64/{"$elf",base.cpio} native/build/
    else
        native/linux-arm64.sh kernel
        if [[ $variant == smp ]]; then native/linux-arm64.sh kernel-smp; fi
    fi
fi
native/linux-arm64.sh exec bash -ec '
    cd /src/native/build
    gcc -static -O2 -march=armv8-a -s /src/hosts/ios/pressure.c -o pressure
    echo pressure | cpio -o -H newc >pressure.cpio'
mkdir -p native/build/ios/"$variant"
cd native/build/ios/"$variant"
cat ../../base.cpio ../../linux-arm64/pressure.cpio >base.cpio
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
