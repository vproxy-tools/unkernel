#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# TEAM=... hosts/ios/build.sh [up|smp|no-report|irq-fail|dns|app] [--reuse-elf]
set -euo pipefail
cd "$(dirname "$0")/../.."
src="$PWD/hosts/ios"
case "${1:-smp}" in
    irq-fail) variant=irq-fail; elf=irq-fail.elf ;;
    no-report) variant=no-report; elf=no-report-vmlinux.elf ;;
    up) variant=up; elf=vmlinux.elf ;;
    dns) variant=dns; elf=vmlinux.elf ;;
    smp|app) variant=${1:-smp}; elf=vmlinux-smp.elf ;;
    *) exit 2 ;;
esac
if [[ ${2:-} != --reuse-elf ]]; then
    if [[ $variant == irq-fail ]]; then
        native/linux-arm64.sh exec env KW_TEST_IRQ_FAIL=1 kernel/build.sh native
        cp native/build/linux-arm64/{"$elf",base.cpio} native/build/
    elif [[ $variant == no-report ]]; then
        native/linux-arm64.sh exec env KW_PAGE_REPORTING=0 kernel/build.sh native
        cp native/build/linux-arm64/{"$elf",base.cpio} native/build/
    else
        native/linux-arm64.sh kernel
        if [[ $variant == smp || $variant == app ]]; then native/linux-arm64.sh kernel-smp; fi
    fi
fi
if [[ $variant == app ]]; then
    # The desktop fixtures use a minimal release image. Install the repo's
    # package set with the local UP kernel before packaging the iOS app.
    if [[ ${2:-} != --reuse-elf || ! -s native/build/linux-arm64/alpine.erofs ]]; then
        native/linux-arm64.sh exec env ALPINE_BUILD_MIRROR="${ALPINE_BUILD_MIRROR:-}" bash -ec '
            node native/build.mjs dll
            node native/build.mjs node
            export KW_BUILD=/work/build/ios-alpine KW_ALPINE_NATIVE=/src/native/build KW_DISTRO_FORMATS=erofs
            kernel/build.sh distro alpine
            cp "$KW_BUILD"/distro/alpine.{erofs,id} native/build/'
    fi
    if [[ ! -s vendor/build/disk/kwdata.kwsparse.gz ]]; then
        native/linux-arm64.sh exec env KW_BUILD=/src/vendor/build kernel/build.sh datadisk
    fi
fi
if [[ $variant == dns ]]; then
    native/linux-arm64.sh exec bash native/tests/build-dns.sh
fi
native/linux-arm64.sh exec bash -ec '
    cd /src/native/build
    gcc -static -O2 -march=armv8-a -s /src/hosts/ios/pressure.c -o pressure
    echo pressure | cpio -o -H newc >pressure.cpio'
mkdir -p native/build/ios/"$variant"
cd native/build/ios/"$variant"
cat ../../base.cpio ../../linux-arm64/pressure.cpio >base.cpio
if [[ ${KW_TUTORIAL:-0} == 1 && ( $variant == up || $variant == smp ) ]]; then
    cat ../../linux-arm64/tutorial.cpio >>base.cpio
fi
image_variant=${variant/app/smp}
if [[ $variant == dns ]]; then
    cat ../../linux-arm64/dns-apps.cpio >>base.cpio
    image_variant=up
fi
pack=(python3 "$src/kernel.py" "../../$elf" --variant "${image_variant/irq-fail/up}" --capacity "${CAPACITY_MIB:-4096}")
"${pack[@]}"
# Link the built-ins into the same binary as the VM in both iOS targets.
sources=("$src/../syscall/"{table,socket/socket,socket/udp,socket/tcp,socket/posix,socket/event,socket/kqueue}.c
         "$src/../syscall/file/"{file,worker,posix}.c)
objects=()
for file in "${sources[@]}"; do
    obj="syscall-${#objects[@]}.o"
    xcrun -sdk iphoneos clang -target arm64-apple-ios17.4 -std=c11 -Wall -Wextra -Werror \
        -O2 -fvisibility=hidden -I"$src/../../include" -c "$file" -o "$obj"
    objects+=("$obj")
done
xcrun -sdk iphoneos libtool -static -o libsyscalls.a "${objects[@]}"

project=project
if [[ $variant == app ]]; then
    project=app
    bash "$src/host.sh"
fi
xcodegen generate --spec "$src/$project.yml" --project-root "$PWD" --project "$PWD"
xcodebuild -project unkernel.xcodeproj -scheme unkernel -configuration Debug \
    -derivedDataPath "$PWD/Derived" -destination 'generic/platform=iOS' \
    DEVELOPMENT_TEAM="${TEAM:?Set the development team ID}" build >xcode.log || {
    tail -40 xcode.log
    exit 1
}
app=Derived/Build/Products/Debug-iphoneos/unkernel.app
codesign --verify --deep --strict "$app"
[[ ! -e "$app/Frameworks/UKSyscall.framework" ]]
codesign --verify --strict "$app/Frameworks/Kernel.framework"
otool -L "$app/unkernel" >dependencies.txt
if grep -E '(Kernel|UKHost)\.framework' dependencies.txt; then exit 1; fi
"${pack[@]}" --verify "$app/Frameworks/Kernel.framework/Kernel"
shasum -a 256 "../../$elf" "$app/base.cpio" "$app/Frameworks/Kernel.framework/Kernel" >hashes.txt
if [[ $variant == app ]]; then
    codesign --verify --strict "$app/Frameworks/UKHost.framework"
    nm "$app/unkernel" >symbols.txt
    if grep -E '(_UKStart|runtime\.main|_crosscall2)' symbols.txt; then exit 1; fi
    shasum -a 256 "$app/Frameworks/UKHost.framework/UKHost" "$app/alpine.erofs" >>hashes.txt
fi
