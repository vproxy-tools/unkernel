#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Pack the native AArch64 PIE at its original GPAs, or audit a signed copy."""
import argparse
import hashlib
import plistlib
import struct
import subprocess
from pathlib import Path

PAGE = 16384
TEXT = 65536


def check(ok, what):
    if not ok:
        raise ValueError(what)


def parse(b, cap):
    check(TEXT < cap <= 1 << 32 and cap % PAGE == 0, 'capacity')
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', b)
    check(h[0][:7] == b'\x7fELF\2\1\1' and h[1:4] == (3, 183, 1), 'ELF architecture')
    check(h[8:11] == (64, 56, 5), 'program headers')
    ph = [struct.unpack_from('<II6Q', b, h[5] + i * 56) for i in range(5)]
    t, r, w = [p for p in ph if p[0] == 1]
    n, = [p for p in ph if p[0] == 4]
    d, = [p for p in ph if p[0] == 2]
    ro, rw = r[3], w[3]
    check(t[3] == TEXT and [t[1], r[1], w[1]] == [5, 4, 6], 'load layout')
    check(TEXT <= h[4] < TEXT + t[5] and h[4] % 4 == 0, 'entry')
    for p, limit in zip((t, r, w), (ro, rw, cap)):
        check(p[2] == p[3] == p[4] and p[3] % PAGE == 0 and
              0 < p[5] <= p[6] <= limit - p[3] and p[2] + p[5] <= len(b), 'load range')
    check(n[2] == n[3] == ro and n[5] == n[6] == 48 <= r[5], 'note range')
    note = struct.unpack_from('<III12s6I', b, ro)
    check(note[:7] == (9, 24, 0x4b570001, b'UNKERNEL'.ljust(12, b'\0'), 6, 1, 2)
          and note[8:] == (TEXT, 0) and not note[7] & ~0x193ff, 'unkernel note/ABI')
    check(d[2] == d[3] == rw and d[5] == d[6] <= w[5], 'dynamic range')
    dyn = list(struct.iter_unpack('<QQ', b[rw:rw+d[5]]))
    tags = dict(dyn)
    check(len(dyn) == len(tags) and dyn[-1] == (0, 0) and
          not set(tags) & {1, 2, 17, 23, 36} and tags.get(9) == 24, 'dynamic tags')
    rel, size = tags[7], tags[8]
    check(rel == ro + 48 and 0 < size <= ro + r[5] - rel and size % 24 == 0, 'RELA')
    end = rw + w[5]
    for dst, kind, add in struct.iter_unpack('<QQq', b[rel:rel+size]):
        check(kind == 1027 and dst % 8 == 0 and TEXT <= add < cap and
              (rel + size <= dst <= ro + r[5] - 8 or rw <= dst <= end - 8), 'relocation')
    image = bytearray(end)
    for p in (t, r, w):
        image[p[3]:p[3]+p[5]] = b[p[2]:p[2]+p[5]]
    return image, dict(ro=ro, rw=rw, entry=h[4], rela=rel, count=size//24,
                       end=rw+w[6], file_end=end, capacity=cap, flags=note[7])


def negative_tests(b, m):
    for offset, fmt, value in [(18, 'H', 62), (m['ro']+12, 'B', 0),
                               (m['ro']+24, 'I', 2), (m['ro']+36, 'I', 1 << 31),
                               (64+40, 'Q', 1 << 32),
                               (m['rela'], 'Q', TEXT), (24, 'Q', m['rw'])]:
        bad = bytearray(b)
        struct.pack_into('<'+fmt, bad, offset, value)
        try:
            parse(bad, m['capacity'])
        except ValueError:
            continue
        raise RuntimeError(f'accepted invalid ELF at {offset}')
    print('Rejected invalid architecture, note, ABI, segment, text relocation and entry')


def link(image, m):
    fw = Path('Kernel.framework')
    fw.mkdir(exist_ok=True)
    Path('text.bin').write_bytes(image[TEXT:m['ro']])
    Path('data.bin').write_bytes(image[m['ro']:])
    Path('image.s').write_text(f'''
.text
.p2align 14
.space {TEXT-PAGE}
.incbin "text.bin"
.data
.p2align 14
.incbin "data.bin"
.zerofill __DATA,__bss,_tail,{m['capacity']-len(image)},0
''')
    subprocess.run(['xcrun', '-sdk', 'iphoneos', 'clang', '-target', 'arm64-apple-ios17.4',
                    '-dynamiclib', 'image.s', '-install_name', '@rpath/Kernel.framework/Kernel',
                    '-o', fw/'Kernel'], check=True)
    info = dict(CFBundleIdentifier='io.vproxy.unkernel.Kernel', CFBundleExecutable='Kernel',
                CFBundleName='Kernel', CFBundlePackageType='FMWK', CFBundleVersion='1',
                CFBundleShortVersionString='1.0', MinimumOSVersion='17.4',
                CFBundleSupportedPlatforms=['iPhoneOS'], UIDeviceFamily=[1, 2])
    (fw/'Info.plist').write_bytes(plistlib.dumps(info))
    return fw/'Kernel'


def audit(path, image, m):
    b = path.read_bytes()
    magic, cpu, _, kind, count, size = struct.unpack_from('<6I', b)
    check((magic, cpu, kind) == (0xfeedfacf, 0x100000c, 6) and size <= PAGE-32, 'Mach header')
    pos, segments, ids = 32, [], []
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', b, pos)
        check(8 <= length <= 32 + size - pos, 'command length')
        if cmd == 0x19:
            seg = struct.unpack_from('<16s4Q2I', b, pos+8)
            segments.append((seg[0].rstrip(b'\0'), *seg[1:]))
        elif cmd == 0x1b:
            ids.append(b[pos+8:pos+length])
        pos += length
    ro, cap = m['ro'], m['capacity']
    end = (len(image) + PAGE-1) & -PAGE
    text, data, le = segments
    uuid, = ids
    check(len(uuid) == 16 and pos == 32 + size, 'UUID/load commands')
    check(text == (b'__TEXT', 0, ro, 0, ro, 5, 5), '__TEXT')
    check(data == (b'__DATA', ro, cap-ro, ro, end-ro, 3, 3), '__DATA')
    check(le[0:2] == (b'__LINKEDIT', cap) and le[3] == end and
          0 < le[4] <= le[2] and end+le[4] <= len(b) and le[-2:] == (1, 1), '__LINKEDIT')
    check(b[TEXT:len(image)] == image[TEXT:], 'payload including note, entry and relocations')
    print(path, hashlib.sha256(b).hexdigest(), f"entry={m['entry']:#x} RELATIVE={m['count']}",
          f'text relocations=0 __LINKEDIT={cap:#x}')
    return ('// Generated by hosts/ios/kernel.py\n' +
            ''.join(f'#define UK_IMAGE_{k.upper()} {v}ULL\n' for k, v in m.items()) +
            '#define UK_IMAGE_UUID {' + ','.join(map(str, uuid)) + '}\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('--capacity', type=int, default=4096, help='MiB')
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--variant', choices=['up', 'smp', 'no-report'], required=True)
    args = parser.parse_args()
    elf = args.elf.read_bytes()
    image, meta = parse(elf, args.capacity << 20)
    check(bool(meta['flags'] & 1) == (args.variant == 'smp'), 'UP/SMP mismatch')
    check(bool(meta['flags'] & 8) == (args.variant != 'no-report'), 'reporter mismatch')
    header = Path('kernel_image.h')
    if args.verify:
        check(audit(args.verify, image, meta) == header.read_text(), 'build record')
    else:
        negative_tests(elf, meta)
        header.write_text(audit(link(image, meta), image, meta))
