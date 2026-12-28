# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check syscall table offsets and actual symbol bindings from a foreign caller."""
import ctypes as c
from pathlib import Path
import sys

u32, ptr = c.c_uint32, c.c_void_p
header = [('struct_size', u32)]


class Table(c.Structure):
    _fields_ = header + [(name, ptr) for name in ('attach', 'request_stop', 'detach', 'socket', 'file')]


def check_group(lib, name, slots, size):
    class Group(c.Structure):
        _fields_ = header + ([('export_count', u32), ('exports', ptr)] if name == 'file' else []) + [(slot, ptr) for slot in slots.split()]

    get = getattr(lib, f'uk_host_{name}_ops')
    get.argtypes, get.restype = [], c.POINTER(Group)
    group = get().contents
    assert group.struct_size == c.sizeof(Group) == size
    for slot in slots.split():
        fn = getattr(lib, f'uk_host_{name}_{slot}')
        assert getattr(group, slot) == c.cast(fn, ptr).value, slot
    return group


def main(path):
    lib = c.CDLL(str(Path(path).resolve()))
    init = lib.uk_host_syscalls_init
    init.argtypes, init.restype = [c.POINTER(Table), u32], c.c_int32
    table = Table()
    assert c.sizeof(table) == 48 and init(c.byref(table), 47) == -22
    assert init(c.byref(table), 48) == 0 and table.struct_size == 48
    assert table.attach and table.request_stop and table.detach and not table.socket and not table.file
    net = check_group(lib, 'socket', 'create accept close bind listen connect getname shutdown '
                      'send recv readable_bytes getopt setopt arm ring', 128)
    files = check_group(lib, 'file', 'open create close read write truncate fsync readdir stat readlink '
                        'access chmod chown mkdir unlink rename chdir getcwd symlink ring cancel link statfs utimens', 208)
    init_all = lib.uk_host_syscalls_init_all
    init_all.argtypes, init_all.restype = [c.POINTER(Table)], c.c_int32
    assert init_all(None) == -22
    lifecycle = table.attach, table.request_stop, table.detach
    c.memset(c.byref(table), 0xff, c.sizeof(table))
    assert init_all(c.byref(table)) == 0 and table.struct_size == c.sizeof(table)
    assert lifecycle == (table.attach, table.request_stop, table.detach)
    assert (table.socket, table.file) == (c.addressof(net), c.addressof(files))
    assert not files.export_count and not files.exports and not lib.uk_host_socket_contexts()
    invoke = c.CFUNCTYPE(c.c_int64, ptr, ptr)
    assert invoke(net.create)(None, None) < 0
    print('PASS syscall FFI layouts, initializer and 36 operation addresses')


if __name__ == '__main__':
    main(sys.argv[1])
