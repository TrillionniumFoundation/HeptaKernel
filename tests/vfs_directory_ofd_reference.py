#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent object graph, full directory buffers, and host Linux semantics."""
from __future__ import annotations
import ctypes as C
import json
import os
from pathlib import Path
import platform
import struct
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_vfs_directory_ofd as layout
import ext2_dir_emit_batch_reference as batch
from test_guest_open_native import Model, get, put, words
MASK = (1 << 64) - 1


def valid_owner(raw):
    if len(raw) != 8992: return False
    fds = [get(raw, i * 32, 4) for i in range(8)]
    sides = [get(raw, 256 + i * 16, 2) for i in range(8)]
    ofds = [get(raw, 384 + i * 48, 6) for i in range(8)]
    for (generation, obj, mode, reserved), (tag, flags) in zip(fds, sides):
        if obj > 8 or mode > 3 or reserved or tag != generation or flags > 1: return False
        if (obj == 0) != (mode == 0): return False
        if not obj:
            if flags: return False
        else:
            _, inode, _, access, _, refs = ofds[obj - 1]
            if not inode or access != mode or not refs: return False
    for i, (generation, inode, cursor, access, flags, refs) in enumerate(ofds):
        if refs != sum(fd[1] == i + 1 for fd in fds): return False
        if not inode:
            if (cursor, access, flags, refs) != (0, 0, 0, 0): return False
        elif not (generation and inode <= 2 and cursor <= (1 << 63) - 1 and 1 <= access <= 3 and flags in (0, 1024) and refs):
            return False
    return get(raw, 776) <= 4096 and get(raw, 4888) <= 4096


def state(owner, fd=0, capacity=4096, mapping=(2, 0)):
    root = bytearray(batch.poison(layout.STATE_BYTES, 149))
    put(root, 0, fd, capacity, *mapping)
    root[layout.OWNER_OFFSET:layout.CONTEXT_OFFSET] = owner
    return bytes(root)


def oracle(image, before, output, payload, *, linear_return=None):
    if len(before) != layout.STATE_BYTES: return (-22) & MASK, before, output
    owner = before[layout.OWNER_OFFSET:layout.CONTEXT_OFFSET]
    if not valid_owner(owner): return (-5) & MASK, before, output
    fd, capacity = get(before) & 0xffffffff, get(before, 8) & 0xffffffff
    if fd >= 8 or not get(owner, fd * 32 + 8): return (-9) & MASK, before, output
    obj = get(owner, fd * 32 + 8); base = 384 + (obj - 1) * 48
    generation, inode, cursor, access, _, _ = get(owner, base, 6)
    if not access & 1: return (-9) & MASK, before, output
    disk_inode = get(before, 16 + (inode - 1) * 8)
    if not disk_inode: return (-20) & MASK, before, output
    if capacity > 0x7fffffff or capacity > len(output): return (-22) & MASK, before, output
    if generation == MASK: return (-75) & MASK, before, output
    after = bytearray(before); context = bytearray(before[layout.CONTEXT_OFFSET:])
    put(context, 0, disk_inode, cursor, capacity)
    if linear_return is None: linear_return = len(payload)
    result, context, emitted = batch.oracle(image, bytes(context), output,
        linear_return=linear_return, linear_payload=payload)
    after[layout.CONTEXT_OFFSET:] = context
    next_cursor = get(context, 8)
    if next_cursor != cursor:
        put(after, layout.OWNER_OFFSET + base, generation + 1)
        put(after, layout.OWNER_OFFSET + base + 16, next_cursor)
    return result, bytes(after), emitted


def linux_reference():
    """Real host syscalls; host directory cookies are never treated as ext2 cookies."""
    assert platform.system() == 'Linux' and platform.machine() == 'x86_64'
    libc = C.CDLL(None, use_errno=True); libc.syscall.restype = C.c_long
    trace = []; descriptors = set()
    def call(name, nr, *args):
        C.set_errno(0)
        raw = int(libc.syscall(C.c_long(nr), *args)); result = -C.get_errno() if raw == -1 else raw
        trace.append(dict(operation=name, number=nr, result=result))
        return result
    def opened(path):
        raw = os.fsencode(path)
        fd = call('openat', 257, C.c_long(-100), C.c_char_p(raw), C.c_long(os.O_RDONLY | os.O_DIRECTORY), C.c_long(0))
        assert fd >= 0; descriptors.add(fd); return fd
    def read(fd, capacity):
        data = C.create_string_buffer(b'\xa9' * max(capacity & 0xffffffff, 64))
        result = call('getdents64', 217, C.c_long(fd), C.c_void_p(C.addressof(data)), C.c_ulonglong(capacity))
        trace[-1].update(fd=fd, capacity=capacity, complete_output_hex=data.raw.hex())
        entries = []
        if result > 0:
            at = 0
            while at < result:
                inode, cookie, reclen, dtype = struct.unpack_from('<QqHB', data.raw, at)
                assert reclen >= 24 and reclen % 8 == 0 and at + reclen <= result
                name = data.raw[at + 19:at + reclen].split(b'\0', 1)[0]
                entries.append(dict(inode=inode, cookie=cookie, reclen=reclen, dtype=dtype, name_hex=name.hex()))
                at += reclen
            assert at == result
        trace[-1]['entries'] = entries
        return result, entries
    def seek(fd): assert call('lseek', 8, C.c_long(fd), C.c_long(0), C.c_long(os.SEEK_SET)) == 0
    try:
        with tempfile.TemporaryDirectory(prefix='heptakernel-directory-ofd-') as temp:
            directory = Path(temp)
            for name in ('alpha', 'beta', 'a-longer-record-name'):
                (directory / name).write_bytes(name.encode())
            (directory / 'subdirectory').mkdir(); (directory / 'link').symlink_to('alpha')
            full = opened(directory); count, expected = read(full, 8192)
            assert count > 0 and len(expected) == 7 and read(full, 8192)[0] == 0
            original = opened(directory)
            alias = call('dup', 32, C.c_long(original)); assert alias >= 0; descriptors.add(alias)
            independent = opened(directory)
            n, first = read(original, expected[0]['reclen']); assert n > 0 and first == expected[:1]
            n, second = read(alias, expected[1]['reclen']); assert n > 0 and second == expected[1:2]
            n, own_first = read(independent, expected[0]['reclen']); assert n > 0 and own_first == expected[:1]
            assert call('close', 3, C.c_long(original)) == 0; descriptors.remove(original)
            assert read(original, 64)[0] == -9
            _, suffix = read(alias, 8192); assert suffix == expected[2:]
            seek(alias); assert read(alias, 23)[0] == -22
            _, after_small = read(alias, expected[0]['reclen']); assert after_small == expected[:1]
            seek(alias); _, truncated = read(alias, (1 << 32) | expected[0]['reclen']); assert truncated == expected[:1]
            regular = os.open(directory / 'alpha', os.O_RDONLY); descriptors.add(regular)
            assert read(regular, 64)[0] == -20
            return dict(status='PASS', host=list(platform.uname()), trace=trace,
                actual_raw_syscalls=len(trace), actual_getdents64_calls=sum(row['number'] == 217 for row in trace),
                expected_entries=expected, shared_ofd_cursor=True, independent_open_cursor=True,
                close_preserves_alias=True, rewind=True, low32_count=True,
                host_cookies_compared_only_with_same_live_host_directory=True,
                byte_identity_with_different_ext2_image_claimed=False)
    finally:
        for fd in descriptors: os.close(fd)
