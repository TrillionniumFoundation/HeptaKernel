#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native one-call openat versus original path, staged owners and real Linux."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT))
from test_guest_open_native import get, put, words, signed, namespace, prepare, invoke as call_original
from test_guest_open_otrunc_native import Model, compose
from test_x86_vfs_syscall_frame import SAVED, U64, sha
from test_pmm_multi_arena import compile_hia, text_bytes
from vfs_open_syscall_support import SOURCE, binding
from tools.bootstrap_hia_kernel import validate_compiler

BASE = 0x600000
HIGH = 0xa5c31f4800000000
PIN_MAGIC = 3544385981132393288
CLO, APPEND, TRUNC = 524288, 1024, 512


def load(path):
    fn = C.CDLL(str(Path(path).resolve())).f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_int32
    return fn


def request(name=b'alpha\0', flags=2, directory=-100, pointer=None, offset=32, catalog=None, nr=257, seed=0, mode=None):
    rng = random.Random(seed)
    registers = {n: rng.getrandbits(64) for n in SAVED}
    registers.update(rax=nr & U64, rdi=directory & U64, rsi=(BASE + offset if pointer is None else pointer) & U64, rdx=flags & U64)
    if mode is not None:
        registers['r10'] = mode & U64
    q = words(*(registers[n] for n in SAVED)) + (namespace() if catalog is None else catalog)
    user = bytearray(rng.randbytes(4096))
    if name is not None:
        assert 0 <= offset <= offset + len(name) <= 4096
        user[offset:offset + len(name)] = name
    return q, bytes(user)


def state(model, active=None, epoch=1):
    canonical = model.encode()
    if active is None:
        return canonical
    version = 0 if active == 0 else model.inodes[active - 1][0]
    return canonical + words(PIN_MAGIC, epoch, active, version)


def invoke(fn, q, user, canonical):
    result, after_user, after = call_original(fn, q, user, canonical)
    assert after_user == user, 'openat wrote the admitted user page'
    if result < 0:
        assert after == canonical, 'openat refusal wrote canonical state'
    return result, after_user, after


def legacy(functions, q, user, canonical):
    if len(q) != 224 or len(user) != 4096 or len(canonical) not in (8992, 9024):
        return -5, user, canonical
    if get(q) != 257:
        return -38, user, canonical
    path_request = words(get(q, 24), get(q, 40), get(q, 32), BASE) + user
    catalog = q[128:]
    code, admission, after_catalog = call_original(functions['path'], path_request + words(1), bytes(48), catalog)
    assert code == 0 and after_catalog == catalog
    _, code, plan = prepare(functions['owner'], canonical[:8992], 13, get(admission, 8))
    if code or get(plan, 8):
        return (-5 if code else signed(get(plan, 8))), user, canonical
    code, resolved, after_catalog = call_original(functions['path'], path_request, bytes(48), catalog)
    assert after_catalog == catalog
    if code or get(resolved, 8):
        return (-5 if code else signed(get(resolved, 8))), user, canonical
    if len(canonical) == 9024:
        code, gate, unchanged = call_original(functions['exec'], words(3, get(resolved, 16), get(q, 40)), bytes(24), canonical)
        assert unchanged == canonical
        if code or get(gate, 8):
            return (-5 if code else signed(get(gate, 8))), user, canonical
    result, after, _, _ = compose(functions, canonical[:8992], 0, *get(resolved, 16, 4))
    return result, user, after + canonical[8992:]


def occupied(mask, shared):
    model = Model()
    for fd in range(8):
        if not mask & (1 << fd):
            continue
        obj = 0 if shared else fd
        model.fds[fd] = [model.fds[fd][0], obj, bool(fd & 1)]
        if model.ofds[obj][1] is None:
            model.ofds[obj] = [model.ofds[obj][0], obj % 2, 17 + 19 * obj, 1 + obj % 3, APPEND if obj % 2 else 0, 0]
        model.ofds[obj][5] += 1
    return model


def expected_open(model, inode, flags, active=None):
    # This independent object model covers admitted canonical graphs. Pin and
    # request/schema faults are exercised separately against original natives.
    if all(row[1] is not None for row in model.fds) or all(row[1] is not None for row in model.ofds):
        return -24
    fd = next(i for i, row in enumerate(model.fds) if row[1] is None)
    obj = next(i for i, row in enumerate(model.ofds) if row[1] is None)
    if model.fds[fd][0] == U64 or model.ofds[obj][0] == U64:
        return -75
    flags &= 0xffffffff
    if flags & 3 == 3:
        return -22
    if flags & ~525827:
        return -95
    if active == inode and flags & 515:
        return -26
    return model.operate(0, inode, (flags & 3) + 1, flags & 1536, int(bool(flags & CLO)))[0]


def campaign(fn, functions):
    groups = {}; calls = 0
    def check(q, user, before, kind, wanted=None):
        nonlocal calls
        original = legacy(functions, q, user, before)
        if wanted is not None:
            assert original == wanted, ('original native / model', kind, original[0], wanted[0])
        actual = invoke(fn, q, user, before)
        assert actual == original, (kind, actual[0], original[0], next((i for i, (a, b) in enumerate(zip(actual[2], original[2])) if a != b), None))
        groups[kind] = groups.get(kind, 0) + 1; calls += 1
        return actual

    for shared in (False, True):
        for mask in range(256):
            for inode in (1, 2):
                for active in (None, 0, 1, 2):
                    model = occupied(mask, shared)
                    flags = (mask % 3) | (TRUNC if mask & 1 else 0) | (APPEND if mask & 2 else 0) | (CLO if mask & 4 else 0) | HIGH
                    before = state(model, active); q, user = request((b'alpha' if inode == 1 else b'beta') + b'\0', flags, seed=mask)
                    answer = expected_open(model, inode, flags, active)
                    check(q, user, before, 'all-fd-patterns-and-pins', (answer, user, state(model, active)))
    for access in (0, 1, 2):
        for extras in (0, TRUNC, APPEND, TRUNC | APPEND, CLO, CLO | TRUNC, CLO | APPEND, CLO | TRUNC | APPEND):
            for old_size in (0, 1, 6, 4095, 4096):
                for epoch in (0, U64 - 1, U64):
                    for active in (None, 0):
                        model = occupied(5, True)
                        model.inodes[0] = [epoch, old_size, bytearray(b'\xa5' * 4096)]
                        flags = access | extras
                        before = state(model, active); q, user = request(flags=flags, mode=U64)
                        answer = expected_open(model, 1, flags, active)
                        check(q, user, before, 'inode-size-epoch-tail', (answer, user, state(model, active)))
    for field in ('fd', 'ofd'):
        for generation in (0, U64 - 2, U64 - 1, U64):
            for active in (None, 0, 1):
                for flags in (0, 2, TRUNC, 2 | TRUNC | CLO):
                    model = occupied(5, True)
                    (model.fds[1] if field == 'fd' else model.ofds[1])[0] = generation
                    before = state(model, active); q, user = request(flags=flags)
                    answer = expected_open(model, 1, flags, active)
                    check(q, user, before, 'allocation-epoch', (answer, user, state(model, active)))

    names = ((b'alpha\0', -100, 0), (b'/alpha\0', 7, 0), (b'beta\0', HIGH | 0xffffff9c, 0),
             (b'nope\0', -100, -2), (b'\0', -100, -2), (b'/\0', -100, -95),
             (b'alpha/\0', -100, -95), (b'//alpha\0', -100, -95), (b'.\0', -100, -95),
             (b'..\0', -100, -95), (b'alpha\0', 7, -95), (b'x' * 64, -100, -36))
    for full in (False, True):
        for active in (None, 0, 1):
            for name, directory, ordinary_error in names:
                for flags in (0, 2 | TRUNC, 3, 7, 64, HIGH | 2):
                    model = occupied(255 if full else 0, False)
                    q, user = request(name, flags, directory)
                    before = state(model, active)
                    actual = check(q, user, before, 'path-flags-capacity-order')
                    if full: assert actual == (-24, user, before)
                    elif name in (b'\0', b'x' * 64): assert actual == (ordinary_error, user, before)
            for pointer in (0, 1, BASE - 1, BASE + 4096, 1 << 47, 1 << 63, U64):
                before = state(occupied(255 if full else 0, False), active)
                q, user = request(pointer=pointer, flags=3)
                check(q, user, before, 'bad-pointer-order', (-24 if full else -14, user, before))
    for offset, name, wanted in ((4091, b'beta\0', 0), (4090, b'alpha\0', 0), (4095, b'\0', -2),
                                 (4095, b'x', -14), (4032, b'x' * 64, -36), (4033, b'x' * 63, -14)):
        q, user = request(name, offset=offset); before = state(Model(), 0)
        actual = check(q, user, before, 'path-page-boundary'); assert actual[0] == wanted

    for offset in range(96):
        for bit in (1, 128):
            catalog = bytearray(namespace()); catalog[offset] ^= bit
            for full in (False, True):
                q, user = request(catalog=bytes(catalog)); before = state(occupied(255 if full else 0, False), 0)
                actual = check(q, user, before, 'complete-namespace')
                if full: assert actual == (-24, user, before)
    catalogs = []
    alias = bytearray(namespace()); put(alias, 48, 1); catalogs.append((bytes(alias), b'beta\0', 1))
    swap = bytearray(namespace()); put(swap, 0, 2); put(swap, 48, 1); catalogs.append((bytes(swap), b'alpha\0', 2))
    for size in (1, 2, 7, 30, 31):
        a = b'a' * size; b = b'b' * size
        cat = words(2, size) + a + bytes(32 - size) + words(1, size) + b + bytes(32 - size)
        catalogs.extend(((cat, a + b'\0', 2), (cat, b + b'\0', 1)))
    for cat, name, inode in catalogs:
        model = Model(); before = state(model, 0); q, user = request(name, catalog=cat, flags=TRUNC | CLO)
        answer = expected_open(model, inode, TRUNC | CLO, 0)
        check(q, user, before, 'dynamic-namespace', (answer, user, state(model, 0)))
    duplicate = namespace()[:48] * 2
    q, user = request(catalog=duplicate); before = state(Model(), 0)
    check(q, user, before, 'duplicate-namespace', (-5, user, before))

    base = state(occupied(37, True), 1)
    for offset in (0, 8, 16, 24, 32, 40, 48, 56, 256, 264, 272, 280, 384, 392, 400, 408, 416, 424, 432, 440, 768, 776, 4880, 4888, 8992, 9000, 9008, 9016):
        for bit in (1, 128):
            changed = bytearray(base); changed[offset] ^= bit
            for name, flags in ((b'alpha\0', 0), (b'beta\0', TRUNC), (b'nope\0', 0), (b'\0', 0)):
                q, user = request(name, flags); check(q, user, bytes(changed), 'malformed-graph-and-pin')
    for epoch in (0, U64):
        for active in (0, 1, 2):
            q, user = request(flags=0); before = state(Model(), active, epoch)
            check(q, user, before, 'exec-epoch-boundary')
    for nr in (0, 1, 3, 8, 59, 72, 256, 258, HIGH | 257, U64):
        q, user = request(nr=nr); before = state(Model(), 0)
        check(q, user, before, 'unknown-syscall', (-38, user, before))
    for index, sizes in ((0, (0, 1, 128, 223, 225, 320)), (1, (0, 1, 4095, 4097)), (2, (0, 1, 8991, 8993, 9023, 9025))):
        for size in sizes:
            q, user = request(); values = [q, user, state(Model(), 0)]
            values[index] = (values[index] + bytes(size))[:size]
            check(*values, 'view-shape', (-5, values[1], values[2]))
    return dict(calls=calls, groups=groups)


def mutation_specs():
    q, user = request(flags=2 | CLO | HIGH)
    plain = state(Model(), 0)
    full = state(occupied(255, False), 0)
    invalid_namespace = bytearray(namespace()); invalid_namespace[-1] = 1
    corrupt = bytearray(plain); corrupt[7 * 32 + 24] = 1
    pin_bad = bytearray(state(Model(), 2)); pin_bad[-1] ^= 1
    allocation = Model(); allocation.fds[0][0] = U64
    inode = Model(); inode.inodes[0][0] = U64
    tail = Model(); tail.inodes[0][2][:] = b'\xa5' * 4096
    def case(old, new, pair=(q, user), canonical=plain): return old, new, *pair, canonical
    return {
        'wrong-path-register': case(b'block start(start_q:readbuf,start_u:mutbuf)\n  start_at:u64 = const() {"value":32}', b'block start(start_q:readbuf,start_u:mutbuf)\n  start_at:u64 = const() {"value":24}'),
        'full-width-flags': case(b'flags_mask:u64 = const() {"value":4294967295}', b'flags_mask:u64 = const() {"value":18446744073709551615}'),
        'name-before-capacity': case(b'  branch capture_valid allocate(capture_q,capture_u,capture_s,capture_exec,capture_name) internal()',
            b'  early_high:u64 = const() {"value":9223372036854775808}\n  early_error:bool = compare.ge(capture_name,early_high)\n  branch early_error error(capture_name) early_valid(capture_q,capture_u,capture_s,capture_exec,capture_name,capture_valid)\nblock early_valid(early_q:readbuf,early_u:mutbuf,early_s:mutbuf,early_exec:bool,early_name:u64,early_good:bool)\n  branch early_good allocate(early_q,early_u,early_s,early_exec,early_name) internal()', request(pointer=0), full),
        'skip-state-validation': case(b'capture_valid:bool = call(capture_s) {"function":"op_state_valid"}', b'capture_valid:bool = const() {"value":true}', canonical=bytes(corrupt)),
        'ignore-last-namespace-byte': case(b'chars_width:u64 = const() {"value":32}', b'chars_width:u64 = const() {"value":31}', request(catalog=bytes(invalid_namespace))),
        'accept-duplicate-name': case(b'unique_same:bool = compare.eq(unique_a,unique_b)', b'unique_same:bool = const() {"value":false}', request(catalog=namespace()[:48] * 2)),
        'skip-pin-validation': case(b'pin_good:bool = call(pin_s) {"function":"op_exec_pin_valid"}', b'pin_good:bool = const() {"value":true}', canonical=bytes(pin_bad)),
        'skip-executable-write-gate': case(b'gate_busy:bool = bool.and(gate_same,gate_write)', b'gate_busy:bool = const() {"value":false}', request(flags=TRUNC), state(Model(), 1)),
        'omit-truncation': case(b'start_truncate:bool = compare.ne(start_bits,start_zero)', b'start_truncate:bool = const() {"value":false}', request(flags=TRUNC)),
        'omit-zero-data': case(b'  _ = buffer.store(byte_s,byte_index,byte_zero)\n', b'', request(flags=TRUNC)),
        'zero-unowned-tail': case(b'start_size:u64 = call(start_s,start_ib,start_eight) {"function":"op_field"}', b'start_size:u64 = const() {"value":4096}', request(flags=TRUNC), state(tail, 0)),
        'omit-fd-generation': case(b'call(metadata_s,metadata_fb,metadata_nextfg) {"function":"op_put"}', b'call(metadata_s,metadata_fb,metadata_fg) {"function":"op_put"}'),
        'drop-cloexec': case(b'metadata_clo:u64 = select(metadata_isclo,metadata_one,metadata_zero)', b'metadata_clo:u64 = select(metadata_isclo,metadata_zero,metadata_zero)'),
        'fresh-open-wrong-references': case(b'call(metadata_s,metadata_ob,metadata_nextog,metadata_inode,metadata_zero,metadata_mode,metadata_append,metadata_one)', b'call(metadata_s,metadata_ob,metadata_nextog,metadata_inode,metadata_zero,metadata_mode,metadata_append,metadata_zero)'),
        'ignore-allocation-epoch': case(b'versions_room:bool = bool.and(versions_a,versions_b)', b'versions_room:bool = const() {"value":true}', canonical=state(allocation, 0)),
        'ignore-inode-epoch': case(b'inode_capacity_good:bool = bool.or(inode_capacity_empty,inode_capacity_room)', b'inode_capacity_good:bool = const() {"value":true}', request(flags=TRUNC), state(inode, 0)),
    }


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); page = mmap.PAGESIZE
    libc = C.CDLL(None); libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; libc.mprotect.restype = C.c_int
    class Buffer:
        def __init__(self, data, readonly, start):
            self.size = len(data); pages = max(1, (self.size + page - 1) // page); self.extent = (pages + 2) * page
            self.map = mmap.mmap(-1, self.extent); self.base = C.addressof(C.c_char.from_buffer(self.map))
            self.ptr = self.base + page if start else self.base + (pages + 1) * page - self.size
            assert libc.mprotect(self.base, page, 0) == libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            if data: C.memmove(self.ptr, data, len(data))
            if readonly: assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0
        def read(self): return C.string_at(self.ptr, self.size)
        def close(self):
            assert libc.mprotect(self.base, self.extent, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.map.close()
    rows = []
    for active in (None, 0, 1, 2):
        for flags in (0, 2 | CLO, TRUNC, 2 | TRUNC | APPEND):
            model = Model(); before = state(model, active); q, user = request(flags=flags)
            answer = expected_open(model, 1, flags, active)
            rows.append((q, user, before, answer, state(model, active)))
    for pointer in (0, BASE + 4096, U64):
        for full in (False, True):
            q, user = request(pointer=pointer); before = state(occupied(255 if full else 0, False), 0)
            rows.append((q, user, before, -24 if full else -14, before))
    q, user = request(); before = bytearray(state(Model(), 0)); before[-1] = 1
    rows.append((q, user, bytes(before), -5, bytes(before)))
    calls = 0
    for start in (False, True):
        for q, user, before, answer, after in rows:
            buffers = [Buffer(q, True, start), Buffer(user, True, start), Buffer(before, before == after, start)]
            try:
                result = fn(*(v for b in buffers for v in (b.ptr, b.size)))
                assert (result, buffers[0].read(), buffers[1].read(), buffers[2].read()) == (answer, q, user, after)
                calls += 1
            finally:
                for b in buffers: b.close()
    readonly_inode = 0
    for active in (None, 0, 2):
        for empty in (False, True):
            model = Model(); flags = TRUNC if empty else 2 | CLO
            if empty: model.inodes[0] = [U64, 0, bytearray(b'\xa5' * 4096)]
            before = state(model, active); answer = expected_open(model, 1, flags, active); after = state(model, active)
            q, user = request(flags=flags); qb, ub = Buffer(q, True, False), Buffer(user, True, False)
            mapping = mmap.mmap(-1, 5 * page); base = C.addressof(C.c_char.from_buffer(mapping)); ptr = base + page - 768
            C.memmove(ptr, before, len(before)); assert libc.mprotect(base + page, 4 * page, mmap.PROT_READ) == 0
            try:
                assert fn(qb.ptr, 224, ub.ptr, 4096, ptr, len(before)) == answer
                assert C.string_at(ptr, len(before)) == after and qb.read() == q and ub.read() == user
                readonly_inode += 1
            finally:
                assert libc.mprotect(base, 5 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
                mapping.close(); qb.close(); ub.close()
    dead = Buffer(b'', True, False)
    try:
        for lengths in ((223, 4096, 8992), (224, 4095, 8992), (224, 4096, 9023)):
            assert fn(*(v for n in lengths for v in (dead.ptr, n))) == -5
        for nr in (3, HIGH | 257):
            qb = Buffer(words(nr), True, False)
            try: assert fn(qb.ptr, 224, dead.ptr, 4096, dead.ptr, 9024) == -38
            finally: qb.close()
        for full in (False, True):
            q, _ = request(pointer=0); qb = Buffer(q[:48], True, False)
            sb = Buffer(state(occupied(255 if full else 0, False), 0), True, False)
            try: assert fn(qb.ptr, 224, dead.ptr, 4096, sb.ptr, sb.size) == (-24 if full else -14)
            finally: qb.close(); sb.close()
    finally: dead.close()
    # The declared exec pin is inaccessible when an earlier name/flags/lookup
    # refusal must win. The canonical prefix remains fully readable.
    unread_pin = 0
    for name, flags, pointer, expected in ((b'\0', 0, None, -2), (b'nope\0', 0, None, -2), (b'alpha\0', 3, None, -22),
                                           (b'alpha\0', 64, None, -95), (b'alpha\0', 0, 0, -14)):
        q, user = request(name, flags, pointer=pointer); qb, ub = Buffer(q, True, False), Buffer(user, True, False)
        before = state(Model(), 0); mapping = mmap.mmap(-1, 5 * page); base = C.addressof(C.c_char.from_buffer(mapping)); ptr = base + 3 * page - 8992
        C.memmove(ptr, before, len(before)); assert libc.mprotect(base, 3 * page, mmap.PROT_READ) == 0
        assert libc.mprotect(base + 3 * page, 2 * page, 0) == 0
        try:
            assert fn(qb.ptr, 224, ub.ptr, 4096, ptr, 9024) == expected
            assert C.string_at(ptr, 8992) == before[:8992]; unread_pin += 1
        finally:
            assert libc.mprotect(base, 5 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close(); qb.close(); ub.close()
    return dict(exact_start_end_calls=calls, readonly_inode_and_pin_calls=readonly_inode,
                inaccessible_shape_preflights=3, unsupported_word0_only=2,
                invalid_pointer_with_inaccessible_user_and_namespace=2, inaccessible_early_refused_pin=unread_pin)


def raw_syscall():
    syscall = C.CDLL(None, use_errno=True).syscall; syscall.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & U64) for x in args))
        return -C.get_errno() if result == -1 else result
    return raw


def linux_campaign(fn, artifacts):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = raw_syscall(); base = 64; limit = base + 8
    original = resource.getrlimit(resource.RLIMIT_NOFILE); assert original[0] >= limit
    assert all(raw(72, fd, 1, 0) == -9 for fd in range(base, limit))
    history = []; order = []; pin_results = []; native_opens = 0
    with tempfile.TemporaryDirectory(prefix='native-openat-linux-') as temporary:
        directory = Path(temporary)
        # The model includes the full signed loff_t seek range. Keep the
        # pathname/openat exercise, but back its two data inodes with shmem;
        # TMPDIR may be an extent filesystem whose s_maxbytes rejects the
        # setup seek before the operation under comparison is reached.
        masters = []; backings = []
        for name, data in (('alpha', b'abcdef'), ('beta', b'UVWXYZ')):
            descriptor = os.memfd_create('hepta-openat-' + name, os.MFD_CLOEXEC)
            masters.append(descriptor)
            assert os.pwrite(descriptor, data, 0) == len(data)
            (directory / name).symlink_to('/proc/self/fd/' + str(descriptor))
            filesystem = C.create_string_buffer(256)
            assert raw(138, descriptor, C.addressof(filesystem)) == 0
            assert get(filesystem.raw, 0) == 0x01021994, 'expected TMPFS_MAGIC'
            assert raw(8, descriptor, (1 << 63) - 1, 0) == (1 << 63) - 1
            assert raw(8, descriptor, 0, 0) == 0
            backings.append(dict(name=name, kind='memfd-shmem',
                f_type=get(filesystem.raw, 0), full_signed_seek_range_observed=True))
        # A private executable has write permission before execution. Using
        # the runtime interpreter itself can stop at EACCES before Linux's
        # executable-inode gate and therefore cannot establish ETXTBSY.
        executable_source = Path('/bin/sleep').resolve(); executable_bytes = executable_source.read_bytes()
        executable = directory / 'active-program'; executable.write_bytes(executable_bytes); executable.chmod(0o700)
        (artifacts / 'linux-active-executable').write_bytes(executable_bytes)
        holders = []; oldcwd = Path.cwd(); os.chdir(directory)
        for fd in range(3, base):
            if raw(72, fd, 1, 0) == -9:
                assert raw(292, masters[0], fd, CLO) == fd; holders.append(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, original[1])); model = Model()
        def check_files():
            for master, inode in zip(masters, model.inodes): assert os.pread(master, 4097, 0) == bytes(inode[2][:inode[1]])
            slots = {}
            for i, (_, obj, clo) in enumerate(model.fds):
                got = raw(72, base + i, 1, 0)
                if obj is None: assert got == -9
                else:
                    desc = model.ofds[obj]; cursor = raw(8, base + i, 0, 1); flags = raw(72, base + i, 3, 0)
                    assert (got, cursor, flags & 1539) == (int(clo), desc[2], (desc[3] - 1) | desc[4])
                    slots[str(i)] = dict(cloexec=got, cursor=cursor, flags=flags)
            return slots
        rng = random.Random(0x257224)
        executing = subprocess.Popen([str(executable), '300'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            assert executing.poll() is None and Path('/proc/' + str(executing.pid) + '/exe').read_bytes() == executable_bytes
            for i in range(384):
                operation = 'open' if i < 8 or rng.randrange(3) == 0 else rng.choice(('close', 'dup', 'seek', 'truncate'))
                if operation == 'open':
                    inode = rng.choice((1, 2)); name = b'alpha' if inode == 1 else b'beta'
                    flags = rng.randrange(3) | rng.choice((0, TRUNC, APPEND, CLO, TRUNC | APPEND | CLO)) | (HIGH if i & 1 else 0)
                    directory_fd = (HIGH | 0xffffff9c) if i & 2 else -100
                    q, user = request(name + b'\0', flags, directory_fd, seed=i, mode=rng.getrandbits(64))
                    before = state(model, 0); answer = expected_open(model, inode, flags, 0)
                    actual = invoke(fn, q, user, before); assert actual == (answer, user, state(model, 0))
                    path = C.create_string_buffer(name); real = raw(257, directory_fd, C.addressof(path), flags, get(q, 64))
                    if real >= 0: real -= base
                    native_opens += 1
                else:
                    fd = rng.randrange(10); high = HIGH if i & 1 else 0
                    translated = high | (base + fd); fd |= high
                    if operation == 'close': answer = model.operate(2, fd)[0]; real = raw(3, translated)
                    elif operation == 'dup':
                        answer = model.operate(1, fd)[0]; real = raw(32, translated)
                        if real >= 0: real -= base
                    elif operation == 'seek':
                        offset = rng.choice((0, 1, 17, 4097, (1 << 63) - 1)); answer = model.operate(7, fd, offset, 0)[0]; real = raw(8, translated, offset, 0)
                    else:
                        length = rng.choice((0, 1, 6, 16)); answer = model.operate(8, fd, length)[0]; real = raw(77, translated, length)
                assert real == answer, (i, operation, real, answer)
                history.append(dict(sequence=i, operation=operation, result=real, live_slots=check_files(), canonical_sha256=sha(state(model, 0))))
            for fd in range(8):
                if model.fds[fd][1] is not None: continue
                q, user = request(); before = state(model, 0); answer = expected_open(model, 1, 2, 0)
                assert invoke(fn, q, user, before) == (answer, user, state(model, 0))
                path = C.create_string_buffer(b'alpha'); assert raw(257, -100, C.addressof(path), 2, 0) == base + answer
                native_opens += 1
            for name, pointer, flags, older in ((b'alpha\0', None, TRUNC, -24), (b'nope\0', None, TRUNC, -24),
                                                (b'alpha\0', None, 3 | TRUNC, -24), (b'\0', None, TRUNC, -2),
                                                (b'alpha\0', 0, TRUNC, -14), (b'alpha\0', U64, TRUNC, -14)):
                q, user = request(name, flags, pointer=pointer); before = state(model, 0)
                assert invoke(fn, q, user, before) == (-24, user, before)
                path = C.create_string_buffer(name); real = raw(257, -100, C.addressof(path) if pointer is None else pointer, flags, 0)
                order.append(dict(name=name.rstrip(b'\0').decode(), pointer=pointer, flags=flags, actual=real, pinned=-24, older=older))
                native_opens += 1; check_files()
            assert [r['actual'] for r in order] in ([r['pinned'] for r in order], [r['older'] for r in order])
            for fd in range(base, limit): raw(3, fd)
            # The private running ELF is an actual Linux executable inode.
            # Read-only opens succeed; write/truncate opens receive ETXTBSY.
            for flags in (0, CLO, APPEND, 1, 2, TRUNC, 1 | TRUNC, 2 | CLO, HIGH | TRUNC):
                m = Model(); before = state(m, 1); q, user = request(flags=flags)
                answer = expected_open(m, 1, flags, 1)
                assert invoke(fn, q, user, before) == (answer, user, state(m, 1))
                assert executing.poll() is None
                path = C.create_string_buffer(os.fsencode(executable)); real = raw(257, -100, C.addressof(path), flags, 0)
                if real >= 0: descriptor = real; real -= base; assert raw(3, descriptor) == 0
                assert real == answer, (flags, real, answer)
                native_opens += 1; pin_results.append(dict(flags=flags, actual=real, pinned=answer))
        finally:
            executing.terminate(); executing.wait(timeout=5)
            for fd in range(base, limit): raw(3, fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, original)
            for fd in holders: os.close(fd)
            for fd in masters: os.close(fd)
            os.chdir(oldcwd)
    return dict(status='PASS', raw_trace_operations=len(history), native_openat_calls=native_opens,
                linux_data_backings=backings, pathname_transport='private symlinks to owned memfd descriptors',
                history=history, allocation_name_error_order=order,
                host_order_differences=[r for r in order if r['actual'] != r['pinned']],
                executable_inode_gate=pin_results, linux_release=os.uname().release,
                actual_running_executable=dict(source=str(executable_source), bytes=len(executable_bytes), sha256=sha(executable_bytes), writable_mode_before_execution='0700'),
                private_fd_window=[base, limit - 1], bounded_generation_exhaustion_compared_to_linux=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path); ap.add_argument('--kernel-compiler-dir', type=Path); ap.add_argument('--output', type=Path)
    ap.add_argument('--guard-worker', type=Path); ap.add_argument('--linux-worker', type=Path); args = ap.parse_args()
    if args.guard_worker: print(json.dumps(guards(load(args.guard_worker)))); return
    if args.linux_worker: print(json.dumps(linux_campaign(load(args.linux_worker), args.linux_worker.resolve().parent))); return
    if not args.compiler or not args.kernel_compiler_dir or not args.output: ap.error('--compiler, --kernel-compiler-dir and --output required')
    compiler = args.compiler.resolve(); kernel_dir = args.kernel_compiler_dir.resolve(); kernel = kernel_dir / 'compiler-rebuilt-2'
    identity = validate_compiler(kernel_dir); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    names = {'owner': 'vfs_open_owner', 'path': 'vfs_open_existing_path', 'install': 'vfs_fd_lifecycle', 'trunc': 'vfs_ram_file_truncate', 'exec': 'vfs_exec_image'}
    paths = {SOURCE, Path(__file__).resolve(), ROOT / 'tests/vfs_open_syscall_support.py', compiler, kernel,
             ROOT / 'compatibility/hia-toolchain-lock.json', ROOT / 'compatibility/hia-kernel-toolchain-lock.json',
             *(ROOT / ('src/' + name + '.hepta') for name in names.values())}
    paths |= {Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m, '__file__', None)
              and Path(m.__file__).is_file() and Path(m.__file__).resolve().is_relative_to(ROOT)}
    inputs = {str(p): sha(p.read_bytes()) for p in sorted(paths)}
    report = dict(schema='heptakernel.native-vfs-open-syscalls.v1', status='FAIL', inputs=inputs,
                  source_binding=binding(), kernel_compiler=identity, mutants={}, full_linux_acceptance='HOLD')
    try:
        assert sha(compiler.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        def build(data, label, tool=compiler):
            native = compile_hia(tool, data); assert native == compile_hia(tool, data)
            obj, shared = out / (label + '.o'), out / (label + '.so'); obj.write_bytes(native)
            subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(shared), str(obj)], check=True)
            assert not subprocess.check_output(['nm', '-u', obj]).strip() and text_bytes(obj) == text_bytes(shared)
            return load(shared), dict(source_sha256=sha(data), object_sha256=sha(native), shared_sha256=sha(shared.read_bytes()),
                text_sha256=sha(text_bytes(obj)), text_bytes=len(text_bytes(obj)), empty_PATH_identical_compiles=2, shared_text_identical=True)
        source = SOURCE.read_bytes(); fn, report['native'] = build(source, 'open')
        functions = {}; originals = {}
        for label, name in names.items():
            functions[label], originals[label] = build((ROOT / ('src/' + name + '.hepta')).read_bytes(), 'original-' + label, kernel if label == 'exec' else compiler)
        report['originals'] = originals; report['campaign'] = campaign(fn, functions)
        print(json.dumps(dict(native_calls=report['campaign']['calls'], status='PASS')), flush=True)
        for worker in ('guard', 'linux'):
            process = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--' + worker + '-worker', str(out / 'open.so')], capture_output=True, timeout=60)
            (out / (worker + '.stdout')).write_bytes(process.stdout); (out / (worker + '.stderr')).write_bytes(process.stderr)
            assert process.returncode == 0, (worker, process.returncode, process.stderr)
            report[worker] = json.loads(process.stdout)
        for name, (old, new, q, user, canonical) in mutation_specs().items():
            assert source.count(old) == 1, (name, source.count(old))
            changed = source.replace(old, new); (out / (name + '.hepta')).write_bytes(changed)
            bad, meta = build(changed, name); expected = legacy(functions, q, user, canonical)
            # A mutation may deliberately write on a formerly refused path;
            # retain that semantic difference without treating it as a crash.
            actual = call_original(bad, q, user, canonical)
            assert actual != expected and meta['text_sha256'] != report['native']['text_sha256'], name
            report['mutants'][name] = dict(status='DETECTED', native=meta, expected_result=expected[0], actual_result=actual[0],
                expected_state_sha256=sha(expected[2]), actual_state_sha256=sha(actual[2]))
        assert inputs == {str(p): sha(p.read_bytes()) for p in sorted(paths)}
        assert identity == validate_compiler(kernel_dir)
        report.update(status='PASS', all_inputs_reread=True)
    finally: (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], calls=report['campaign']['calls'], guards=report['guard'],
                          linux_native_openat=report['linux']['native_openat_calls'], controls=len(report['mutants']))), flush=True)


if __name__ == '__main__': main()
