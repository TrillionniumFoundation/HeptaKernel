#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native positional I/O versus prior native owners, an object model and Linux."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_guest_open_pio_native as positional
import test_x86_vfs_exec_io_syscalls as pin_io
import vfs_io_syscall_support as io_binding
import linux_io_matrix_reference as linux_matrix
from test_pmm_multi_arena import compile_hia, text_bytes
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_exec_io_syscall_support import original_graph_source, original_pin_source
from vfs_exec_pio_syscall_support import SOURCE, ADMIT, binding, bodies

BASE, HIGH, U64, PAGE = pin_io.BASE, pin_io.HIGH, pin_io.U64, pin_io.PAGE
MAX_OFFSET = (1 << 63) - 1
USER_PTR_MAX = (1 << 47) - 4096
invoke, words, get, load, sha = pin_io.invoke, pin_io.words, pin_io.get, pin_io.load, pin_io.sha
state_of, with_word = pin_io.state_of, pin_io.with_word


def saved(nr=17, fd=0, address=BASE + 17, count=3, offset=1):
    data = bytearray(pin_io.saved(nr, fd, address, count))
    struct.pack_into('<Q', data, 64, offset & U64)
    return bytes(data)


def layout(*args, **kwargs):
    original = pin_io.layout(*args, **kwargs)
    model = positional.Model()
    model.fds, model.ofds, model.inodes = original.fds, original.ofds, original.inodes
    return model


def reference(functions, q, user, state, counters):
    if (len(q), len(user), len(state)) != (128, 4096, 9024):
        return -5, user, state
    nr, rawfd, address, count, offset = (get(q, at) for at in (0, 24, 32, 40, 64))
    counters['offset_admit'] += 1
    operation = functions['offset_admit'](nr, offset, 0)
    if operation > 1:
        return positional.signed(operation), user, state
    fd = rawfd & 0xffffffff
    generation = get(state, 32 * fd) if fd < 8 else 0
    counters['route'] += 1
    code, reply, after = invoke(functions['route'], words(fd, generation, operation), b'?' * 40, state[:256])
    assert after == state[:256]
    if code:
        return -5, user, state
    if get(reply, 8):
        return positional.signed(get(reply, 8)), user, state
    counters['numeric_user_range'] += 1
    # Fixed Linux 7.3.4 four-level access_ok numerical admission. This does
    # not establish that NULL or another canonical address is mapped.
    if address > USER_PTR_MAX or count > USER_PTR_MAX - address:
        return -14, user, state
    counters['offset_admit'] += 1
    admitted = functions['offset_admit'](nr, offset, count)
    if admitted > 1:
        return positional.signed(admitted), user, state
    counters['admit'] += 1
    admitted = functions['admit'](operation, address, count, BASE, 4096)
    if admitted > 4096:
        return positional.signed(admitted), user, state
    counters['graph'] += 1
    valid, empty, prefix = invoke(functions['graph'], b'', b'', state[:8992])
    assert empty == b'' and prefix == state[:8992] and valid in (0, 1)
    if not valid:
        return -5, user, state
    counters['pin'] += 1
    bits = pin_io.pin_bits(functions['pin'], state)
    assert bits == pin_io.model_pin_bits(state)
    if bits != 1:
        return -5, user, state
    counters['positional_owner'] += 1
    user_offset = address - BASE if count else 0
    def counted(name):
        def forward(*args):
            counters[name] += 1
            return functions[name](*args)
        return forward
    owner_functions = dict(functions, owner=counted('owner'), pram=counted('pram'))
    value, prefix, part, _ = positional.compose(
        owner_functions, state[:8992], nr - 12, rawfd, count, offset,
        user=user[user_offset:user_offset + count])
    return value, user[:user_offset] + part + user[user_offset + count:], prefix + state[8992:]


def campaign(fn, functions):
    calls, models = 0, 0
    groups, results = {}, {}
    counters = dict.fromkeys((*functions, 'positional_owner', 'numeric_user_range'), 0)

    def check(q, state, group, user=PAGE, model=None):
        nonlocal calls, models
        expected = reference(functions, q, user, state, counters)
        actual = invoke(fn, q, user, state)
        assert actual == expected, (group, [get(q, i) for i in (0, 24, 32, 40, 64)] if len(q) >= 72 else len(q), expected[0], actual[0])
        value, after_user, after_state = actual
        assert after_state[:768] == state[:768], 'positional call wrote FD/OFD metadata'
        assert after_state[8992:] == state[8992:], 'positional call wrote executable pin'
        if value <= 0:
            assert (after_user, after_state) == (user, state)
        if len(q) == 128 and get(q, 0) == 17:
            assert after_state == state, 'pread changed canonical state'
        if model is not None:
            nr, fd, address, count, offset = (get(q, at) for at in (0, 24, 32, 40, 64))
            at = address - BASE if count else 0
            result, part = model.operate(nr - 12, fd, count, offset, user=user[at:at + count])
            assert actual == (result, user[:at] + part + user[at + count:], model.encode() + state[8992:])
            models += 1
        calls += 1
        groups[group] = groups.get(group, 0) + 1
        results[str(value)] = results.get(str(value), 0) + 1

    for mode, append, inode, active, size, nr, count, offset in itertools.product(
            (1, 2, 3), (0, 1024), (0, 1), (0, 1, 2), (0, 6, 4095, 4096),
            (17, 18), (0, 1, 4), (0, 5, 4095, 4096, 8192, MAX_OFFSET)):
        model = layout(mode, append, 5, size, inode=inode)
        state = state_of(model, active)
        # Python model comparison is additional to the independent native owner.
        # The old object API checks positive offset+count overflow before FD
        # permissions. Raw Linux syscalls do that check after descriptor
        # admission; the independent native stages and Linux campaign cover
        # that ordering separately.
        comparable = pin_io.model_pin_bits(state) == 1 and count <= MAX_OFFSET - offset
        check(saved(nr, HIGH, BASE + 17, count, offset), state, 'pin-positional-matrix',
              model=copy.deepcopy(model) if comparable else None)
    for fd, ofd, inode, nr in itertools.product(range(8), (0, 3, 7), (0, 1), (17, 18)):
        model = layout(3, 1024 if ofd == 3 else 0, MAX_OFFSET, 6, ofd, inode, fd, (fd + 3) % 8)
        check(saved(nr, HIGH | fd, BASE + 137, 7, 2), state_of(model, 2 - inode),
              'all-fd-ofd-identities', model=copy.deepcopy(model))
    for og, ig, nr, count, offset in itertools.product((U64 - 1, U64), (U64 - 1, U64),
            (17, 18), (0, 1, 4), (0, 6, 4096)):
        model = layout(cursor=MAX_OFFSET)
        model.ofds[0][0], model.inodes[0][0] = og, ig
        check(saved(nr, count=count, offset=offset), state_of(model), 'epoch-overflow', model=copy.deepcopy(model))
    good = state_of(layout(mode=1), 1)
    for nr, fd, address, count, offset in itertools.product((17, 18), (0, HIGH, 3, 8, U64),
            (0, BASE, BASE + 4095, 1 << 47), (0, 1, 4097), (0, MAX_OFFSET, U64)):
        check(saved(nr, fd, address, count, offset), good, 'register-and-error-precedence')
    for field, value, nr, offset in itertools.product((8992, 9000, 9008, 9016),
            (0, 1, 2, 3, U64), (17, 18), (0, U64)):
        check(saved(nr, offset=offset), with_word(good, field, value), 'pin-refusal-precedence')
    for nr, fd, address, count, offset in itertools.product((17, 18), (0, U64),
            (0, USER_PTR_MAX - 4096, USER_PTR_MAX - 4095, USER_PTR_MAX - 1,
             USER_PTR_MAX, USER_PTR_MAX + 1, (1 << 47) - 1, 1 << 47, U64 - 2),
            (0, 1, 4, 4096), (0, MAX_OFFSET - 1, MAX_OFFSET, U64)):
        check(saved(nr, fd, address, count, offset), state_of(layout()), 'numeric-address-offset-precedence')
    for writer, nr, count in itertools.product(range(8), (17, 18), (0, 1)):
        check(saved(nr, count=count), pin_io.writer_state(writer), 'all-eight-writers')
    for field, nr in itertools.product((0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424, 768, 776, 4880, 4888), (17, 18)):
        check(saved(nr), with_word(good, field, get(good, field) ^ 1), 'canonical-corruption')
    for nr in (0, 1, 16, 19, HIGH | 17, HIGH | 18, U64, 0x40000011):
        check(saved(nr), good, 'full-syscall-number')
    for q, u, s in ((saved()[:-1], PAGE, good), (saved() + b'x', PAGE, good),
            (saved(), PAGE[:-1], good), (saved(), PAGE + b'x', good),
            (saved(), PAGE, good[:-1]), (saved(), PAGE, good + b'x'), (saved(), PAGE, good[:8992])):
        check(q, s, 'view-shapes', user=u)
    return dict(calls=calls, groups=groups, results=results, native_oracle_calls=counters,
                independent_model_calls=models, all_fd_ofd_and_pin_bytes_unchanged=True)


def mutations(source):
    functions = bodies(source.decode())
    normal = state_of(layout(), 2)
    active = state_of(layout(mode=1), 1)
    specs = {
        'use-rcx-instead-of-r10': ('vfs_exec_pio_syscalls', 'number_offset_at:usize = const() {"value":64}',
            'number_offset_at:usize = const() {"value":104}', saved(), normal),
        'ignore-positional-offset': ('pio_decide', 'start_count,start_zero,start_ig,start_size,start_offset,start_flags',
            'start_count,start_zero,start_ig,start_size,start_zero,start_flags', saved(17, offset=4096), normal),
        'publish-at-zero': ('pio_publish_direct', 'select(start_appending,start_size,start_offset)',
            'select(start_appending,start_size,start_zero)', saved(18, offset=10), normal),
        'ignore-append-publication': ('pio_publish_direct', 'select(start_appending,start_size,start_offset)',
            'select(start_appending,start_offset,start_offset)', saved(18, offset=0), state_of(layout(append=1024), 2)),
        'skip-pin-check': ('vfs_exec_pio_syscalls', 'pin_good:bool = call(pin_s) {"function":"eio_pin_valid"}',
            'pin_good:bool = const() {"value":true}', saved(), with_word(active, 9016, 99)),
        'skip-active-writer-check': ('vfs_exec_pio_syscalls', 'writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}',
            'writers_busy:bool = const() {"value":false}', saved(), pin_io.writer_state()),
        'skip-sparse-zero': ('pio_publish_direct', 'gap_written:u32 = call(gap_s,gap_ib,gap_size,gap_position) {"function":"io_zero_gap"}',
            'gap_written:u32 = const() {"value":0}', saved(18, offset=10), normal),
        'store-ofd-cursor': ('pio_publish_direct', '  jump done(inode_n)\n',
            '  bad_at:u64 = const() {"value":400}\n  bad_store:u32 = call(inode_s,bad_at,inode_end) {"function":"lc_put"}\n  jump done(inode_n)\n', saved(18), normal),
        'require-ofd-epoch-headroom': ('pio_decide', 'start_count,start_zero,start_ig,start_size,start_offset,start_flags',
            'start_count,start_og,start_ig,start_size,start_offset,start_flags', saved(17), with_word(normal, 384, U64)),
        'skip-count-overflow': ('vfs_exec_pio_syscalls', 'position_result:u64 = call(position_nr,position_offset,position_count) {"function":"guest_pio_admit"}',
            'position_result:u64 = int.sub.wrap(position_nr,position_seventeen)', saved(18, count=1, offset=MAX_OFFSET), normal),
        'skip-numeric-user-range': ('vfs_exec_pio_syscalls', 'range_numeric:bool = call(range_address,range_count) {"function":"pio_user_range"}',
            'range_numeric:bool = const() {"value":true}', saved(17, address=1 << 47, count=1, offset=MAX_OFFSET), normal),
        'ignore-numeric-end': ('pio_user_range', 'valid:bool = bool.and(inside,fits)',
            'valid:bool = bool.and(inside,inside)', saved(17, address=USER_PTR_MAX, count=1, offset=MAX_OFFSET), normal),
        'fault-before-position-validation': ('pio_user_range', 'inside:bool = compare.le(address,limit)',
            'inside_max:bool = compare.le(address,limit)\n  floor:u64 = const() {"value":6291456}\n  above:bool = compare.ge(address,floor)\n  inside:bool = bool.and(inside_max,above)',
            saved(17, address=0, count=1, offset=MAX_OFFSET), normal),
    }
    result = {}
    for name, (function, old, new, q, state) in specs.items():
        body = functions[function]
        assert body.count(old) == 1, name
        changed = body.replace(old, new)
        if name == 'require-ofd-epoch-headroom':
            changed = changed.replace('  start_inode:u64', '  start_og:u64 = call(start_s,start_ob) {"function":"lc_state_at"}\n  start_inode:u64', 1)
        if name == 'skip-count-overflow':
            changed = changed.replace('  position_result:u64', '  position_seventeen:u64 = const() {"value":17}\n  position_result:u64', 1)
        assert source.decode().count(body) == 1
        result[name] = source.decode().replace(body, changed).encode(), q, state
    return result


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    page = mmap.PAGESIZE
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    protect.restype = C.c_int
    rows = []
    # Align the FD/OFD prefix end to a page. Even pwrite must operate with that
    # entire prefix physically read-only. The pin and other inode are also RO.
    for nr, count, offset in itertools.product((17, 18), (0, 3), (1, 10, 4096)):
        model = layout(cursor=5)
        before = state_of(model, 2)
        result, part = model.operate(nr - 12, 0, count, offset, user=PAGE[17:17 + count])
        after = model.encode() + before[8992:]
        wanted_user = PAGE[:17] + part + PAGE[17 + count:]
        with mmap.mmap(-1, 9 * page) as memory:
            base = C.addressof(C.c_char.from_buffer(memory))
            sp, up = base + 2 * page - 768, base + 7 * page
            q = C.create_string_buffer(saved(nr, count=count, offset=offset), 128)
            C.memmove(sp, before, len(before)); C.memmove(up, PAGE, len(PAGE))
            assert protect(base, page, 0) == 0
            assert protect(base + page, page, mmap.PROT_READ) == 0
            # The other inode starts 16 bytes into page 3. These directed
            # writes touch only the first inode's earlier data, so making
            # page 3 read-only protects the other inode's entire extent too.
            assert protect(base + 3 * page, 3 * page, mmap.PROT_READ) == 0
            assert protect(base + 6 * page, page, 0) == 0
            assert protect(base + 8 * page, page, 0) == 0
            if nr == 17 or result <= 0:
                assert protect(base + 2 * page, 2 * page, mmap.PROT_READ) == 0
            if result <= 0:
                assert protect(up, page, 0) == 0
            elif nr == 18:
                assert protect(up, page, mmap.PROT_READ) == 0
            try:
                got = C.c_int32(fn(C.addressof(q), 128, up, 4096, sp, 9024)).value
                assert got == result and C.string_at(sp, 9024) == after
                assert q.raw == saved(nr, count=count, offset=offset)
                if result > 0: assert C.string_at(up, 4096) == wanted_user
                rows.append(dict(nr=nr, count=count, offset=offset, result=got,
                    fd_ofd_readonly=True, other_inode_and_pin_readonly=True))
            finally:
                assert protect(base, 9 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    # Invalid shapes and unknown/negative offsets must reject before reading
    # any state or user memory. They still receive a real protected pointer.
    with mmap.mmap(-1, page) as dead:
        ptr = C.addressof(C.c_char.from_buffer(dead))
        assert protect(ptr, page, 0) == 0
        try:
            for lengths in ((127, 4096, 9024), (128, 4095, 9024), (128, 4096, 8992)):
                assert C.c_int32(fn(*(x for n in lengths for x in (ptr, n)))).value == -5
                rows.append(dict(kind='inaccessible-shape', lengths=lengths, result=-5))
            for nr, off, wanted in ((HIGH | 17, 0, -38), (17, U64, -22), (18, U64, -22)):
                q = C.create_string_buffer(saved(nr, fd=U64, offset=off), 128)
                assert C.c_int32(fn(C.addressof(q), 128, ptr, 4096, ptr, 9024)).value == wanted
                rows.append(dict(kind='inaccessible-state-user', nr=nr, offset=off, result=wanted))
        finally: assert protect(ptr, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    return dict(status='PASS', calls=len(rows), rows=rows)


def linux_child(shared):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    if linux_matrix.configured():
        linux_vm_child(shared)
        return
    fn, raw, rows = load(shared), raw_syscall(), []
    with tempfile.TemporaryDirectory(prefix='hepta-native-pio-') as directory:
        path = Path(directory) / 'file'
        for mode, nr, append, cursor, count, offset, variant in itertools.product(
                (1, 2, 3), (17, 18), (0, 1024), (0, 5), (0, 1, 4),
                (0, 2, 8, MAX_OFFSET, U64), ('plain', 'high', 'bad')):
            path.write_bytes(b'abcdef')
            fd = os.open(path, (mode - 1) | append)
            alias = os.dup(fd)
            try:
                assert raw(8, fd, cursor, 0) == cursor
                realfd = fd if variant == 'plain' else HIGH | fd if variant == 'high' else U64
                logicalfd = 0 if variant == 'plain' else HIGH if variant == 'high' else U64
                model = layout(mode, append, cursor)
                model.inodes[0][2] = bytearray(b'abcdef' + bytes(4090))
                before = state_of(model)
                q = saved(nr, logicalfd, 0 if count == 0 else BASE + 17, count, offset)
                expected, user, state = invoke(fn, q, PAGE, before)
                memory = C.create_string_buffer(PAGE, 4096)
                actual = raw(nr, realfd, 0 if count == 0 else C.addressof(memory) + 17, count, offset)
                assert actual == expected and memory.raw == user, (mode, nr, append, count, offset, variant, actual, expected)
                size = get(state, 776)
                assert path.read_bytes() == state[784:784 + size]
                assert raw(8, fd, 0, 1) == raw(8, alias, 0, 1) == cursor
                assert state[:768] == before[:768] and state[8992:] == before[8992:]
                rows.append(dict(mode=mode, nr=nr, append=append, cursor=cursor, count=count,
                    offset=offset, fd_variant=variant, result=actual, shared_alias_cursor_unchanged=True,
                    file_sha256=sha(path.read_bytes())))
            finally:
                os.close(alias); os.close(fd)
        # access_ok rejects numerical addresses before rw_verify_area checks
        # a positive file-position overflow. Canonical NULL remains numerical
        # user space and faults only later; preserve both distinct results.
        # Use in-file positions or overflowing ranges. A canonical but
        # unmapped buffer at an ordinary EOF deliberately belongs to the
        # stricter mapped-window policy, not Linux-equivalent copying.
        crossed_ranges = ((0, 0), (0, MAX_OFFSET), (0, U64),
            (1, 0), (1, MAX_OFFSET), (1, U64), (2, MAX_OFFSET - 1),
            (4096, 0), (4096, MAX_OFFSET), (4096, U64))
        for nr, mode, invalid_fd, address, pair in itertools.product(
                (17, 18), (1, 2, 3), (False, True),
                (0, USER_PTR_MAX - 4096, USER_PTR_MAX - 4095, USER_PTR_MAX - 1,
                 USER_PTR_MAX, USER_PTR_MAX + 1, (1 << 47) - 1, 1 << 47, U64 - 2),
                crossed_ranges):
            count, offset = pair
            path.write_bytes(b'abcdef')
            fd = os.open(path, mode - 1)
            try:
                model = layout(mode)
                model.inodes[0][2] = bytearray(b'abcdef' + bytes(4090))
                before = state_of(model)
                logical = U64 if invalid_fd else 0
                q = saved(nr, logical, address, count, offset)
                expected, user, state = invoke(fn, q, PAGE, before)
                actual = raw(nr, U64 if invalid_fd else fd, address, count, offset)
                assert actual == expected, ('crossed-errors', nr, mode, invalid_fd, address, count, offset, actual, expected)
                assert actual <= 0 and user == PAGE and state == before
                assert path.read_bytes() == b'abcdef' and raw(8, fd, 0, 1) == 0
                rows.append(dict(kind='crossed-address-position-errors', nr=nr, mode=mode,
                    invalid_fd=invalid_fd, address=address, count=count, offset=offset, result=actual))
            finally:
                os.close(fd)
    print(json.dumps(dict(status='PASS', linux_release=os.uname().release, matching_raw_pio_calls=len(rows),
        rows=rows, inactive_pin_only=True, whole_page_and_file_observed=True,
        bounded_capacity_and_whole_window_policies_not_claimed_as_linux=True), sort_keys=True))


def linux_vm_child(shared):
    """Run every original positional matrix input against both pinned boards."""
    cases, descriptions = [], []
    for mode, nr, append, cursor, count, offset, variant in itertools.product(
            (1, 2, 3), (17, 18), (0, 1024), (0, 5), (0, 1, 4),
            (0, 2, 8, MAX_OFFSET, U64), ('plain', 'high', 'bad')):
        logical = 0 if variant == 'plain' else HIGH if variant == 'high' else U64
        cases.append(dict(nr=nr, mode=mode, append=append, cursor=cursor, logical_fd=logical,
                          address=0 if count == 0 else BASE + 17, count=count, offset=offset,
                          mapped_offset=U64 if count == 0 else 17, backing=b'abcdef'))
        descriptions.append(dict(mode=mode, nr=nr, append=append, cursor=cursor, count=count,
                                 offset=offset, fd_variant=variant))
    ordinary = len(cases)
    crossed_ranges = ((0, 0), (0, MAX_OFFSET), (0, U64),
        (1, 0), (1, MAX_OFFSET), (1, U64), (2, MAX_OFFSET - 1),
        (4096, 0), (4096, MAX_OFFSET), (4096, U64))
    for nr, mode, invalid_fd, address, pair in itertools.product(
            (17, 18), (1, 2, 3), (False, True),
            (0, USER_PTR_MAX - 4096, USER_PTR_MAX - 4095, USER_PTR_MAX - 1,
             USER_PTR_MAX, USER_PTR_MAX + 1, (1 << 47) - 1, 1 << 47, U64 - 2), crossed_ranges):
        count, offset = pair
        cases.append(dict(nr=nr, mode=mode, append=0, cursor=0, logical_fd=U64 if invalid_fd else 0,
                          address=address, count=count, offset=offset, mapped_offset=U64, backing=b'abcdef'))
        descriptions.append(dict(kind='crossed-address-position-errors', nr=nr, mode=mode,
                                 invalid_fd=invalid_fd, address=address, count=count, offset=offset))
    assert ordinary == 1080 and len(cases) == 2160
    fn, expected = load(shared), []
    for index, case in enumerate(cases):
        model = layout(case['mode'], case['append'], case['cursor'])
        model.inodes[0][2] = bytearray(b'abcdef' + bytes(4090))
        before = state_of(model)
        request = saved(case['nr'], case['logical_fd'], case['address'], case['count'], case['offset'])
        result, user, state = invoke(fn, request, PAGE, before)
        assert state[:768] == before[:768] and state[8992:] == before[8992:]
        if index >= ordinary:
            assert result <= 0 and user == PAGE and state == before
        size = get(state, 776)
        expected.append((result, user, state[784:784 + size]))
    path = Path(shared).resolve().parent / 'linux-positional-matrix-vm'
    reference = linux_matrix.collect(cases, PAGE, path)
    rows = []
    for index, (case, description, (result, user, file_bytes)) in enumerate(zip(cases, descriptions, expected)):
        board_results = {}
        for board in reference['boards']:
            actual = board['rows'][index]
            assert actual['result'] == result, (board['board'], index, description, actual['result'], result)
            assert linux_matrix.user_bytes(actual, PAGE) == user
            assert actual['file_size'] == len(file_bytes) and bytes.fromhex(actual['file_hex']) == file_bytes
            assert actual['cursor'] == actual['alias_cursor'] == case['cursor']
            assert actual['flags'] & (os.O_ACCMODE | os.O_APPEND) == (case['mode'] - 1) | case['append']
            board_results[board['board']] = actual['result']
        rows.append(dict(description, result=result, linux_board_results=board_results,
                         shared_alias_cursor_unchanged=True, file_sha256=sha(file_bytes), user_sha256=sha(user)))
    print(json.dumps(dict(status='PASS', linux_release=reference['boards'][0]['environment']['kernel']['release'],
                         matching_raw_pio_calls=len(rows), actual_linux_pio_calls=reference['actual_linux_io_calls'],
                         linux_reference_backend='pinned-linux-vm',
                         linux_reference_boards=[board['board'] for board in reference['boards']],
                         linux_reference_report=str(path / 'report.json'),
                         linux_reference_report_sha256=sha((path / 'report.json').read_bytes()),
                         rows=rows, inactive_pin_only=True, whole_page_and_file_observed=True,
                         bounded_capacity_and_whole_window_policies_not_claimed_as_linux=True), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--kernel-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    parser.add_argument('--linux-child', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)))); return
    if args.linux_child:
        linux_child(args.linux_child); return
    if not args.compiler or not args.kernel_compiler_dir or not args.output:
        parser.error('compiler, kernel compiler directory and fresh output required')
    compiler = args.compiler.resolve()
    kernel = args.kernel_compiler_dir.resolve() / 'compiler-rebuilt-2'
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    for path, name in ((compiler, 'hia-toolchain-lock.json'), (kernel, 'hia-kernel-toolchain-lock.json')):
        assert sha(path.read_bytes()) == json.loads((ROOT / 'compatibility' / name).read_bytes())['compiler_sha256']
    pin_source, _ = original_pin_source()
    subjects = {
        'route': (io_binding.ROUTE.read_bytes(), compiler, 'f0', 6),
        'admit': (io_binding.ADMIT.read_bytes(), compiler, 'guest_io_admit', 5),
        'offset_admit': (ADMIT.read_bytes(), compiler, 'guest_pio_admit', 3),
        'graph': (original_graph_source(), compiler, 'f0', 6),
        'pin': (pin_source, kernel, 'f0', 0),
        'owner': (io_binding.OWNER.read_bytes(), compiler, 'f0', 6),
        'pram': ((ROOT / 'src/vfs_ram_file_pwrite.hepta').read_bytes(), compiler, 'f0', 6),
    }
    paths = {SOURCE, ADMIT, compiler, kernel}
    paths.update(linux_matrix.source_paths())
    paths.update(ROOT / name for name in ('src/x86_vfs_exec_io_syscalls.hepta', 'src/x86_vfs_io_syscalls.hepta',
        'src/vfs_exec_image.hepta', 'src/vfs_open_owner.hepta', 'src/vfs_ram_file_pwrite.hepta',
        'src/x86_vfs_lifecycle_syscalls.hepta', 'src/vfs_fd_route.hepta', 'src/x86_guest_io_admit.hepta',
        'compatibility/hia-toolchain-lock.json', 'compatibility/hia-kernel-toolchain-lock.json'))
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
        if getattr(m, '__file__', None) and Path(m.__file__).resolve().is_relative_to(ROOT))
    frozen = {str(p): sha(p.read_bytes()) for p in sorted(paths)}
    for path in paths:
        if path.is_relative_to(ROOT):
            target = out / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
    def tools():
        found = {'python': Path(sys.executable).resolve(), **{
            name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy')}}
        return {name: dict(path=str(p), sha256=sha(p.read_bytes())) for name, p in found.items()}
    execution = tools()
    report = dict(schema='heptakernel.native-vfs-exec-pio-syscalls.v1', status='FAIL',
        inputs=frozen, source_binding=binding(), execution_tools=execution, controls={},
        full_linux_acceptance='HOLD', guest_runs=0, faultable_user_copy=False)
    def build(data, name, cc=compiler, symbol='f0', arity=6):
        obj, library = out / (name + '.o'), out / (name + '.so')
        native = compile_hia(cc, data)
        assert native == compile_hia(cc, data)
        obj.write_bytes(native); (out / (name + '.hepta')).write_bytes(data)
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(obj)], check=True)
        assert not subprocess.check_output(['nm', '-u', obj]).strip()
        assert text_bytes(obj) == text_bytes(library)
        fn = load(library, symbol)
        if arity != 6:
            fn.argtypes = [C.c_uint64] * (6 if arity == 0 else arity)
            fn.restype = C.c_uint64 if arity else C.c_uint32
        return fn, dict(source_sha256=sha(data), object_sha256=sha(native), shared_sha256=sha(library.read_bytes()),
            text_sha256=sha(text_bytes(obj)), text_bytes=len(text_bytes(obj)),
            compiler_sha256=sha(cc.read_bytes()), empty_PATH_identical_compiles=2, shared_text_identical=True)
    try:
        source = SOURCE.read_bytes(); fn, meta = build(source, 'exec-pio')
        functions, originals = {}, {}
        for name, (data, cc, symbol, arity) in subjects.items():
            functions[name], originals[name] = build(data, 'original-' + name, cc, symbol, arity)
        report.update(native=meta, originals=originals, campaign=campaign(fn, functions))
        print('native positional owner, complete state and independent model comparison PASS', flush=True)
        for name, option in (('guards', '--guard-worker'), ('linux_reference', '--linux-child')):
            command = [sys.executable, '-I', '-S', '-B', __file__, option, str(out / 'exec-pio.so')]
            timeout = 240 if name == 'linux_reference' and linux_matrix.configured() else 90
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            (out / (name + '.stdout')).write_text(result.stdout)
            (out / (name + '.stderr')).write_text(result.stderr)
            assert result.returncode == 0, (name, result.returncode, result.stderr)
            report[name] = json.loads(result.stdout)
        for name, (changed, q, state) in mutations(source).items():
            mutant, metadata = build(changed, 'control-' + name)
            assert metadata['text_sha256'] != meta['text_sha256']
            expected, actual = invoke(fn, q, PAGE, state), invoke(mutant, q, PAGE, state)
            assert actual != expected, name
            report['controls'][name] = dict(status='DETECTED', normal_native_return=True, native=metadata,
                expected_result=expected[0], actual_result=actual[0],
                expected_user_sha256=sha(expected[1]), actual_user_sha256=sha(actual[1]),
                expected_state_sha256=sha(expected[2]), actual_state_sha256=sha(actual[2]))
        assert frozen == {str(p): sha(p.read_bytes()) for p in sorted(paths)} and execution == tools()
        report.update(status='PASS', all_inputs_reread=True)
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], calls=report['campaign']['calls'],
        independent_model_calls=report['campaign']['independent_model_calls'], guard_calls=report['guards']['calls'],
        compiled_controls=len(report['controls']), linux_pio_calls=report['linux_reference']['matching_raw_pio_calls'])))


if __name__ == '__main__':
    main()
