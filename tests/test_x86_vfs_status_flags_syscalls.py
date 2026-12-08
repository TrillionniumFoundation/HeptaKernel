#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native shared-OFD status flags, Linux calls, stale I/O and protected memory."""
from __future__ import annotations
import argparse
import ctypes as C
import itertools
import json
import mmap
import os
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_pmm_multi_arena import compile_hia, text_bytes, COMPILER_SHA, sha
from test_guest_open_native import get, put, invoke, words, signed
from test_guest_open_seek_native import Model, compose
from test_x86_vfs_scalar_syscalls import saved, normalized, FILL, HIGH, U64
from test_x86_vfs_truncate_syscalls import fd_valid, graph_valid, layout, with_word
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_status_flags_support import SOURCE, ORIGINAL, binding

UNREPRESENTED = 2048 | 16384 | 262144
LARGEFILE = 32768


def request(fd=0, command=3, argument=0, nr=72):
    return saved(nr, fd, command, argument)


def expected(q, reply, state):
    """A decoded byte-graph oracle, independent of the native helper calls."""
    if (len(q), len(reply), len(state)) != (128, 96, 8992):
        return 1, reply, state
    def answer(value, after=state):
        return 0, normalized(value), after
    nr, fd, command, argument = (get(q, at) for at in (0, 24, 32, 40))
    if nr != 72:
        return answer(-38)
    command &= 0xffffffff
    if command not in (3, 4):
        return answer(-95)
    fd &= 0xffffffff
    if fd >= 8:
        return answer(-9)
    if not fd_valid(state, fd):
        return answer(-5)
    obj = get(state, fd * 32 + 8)
    if obj == 0:
        return answer(-9)
    if not graph_valid(state):
        return answer(-5)
    base = 384 + (obj - 1) * 48
    generation, _, _, mode, flags, _ = get(state, base, 6)
    if command == 3:
        return answer(LARGEFILE | (mode - 1) | flags)
    if argument & UNREPRESENTED:
        return answer(-95)
    new = argument & 1024
    if new == flags:
        return answer(0)
    if generation == U64:
        return answer(-75)
    after = bytearray(state)
    put(after, base, generation + 1)
    put(after, base + 32, new)
    return answer(0, bytes(after))


def model_flags(model, fd, command, argument=0):
    """Object-level oracle used in persistent histories with the older I/O model."""
    command &= 0xffffffff
    if command not in (3, 4):
        return -95
    fd &= 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9
    description = model.ofds[model.fds[fd][1]]
    if command == 3:
        return LARGEFILE | (description[3] - 1) | description[4]
    if argument & UNREPRESENTED:
        return -95
    flags = argument & 1024
    if flags == description[4]:
        return 0
    if description[0] == U64:
        return -75
    description[0] += 1
    description[4] = flags
    return 0


def check(function, q, state, reply=FILL):
    want = expected(q, reply, state)
    actual = invoke(function, q, reply, state)
    assert actual == want, (q.hex(), actual[0], want[0],
                            signed(get(actual[1])) if len(actual[1]) >= 8 else None,
                            signed(get(want[1])) if len(want[1]) >= 8 else None,
                            next((i for i, (a, b) in enumerate(zip(actual[2], want[2])) if a != b), None))
    if not actual[0] and signed(get(actual[1])) < 0:
        assert actual[2] == state
    assert actual[2][:384] == state[:384] and actual[2][768:] == state[768:]
    return actual


def campaign(function):
    groups = {}
    def case(q, state, group, reply=FILL):
        check(function, q, state, reply)
        groups[group] = groups.get(group, 0) + 1
    # Every descriptor and nonidentity OFD placement, both inodes, all modes,
    # shared aliases and both append states are exercised independently.
    for fd, ofd, inode, mode, append, command in itertools.product(
            range(8), (0, 3, 7), (0, 1), (1, 2, 3), (0, 1024), (3, 4)):
        model = layout(mode=mode, fd=fd, ofd=ofd, inode=inode,
                       alias=(fd + 3) % 8, append=append)
        case(request(HIGH | fd, HIGH | command, 1024 - append), model.encode(), 'identities-and-sharing')
    arguments = (0, 1, 2, 3, 1024, 1027, 512, 32768, 524288,
                 8192, 1 << 31, 1 << 32, (1 << 32) | 1024,
                 HIGH, HIGH | 1024, U64, 2048, 16384, 262144, UNREPRESENTED | 1024)
    for mode, append, fd, command, argument in itertools.product(
            (1, 2, 3), (0, 1024), (0, 7, 1, 8, U64, HIGH, HIGH | 7),
            (3, 4, HIGH | 3, HIGH | 4), arguments):
        case(request(fd, command, argument), layout(mode=mode, append=append).encode(), 'register-boundaries')
    for generation, append, command, argument in itertools.product(
            (0, 1, U64 - 1, U64), (0, 1024), (3, 4), (0, 1024, 2048)):
        state = with_word(layout(append=append).encode(), 384, generation)
        case(request(7, command, argument), state, 'epoch-and-noop')
    good = layout().encode()
    for at, value, fd, command in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             432, 440, 448, 456, 464, 472, 776, 4888),
            (0, 9, U64), (0, 8), (3, 4)):
        case(request(fd, command, 1024), with_word(good, at, value), 'graph-and-error-order')
    for nr in (0, 3, 8, 71, 73, HIGH | 72, U64):
        case(request(8, 4, 1024, nr), good, 'strict-full-number')
    for command in (0, 1, 2, 5, 1030, U64):
        case(request(8, command, U64), good, 'provider-command-scope')
    for index, lengths in ((0, (0, 1, 127, 129, 224)),
                           (1, (0, 1, 95, 97)),
                           (2, (0, 1, 768, 8991, 8993, 9024))):
        for length in lengths:
            values = [request(), FILL, good]
            values[index] = values[index][:length].ljust(length, b'Q')
            case(values[0], values[2], 'exact-view-shapes', values[1])
    return {'calls': sum(groups.values()), 'groups': groups}


def persistent(function, functions):
    model = Model()
    state = model.encode()
    history = []
    def original(op, fd, count=0, extra=0, user=b''):
        nonlocal state
        value, after, output, _ = compose(functions, state, op, fd, count, extra, user=user)
        want, want_user = model.operate(op, fd, count, extra, user=user)
        assert (value, after, output) == (want, model.encode(), want_user)
        state = after
        history.append({'kind': 'retained-owner', 'operation': op, 'fd': fd,
                        'result': value, 'state_sha256': sha(state)})
        return value
    def flags(fd, command, argument=0):
        nonlocal state
        before = state
        want = model_flags(model, fd, command, argument)
        actual = check(function, request(fd, command, argument), before)
        assert actual == (0, normalized(want), model.encode())
        state = actual[2]
        history.append({'kind': 'status-flags', 'fd': fd, 'command': command,
                        'argument': argument, 'result': want, 'state_sha256': sha(state)})
        return want
    assert original(0, 1, 3) == 0
    assert original(1, 0) == 1
    assert original(0, 1, 3) == 2
    assert original(0, 2, 2) == 3
    assert original(1, 3) == 4
    assert original(0, 2, 1) == 5
    assert flags(1, 4, 1024) == 0
    assert flags(0, 3) == 33794 and flags(2, 3) == 32770
    assert original(4, 0, 2, user=b'AB') == 2
    assert original(6, 1, 2, 0, user=b'CD') == 2
    assert flags(0, 4, 0) == 0
    assert original(6, 1, 2, 0, user=b'EF') == 2
    rng = random.Random(20261208724)
    for index in range(240):
        fd = rng.randrange(8)
        if index % 3 == 0:
            flags(fd | (HIGH if index % 2 else 0), 4 | HIGH,
                  rng.choice((0, 1024, 1027, 8192, 1 << 31, HIGH | 1024, 2048)))
        elif index % 3 == 1:
            flags(fd, 3, U64)
        else:
            op = rng.choice((3, 4, 5, 6))
            original(op, fd, 2, rng.randrange(8) if op >= 5 else 0, user=b'xy')
    # Closing and reusing a formerly shared OFD resets old append status.
    assert original(2, 0) == 0 and original(2, 1) == 0
    assert original(0, 1, 3) == 0
    assert flags(0, 3) == 32770
    return {'status': 'PASS', 'calls': len(history), 'history': history,
            'final_state_sha256': sha(state), 'retained_native_io': True}


def stale_io(function, functions):
    rows = []
    for op, actor in itertools.product((3, 4, 5, 6), ('alias', 'independent', 'noop', 'away-and-back')):
        model = Model()
        for args in ((0, 1, 3), (1, 0), (0, 1, 3)):
            model.operate(*args)
        before = model.encode()
        user = b'XYZ'
        value, _, _, transaction = compose(functions, before, op, 0, 3, 1 if op >= 5 else 0, user=user)
        assert value == 3
        fd = 2 if actor == 'independent' else 1
        argument = 0 if actor == 'noop' else 1024
        result = check(function, request(fd, 4, argument), before)
        assert model_flags(model, fd, 4, argument) == 0
        assert result[2] == model.encode()
        if actor == 'away-and-back':
            result = check(function, request(fd, 4, 0), result[2])
            assert model_flags(model, fd, 4, 0) == 0 and result[2] == model.encode()
        changed = result[2]
        actual = invoke(functions['owner'], transaction, user, changed)
        if actor in ('alias', 'away-and-back'):
            assert actual == (-5, user, changed), (op, actor, actual[0])
        else:
            wanted, output = model.operate(op, 0, 3, 1 if op >= 5 else 0, user=user)
            assert actual == (wanted, output, model.encode()), (op, actor)
        rows.append({'operation': op, 'actor': actor, 'result': actual[0],
                     'before_sha256': sha(before), 'intervening_sha256': sha(changed),
                     'after_sha256': sha(actual[2])})
    return {'status': 'PASS', 'calls': len(rows), 'history': rows}


def linux_campaign(function, functions):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = raw_syscall()
    backing = [os.memfd_create('heptakernel-status-alpha', os.MFD_CLOEXEC),
               os.memfd_create('heptakernel-status-beta', os.MFD_CLOEXEC)]
    descriptors = []
    history = []
    model = Model()
    state = model.encode()
    probes = 0
    try:
        os.write(backing[0], b'abcdef')
        os.write(backing[1], b'UVWXYZ')
        # The same native open/dup owner creates the abstract graph. Real
        # independently opened Linux descriptions and aliases mirror it.
        for op, arg, mode in ((0, 1, 3), (1, 0, 0), (0, 1, 3),
                              (0, 1, 1), (0, 2, 2), (1, 4, 0), (0, 2, 3)):
            result, after, _, _ = compose(functions, state, op, arg, mode)
            wanted, _ = model.operate(op, arg, mode)
            assert result == wanted == len(descriptors) and after == model.encode()
            state = after
            handle = (os.open('/proc/self/fd/' + str(backing[arg - 1]), mode - 1)
                      if op == 0 else raw(32, descriptors[arg]))
            assert handle >= 0
            descriptors.append(handle)
            # Descriptor flags are deliberately distinct and must survive all
            # shared-OFD flag changes independently.
            assert raw(72, handle, 2, result % 2) == 0
            model.fds[result][2] = bool(result % 2)
            state = model.encode()
        def observe():
            nonlocal probes
            statuses, cursors, cloexec = [], [], []
            for fd, handle in enumerate(descriptors):
                status = raw(72, handle | HIGH, 3 | HIGH, U64)
                native = check(function, request(fd | HIGH, 3 | HIGH, U64), state)
                assert native == (0, normalized(status), state)
                description = model.ofds[model.fds[fd][1]]
                cursor = raw(8, handle, 0, 1)
                descriptor_flag = raw(72, handle, 1, 0)
                assert cursor == description[2] and descriptor_flag == int(model.fds[fd][2])
                statuses.append(status); cursors.append(cursor); cloexec.append(descriptor_flag)
                probes += 3
            files = []
            for handle, inode in zip(backing, model.inodes):
                data = os.pread(handle, 4097, 0)
                assert data == bytes(inode[2][:inode[1]])
                files.append(data.hex())
            return {'all_status_flags': statuses, 'all_cursors': cursors,
                    'all_descriptor_flags': cloexec, 'file_hex': files}
        observe()
        arguments = [0, 1024, 1024 | 3 | 512 | 524288 | 32768, 8192,
                     1 << 31, HIGH | 1024, 3, 0]
        operations = [('flag', fd, argument, 0) for fd in range(7) for argument in arguments]
        # Directed writes expose append/shared-offset behavior before randomized
        # combinations: pwrite must append under O_APPEND without moving f_pos.
        operations += [('flag', 1, 1024, 0), ('io', 0, 4, 0), ('io', 1, 6, 0),
                       ('io', 2, 4, 0), ('flag', 0, 0, 0), ('io', 1, 6, 0),
                       ('flag', 5, 1024, 0), ('io', 4, 4, 0), ('io', 5, 6, 1)]
        rng = random.Random(202612087240)
        for index in range(96):
            fd = rng.randrange(7)
            operations.append(('flag', fd, rng.choice(arguments), 0) if index % 3 == 0
                              else ('io', fd, rng.choice((3, 4, 5, 6)), rng.randrange(12)))
        for index, (kind, fd, value, offset) in enumerate(operations):
            before = state
            if kind == 'flag':
                actual = check(function, request(fd | HIGH, 4 | HIGH, value), before)
                got = raw(72, descriptors[fd] | HIGH, 4 | HIGH, value)
                wanted = model_flags(model, fd, 4, value)
                assert got == wanted == 0 and actual == (0, normalized(got), model.encode())
                state = actual[2]
            else:
                payload = bytes((65 + index % 26, 97 + index % 26))
                op = value
                actual, after, output, _ = compose(functions, before, op, fd, 2,
                                                   offset if op >= 5 else 0, user=payload)
                wanted, expected_output = model.operate(op, fd, 2,
                                                       offset if op >= 5 else 0, user=payload)
                data = C.create_string_buffer(payload, 2)
                syscall = {3: 0, 4: 1, 5: 17, 6: 18}[op]
                got = raw(syscall, descriptors[fd], C.addressof(data), 2, offset)
                assert (actual, after, output) == (wanted, model.encode(), expected_output)
                assert got == wanted and data.raw == output, (index, op, got, wanted)
                state = after
            observed = observe()
            history.append({'kind': kind, 'fd': fd, 'argument_or_operation': value,
                            'offset': offset, 'result': got, 'state_sha256': sha(state), **observed})
        for command, argument in ((3, U64), (4, 1024), (4, UNREPRESENTED)):
            for fd in (7, 8, U64, HIGH | 8):
                got = raw(72, HIGH | 0xffffffff, HIGH | command, argument)
                actual = check(function, request(fd, HIGH | command, argument), state)
                assert got == -9 and actual == (0, normalized(got), state)
                history.append({'kind': 'invalid-descriptor', 'fd': fd,
                                'command': command, 'argument': argument, 'result': got})
        return {'status': 'PASS', 'linux_release': os.uname().release,
                'architecture': os.uname().machine, 'matching_calls': len(history),
                'descriptor_probe_calls': probes, 'history': history,
                'unsupported_mutable_flags_excluded': [2048, 16384, 262144],
                'epoch_exhaustion_not_a_linux_claim': True}
    finally:
        for fd in descriptors + backing:
            os.close(fd)


def load(path):
    library = C.CDLL(str(path.resolve()))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    function.library = library
    code = text_bytes(path)
    assert C.string_at(C.cast(function, C.c_void_p).value, len(code)) == code
    return function


def guards(function):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE
    class Buffer:
        def __init__(self, data, readonly=False, start=False):
            self.length = len(data)
            self.pages = max(1, (self.length + page - 1) // page)
            self.total = (self.pages + 2) * page
            self.mapping = mmap.mmap(-1, self.total)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr = self.base + page if start else self.base + (self.pages + 1) * page - self.length
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (self.pages + 1) * page, page, 0) == 0
            C.memmove(self.ptr, data, self.length)
            if readonly:
                assert libc.mprotect(self.base + page, self.pages * page, mmap.PROT_READ) == 0
        def close(self):
            assert libc.mprotect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    calls = 0
    for start, command, fd, argument in itertools.product(
            (False, True), (3, 4), (0, 7, 8), (0, 1024, 2048)):
        q = request(HIGH | fd, HIGH | command, argument)
        state = layout().encode()
        wanted = expected(q, FILL, state)
        buffers = [Buffer(q, True, start), Buffer(FILL, False, start),
                   Buffer(state, wanted[2] == state, start)]
        try:
            result = function(*(x for b in buffers for x in (b.ptr, b.length)))
            assert result == wanted[0]
            assert C.string_at(buffers[0].ptr, 128) == q
            assert C.string_at(buffers[1].ptr, 96) == wanted[1]
            assert C.string_at(buffers[2].ptr, 8992) == wanted[2]
            calls += 1
        finally:
            for b in buffers:
                b.close()
    # Invalid requests must not touch canonical state. All wrong-shape views
    # may be inaccessible because length admission precedes every payload read.
    unused = mmap.mmap(-1, page)
    invalid = C.addressof(C.c_char.from_buffer(unused))
    assert libc.mprotect(invalid, page, 0) == 0
    try:
        for q, result in ((request(8, 3), -9), (request(U64, 4, UNREPRESENTED), -9),
                          (request(0, 2), -95), (request(0, 4, 1024, HIGH | 72), -38)):
            qb, rb = Buffer(q, True), Buffer(FILL)
            try:
                assert function(qb.ptr, 128, rb.ptr, 96, invalid, 8992) == 0
                assert C.string_at(rb.ptr, 96) == normalized(result)
                calls += 1
            finally:
                qb.close(); rb.close()
        for lengths in ((127, 96, 8992), (128, 95, 8992), (128, 96, 8991), (128, 96, 9024)):
            assert function(invalid, lengths[0], invalid, lengths[1], invalid, lengths[2]) == 1
            calls += 1
    finally:
        assert libc.mprotect(invalid, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        unused.close()
    for prefix in (384, 768):
        memory = mmap.mmap(-1, 5 * page)
        base = C.addressof(C.c_char.from_buffer(memory))
        ptr = base + page - prefix
        state = layout().encode()
        C.memmove(ptr, state, len(state))
        # FD rows/sidecars on their own read-only page, or every inode byte
        # read-only while OFD rows alone remain writable.
        if prefix == 384:
            assert libc.mprotect(base, page, mmap.PROT_READ) == 0
            assert libc.mprotect(base + 2 * page, 3 * page, mmap.PROT_READ) == 0
        else:
            assert libc.mprotect(base + page, 4 * page, mmap.PROT_READ) == 0
        q = request(7, 4, 1024)
        qb, rb = Buffer(q, True), Buffer(FILL)
        try:
            assert function(qb.ptr, 128, rb.ptr, 96, ptr, 8992) == 0
            want = expected(q, FILL, state)
            assert C.string_at(rb.ptr, 96) == want[1] and C.string_at(ptr, 8992) == want[2]
            calls += 1
        finally:
            qb.close(); rb.close()
            assert libc.mprotect(base, 5 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            memory.close()
    return {'status': 'PASS', 'calls': calls, 'exact_start_end_guards': True,
            'readonly_request_and_refused_state': True, 'readonly_fd_and_inode_regions': True}


def mutations(source):
    text = source.decode()
    normal = layout().encode()
    corrupt = with_word(normal, 4888, 4097)
    specs = {
        'full-width-command': ('command_mask:u64 = const() {"value":4294967295}',
                              'command_mask:u64 = const() {"value":18446744073709551615}', request(0, HIGH | 3), normal),
        'full-width-fd': ('descriptor_mask:u64 = const() {"value":4294967295}',
                         'descriptor_mask:u64 = const() {"value":18446744073709551615}', request(HIGH, 3), normal),
        'wrong-get-mode': ('getter_one:u64 = const() {"value":1}',
                           'getter_one:u64 = const() {"value":0}', request(), normal),
        'missing-largefile': ('getter_largefile:u64 = const() {"value":32768}',
                              'getter_largefile:u64 = const() {"value":0}', request(), normal),
        'wrong-ofd-flags': ('selected_flags_at:u64 = const() {"value":32}',
                            'selected_flags_at:u64 = const() {"value":16}', request(), layout(cursor=3, append=1024).encode()),
        'wrong-argument-register': ('setter_arg_at:u64 = const() {"value":40}',
                                   'setter_arg_at:u64 = const() {"value":32}', request(0, 4, 1024), normal),
        'skip-graph-validation': ('branch graph_valid selected(gq,gr,gs,gget,gobj) internal(gr)',
                                  'jump selected(gq,gr,gs,gget,gobj)', request(0, 4, 1024), corrupt),
        'silently-drop-unsupported': ('setter_unrepresented:u64 = const() {"value":280576}',
                                      'setter_unrepresented:u64 = const() {"value":0}', request(0, 4, 2048), normal),
        'skip-flag-publication': ('publish_flags:u32 = call(ps,publish_flags_at,pflags) {"function":"sf_put"}',
                                 'publish_flags:u32 = const() {"value":0}', request(7, 4, 1024), normal),
        'skip-epoch-publication': ('publish_epoch:u32 = call(ps,pbase,publish_generation) {"function":"sf_put"}',
                                  'publish_epoch:u32 = const() {"value":0}', request(7, 4, 1024), normal),
        'overwrite-cursor': ('publish_flags_offset:u64 = const() {"value":32}',
                             'publish_flags_offset:u64 = const() {"value":16}', request(0, 4, 1024), normal),
        'consume-noop-epoch': ('branch change_same success(hr) epoch(hr,hs,hbase,change_flags)',
                               'jump epoch(hr,hs,hbase,change_flags)', request(0, 4, 0), normal),
        'wrap-epoch': ('epoch_room:bool = compare.lt(epoch_generation,epoch_max)',
                       'epoch_room:bool = compare.le(epoch_generation,epoch_max)', request(0, 4, 1024), with_word(normal, 384, U64)),
        'wrong-ofd-identity': ('selected_base:u64 = call(oobj) {"function":"sf_ofd_base"}',
                               'selected_base:u64 = const() {"value":384}', request(0, 4, 1024), layout(ofd=7).encode()),
    }
    result = {}
    for name, (old, new, q, state) in specs.items():
        assert text.count(old) == 1, (name, old)
        result[name] = (text.replace(old, new).encode(), q, state)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker))))
        return
    if not args.compiler or not args.output:
        parser.error('--compiler and --output are required')
    compiler = args.compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    retained = {'owner': 'vfs_open_owner', 'install': 'vfs_fd_lifecycle',
                'dup': 'vfs_fd_duplicate_lowest', 'close': 'vfs_fd_final_close',
                'ram': 'vfs_ram_file', 'pram': 'vfs_ram_file_pwrite'}
    paths = {SOURCE, ORIGINAL, compiler, ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'tools/vfs_native_status_flags_syscalls.mk'}
    paths.update(ROOT / 'src' / (name + '.hepta') for name in retained.values())
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
                 if getattr(m, '__file__', None) and Path(m.__file__).resolve().is_relative_to(ROOT))
    inputs = {str(p): sha(p.read_bytes()) for p in sorted(paths)}
    for p in sorted(paths):
        if p.is_relative_to(ROOT):
            frozen = output / 'inputs' / p.relative_to(ROOT)
            frozen.parent.mkdir(parents=True, exist_ok=True)
            frozen.write_bytes(p.read_bytes())
    programs = {'python': Path(sys.executable).resolve(),
                **{n: Path(shutil.which(n)).resolve() for n in ('ld', 'nm', 'objdump')}}
    execution = {n: {'path': str(p), 'sha256': sha(p.read_bytes())} for n, p in programs.items()}
    report = {'schema': 'heptakernel.native-vfs-status-flags.v1', 'status': 'FAIL',
              'full_linux_acceptance': 'HOLD', 'guest_executions': 0,
              'source_binding': binding(), 'inputs': inputs, 'execution_tools': execution,
              'linux_reference_source': {
                  'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                  'path': 'fs/fcntl.c', 'git_blob': '9b71bc9d71d1591c16ed106384d6f07a18883d05'},
              'controls': {}}
    def build(source, name):
        (output / (name + '.hepta')).write_bytes(source)
        data = compile_hia(compiler, source)
        assert data == compile_hia(compiler, source)
        obj, library = output / (name + '.o'), output / (name + '.so')
        obj.write_bytes(data)
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(obj)], check=True)
        assert not subprocess.check_output(['nm', '-u', str(obj)]).strip()
        assert text_bytes(obj) == text_bytes(library)
        function = load(library)
        return function, {'source_sha256': sha(source), 'object_sha256': sha(data),
                          'text_sha256': sha(text_bytes(obj)), 'text_bytes': len(text_bytes(obj)),
                          'shared_sha256': sha(library.read_bytes()),
                          'empty_PATH_identical_compiles': 2, 'linked_and_loaded_text_identical': True}
    try:
        source = SOURCE.read_bytes()
        function, report['native'] = build(source, 'status-flags')
        report['campaign'] = campaign(function)
        functions = {}
        report['retained_native_objects'] = {}
        for name, filename in retained.items():
            functions[name], report['retained_native_objects'][name] = build(
                (ROOT / 'src' / (filename + '.hepta')).read_bytes(), 'retained-' + name)
        report['persistent'] = persistent(function, functions)
        report['stale_io'] = stale_io(function, functions)
        report['linux'] = linux_campaign(function, functions)
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', str(output / 'status-flags.so')],
                                capture_output=True, text=True, timeout=30)
        (output / 'guard.stdout').write_text(worker.stdout)
        (output / 'guard.stderr').write_text(worker.stderr)
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        for name, (changed, q, state) in mutations(source).items():
            mutant, metadata = build(changed, 'control-' + name)
            assert metadata['text_sha256'] != report['native']['text_sha256']
            actual = invoke(mutant, q, FILL, state)
            wanted = expected(q, FILL, state)
            assert actual != wanted, name
            report['controls'][name] = {'status': 'DETECTED', 'normally_returned': True,
                                       'native': metadata, 'actual_result': signed(get(actual[1])),
                                       'expected_result': signed(get(wanted[1])),
                                       'actual_state_sha256': sha(actual[2]),
                                       'expected_state_sha256': sha(wanted[2])}
        assert inputs == {str(p): sha(p.read_bytes()) for p in sorted(paths)}
        assert execution == {n: {'path': str(p), 'sha256': sha(p.read_bytes())} for n, p in programs.items()}
        report.update(status='PASS', all_inputs_reread=True)
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'directed': report['campaign']['calls'],
                      'persistent': report['persistent']['calls'], 'stale_io': report['stale_io']['calls'],
                      'linux_calls': report['linux']['matching_calls'],
                      'linux_probes': report['linux']['descriptor_probe_calls'],
                      'guards': report['guards']['calls'], 'controls': len(report['controls'])}))


if __name__ == '__main__':
    main()
