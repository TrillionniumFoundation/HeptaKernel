#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify one-call native dup2/dup3 against the original owner and real Linux."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import difflib
import fcntl
import gzip
import json
import mmap
import os
from pathlib import Path
import random
import resource
import subprocess
import sys
import tempfile
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_subviews_support import ExactGuardedView, isolated_call
from test_guest_open_native import get, put, signed, words
from test_guest_open_replace_native import Model, compose, graph_model, CLO
from test_pmm_multi_arena import compile_hia, text_bytes
from test_x86_vfs_scalar_syscalls import FILL, HIGH, U64, saved, normalized, load
from vfs_replace_syscall_support import SOURCE, OWNER, binding, linux_basis, sha

PIN = bytes((i * 23 + 0x91) & 255 for i in range(32))
GUARD_A = bytes(range(32))
GUARD_B = bytes(range(0xD0, 0xF0))
ORIGINALS = dict(owner='vfs_open_owner', replace='vfs_fd_table_ops', install='vfs_fd_lifecycle',
                 dup='vfs_fd_duplicate_lowest', close='vfs_fd_final_close', ram='vfs_ram_file',
                 pram='vfs_ram_file_pwrite', trunc='vfs_ram_file_truncate',
                 lifecycle='x86_vfs_lifecycle_syscalls', fcntl='x86_vfs_fcntl_syscalls')


class Root:
    def __init__(self, data, suffix=b''):
        self.length = len(data)
        self.suffix = suffix
        self.array = C.create_string_buffer(GUARD_A + data + suffix + GUARD_B)
        self.pointer = C.addressof(self.array) + len(GUARD_A)

    def read(self):
        raw = self.array.raw
        assert raw[:32] == GUARD_A and raw[32+self.length:] == self.suffix + GUARD_B + b'\0'
        return raw[32:32+self.length]

    def write(self, data):
        assert len(data) == self.length
        C.memmove(self.pointer, data, self.length)


def invoke(function, q, r, s):
    roots = [Root(q), Root(r), Root(s, PIN)]
    result = int(function(*(value for root in roots for value in (root.pointer, root.length))))
    observed = [root.read() for root in roots]
    assert observed[0] == q, 'saved request or its canaries changed'
    return result, observed[1], observed[2]


class Persistent:
    def __init__(self, state):
        self.q, self.r, self.s = Root(bytes(128)), Root(FILL), Root(state, PIN)
        self.addresses = [root.pointer for root in (self.q, self.r, self.s)]

    def call(self, function, request):
        self.q.write(request)
        self.r.write(FILL)
        status = int(function(self.q.pointer, 128, self.r.pointer, 96, self.s.pointer, 8992))
        assert self.q.read() == request and status == 0
        reply, state = self.r.read(), self.s.read()
        assert reply[8:] == bytes(88)
        assert self.addresses == [root.pointer for root in (self.q, self.r, self.s)]
        return signed(get(reply)), state


def preflight(q):
    nr, old, new, flags = (get(q, offset) for offset in (0, 24, 32, 40))
    old, new, flags = old & 0xffffffff, new & 0xffffffff, flags & 0xffffffff
    if nr == 292 and (flags not in (0, CLO) or old == new):
        return -22
    if old >= 8 or new >= 8:
        return -9
    return None


def legacy(functions, q, r, s):
    if (len(q), len(r), len(s)) != (128, 96, 8992) or get(q) not in (33, 292):
        return 1, r, s
    error = preflight(q)
    if error is not None:
        return 0, normalized(error), s
    value, after, _, _ = compose(functions, s, 9 if get(q) == 33 else 10,
                                  get(q, 24), get(q, 32), get(q, 40))
    return 0, normalized(value), after


def occupancy(mask, shared):
    result = Model()
    for descriptor in range(8):
        if not mask & (1 << descriptor):
            continue
        obj = 0 if shared else descriptor
        result.fds[descriptor] = [result.fds[descriptor][0], obj, bool(descriptor & 1)]
        row = result.ofds[obj]
        if row[1] is None:
            result.ofds[obj] = [row[0], obj % 2, 17 + obj * 19, 1 + obj % 3, 1024 if obj & 1 else 0, 0]
        result.ofds[obj][5] += 1
    return result


def observation(result):
    return dict(status=result[0], reply_hex=result[1].hex(), state_sha256=sha(result[2]))


def campaign(function, functions, output):
    groups, rows = {}, []

    def check(q, before, expected=None, kind='directed', reply=FILL):
        baseline = legacy(functions, q, reply, before)
        if expected is not None:
            assert baseline == expected, ('independent model / original owner', kind, observation(baseline), observation(expected))
        actual = invoke(function, q, reply, before)
        assert actual == baseline, (kind, q.hex(), observation(actual), observation(baseline),
                                    [i for i, (a, b) in enumerate(zip(actual[2], baseline[2])) if a != b][:24])
        groups[kind] = groups.get(kind, 0) + 1
        rows.append(dict(index=len(rows), kind=kind, request_hex=q.hex(), initial_reply_sha256=sha(reply),
                         before_state_sha256=sha(before), expected=observation(baseline), actual=observation(actual),
                         full_state_bytes_compared=len(before), full_reply_bytes_compared=len(reply),
                         request_unchanged=True, pin32_and_all_canaries_unchanged=True,
                         independent_model=expected is not None))

    for shared in (False, True):
        for mask in range(256):
            initial = occupancy(mask, shared)
            for old, new in ((0, 1), (1, 0), (7, 2), (2, 7), (0, 0), (7, 7)):
                for nr, op in ((33, 9), (292, 10)):
                    model = copy.deepcopy(initial)
                    a = old | (HIGH if mask & 1 else 0)
                    b = new | ((HIGH ^ (1 << 32)) if mask & 2 else 0)
                    flags = (U64 if nr == 33 else (CLO if mask & 4 else 0)) | (HIGH if mask & 8 else 0)
                    before = model.encode()
                    value, _ = model.operate(op, a, b, flags)
                    check(saved(nr, a, b, flags), before, (0, normalized(value), model.encode()), 'all-occupancy-patterns')
    for nr, op in ((33, 9), (292, 10)):
        for old in (0, 1, 2, 4, 7, 8, U64, HIGH | 2):
            for new in (0, 1, 2, 4, 7, 8, U64, (1 << 32) | 1):
                for flags in (0, CLO, 1, HIGH, HIGH | CLO, U64, 0x80000000):
                    model = graph_model()
                    before = model.encode()
                    value, _ = model.operate(op, old, new, flags)
                    check(saved(nr, old, new, flags), before, (0, normalized(value), model.encode()), 'raw-registers-error-order')
    for relation, target in (('self', 0), ('same-ofd', 2), ('vacant', 7), ('other-ofd', 1), ('final-old-reference', 4)):
        for field in ('source-fd', 'target-fd', 'source-ofd', 'target-ofd'):
            for generation in (0, U64-2, U64-1, U64):
                for nr, op in ((33, 9), (292, 10)):
                    model = graph_model()
                    descriptor = 0 if field.startswith('source') else target
                    obj = model.fds[descriptor][1]
                    malformed = field.endswith('-ofd') and obj is not None and generation == 0
                    if field.endswith('-fd'):
                        model.fds[descriptor][0] = generation
                    elif obj is not None:
                        model.ofds[obj][0] = generation
                    before = model.encode()
                    if malformed:
                        value = preflight(saved(nr, 0, target, CLO))
                        if value is None:
                            value = -5
                    else:
                        value, _ = model.operate(op, 0, target, CLO)
                    check(saved(nr, 0, target, CLO), before, (0, normalized(value), model.encode()), 'generation-' + relation)
    before = graph_model().encode()
    for offset in (*range(0, 384, 8), *range(384, 768, 8), 776, 4888, 8991):
        damaged = bytearray(before)
        damaged[offset] ^= 0x80
        for nr in (33, 292):
            check(saved(nr, 0, 1, CLO), bytes(damaged), kind='owner-corruption')
    for nr, old, new, flags, value in ((292, 8, 9, 1, -22), (292, U64, U64, 0, -22),
                                     (292, 0, 8, CLO, -9), (33, 8, 8, U64, -9)):
        damaged = bytearray(before)
        damaged[24] = 1
        check(saved(nr, old, new, flags), bytes(damaged), (0, normalized(value), bytes(damaged)), 'arguments-before-owner-validation')
    for nr in (0, 3, 8, 32, 72, 257, U64, HIGH | 33, HIGH | 292):
        check(saved(nr), before, (1, FILL, before), 'unsupported-number')
    for which, sizes in ((0, (0, 1, 127, 129, 160)), (1, (0, 1, 95, 97, 128)),
                         (2, (0, 1, 384, 8991, 8993, 9024))):
        for size in sizes:
            values = [saved(33, 0, 1), FILL, before]
            values[which] = (values[which] + bytes(size))[:size]
            check(values[0], values[2], (1, values[1], values[2]), 'view-shape', values[1])
    path = output / 'directed.json.gz'
    path.write_bytes(gzip.compress(json.dumps(rows, sort_keys=True).encode(), mtime=0))
    return dict(calls=len(rows), groups=groups, independent_model_calls=sum(row['independent_model'] for row in rows),
                history=str(path), history_sha256=sha(path.read_bytes()), complete_state_and_reply_comparisons=True,
                native_original_composition_for_admitted_arguments=True, original_input_bodies_unchanged=True)


def operations():
    rows = [
        (0, 1, 3, 0, 1, b''), (0, 2, 3, 1024, 1, b''),
        (9, 0, 2, U64, 0, b''), (10, 1, 3, CLO, 0, b''),
        (7, 0, 1 << 32, 0, 0, b''), (7, 1, 3, 0, 0, b''),
        (10, HIGH, 1, HIGH | CLO, 0, b''), (7, 2, 2, 0, 0, b''),
        (4, 1, 2, 0, 0, b'xy'), (3, 2, 2, 0, 0, b'??'),
        (12, 0, 1, 0, 0, b''), (9, 0, 0, U64, 0, b''),
        (13, 0, 0, 0, 0, b''), (10, HIGH, 0, 0, 0, b''),
        (9, 0, 3, 0, 0, b''), (13, 3, 0, 0, 0, b''),
        (9, 2, 1, 0, 0, b''), (12, 1, U64, 0, 0, b''),
        (10, 0, 7, 0, 0, b''), (2, 0, 0, 0, 0, b''),
        (2, 2, 0, 0, 0, b''), (2, 3, 0, 0, 0, b''),
        (2, 1, 0, 0, 0, b''), (13, 7, 0, 0, 0, b''),
        (0, 2, 3, 0, 1, b''), (9, 7, 0, U64, 0, b''),
        (10, U64, U64, 0, 0, b''), (10, 8, 9, 1, 0, b''),
        (9, 8, 8, U64, 0, b''), (10, 7, 8, CLO, 0, b''),
        (10, HIGH | 7, (1 << 32) | 6, HIGH, 0, b''),
        (0, 1, 3, 0, 0, b''), (0, 1, 3, 0, 0, b''),
        (0, 1, 3, 0, 0, b''), (0, 1, 3, 0, 0, b''),
        (0, 1, 3, 0, 0, b''), (0, 1, 3, 0, 0, b''),
        (9, 7, 5, 0, 0, b''), (0, 1, 3, 0, 0, b''),
    ]
    rng = random.Random(332920261208)
    for _ in range(360):
        op = rng.choice((0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 10, 10, 12, 13))
        fd = rng.randrange(10) | (HIGH if rng.randrange(2) else 0)
        if op == 0:
            row = (op, rng.choice((1, 2)), 3, rng.choice((0, 1024)), rng.randrange(2), b'')
        elif op in (1, 2, 13):
            row = (op, fd, 0, 0, 0, b'')
        elif op in (9, 10):
            row = (op, fd, rng.randrange(10) | (1 << 32), rng.choice((0, CLO, HIGH, HIGH | CLO, 1, U64)), 0, b'')
        elif op == 12:
            row = (op, fd, rng.choice((0, 1, 2, HIGH, U64)), 0, 0, b'')
        elif op == 7:
            row = (op, fd, rng.choice((0, 1, 3, 16)), 0, 0, b'')
        elif op == 8:
            row = (op, fd, rng.choice((0, 2, 6, 16)), 0, 0, b'')
        else:
            count = rng.choice((0, 1, 2, 7))
            row = (op, fd, count, rng.randrange(16) if op in (5, 6) else 0, 0, rng.randbytes(count))
        rows.append(row)
    return rows


def model_step(model, operation):
    op, fd, extra, fourth, clo, user = operation
    if op in (12, 13):
        low = fd & 0xffffffff
        if low >= 8 or model.fds[low][1] is None:
            return -9, user
        if op == 12:
            model.fds[low][2] = bool(extra & 1)
            return 0, user
        return int(model.fds[low][2]), user
    return model.operate(op, fd, extra, fourth, clo, user)


def native_step(subject, function, functions, operation):
    op, fd, extra, fourth, clo, user = operation
    if op in (9, 10):
        value, state = subject.call(function, saved(33 if op == 9 else 292, fd, extra, fourth))
    elif op in (1, 2):
        value, state = subject.call(functions['lifecycle'], saved(32 if op == 1 else 3, fd))
    elif op in (7, 12, 13):
        q = saved(8, fd, extra, fourth) if op == 7 else saved(72, fd, 2 if op == 12 else 1, extra)
        value, state = subject.call(functions['fcntl'], q)
    else:
        value, state, user, _ = compose(functions, subject.s.read(), op, fd, extra, fourth, clo, user)
        # Existing open/I/O/truncate retain their original native staged ABI.
        # This transport copies that native output into the same state root;
        # no independent model output is ever published into native state.
        subject.s.write(state)
    return value, user, state


def persistent(function, functions, output):
    model = Model()
    subject = Persistent(model.encode())
    rows = []
    for index, operation in enumerate(operations()):
        before = subject.s.read()
        answer, user = model_step(model, operation)
        actual = native_step(subject, function, functions, operation)
        assert actual == (answer, user, model.encode()), (index, operation, actual[0], answer)
        rows.append(dict(index=index, operation=[*operation[:5], operation[5].hex()], result=answer,
                         before_sha256=sha(before), state_hex=actual[2].hex(), user_hex=actual[1].hex(),
                         native_single_replace_call=operation[0] in (9, 10), pin32_unchanged=True))
    path = output / 'persistent.json.gz'
    path.write_bytes(gzip.compress(json.dumps(rows, sort_keys=True).encode(), mtime=0))
    return dict(calls=len(rows), native_replace_calls=sum(row['native_single_replace_call'] for row in rows),
                addresses=subject.addresses, same_three_roots_for_syscall_adapters=True,
                staging_retained_for_original_open_io_truncate=True,
                history=str(path), history_sha256=sha(path.read_bytes()), full_state_bytes_each=8992,
                observed_state_with_pin_bytes_each=9024)


def raw_syscall():
    function = C.CDLL(None, use_errno=True).syscall
    function.restype = C.c_long
    def call(nr, *args):
        C.set_errno(0)
        result = int(function(C.c_long(nr), *(C.c_ulonglong(value & U64) for value in args)))
        return -C.get_errno() if result == -1 else result
    return call


def linux_campaign(function, functions, output):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    path = output / 'linux.json'
    model = Model()
    with tempfile.TemporaryDirectory(prefix='linux-files-', dir=output) as temporary:
        directory = Path(temporary)
        paths, witness = {}, []
        for inode, name in ((1, 'alpha'), (2, 'beta')):
            file = directory / name
            file.write_bytes(bytes(model.inodes[inode-1][2][:model.inodes[inode-1][1]]))
            paths[inode] = C.create_string_buffer(os.fsencode(file))
            low = os.open(file, os.O_RDONLY)
            witness.append(fcntl.fcntl(low, fcntl.F_DUPFD_CLOEXEC, 64))
            os.close(low)
        low = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        report_fd = fcntl.fcntl(low, fcntl.F_DUPFD_CLOEXEC, 96)
        os.close(low)
        raw = raw_syscall()
        pid = os.fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            rows = []
            result = dict(status='FAIL', linux_release=os.uname().release, rows=rows)
            try:
                for descriptor in range(8):
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                resource.setrlimit(resource.RLIMIT_NOFILE, (8, hard))
                subject = Persistent(model.encode())
                observations = 0
                for index, operation in enumerate(operations()):
                    op, fd, extra, fourth, clo, user = operation
                    expected, wanted_user = model_step(model, operation)
                    actual = native_step(subject, function, functions, operation)
                    assert actual == (expected, wanted_user, model.encode()), ('native model', index, operation, actual[0], expected)
                    data = Root(user)
                    if op == 0:
                        real = raw(257, -100, C.addressof(paths[fd]), extra-1 | fourth | (CLO if clo else 0), 0)
                    elif op in (1, 2):
                        real = raw(32 if op == 1 else 3, fd)
                    elif op in (3, 4, 5, 6):
                        real = raw({3: 0, 4: 1, 5: 17, 6: 18}[op], fd, data.pointer, extra, fourth)
                    elif op == 7:
                        real = raw(8, fd, extra, fourth)
                    elif op == 8:
                        real = raw(77, fd, extra)
                    elif op in (9, 10):
                        real = raw(33 if op == 9 else 292, fd, extra, fourth)
                    else:
                        real = raw(72, fd, 2 if op == 12 else 1, extra)
                    assert real == expected, ('Linux result', index, operation, real, expected)
                    assert data.read() == wanted_user, ('Linux user buffer', index)
                    for inode, descriptor in enumerate(witness):
                        payload = os.pread(descriptor, 8193, 0)
                        assert payload == bytes(model.inodes[inode][2][:model.inodes[inode][1]])
                        assert os.fstat(descriptor).st_size == model.inodes[inode][1]
                    descriptor_values = []
                    for descriptor, row in enumerate(model.fds):
                        cursor = raw(8, descriptor, 0, 1)
                        flags = raw(72, descriptor, 1, 0)
                        access = raw(72, descriptor, 3, 0)
                        if row[1] is None:
                            assert (cursor, flags, access) == (-9, -9, -9), (index, descriptor, 'vacant')
                        else:
                            ofd = model.ofds[row[1]]
                            assert cursor == ofd[2] and flags == int(row[2]), (index, descriptor, cursor, flags)
                            assert access & (3 | 1024) == (ofd[3]-1 | ofd[4]), (index, descriptor, access)
                        observations += 3
                        descriptor_values.append([descriptor, cursor, flags, access])
                    rows.append(dict(index=index, operation=[*operation[:5], user.hex()], linux_result=real,
                                     native_result=actual[0], full_state_sha256=sha(actual[2]),
                                     whole_files_sha256=[sha(os.pread(descriptor, 8193, 0)) for descriptor in witness],
                                     user_hex=data.read().hex(), descriptors=descriptor_values,
                                     saved_and_pin32_and_all_canaries_unchanged=True))
                result.update(status='PASS', calls=len(rows), native_replace_calls=sum(row['operation'][0] in (9, 10) for row in rows),
                              verification_syscalls=observations, real_fd_limit=8, same_fd_numbers=True,
                              persistent_native_addresses=subject.addresses, original_staged_open_io_truncate=True,
                              complete_files_and_all_eight_descriptors_observed_each_step=True)
            except BaseException as error:
                result['error'] = repr(error)
                result['traceback'] = traceback.format_exc()
            payload = json.dumps(result, sort_keys=True, indent=2).encode() + b'\n'
            while payload:
                payload = payload[os.write(report_fd, payload):]
            os._exit(0 if result['status'] == 'PASS' else 1)
        _, status = os.waitpid(pid, 0)
        for descriptor in (*witness, report_fd):
            os.close(descriptor)
        result = json.loads(path.read_text())
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 and result['status'] == 'PASS', result.get('error', status)
    return {key: value for key, value in result.items() if key != 'rows'} | dict(report=str(path), report_sha256=sha(path.read_bytes()))


def guards(function):
    rows = []
    probes = [(33, 0, 0, U64), (33, 0, 2, CLO), (33, 0, 1, 0), (292, 0, 4, CLO),
              (292, 0, 7, 0), (292, HIGH, (1 << 32) | 1, HIGH | CLO), (292, 7, 0, 0),
              (292, 8, 9, 1), (292, U64, U64, 0), (33, 8, 8, U64)]
    for side in ('start', 'end'):
        for operation in probes:
            model = graph_model()
            q, before = saved(*operation), model.encode()
            value, _ = model.operate(9 if operation[0] == 33 else 10, *operation[1:])
            after = model.encode()
            views = [ExactGuardedView(q, readonly=True, side=side),
                     ExactGuardedView(FILL, side=side, salt=0x71),
                     ExactGuardedView(before, readonly=before == after, side=side, salt=0x37)]
            try:
                result = isolated_call(function, [word for view in views for word in (view.address, view.length)])
                assert result == dict(signal=None, exit=0, value=0), (operation, result)
                rows.append(dict(operation=list(operation), native=result,
                                 views=[view.check(raw) for view, raw in zip(views, (q, normalized(value), after))]))
            finally:
                for view in views:
                    view.close()
    # Same-OFD replacement can update descriptor fields only; every OFD and
    # inode byte is read-only. General replacement protects the inode suffix.
    suffix_rows = []
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    page = mmap.PAGESIZE
    for target, cutoff in ((2, 384), (1, 768), (4, 768), (7, 768)):
        model = graph_model()
        before = model.encode()
        value, _ = model.operate(10, 0, target, CLO)
        with mmap.mmap(-1, 5 * page) as memory:
            base = C.addressof(C.c_ubyte.from_buffer(memory))
            pointer = base + page - cutoff
            memory[:] = bytes([0xBC]) * len(memory)
            C.memmove(pointer, before, len(before))
            original = memory[:]
            assert system.mprotect(base+page, 4*page, mmap.PROT_READ) == 0
            q, r = ExactGuardedView(saved(292, 0, target, CLO), readonly=True), ExactGuardedView(FILL)
            try:
                result = isolated_call(function, [q.address, 128, r.address, 96, pointer, 8992])
                assert result == dict(signal=None, exit=0, value=0)
                wanted = bytearray(original)
                wanted[page-cutoff:page-cutoff+8992] = model.encode()
                assert memory[:] == wanted
                q.check(saved(292, 0, target, CLO)); r.check(normalized(value))
                suffix_rows.append(dict(target=target, readonly_canonical_from=cutoff, native=result,
                                        complete_mapping_sha256=sha(memory[:])))
            finally:
                assert system.mprotect(base, 5*page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
                q.close(); r.close()
    dead = mmap.mmap(-1, 3*page)
    pointer = C.addressof(C.c_ubyte.from_buffer(dead))
    assert system.mprotect(pointer, 3*page, 0) == 0
    rejected = []
    try:
        for sizes in ((0, 96, 8992), (127, 96, 8992), (129, 96, 8992), (128, 95, 8992),
                      (128, 97, 8992), (128, 96, 8991), (128, 96, 8993), (128, 96, 9024)):
            result = isolated_call(function, [word for size in sizes for word in (pointer, size)])
            assert result == dict(signal=None, exit=0, value=1)
            rejected.append(dict(kind='shape', sizes=list(sizes), native=result))
        for nr in (3, 32, 72, HIGH | 33, HIGH | 292):
            q = ExactGuardedView(words(nr), readonly=True)
            try:
                result = isolated_call(function, [q.address, 128, pointer, 96, pointer, 8992])
                assert result == dict(signal=None, exit=0, value=1)
                q.check(words(nr))
                rejected.append(dict(kind='unsupported-only-number-readable', number=nr, native=result))
            finally:
                q.close()
        for nr, old, new, flags, value in ((292, 8, 9, 1, -22), (292, U64, U64, 0, -22),
                                         (292, 0, 8, CLO, -9), (33, 8, 8, U64, -9)):
            q = ExactGuardedView(saved(nr, old, new, flags), readonly=True)
            r = ExactGuardedView(FILL)
            try:
                result = isolated_call(function, [q.address, 128, r.address, 96, pointer, 8992])
                assert result == dict(signal=None, exit=0, value=0)
                q.check(saved(nr, old, new, flags)); r.check(normalized(value))
                rejected.append(dict(kind='invalid-arguments-before-inaccessible-state', number=nr, native=result, error=value))
            finally:
                q.close(); r.close()
    finally:
        assert system.mprotect(pointer, 3*page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        dead.close()
    return dict(exact_start_end=rows, readonly_suffix=suffix_rows, inaccessible_preflights=rejected,
                calls=len(rows)+len(suffix_rows)+len(rejected), all_accessible_bytes_compared=True)


def mutations():
    graph = graph_model().encode()
    overflow = graph_model(); overflow.ofds[0][0] = U64
    corrupt = bytearray(graph); corrupt[24] = 1
    return {
        'wrong-target-register': (b'decode_newat:u64 = const() {"value":32}', b'decode_newat:u64 = const() {"value":40}', saved(33, 0, 1, U64), graph),
        'full-width-preflight': (b'decode_mask:u64 = const() {"value":4294967295}', b'decode_mask:u64 = const() {"value":18446744073709551615}', saved(33, HIGH, 1), graph),
        'full-width-owner-arguments': (b'start_mask:u64 = const() {"value":4294967295}', b'start_mask:u64 = const() {"value":18446744073709551615}', saved(292, HIGH, 1, HIGH | CLO), graph),
        'dup3-plans-dup2': (b'select(operation_plain,operation_nine,operation_ten)', b'select(operation_plain,operation_nine,operation_nine)', saved(292, 0, 2, CLO), graph),
        'omit-target-generation': (b'call(start_s,start_row,start_nextgen) {"function":"rp_put"}', b'call(start_s,start_row,start_generation) {"function":"rp_put"}', saved(33, 0, 1), graph),
        'omit-target-object': (b'  start_b:u32 = call(start_s,start_objat,start_object) {"function":"rp_put"}\n', b'', saved(33, 0, 1), graph),
        'drop-close-on-exec': (b'call(start_s,start_flagat,start_clo) {"function":"rp_put"}', b'call(start_s,start_flagat,start_zero) {"function":"rp_put"}', saved(292, 0, 2, CLO), graph),
        'omit-source-reference': (b'  reference_a:u32 = call(reference_s,reference_obj,reference_add) {"function":"rp_replace_reference"}\n', b'', saved(33, 0, 1), graph),
        'omit-old-target-release': (b'  release_a:u32 = call(release_s,release_obj,release_add) {"function":"rp_replace_reference"}\n', b'', saved(33, 0, 4), graph),
        'retain-final-cursor': (b'select(start_final,start_zero,start_cursor)', b'select(start_final,start_cursor,start_cursor)', saved(33, 0, 4), graph),
        'disturb-same-ofd': (b'compare.eq(descriptor_obj,descriptor_oldobj)', b'compare.ne(descriptor_obj,descriptor_obj)', saved(33, 0, 2), graph),
        'ignore-ofd-exhaustion': (b'versions_ready:bool = bool.or(versions_same,versions_both)', b'versions_ready:bool = const() {"value":true}', saved(33, 0, 1), overflow.encode()),
        'skip-state-validation': (b'  branch validate_good prepare(validate_q,validate_r,validate_s) internal(validate_r)', b'  jump prepare(validate_q,validate_r,validate_s)', saved(33, 0, 1), bytes(corrupt)),
        'write-inode-last-byte': (b'  publish_done:u32 = call(publish_q,publish_r,publish_s) {"function":"rp_replace_publish"}', b'  tail_at:usize = const() {"value":8991}\n  tail_value:u8 = const() {"value":1}\n  _ = buffer.store(publish_s,tail_at,tail_value)\n  publish_done:u32 = call(publish_q,publish_r,publish_s) {"function":"rp_replace_publish"}', saved(33, 0, 1), graph),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--linux-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler.resolve()
    sources = {name: ROOT / 'src' / (stem + '.hepta') for name, stem in ORIGINALS.items()}
    paths = {SOURCE, OWNER, Path(__file__).resolve(), compiler, args.linux_source.resolve(),
             ROOT / 'compatibility/hia-toolchain-lock.json', ROOT / 'compatibility/linux-source-lock.json', *sources.values()}
    paths |= {Path(module.__file__).resolve() for module in tuple(sys.modules.values()) if getattr(module, '__file__', None)
              and Path(module.__file__).resolve().is_relative_to(ROOT)}
    frozen = {str(path): sha(path.read_bytes()) for path in sorted(paths)}
    inputs = output / 'inputs'; inputs.mkdir()
    for index, path in enumerate(sorted(paths)):
        (inputs / (str(index).zfill(3) + '-' + path.name)).write_bytes(path.read_bytes())
    report = dict(schema='heptakernel.vfs-replace-syscalls-native.v1', status='FAIL', inputs=frozen,
                  source_binding=binding(), pinned_linux_source=linux_basis(args.linux_source),
                  full_linux_acceptance='HOLD', controls={}, originals={})
    compiled = {}
    try:
        expected = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        assert sha(compiler.read_bytes()) == expected
        def build(data, label):
            obj, library = output / (label + '.o'), output / (label + '.so')
            (output / (label + '.hepta')).write_bytes(data)
            native = compile_hia(compiler, data)
            assert native == compile_hia(compiler, data)
            obj.write_bytes(native)
            compiled[obj] = sha(native)
            assert not subprocess.check_output(['nm', '-u', obj]).strip()
            with sealed_objects([obj], [compiled[obj]]) as snapshot:
                verify_originals([obj], snapshot['payloads'])
                subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(snapshot['paths'][0])],
                               check=True, capture_output=True, pass_fds=snapshot['descriptors'])
                text_path = output / (label + '.text')
                subprocess.run(['objcopy', '--only-section=.text', '-O', 'binary',
                                str(snapshot['paths'][0]), str(text_path)], check=True,
                               capture_output=True, pass_fds=snapshot['descriptors'])
                native_text = text_path.read_bytes()
                assert text_bytes(library) == native_text
                verify_originals([obj], snapshot['payloads'])
                seals = snapshot['seals']
            function = load(library)
            loaded = C.string_at(C.cast(function, C.c_void_p).value, len(native_text))
            assert loaded == native_text, 'loaded f0 and complete native text differ'
            return function, dict(source_sha256=sha(data), object=str(obj), object_sha256=compiled[obj],
                                  shared=str(library), shared_sha256=sha(library.read_bytes()),
                                  text_sha256=sha(native_text), text_bytes=len(native_text),
                                  loaded_complete_text_sha256=sha(loaded), sealed_expected_sha256=compiled[obj],
                                  seals=seals, link_from_sealed_compiler_bytes=True, identical_empty_PATH_compiles=2)
        source = SOURCE.read_bytes()
        function, report['native'] = build(source, 'replace')
        functions = {}
        for name, path in sources.items():
            functions[name], report['originals'][name] = build(path.read_bytes(), 'original-' + name)
        report['campaign'] = campaign(function, functions, output)
        report['persistent'] = persistent(function, functions, output)
        report['linux'] = linux_campaign(function, functions, output)
        report['guards'] = guards(function)
        for name, (old, new, q, before) in mutations().items():
            assert source.count(old) == 1, (name, source.count(old))
            altered = source.replace(old, new)
            diff = ''.join(difflib.unified_diff(source.decode().splitlines(True), altered.decode().splitlines(True),
                                              fromfile='production.hepta', tofile=name+'.hepta'))
            (output / (name + '.diff')).write_text(diff)
            bad, metadata = build(altered, name)
            wanted, actual = legacy(functions, q, FILL, before), invoke(bad, q, FILL, before)
            assert actual[0] == 0 and actual != wanted and metadata['text_sha256'] != report['native']['text_sha256'], name
            for label, payload in (('request', q), ('before', before), ('expected-reply', wanted[1]),
                                   ('actual-reply', actual[1]), ('expected-state', wanted[2]), ('actual-state', actual[2])):
                (output / (name + '-' + label + '.bin')).write_bytes(payload)
            differences = [index for index, (a, b) in enumerate(zip(actual[2], wanted[2])) if a != b]
            report['controls'][name] = dict(status='DETECTED', native=metadata, normal_return_status=actual[0],
                                           expected=observation(wanted), actual=observation(actual),
                                           state_byte_differences=differences, exact_source_diff_sha256=sha(diff.encode()))
        assert frozen == {str(path): sha(path.read_bytes()) for path in sorted(paths)}
        assert compiled == {path: sha(path.read_bytes()) for path in compiled}
        report['compiled_hashes'] = {str(path): digest for path, digest in compiled.items()}
        report['status'] = 'PASS'
    except BaseException as error:
        report['error'] = repr(error)
        report['traceback'] = traceback.format_exc()
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], directed=report['campaign']['calls'], persistent=report['persistent']['calls'],
                          linux=report['linux']['calls'], guards=report['guards']['calls'], controls=len(report['controls']),
                          report=str(output / 'report.json'))))


if __name__ == '__main__':
    main()
