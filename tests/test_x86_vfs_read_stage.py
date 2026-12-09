#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native read staging and copied-prefix publication against bytes and Linux."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import build_hia_vfs_read_stage as build
import test_x86_vfs_read_preflight as admission_cases
from test_guest_open_native import get, words
from test_x86_vfs_io_syscalls import BASE, HIGH, PAGE, saved, layout
from test_x86_vfs_exec_io_syscalls import USER_MAX, POSITION_MAX, state_of, with_word
from test_x86_vfs_truncate_syscalls import graph_valid, pin_valid, active_writer
from vfs_unified_dispatch_support import invoke, load_checked, signed
from vfs_scalar_syscall_support import bodies
from hia_link_scalar_support import elf

U64 = (1 << 64) - 1
SIZES = (136, 4096, 9024)
sha = build.sha


def request(fd=0, address=BASE, count=3, nr=0, copied=0):
    return saved(nr, fd, address, count) + words(copied)


def admitted(q, state):
    """Independent byte-graph and unbounded-integer oracle, no native calls."""
    if len(q) != 136 or len(state) != 9024:
        return -5
    nr, fd, address, count = (get(q, at) for at in (0, 24, 32, 40))
    if nr & 0xffffffff:
        return -38
    fd &= 0xffffffff
    if fd >= 8:
        return -9
    _, obj, mode, reserved = get(state, 32 * fd, 4)
    if reserved or mode > 3 or (mode == 0) != (obj == 0):
        return -5
    if not mode & 1:
        return -9
    if address + count > USER_MAX:
        return -14
    if count > 4096:
        return -22
    if not graph_valid(state) or not pin_valid(state) or active_writer(state):
        return -5
    generation, inode, cursor, _, _, _ = get(state, 384 + 48 * (obj - 1), 6)
    if cursor + count > POSITION_MAX:
        return -22
    _, size = get(state, 768 + 4112 * (inode - 1), 2)
    amount = min(count, max(size - cursor, 0))
    if amount and generation == U64:
        return -5
    return amount


def locations(q, state):
    fd = get(q, 24) & 0xffffffff
    obj = get(state, 32 * fd + 8)
    ob = 384 + 48 * (obj - 1)
    generation, inode, cursor = get(state, ob, 3)
    return ob, 768 + 4112 * (inode - 1) + 16 + cursor, generation, cursor


def expected(kind, q, stage, state):
    def answer(result, after_stage=stage, after_state=state):
        return result & U64, q, after_stage, after_state
    if tuple(map(len, (q, stage, state))) != SIZES:
        return answer(-5)
    amount = admitted(q, state)
    if amount < 0:
        return answer(amount)
    if kind == 'stage':
        if not amount:
            return answer(0)
        _, at, _, _ = locations(q, state)
        return answer(amount, state[at:at + amount] + stage[amount:])
    copied = get(q, 128)
    if copied > amount:
        return answer(-5)
    if not amount:
        return answer(0)
    if not copied:
        return answer(-14)
    ob, at, generation, cursor = locations(q, state)
    after = bytearray(state)
    struct.pack_into('<Q', after, ob, generation + 1)
    struct.pack_into('<Q', after, ob + 16, cursor + copied)
    return answer(copied, state[at:at + copied] + stage[copied:], bytes(after))


def observation(row):
    value, q, stage, state = row
    return dict(result_u64=value, result_signed=signed(value),
                request=q.hex(), stage=stage.hex(), state=state.hex(),
                complete_roots_and_six_canaries_checked=True)


def compare(fn, kind, q, stage, state):
    wanted = expected(kind, q, stage, state)
    actual = invoke(fn, q, stage, state)
    assert actual == wanted, (kind, signed(actual[0]), signed(wanted[0]),
                              [get(q, at) for at in (0, 24, 32, 40, 128)] if len(q) == 136 else len(q))
    return actual


def campaign(stage_fn, commit_fn, output):
    totals = dict(stage_calls=0, commit_calls=0, positive_partial_commits=0,
                  zero_progress_refusals=0, overcopy_refusals=0, staged_pairs=0)
    groups = {}
    with gzip.open(output / 'complete-call-observations.jsonl.gz', 'wt', compresslevel=6) as trace:
        for group, q, state in admission_cases.cases():
            stage = PAGE
            staged = compare(stage_fn, 'stage', q, stage, state)
            totals['stage_calls'] += 1
            groups[group] = groups.get(group, 0) + 1
            amount = signed(staged[0])
            copies = sorted({0, U64} | ({1, amount // 2, amount, amount + 1} if amount > 0 else {1}))
            commits = []
            for copied in copies:
                cq = with_word(q, 128, copied) if len(q) == 136 else q
                committed = compare(commit_fn, 'commit', cq, staged[2], state)
                commits.append(dict(copied=copied, observed=observation(committed)))
                totals['commit_calls'] += 1
                totals['staged_pairs'] += 1
                if 0 < copied < amount:
                    totals['positive_partial_commits'] += 1
                if amount > 0 and copied == 0:
                    totals['zero_progress_refusals'] += 1
                if amount >= 0 and copied > amount:
                    totals['overcopy_refusals'] += 1
                # A correctly staged buffer is byte-idempotent during commit.
                assert committed[2] == staged[2]
            trace.write(json.dumps(dict(group=group, request=q.hex(), state=state.hex(),
                                        stage_before=stage.hex(), stage_observed=observation(staged),
                                        commits=commits), sort_keys=True) + '\n')
        # Check all three root shapes, including inaccessible equivalents in
        # the separate guard worker. The admission cases cover request/state.
        for length in (0, 1, 4095, 4097, 8192):
            q, state = request(copied=1), state_of(layout())
            stage = PAGE[:length].ljust(length, b'D')
            for kind, fn in (('stage', stage_fn), ('commit', commit_fn)):
                actual = compare(fn, kind, q, stage, state)
                totals[kind + '_calls'] += 1
                trace.write(json.dumps(dict(group='stage-root-shape', kind=kind,
                                            request=q.hex(), stage_before=stage.hex(), state=state.hex(),
                                            observed=observation(actual)), sort_keys=True) + '\n')
        # Reuse aliases through multiple successful partial reads and retries.
        for fd, ofd, inode, append, mode in itertools.product((0, 5), (0, 7), (0, 1), (0, 1024), (1, 3)):
            alias = (fd + 3) % 8
            state = state_of(layout(mode, append, 0, 19, ofd, inode, fd, alias))
            for index, copied in enumerate((0, 1, 2, 7, 9, 0)):
                selected = fd if index % 2 else alias
                q = request(HIGH | selected, USER_MAX - 4096, 4096, HIGH, copied)
                staged = compare(stage_fn, 'stage', q, PAGE, state)
                committed = compare(commit_fn, 'commit', q, staged[2], state)
                assert committed[2] == staged[2]
                totals['stage_calls'] += 1; totals['commit_calls'] += 1
                trace.write(json.dumps(dict(group='shared-alias-partial-resume', request=q.hex(),
                                            state=state.hex(), stage_before=PAGE.hex(),
                                            stage_observed=observation(staged),
                                            commit_observed=observation(committed)), sort_keys=True) + '\n')
                state = committed[3]
        # Commit's resident scratch writes are exactly the copied prefix even
        # when probing it independently with a deliberately unprepared arena.
        for copied in (1, 2, 3, 7):
            q, state = request(count=7, copied=copied), state_of(layout(size=4096))
            actual = compare(commit_fn, 'commit', q, PAGE, state)
            totals['commit_calls'] += 1
            trace.write(json.dumps(dict(group='independent-resident-scratch-prefix',
                                        request=q.hex(), state=state.hex(), stage_before=PAGE.hex(),
                                        observed=observation(actual)), sort_keys=True) + '\n')
    return dict(**totals, groups=groups, complete_request_restoration=True,
                complete_inode_fd_pin_and_unselected_ofd_preservation=True,
                no_native_user_memory_access=True)


class Guarded:
    def __init__(self, raw, at_start, writable):
        self.length = len(raw)
        self.page = mmap.PAGESIZE
        pages = (len(raw) + self.page - 1) // self.page
        self.total = (pages + 2) * self.page
        self.mapping = mmap.mmap(-1, self.total)
        self.base = C.addressof(C.c_char.from_buffer(self.mapping))
        self.pointer = self.base + self.page if at_start else self.base + (pages + 1) * self.page - len(raw)
        C.memmove(self.pointer, raw, len(raw))
        self.protect(self.base, self.total, 0)
        self.protect(self.base + self.page, pages * self.page,
                     mmap.PROT_READ | (mmap.PROT_WRITE if writable else 0))

    @staticmethod
    def protect(address, size, access):
        libc = C.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        assert libc.mprotect(address, size, access) == 0, C.get_errno()

    def bytes(self):
        return C.string_at(self.pointer, self.length)

    def close(self):
        self.protect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.close()


def guards(library):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    loaded = [load_checked(library, entry) for entry in (build.STAGE_ENTRY, build.COMMIT_ENTRY)]
    stage_fn, commit_fn = (item[1] for item in loaded)
    counts = {}
    def counted(group):
        counts[group] = counts.get(group, 0) + 1
    for at_start, size, cursor, count in itertools.product((False, True), (6, 4096), (0, 5), (1, 4096)):
        q, state = request(HIGH, USER_MAX - 4096, count, HIGH, 1), state_of(layout(mode=1, cursor=cursor, size=size), 1)
        qb, db, sb = Guarded(q, at_start, False), Guarded(PAGE, at_start, True), Guarded(state, at_start, False)
        try:
            result = int(stage_fn(qb.pointer, 136, db.pointer, 4096, sb.pointer, 9024))
            assert (result, qb.bytes(), db.bytes(), sb.bytes()) == expected('stage', q, PAGE, state)
            counted('stage_exact_boundaries_readonly_request_state')
        finally:
            qb.close(); db.close(); sb.close()
    for at_start, copied in itertools.product((False, True), (1, 3, 7)):
        q, state = request(HIGH, USER_MAX - 4096, 4096, HIGH, copied), state_of(layout(mode=1, size=4096), 1)
        staged = expected('stage', q, PAGE, state)[2]
        qb, db, sb = (Guarded(raw, at_start, True) for raw in (q, staged, state))
        try:
            result = int(commit_fn(qb.pointer, 136, db.pointer, 4096, sb.pointer, 9024))
            assert (result, qb.bytes(), db.bytes(), sb.bytes()) == expected('commit', q, staged, state)
            counted('commit_exact_boundaries_and_restoration')
        finally:
            qb.close(); db.close(); sb.close()
    bad_memory = mmap.mmap(-1, mmap.PAGESIZE)
    bad = C.addressof(C.c_char.from_buffer(bad_memory))
    Guarded.protect(bad, mmap.PAGESIZE, 0)
    try:
        for fn in (stage_fn, commit_fn):
            for slot, length in itertools.product(range(3), (0, 1, 135, 137, 4095, 4097, 9023, 9025)):
                sizes = list(SIZES); sizes[slot] = length
                if sizes == list(SIZES):
                    continue
                assert signed(fn(bad, sizes[0], bad, sizes[1], bad, sizes[2])) == -5
                counted('all_roots_inaccessible_shape_refusal')
            for nr, fd, wanted in ((1, 0, -38), (0, 8, -9), (HIGH, U64, -9)):
                qb = Guarded(request(fd, nr=nr, copied=U64), False, False)
                try:
                    assert signed(fn(qb.pointer, 136, bad, 4096, bad, 9024)) == wanted
                    counted('inaccessible_stage_and_state_early_refusal')
                finally:
                    qb.close()
        for cursor, count, copied, wanted in ((6, 7, 0, 0), (0, 0, 0, 0), (0, 3, 0, -14), (0, 3, 4, -5)):
            q, state = request(address=bad, count=count, copied=copied), state_of(layout(mode=1, cursor=cursor), 1)
            qb, sb = Guarded(q, False, False), Guarded(state, False, False)
            try:
                if admitted(q, state) == 0:
                    assert signed(stage_fn(qb.pointer, 136, bad, 4096, sb.pointer, 9024)) == 0
                    counted('inaccessible_stage_noop')
                assert signed(commit_fn(qb.pointer, 136, bad, 4096, sb.pointer, 9024)) == wanted
                assert qb.bytes() == q and sb.bytes() == state
                counted('inaccessible_stage_readonly_commit_refusal_or_noop')
            finally:
                qb.close(); sb.close()
        # A numerically valid, wholly inaccessible user destination is never
        # dereferenced by either resident entry; the copier is external.
        q, state = request(address=bad, copied=2), state_of(layout())
        staged = compare(stage_fn, 'stage', q, PAGE, state)
        compare(commit_fn, 'commit', q, staged[2], state)
        counted('inaccessible_user_pointer_resident_entries')
        counted('inaccessible_user_pointer_resident_entries')
    finally:
        Guarded.protect(bad, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE)
        bad_memory.close()
    # The stage suffix is actually inaccessible. A whole-stage traversal or
    # even one extra copied byte would terminate this subprocess.
    for kind, amount in itertools.product(('stage', 'commit'), (1, 3, 17)):
        fn = stage_fn if kind == 'stage' else commit_fn
        q = request(count=amount if kind == 'stage' else 4096, copied=amount)
        state = state_of(layout(mode=1, size=4096), 1)
        qb, sb = Guarded(q, False, kind == 'commit'), Guarded(state, False, kind == 'commit')
        mapping = mmap.mmap(-1, 2 * mmap.PAGESIZE)
        base = C.addressof(C.c_char.from_buffer(mapping)); pointer = base + mmap.PAGESIZE - amount
        C.memmove(pointer, PAGE, 4096)
        Guarded.protect(base + mmap.PAGESIZE, mmap.PAGESIZE, 0)
        try:
            result = int(fn(qb.pointer, 136, pointer, 4096, sb.pointer, 9024))
            Guarded.protect(base + mmap.PAGESIZE, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE)
            actual = result, qb.bytes(), C.string_at(pointer, 4096), sb.bytes()
            assert actual == expected(kind, q, PAGE, state)
            counted(kind + '_inaccessible_stage_suffix')
        finally:
            Guarded.protect(base, 2 * mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE)
            mapping.close(); qb.close(); sb.close()
    # Stage does not consume copied-count suffix; commit consumes it only
    # after admission. Demonstrate with the actual last eight bytes protected.
    for kind, nr, wanted in (('stage', HIGH, 3), ('commit', 1, -38)):
        mapping = mmap.mmap(-1, 2 * mmap.PAGESIZE)
        base = C.addressof(C.c_char.from_buffer(mapping)); pointer = base + mmap.PAGESIZE - 128
        q, state = request(nr=nr), state_of(layout(mode=1), 1)
        C.memmove(pointer, q[:128], 128)
        Guarded.protect(base, mmap.PAGESIZE, mmap.PROT_READ)
        Guarded.protect(base + mmap.PAGESIZE, mmap.PAGESIZE, 0)
        db, sb = Guarded(PAGE, False, True), Guarded(state, False, False)
        try:
            fn = stage_fn if kind == 'stage' else commit_fn
            assert signed(fn(pointer, 136, db.pointer, 4096, sb.pointer, 9024)) == wanted
            assert C.string_at(pointer, 128) == q[:128] and sb.bytes() == state
            if kind == 'stage':
                assert db.bytes() == expected('stage', q, PAGE, state)[2]
            else:
                assert db.bytes() == PAGE
            counted(kind + '_inaccessible_actual_copied_suffix')
        finally:
            Guarded.protect(base, 2 * mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE)
            mapping.close(); db.close(); sb.close()
    return dict(calls=sum(counts.values()), groups=counts,
                actual_native_execution=True, native_user_fault_recovery=False)


def linux_comparisons(stage_fn, commit_fn, output):
    """Use actual Linux reads as an independent copy/result/cursor reference.

    Linux transfers from its own matching regular file into a protected user
    destination. Its actual copied count is then supplied to the native commit.
    This does not substitute a Linux syscall for a claimed native user copier.
    """
    libc = C.CDLL(None, use_errno=True)
    syscall = libc.syscall; syscall.restype = C.c_long
    page = mmap.PAGESIZE
    assert page == 4096
    memory = mmap.mmap(-1, 3 * page)
    base = C.addressof(C.c_char.from_buffer(memory))
    payload = bytes((17 * i + 3) & 255 for i in range(4096))
    counts = dict(calls=0, positive_partials=0, initial_faults=0, eof_or_zero=0,
                  readonly_destination_cases=0, inaccessible_destination_cases=0,
                  shared_alias_cursor_checks=0)
    with tempfile.TemporaryDirectory(prefix='heptakernel-read-stage-') as directory, \
            gzip.open(output / 'linux-observations.jsonl.gz', 'wt', compresslevel=6) as trace:
        path = Path(directory) / 'payload'
        try:
            for size in (0, 6, 4096):
                path.write_bytes(payload[:size])
                for mode, append in itertools.product((1, 2, 3), (0, 1024)):
                    flags = {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[mode]
                    fd = os.open(path, flags | (os.O_APPEND if append else 0))
                    alias = os.dup(fd)
                    try:
                        for cursor, count, prefix, access in itertools.product(
                                (0, 5, 4095, 4096), (0, 1, 7, 4096), (0, 1, 17, 4096),
                                (0, mmap.PROT_READ)):
                            Guarded.protect(base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE)
                            C.memset(base, 0xa5, 3 * page)
                            pointer = base + page - prefix
                            assert pointer + count <= USER_MAX
                            Guarded.protect(base + page, page, access)
                            os.lseek(fd, cursor, os.SEEK_SET)
                            high = HIGH if counts['calls'] % 2 else 0
                            logical = 3 if counts['calls'] % 3 else 0
                            actual_fd = alias if logical else fd
                            q = request(high | logical, pointer, count, high)
                            state = state_of(layout(mode, append, cursor, size), 1 if mode == 1 else 0)
                            staged = compare(stage_fn, 'stage', q, PAGE, state)
                            C.set_errno(0)
                            value = syscall(C.c_long(0), C.c_ulonglong(high | actual_fd),
                                            C.c_void_p(pointer), C.c_ulonglong(count))
                            actual = -C.get_errno() if value == -1 else int(value)
                            copied = max(actual, 0)
                            cq = with_word(q, 128, copied)
                            committed = compare(commit_fn, 'commit', cq, staged[2], state)
                            assert signed(committed[0]) == actual, (mode, size, cursor, count, prefix, access,
                                                                    signed(staged[0]), signed(committed[0]), actual)
                            expected_cursor = cursor + copied
                            assert os.lseek(fd, 0, os.SEEK_CUR) == expected_cursor
                            assert os.lseek(alias, 0, os.SEEK_CUR) == expected_cursor
                            Guarded.protect(base + page, page, mmap.PROT_READ | mmap.PROT_WRITE)
                            observed_memory = memory[:]
                            wanted_memory = bytearray(b'\xa5' * (3 * page))
                            wanted_memory[pointer - base:pointer - base + copied] = payload[cursor:cursor + copied]
                            assert observed_memory == bytes(wanted_memory)
                            assert staged[2][:copied] == payload[cursor:cursor + copied]
                            assert committed[2] == staged[2]
                            if actual > 0:
                                _, _, _, native_cursor = locations(cq, committed[3])
                                assert native_cursor == expected_cursor
                            counts['calls'] += 1
                            counts['positive_partials'] += 0 < copied < max(signed(staged[0]), 0)
                            counts['initial_faults'] += actual == -14
                            counts['eof_or_zero'] += actual == 0
                            counts['readonly_destination_cases' if access else 'inaccessible_destination_cases'] += 1
                            counts['shared_alias_cursor_checks'] += 2
                            trace.write(json.dumps(dict(request=cq.hex(), state_before=state.hex(),
                                                        stage_before=PAGE.hex(), staged=observation(staged),
                                                        committed=observation(committed), linux_result=actual,
                                                        linux_fd=actual_fd, size=size, mode=mode, append=append,
                                                        cursor_before=cursor, cursor_after=expected_cursor,
                                                        accessible_prefix=prefix, fault_page_protection=access,
                                                        linux_destination_before=(b'\xa5' * (3 * page)).hex(),
                                                        linux_destination_after=observed_memory.hex(),
                                                        linux_destination_base=base, host_copy_only=True),
                                                       sort_keys=True) + '\n')
                    finally:
                        os.close(alias); os.close(fd)
                assert path.read_bytes() == payload[:size]
        finally:
            Guarded.protect(base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE)
            memory.close()
    assert counts['positive_partials'] and counts['initial_faults']
    return dict(**counts, all_results_destination_bytes_and_cursors_equal=True,
                all_inode_bytes_unchanged=True, host_kernel=os.uname().release,
                native_stage_and_commit=True, linux_supplies_actual_copy_reference=True,
                native_user_fault_recovery=False, native_guest_executions=0,
                full_linux_acceptance='HOLD')


def controls(make_bundle, output):
    stage_source, commit_source = build.STAGE.read_bytes(), build.COMMIT.read_bytes()
    original_owner = build.source.retained.SOURCE.read_bytes()
    good = state_of(layout(mode=3, size=19))
    q = request(HIGH, USER_MAX - 4096, 7, HIGH, 2)
    staged = expected('stage', q, PAGE, good)[2]
    entries = []

    def replace(raw, old, new):
        old, new = old.encode(), new.encode()
        assert raw.count(old) == 1, old
        return raw.replace(old, new)

    def add(name, kind, keyword, original, edits, cq=q, arena=staged, state=good):
        changed = original
        for old, new in edits:
            changed = replace(changed, old, new)
        entries.append((name, kind, keyword, changed, cq, arena, state))

    add('stage-reverses-copy', 'stage', 'stage_source', stage_source,
        [('locate_writing:bool = const() {"value":false}', 'locate_writing:bool = const() {"value":true}')], arena=PAGE)
    add('stage-wrong-prefix-offset', 'stage', 'stage_source', stage_source,
        [('locate_offset:u64 = const() {"value":0}', 'locate_offset:u64 = const() {"value":1}')], arena=PAGE)
    # A normally returning stage that incorrectly publishes the cursor.
    mutated = replace(stage_source, '  ret(locate_n)',
                      '  control_one:u64 = const() {"value":1}\n'
                      '  control_next:u64 = int.add.wrap(locate_cursor,control_one)\n'
                      '  control_at:u64 = int.add.wrap(locate_ob,locate_sixteen)\n'
                      '  control_store:u32 = call(locate_s,control_at,control_next) {"function":"lc_put"}\n'
                      '  ret(locate_n)')
    owner_functions = bodies(original_owner.decode())
    mutated += (owner_functions['lc_put'] + owner_functions['lc_write_u64']).encode()
    entries.append(('stage-advances-cursor', 'stage', 'stage_source', mutated, q, PAGE, good))
    add('commit-admitted-instead-of-copied', 'commit', 'commit_source', commit_source,
        [('call(normalize_q,normalize_a40,normalize_copied)', 'call(normalize_q,normalize_a40,normalize_admitted)')])
    add('commit-zero-progress-publishes', 'commit', 'commit_source', commit_source,
        [('progress_some:bool = compare.ne(progress_copied,progress_zero)', 'progress_some:bool = const() {"value":true}'),
         ('call(normalize_q,normalize_a40,normalize_copied)', 'call(normalize_q,normalize_a40,normalize_admitted)')],
        cq=with_word(q, 128, 0))
    add('commit-overcopy-accepted', 'commit', 'commit_source', commit_source,
        [('copied_good:bool = compare.le(copied_n,copied_admitted)', 'copied_good:bool = const() {"value":true}')],
        cq=with_word(q, 128, 8))
    for field, at in (('nr', 'zero'), ('address', 'a32'), ('count', 'a40')):
        add('commit-loses-original-' + field, 'commit', 'commit_source', commit_source,
            [(f'call(restore_q,restore_{at},restore_{field})', f'call(restore_q,restore_{at},restore_zero)')])
    add('commit-retains-general-address-in-owner', 'commit', 'commit_source', commit_source,
        [('call(normalize_q,normalize_a32,normalize_base)', 'call(normalize_q,normalize_a32,normalize_address)')])
    add('commit-zero-extends-fault', 'commit', 'commit_source', commit_source,
        [('fault_result:u64 = const() {"value":18446744073709551602}', 'fault_result:u64 = const() {"value":4294967282}')],
        cq=with_word(q, 128, 0))
    add('owner-mutates-inode-during-read', 'commit', 'owner_source', original_owner,
        [('start_writing:bool = compare.eq(start_nr,start_one)', 'start_writing:bool = const() {"value":true}')])
    add('owner-copies-one-byte-too-many', 'commit', 'owner_source', original_owner,
        [('loop_more:bool = compare.lt(loop_i,loop_n)', 'loop_more:bool = compare.le(loop_i,loop_n)')], arena=PAGE)
    preflight = build.source.preflight.SOURCE.read_bytes()
    add('preflight-skips-numeric-bound', 'stage', 'preflight_source', preflight,
        [('numeric_good:bool = call(numeric_address,numeric_count) {"function":"eio_user_range"}',
          'numeric_good:bool = const() {"value":true}')], cq=with_word(q, 32, USER_MAX + 1), arena=PAGE)
    rows = []
    for name, kind, keyword, changed, cq, arena, state in entries:
        report = make_bundle(output / name, **{keyword: changed})
        export = build.STAGE_ENTRY if kind == 'stage' else build.COMMIT_ENTRY
        library, fn, loaded = load_checked(report['linked']['path'], export)
        wanted = expected(kind, cq, arena, state)
        actual = invoke(fn, cq, arena, state)
        assert actual != wanted, name
        assert loaded['full_loaded_text_unchanged']
        row = dict(name=name, kind=kind, compiled_linked_and_returned_normally=True,
                   input_request=cq.hex(), input_stage=arena.hex(), input_state=state.hex(),
                   expected=observation(wanted), observed=observation(actual),
                   build_directory=str(output / name), shared_sha256=loaded['shared_sha256'])
        (output / name / 'detected.json').write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')
        rows.append(dict(name=name, expected=signed(wanted[0]), actual=signed(actual[0]),
                         request_changed=actual[1] != wanted[1], stage_changed=actual[2] != wanted[2],
                         state_changed=actual[3] != wanted[3], normally_returned=True))
        # Recheck text after the native control call, not just before it.
        load_checked(report['linked']['path'], export)
    return dict(compiled_returning_controls=len(rows), all_detected=True, observations=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'views-compiler-dir', 'core-compiler', 'output', 'guard-worker'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(args.guard_worker), sort_keys=True)); return
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-read-stage.v1', status='FAIL',
                  full_linux_acceptance='HOLD', native_user_fault_recovery=False,
                  native_guest_executions=0)
    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def make_bundle(path, **overrides):
        return build.build_bundle(args.compiler_dir / 'compiler-rebuilt-2',
                                  args.views_compiler_dir / 'compiler-rebuilt-2',
                                  args.core_compiler, path, **overrides)
    try:
        save()
        native = make_bundle(output / 'native')
        report['native'] = native
        loaded = [load_checked(native['linked']['path'], entry)
                  for entry in (build.STAGE_ENTRY, build.COMMIT_ENTRY)]
        stage_fn, commit_fn = (item[1] for item in loaded)
        report['campaign'] = campaign(stage_fn, commit_fn, output)
        save()
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', native['linked']['path']],
                                capture_output=True, text=True, timeout=30)
        (output / 'guards.stdout').write_text(worker.stdout)
        (output / 'guards.stderr').write_text(worker.stderr)
        (output / 'guards.process.json').write_text(json.dumps(dict(args=worker.args,
                                                                  returncode=worker.returncode), indent=2) + '\n')
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        report['linux'] = linux_comparisons(stage_fn, commit_fn, output)
        save()
        report['controls'] = controls(make_bundle, output)
        report['loaded'] = [load_checked(native['linked']['path'], entry)[2]
                            for entry in (build.STAGE_ENTRY, build.COMMIT_ENTRY)]
        assert all(sha((ROOT / name).read_bytes()) == digest for name, digest in native['source_inputs'].items())
        report.update(status='PASS', all_frozen_inputs_reread=True, full_loaded_text_unchanged=True)
        print(json.dumps({name: report[name] for name in ('status', 'campaign', 'guards', 'linux', 'controls')},
                         sort_keys=True))
    except BaseException as exc:
        report['exception'] = repr(exc)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
