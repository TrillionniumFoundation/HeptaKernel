#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native close_range: complete graph oracle, Linux calls and protected buffers."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import platform
import random
import resource
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import Model, get, put, signed, words
from test_x86_vfs_lifecycle_syscalls import model
from test_x86_vfs_scalar_syscalls import FILL, HIGH, U64, invoke, load, normalized, saved, sha
from test_pmm_multi_arena import compile_hia, text_bytes
from vfs_close_range_support import SOURCE, OWNER, binding, model_range

U32 = (1 << 32) - 1


def decode(data):
    """Independent canonical graph parser; no native helper or planner is used."""
    if len(data) != 8992:
        return None
    fds = [get(data, 32 * fd, 4) for fd in range(8)]
    sides = [get(data, 256 + 16 * fd, 2) for fd in range(8)]
    ofds = [get(data, 384 + 48 * obj, 6) for obj in range(8)]
    for (generation, obj, mode, reserved), (tag, flags) in zip(fds, sides):
        if not (obj <= 8 and mode <= 3 and reserved == 0 and tag == generation
                and flags in (0, 1) and bool(obj) == bool(mode)):
            return None
        if not obj:
            if flags:
                return None
            continue
        _, inode, _, access, _, refs = ofds[obj - 1]
        if not (inode and access == mode and refs):
            return None
    for obj, (generation, inode, cursor, access, flags, refs) in enumerate(ofds, 1):
        if refs != sum(row[1] == obj for row in fds):
            return None
        if inode == 0:
            if (cursor, access, flags, refs) != (0, 0, 0, 0):
                return None
        elif not (generation > 0 and inode <= 2 and cursor <= (1 << 63) - 1
                  and access in (1, 2, 3) and flags in (0, 1024) and refs > 0):
            return None
    if get(data, 776) > 4096 or get(data, 4888) > 4096:
        return None
    return fds, sides, ofds


def oracle(q, reply, state):
    if (len(q), len(reply), len(state)) != (128, 96, 8992) or get(q) != 436:
        return 1, reply, state
    first, last, flags = (get(q, at) & U32 for at in (24, 32, 40))
    if flags & ~6 or first > last:
        return 0, normalized(-errno.EINVAL), state
    if flags & 2:
        return 0, normalized(-errno.EOPNOTSUPP), state
    graph = decode(state)
    if graph is None:
        return 0, normalized(-errno.EIO), state
    fds, sides, ofds = graph
    selected = [fd for fd, row in enumerate(fds)
                if first <= fd <= last and row[1]]
    if flags == 4:
        after = bytearray(state)
        for fd in selected:
            put(after, 264 + 16 * fd, 1)
        return 0, normalized(0), bytes(after)
    counts = [sum(fds[fd][1] == obj for fd in selected) for obj in range(1, 9)]
    if any(fds[fd][0] == U64 for fd in selected) or any(
            generation > U64 - count for (generation, *_), count in zip(ofds, counts)):
        return 0, normalized(-errno.EOVERFLOW), state
    # Model the simultaneous result, independent from native's incremental close.
    after = bytearray(state)
    for fd in selected:
        put(after, fd * 32, fds[fd][0] + 1, 0, 0, 0)
        put(after, 256 + fd * 16, fds[fd][0] + 1, 0)
    for obj, (row, count) in enumerate(zip(ofds, counts)):
        if not count:
            continue
        generation, inode, cursor, access, status_flags, refs = row
        after_refs = refs - count
        fields = (inode, cursor, access, status_flags, after_refs) if after_refs else (0,) * 5
        put(after, 384 + 48 * obj, generation + count, *fields)
    return 0, normalized(0), bytes(after)


def campaign(fn):
    counts = {}
    def check(q, state, group, reply=FILL):
        expected = oracle(q, reply, state)
        actual = invoke(fn, q, reply, state)
        assert actual == expected, (group, signed(get(actual[1])) if len(actual[1]) >= 8 else None,
                                    signed(get(expected[1])) if len(expected[1]) >= 8 else None)
        counts[group] = counts.get(group, 0) + 1
        return actual[2]
    ranges = [(0, 0), (0, 7), (1, 6), (3, 2), (7, U32), (8, U32), (U32, U32)]
    for shared in (False, True):
        for mask in range(256):
            initial = model(mask, shared)
            state = initial.encode()
            for first, last in ranges:
                for flags in (0, 4):
                    high = HIGH if mask & 1 else 0
                    q = saved(436, first | high, last | high, flags | high)
                    answer, after = model_range(initial, first | high, last | high, flags | high)
                    assert oracle(q, FILL, state) == (0, normalized(answer), after.encode())
                    assert initial.encode() == state
                    check(q, state, 'all-occupancies-ranges-flags')
    # Cross every inclusive boundary and high unsigned ranges on all-live tables.
    for shared in (False, True):
        for first in (0, 1, 3, 7, 8, 9, 1 << 31, U32):
            for last in (0, 1, 3, 7, 8, 9, 1 << 31, U32):
                for flags in (0, 4, 2, 6, 1, 3, 5, 7, 8, U32):
                    check(saved(436, HIGH | first, HIGH | last, HIGH | flags), model(255, shared).encode(),
                          'argument-boundaries')
    # Every shared-OFD cumulative headroom boundary, including late refusal.
    for mask in (1, 3, 0x81, 0x55, 255):
        for room in range(9):
            state = model(mask, True)
            state.ofds[0][0] = U64 - room
            for first, last in ((0, 7), (1, 6), (7, U32), (8, U32)):
                for flags in (0, 4):
                    check(saved(436, first, last, flags), state.encode(), 'shared-ofd-headroom')
    for fd in range(8):
        state = model(255, False)
        state.fds[fd][0] = U64
        for first, last in ((0, 7), (0, fd), (fd + 1, U32)):
            for flags in (0, 4):
                check(saved(436, first, last, flags), state.encode(), 'fd-headroom')
    rng = random.Random(0x4368992)
    for _ in range(100):
        state = model(rng.randrange(256), bool(rng.randrange(2))).encode()
        for _ in range(20):
            q = saved(436, rng.randrange(10), rng.choice((rng.randrange(10), U32)), rng.choice((0, 4)))
            state = check(q, state, 'persistent-mixed-close-and-cloexec')
    state = model(255, True).encode()
    for at in range(0, 768, 8):
        changed = bytearray(state)
        changed[at] ^= 0x80
        for flags in (0, 4):
            check(saved(436, 1, 6, flags), bytes(changed), 'corrupt-graph')
    for at in (776, 4888):
        changed = bytearray(state)
        put(changed, at, 4097)
        check(saved(436, 0, U32), bytes(changed), 'corrupt-inode')
    changed = bytearray(state)
    put(changed, 24, 1)
    for first, last, flags in ((7, 1, 0), (7, 1, 2), (0, 7, 1), (0, 7, 2), (0, 7, 6)):
        check(saved(436, first, last, flags), bytes(changed), 'argument-before-graph')
    for nr in (0, 3, 32, 72, 435, 437, HIGH | 436, U64):
        check(saved(nr), state, 'unsupported-number')
    for which, lengths in ((0, (0, 1, 127, 129)), (1, (0, 1, 95, 97)), (2, (0, 1, 8991, 8993))):
        for n in lengths:
            args = [saved(436), FILL, state]
            args[which] = (args[which] + bytes(n))[:n]
            check(args[0], args[2], 'shape', args[1])
    return dict(calls=sum(counts.values()), groups=counts)


def linux_cases():
    for shared in (False, True):
        for mask in (0, 1, 3, 0x55, 0x81, 255):
            for first, last in ((0, 0), (0, 7), (1, 6), (3, 2), (7, U32), (8, U32), (U32, U32)):
                for flags in (0, 4, 1, 8):
                    yield shared, mask, first, last, flags


def linux_worker():
    assert platform.machine() == 'x86_64'
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    observations = []
    with tempfile.TemporaryDirectory(prefix='heptakernel-close-range-linux-') as temp:
        names = [Path(temp) / 'a', Path(temp) / 'b']
        for path, data in zip(names, (b'abcdef', b'UVWXYZ')):
            path.write_bytes(data)
        for index, (shared, mask, first, last, flags) in enumerate(linux_cases()):
            state = model(mask, shared)
            handles = []
            try:
                for obj, (_, inode, cursor, access, append, refs) in enumerate(state.ofds):
                    if not refs:
                        continue
                    fd = os.open(names[inode], {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[access] | append)
                    assert fd < 64
                    handles.append(fd)
                    os.lseek(fd, cursor, os.SEEK_SET)
                    for logical, (_, actual, clo) in enumerate(state.fds):
                        if actual == obj:
                            os.dup2(fd, 64 + logical, inheritable=not clo)
                mapped_first = first + 64 if first <= 10 else first
                mapped_last = last + 64 if last <= 10 else last
                high = HIGH if index & 1 else 0
                C.set_errno(0)
                result = libc.syscall(C.c_long(436), C.c_ulong(high | mapped_first),
                                      C.c_ulong(high | mapped_last), C.c_ulong(high | flags))
                answer = -C.get_errno() if result == -1 else result
                observed = []
                for logical in range(8):
                    try:
                        clo = fcntl.fcntl(64 + logical, fcntl.F_GETFD)
                        cursor = os.lseek(64 + logical, 0, os.SEEK_CUR)
                        observed.append([logical, clo, cursor])
                    except OSError as exc:
                        assert exc.errno == errno.EBADF
                observations.append(dict(case=[shared, mask, first, last, flags], answer=answer, live=observed,
                                         inode_bytes=[path.read_bytes().hex() for path in names]))
            finally:
                for fd in list(range(64, 72)) + handles:
                    try: os.close(fd)
                    except OSError as exc: assert exc.errno == errno.EBADF
    return dict(kernel=platform.uname()._asdict(), pinned_baseline='7.3.4',
                pinned_baseline_execution=platform.release().split('-')[0] == '7.3.4',
                calls=len(observations), observations=observations)


def compare_linux(fn, observations):
    for record in observations:
        shared, mask, first, last, flags = record['case']
        initial = model(mask, shared)
        q = saved(436, first, last, flags)
        actual = invoke(fn, q, FILL, initial.encode())
        assert actual == oracle(q, FILL, initial.encode())
        graph = decode(actual[2]); assert graph is not None
        fds, sides, ofds = graph
        live = [[fd, sides[fd][1], ofds[row[1] - 1][2]]
                for fd, row in enumerate(fds) if row[1]]
        assert (signed(get(actual[1])), live) == (record['answer'], record['live']), record
        assert record['inode_bytes'] == ['616263646566', '55565758595a']
    return dict(calls=len(observations), matched=True,
                compared=['syscall result', 'live descriptors', 'per-descriptor CLOEXEC', 'shared cursor', 'inode payload'])


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE
    class Buffer:
        def __init__(self, data, readonly, start):
            self.size = len(data)
            pages = max(1, (len(data) + page - 1) // page)
            self.extent = (pages + 2) * page
            self.map = mmap.mmap(-1, self.extent)
            self.base = C.addressof(C.c_char.from_buffer(self.map))
            self.ptr = self.base + page if start else self.base + (pages + 1) * page - len(data)
            C.memmove(self.ptr, data, len(data))
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            if readonly:
                assert libc.mprotect(self.base + page, pages * page, 1) == 0
        def data(self): return C.string_at(self.ptr, self.size)
        def close(self):
            assert libc.mprotect(self.base, self.extent, 3) == 0
            self.map.close()
    calls = 0
    state = model(255, True).encode()
    for start in (False, True):
        for first, last, flags in ((0, 7, 0), (0, 7, 4), (7, 0, 0), (0, 7, 1), (0, 7, 2), (8, U32, 0)):
            q = saved(436, first, last, flags)
            # No-op / error calls receive a read-only valid state.
            readonly = first > 7 or first > last or flags not in (0, 4)
            buffers = [Buffer(q, True, start), Buffer(FILL, False, start), Buffer(state, readonly, start)]
            try:
                if start and not readonly:
                    assert libc.mprotect(buffers[2].ptr + page, 2 * page, 1) == 0
                args = [v for b in buffers for v in (b.ptr, b.size)]
                rc = fn(*args)
                assert (rc, buffers[1].data(), buffers[2].data()) == oracle(q, FILL, state)
                assert buffers[0].data() == q
                calls += 1
            finally:
                for b in buffers: b.close()
    # A rejected shape/number must not dereference any irrelevant buffer.
    assert fn(1, 127, 1, 96, 1, 8992) == 1; calls += 1
    q = C.create_string_buffer(saved(3))
    assert fn(C.addressof(q), 128, 1, 96, 1, 8992) == 1; calls += 1
    for first, last, flags, result in ((7, 1, 0, -22), (0, 7, 1, -22), (0, 7, 2, -95)):
        q = C.create_string_buffer(saved(436, first, last, flags))
        r = C.create_string_buffer(FILL)
        assert fn(C.addressof(q), 128, C.addressof(r), 96, 1, 8992) == 0
        assert r.raw[:96] == normalized(result)
        calls += 1
    return dict(calls=calls, exact_start_end_guards=True, inaccessible_irrelevant_state=True,
                readonly_request=True, readonly_noop_state=True, readonly_inode_tail=True)


def mutations():
    shared = model(255, True).encode()
    exhausted = model(255, True); exhausted.ofds[0][0] = U64 - 7
    corrupt = bytearray(shared); put(corrupt, 24, 1)
    return {
        'last-is-exclusive': (b'start_upper:bool = compare.le(start_i,start_last)', b'start_upper:bool = compare.lt(start_i,start_last)', saved(436, 0, 0), shared),
        'ignore-low-bound': (b'start_lower:bool = compare.ge(start_i,start_first)', b'start_lower:bool = const() {"value":true}', saved(436, 3, 6), shared),
        'wide-arguments': (b'arguments_mask:u64 = const() {"value":4294967295}', b'arguments_mask:u64 = const() {"value":18446744073709551615}', saved(436, HIGH, HIGH | 7, HIGH), shared),
        'first-from-rsi': (b'arguments_first_at:u64 = const() {"value":24}', b'arguments_first_at:u64 = const() {"value":32}', saved(436, 1, 6), shared),
        'skip-state-validation': (b'validate_good:bool = call(validate_s) {"function":"cr_state_valid"}', b'validate_good:bool = const() {"value":true}', saved(436, 0, 7), bytes(corrupt)),
        'skip-total-ofd-headroom': (b'ofd_fits:bool = compare.le(ofd_count,ofd_room)', b'ofd_fits:bool = const() {"value":true}', saved(436, 0, 7), exhausted.encode()),
        'close-keeps-fd-object': (b'call(close_s,close_objat,close_zero) {"function":"cr_put"}', b'call(close_s,close_objat,close_obj) {"function":"cr_put"}', saved(436, 0, 7), shared),
        'close-keeps-sidecar-tag': (b'call(close_s,close_side,close_nextgen) {"function":"cr_put"}', b'call(close_s,close_side,close_gen) {"function":"cr_put"}', saved(436, 0, 7), shared),
        'close-adds-reference': (b'start_newrefs:u64 = int.sub.wrap(start_refs,start_one)', b'start_newrefs:u64 = int.add.wrap(start_refs,start_one)', saved(436, 0, 7), shared),
        'mark-clears-cloexec': (b'mark_one:u64 = const() {"value":1}', b'mark_one:u64 = const() {"value":0}', saved(436, 0, 7, 4), shared),
        'final-close-keeps-inode': (b'start_newinode:u64 = select(start_final,start_zero,start_inode)', b'start_newinode:u64 = select(start_final,start_inode,start_inode)', saved(436, 0, 7), shared),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--compiler', type=Path)
    ap.add_argument('--output', type=Path)
    ap.add_argument('--guard-worker', type=Path)
    ap.add_argument('--linux-worker', action='store_true')
    args = ap.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)))); return
    if args.linux_worker:
        print(json.dumps(linux_worker())); return
    if not args.compiler or not args.output:
        ap.error('--compiler and --output required')
    compiler = args.compiler.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    paths = {SOURCE, OWNER, Path(__file__).resolve(), ROOT / 'tests/vfs_close_range_support.py',
             ROOT / 'compatibility/hia-toolchain-lock.json', compiler}
    paths |= {Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if
              getattr(m, '__file__', None) and Path(m.__file__).resolve().is_relative_to(ROOT)}
    frozen = {str(p): sha(p.read_bytes()) for p in sorted(paths)}
    report = dict(schema='heptakernel.vfs-close-range-syscalls-native.v1', status='FAIL',
                  inputs=frozen, source_binding=binding(), supported_flags=[0, 4],
                  unsupported_valid_flags=[2, 6], full_linux_acceptance='HOLD', mutants={})
    try:
        assert sha(compiler.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        def build(source, label):
            obj, lib = output / (label + '.o'), output / (label + '.so')
            native = compile_hia(compiler, source)
            assert native == compile_hia(compiler, source)
            obj.write_bytes(native)
            subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(lib), str(obj)], check=True)
            assert not subprocess.check_output(['nm', '-u', obj]).strip()
            code = text_bytes(obj)
            assert code == text_bytes(lib) and obj.read_bytes() == native
            loaded = load(lib)
            assert C.string_at(C.cast(loaded, C.c_void_p).value, len(code)) == code
            return loaded, dict(source_sha256=sha(source), object_sha256=sha(native),
                                   shared_sha256=sha(lib.read_bytes()), text_sha256=sha(text_bytes(obj)),
                                   text_bytes=len(text_bytes(obj)), empty_PATH_identical_compiles=2,
                                   shared_text_identical=True, loaded_text_identical=True)
        source = SOURCE.read_bytes()
        fn, report['native'] = build(source, 'close-range')
        report['campaign'] = campaign(fn)
        for mode in ('guards', 'linux'):
            command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve())]
            command += ['--guard-worker', str(output / 'close-range.so')] if mode == 'guards' else ['--linux-worker']
            result = subprocess.run(command, capture_output=True, text=True, timeout=90)
            assert result.returncode == 0, (mode, result.returncode, result.stderr)
            report[mode] = json.loads(result.stdout)
        report['linux_comparison'] = compare_linux(fn, report['linux']['observations'])
        for name, (old, new, q, state) in mutations().items():
            assert source.count(old) == 1, name
            changed = source.replace(old, new)
            (output / (name + '.hepta')).write_bytes(changed)
            bad, meta = build(changed, name)
            actual, expected = invoke(bad, q, FILL, state), oracle(q, FILL, state)
            assert actual != expected and meta['text_sha256'] != report['native']['text_sha256'], name
            report['mutants'][name] = dict(status='DETECTED', native=meta,
                 expected_answer=signed(get(expected[1])), actual_answer=signed(get(actual[1])),
                 expected_state_sha256=sha(expected[2]), actual_state_sha256=sha(actual[2]))
        assert frozen == {str(p): sha(p.read_bytes()) for p in sorted(paths)}
        report['status'] = 'PASS'
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], calls=report['campaign']['calls'],
          guards=report['guards']['calls'], linux=report['linux_comparison']['calls'],
          mutants=len(report['mutants']), report=str(output / 'report.json'))))


if __name__ == '__main__':
    main()
