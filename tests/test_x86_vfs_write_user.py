#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute direct native writes without whole-page staging or source copyout."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import itertools
import json
import mmap
import os
from pathlib import Path
import random
import resource
import signal
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_hia_vfs_write_user as build
from test_guest_open_native import get, words
from test_x86_vfs_io_syscalls import BASE, HIGH, PAGE, layout, saved, invoke as old_invoke
from test_x86_vfs_exec_io_syscalls import POSITION_MAX, USER_MAX, state_of, with_word
from test_x86_vfs_truncate_syscalls import graph_valid, pin_valid, active_writer
from vfs_linked_io_support import core_provider
from vfs_unified_dispatch_support import Root, canonical, invoke, load_checked, signed
from hia_link_scalar_support import elf

U64 = (1 << 64) - 1
SIZES = (224, 4096, 9024)
TAIL = bytes((i * 13 + 179) & 255 for i in range(96))
sha = build.sha


def request(fd=0, address=BASE + 17, count=3, nr=1):
    return saved(nr, fd, address, count) + TAIL


def expected(q, user, state):
    """Independent byte-graph and unbounded-integer state transition oracle."""
    if tuple(map(len, (q, user, state))) != SIZES:
        return (-5) & U64, q, user, state
    q = canonical(q)
    def answer(value, after=state):
        return value & U64, q, user, after
    if get(q) != 1:
        return answer(-38)
    fd, address, count = (get(q, at) for at in (24, 32, 40))
    fd &= 0xffffffff
    if fd >= 8:
        return answer(-9)
    _, obj, mode, reserved = get(state, 32 * fd, 4)
    if reserved or mode > 3 or (mode == 0) != (obj == 0):
        return answer(-5)
    if not mode & 2:
        return answer(-9)
    if address + count > USER_MAX:
        return answer(-14)
    if count > 4096:
        return answer(-22)
    if not graph_valid(state) or not pin_valid(state) or active_writer(state):
        return answer(-5)
    ob = 384 + 48 * (obj - 1)
    generation, inode, cursor, _, append, _ = get(state, ob, 6)
    if cursor + count > POSITION_MAX:
        return answer(-22)
    # The unchanged owner validates the complete requested mapped window
    # before calculating its capacity-limited transfer amount.
    if count and not (BASE <= address and address + count <= BASE + 4096):
        return answer(-14)
    ib = 768 + 4112 * (inode - 1)
    inode_generation, size = get(state, ib, 2)
    position = size if append else cursor
    amount = min(count, max(4096 - position, 0))
    if count and not amount:
        return answer(-28)
    if amount and U64 in (generation, inode_generation):
        return answer(-5)
    if amount == 0:
        return answer(0)
    after = bytearray(state)
    if position > size:
        after[ib + 16 + size:ib + 16 + position] = bytes(position - size)
    offset = address - BASE
    after[ib + 16 + position:ib + 16 + position + amount] = user[offset:offset + amount]
    struct.pack_into("<2Q", after, ib, inode_generation + 1, max(size, position + amount))
    struct.pack_into("<Q", after, ob, generation + 1)
    struct.pack_into("<Q", after, ob + 16, position + amount)
    return answer(amount, bytes(after))


def observations(row):
    value, q, user, state = row
    return dict(result_u64=value, result_signed=signed(value), request_sha256=sha(q),
                user_sha256=sha(user), state_sha256=sha(state), pin_sha256=sha(state[8992:]))


def cases():
    for mode, append, size, cursor, count, offset in itertools.product(
            (1, 2, 3), (0, 1024), (0, 6, 4096), (0, 5, 4095, 4096, POSITION_MAX),
            (0, 1, 7, 4096, 4097, U64), (0, 4095)):
        yield "permission-capacity-append", request(HIGH, BASE + offset, count, HIGH | 1), PAGE, state_of(layout(mode, append, cursor, size))
    for fd, address, count in itertools.product((0, 1, 3, 8, U64, HIGH, HIGH | 7),
            (0, BASE - 1, BASE, BASE + 4095, BASE + 4096, USER_MAX, USER_MAX + 1, U64),
            (0, 1, 4096, 4097, U64)):
        yield "descriptor-numeric-and-mapped-order", request(fd, address, count), PAGE, state_of(layout())
    for fd, ofd, inode, active, count in itertools.product(range(8), (0, 3, 7), (0, 1), (0, 1, 2), (0, 5)):
        model = layout(3, 1024 if ofd == 3 else 0, 2, 6, ofd, inode, fd, (fd + 3) % 8)
        yield "nonidentity-graph-and-pin", request(HIGH | fd, count=count), PAGE, state_of(model, active)
    good = state_of(layout())
    for at, value, address, fd in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             440, 776, 4888, 8992, 9000, 9008, 9016), (0, 9, U64),
            (BASE, BASE - 1, USER_MAX + 1), (0, 8)):
        yield "malformed-graph-and-error-precedence", request(fd, address), PAGE, with_word(good, at, value)
    for at, generation, cursor, count in itertools.product((384, 768), (0, U64 - 1, U64), (0, 4096), (0, 1)):
        yield "generation-and-zero-publication", request(count=count), PAGE, with_word(state_of(layout(cursor=cursor)), at, generation)
    for nr, high in itertools.product((0, 1, 2, 17, 0x40000001, 0x7fffffff, 0x80000001, 0xffffffff),
                                      (0, HIGH, 1 << 63, 0xffffffff00000000)):
        yield "signed-low32-number", request(nr=high | nr), PAGE, good
    for which, lengths in ((0, (0, 128, 223, 225)), (1, (0, 4095, 4097)), (2, (0, 8992, 9023, 9025))):
        for size in lengths:
            raw = [request(), PAGE, good]
            raw[which] = raw[which][:size].ljust(size, b"X")
            yield "exact-root-shapes", *raw


def campaign(fn, prior, output):
    groups, calls, owner_calls = {}, 0, 0
    with gzip.open(output / "complete-directed.jsonl.gz", "wt", encoding="utf-8") as stream:
        for group, q, user, state in cases():
            wanted = expected(q, user, state)
            actual = invoke(fn, q, user, state)
            assert actual == wanted, (group, observations(actual), observations(wanted), q.hex())
            compared = False
            if tuple(map(len, (q, user, state))) == SIZES and get(canonical(q)) == 1:
                result, after_user, after_state = old_invoke(prior, canonical(q)[:128], user, state)
                assert actual == (result & U64, canonical(q), after_user, after_state)
                owner_calls += 1; compared = True
            stream.write(json.dumps(dict(group=group, request=q.hex(), user=user.hex(), state=state.hex(),
                                         actual=observations(actual), expected=observations(wanted),
                                         original_owner_compared=compared), sort_keys=True) + "\n")
            calls += 1; groups[group] = groups.get(group, 0) + 1
    return dict(calls=calls, groups=groups, retained_owner_comparisons=owner_calls,
                complete_three_roots_and_six_canaries_checked=True, user_bytes_never_changed=True,
                complete_execution_pin_preserved=True)


def persistent(fn, output):
    model = layout()
    assert model.operate(0, 1, 3, 1024)[0] == 1
    assert model.operate(0, 2, 3, 0)[0] == 2
    state = state_of(model)
    roots = [Root(bytes(224), 19), Root(PAGE, 101), Root(state, 211)]
    addresses = tuple(root.pointer for root in roots)
    rng = random.Random(202612080901)
    rows = []
    for index in range(160):
        fd = rng.choice((0, 1, 2, 3, 7, 8))
        count = rng.choice((0, 1, 3, 17, 127, 1024, 4097))
        offset = rng.choice((0, 17, 4095))
        q = request(HIGH | fd, BASE + offset, count, HIGH | 1)
        user = bytes(rng.getrandbits(8) for _ in range(4096))
        wanted = expected(q, user, state)
        roots[0].write(q); roots[1].write(user)
        value = int(fn(*(part for root in roots for part in (root.pointer, root.length))))
        actual = value, *(root.read() for root in roots)
        assert tuple(root.pointer for root in roots) == addresses
        assert actual == wanted, ("persistent", index, observations(actual), observations(wanted))
        rows.append(dict(index=index, request=q.hex(), user=user.hex(), state_before=state.hex(),
                         actual=observations(actual), expected=observations(wanted)))
        state = actual[3]
    with gzip.open(output / "persistent.jsonl.gz", "wt", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    return dict(calls=len(rows), seed=202612080901, persistent_native_addresses=True,
                alias_and_independent_description_graph=True, final_state_sha256=sha(state))


class Guarded:
    def __init__(self, data, *, start=False, readonly=False):
        self.length = len(data)
        page = mmap.PAGESIZE
        self.pages = max(1, (self.length + page - 1) // page)
        self.total = (self.pages + 2) * page
        self.mapping = mmap.mmap(-1, self.total)
        self.base = C.addressof(C.c_char.from_buffer(self.mapping))
        self.pointer = self.base + page if start else self.base + (self.pages + 1) * page - self.length
        C.memset(self.base, 0xc7, self.total)
        C.memmove(self.pointer, bytes(data), self.length)
        self.first = self.base + page
        self.original = C.string_at(self.first, self.pages * page)
        protect(self.base, page, 0); protect(self.base + (self.pages + 1) * page, page, 0)
        if readonly:
            protect(self.first, self.pages * page, mmap.PROT_READ)
    def read(self):
        raw = C.string_at(self.first, self.pages * mmap.PAGESIZE)
        before = self.pointer - self.first
        assert raw[:before] == self.original[:before]
        assert raw[before + self.length:] == self.original[before + self.length:]
        return raw[before:before + self.length]
    def close(self):
        protect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.close()


def protect(address, length, permissions):
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    assert libc.mprotect(address, length, permissions) == 0, C.get_errno()


def guarded_call(fn, q, user_pointer, state, *, expected_user=PAGE, start=False, readonly_state=False):
    wanted = expected(q, expected_user, state)
    qb, sb = Guarded(q, start=start), Guarded(state, start=start, readonly=readonly_state)
    try:
        result = int(fn(qb.pointer, 224, user_pointer, 4096, sb.pointer, 9024))
        actual = result, qb.read(), expected_user, sb.read()
        assert actual == wanted, (observations(actual), observations(wanted))
        return observations(actual)
    finally:
        qb.close(); sb.close()


def guards(library, eager_only=False):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    _, fn, _ = load_checked(library, build.EXPORT)
    page = mmap.PAGESIZE
    assert page == 4096
    dead = mmap.mmap(-1, page)
    bad = C.addressof(C.c_char.from_buffer(dead))
    protect(bad, page, 0)
    if eager_only:
        print("ENTER-EAGER-USER-READ", flush=True)
        guarded_call(fn, request(fd=8), bad, state_of(layout()), readonly_state=True)
        raise AssertionError("eager user-read control unexpectedly returned")
    rows = []
    try:
        for lengths in ((0, 4096, 9024), (223, 4096, 9024), (225, 4096, 9024),
                        (224, 0, 9024), (224, 4095, 9024), (224, 4097, 9024),
                        (224, 4096, 8992), (224, 4096, 9023), (224, 4096, 9025)):
            assert int(fn(*(part for length in lengths for part in (bad, length)))) == (-5) & U64
            rows.append(dict(kind="inaccessible-malformed-shape", lengths=lengths, result=-5))
        for q, value in ((request(nr=HIGH), -38), (request(fd=8), -9), (request(fd=U64), -9)):
            qb = Guarded(q)
            try:
                assert int(fn(qb.pointer, 224, bad, 4096, bad, 9024)) == value & U64
                assert qb.read() == canonical(q)
                rows.append(dict(kind="inaccessible-state-and-user", result=value))
            finally:
                qb.close()
        good = state_of(layout())
        choices = [
            ("bad-fd", request(fd=8), good),
            ("closed-fd", request(fd=7), good),
            ("read-only-description", request(), state_of(layout(mode=1))),
            ("bad-numeric-address", request(address=U64, count=0), good),
            ("over-profile-count", request(count=4097), good),
            ("malformed-graph", request(), with_word(good, 424, 9)),
            ("malformed-pin", request(), with_word(good, 8992, 0)),
            ("active-writer", request(), state_of(layout(), 1)),
            ("cursor-overflow", request(count=1), state_of(layout(cursor=POSITION_MAX))),
            ("unmapped-request", request(address=BASE - 1), good),
            ("exhausted-ofd", request(), with_word(good, 384, U64)),
            ("no-space", request(count=1), state_of(layout(cursor=4096))),
            ("zero-count", request(address=0, count=0), good),
            ("zero-at-maximum-cursor", request(count=0), with_word(state_of(layout(cursor=POSITION_MAX)), 384, U64)),
        ]
        for start, (name, q, state) in itertools.product((False, True), choices):
            result = guarded_call(fn, q, bad, state, start=start, readonly_state=True)
            rows.append(dict(kind="inaccessible-entire-user", case=name, start=start, observation=result))
    finally:
        protect(bad, page, mmap.PROT_READ | mmap.PROT_WRITE); dead.close()
    for start, offset, count in itertools.product((False, True), (0, 17, 4095), (0, 1)):
        source = Guarded(PAGE, start=start, readonly=True)
        try:
            row = guarded_call(fn, request(address=BASE + offset, count=count), source.pointer,
                               state_of(layout()), start=start)
            assert source.read() == PAGE
            rows.append(dict(kind="read-only-entire-user", offset=offset, count=count, observation=row))
        finally:
            source.close()
    # A logical 4096-byte view straddles two physical pages. Only the actual
    # source prefix/suffix is readable; unrelated bytes are PROT_NONE.
    split_cases = [
        ("unread-prefix", 1, 4095, 1, 0, 6, 0, 0),
        ("short-write-unread-suffix", page - 3, 0, 4096, 4093, 6, 0, 1),
        ("short-write-offset-suffix", page - 501, 500, 3596, 4095, 6, 0, 1),
        ("append-short-write-suffix", page - 1, 0, 4096, 0, 4095, 1024, 1),
    ]
    for name, displacement, offset, count, cursor, size, append, protected_page in split_cases:
        storage = mmap.mmap(-1, 2 * page)
        address = C.addressof(C.c_char.from_buffer(storage))
        pointer = address + displacement
        C.memmove(pointer, PAGE, 4096)
        before = storage[:]
        protect(address, 2 * page, mmap.PROT_READ)
        protect(address + protected_page * page, page, 0)
        try:
            row = guarded_call(fn, request(address=BASE + offset, count=count), pointer,
                               state_of(layout(append=append, cursor=cursor, size=size)))
        finally:
            protect(address, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE)
        assert storage[:] == before
        storage.close()
        rows.append(dict(kind="partly-inaccessible-user", case=name, protected_physical_page=protected_page,
                         logical_start_in_first_page=displacement, offset=offset, requested_count=count,
                         source_unchanged=True, observation=row))
    return dict(status="PASS", calls=len(rows), rows=rows, fault_recovery=False,
                source_never_written=True, no_reads_of_protected_unused_bytes=True)


def linux_comparisons(fn, output):
    libc = C.CDLL(None, use_errno=True); syscall = libc.syscall; syscall.restype = C.c_long
    user = C.create_string_buffer(PAGE, len(PAGE)); pointer = C.addressof(user)
    rows = []
    with tempfile.TemporaryDirectory(prefix="heptakernel-direct-write-") as directory:
        path = Path(directory) / "payload"
        for mode, append, size, cursor, count, high in itertools.product(
                (1, 2, 3), (0, 1024), (0, 6, 4095), (0, 5, 4095), (0, 1, 7), (0, HIGH)):
            position = size if append else cursor
            if position + count > 4096:
                continue
            state = state_of(layout(mode=mode, append=append, cursor=cursor, size=size))
            inode = state[784:784 + size]
            path.write_bytes(inode)
            flags = {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[mode]
            flags |= os.O_APPEND if append else 0
            fd = os.open(path, flags)
            try:
                os.lseek(fd, cursor, os.SEEK_SET)
                q = request(high, BASE + 17, count, high | 1)
                native = invoke(fn, q, PAGE, state)
                C.set_errno(0)
                value = syscall(C.c_ulonglong(high | 1), C.c_ulonglong(high | fd),
                                C.c_void_p(pointer + 17), C.c_ulonglong(count))
                actual = -C.get_errno() if value == -1 else value
                assert signed(native[0]) == actual
                assert native == expected(q, PAGE, state)
                assert user.raw == PAGE
                after = native[3]
                after_size = get(after, 776)
                observed = path.read_bytes()
                actual_cursor = os.lseek(fd, 0, os.SEEK_CUR)
                assert actual_cursor == get(after, 400)
                assert observed == after[784:784 + after_size]
                rows.append(dict(mode=mode, append=append, size=size, cursor=cursor, count=count,
                                 high_register_bits=high, request=q.hex(), native=observations(native),
                                 linux_result=actual, linux_cursor=actual_cursor,
                                 linux_file_bytes=observed.hex(), source_unchanged=True))
            finally:
                os.close(fd)
    with gzip.open(output / "linux-observations.jsonl.gz", "wt", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    return dict(calls=len(rows), host_kernel=os.uname().release, result_cursor_and_complete_file_equal=True,
                source_unchanged=True, linux_capacity_is_not_artificially_limited=True)


def control_specs():
    good = state_of(layout())
    return [
        ("narrow-error", "router", b"owner_extension:u64 = select(owner_negative,owner_high_ones,owner_zero64)",
         b"owner_extension:u64 = bit.or(owner_zero64,owner_zero64)", request(fd=8), good),
        ("omit-normalization", "router", b"_ = buffer.store(byte_q,byte_i,byte_value)",
         b"unused:u8 = bit.or(byte_value,byte_value)", request(nr=HIGH | 1), good),
        ("short-saved-view", "router", b'owner_saved_size:usize = const() {"value":128}',
         b'owner_saved_size:usize = const() {"value":127}', request(), good),
        ("omit-write", "router", b"is_write:bool = compare.eq(number_value,write_number)",
         b'is_write:bool = const() {"value":false}', request(), good),
        ("suppress-owner-result", "router", b"owner_result:u64 = bit.or(owner_wide,owner_extension)",
         b'owner_result:u64 = const() {"value":0}', request(), good),
        ("wrong-source-offset", "owner", b"start_user_offset:u64 = int.sub.wrap(start_address,start_user_base)",
         b'start_user_offset:u64 = const() {"value":0}', request(), good),
        ("ignore-append", "owner", b"start_appending:bool = bool.and(start_writing,start_append)",
         b'start_appending:bool = const() {"value":false}', request(), state_of(layout(append=1024, cursor=0))),
        ("omit-hole-zeroing", "owner", b'gap_written:u32 = call(gap_s,gap_ib,gap_size,gap_position) {"function":"io_zero_gap"}',
         b'gap_written:u32 = const() {"value":0}', request(), state_of(layout(cursor=12))),
        ("omit-ofd-generation", "owner", b"cursor_next:u64 = int.add.wrap(cursor_og,cursor_one)",
         b"cursor_next:u64 = bit.or(cursor_og,cursor_og)", request(), good),
        ("publish-zero-write", "owner", b"empty_none:bool = compare.eq(empty_n,empty_zero)",
         b'empty_none:bool = const() {"value":false}', request(count=0), good),
    ]


def verify_loaded(fn, path, exported):
    parsed = elf(Path(path).read_bytes()); section = parsed["sections"][".text"]
    base = C.cast(fn, C.c_void_p).value - parsed["symbols"][exported]["value"]
    assert C.string_at(base + section["address"], section["size"]) == section["data"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output", "guard-worker"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--eager-only", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(args.guard_worker, args.eager_only), sort_keys=True)); return
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-vfs-write-user-host.v1", status="FAIL",
                  full_linux_acceptance="HOLD", guest_executions=0, fault_recovery=False,
                  whole_page_staging=False, root_sizes=list(SIZES), command=sys.argv)
    loaded = []
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    def candidate(name, **changes):
        receipt = build.build_bundle(args.compiler_dir / "compiler-rebuilt-2",
            args.views_compiler_dir / "compiler-rebuilt-2", args.core_compiler,
            output / name, **changes)
        library, fn, loaded_receipt = load_checked(receipt["linked"]["path"], receipt["exported"])
        loaded.append((library, fn, loaded_receipt["path"], receipt["exported"]))
        return fn, receipt, loaded_receipt
    try:
        save()
        fn, report["build"], report["loaded"] = candidate("production")
        paths = {ROOT / name for name in report["build"]["source_inputs"]}
        paths.add(ROOT / "tools/vfs_write_user.mk")
        report["inputs"] = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        save()
        old_library, old, report["retained_owner"] = core_provider(args.core_compiler.resolve(),
            output / "original-core-owner", "original-owner", build.owner.SOURCE.read_bytes())
        loaded.append((old_library, old, report["retained_owner"]["path"], "f0"))
        report["directed"] = campaign(fn, old, output)
        report["persistent"] = persistent(fn, output)
        save()
        worker = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                 "--guard-worker", report["loaded"]["path"]],
                                capture_output=True, text=True, timeout=45)
        (output / "guards.stdout").write_text(worker.stdout)
        (output / "guards.stderr").write_text(worker.stderr)
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report["guards"] = json.loads(worker.stdout)
        report["linux"] = linux_comparisons(fn, output)
        save()
        sources = {"router": build.SOURCE.read_bytes(), "owner": build.owner.SOURCE.read_bytes()}
        controls = []
        for name, kind, before, after, q, state in control_specs():
            source = sources[kind]
            assert source.count(before) == 1, (name, source.count(before))
            control, receipt, _ = candidate("control-" + name, **{kind + "_source": source.replace(before, after)})
            actual, wanted = invoke(control, q, PAGE, state), expected(q, PAGE, state)
            assert actual != wanted, (name, observations(actual))
            controls.append(dict(name=name, status="DETECTED", normally_returned=True,
                                 request=q.hex(), state=state.hex(), expected=observations(wanted),
                                 actual=observations(actual), build_directory=str(output / ("control-" + name))))
            report["controls"] = controls; save()
        eager_before = b"block normalize(normalize_q:mutbuf,normalize_u:mutbuf,normalize_s:mutbuf)\n"
        eager_after = eager_before + b'  eager_at:usize = const() {"value":0}\n  eager_byte:u8 = buffer.load(normalize_u,eager_at)\n'
        assert sources["router"].count(eager_before) == 1
        _, eager, eager_loaded = candidate("control-eager-user-read", router_source=sources["router"].replace(eager_before, eager_after))
        worker = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                 "--guard-worker", eager_loaded["path"], "--eager-only"],
                                capture_output=True, text=True, timeout=30)
        (output / "eager-control.stdout").write_text(worker.stdout)
        (output / "eager-control.stderr").write_text(worker.stderr)
        assert worker.stdout == "ENTER-EAGER-USER-READ\n" and worker.returncode == -signal.SIGSEGV, (worker.returncode, worker.stdout, worker.stderr)
        report["eager_control"] = dict(status="DETECTED", expected_signal="SIGSEGV", returncode=worker.returncode,
            normally_returned=False, production_same_case_returned=-9, build_directory=str(output / "control-eager-user-read"))
        for _, function, path, exported in loaded:
            verify_loaded(function, path, exported)
        assert report["inputs"] == {name: sha((ROOT / name).read_bytes()) for name in report["inputs"]}
        report.update(status="PASS", complete_loaded_text_unchanged=True,
                      normally_returning_controls=len(controls), source_and_tools_frozen=True)
        print(json.dumps({name: report[name] for name in ("status", "directed", "persistent", "linux", "normally_returning_controls", "eager_control")}, sort_keys=True))
        print(json.dumps(dict(protected_memory_calls=report["guards"]["calls"]), sort_keys=True))
    except BaseException as error:
        report["error"] = repr(error); raise
    finally:
        save()


if __name__ == "__main__":
    main()
