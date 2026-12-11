#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify positional vectors through the full-u64 common native VFS entry."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_linux_vfs_dispatch as build
import test_hia_linux_vfs_dispatch as existing
import vfs_unified_dispatch_support as common
import vfs_native_iovec_support as sequential
import vfs_native_preadv_support as positional
from hia_link_subviews_support import ExactGuardedView
from vfs_unified_dispatch_support import (BASE, HIGH, U64, PAGE, REPLY, Root,
    Model, canonical, get, invoke, load_checked, model_result, request, state_of)

ARENA_SIZES = (4192, 33264, 33272)
ARENA_SIZE = 33272
EXTRA = b"\xe7\x19\x8a\x42\xc3\x65\x0f\xb1"
RECORD = struct.Struct("<QQ6Q")
sha = build.sha


def json_file(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


class RecordedCall:
    """Record the actual full-u64 return and all six complete root images."""
    def __init__(self, function, path):
        self.function, self.count = function, 0
        self.file = Path(path).open("xb")
        self.stream = gzip.GzipFile(fileobj=self.file, mode="wb", filename="", mtime=0)
        self.stream.write(b"HIAPUC01")

    def __call__(self, *args):
        assert len(args) == 6
        before = [C.string_at(args[i], args[i + 1]) for i in (0, 2, 4)]
        result = int(self.function(*args))
        after = [C.string_at(args[i], args[i + 1]) for i in (0, 2, 4)]
        assert 0 <= result <= U64
        self.stream.write(RECORD.pack(self.count, result, *(len(x) for x in before + after)))
        for payload in before + after:
            self.stream.write(payload)
        self.count += 1
        return result

    def close(self):
        self.stream.close()
        self.file.close()


def verify_recording(path, count):
    with gzip.open(path, "rb") as stream:
        assert stream.read(8) == b"HIAPUC01"
        for index in range(count):
            raw = stream.read(RECORD.size)
            assert len(raw) == RECORD.size
            observed, value, *sizes = RECORD.unpack(raw)
            assert observed == index and 0 <= value <= U64
            for size in sizes:
                assert len(stream.read(size)) == size
        assert stream.read(1) == b""
    return dict(records=count, sha256=sha(Path(path).read_bytes()),
                compressed_bytes=Path(path).stat().st_size,
                format="HIAPUC01; <QQ6Q index/full64 return/six lengths; three before then three after roots")


def reference(oracles, q, arena, state):
    """Independent Python dispatch over unchanged Core-compiled providers."""
    if len(q) != 224 or len(arena) not in ARENA_SIZES or len(state) != 9024:
        return (-5) & U64, q, arena, state
    q = canonical(q)
    nr = get(q)
    if nr in (327, 328):
        # The current common entry recognizes positional-v2, but none of
        # this preserved campaign's three arenas has its required33288 bytes.
        # A known route with short scratch returns EIO, not unknown ENOSYS.
        return (-5) & U64, q, arena, state
    if nr in (19, 20):
        if len(arena) == 4192:
            return (-5) & U64, q, arena, state
        rc, after_q, after_a, after_s = sequential.reference(
            oracles["vector"], q, arena[:33264], state)
        return rc & U64, after_q, after_a + arena[33264:], after_s
    if nr in (295, 296):
        if len(arena) != ARENA_SIZE:
            return (-5) & U64, q, arena, state
        rc, after_q, after_a, after_s = positional.reference(
            oracles["positional"], q, arena, state)
        return rc & U64, after_q, after_a, after_s
    rc, after_q, after_a, after_s = common.baseline(oracles["old"], q, arena[:4192], state)
    return rc, after_q, after_a + arena[4192:], after_s


def observe(rows, group, name, before, after):
    rows.append(dict(group=group, name=name, result_u64=after[0],
                     before_sha256=[sha(raw) for raw in before],
                     after_sha256=[sha(raw) for raw in after[1:]]))


def checked(function, oracles, before, group, name, rows):
    expected = reference(oracles, *before)
    actual = invoke(function, *before)
    assert actual == expected, (group, name, existing.observations(actual),
                                existing.observations(expected))
    observe(rows, group, name, before, actual)
    return actual


def positional_campaign(function, oracles, rows):
    counts = {}
    for group, specifications in (("directed", positional.cases()),
                                   ("random", positional.random_cases()),
                                   ("pin", positional.pin_cases())):
        count = 0
        for index, spec in enumerate(specifications):
            for high in (0, HIGH, 0x8000000000000000, 0xffffffff00000000):
                model, q, arena, state = positional.spec_case(spec, index)
                q = struct.pack("<Q", high | get(q)) + q[8:]
                wanted, user = positional.expected(model, canonical(q), arena, state)
                actual = checked(function, oracles, (q, arena, state),
                                 "positional-" + group, spec["name"] + ":" + str(high), rows)
                assert (actual[0], actual[2][:4096], actual[3]) == (
                    wanted & U64, user, model.encode() + state[8992:]), (group, spec["name"])
                assert actual[1] == canonical(q)
                assert actual[2][4096:4192] == arena[4096:4192]
                assert actual[3][:768] == state[:768], "positional FD/OFD metadata moved"
                if spec["op"] == 0:
                    assert actual[3] == state, "preadv published canonical bytes"
                count += 1
        counts[group] = dict(specifications=len(specifications), calls=count)
    return dict(groups=counts, calls=sum(row["calls"] for row in counts.values()),
                independent_python_object_model=True,
                independent_core_provider_all_scratch_comparison=True,
                four_raw_syscall_high_words_normalized=True,
                complete_fd_ofd_bytes_unchanged=True, result_bits=64)


def sequential_campaign(function, oracles, rows):
    specifications = sequential.cases() + sequential.random_cases()
    count = 0
    for index, spec in enumerate(specifications):
        page, pointer, amount = sequential.materialize(spec)
        for size in (33264, ARENA_SIZE):
            for high in (0, HIGH):
                model = sequential.initial(spec)
                state = state_of(model)
                q = request(high | (19 + spec["op"]), spec.get("fd", 0), pointer, amount, seed=index)
                arena = sequential.arena(page, index) + (EXTRA if size == ARENA_SIZE else b"")
                wanted, user = sequential.operate(model, spec["op"], spec.get("fd", 0),
                                                  page, pointer, amount, BASE)
                actual = checked(function, oracles, (q, arena, state), "sequential",
                                 spec["name"] + ":" + str(size) + ":" + str(high), rows)
                assert (actual[0], actual[2][:4096], actual[3]) == (
                    wanted & U64, user, model.encode() + state[8992:]), spec["name"]
                assert actual[2][33264:] == arena[33264:], "old vector overwrote the added eight bytes"
                count += 1
    return dict(calls=count, specifications=len(specifications),
                both_vector_arena_sizes=True, independent_python_model=True,
                full_private_scratch_matches_original_core_providers=True,
                every_added_tail_byte_preserved=True)


def old_routes(function, oracles, rows):
    calls = 0
    for index, (group, q, arena, state, model_wanted) in enumerate(existing.directed()):
        if tuple(map(len, (q, arena, state))) != common.ROOT_SIZES:
            continue
        wanted = common.baseline(oracles["old"], q, arena, state)
        if model_wanted is not None:
            assert wanted == model_wanted, group
        for size in ARENA_SIZES:
            tail = bytes((i * 19 + index * 7 + 31) & 255 for i in range(size - 4192))
            before = q, arena + tail, state
            expected = wanted[0], wanted[1], wanted[2] + tail, wanted[3]
            actual = invoke(function, *before)
            assert actual == expected, (group, size, existing.observations(actual))
            observe(rows, "old-routes", str(index) + ":" + group + ":" + str(size), before, actual)
            calls += 1
    return dict(calls=calls, arena_sizes=list(ARENA_SIZES),
                complete_old_core_results_compared=True, complete_extra_scratch_preserved=True,
                full64_seek_and_error_returns_preserved=True)


def shapes(function, oracles, rows):
    _, q, arena, state = positional.spec_case(dict(op=0, vectors=[(positional.rel(768), 2)]))
    calls = 0
    for nr in (19, 20, 295, 296):
        raw_q = request(HIGH | nr, 0, BASE, 1)
        for sizes in ((223, ARENA_SIZE, 9024), (225, ARENA_SIZE, 9024),
                      (224, 4191, 9024), (224, 4193, 9024),
                      (224, 33263, 9024), (224, 33265, 9024),
                      (224, 33271, 9024), (224, 33273, 9024),
                      (224, ARENA_SIZE, 9023), (224, ARENA_SIZE, 9025),
                      (224, 4192, 9024), (224, 33264, 9024)):
            before = tuple(raw[:size].ljust(size, b"\xa5")
                           for raw, size in zip((raw_q, arena, state), sizes))
            checked(function, oracles, before, "shape", str(nr) + ":" + str(sizes), rows)
            calls += 1
    for name, raw_q, a, s in positional.malformed_cases():
        checked(function, oracles, (raw_q, a, s), "malformed", name, rows)
        calls += 1
    newer_shape_calls = 0
    for nr in (327, 328):
        for size in ARENA_SIZES:
            for high in (0, HIGH):
                raw_q = request(high | nr)
                before = raw_q, arena[:size], state
                actual = checked(function, oracles, before, "newer-route-short-arena",
                                 str(nr) + ":" + str(size) + ":" + str(high), rows)
                assert actual == ((-5) & U64, canonical(raw_q), before[1], state)
                calls += 1
                newer_shape_calls += 1
    for nr in (59, 60, 297, 0x40000127, 0x80000000, 0xffffffff):
        for size in ARENA_SIZES:
            raw_q = request(HIGH | nr)
            before = raw_q, arena[:size], state
            actual = checked(function, oracles, before, "unsupported", str(nr) + ":" + str(size), rows)
            assert actual == ((-38) & U64, canonical(raw_q), before[1], state)
            calls += 1
    return dict(calls=calls, exact_three_arena_shapes_only=True,
                recognized_positional2_short_arena_calls=newer_shape_calls,
                short_arenas_refused_before_provider_access=True,
                old_vectors_use_exact_checked_subview=True,
                malformed_graph_and_pin_error_order=True)


def mixed_steps():
    return [
        dict(nr=257, fd=-100, second=BASE + 32, third=2),
        dict(nr=32, fd=0), dict(nr=2, fd=BASE + 32, second=2),
        dict(nr=295, fd=1, vectors=[(768, 2), (1024, 2)], offset=1),
        dict(nr=19, fd=0, vectors=[(768, 2)]),
        dict(nr=296, fd=1, vectors=[(768, 2), (1024, 1)], offset=9, data=b"XYZ"),
        dict(nr=19, fd=1, vectors=[(768, 2), (1024, 2)]),
        dict(nr=295, fd=2, vectors=[(4092, 4)], offset=8),
        dict(nr=20, fd=0, vectors=[(768, 2)], data=b"AB"),
        dict(nr=295, fd=1, vectors=[(16, 16), (768, 2)], offset=0),
        dict(nr=8, fd=1, second=0, third=1),
        dict(nr=296, fd=2, vectors=[(4094, 4)], offset=2),
        dict(nr=72, fd=0, second=4, third=1024),
        dict(nr=296, fd=1, vectors=[(768, 2)], offset=(1 << 63) - 4, data=b"CD"),
        dict(nr=20, fd=1, vectors=[(768, 1)], data=b"E"),
        dict(nr=295, fd=0, vectors=[(768, 5)], offset=9),
        dict(nr=296, fd=1, pointer=U64, count=0, offset=(1 << 63) - 1),
        dict(nr=295, fd=8, pointer=U64, count=1025, offset=U64),
        dict(nr=296, fd=8, pointer=U64, count=1025, offset=0),
        dict(nr=295, fd=0, vectors=[(768, 2)], offset=(1 << 32) + 1),
        dict(nr=296, fd=0, vectors=[(768, 1), (4096, 2)], offset=(1 << 63) - 2),
        dict(nr=72, fd=0, second=4, third=0),
        dict(nr=17, fd=1, second=BASE + 768, third=3, fourth=2),
        dict(nr=18, fd=2, second=BASE + 768, third=2, fourth=1),
        dict(nr=33, fd=1, second=7),
        dict(nr=436, fd=2, second=7, third=4),
        dict(nr=295, fd=7, vectors=[(768, 2), (4096, 3)], offset=0),
        dict(nr=296, fd=7, vectors=[(768, 2), (4096, 3)], offset=1, data=b"FG"),
        dict(nr=19, fd=1, vectors=[(768, 2)], count=1025),
        dict(nr=3, fd=0),
        dict(nr=8, fd=1, second=0, third=1),
        dict(nr=295, fd=7, vectors=[(768, 3)], offset=0),
        dict(nr=20, fd=1, vectors=[(768, 1)], data=b"H"),
        dict(nr=295, fd=1, vectors=[(768, 6)], offset=0),
        dict(nr=436, fd=0, second=0xffffffff, third=0),
        dict(nr=296, fd=1, pointer=U64, count=0, offset=0),
    ]


def mixed(function, oracles, rows):
    model = Model()
    page = bytearray(PAGE)
    page[32:38] = b"alpha\0"
    roots = [Root(raw, 73 + i * 61) for i, raw in enumerate(
        (bytes(224), positional.arena(page, 7), state_of(model)))]
    addresses = tuple(root.pointer for root in roots)
    positional_calls = vector_calls = 0
    for index, step in enumerate(mixed_steps()):
        qroot, aroot, sroot = roots
        previous = aroot.read()
        page = bytearray(previous[:4096])
        for i, (at, length) in enumerate(step.get("vectors", ())):
            struct.pack_into("<QQ", page, 256 + i * 16, BASE + at, length)
        data = step.get("data", b"")
        for at, length in step.get("vectors", ()):
            take = min(length, len(data), max(0, 4096 - at))
            page[at:at + take] = data[:take]
            data = data[take:]
        aroot.write(bytes(page) + previous[4096:])
        nr = step["nr"]
        pointer, count = step.get("pointer", BASE + 256), step.get("count", len(step.get("vectors", ())))
        q = request(HIGH | nr, step.get("fd", 0),
                    pointer if nr in (19, 20, 295, 296) else step.get("second", 0),
                    count if nr in (19, 20, 295, 296) else step.get("third", 0),
                    step.get("offset", step.get("fourth", 0)), seed=index)
        qroot.write(q)
        before = qroot.read(), aroot.read(), sroot.read()
        expected = reference(oracles, *before)
        if nr in (295, 296):
            wanted, user = positional.operate(model, nr - 295, step.get("fd", 0),
                bytes(page), pointer, count, BASE, step.get("offset", 0))
            assert (expected[0], expected[2][:4096], expected[3]) == (
                wanted & U64, user, model.encode() + before[2][8992:])
            assert expected[3][:768] == before[2][:768]
            positional_calls += 1
        elif nr in (19, 20):
            wanted, user = sequential.operate(model, nr - 19, step.get("fd", 0),
                bytes(page), pointer, count, BASE)
            assert (expected[0], expected[2][:4096], expected[3]) == (
                wanted & U64, user, model.encode() + before[2][8992:])
            assert expected[2][33264:] == before[1][33264:]
            vector_calls += 1
        else:
            independent = model_result(model, q, before[1][:4192], before[2])
            assert expected == (independent[0], independent[1],
                independent[2] + before[1][4192:], independent[3]), (index, step)
        result = int(function(*(item for root in roots for item in (root.pointer, root.length))))
        actual = result, *(root.read() for root in roots)
        assert actual == expected, (index, step, existing.observations(actual))
        assert addresses == tuple(root.pointer for root in roots)
        observe(rows, "persistent-mixed", str(index) + ":" + str(nr), before, actual)
    assert all(fd[1] is None for fd in model.fds)
    return dict(calls=len(mixed_steps()), positional_calls=positional_calls, vector_calls=vector_calls,
                same_three_addresses=True, dirty_arena_reused_across_all_routes=True,
                independent_model_plus_core_full_scratch=True, all_descriptors_closed=True,
                canonical_fd_ofd_bytes_preserved_by_every_positional_call=True)


def guard_worker(path):
    fixture = json.loads(Path(path).read_text())
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    library, function, loaded = load_checked(fixture["library"])
    before = [bytes.fromhex(raw) for raw in fixture["before"]]
    expected = [bytes.fromhex(raw) for raw in fixture["after"]]
    views, changed = [], []
    try:
        for index, raw in enumerate(before):
            prefix = b"\xa7" * 3328 if index == 2 and fixture.get("fd_ofd_readonly") else b""
            view = ExactGuardedView(prefix + raw, readonly=index == 2 and fixture.get("state_readonly", False),
                                    side="start" if prefix else fixture.get("side", "end"),
                                    salt=47 + index * 61)
            if prefix:
                view.address += len(prefix)
                view.offset += len(prefix)
                view.length = len(raw)
                view.side = "canonical-FD-OFD-boundary"
            views.append(view)
        def protect(index, address, size, mode):
            assert views[index].system.mprotect(address, size, mode) == 0
            changed.append((index, address, size))
        if fixture.get("fd_ofd_readonly"):
            assert (views[2].address + 768) % mmap.PAGESIZE == 0
            protect(2, views[2].accessible, mmap.PAGESIZE, mmap.PROT_READ)
        if fixture.get("user_none") or fixture.get("user_readonly"):
            assert views[1].address % mmap.PAGESIZE == 0
            protect(1, views[1].address, 4096, 0 if fixture.get("user_none") else mmap.PROT_READ)
        for index in fixture.get("inaccessible_roots", []):
            protect(index, views[index].accessible, views[index].size, 0)
        result = int(function(*(item for view in views for item in (view.address, view.length))))
        assert result == fixture["result_u64"], (fixture["name"], result, fixture["result_u64"])
        for index, address, size in reversed(changed):
            assert views[index].system.mprotect(address, size, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        changed.clear()
        observations = [view.check(raw) for view, raw in zip(views, expected)]
        print(json.dumps(dict(status="PASS", name=fixture["name"], result_u64=result,
                              observations=observations, loaded=loaded)))
    finally:
        for view in views:
            view.close()


def protected(oracles, library, output):
    output.mkdir()
    fixtures = []
    def add(name, before, **settings):
        expected = reference(oracles, *before)
        fixtures.append(dict(name=name, library=str(library),
            before=[raw.hex() for raw in before], after=[raw.hex() for raw in expected[1:]],
            result_u64=expected[0], **settings))
    for op in (0, 1):
        for side in ("start", "end"):
            _, q, a, s = positional.spec_case(dict(op=op, shared_graph=True, fd=1, offset=1,
                    vectors=[(positional.rel(768), 2), (positional.rel(1024), 3)]))
            q = struct.pack("<Q", HIGH | get(q)) + q[8:]
            add("positional-" + str(op) + "-" + side, (q, a, s), side=side,
                state_readonly=not op, fd_ofd_readonly=True)
        for nr, size in ((19 + op, 33264), (19 + op, ARENA_SIZE)):
            _, q, a, s = positional.spec_case(dict(op=op, vectors=[(positional.rel(768), 3)]))
            q = request(HIGH | nr, 0, get(q, 32), get(q, 40))
            for side in ("start", "end"):
                add("old-vector-" + str(nr) + "-" + str(size) + "-" + side,
                    (q, a[:size], s), side=side)
        for name, spec in (
            ("negative-before-fd", dict(fd=U64, count=1025, pointer=U64, offset=U64)),
            ("bad-fd-before-vector", dict(fd=U64, count=1025, pointer=U64, offset=0)),
            ("zero-count", dict(fd=0, count=0, pointer=U64, offset=0)),
            ("oversized-count", dict(fd=0, count=1025, pointer=U64, offset=0)),
        ):
            _, q, a, s = positional.spec_case(dict(op=op, **spec))
            q = struct.pack("<Q", HIGH | get(q)) + q[8:]
            settings = dict(inaccessible_roots=[1, 2]) if name.startswith("negative") else dict(user_none=True, state_readonly=True)
            add(name + "-" + str(op), (q, a, s), side="start", **settings)
        for name, spec in (("prefix", dict(vectors=[(positional.rel(4094), 4)])),
                           ("table-alias", dict(vectors=[(positional.rel(16), 16), (positional.rel(768), 4)], size=64))):
            _, q, a, s = positional.spec_case(dict(op=op, offset=1, **spec))
            q = struct.pack("<Q", HIGH | get(q)) + q[8:]
            add(name + "-" + str(op), (q, a, s), side="start",
                user_readonly=bool(op), state_readonly=not op, fd_ofd_readonly=True)
    _, _, a, s = positional.spec_case(dict(op=0, vectors=[]))
    for nr, size in ((19, 4192), (20, 4192), (295, 4192), (296, 4192), (295, 33264), (296, 33264)):
        add("short-vector-" + str(nr) + "-" + str(size),
            (request(HIGH | nr, U64, U64, 1025, U64), a[:size], s),
            side="start", inaccessible_roots=[1, 2])
    for nr in (999, 0x80000000, 0xffffffff):
        for size in ARENA_SIZES:
            add("unknown-" + str(nr) + "-" + str(size),
                (request(HIGH | nr), a[:size], s), inaccessible_roots=[1, 2])
    for sizes in ((223, ARENA_SIZE, 9024), (225, ARENA_SIZE, 9024),
                  (224, 33271, 9024), (224, 33273, 9024),
                  (224, ARENA_SIZE, 9023), (224, ARENA_SIZE, 9025)):
        before = tuple(raw[:size].ljust(size, b"\xa6") for raw, size in zip(
            (request(HIGH | 295), a, s), sizes))
        add("malformed-" + str(sizes), before, inaccessible_roots=[0, 1, 2])
    rows = []
    for index, fixture in enumerate(fixtures):
        path = output / ("%02d.json" % index)
        json_file(path, fixture)
        process = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                  "--guard-worker", str(path)], capture_output=True, timeout=30)
        (output / ("%02d.stdout" % index)).write_bytes(process.stdout)
        (output / ("%02d.stderr" % index)).write_bytes(process.stderr)
        assert process.returncode == 0, (fixture["name"], process.returncode, process.stderr)
        observed = json.loads(process.stdout)
        assert observed["status"] == "PASS"
        rows.append(observed)
    return dict(calls=len(rows), cases=rows, independent_core_expected_roots=True,
                actual_PROT_NONE_and_readonly_pages=True, full_accessible_bytes_compared=True,
                separate_bounded_processes=True)


def controls(args, native, oracles, output):
    output.mkdir()
    router = build.SOURCE.read_bytes()
    def change(old, new):
        assert router.count(old) == 1, old
        return router.replace(old, new)
    mutations = [
        ("omit-preadv-route", "router", change(b'  preadv:u64 = const() {"value":295}', b'  preadv:u64 = const() {"value":297}'), "pread"),
        ("omit-pwritev-route", "router", change(b'  pwritev:u64 = const() {"value":296}', b'  pwritev:u64 = const() {"value":297}'), "pwrite"),
        ("zero-extend-positional-errno", "router", change(
            b'  pvectored_result:u64 = call(pvectored_code) {"function":"unified_signed_u32"}',
            b'  pvectored_result:u64 = int.cast(pvectored_code) {"mode":"wrap"}'), "error"),
        ("advance-positional-cursor", "router", change(b"  _ = loan.end(pvectored_request)\n",
            b'  _ = loan.end(pvectored_request)\n  bad_cursor_at:usize = const() {"value":400}\n'
            b'  bad_cursor_byte:u8 = const() {"value":165}\n  _ = buffer.store(pvectored_s,bad_cursor_at,bad_cursor_byte)\n'), "pread"),
        ("clobber-old-vector-last-eight", "router", change(b"  _ = loan.end(vectored_arena)\n",
            b'  _ = loan.end(vectored_arena)\n  bad_tail_at:usize = const() {"value":33264}\n'
            b'  bad_tail_byte:u8 = const() {"value":165}\n  _ = buffer.store(vectored_a,bad_tail_at,bad_tail_byte)\n'), "readv"),
        ("clobber-old-scalar-scratch", "router", change(b"  _ = loan.end(io_request)\n",
            b'  _ = loan.end(io_request)\n  bad_old_at:usize = const() {"value":4192}\n'
            b'  bad_old_byte:u8 = const() {"value":165}\n  _ = buffer.store(io_a,bad_old_at,bad_old_byte)\n'), "read"),
    ]
    for name in ("rcx-as-offset", "truncate-r10", "fold-r8-into-offset"):
        mutations.append((name, "adapter", positional.adapter_controls()[name],
                          "wide" if name == "truncate-r10" else "offset"))
    specifications = dict(pread=dict(op=0, offset=1), pwrite=dict(op=1, offset=1),
                          error=dict(op=0, fd=U64), wide=dict(op=0, offset=(1 << 32) + 1),
                          offset=dict(op=0, offset=1, pos_h=U64), readv=dict(op=0), read=dict(op=0))
    probes = {}
    for name, spec in specifications.items():
        _, q, a, s = positional.spec_case(dict(vectors=[(positional.rel(768), 3)], size=32, **spec))
        nr = 19 if name == "readv" else 0 if name == "read" else get(q)
        q = request(HIGH | nr, get(q, 24), BASE + 768 if name == "read" else get(q, 32),
                    3 if name == "read" else get(q, 40), get(q, 64), seed=41)
        q = positional.with_word(q, 16, 9)
        q = positional.with_word(q, 48, spec.get("pos_h", 0))
        probes[name] = q, a, s
    original_paths = [Path(path) for path in native["object_paths"]]
    original_hashes = list(native["prelink"]["admitted_object_sha256"])
    rows = []
    for name, kind, source, probe in mutations:
        directory = output / name
        directory.mkdir()
        index = len(original_paths) - 1 if kind == "router" else original_paths.index(
            Path(native["objects"]["preadv_adapter"]["path"]))
        compiler = args.compiler_dir / "compiler-rebuilt-2" if kind == "router" else Path(native["tools"]["disjoint"]["path"])
        compiled = build.strict.compile_twice(compiler, directory, "control", source)
        paths, hashes = list(original_paths), list(original_hashes)
        paths[index], hashes[index] = Path(compiled["path"]), compiled["object_sha256"]
        linked = build.admit_and_link(args.core_compiler, directory, paths, expected_object_sha256=hashes)
        library, wrong, loaded = load_checked(linked["linked"]["path"])
        expected = reference(oracles, *probes[probe])
        recorded = RecordedCall(wrong, directory / "native-calls.bin.gz")
        try:
            actual = invoke(recorded, *probes[probe])
        finally:
            recorded.close()
        assert actual != expected, (name, "compiled wrong implementation was not detected")
        if name.startswith(("advance-", "clobber-")):
            assert actual[0] == expected[0], "storage control must preserve the syscall return"
        for label, result in (("expected", expected), ("actual", actual)):
            (directory / (label + "-roots.bin")).write_bytes(struct.pack("<Q", result[0]) + b"".join(result[1:]))
        rows.append(dict(name=name, status="DETECTED", normally_returned=True,
                         expected=existing.observations(expected), actual=existing.observations(actual),
                         source_sha256=sha(source), compiled=compiled, native_link=linked, loaded=loaded,
                         raw=verify_recording(directory / "native-calls.bin.gz", 1)))
    assert [sha(path.read_bytes()) for path in original_paths] == original_hashes
    return dict(compiled_normal_return_controls=len(rows), all_detected=True, cases=rows)


def linux_reference(function, output, rows):
    """Pair common entry calls with the unchanged raw-syscall PIE transport."""
    output.mkdir()
    selected = [spec for spec in positional.cases() if spec.get("oracle", True)]
    payload = bytearray(b"HIAPREQ1" + struct.pack("<Q", len(selected)))
    native = []
    for index, spec in enumerate(selected):
        model, q, a, s = positional.spec_case(spec, index)
        q = struct.pack("<Q", HIGH | get(q)) + q[8:]
        actual = invoke(function, q, a, s)
        wanted, user = positional.expected(model, canonical(q), a, s)
        assert (actual[0], actual[2][:4096], actual[3]) == (wanted & U64, user, model.encode() + s[8992:])
        assert actual[1] == canonical(q)
        original = positional.initial(spec)
        inode = original.inodes[0]
        payload += struct.pack("<10Q", 295 + spec["op"], spec.get("fd", 0) & U64,
            get(q, 32), get(q, 40), spec.get("mode", 3), spec.get("flags", 0),
            spec.get("cursor", 3), inode[1], get(q, 64), get(q, 48))
        payload += bytes(inode[2]) + a[:4096]
        native.append(actual)
        observe(rows, "linux-native", spec["name"], (q, a, s), actual)
    source = ROOT / "tests/linux_reference/native_preadv_oracle.c"
    compiler = Path(shutil.which("cc")).resolve()
    executable = output / "linux-preadv-oracle"
    command = [str(compiler), "-std=c11", "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror",
               str(source), "-o", str(executable)]
    compiled = subprocess.run(command, capture_output=True, timeout=30)
    (output / "compile.stdout").write_bytes(compiled.stdout)
    (output / "compile.stderr").write_bytes(compiled.stderr)
    assert compiled.returncode == 0, compiled.stderr
    binary = executable.read_bytes()
    assert binary[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", binary, 16)[0] == 3
    with gzip.open(output / "linux-input.bin.gz", "xb") as stream:
        stream.write(payload)
    process = subprocess.run([str(executable)], input=payload, capture_output=True, timeout=60)
    (output / "oracle.stderr").write_bytes(process.stderr)
    with gzip.open(output / "linux-output.bin.gz", "xb") as stream:
        stream.write(process.stdout)
    assert process.returncode == 0, (process.returncode, process.stderr)
    raw, offset, observed = process.stdout, 16, []
    assert raw[:8] == b"HIAPRES1" and struct.unpack_from("<Q", raw, 8)[0] == len(selected)
    for index, (spec, actual) in enumerate(zip(selected, native)):
        case_index, result, cursor, size, alias_cursor = struct.unpack_from("<5Q", raw, offset)
        offset += 40
        assert case_index == index and size <= 8193
        content, user = raw[offset:offset + size], raw[offset + size:offset + size + 4096]
        offset += size + 4096
        native_size, native_cursor = get(actual[3], 776), get(actual[3], 400)
        assert (result, cursor, alias_cursor, content, user) == (
            actual[0], native_cursor, native_cursor, actual[3][784:784 + native_size], actual[2][:4096]), spec["name"]
        assert cursor == spec.get("cursor", 3)
        observed.append(dict(name=spec["name"], result_u64=result, cursor=cursor, alias_cursor=alias_cursor,
                             content_sha256=sha(content), user_sha256=sha(user)))
    assert offset == len(raw)
    return dict(status="PASS", calls=len(observed), actual_kernel=" ".join(os.uname()),
                native_full64_return=True, native_raw_high_number_normalized=True,
                linux_used_canonical_syscall_number=True, full_file_user_and_shared_cursor_compared=True,
                actual_raw_syscall_instruction=True, pinned_kernel_execution_claimed=False,
                source_sha256=sha(source.read_bytes()), compiler_sha256=sha(compiler.read_bytes()),
                executable_sha256=sha(binary), command=command, cases=observed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-linux-vfs-preadv-dispatch.v1", status="FAIL",
                  full_linux_acceptance="HOLD", guest_executions=0, result_bits=64,
                  arena_sizes=list(ARENA_SIZES), state_size=9024, request_size=224, rows=[])
    paths = {Path(__file__).resolve(), ROOT / "tools/linux_vfs_dispatch.mk",
             ROOT / "tests/linux_reference/native_preadv_oracle.c",
             *build.vectors.source_paths(), *build.positional_vectors.source_paths(), build.SOURCE}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    report["source_inputs"] = frozen
    recorded = None
    def save():
        json_file(output / "report.json", report)
    try:
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        native = build.build_bundle(args.compiler_dir / "compiler-rebuilt-2",
            args.views_compiler_dir / "compiler-rebuilt-2", args.core_compiler, output / "native",
            disjoint_compiler_dir=args.disjoint_compiler_dir)
        report["build"] = native
        library, function, loaded = load_checked(native["linked"]["path"])
        originals, old_receipts, old_libraries = common.originals(args.core_compiler, output / "old-oracles")
        pfuncs, plibs, preceipts, pcounters = positional.core_oracles(args.core_compiler, output / "positional-oracles")
        ram_library, ram, ram_receipt = sequential.core_provider(args.core_compiler,
            output / "sequential-ram-oracle", "ram", build.vectors.PROVIDERS["ram"][0].read_bytes())
        oracles = dict(old=originals, positional=pfuncs, vector=dict(pfuncs, ram=ram))
        report.update(loaded=loaded, old_core_providers=old_receipts,
                      positional_core_providers=preceipts, sequential_core_ram=ram_receipt)
        recorded = RecordedCall(function, output / "native-calls.bin.gz")
        report["positional"] = positional_campaign(recorded, oracles, report["rows"])
        report["sequential_vectors"] = sequential_campaign(recorded, oracles, report["rows"])
        save()
        report["original_routes"] = old_routes(recorded, oracles, report["rows"])
        report["shapes"] = shapes(recorded, oracles, report["rows"])
        report["mixed"] = mixed(recorded, oracles, report["rows"])
        save()
        report["linux"] = linux_reference(recorded, output / "linux", report["rows"])
        recorded.close()
        report["raw"] = verify_recording(output / "native-calls.bin.gz", recorded.count)
        recorded = None
        save()
        report["protected"] = protected(oracles, native["linked"]["path"], output / "guards")
        report["controls"] = controls(args, native, oracles, output / "controls")
        report["original_shared_core_calls"] = dict(pcounters)
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        _, _, final_loaded = load_checked(native["linked"]["path"])
        assert final_loaded == loaded
        report.update(status="PASS", all_source_inputs_reread=True, full_loaded_text_unchanged=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        if recorded is not None:
            recorded.close()
            report["partial_raw"] = verify_recording(output / "native-calls.bin.gz", recorded.count)
        save()
    print(json.dumps({key: report[key] for key in (
        "status", "positional", "sequential_vectors", "original_routes", "shapes", "mixed")}, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--guard-worker":
        guard_worker(sys.argv[2])
    else:
        main()

