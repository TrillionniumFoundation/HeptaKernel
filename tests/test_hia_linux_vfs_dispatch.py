#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the unified HIA VFS router against owners, models and real Linux."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import errno
import hashlib
import itertools
import json
import mmap
import multiprocessing
import os
from pathlib import Path
import random
import resource
import signal
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_hia_linux_vfs_dispatch as build
import vfs_unified_dispatch_support as support
import test_x86_vfs_truncate_syscalls as truncate_reference
from vfs_dupfd_model import layout as dupfd_layout
from vfs_unified_dispatch_support import (BASE, HIGH, PAGE, REPLY, ROOT_SIZES, U64,
    Model, Persistent, Root, baseline, canonical, get, invoke, load_checked,
    model_result, request, signed, state_of)

sha = build.sha


def opened(cursor=0, *, access=3, append=0, clo=0, aliases=True):
    model = Model()
    assert model.operate(0, 1, access, append, clo)[0] == 0
    if aliases:
        assert model.operate(1, 0)[0] == 1
    model.ofds[0][2] = cursor
    return model


def replacement_graph():
    model = opened(cursor=2, clo=1)
    assert model.operate(0, 2, 3, 1024, 1)[0] == 2
    assert model.operate(1, 2)[0] == 3
    assert model.operate(0, 1, 1)[0] == 4
    return model


def observations(result):
    value, q, a, s = result
    return dict(result_u64=value, result_signed=signed(value), request_sha256=sha(q),
                arena_sha256=sha(a), user_sha256=sha(a[:4096]), reply_sha256=sha(a[4096:]),
                state_sha256=sha(s), pin_sha256=sha(s[8992:]))


def directed():
    arena = PAGE + REPLY
    highs = (0, HIGH, 0x8000000000000000, 0xffffffff00000000)
    numbers = (0, 1, 17, 18, 3, 8, 32, 33, 72, 77, 257, 292, 2, 436, 59, 60, 0x40000000, 0x80000000, 0xffffffff)
    for high, nr in itertools.product(highs, numbers):
        model = opened()
        user = bytearray(PAGE)
        user[32:38] = b"alpha\0"
        q = request(high | nr, -100 if nr == 257 else BASE + 32 if nr == 2 else HIGH,
                    BASE + 32 if nr == 257 else 2 if nr == 2 else 1 if nr == 72 else 9 if nr == 77 else 7 if nr in (33, 292) else (1 << 32) + 13 if nr == 8 else BASE + 512,
                    2 if nr == 257 else 524288 if nr in (33, 292) else 0 if nr == 8 else 3, 1, seed=nr)
        state = state_of(model)
        original_arena = bytes(user) + REPLY
        wanted = model_result(copy.deepcopy(model), q, original_arena, state)
        yield "linux-low32-route-matrix", q, original_arena, state, wanted
    for nr, fd, value, origin in itertools.product((8,), (0, 1, HIGH, HIGH | 1, 8, U64),
            (0, 1, -1, -(1 << 63), (1 << 32) + 13, (1 << 63) - 1), (0, 1, 2, 3, 4, 5, HIGH | 1, HIGH | 4)):
        model = opened(6)
        q, state = request(HIGH | nr, fd, value, origin), state_of(model)
        yield "full-u64-seek-boundaries", q, arena, state, model_result(model, q, arena, state)
    for size, fd, offset, origin in itertools.product((0, 1, 6, 4096),
            (0, HIGH | 1, 8), (-1, 0, 1, 5, 6, 4095, 4096), (3, 4, HIGH | 3, HIGH | 4)):
        model = opened(2)
        model.inodes[0][1] = size
        q, state = request(HIGH | 8, fd, offset, origin), state_of(model)
        yield "dense-data-hole-and-empty-files", q, arena, state, model_result(model, q, arena, state)
    for access, append, fd, command, argument in itertools.product((1, 2, 3), (0, 1024),
            (0, 1, 7, 8, HIGH | 1), (3, 4, HIGH | 3, HIGH | 4),
            (0, 1024, 1027, 2048, 16384, 262144, 8192, HIGH | 1024, U64)):
        model = opened(access=access, append=append, clo=1)
        q, state = request(HIGH | 72, fd, command, argument), state_of(model)
        yield "shared-status-flags-and-explicit-subset", q, arena, state, model_result(model, q, arena, state)
    for generation, append, command, argument in itertools.product((U64 - 1, U64),
            (0, 1024), (3, 4), (0, 1024, 2048)):
        model = opened(2, append=append)
        model.ofds[0][0] = generation
        q, state = request(HIGH | 72, HIGH | 1, HIGH | command, argument), state_of(model)
        yield "status-flags-generation-headroom", q, arena, state, model_result(model, q, arena, state)
    for fd, target, command in itertools.product(
            (0, 1, 2, 4, 7, 8, U64, HIGH, HIGH | 1, HIGH | 4, HIGH | 7),
            (0, 1, 2, 4, 7, 8, U64, HIGH, HIGH | 1, HIGH | 4, HIGH | 7),
            (1027, HIGH | 1027)):
        model = replacement_graph()
        q, state = request(HIGH | 72, fd, command, target), state_of(model)
        yield "query-open-description-identity", q, arena, state, model_result(model, q, arena, state)
    for pin, fd, target in itertools.product((bytes(32), bytes(range(32)), b"\xff" * 32),
            (0, 1, 4, 8), (0, 1, 4, 8)):
        model = replacement_graph()
        for row in model.fds:
            row[0] = U64
        for row in model.ofds:
            row[0] = U64
        for row in model.inodes:
            row[0] = U64
        q, state = request(HIGH | 72, fd, HIGH | 1027, HIGH | target), model.encode() + pin
        yield "query-max-generations-and-unread-pin", q, arena, state, model_result(model, q, arena, state)
    for fd, command, argument in itertools.product((0, 1, 7, 8, U64, HIGH | 1),
            (1, 2, HIGH | 1, HIGH | 2, 0, U64), (0, 1, HIGH | 1, U64)):
        model = opened(clo=1)
        q, state = request(HIGH | 72, fd, command, argument), state_of(model)
        yield "fcntl-low-register-subset", q, arena, state, model_result(model, q, arena, state)
    for fd, command, minimum in itertools.product((0, 1, 7, 8, U64, HIGH | 1),
            (0, 1030, HIGH, HIGH | 1030), (0, 1, 2, 7, 8, U64, HIGH | 2, HIGH | 7)):
        model = opened(clo=1)
        q, state = request(HIGH | 72, fd, command, minimum), state_of(model)
        yield "dupfd-minimum-and-cloexec", q, arena, state, model_result(model, q, arena, state)
    for mask, shared, command, minimum in itertools.product((0, 1, 3, 9, 0x55, 0xaa, 0xfe, 0xff, 0x80),
            (False, True), (0, 1030), (0, 3, 7)):
        model = dupfd_layout(mask, shared)
        fd = next((i for i in range(8) if mask & (1 << i)), 0)
        q, state = request(HIGH | 72, HIGH | fd, HIGH | command, HIGH | minimum), state_of(model)
        yield "dupfd-shared-and-independent-graphs", q, arena, state, model_result(model, q, arena, state)
    for mode, length, active, fd in itertools.product((1, 2, 3),
            (0, 1, 6, 9, 4095, 4096, 4097, U64, 1 << 63, 1 << 32), (0, 1, 2), (0, HIGH | 1, 8)):
        model = opened(access=mode)
        q, state = request(HIGH | 77, fd, length), state_of(model, active)
        code, reply, after = truncate_reference.expected(canonical(q)[:128], REPLY, state)
        assert code == 0
        wanted = get(reply), canonical(q), PAGE + reply, after
        yield "truncate-size-pin-and-fd", q, arena, state, wanted
    for nr, fd in itertools.product((3, 32), (0, 1, 2, 7, 8, HIGH, HIGH | 1, U64)):
        model = opened()
        q, state = request(HIGH | nr, fd), state_of(model)
        yield "lifecycle-results", q, arena, state, model_result(model, q, arena, state)
    for nr, fd, target, flags in itertools.product((33, 292),
            (0, 2, 7, 8, U64, HIGH, HIGH | 2), (0, 1, 2, 4, 7, 8, U64, HIGH | 1),
            (0, 524288, 1, U64, HIGH | 524288)):
        model = replacement_graph()
        q, state = request(HIGH | nr, fd, target, flags), state_of(model)
        yield "replacement-low32-and-error-order", q, arena, state, model_result(model, q, arena, state)
    for nr, relation, field, generation in itertools.product((33, 292),
            ("same-fd", "same-ofd", "vacant", "other-ofd", "last-target-reference"),
            ("source-fd", "target-fd", "source-ofd", "target-ofd"), (U64 - 2, U64 - 1, U64)):
        model = replacement_graph()
        target = {"same-fd": 0, "same-ofd": 1, "vacant": 7, "other-ofd": 2,
                  "last-target-reference": 4}[relation]
        descriptor = 0 if field.startswith("source-") else target
        if field.endswith("-fd"):
            model.fds[descriptor][0] = generation
        else:
            obj = model.fds[descriptor][1]
            if obj is not None:
                model.ofds[obj][0] = generation
        q, state = request(HIGH | nr, HIGH, HIGH | target, HIGH | 524288), state_of(model)
        yield "replacement-generation-and-reference-boundaries", q, arena, state, model_result(model, q, arena, state)
    for nr, flags in itertools.product((2, 257), (0, 1, 2, 3, 512, 514, 1026, 524290, 525826, 65536, HIGH | 2)):
        model = opened()
        user = bytearray(PAGE)
        user[32:38] = b"alpha\0"
        q = (request(HIGH | 257, -100, BASE + 32, flags) if nr == 257 else
             request(HIGH | 2, BASE + 32, flags, HIGH | 0o644, U64))
        state = state_of(model)
        full = bytes(user) + REPLY
        yield "open-namespace-and-flags", q, full, state, model_result(model, q, full, state)
    for nr, access, count, position in itertools.product((0, 1, 17, 18), (1, 2, 3),
            (0, 1, 8), (0, 4, 4095, 4096)):
        model = opened(0, access=access)
        q, state = request(HIGH | nr, HIGH | 1, BASE + 512, count, position), state_of(model)
        yield "four-io-routes", q, arena, state, model_result(model, q, arena, state)
    for first, last, flags in itertools.product((0, 1, 2, 7, 8, HIGH | 1, 0xffffffff),
            (0, 1, 7, 0xffffffff, HIGH | 7), (0, 4, 2, 6, 8, HIGH | 4, 0xffffffff)):
        model = replacement_graph()
        q, state = request(HIGH | 436, first, last, flags), state_of(model)
        yield "close-range-inclusive-low32-and-flags", q, arena, state, model_result(model, q, arena, state)
    for field, generation, last, flags in itertools.product(("fd", "ofd"),
            (U64 - 2, U64 - 1, U64), (0, 1, 2), (0, 4)):
        model = opened()
        assert model.operate(1, 0)[0] == 2
        (model.fds if field == "fd" else model.ofds)[0][0] = generation
        q, state = request(HIGH | 436, 0, last, flags), state_of(model)
        yield "close-range-cumulative-shared-generation", q, arena, state, model_result(model, q, arena, state)
    for nr in (0, 2, 8, 257, 33, 292, 436, 99):
        good = [request(HIGH | nr), arena, state_of(opened())]
        for which, lengths in ((0, (0, 1, 127, 128, 160, 223, 225)),
                               (1, (0, 4096, 4191, 4193)), (2, (0, 8992, 9023, 9025))):
            for length in lengths:
                values = list(good)
                values[which] = (values[which] + b"\xd7" * length)[:length]
                yield "exact-root-shapes", *values, ((-5) & U64, *values)
    good = state_of(opened(access=1), 1)
    for nr, at in itertools.product((0, 1, 17, 18, 8, 72, 77, 3, 32, 33, 257, 292),
            (0, 8, 24, 256, 264, 384, 392, 400, 416, 424, 440, 768, 776, 8992, 9000, 9008, 9016)):
        bad = bytearray(good)
        bad[at] ^= 0x80
        user = bytearray(PAGE)
        user[32:38] = b"alpha\0"
        q = request(HIGH | nr, -100 if nr == 257 else 0,
                    BASE + 32 if nr == 257 else 1 if nr == 72 else 0 if nr == 8 else 7 if nr in (33, 292) else BASE + 512,
                    2 if nr == 257 else 0 if nr in (8, 33, 292) else 1)
        yield "owner-and-pin-corruptions", q, bytes(user) + REPLY, bytes(bad), None
    for nr, pin in itertools.product((33, 292), (bytes(32), bytes(range(32)), b"\xff" * 32)):
        model = replacement_graph()
        state = model.encode() + pin
        q = request(HIGH | nr, HIGH, HIGH | 7, HIGH | 524288)
        yield "replacement-independent-pin-tail", q, arena, state, model_result(model, q, arena, state)
    for at in (0, 8, 24, 256, 264, 384, 392, 400, 416, 424, 440, 768, 776, 8992, 9000, 9008, 9016):
        bad = bytearray(state_of(opened()))
        bad[at] ^= 0x80
        yield "dupfd-graph-and-unread-pin", request(HIGH | 72, 0, 1030, 2), arena, bytes(bad), None
        yield "query-graph-and-unread-pin", request(HIGH | 72, 0, 1027, HIGH | 1), arena, bytes(bad), None
        yield "close-range-graph-and-unread-pin", request(HIGH | 436, 0, 0xffffffff, 0), arena, bytes(bad), None
    for high in highs:
        q = request(high | 999)
        state = bytes((i * 37) % 256 for i in range(9024))
        yield "unsupported-no-state-validation", q, arena, state, ((-38) & U64, canonical(q), arena, state)


def campaign(function, functions, output):
    groups, values, routes = {}, {}, {}
    history, model_calls = [], 0
    for label, q, a, s, modeled in directed():
        expected = baseline(functions, q, a, s)
        if modeled is not None:
            assert expected == modeled, ("independent model / original provider", label,
                                          observations(expected), observations(modeled))
            model_calls += 1
        actual = invoke(function, q, a, s)
        assert actual == expected, (label, observations(actual), observations(expected))
        if len(s) == 9024:
            assert actual[3][8992:] == s[8992:]
        if len(q) == 224 and tuple(map(len, (q, a, s))) == ROOT_SIZES:
            assert actual[1][:4] == q[:4] and actual[1][8:] == q[8:]
            number = signed(get(canonical(q)))
            routes[str(number)] = routes.get(str(number), 0) + 1
        groups[label] = groups.get(label, 0) + 1
        value = str(signed(actual[0]))
        values[value] = values.get(value, 0) + 1
        history.append(dict(group=label, raw_request_sha256=sha(q), before_arena_sha256=sha(a),
                            before_state_sha256=sha(s), **observations(actual)))
    path = output / "directed.json"
    path.write_text(json.dumps(history, sort_keys=True, indent=2) + "\n")
    return dict(calls=len(history), independent_model_calls=model_calls, groups=groups,
                result_counts=values, syscall_counts=routes, history_sha256=sha(path.read_bytes()),
                every_full_root_byte_compared=True, independent_full_root_storage=True,
                all_six_external_canaries_checked_per_call=True, result_bits=64,
                normalized_only_request_bytes_4_through_7=True, pin_tail_preserved=True)


def operations():
    # Each tuple is nr, fd/inode, second, third, fourth. Open's second is flags;
    # I/O second is count; lseek/fcntl retain the actual register meanings.
    rows = [(257, 1, 524290, 0, 0), (72, 0, 1, 0, 0), (32, 0, 0, 0, 0),
            (72, 0, HIGH | 1027, HIGH | 1, 0), (72, 1, 1027, 0, 0),
            (72, 0, 3, 0, 0), (72, 1, 4, 1024, 0), (72, 0, 3, 0, 0),
            (1, 0, 2, 0, 0), (72, 0, 4, 0, 0), (72, 1, 3, 0, 0),
            (8, 0, 0, 0, 0),
            (292, 0, 6, 524288, 0), (72, 6, 1, 0, 0), (33, 0, 6, U64, 0),
            (72, 0, 1027, 6, 0),
            (72, 6, 1, 0, 0), (33, 0, 0, U64, 0), (292, 0, 0, 524288, 0), (3, 6, 0, 0, 0),
            (72, 0, 1030, 7, 0), (72, 7, 1, 0, 0), (77, 7, 2, 0, 0),
            (17, 0, 6, 0, 0), (77, 0, 9, 0, 0), (3, 7, 0, 0, 0),
            (72, 1, 1, 0, 0), (1, 1, 3, 0, 0), (8, 0, 0, 0, 0),
            (0, 1, 6, 0, 0), (18, 1, 3, 0, 2), (17, 0, 9, 0, 0),
            (72, 1, 2, 1, 0), (72, 1, 1, 0, 0),
            (8, 0, (1 << 32) + 13, 0, 0), (8, 1, 0, 1, 0),
            (8, 1, 0, 0, 0), (3, 0, 0, 0, 0), (257, 2, 2, 0, 0),
            (72, 0, 1027, 1, 0), (72, 1, 1027, 0, 0), (72, 1, 1027, 7, 0),
            (292, 1, 6, 524288, 0), (33, 0, 6, U64, 0), (72, 6, 1, 0, 0),
            (33, 1, 0, 0, 0), (33, 1, 6, 0, 0), (3, 6, 0, 0, 0),
            (1, 0, 4, 0, 0), (18, 1, 2, 0, 20), (3, 1, 0, 0, 0),
            (32, 0, 0, 0, 0), (257, 1, 2 | 512, 0, 0), (72, 2, 1, 0, 0),
            (72, 0, 1027, 2, 0),
            (436, 8, 0xffffffff, 0, 0), (436, 6, 5, 0, 0),
            (436, 0, 0xffffffff, 4, 0), (436, 7, 7, 0, 0),
            (436, 0, 0xffffffff, 0, 0), (2, 2, 2 | 1024, 0, 0), (2, 1, 2, 0, 0)]
    rng = random.Random(202612084192)
    for _ in range(220):
        nr = rng.choice((257, 3, 32, 33, 292, 8, 72, 77, 0, 1, 17, 18))
        fd = rng.randrange(10)
        if nr == 257:
            row = (nr, rng.choice((1, 2)), rng.choice((0, 1, 2, 2 | 1024, 2 | 512, 2 | 524288)), 0, 0)
        elif nr == 8:
            row = (nr, fd, rng.choice((0, 1, -1, 6, 32)), rng.choice((0, 1, 2, 3)), 0)
        elif nr == 72:
            row = (nr, fd, rng.choice((0, 1, 2, 1027, 1030)), rng.choice((0, 1, 2, 7, 8, U64, HIGH | 3)), 0)
        elif nr == 77:
            row = (nr, fd, rng.choice((0, 1, 6, 32, 128, -1)), 0, 0)
        elif nr in (33, 292):
            row = (nr, fd, HIGH | rng.randrange(10), rng.choice((0, 524288, HIGH | 524288, 1, U64)), 0)
        elif nr in (0, 1, 17, 18):
            row = (nr, fd, rng.choice((0, 1, 3, 8, 24)), 0, rng.choice((0, 2, 32, 63)))
        else:
            row = (nr, fd, 0, 0, 0)
        rows.append(row)
    return rows


def operation_request(row, user, index):
    nr, fd, second, third, fourth = row
    high = (HIGH, 0x8000000000000000, 0xffffffff00000000, 0)[index % 4]
    page = bytearray(user)
    if nr in (2, 257):
        name = b"alpha\0" if fd == 1 else b"beta\0"
        page[32:38] = b"\0" * 6
        page[32:32 + len(name)] = name
        q = (request(high | nr, HIGH | 0xffffff9c, BASE + 32, HIGH | second, U64, seed=index)
             if nr == 257 else request(high | nr, BASE + 32, HIGH | second, HIGH | 0o644, U64, seed=index))
    elif nr in (0, 1, 17, 18):
        page[512:536] = bytes((index + 17 * i) % 256 for i in range(24))
        q = request(high | nr, HIGH | fd, BASE + 512, second, fourth, seed=index)
    else:
        q = request(high | nr, HIGH | fd, second, third, fourth, seed=index)
    return q, bytes(page)


def interleaved(function, functions, output):
    model = Model()
    state = state_of(model)
    arena = PAGE + REPLY
    subject = Persistent(function, state, arena)
    rows = []
    for index, operation in enumerate(operations()):
        q, user = operation_request(operation, arena[:4096], index)
        before_arena = user + arena[4096:]
        expected = baseline(functions, q, before_arena, state)
        modeled = model_result(model, q, before_arena, state)
        assert expected == modeled, ("persistent model / original", index, operation,
                                      observations(expected), observations(modeled))
        actual = subject.call(q, user)
        assert actual == expected, ("persistent router", index, operation,
                                    observations(actual), observations(expected))
        rows.append(dict(index=index, operation=list(operation), input_request_sha256=sha(q),
                         before_arena_sha256=sha(before_arena), before_state_sha256=sha(state),
                         **observations(actual)))
        _, _, arena, state = actual
    path = output / "interleaved.json"
    path.write_text(json.dumps(rows, sort_keys=True, indent=2) + "\n")
    return dict(calls=len(rows), history_sha256=sha(path.read_bytes()), persistent_same_three_addresses=True,
                independent_object_model_and_original_core_providers=True,
                full64_results_and_complete_storage_checked=True, final_state_sha256=sha(state),
                final_arena_sha256=sha(arena), pin_tail_preserved=True)


def probes():
    state = state_of(opened(clo=1))
    user = bytearray(PAGE)
    user[32:38] = b"alpha\0"
    arena = bytes(user) + REPLY
    rows = {
        "seek-large": request(HIGH | 8, 0, (1 << 32) + 13, 0),
        "seek-42": request(HIGH | 8, 0, 42, 0),
        "read": request(HIGH, 0, BASE + 512, 3),
        "write": request(HIGH | 1, 0, BASE + 512, 3),
        "pread": request(HIGH | 17, 0, BASE + 512, 3, 1),
        "pwrite": request(HIGH | 18, 0, BASE + 512, 3, 1),
        "bad-fd": request(HIGH, 7, BASE + 512, 3),
        "open": request(HIGH | 257, -100, BASE + 32, 2),
        "legacy-open": request(HIGH | 2, BASE + 32, 2, HIGH | 0o644, U64),
        "close-range": request(HIGH | 436, 0, 0xffffffff, 0),
        "close-range-cloexec": request(HIGH | 436, 0, 0xffffffff, HIGH | 4),
        "close-range-invalid": request(HIGH | 436, 2, 1, 0),
        "getfd": request(HIGH | 72, 0, 1, 0),
        "setfd": request(HIGH | 72, 0, 2, 0),
        "getfl": request(HIGH | 72, HIGH | 1, HIGH | 3, 0),
        "setfl": request(HIGH | 72, HIGH | 1, HIGH | 4, 1024),
        "query-alias": request(HIGH | 72, HIGH, HIGH | 1027, HIGH | 1),
        "query-bad-fd": request(HIGH | 72, HIGH, HIGH | 1027, HIGH | 8),
        "seek-data": request(HIGH | 8, HIGH | 1, 2, HIGH | 3),
        "seek-hole": request(HIGH | 8, HIGH | 1, 0, HIGH | 4),
        "dupfd": request(HIGH | 72, 0, 1030, 7),
        "truncate": request(HIGH | 77, 0, 2),
        "truncate-bad-fd": request(HIGH | 77, 7, 2),
        "close": request(HIGH | 3, 0),
        "dup": request(HIGH | 32, 0),
        "dup2": request(HIGH | 33, HIGH, HIGH | 7, U64),
        "dup3": request(HIGH | 292, HIGH, HIGH | 7, HIGH | 524288),
        "replace-bad-fd": request(HIGH | 33, 7, 0, 0),
        "replace-same-fd": request(HIGH | 33, HIGH, HIGH, U64),
        "unsupported": request(HIGH | 999),
        "shape": request(HIGH | 8, 0, 42, 0) + b"!",
    }
    result = {name: (q, arena, state) for name, q in rows.items()}
    result["query-independent"] = request(HIGH | 72, 0, 1027, 4), arena, state_of(replacement_graph())
    result["truncate-active-writer"] = request(HIGH | 77, 0, 2), arena, state_of(opened(), 1)
    return result


class ExactRoot:
    """A true start/end page guard plus every accessible non-payload byte."""

    def __init__(self, raw, end, tag):
        page = mmap.PAGESIZE
        self.size = len(raw)
        self.capacity = max(page, ((self.size + page - 1) // page) * page)
        self.memory = mmap.mmap(-1, self.capacity + 2 * page)
        self.base = C.addressof(C.c_char.from_buffer(self.memory))
        self.offset = self.capacity - self.size if end else 0
        self.pointer = self.base + page + self.offset
        self.canaries = bytes((tag + 23 * i) % 256 for i in range(self.capacity))
        C.memmove(self.base + page, self.canaries, self.capacity)
        C.memmove(self.pointer, raw, self.size)
        protect = C.CDLL(None, use_errno=True).mprotect
        protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        protect.restype = C.c_int
        assert protect(self.base, page, 0) == 0
        assert protect(self.base + page + self.capacity, page, 0) == 0

    def check(self, expected):
        assert len(expected) == self.size
        complete = C.string_at(self.base + mmap.PAGESIZE, self.capacity)
        wanted = self.canaries[:self.offset] + expected + self.canaries[self.offset + self.size:]
        assert complete == wanted, "payload or accessible-page canary differs"

    def close(self):
        self.memory.close()


def fork_check(name, body):
    pid = os.fork()
    if pid == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        try:
            body()
        except BaseException as error:
            os.write(2, (name + ": " + repr(error) + "\n").encode())
            os._exit(91)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (name, status)


def guards(function, functions):
    count = 0
    for name, triple in probes().items():
        expected = baseline(functions, *triple)
        for end in (False, True):
            def body(triple=triple, expected=expected, end=end):
                roots = [ExactRoot(raw, end, 13 + 59 * index) for index, raw in enumerate(triple)]
                try:
                    value = int(function(*(v for root in roots for v in (root.pointer, root.size))))
                    assert value == expected[0]
                    for root, raw in zip(roots, expected[1:]):
                        root.check(raw)
                finally:
                    for root in roots:
                        root.close()
            fork_check("exact-guards:" + name + (":end" if end else ":start"), body)
            count += 1
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    protect.restype = C.c_int
    inaccessible = 0
    for which, lengths in ((0, (0, 128, 223, 225)), (1, (0, 4096, 4191, 4193)), (2, (0, 8992, 9023, 9025))):
        for length in lengths:
            sizes = list(ROOT_SIZES)
            sizes[which] = length
            def body(sizes=sizes):
                memories = [mmap.mmap(-1, 4 * mmap.PAGESIZE) for _ in range(3)]
                pointers = [C.addressof(C.c_char.from_buffer(memory)) for memory in memories]
                try:
                    for pointer in pointers:
                        assert protect(pointer, 4 * mmap.PAGESIZE, 0) == 0
                    assert int(function(*(v for pair in zip(pointers, sizes) for v in pair))) == (-5) & U64
                finally:
                    for memory in memories:
                        memory.close()
            fork_check("inaccessible-shape:" + str(sizes), body)
            inaccessible += 1
    for nr in (999, 0x80000000, 0xffffffff):
        def body(nr=nr):
            q = Root(request(HIGH | nr), 23)
            memories = [mmap.mmap(-1, 4 * mmap.PAGESIZE) for _ in range(2)]
            pointers = [C.addressof(C.c_char.from_buffer(memory)) for memory in memories]
            try:
                for pointer in pointers:
                    assert protect(pointer, 4 * mmap.PAGESIZE, 0) == 0
                assert int(function(q.pointer, 224, pointers[0], 4192, pointers[1], 9024)) == (-38) & U64
                assert q.read() == canonical(request(HIGH | nr))
            finally:
                for memory in memories:
                    memory.close()
        fork_check("unsupported-inaccessible-roots:" + str(nr), body)
    return dict(exact_start_end_calls=count, inaccessible_shape_calls=inaccessible,
                unsupported_inaccessible_arena_state_calls=3,
                true_PROT_NONE_start_and_end_guards=True,
                entire_accessible_pages_and_full64_results_compared=True,
                every_probe_executed_in_separate_child=True)


def raw_syscall():
    libc = C.CDLL(None, use_errno=True)
    function = libc.syscall
    function.restype = C.c_long
    def call(nr, *args):
        C.set_errno(0)
        value = int(function(C.c_long(nr), *(C.c_ulonglong(arg & U64) for arg in args)))
        return -C.get_errno() if value == -1 else value
    return call


def _reap_owned_linux_child(pid):
    """Reap our child before releasing its shared observation resources."""
    try:
        waited, status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return None
    if waited:
        assert waited == pid
        return status
    # A child that we still own cannot have its PID reused before it is reaped.
    # In particular, never signal a PID for which waitpid already gave ECHILD.
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        return os.waitpid(pid, 0)[1]
    except ChildProcessError:
        return None


def linux_campaign(function, output):
    """Use parent-owned inode witnesses and anonymous memory for observation.

    The child executes unchanged UINT_MAX range arguments and may close every
    descriptor. Its reporting and synchronization never reopen a subject FD.
    """
    import fcntl
    report_path = output / "linux.json"
    model = Model()
    with tempfile.TemporaryDirectory(prefix="linux-files-", dir=output) as temporary:
        directory = Path(temporary)
        for index, name in enumerate(("alpha", "beta")):
            inode = model.inodes[index]
            (directory / name).write_bytes(bytes(inode[2][:inode[1]]))
        witness = []
        for name in ("alpha", "beta"):
            low = os.open(directory / name, os.O_RDONLY)
            witness.append(fcntl.fcntl(low, fcntl.F_DUPFD_CLOEXEC, 64))
            os.close(low)
        report_memory = mmap.mmap(-1, 1 << 20)
        slot_size = 8 + 8193
        snapshot = mmap.mmap(-1, 2 * slot_size)
        context = multiprocessing.get_context("fork")
        ready, observed, finished = (context.Event() for _ in range(3))
        raw = raw_syscall()
        paths = {inode: C.create_string_buffer(os.fsencode(directory / name))
                 for inode, name in ((1, "alpha"), (2, "beta"))}
        # Sparse host extents have no dense RAM-file equivalence. Directed
        # DATA/HOLE checks remain separate; this history uses invalid whence 5.
        rows_to_run = [(nr, fd, second, 5 if nr == 8 and third == 3 else third, fourth)
                       for nr, fd, second, third, fourth in operations()]
        pid = os.fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            rows = []
            result = dict(status="FAIL", linux_release=os.uname().release, rows=rows)
            try:
                for descriptor in (*range(8), *witness):
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                resource.setrlimit(resource.RLIMIT_NOFILE, (8, hard))
                state, arena = state_of(model), PAGE + REPLY
                subject = Persistent(function, state, arena)
                checks = 0
                contents = []
                for index, operation in enumerate(rows_to_run):
                    nr, fd, second, third, fourth = operation
                    q, user = operation_request(operation, arena[:4096], index)
                    before_arena = user + arena[4096:]
                    expected = model_result(model, q, before_arena, state)
                    actual = subject.call(q, user)
                    assert actual == expected, ("Linux campaign independent model", index, operation,
                                                observations(actual), observations(expected))
                    high_nr = get(q)
                    linux_user = Root(user, 151)
                    if nr == 257:
                        real = raw(high_nr, get(q, 24), C.addressof(paths[fd]), get(q, 40), get(q, 64))
                    elif nr == 2:
                        real = raw(high_nr, C.addressof(paths[fd]), get(q, 32), get(q, 40))
                    elif nr in (0, 1, 17, 18):
                        real = raw(high_nr, get(q, 24), linux_user.pointer + 512, get(q, 40), get(q, 64))
                    elif nr in (8, 72, 33, 292, 436):
                        real = raw(high_nr, get(q, 24), get(q, 32), get(q, 40))
                    elif nr == 77:
                        real = raw(high_nr, get(q, 24), get(q, 32))
                    else:
                        real = raw(high_nr, get(q, 24))
                    assert real == signed(actual[0]), ("Linux full64 result", index, operation, real, signed(actual[0]))
                    assert linux_user.read() == actual[2][:4096], ("Linux complete user page", index)
                    ready.set()
                    assert observed.wait(30), "parent inode observation timed out"
                    observed.clear()
                    contents = []
                    for inode_index, inode in enumerate(model.inodes):
                        offset = inode_index * slot_size
                        size = struct.unpack_from("<Q", snapshot, offset)[0]
                        assert size == inode[1] and size < 8193, ("Linux file size", index, inode_index, size)
                        content = snapshot[offset + 8:offset + 8 + size]
                        assert content == bytes(inode[2][:inode[1]]), ("Linux whole file", index, inode_index)
                        contents.append(content)
                    for descriptor, entry in enumerate(model.fds):
                        if entry[1] is not None:
                            assert raw(8, descriptor, 0, 1) == model.ofds[entry[1]][2]
                            assert raw(72, descriptor, 1, 0) == int(entry[2])
                        else:
                            assert raw(8, descriptor, 0, 1) == -9
                            assert raw(72, descriptor, 1, 0) == -9
                        checks += 2
                    rows.append(dict(index=index, operation=list(operation), linux_result=real,
                                     raw_number_u64=high_nr, **observations(actual)))
                    _, _, arena, state = actual
                result.update(status="PASS", calls=len(rows), verification_syscalls=checks,
                              real_fd_limit=8, same_lowest_fd_numbers=True,
                              all_routes_in_one_process=True, persistent_same_three_addresses=True,
                              entire_user_pages_both_inodes_all_live_cursors_and_flags=True,
                              raw_high_rax_syscalls=True, final_state_sha256=sha(state),
                              lseek_whence_profile=[0, 1, 2, 5],
                              ftruncate_nonnegative_lengths_at_most=4096,
                              sparse_host_extent_equivalence_not_claimed=True,
                              anonymous_shared_memory_reporting=True,
                              parent_inode_observer_after_each_call=True,
                              unchanged_close_range_arguments=True,
                              no_subject_observer_fd_reopening=True,
                              final_files_sha256=[sha(content) for content in contents])
            except BaseException as error:
                result["error"] = repr(error)
            payload = json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"
            assert len(payload) + 8 <= len(report_memory)
            report_memory[8:8 + len(payload)] = payload
            struct.pack_into("<Q", report_memory, 0, len(payload))
            finished.set()
            os._exit(0 if result["status"] == "PASS" else 91)
        status = None
        deadline = time.monotonic() + 35
        try:
            while not finished.is_set():
                if ready.wait(0.1):
                    for inode_index, descriptor in enumerate(witness):
                        content = os.pread(descriptor, 8193, 0)
                        offset = inode_index * slot_size
                        struct.pack_into("<Q", snapshot, offset, os.fstat(descriptor).st_size)
                        snapshot[offset + 8:offset + slot_size] = content + bytes(8193 - len(content))
                    ready.clear()
                    observed.set()
                    deadline = time.monotonic() + 35
                waited, candidate_status = os.waitpid(pid, os.WNOHANG)
                if waited:
                    status = candidate_status
                    break
                assert time.monotonic() <= deadline, "Linux child stopped reporting progress"
            if status is None:
                _, status = os.waitpid(pid, 0)
            size = struct.unpack_from("<Q", report_memory, 0)[0]
            assert 0 < size <= len(report_memory) - 8, ("missing Linux report", status)
            report_path.write_bytes(report_memory[8:8 + size])
        except BaseException as failure:
            if status is None:
                try:
                    status = _reap_owned_linux_child(pid)
                except BaseException as cleanup_failure:
                    failure.add_note("Linux child cleanup failed: " + repr(cleanup_failure))
            raise
        finally:
            for descriptor in witness:
                os.close(descriptor)
            report_memory.close()
            snapshot.close()
        record = json.loads(report_path.read_bytes())
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 and record["status"] == "PASS", record.get("error", status)
    return {**{key: value for key, value in record.items() if key != "rows"},
            "history_sha256": sha(report_path.read_bytes())}


def linux_parent_failure_controls(function, output):
    """Exercise real fork/native/Linux work before a parent observer EIO."""
    first_operation = operations()[0]
    assert first_operation == (257, 1, 524290, 0, 0), first_operation
    real_fork, real_pread = os.fork, os.pread
    real_cleanup = _reap_owned_linux_child
    rows = []
    for cleanup_enabled in (True, False):
        label = "reap-on-parent-error" if cleanup_enabled else "cleanup-omitted-control"
        case_output = output / label
        case_output.mkdir()
        children, reads, ownership = [], [], []
        injected = OSError(errno.EIO, "injected parent inode witness failure")
        caught = None

        def tracked_fork():
            pid = real_fork()
            if pid > 0:
                children.append(pid)
            return pid

        def failing_pread(descriptor, size, offset):
            # The parent can reach this only after the child has compared the
            # actual compiled router/model result and the first real syscall.
            reads.append((descriptor, size, offset))
            raise injected

        def omitted_cleanup(pid):
            return None

        try:
            os.fork, os.pread = tracked_fork, failing_pread
            if not cleanup_enabled:
                globals()["_reap_owned_linux_child"] = omitted_cleanup
            try:
                linux_campaign(function, case_output)
            except BaseException as failure:
                caught = failure
        finally:
            os.fork, os.pread = real_fork, real_pread
            globals()["_reap_owned_linux_child"] = real_cleanup
            # The checker must clean up even when the production cleanup is
            # deliberately omitted or an assertion below will reject the run.
            for child in children:
                entry = dict(child_pid=child)
                try:
                    try:
                        waited, status = os.waitpid(child, os.WNOHANG)
                    except ChildProcessError as failure:
                        entry.update(before_checker="ECHILD", errno=failure.errno,
                                     reaped_before_checker=True)
                    else:
                        entry.update(before_checker="running" if waited == 0 else "exited",
                                     reaped_before_checker=False, checker_wait_status=status)
                finally:
                    real_cleanup(child)
                try:
                    os.waitpid(child, os.WNOHANG)
                except ChildProcessError as failure:
                    entry["final_wait_errno"] = failure.errno
                ownership.append(entry)

        assert caught is injected, (label, "original exception was not preserved", repr(caught))
        assert len(children) == 1 and len(reads) == 1, (label, children, reads)
        assert ownership[0]["reaped_before_checker"] == cleanup_enabled, (label, ownership)
        assert ownership[0].get("final_wait_errno") == errno.ECHILD, (label, ownership)
        rows.append(dict(name=label, status="PASS" if cleanup_enabled else "DETECTED",
                         original_exception_identity_preserved=True, injected_errno=errno.EIO,
                         real_fork_count=len(children), parent_pread_failures=len(reads),
                         first_completed_native_and_linux_operation=list(first_operation),
                         first_native_model_and_raw_linux_comparisons_passed=True,
                         cleanup_omission_detected=not cleanup_enabled,
                         all_children_reaped=True, child_lifecycle=ownership))
    record = dict(status="PASS", real_fork_cases=len(rows), cleanup_omitted_controls_detected=1,
                  actual_compiled_native_router_used=True, all_children_reaped=True,
                  native_hia_control_credit=0, cases=rows)
    path = output / "host-supervisor-controls.json"
    path.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    return {**record, "report_sha256": sha(path.read_bytes())}


def control_sources():
    source = build.SOURCE.read_bytes()
    def replace(old, new):
        old, new = old.encode(), new.encode()
        assert source.count(old) == 1, old
        return source.replace(old, new)
    return {
        "truncate-full64-reply": (replace("  ret(result_value)",
            '  truncated:u32 = int.cast(result_value) {"mode":"wrap"}\n'
            '  wrong:u64 = int.cast(truncated) {"mode":"wrap"}\n  ret(wrong)'), "seek-large"),
        "transport-status-as-result": (replace("  branch seeking_okay result(seek_route_a) malformed()",
            '  status_value:u64 = int.cast(seeking_code) {"mode":"wrap"}\n  ret(status_value)'), "seek-42"),
        "zero-extended-errno": (replace('high_ones:u64 = const() {"value":18446744069414584320}',
            'high_ones:u64 = const() {"value":0}'), "bad-fd"),
        "skip-low32-normalization": (replace('first_high:usize = const() {"value":4}',
            'first_high:usize = const() {"value":8}'), "getfd"),
        "wrong-reply-result-offset": (replace('result_at:usize = const() {"value":4096}',
            'result_at:usize = const() {"value":4097}'), "seek-42"),
        "reply-overlaps-user": (replace('scalar_reply_at:usize = const() {"value":4096}',
            'scalar_reply_at:usize = const() {"value":4095}'), "setfd"),
        "pass-pin-to-scalar": (replace('scalar_state_size:usize = const() {"value":8992}',
            'scalar_state_size:usize = const() {"value":9024}'), "getfd"),
        "omit-dense-seek": (replace('lseek:u64 = const() {"value":8}',
            'lseek:u64 = const() {"value":9}'), "seek-data"),
        "getfl-to-legacy-fcntl": (replace('command_get:u64 = const() {"value":3}',
            'command_get:u64 = const() {"value":1}'), "getfl"),
        "setfl-to-legacy-fcntl": (replace('command_set:u64 = const() {"value":4}',
            'command_set:u64 = const() {"value":5}'), "setfl"),
        "pass-pin-to-status-flags": (replace('status_state_size:usize = const() {"value":8992}',
            'status_state_size:usize = const() {"value":9024}'), "getfl"),
        "pass-pin-to-dense-seek": (replace('seeking_state_size:usize = const() {"value":8992}',
            'seeking_state_size:usize = const() {"value":9024}'), "seek-hole"),
        "omit-description-query": (replace('query_command_value:u64 = const() {"value":1027}',
            'query_command_value:u64 = const() {"value":1028}'), "query-alias"),
        "pass-pin-to-description-query": (replace('querying_state_size:usize = const() {"value":8992}',
            'querying_state_size:usize = const() {"value":9024}'), "query-alias"),
        "query-status-as-result": (replace('  branch querying_okay result(query_route_a) malformed()',
            '  query_transport:u64 = int.cast(querying_code) {"mode":"wrap"}\n  ret(query_transport)'), "query-alias"),
        "query-reply-overlaps-user": (replace('querying_reply_at:usize = const() {"value":4096}',
            'querying_reply_at:usize = const() {"value":4095}'), "query-alias"),
        "clobber-pin-tail": (replace('  io_result:u64 = call(io_code) {"function":"unified_signed_u32"}',
            '  pin_at:usize = const() {"value":8992}\n  pin_zero:u8 = const() {"value":0}\n'
            '  _ = buffer.store(io_s,pin_at,pin_zero)\n'
            '  io_result:u64 = call(io_code) {"function":"unified_signed_u32"}'), "read"),
        "omit-pwrite": (replace('pwrite:u64 = const() {"value":18}', 'pwrite:u64 = const() {"value":19}'), "pwrite"),
        "omit-open": (replace('openat:u64 = const() {"value":257}', 'openat:u64 = const() {"value":258}'), "open"),
        "omit-legacy-open": (replace('legacy_open:u64 = const() {"value":2}', 'legacy_open:u64 = const() {"value":4}'), "legacy-open"),
        "omit-close-range": (replace('close_range:u64 = const() {"value":436}', 'close_range:u64 = const() {"value":437}'), "close-range"),
        "pass-pin-to-close-range": (replace('closing_state_size:usize = const() {"value":8992}',
            'closing_state_size:usize = const() {"value":9024}'), "close-range"),
        "close-range-status-as-result": (replace('  branch closing_okay result(close_route_a) malformed()',
            '  close_status:u64 = int.cast(closing_code) {"mode":"wrap"}\n  ret(close_status)'), "close-range-invalid"),
        "omit-dup": (replace('dup:u64 = const() {"value":32}', 'dup:u64 = const() {"value":33}'), "dup"),
        "skip-request-shape": (replace('request_exact:bool = compare.eq(request_length,request_size)',
            'request_exact:bool = const() {"value":true}'), "shape"),
        "omit-ftruncate": (replace('ftruncate:u64 = const() {"value":77}',
            'ftruncate:u64 = const() {"value":78}'), "truncate"),
        "truncate-status-as-result": (replace('  branch truncating_okay result(truncating_a) malformed()',
            '  status_result:u64 = int.cast(truncating_code) {"mode":"wrap"}\n  ret(status_result)'), "truncate-bad-fd"),
        "truncate-drop-pin-check": (replace('  truncating_code:u32 = call(truncating_request,truncating_reply,truncating_s) {"function":"vfs_truncate_syscalls"}',
            '  truncating_state_size:usize = const() {"value":8992}\n'
            '  truncating_state:mutbuf = borrow.mut_range(truncating_s,truncating_zero,truncating_state_size)\n'
            '  truncating_code:u32 = call(truncating_request,truncating_reply,truncating_state) {"function":"vfs_truncate_syscalls"}\n'
            '  _ = loan.end(truncating_state)'), "truncate-active-writer"),
        "dupfd-to-lifecycle": (replace('block scalar(route_q:mutbuf,route_a:mutbuf,route_s:mutbuf)',
            'block scalar(misroute_q:mutbuf,misroute_a:mutbuf,misroute_s:mutbuf)\n'
            '  misroute_at:usize = const() {"value":32}\n'
            '  misroute_raw:u64 = call(misroute_q,misroute_at) {"function":"unified_read_u64"}\n'
            '  misroute_mask:u64 = const() {"value":4294967295}\n'
            '  misroute_command:u64 = bit.and(misroute_raw,misroute_mask)\n'
            '  misroute_zero:u64 = const() {"value":0}\n'
            '  misroute_clo:u64 = const() {"value":1030}\n'
            '  misroute_plain:bool = compare.eq(misroute_command,misroute_zero)\n'
            '  misroute_tagged:bool = compare.eq(misroute_command,misroute_clo)\n'
            '  misroute_wrong:bool = bool.or(misroute_plain,misroute_tagged)\n'
            '  branch misroute_wrong lifecycle(misroute_q,misroute_a,misroute_s) original_scalar(misroute_q,misroute_a,misroute_s)\n'
            'block original_scalar(route_q:mutbuf,route_a:mutbuf,route_s:mutbuf)'), "dupfd"),
        "omit-dup2": (replace('dup2:u64 = const() {"value":33}',
            'dup2:u64 = const() {"value":34}'), "dup2"),
        "omit-dup3": (replace('dup3:u64 = const() {"value":292}',
            'dup3:u64 = const() {"value":293}'), "dup3"),
        "pass-pin-to-replacement": (replace('replacing_state_size:usize = const() {"value":8992}',
            'replacing_state_size:usize = const() {"value":9024}'), "dup3"),
        "replacement-status-as-result": (replace('  branch replacing_okay result(replacing_a) malformed()',
            '  replacement_status:u64 = int.cast(replacing_code) {"mode":"wrap"}\n  ret(replacement_status)'), "replace-bad-fd"),
    }


def compile_error_sources():
    source = build.SOURCE.read_bytes()
    def replace(old, new):
        old, new = old.encode(), new.encode()
        assert source.count(old) == 1, old
        return source.replace(old, new)
    return {
        "live-parent-read": replace("  _ = loan.end(scalar_reply)",
            "  illegal:u8 = buffer.load(route_a,scalar_reply_at)\n  _ = loan.end(scalar_reply)"),
        "ended-subview-read": replace("  _ = loan.end(scalar_reply)",
            "  _ = loan.end(scalar_reply)\n  illegal:u8 = buffer.load(scalar_reply,scalar_zero)"),
        "parallel-same-root-loan": replace("  io_user:mutbuf = borrow.mut_range(io_a,io_zero,io_user_size)",
            "  io_user:mutbuf = borrow.mut_range(io_a,io_zero,io_user_size)\n"
            "  illegal:mutbuf = borrow.mut_range(io_a,io_user_size,io_zero)\n  _ = loan.end(illegal)"),
        "write-through-read-subview": replace("  io_request:readbuf = borrow.read_range(io_q,io_zero,io_request_size)",
            "  io_request:readbuf = borrow.read_range(io_q,io_zero,io_request_size)\n"
            '  illegal_byte:u8 = const() {"value":0}\n  _ = buffer.store(io_request,io_zero,illegal_byte)'),
        "unclosed-loan": replace("  _ = loan.end(io_user)\n", ""),
    }


def controls(args, native, function, functions, output):
    directory = output / "controls"
    directory.mkdir()
    objects = [Path(path) for path in native["object_paths"][:-1]]
    expected_objects = [native["io_provider_build"]["objects"][name]["object_sha256"]
                        for name in ("router", "sequential", "positional")]
    expected_objects += [native["objects"][name]["object_sha256"]
                         for name in (*build.PROVIDERS, *build.ADAPTERS)]
    vector_objects = native["iovec_provider_build"]
    assert len(vector_objects["object_paths"]) == len(vector_objects["object_sha256"]) == 4
    vector_start = 3 + len(build.PROVIDERS) + len(build.ADAPTERS)
    assert objects[vector_start:vector_start + 4] == [Path(path) for path in vector_objects["object_paths"]]
    expected_objects += vector_objects["object_sha256"]
    positional_paths = native["preadv_added_object_paths"]
    positional_hashes = native["preadv_added_object_sha256"]
    assert len(positional_paths) == len(positional_hashes) == 2
    assert objects[vector_start + 4:vector_start + 6] == [Path(path) for path in positional_paths]
    expected_objects += positional_hashes
    v2_paths = native["preadv2_added_object_paths"]
    v2_hashes = native["preadv2_added_object_sha256"]
    assert len(v2_paths) == len(v2_hashes) == 2
    assert objects[vector_start + 6:] == [Path(path) for path in v2_paths]
    expected_objects += v2_hashes
    assert len(objects) == vector_start + 4 + 2 + 2
    assert [sha(path.read_bytes()) for path in objects] == expected_objects
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    rows, libraries = [], []
    for name, (source, probe) in control_sources().items():
        target = directory / name
        target.mkdir()
        compiled = build.strict.compile_twice(compiler, target, "control", source)
        linked = build.admit_and_link(args.core_compiler, target, objects + [Path(compiled["path"])],
                    expected_object_sha256=expected_objects + [compiled["object_sha256"]])
        library, candidate, receipt = load_checked(linked["linked"]["path"])
        libraries.append(library)
        triple = probes()[probe]
        expected = baseline(functions, *triple)
        assert invoke(function, *triple) == expected, name
        actual = invoke(candidate, *triple)
        assert actual != expected, ("negative control survived", name)
        row = dict(name=name, probe=probe, status="DETECTED", production=False,
                   source_sha256=sha(source), compiled=compiled, linked=linked, loaded=receipt,
                   expected=observations(expected), actual=observations(actual),
                   differing_fields=[label for label, left, right in zip(("result_u64", "request", "arena", "state"),
                                                                       actual, expected) if left != right],
                   normal_return=True)
        (target / "report.json").write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
        rows.append({key: row[key] for key in ("name", "probe", "status", "source_sha256", "differing_fields", "normal_return")})
    errors = []
    for name, source in compile_error_sources().items():
        target = directory / ("rejected-" + name)
        target.mkdir()
        (target / "source.hepta").write_bytes(source)
        runs = []
        for index in range(2):
            result = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, capture_output=True, timeout=60)
            (target / f"compile-{index}.stdout").write_bytes(result.stdout)
            (target / f"compile-{index}.stderr").write_bytes(result.stderr)
            assert result.returncode == 2 and not result.stdout, (name, result.returncode)
            runs.append(dict(exit=result.returncode, stdout_sha256=sha(result.stdout), stderr_sha256=sha(result.stderr)))
        assert runs[0] == runs[1]
        errors.append(dict(name=name, source_sha256=sha(source), status="REJECTED", runs=runs))
    assert [sha(path.read_bytes()) for path in objects] == expected_objects
    return dict(compiled_normal_return_controls=len(rows), compile_error_controls=len(errors),
                retained_provider_inputs_bound_to_original_compile_receipts=True,
                compile_rejections_require_exit_2_and_empty_stdout=True,
                all_runtime_controls_detected=True, all_invalid_loan_controls_rejected=True,
                runtime=rows, compile_errors=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-linux-vfs-dispatch-host.v1", status="FAIL",
                  full_linux_acceptance="HOLD", guest_executions=0, result_bits=64,
                  root_sizes=list(ROOT_SIZES), external_buffers_must_be_disjoint=True)
    paths = {Path(__file__).resolve(), support.ROOT / "src/x86_linux_vfs_dispatch.hepta",
             *build.vectors.source_paths(), *build.positional_vectors.source_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    report["source_inputs"] = frozen
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    try:
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        native = build.build_bundle(args.compiler_dir / "compiler-rebuilt-2",
                                    args.views_compiler_dir / "compiler-rebuilt-2",
                                    args.core_compiler, output / "native",
                                    disjoint_compiler_dir=args.disjoint_compiler_dir)
        report["build"] = native
        library, function, receipt = load_checked(native["linked"]["path"])
        report["loaded_router"] = receipt
        functions, receipts, libraries = support.originals(args.core_compiler, output / "originals")
        report["original_core_providers"] = receipts
        save()
        report["directed"] = campaign(function, functions, output)
        report["interleaved"] = interleaved(function, functions, output)
        save()
        report["guards"] = guards(function, functions)
        report["linux"] = linux_campaign(function, output)
        report["host_supervisor_controls"] = linux_parent_failure_controls(function, output)
        report["controls"] = controls(args, native, function, functions, output)
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        _, _, final_loaded = load_checked(native["linked"]["path"])
        assert final_loaded == receipt
        report.update(status="PASS", all_source_and_loaded_text_inputs_reread=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ("status", "directed", "interleaved", "guards", "linux", "host_supervisor_controls", "controls")}, sort_keys=True))


if __name__ == "__main__":
    main()
