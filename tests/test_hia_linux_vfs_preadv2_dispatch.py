#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify per-call RWF and current-position vectors through the common HIA entry."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_linux_vfs_dispatch as build
import test_hia_linux_vfs_dispatch as existing
import test_hia_linux_vfs_preadv_dispatch as previous
import test_x86_vfs_preadv2_syscalls as standalone
import vfs_native_iovec_support as sequential
import vfs_native_preadv_support as positional
import vfs_native_preadv2_support as rwf
import vfs_unified_dispatch_support as common
from vfs_unified_dispatch_support import (
    BASE, HIGH, U64, PAGE, REPLY, Root, Model, canonical, get, invoke,
    load_checked, model_result, request, state_of,
)

ARENA_SIZES = (4192, 33264, 33272, 33288)
ARENA_SIZE = 33288
sha = build.sha
RecordedCall = previous.RecordedCall
verify_recording = previous.verify_recording
json_file = previous.json_file


def tail(length, seed=0):
    return bytes((i * 19 + seed * 31 + 173) & 255 for i in range(length))


def reference(oracles, q, arena, state):
    """Python routing with exact old views and independently compiled providers."""
    if len(q) != 224 or len(arena) not in ARENA_SIZES or len(state) != 9024:
        return (-5) & U64, q, arena, state
    q = canonical(q)
    nr = get(q)
    route = {19: ("vector", 33264), 20: ("vector", 33264),
             295: ("positional", 33272), 296: ("positional", 33272),
             327: ("rwf", ARENA_SIZE), 328: ("rwf", ARENA_SIZE)}
    if nr in route:
        name, size = route[nr]
        if len(arena) < size:
            return (-5) & U64, q, arena, state
        provider = {"vector": sequential, "positional": positional, "rwf": rwf}[name]
        rc, after_q, after_arena, after_state = provider.reference(
            oracles[name], q, arena[:size], state)
        return rc & U64, after_q, after_arena + arena[size:], after_state
    rc, after_q, after_arena, after_state = common.baseline(
        oracles["old"], q, arena[:4192], state)
    return rc, after_q, after_arena + arena[4192:], after_state


def checked(function, oracles, before, group, name, rows):
    expected = reference(oracles, *before)
    actual = invoke(function, *before)
    assert actual == expected, (
        group, name, existing.observations(actual), existing.observations(expected))
    previous.observe(rows, group, name, before, actual)
    return actual


def canonical_case(spec, seed=0, high=HIGH):
    model, q, arena, state = rwf.spec_case(spec, seed)
    q = rwf.with_word(q, 0, get(q) | high)
    return model, q, arena, state


def rwf_campaign(function, oracles, rows):
    groups = {}
    for group, specifications in (("directed", rwf.cases()),
                                  ("random", rwf.random_cases()),
                                  ("pin", rwf.pin_cases())):
        calls = 0
        for index, spec in enumerate(specifications):
            for high in (0, HIGH):
                model, q, arena, state = canonical_case(spec, index, high)
                wanted, user = rwf.expected(model, canonical(q), arena, state)
                actual = checked(function, oracles, (q, arena, state), "rwf-" + group,
                                 spec["name"] + ":" + str(high), rows)
                assert (actual[0], actual[2][:4096], actual[3]) == (
                    wanted & U64, user, model.encode() + state[8992:]), spec["name"]
                assert actual[1] == canonical(q)
                assert actual[2][4096:4192] == arena[4096:4192]
                assert actual[3][:384] == state[:384]
                for slot in range(8):
                    at = 384 + slot * 48
                    assert actual[3][at + 8:at + 16] == state[at + 8:at + 16]
                    assert actual[3][at + 24:at + 48] == state[at + 24:at + 48]
                if get(q, 64) != U64:
                    assert actual[3][:768] == state[:768]
                    if spec["op"] == 0:
                        assert actual[3] == state
                elif spec["op"] == 0:
                    assert actual[3][768:] == state[768:]
                if wanted <= 0:
                    assert actual[2][:4096] == arena[:4096] and actual[3] == state
                calls += 1
        groups[group] = dict(specifications=len(specifications), calls=calls)
    return dict(calls=sum(row["calls"] for row in groups.values()), groups=groups,
                all_512_low_flag_combinations=True, current_and_explicit_positions=True,
                independent_visible_object_model=True, all_scratch_matches_core_providers=True,
                descriptor_identity_and_ofd_flags_preserved=True,
                complete_full64_return_and_raw_number_normalization=True)


def legacy_vectors(function, oracles, rows):
    groups = {}
    for name, module, base_size, numbers, sizes in (
        ("positional", positional, 33272, (295, 296), (33272, ARENA_SIZE)),
        ("vector", sequential, 33264, (19, 20), (33264, 33272, ARENA_SIZE)),
    ):
        specifications = module.cases() + module.random_cases()
        if name == "positional":
            specifications += module.pin_cases()
        calls = 0
        for index, spec in enumerate(specifications):
            for size in sizes:
                for high in (0, HIGH):
                    if name == "positional":
                        model, q, arena, state = positional.spec_case(spec, index)
                        q = rwf.with_word(q, 0, get(q) | high)
                        wanted, user = positional.expected(model, canonical(q), arena, state)
                    else:
                        page, pointer, count = sequential.materialize(spec)
                        model = sequential.initial(spec)
                        state = state_of(model)
                        q = request(high | numbers[spec["op"]], spec.get("fd", 0),
                                    pointer, count, seed=index)
                        arena = sequential.arena(page, index)
                        wanted, user = sequential.operate(
                            model, spec["op"], spec.get("fd", 0), page, pointer, count, BASE)
                    arena += tail(size - base_size, index)
                    actual = checked(function, oracles, (q, arena, state), "legacy-" + name,
                                     spec["name"] + ":" + str(size) + ":" + str(high), rows)
                    assert (actual[0], actual[2][:4096], actual[3]) == (
                        wanted & U64, user, model.encode() + state[8992:])
                    assert actual[2][base_size:] == arena[base_size:], (
                        name, spec["name"], "old provider overwrote additional tail")
                    if name == "positional":
                        assert actual[3][:768] == state[:768]
                    calls += 1
        groups[name] = dict(calls=calls, specifications=len(specifications), arena_sizes=list(sizes))
    return dict(calls=sum(row["calls"] for row in groups.values()), groups=groups,
                exact_legacy_child_views=True, every_extra_scratch_byte_preserved=True,
                independent_visible_and_complete_private_models=True)


def legacy_scalar_routes(function, oracles, rows):
    calls = 0
    for index, (group, q, arena, state, modeled) in enumerate(existing.directed()):
        if tuple(map(len, (q, arena, state))) != common.ROOT_SIZES:
            continue
        wanted = common.baseline(oracles["old"], q, arena, state)
        if modeled is not None:
            assert wanted == modeled, group
        for size in ARENA_SIZES:
            suffix = tail(size - 4192, index)
            before = q, arena + suffix, state
            expected = wanted[0], wanted[1], wanted[2] + suffix, wanted[3]
            actual = invoke(function, *before)
            assert actual == expected, (group, size, existing.observations(actual))
            previous.observe(rows, "legacy-scalar", f"{index}:{group}:{size}", before, actual)
            calls += 1
    return dict(calls=calls, arena_sizes=list(ARENA_SIZES), complete_original_results=True,
                full64_seek_and_errno=True, every_extra_scratch_byte_preserved=True)


def shapes(function, oracles, rows):
    _, q, arena, state = rwf.spec_case(dict(op=0, vectors=[(rwf.rel(768), 2)]))
    calls = 0
    invalid = ((223, ARENA_SIZE, 9024), (225, ARENA_SIZE, 9024),
               (224, 4191, 9024), (224, 4193, 9024),
               (224, 33263, 9024), (224, 33265, 9024),
               (224, 33271, 9024), (224, 33273, 9024),
               (224, 33287, 9024), (224, 33289, 9024),
               (224, ARENA_SIZE, 9023), (224, ARENA_SIZE, 9025))
    for nr in (19, 20, 295, 296, 327, 328):
        raw_q = request(HIGH | nr, 0, BASE, 1)
        for sizes in (*invalid, *((224, size, 9024) for size in ARENA_SIZES)):
            before = tuple(raw[:size].ljust(size, b"\xa5")
                           for raw, size in zip((raw_q, arena, state), sizes))
            checked(function, oracles, before, "shape", f"{nr}:{sizes}", rows)
            calls += 1
    for name, q, a, s in rwf.malformed_cases():
        checked(function, oracles, (q, a, s), "malformed", name, rows)
        calls += 1
    for nr in (59, 60, 326, 329, 0x40000147, 0x80000000, 0xffffffff):
        for size in ARENA_SIZES:
            raw_q = request(HIGH | nr)
            before = raw_q, arena[:size], state
            actual = checked(function, oracles, before, "unsupported", f"{nr}:{size}", rows)
            assert actual == ((-38) & U64, canonical(raw_q), before[1], state)
            calls += 1
    for nr in (327, 328):
        for high in (0x8000000000000000, 0xffffffff00000000):
            _, q, a, s = canonical_case(dict(op=nr - 327, vectors=[], count=0), high=high)
            checked(function, oracles, (q, a, s), "high-number", f"{nr}:{high}", rows)
            calls += 1
    return dict(calls=calls, exact_four_arena_shapes=True,
                short_routes_refused_before_provider_access=True,
                complete_malformed_graph_and_execution_pin_observations=True)


def mixed_steps():
    return [
        dict(nr=257, fd=-100, second=BASE + 32, third=2),
        dict(nr=32, fd=0), dict(nr=2, fd=BASE + 32, second=2),
        dict(nr=327, fd=1, vectors=[(768, 2), (1024, 2)], offset=U64),
        dict(nr=8, fd=0, second=0, third=1),
        dict(nr=328, fd=1, vectors=[(768, 2), (1024, 1)], offset=9, data=b"XYZ"),
        dict(nr=295, fd=2, vectors=[(768, 2), (1024, 2)], offset=8),
        dict(nr=72, fd=0, second=4, third=1024),
        dict(nr=328, fd=1, vectors=[(768, 2)], offset=0, rw_flags=32, data=b"AB"),
        dict(nr=8, fd=1, second=0, third=1),
        dict(nr=328, fd=0, vectors=[(768, 2)], offset=U64, rw_flags=32, data=b"CD"),
        dict(nr=328, fd=2, vectors=[(768, 2)], offset=U64, rw_flags=16, data=b"EF"),
        dict(nr=8, fd=2, second=0, third=1),
        dict(nr=327, fd=0, vectors=[(768, 3)], offset=0, rw_flags=1 << 32),
        dict(nr=19, fd=1, vectors=[(768, 2), (1024, 2)]),
        dict(nr=296, fd=2, vectors=[(768, 2)], offset=1, data=b"GH"),
        dict(nr=20, fd=1, vectors=[(768, 1)], data=b"I"),
        dict(nr=327, fd=2, vectors=[(768, 2)], offset=U64, rw_flags=512),
        dict(nr=328, fd=0, pointer=U64, count=0, offset=U64, rw_flags=48),
        dict(nr=327, fd=9, pointer=U64, count=1025, offset=U64-1, rw_flags=512),
        dict(nr=328, fd=9, pointer=U64, count=1025, offset=U64, rw_flags=512),
        dict(nr=328, fd=2, vectors=[(4096, 3)], offset=0, rw_flags=512),
        dict(nr=328, fd=2, vectors=[(768, 1), (4096, 2)], offset=(1 << 63)-2, rw_flags=16),
        dict(nr=327, fd=1, vectors=[(16, 16), (768, 2)], offset=0),
        dict(nr=72, fd=0, second=4, third=0),
        dict(nr=33, fd=1, second=7),
        dict(nr=436, fd=2, second=7, third=4),
        dict(nr=327, fd=7, vectors=[(768, 2), (4096, 3)], offset=0),
        dict(nr=328, fd=7, vectors=[(768, 2), (4096, 3)], offset=U64, rw_flags=32, data=b"JK"),
        dict(nr=17, fd=1, second=BASE + 768, third=3, fourth=2),
        dict(nr=18, fd=2, second=BASE + 768, third=2, fourth=1),
        dict(nr=3, fd=0), dict(nr=8, fd=1, second=0, third=1),
        dict(nr=327, fd=1, vectors=[(768, 4)], offset=U64),
        dict(nr=328, fd=2, vectors=[(768, 1)], offset=1, rw_flags=0x13579bdf00000010, data=b"L"),
        dict(nr=295, fd=7, vectors=[(768, 5)], offset=0),
        dict(nr=436, fd=0, second=0xffffffff, third=0),
        dict(nr=327, fd=1, pointer=U64, count=0, offset=U64),
    ]


def mixed(function, oracles, rows):
    model = Model()
    page = bytearray(PAGE)
    page[32:38] = b"alpha\0"
    roots = [Root(raw, 73 + i * 61) for i, raw in enumerate(
        (bytes(224), rwf.arena(page, 7), state_of(model)))]
    addresses = tuple(root.pointer for root in roots)
    routes = {}
    for index, step in enumerate(mixed_steps()):
        qroot, aroot, sroot = roots
        previous_arena = aroot.read()
        page = bytearray(previous_arena[:4096])
        for i, (at, length) in enumerate(step.get("vectors", ())):
            struct.pack_into("<QQ", page, 256 + i * 16, BASE + at, length)
        data = step.get("data", b"")
        for at, length in step.get("vectors", ()):
            take = min(length, len(data), max(0, 4096 - at))
            if take:
                page[at:at + take] = data[:take]
                data = data[take:]
        aroot.write(bytes(page) + previous_arena[4096:])
        nr = step["nr"]
        pointer = step.get("pointer", BASE + 256)
        count = step.get("count", len(step.get("vectors", ())))
        vector = nr in (19, 20, 295, 296, 327, 328)
        q = request(HIGH | nr, step.get("fd", 0),
                    pointer if vector else step.get("second", 0),
                    count if vector else step.get("third", 0),
                    step.get("offset", step.get("fourth", 0)), seed=index)
        q = rwf.with_word(q, 48, U64 - index)
        q = rwf.with_word(q, 56, step.get("rw_flags", 0))
        qroot.write(q)
        before = qroot.read(), aroot.read(), sroot.read()
        expected = reference(oracles, *before)
        if nr in (327, 328):
            wanted, user = rwf.expected(model, canonical(q), before[1], before[2])
        elif nr in (295, 296):
            wanted, user = positional.expected(model, canonical(q), before[1][:33272], before[2])
        elif nr in (19, 20):
            wanted, user = sequential.operate(model, nr - 19, step.get("fd", 0),
                                               bytes(page), pointer, count, BASE)
        else:
            independent = model_result(model, q, before[1][:4192], before[2])
            assert expected == (independent[0], independent[1],
                                independent[2] + before[1][4192:], independent[3]), (index, step)
        if vector:
            assert (expected[0], expected[2][:4096], expected[3]) == (
                wanted & U64, user, model.encode() + before[2][8992:]), (index, step)
        result = int(function(*(item for root in roots for item in (root.pointer, root.length))))
        actual = result, *(root.read() for root in roots)
        assert actual == expected, (index, step, existing.observations(actual))
        assert addresses == tuple(root.pointer for root in roots)
        previous.observe(rows, "persistent-mixed", f"{index}:{nr}", before, actual)
        routes[str(nr)] = routes.get(str(nr), 0) + 1
    assert all(fd[1] is None for fd in model.fds)
    return dict(calls=len(mixed_steps()), routes=routes, same_three_addresses=True,
                dirty_arena_reused=True, independent_model_and_complete_private_scratch=True,
                per_call_append_does_not_change_ofd_flags=True, all_descriptors_closed=True)


def protected(oracles, library, output):
    output.mkdir()
    fixtures = []
    def add(name, before, **settings):
        expected = reference(oracles, *before)
        fixtures.append(dict(name=name, library=str(library),
            before=[raw.hex() for raw in before], after=[raw.hex() for raw in expected[1:]],
            result_u64=expected[0], **settings))
    for op in (0, 1):
        for offset in (1, U64):
            for side in ("start", "end"):
                _, q, a, s = canonical_case(dict(op=op, fd=1, shared_graph=True, offset=offset,
                    vectors=[(rwf.rel(768), 2), (rwf.rel(1024), 3)], rw_flags=32))
                add(f"rwf-{op}-{offset}-{side}", (q, a, s), side=side,
                    state_readonly=(not op and offset != U64), fd_ofd_readonly=offset != U64)
        for name, spec in (
            ("negative-before-fd", dict(fd=U64, count=1025, pointer=U64, offset=U64-1, rw_flags=512)),
            ("bad-fd-current", dict(fd=U64, count=1025, pointer=U64, offset=U64, rw_flags=512)),
            ("zero-before-flags", dict(fd=0, count=0, pointer=U64, offset=U64, rw_flags=48)),
            ("count-before-flags", dict(fd=0, count=1025, pointer=U64, offset=1, rw_flags=512)),
        ):
            _, q, a, s = canonical_case(dict(op=op, **spec))
            settings = (dict(inaccessible_roots=[1, 2]) if name.startswith("negative")
                        else dict(user_none=True, state_readonly=True))
            add(f"{name}-{op}", (q, a, s), side="start", **settings)
        for name, spec in (
            ("flags-before-payload", dict(vectors=[(rwf.rel(4096), 3)], rw_flags=512)),
            ("zero-total-before-flags", dict(vectors=[(rwf.rel(4096), 0)], rw_flags=48)),
            ("conflicting-flags", dict(vectors=[(rwf.rel(768), 3)], rw_flags=48)),
            ("unsupported-capability", dict(vectors=[(rwf.rel(768), 3)], rw_flags=8)),
        ):
            _, q, a, s = canonical_case(dict(op=op, offset=U64, **spec))
            add(f"{name}-{op}", (q, a, s), side="start", user_readonly=True, state_readonly=True)
        for size in ARENA_SIZES[:-1]:
            _, q, a, s = canonical_case(dict(op=op, vectors=[]))
            add(f"short-rwf-{op}-{size}", (q, a[:size], s), inaccessible_roots=[1, 2])
        for nr, old_size in ((19 + op, 33264), (295 + op, 33272)):
            _, q, a, s = canonical_case(dict(op=op, offset=1, vectors=[(rwf.rel(768), 3)]))
            q = rwf.with_word(q, 0, HIGH | nr)
            add(f"legacy-{nr}-larger-arena", (q, a, s), side="end")
    _, _, a, s = rwf.spec_case(dict(op=0, vectors=[]))
    for nr in (999, 0x80000000, 0xffffffff):
        for size in ARENA_SIZES:
            add(f"unknown-{nr}-{size}", (request(HIGH | nr), a[:size], s),
                inaccessible_roots=[1, 2])
    for sizes in ((223, ARENA_SIZE, 9024), (225, ARENA_SIZE, 9024),
                  (224, 33287, 9024), (224, 33289, 9024),
                  (224, ARENA_SIZE, 9023), (224, ARENA_SIZE, 9025)):
        before = tuple(raw[:size].ljust(size, b"\xa6") for raw, size in zip(
            (request(HIGH | 327), a, s), sizes))
        add("malformed-" + str(sizes), before, inaccessible_roots=[0, 1, 2])
    rows = []
    for index, fixture in enumerate(fixtures):
        path = output / f"{index:02d}.json"
        json_file(path, fixture)
        process = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(previous.__file__).resolve()),
                                  "--guard-worker", str(path)], capture_output=True, timeout=30)
        (output / f"{index:02d}.stdout").write_bytes(process.stdout)
        (output / f"{index:02d}.stderr").write_bytes(process.stderr)
        assert process.returncode == 0, (fixture["name"], process.returncode, process.stderr)
        observed = json.loads(process.stdout)
        assert observed["status"] == "PASS"
        rows.append(observed)
    return dict(calls=len(rows), cases=rows, actual_protected_pages=True,
                exact_boundary_and_full_accessible_storage=True,
                early_refusals_do_not_access_irrelevant_roots=True, bounded_child_processes=True)


def controls(args, native, oracles, output):
    output.mkdir()
    router = build.SOURCE.read_bytes()
    def change(old, new):
        assert router.count(old) == 1, old
        return router.replace(old, new)
    mutations = [
        ("omit-preadv2-route", "router", change(
            b'  preadv2:u64 = const() {"value":327}', b'  preadv2:u64 = const() {"value":329}'), "read"),
        ("omit-pwritev2-route", "router", change(
            b'  pwritev2:u64 = const() {"value":328}', b'  pwritev2:u64 = const() {"value":329}'), "write"),
        ("zero-extend-rwf-errno", "router", change(
            b'  pvectored2_result:u64 = call(pvectored2_code) {"function":"unified_signed_u32"}',
            b'  pvectored2_result:u64 = int.cast(pvectored2_code) {"mode":"wrap"}'), "error"),
        ("clobber-old-preadv-tail", "router", change(
            b"  _ = loan.end(pvectored_arena)\n",
            b'  _ = loan.end(pvectored_arena)\n  bad_tail_at:usize = const() {"value":33272}\n'
            b'  bad_tail_byte:u8 = const() {"value":165}\n  _ = buffer.store(pvectored_a,bad_tail_at,bad_tail_byte)\n'), "preadv"),
        ("clobber-old-readv-tail", "router", change(
            b"  _ = loan.end(vectored_arena)\n",
            b'  _ = loan.end(vectored_arena)\n  bad_tail_at:usize = const() {"value":33264}\n'
            b'  bad_tail_byte:u8 = const() {"value":165}\n  _ = buffer.store(vectored_a,bad_tail_at,bad_tail_byte)\n'), "readv"),
    ]
    probes = {}
    for name, spec in (("read", dict(op=0, offset=U64)),
                       ("write", dict(op=1, offset=U64, rw_flags=16)),
                       ("error", dict(op=0, fd=U64)),
                       ("preadv", dict(op=0, offset=1)),
                       ("readv", dict(op=0, offset=0))):
        _, q, a, s = canonical_case(dict(vectors=[(rwf.rel(768), 3)], size=32, **spec))
        if name in ("preadv", "readv"):
            q = rwf.with_word(q, 0, HIGH | (295 if name == "preadv" else 19))
        probes[name] = q, a, s
    for name in ("negative-after-fd", "reject-current-offset", "rcx-as-offset", "truncate-r10",
                 "r8-as-flags", "r9-high-bits-used", "skip-failed-guard",
                 "data-prefix-before-flags", "skip-flags", "omit-gather",
                 "omit-final-owner-validation", "omit-user-publication"):
        spec = standalone.control_witness(name)
        _, q, a, s = canonical_case(spec, 41)
        if name == "rcx-as-offset":
            q = rwf.with_word(q, 16, 9)
        probes[name] = q, a, s
        mutations.append((name, "adapter", rwf.adapter_controls()[name], name))
    original_paths = [Path(path) for path in native["object_paths"]]
    original_hashes = list(native["prelink"]["admitted_object_sha256"])
    rows = []
    for name, kind, source, probe in mutations:
        directory = output / name
        directory.mkdir()
        index = (len(original_paths) - 1 if kind == "router" else
                 original_paths.index(Path(native["objects"]["preadv2_adapter"]["path"])))
        compiler = (args.compiler_dir / "compiler-rebuilt-2" if kind == "router"
                    else Path(native["tools"]["disjoint"]["path"]))
        compiled = build.strict.compile_twice(compiler, directory, "control", source)
        paths, hashes = list(original_paths), list(original_hashes)
        paths[index], hashes[index] = Path(compiled["path"]), compiled["object_sha256"]
        assert len(paths) == len(original_paths) == 23
        linked = build.admit_and_link(args.core_compiler, directory, paths, expected_object_sha256=hashes)
        library, wrong, loaded = load_checked(linked["linked"]["path"])
        expected = reference(oracles, *probes[probe])
        recorded = RecordedCall(wrong, directory / "native-calls.bin.gz")
        try:
            actual = invoke(recorded, *probes[probe])
        finally:
            recorded.close()
        assert actual != expected, (name, "compiled wrong implementation survived")
        if name.startswith("clobber-"):
            assert actual[0] == expected[0], "tail control must retain the syscall return"
        for label, result in (("expected", expected), ("actual", actual)):
            (directory / (label + "-roots.bin")).write_bytes(
                struct.pack("<Q", result[0]) + b"".join(result[1:]))
        rows.append(dict(name=name, status="DETECTED", normally_returned=True,
            expected=existing.observations(expected), actual=existing.observations(actual),
            compiled=compiled, native_link=linked, loaded=loaded,
            raw=verify_recording(directory / "native-calls.bin.gz", 1)))
    assert [sha(path.read_bytes()) for path in original_paths] == original_hashes
    return dict(calls=len(rows), replacement_only=True, original_object_count=23,
                all_native_compiled_controls_detected=True, cases=rows)


def linux_reference(function, output, rows):
    """Run identical RWF requests through the common entry and raw Linux syscall."""
    output.mkdir()
    selected = [spec for spec in rwf.cases() if spec.get("oracle", True)]
    payload = bytearray(b"HIA2REQ1" + struct.pack("<Q", len(selected)))
    native = []
    for index, spec in enumerate(selected):
        model, q, a, s = canonical_case(spec, index)
        actual = invoke(function, q, a, s)
        wanted, user = rwf.expected(model, canonical(q), a, s)
        assert (actual[0], actual[2][:4096], actual[3]) == (
            wanted & U64, user, model.encode() + s[8992:]), spec["name"]
        assert actual[1] == canonical(q)
        inode = rwf.initial(spec).inodes[0]
        payload += struct.pack("<11Q", 327 + spec["op"], spec.get("fd", 0) & U64,
            get(q, 32), get(q, 40), spec.get("mode", 3), spec.get("flags", 0),
            spec.get("cursor", 3), inode[1], get(q, 64), get(q, 48), get(q, 56))
        payload += bytes(inode[2]) + a[:4096]
        native.append(actual)
        previous.observe(rows, "linux-native", spec["name"], (q, a, s), actual)
    source = ROOT / "tests/linux_reference/native_preadv2_oracle.c"
    compiler = Path(shutil.which("cc")).resolve()
    executable = output / "linux-preadv2-oracle"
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
    assert raw[:8] == b"HIA2RES1" and struct.unpack_from("<Q", raw, 8)[0] == len(selected)
    for index, (spec, actual) in enumerate(zip(selected, native)):
        values = struct.unpack_from("<QqQQQQQ", raw, offset)
        case_index, value, cursor, size, alias_cursor, flags, alias_flags = values
        offset += 56
        assert case_index == index and size <= 8193
        content, user = raw[offset:offset + size], raw[offset + size:offset + size + 4096]
        offset += size + 4096
        native_size, native_cursor = get(actual[3], 776), get(actual[3], 400)
        assert (value & U64, cursor, alias_cursor, content, user) == (
            actual[0], native_cursor, native_cursor, actual[3][784:784 + native_size],
            actual[2][:4096]), (spec["name"], value, actual[0], cursor, native_cursor)
        if (spec.get("offset", 0) & U64) != U64:
            assert cursor == spec.get("cursor", 3)
        assert flags == alias_flags == spec.get("flags", 0)
        observed.append(dict(name=spec["name"], result_u64=value & U64,
            cursor=cursor, alias_cursor=alias_cursor, ofd_flags=flags, alias_flags=alias_flags,
            content_sha256=sha(content), user_sha256=sha(user)))
    assert offset == len(raw)
    return dict(status="PASS", calls=len(observed), actual_kernel=" ".join(os.uname()),
                native_full64_return=True, raw_high_number_normalized=True,
                subject_instruction="syscall", offset_register="r10", flags_register="r9",
                flags_low32=True, complete_file_user_alias_cursor_and_flags=True,
                pinned_kernel_execution_claimed=False, command=command,
                source_sha256=sha(source.read_bytes()), compiler_sha256=sha(compiler.read_bytes()),
                executable_sha256=sha(binary), cases=observed,
                bounded_profile_exclusions=[spec["name"] for spec in rwf.cases()
                                            if not spec.get("oracle", True)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-linux-vfs-preadv2-dispatch.v1", status="FAIL",
                  full_linux_acceptance="HOLD", guest_executions=0, result_bits=64,
                  arena_sizes=list(ARENA_SIZES), request_size=224, state_size=9024, rows=[])
    paths = {Path(__file__).resolve(), ROOT / "tools/linux_vfs_dispatch.mk",
             ROOT / "tools/linux_vfs_preadv2_dispatch.mk", *build.prelink_input_paths(),
             ROOT / "tests/linux_reference/native_preadv2_oracle.c", build.SOURCE,
             *build.vectors.source_paths(), *build.positional_vectors.source_paths(),
             *rwf.build.source_paths()}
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
        assert len(native["object_paths"]) == 23
        assert native["prelink"]["object_capacity"] == 24
        report["build"] = native
        library, function, loaded = load_checked(native["linked"]["path"])
        originals, old_receipts, old_libraries = common.originals(
            args.core_compiler, output / "old-oracles")
        pfuncs, plibs, preceipts, pcounters = positional.core_oracles(
            args.core_compiler, output / "positional-oracles")
        rfuncs, rlibs, rreceipts, rcounters = rwf.core_oracles(
            args.core_compiler, output / "rwf-oracles")
        ram_library, ram, ram_receipt = sequential.core_provider(args.core_compiler,
            output / "sequential-ram-oracle", "ram", build.vectors.PROVIDERS["ram"][0].read_bytes())
        oracles = dict(old=originals, positional=pfuncs, rwf=rfuncs, vector=dict(pfuncs, ram=ram))
        report.update(loaded=loaded, old_core_providers=old_receipts,
                      positional_core_providers=preceipts, rwf_core_providers=rreceipts,
                      sequential_core_ram=ram_receipt)
        recorded = RecordedCall(function, output / "native-calls.bin.gz")
        report["rwf"] = rwf_campaign(recorded, oracles, report["rows"])
        save()
        report["legacy_vectors"] = legacy_vectors(recorded, oracles, report["rows"])
        report["legacy_scalar"] = legacy_scalar_routes(recorded, oracles, report["rows"])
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
        report["positional_core_calls"] = dict(pcounters)
        report["rwf_core_calls"] = dict(rcounters)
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
    print(json.dumps({key: report[key] for key in
        ("status", "rwf", "legacy_vectors", "legacy_scalar", "shapes", "mixed")}, sort_keys=True))


if __name__ == "__main__":
    main()
