#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native vectored and existing routes through one extended arena."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import signal
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_linux_vfs_dispatch as build
import test_hia_linux_vfs_dispatch as existing
import test_vfs_iovec_native as original_vectors
import vfs_iovec_model as vectors
import vfs_unified_dispatch_support as support
from vfs_unified_dispatch_support import (BASE, HIGH, U64, PAGE, REPLY, Root,
    Model, canonical, invoke, load_checked, model_result, request, state_of)

ARENA_SIZE = 33264
TAIL = bytes((i * 19 + 7) & 255 for i in range(ARENA_SIZE - 4192))
sha = build.sha


def adapter_result(function, q, arena, state):
    value, q, arena, state = invoke(function, q, arena, state)
    return C.c_int32(value).value & U64, q, arena, state


def record(stream, group, name, before, after):
    """Retain full actual roots as well as their identities, without truncation."""
    row = dict(group=group, name=name, result_u64=after[0],
               before=[bytes(item).hex() for item in before],
               after=[bytes(item).hex() for item in after[1:]])
    stream.write(json.dumps(row, separators=(",", ":")) + "\n")


def vector_campaign(function, adapter, stream):
    specs = vectors.cases() + original_vectors.random_cases()
    count = 0
    for index, spec in enumerate(specs):
        page, pointer, nr_vectors = vectors.materialize(spec)
        for high in (0, HIGH):
            model = vectors.initial(spec)
            state = state_of(model)
            q = request(high | (19 + spec["op"]), spec.get("fd", 0),
                        pointer, nr_vectors, seed=index)
            arena = page + REPLY + TAIL
            wanted, user = vectors.operate(model, spec["op"], spec.get("fd", 0),
                                           page, pointer, nr_vectors, BASE)
            result = invoke(function, q, arena, state)
            assert result[0] == wanted & U64, (spec["name"], high, result[0], wanted)
            assert result[1] == canonical(q)
            assert result[2][:4096] == user and result[2][4096:4192] == REPLY
            assert result[3] == model.encode() + state[8992:]
            # The independent model establishes public semantics. A direct
            # adapter call also checks every private byte and argument span.
            direct = adapter_result(adapter, canonical(q), arena, state)
            assert result == direct, (spec["name"], "common/direct adapter root mismatch")
            record(stream, "vectors", spec["name"] + ":" + str(high), (q, arena, state), result)
            count += 1
    return dict(calls=count, independent_model_cases=len(specs),
                full_request_state_user_and_reply_compared=True,
                all_private_scratch_bytes_compared_with_direct_native_adapter=True,
                raw_high_syscall_bits_normalized=True)


def extended_existing_campaign(function, originals, stream):
    count = 0
    for group, q, arena, state, model_wanted in existing.directed():
        if tuple(map(len, (q, arena, state))) != support.ROOT_SIZES:
            continue
        expected = support.baseline(originals, q, arena, state)
        if model_wanted is not None:
            assert expected == model_wanted, group
        extended = arena + TAIL
        actual = invoke(function, q, extended, state)
        wanted = expected[0], expected[1], expected[2] + TAIL, expected[3]
        assert actual == wanted, (group, "extended old route differs")
        record(stream, "existing-extended", str(count) + ":" + group,
               (q, extended, state), actual)
        count += 1
    return dict(calls=count, original_core_providers_used=True,
                every_added_scratch_byte_unchanged=True,
                complete_old_roots_and_all_external_canaries_checked=True)


def shape_campaign(function, stream):
    model = vectors.initial({"op": 0, "vectors": [(vectors.rel(768), 3)]})
    state = state_of(model)
    page, pointer, count = vectors.materialize({"vectors": [(vectors.rel(768), 3)]})
    calls = 0
    for nr in (19, 20):
        q = request(HIGH | nr, 0, pointer, count)
        for sizes in ((223, ARENA_SIZE, 9024), (225, ARENA_SIZE, 9024),
                      (224, ARENA_SIZE - 1, 9024), (224, ARENA_SIZE + 1, 9024),
                      (224, ARENA_SIZE, 9023), (224, ARENA_SIZE, 9025),
                      (224, 4192, 9024)):
            roots = tuple((raw + b"!")[:size] for raw, size in
                          zip((q, page + REPLY + TAIL, state), sizes))
            expected_q = canonical(roots[0]) if sizes == (224, 4192, 9024) else roots[0]
            actual = invoke(function, *roots)
            assert actual == ((-5) & U64, expected_q, roots[1], roots[2]), (nr, sizes)
            record(stream, "shapes", str(nr) + ":" + str(sizes), roots, actual)
            calls += 1
    return dict(calls=calls, scalar_and_sequential_vector_shape_cases=True,
                short_legacy_arena_refused_for_vectors=True,
                malformed_roots_preserved_except_defined_number_normalization=True)


def mixed_operations():
    return [
        dict(nr=257, fd=-100, second=BASE + 32, third=2),
        dict(nr=32, fd=0),
        dict(nr=2, fd=BASE + 32, second=0),
        dict(nr=8, fd=0, second=0, third=0),
        dict(nr=19, fd=0, vectors=[(768, 2), (1024, 3)]),
        dict(nr=19, fd=1, vectors=[(768, 2)]),
        dict(nr=8, fd=0, second=0, third=0),
        dict(nr=20, fd=1, vectors=[(768, 2), (1024, 3)], data=b"ABCDE"),
        dict(nr=72, fd=0, second=4, third=1024),
        dict(nr=20, fd=1, vectors=[(768, 2)], data=b"FG"),
        dict(nr=17, fd=2, second=BASE + 1024, third=4, fourth=0),
        dict(nr=18, fd=0, second=BASE + 768, third=2, fourth=1),
        dict(nr=72, fd=0, second=4, third=0),
        dict(nr=33, fd=1, second=7),
        dict(nr=436, fd=2, second=7, third=4),
        dict(nr=19, fd=7, vectors=[(768, 1)], count=1025),
        dict(nr=20, fd=2, pointer=U64, count=1025),
        dict(nr=3, fd=0),
        dict(nr=8, fd=1, second=0, third=0),
        dict(nr=19, fd=7, vectors=[(768, 2), (4096, 4)]),
        dict(nr=20, fd=1, vectors=[(768, 2), (4096, 4)], data=b"XY"),
        dict(nr=436, fd=0, second=0xffffffff, third=0),
        dict(nr=19, fd=0, pointer=U64, count=0),
    ]


def mixed_campaign(function, adapter, originals, stream):
    model = Model()
    page = bytearray(PAGE)
    page[32:38] = b"alpha\0"
    initial = (bytes(224), bytes(page) + REPLY + TAIL, state_of(model))
    roots = [Root(raw, 61 + index * 71) for index, raw in enumerate(initial)]
    addresses = tuple(root.pointer for root in roots)
    vectors_seen = 0
    for index, step in enumerate(mixed_operations()):
        qroot, aroot, sroot = roots
        before_arena = aroot.read()
        page = bytearray(before_arena[:4096])
        if "vectors" in step:
            for at, (offset, length) in enumerate(step["vectors"]):
                struct.pack_into("<QQ", page, 256 + at * 16, BASE + offset, length)
            if "data" in step:
                remaining = step["data"]
                for offset, length in step["vectors"]:
                    take = min(length, len(remaining), max(0, 4096 - offset))
                    if take:
                        page[offset:offset + take] = remaining[:take]
                        remaining = remaining[take:]
        aroot.write(bytes(page) + before_arena[4096:])
        pointer = step.get("pointer", BASE + 256)
        vector_count = step.get("count", len(step.get("vectors", ())))
        nr = step["nr"]
        q = request(HIGH | nr, step.get("fd", 0),
                    pointer if nr in (19, 20) else step.get("second", 0),
                    vector_count if nr in (19, 20) else step.get("third", 0),
                    step.get("fourth", 0), seed=index)
        qroot.write(q)
        before = qroot.read(), aroot.read(), sroot.read()
        if nr in (19, 20):
            wanted, user = vectors.operate(model, nr - 19, step.get("fd", 0),
                                           bytes(page), pointer, vector_count, BASE)
            expected = adapter_result(adapter, canonical(q), before[1], before[2])
            assert expected[0] == wanted & U64
            assert expected[1] == canonical(q)
            assert expected[2][:4096] == user
            assert expected[2][4096:4192] == before[1][4096:4192]
            assert expected[3] == model.encode() + before[2][8992:]
            vectors_seen += 1
        else:
            expected_core = support.baseline(originals, q, before[1][:4192], before[2])
            independent = model_result(model, q, before[1][:4192], before[2])
            assert expected_core == independent, (index, step)
            expected = expected_core[0], expected_core[1], expected_core[2] + before[1][4192:], expected_core[3]
        value = int(function(*(item for root in roots for item in (root.pointer, root.length))))
        actual = value, *(root.read() for root in roots)
        assert actual == expected, (index, step, value, expected[0])
        assert addresses == tuple(root.pointer for root in roots)
        record(stream, "mixed", str(index) + ":" + str(nr), before, actual)
    assert all(fd[1] is None for fd in model.fds)
    return dict(calls=len(mixed_operations()), vector_calls=vectors_seen,
                persistent_same_three_addresses=True, all_descriptors_closed=True,
                independent_object_model_and_original_core_owners=True,
                full64_returns_all_root_bytes_and_pin_preservation_checked=True,
                state_sha256=sha(roots[2].read()), arena_sha256=sha(roots[1].read()))


def protected_campaign(function):
    libc = C.CDLL(None, use_errno=True)
    protect = libc.mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    protect.restype = C.c_int
    rows = []

    def child_check(name, body):
        pid = os.fork()
        if pid == 0:
            try:
                signal.alarm(15)
                body()
                os._exit(0)
            except BaseException as failure:
                os.write(2, (name + ": " + repr(failure) + "\n").encode())
                os._exit(1)
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (name, status)
        rows.append(dict(name=name, wait_status=status, status="PASS"))

    for nr in (19, 20):
        spec = {"op": nr - 19, "vectors": [(vectors.rel(768), 3)]}
        page, pointer, count = vectors.materialize(spec)
        model = vectors.initial(spec)
        before = request(HIGH | nr, 0, pointer, count), page + REPLY + TAIL, state_of(model)
        expected = invoke(function, *before)
        wanted, user = vectors.operate(model, nr - 19, 0, page, pointer, count, BASE)
        assert expected[0] == wanted == 3 and expected[2][:4096] == user
        assert expected[3] == model.encode() + before[2][8992:]
        for side in ("start", "end"):
            def body(before=before, expected=expected, side=side):
                mappings, regions = [], []
                try:
                    for index, raw in enumerate(before):
                        pages = (len(raw) + 4095) // 4096
                        mapping = mmap.mmap(-1, (pages + 2) * 4096)
                        mappings.append(mapping)
                        base = C.addressof(C.c_char.from_buffer(mapping))
                        assert protect(base, 4096, 0) == 0
                        assert protect(base + (pages + 1) * 4096, 4096, 0) == 0
                        pointer = base + 4096 if side == "start" else base + (pages + 1) * 4096 - len(raw)
                        padding = bytes([101 + index]) * (pages * 4096)
                        C.memmove(base + 4096, padding, len(padding))
                        C.memmove(pointer, raw, len(raw))
                        regions.append((base, pages, pointer, len(raw), padding))
                    value = int(function(*(item for _, _, pointer, size, _ in regions for item in (pointer, size))))
                    assert value == expected[0]
                    for region, wanted in zip(regions, expected[1:]):
                        base, pages, pointer, size, padding = region
                        want = bytearray(padding)
                        offset = pointer - base - 4096
                        want[offset:offset + size] = wanted
                        assert C.string_at(base + 4096, pages * 4096) == bytes(want)
                finally:
                    for mapping in mappings:
                        mapping.close()
            child_check(str(nr) + ":" + side, body)
    for nr, arena_size, wanted in ((HIGH | 19, 4192, -5), (HIGH | 20, 4192, -5),
                                   (HIGH | 999, ARENA_SIZE, -38),
                                   (HIGH | 0x80000000, ARENA_SIZE, -38),
                                   (HIGH | 0xffffffff, ARENA_SIZE, -38)):
        def body(nr=nr, arena_size=arena_size, wanted=wanted):
            q = Root(request(nr), 71)
            mappings, addresses = [], []
            try:
                for size in (arena_size, 9024):
                    length = ((size + 4095) // 4096) * 4096
                    mapping = mmap.mmap(-1, length)
                    mappings.append(mapping)
                    address = C.addressof(C.c_char.from_buffer(mapping))
                    assert protect(address, length, 0) == 0
                    addresses.append(address)
                assert int(function(q.pointer, 224, addresses[0], arena_size, addresses[1], 9024)) == wanted & U64
                assert q.read() == canonical(request(nr))
            finally:
                for mapping in mappings:
                    mapping.close()
        child_check(str(nr) + ":inaccessible", body)
    return dict(calls=len(rows), positive_start_end_calls=4, inaccessible_refusal_calls=5,
                true_PROT_NONE_pages=True, all_accessible_root_and_padding_bytes_compared=True,
                cases=rows)


def control_campaign(args, native, function, originals, output, stream):
    source = build.SOURCE.read_bytes()
    specifications = [
        ("skip-readv-number", b'  readv:u64 = const() {"value":19}',
         b'  readv:u64 = const() {"value":21}', "vector"),
        ("discard-vector-return", b'  vectored_result:u64 = call(vectored_code) {"function":"unified_signed_u32"}',
         b'  vectored_result:u64 = const() {"value":0}', "vector"),
        ("clobber-old-route-scratch", b'  _ = loan.end(io_request)\n',
         b'  _ = loan.end(io_request)\n  control_tail_at:usize = const() {"value":4192}\n'
         b'  control_tail_byte:u8 = const() {"value":165}\n'
         b'  _ = buffer.store(io_a,control_tail_at,control_tail_byte)\n', "old"),
    ]
    spec = {"op": 0, "vectors": [(vectors.rel(768), 2), (vectors.rel(1024), 1)]}
    page, pointer, count = vectors.materialize(spec)
    state = state_of(vectors.initial(spec))
    arena = page + REPLY + TAIL
    probes = dict(vector=(request(HIGH | 19, 0, pointer, count), arena, state),
                  old=(request(HIGH, 0, BASE + 768, 3), arena, state))
    expected = {}
    for name, before in probes.items():
        expected[name] = invoke(function, *before)
        if name == "vector":
            model = vectors.initial(spec)
            wanted, user = vectors.operate(model, 0, 0, page, pointer, count, BASE)
            assert expected[name][0] == wanted == 3
            assert expected[name][2][:4096] == user
            assert expected[name][3] == model.encode() + state[8992:]
        else:
            core = support.baseline(originals, before[0], arena[:4192], state)
            assert expected[name] == (core[0], core[1], core[2] + TAIL, core[3])
    objects = [Path(path) for path in native["object_paths"]]
    original_hashes = list(native["prelink"]["admitted_object_sha256"])
    assert objects[-1] == Path(native["objects"]["router"]["path"])
    rows = []
    for name, old, replacement, probe in specifications:
        assert source.count(old) == 1, name
        mutated = source.replace(old, replacement)
        directory = output / "controls" / name
        directory.mkdir(parents=True)
        compiled = build.strict.compile_twice(args.compiler_dir / "compiler-rebuilt-2",
                                              directory, "control", mutated)
        selected = objects[:-1] + [Path(compiled["path"])]
        selected_hashes = original_hashes[:-1] + [compiled["object_sha256"]]
        linked = build.admit_and_link(args.core_compiler, directory, selected,
                                      expected_object_sha256=selected_hashes)
        library, wrong, loaded = load_checked(linked["linked"]["path"])
        actual = invoke(wrong, *probes[probe])
        assert actual != expected[probe], (name, "normally returning control was not detected")
        for label, result in (("expected", expected[probe]), ("actual", actual)):
            (directory / (label + "-roots.bin")).write_bytes(struct.pack("<Q", result[0]) + b"".join(result[1:]))
        record(stream, "compiled-controls", name, probes[probe], actual)
        rows.append(dict(name=name, status="DETECTED", normally_returned=True,
                         expected_result=expected[probe][0], actual_result=actual[0],
                         source_sha256=sha(mutated), compiled=compiled,
                         native_link=linked, loaded_text=loaded))
    assert [sha(path.read_bytes()) for path in objects] == original_hashes
    return dict(compiled_normal_return_controls=len(rows), all_detected=True, cases=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-linux-vfs-iovec-dispatch.v1", status="FAIL",
                  full_linux_acceptance="HOLD", guest_executions=0,
                  root_sizes=[224, ARENA_SIZE, 9024], result_bits=64)
    paths = {Path(__file__).resolve(), *build.vectors.source_paths(),
             *build.positional_vectors.source_paths(), build.SOURCE}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    report["source_inputs"] = frozen
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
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
        adapter_library, adapter, adapter_loaded = load_checked(native["linked"]["path"], build.vectors.EXPORT)
        adapter.restype = C.c_uint32
        adapter_loaded["result_bits"] = 32
        originals, receipts, libraries = support.originals(args.core_compiler, output / "originals")
        report.update(loaded_router=loaded, loaded_adapter=adapter_loaded, original_core_providers=receipts)
        trace = output / "raw-observations.jsonl.gz"
        with gzip.open(trace, "wt", encoding="utf-8", compresslevel=6) as stream:
            report["vectors"] = vector_campaign(function, adapter, stream)
            report["existing_extended"] = extended_existing_campaign(function, originals, stream)
            report["shapes"] = shape_campaign(function, stream)
            report["mixed"] = mixed_campaign(function, adapter, originals, stream)
            report["guards"] = protected_campaign(function)
            report["controls"] = control_campaign(args, native, function, originals, output, stream)
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        _, _, final_loaded = load_checked(native["linked"]["path"])
        assert final_loaded == loaded
        report.update(status="PASS", raw_observations_sha256=sha(trace.read_bytes()),
                      all_source_inputs_reread=True, complete_loaded_text_unchanged=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "vectors", "existing_extended", "shapes", "mixed")}, sort_keys=True))


if __name__ == "__main__":
    main()
