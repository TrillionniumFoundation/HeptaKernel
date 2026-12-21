#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and independently replay the accounting-owner component."""
from __future__ import annotations

import argparse
import ast
import collections
import ctypes as C
import hashlib
import json
import random
import shutil
import struct
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native accounting-owner verification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_task_accounting_owner as author
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
import task_accounting_owner_oracle as oracle
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

NAMES = {
    "init": "native_task_accounting_init",
    "publish": "native_task_accounting_publish",
    "snapshot": "native_task_accounting_snapshot",
    "getrusage": "native_task_getrusage_values_step",
}
SOURCE_NAMES = ("src/task_accounting_owner.hepta", "src/task_getrusage_values_step.hepta",
                "src/task_rusage_values.hepta")
FIXED = {
    "src/task_getrusage_values_step.hepta": "1bf2290e7227ad3b87535c918fff91745c0fb7822c5f492d2590f041add49836",
    "src/task_rusage_values.hepta": "037eba66890910ecf296688865dc14f69cbcdb2330ae73d28189d72e11ebf27f",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(raw)
    assert path.read_bytes() == raw


def source_paths():
    paths = {ROOT / name for name in SOURCE_NAMES}
    paths.update(ROOT / name for name in (
        "tools/author_task_accounting_owner.py", "tools/author_task_rusage_values.py",
        "tests/test_task_accounting_owner.py", "tests/task_accounting_owner_oracle.py",
        "docs/native-task-accounting-owner.md", "compatibility/task-accounting-owner-abi.json",
        "tools/task_accounting_owner.mk"))
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update(Path(module.__file__).resolve() for module in (linking, disjoint, stack))
    pending = list(paths)
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        assert path.is_file() and path.is_relative_to(ROOT) and not path.is_symlink()
        if path.suffix != ".py":
            continue
        names = set()
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names.update(item.name.split(".")[0] for item in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT, ROOT / "tools", ROOT / "tests"):
                child = directory / (name + ".py")
                if child.is_file() and child not in paths:
                    paths.add(child)
                    pending.append(child)
    return sorted(paths)


def save_sources(output):
    rows = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        row = identity(path)
        saved = output / "inputs" / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(path.read_bytes())
        assert sha(saved.read_bytes()) == row["sha256"]
        rows[name] = row
    return rows


def check_sources(output, rows):
    assert set(rows) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for name, row in rows.items():
        raw = (ROOT / name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
        assert (output / "inputs" / name).read_bytes() == raw


def bind_loaded(library, parsed):
    entry = NAMES["init"]
    address = C.cast(getattr(library, entry), C.c_void_p).value
    base = address - parsed["symbols"][entry]["value"]
    section = parsed["sections"][".text"]
    assert C.string_at(base + section["address"], section["size"]) == section["data"]
    return dict(text_bytes=section["size"], text_sha256=sha(section["data"]), complete_loaded_text_equal=True)


def measure_stack(library):
    parsed = elf(library.read_bytes())
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    decoder = Path(shutil.which("objdump"))
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    decoded = stack.decode(section["data"], section["address"], decoder)
    exports = {name: row for name, row in parsed["symbols"].items()
               if row["info"] == 18 and row["section"] == section["index"]}
    assert set(exports) == set(NAMES.values()) | {
        "native_task_rusage_normalize_sample", "native_task_rusage_merge", "native_task_rusage_snapshot"}
    results = {}
    for name in sorted(exports):
        analyzer = stack.Analyzer(decoded, [(section["address"], section["address"] + section["size"])],
                                  symbols, -1, 65536)
        result = analyzer.function(symbols[name])
        assert result["return_sites"] > 0 and not analyzer.handoff_sites
        required = 3 * (result["bytes"] + 8) + 4096
        assert required <= 65536, (name, required)
        results[name] = dict(stack_bytes=result["bytes"], required_bytes=required,
                             critical_chain=result["chain"], reachable_functions=len(analyzer.functions),
                             explicit_trap_sites=sorted(analyzer.trap_sites),
                             arithmetic_trap_sites=sorted(analyzer.arithmetic_trap_sites))
    return dict(exports=results, capacity_bytes=65536, multiple=3, reserve_bytes=4096,
                maximum_required_bytes=max(row["required_bytes"] for row in results.values()),
                analyzer=identity(Path(stack.__file__)), decoder=identity(decoder),
                full_runtime_stack_proved=False)


class Root:
    def __init__(self, data, ordinal):
        self.payload_bytes = len(data)
        self.before = sha((str(ordinal) + ":front").encode()).encode() + data + sha((str(ordinal) + ":back").encode()).encode()
        self.buffer = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.buffer) + 64

    def raw(self):
        return C.string_at(C.addressof(self.buffer), len(self.before))

    def payload(self):
        return self.raw()[64:-64]


def expected_call(operation, before, lengths, which=None):
    if operation == "init":
        code, changed = oracle.initialize(*before, lengths=tuple(lengths))
        return code, [before[0], changed]
    if operation == "publish":
        code, changed = oracle.publish(*before, lengths=tuple(lengths))
        return code, [before[0], changed]
    if operation == "snapshot":
        code, changed = oracle.snapshot(*before, lengths=tuple(lengths))
        return code, [before[0], before[1], changed]
    assert operation == "getrusage" and lengths == [264, 288]
    code, changed = oracle.getrusage(which, *before)
    return code, [before[0], changed]


def validate_row(row):
    before = [bytes.fromhex(root["before"])[64:-64] for root in row["roots"]]
    code, expected = expected_call(row["operation"], before, row["lengths"], row.get("which"))
    assert row["status"] == code, (row["name"], row["status"], code)
    for root, payload in zip(row["roots"], expected, strict=True):
        old, after = bytes.fromhex(root["before"]), bytes.fromhex(root["after"])
        assert len(old) >= 128 and len(after) == len(old)
        assert after == old[:64] + payload + old[-64:], row["name"]


class Campaign:
    def __init__(self, output, library):
        self.output = output
        self.library = library
        self.functions = {}
        for op, name in NAMES.items():
            fn = getattr(library, name)
            fn.argtypes = ([C.c_uint64] + [C.c_void_p, C.c_size_t] * 2 if op == "getrusage"
                           else [C.c_void_p, C.c_size_t] * (3 if op == "snapshot" else 2))
            fn.restype = C.c_uint64
            self.functions[op] = fn
        self.counts = collections.Counter()
        self.total = 0
        self.journal = (output / "calls.jsonl").open("x")

    def call(self, name, operation, payloads, lengths=None, which=None):
        roots = [Root(raw, self.total * 3 + i) for i, raw in enumerate(payloads)]
        lengths = list(lengths or [len(raw) for raw in payloads])
        expected_status, expected_roots = expected_call(operation, payloads, lengths, which)
        arguments = [] if which is None else [which]
        for root, length in zip(roots, lengths, strict=True):
            arguments.extend((root.pointer, length))
        intervals = [(root.pointer - 64, root.pointer + root.payload_bytes + 64) for root in roots]
        assert all(b <= c or d <= a for index, (a, b) in enumerate(intervals)
                   for c, d in intervals[index + 1:])
        actual = self.functions[operation](*arguments)
        row = dict(index=self.total, name=name, operation=operation, lengths=lengths, status=actual,
                   roots=[dict(before=root.before.hex(), after=root.raw().hex()) for root in roots])
        if which is not None:
            row["which"] = which
        self.journal.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        self.journal.flush()
        self.total += 1
        self.counts[operation] += 1
        validate_row(row)
        assert actual == expected_status
        assert [root.payload() for root in roots] == expected_roots
        return actual, [root.payload() for root in roots]

    def close(self):
        self.journal.close()


def patch_word(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, offset, value & oracle.MASK)
    return bytes(result)


def campaign(c):
    rng = random.Random(0xA34AC001)
    config = oracle.pack(1, 4242, 0xF123456789ABCDEF, 12)
    _, initialized = c.call("initialization", "init", [config, bytes(328)])
    state = initialized[1]
    assert oracle.canonical(state)
    handle = oracle.pack(1, 4242, 0xF123456789ABCDEF, 1)
    own = oracle.raw_value(counters=(3_000_001_234, 6_000_001_999, 17, 3, 5, 2, 2, 7, 11))
    children = oracle.raw_value(counters=(999, oracle.MASK, 251, 19, 23, 29, 31, 37, 41))
    request = handle + own + children
    _, changed = c.call("first_publication", "publish", [request, state])
    state = changed[1]
    c.call("duplicate_publication_stale", "publish", [request, state])

    # A nonzero byte anywhere in an initialization allocation must preserve it.
    for offset in range(328):
        occupied = bytearray(328)
        occupied[offset] = 1 + offset % 255
        c.call("init_occupied_byte_" + str(offset), "init", [config, bytes(occupied)])
    for offset, values in ((0, (0, 2, oracle.MASK)), (8, (0, 1 << 31, oracle.MASK)),
                           (16, (0,)), (24, (0, 9, 64, oracle.MASK))):
        for value in values:
            c.call("invalid_config_" + str((offset, value)), "init",
                   [patch_word(config, offset, value), bytes(328)])

    canonical_request = oracle.pack(1, 4242, 0xF123456789ABCDEF, 2)
    for operation, payloads in (("init", [config, bytes(328)]),
                                ("publish", [canonical_request + own + children, state]),
                                ("snapshot", [canonical_request, state, b"s" * 264])):
        for index, raw in enumerate(payloads):
            for length in (0, 1, len(raw) - 1, len(raw) + 1, len(raw) + (1 << 32), oracle.MASK):
                lengths = [len(value) for value in payloads]
                lengths[index] = length
                c.call("full_width_shape_" + str((operation, index, length)), operation, payloads, lengths)

    for offset in (8, 16, 24):
        for value in (0, 1, 1 << 32, oracle.MASK):
            bad = patch_word(canonical_request, offset, value)
            if bad == canonical_request:
                continue
            c.call("stale_publish_" + str((offset, value)), "publish", [bad + own + children, state])
            c.call("stale_snapshot_" + str((offset, value)), "snapshot", [bad, state, b"q" * 264])
    for version in (0, 2, 1 << 32 | 1, oracle.MASK):
        bad = patch_word(canonical_request, 0, version)
        c.call("request_version_publish_" + str(version), "publish", [bad + own + children, state])
        c.call("request_version_snapshot_" + str(version), "snapshot", [bad, state, b"z" * 264])

    corruptions = [(0, 0), (8, 0), (8, 1 << 32 | 1), (16, 0), (16, 1 << 31),
                   (24, 0), (32, 0), (40, 9), (40, 64), (48, 1), (56, oracle.MASK)]
    corruptions += [(offset, value) for offset in (64, 152, 240) for value in (0, 2, 1 << 32 | 1)]
    corruptions += [(offset, value) for offset in (72, 160, 248) for value in (10, 63, oracle.MASK)]
    for offset, value in corruptions:
        bad = patch_word(state, offset, value)
        c.call("owner_corrupt_publish_" + str((offset, value)), "publish",
               [canonical_request + own + children, bad])
        c.call("owner_corrupt_snapshot_" + str((offset, value)), "snapshot",
               [canonical_request, bad, b"a" * 264])
    for offset in range(88):
        bad = bytearray(state)
        bad[240 + offset] ^= 0x81
        c.call("self_thread_inequality_" + str(offset), "snapshot", [canonical_request, bytes(bad), b"c" * 264])
    for offset in (32, 40, 120, 128):
        for value in (0, 2, 1 << 32 | 1, oracle.MASK):
            bad = patch_word(canonical_request + own + children, offset, value)
            c.call("payload_header_" + str((offset, value)), "publish", [bad, state])

    # Ordered real calls use each observed owner as the next invocation's input.
    edges = (0, 1, 999, 1000, 999_999_999, 1_000_000_000, (1 << 63) - 1,
             1 << 63, oracle.MASK, oracle.MASK - 999)
    compositions = 0
    for step in range(192):
        counters_a = tuple(rng.getrandbits(64) if step % 2 else edges[(step + i) % len(edges)] for i in range(9))
        counters_b = tuple(rng.getrandbits(64) if step % 3 else edges[(step + 2 * i) % len(edges)] for i in range(9))
        own = oracle.raw_value(counters=counters_a)
        children = oracle.raw_value(counters=counters_b)
        revision = oracle.words(state[:64])[4]
        handle = oracle.pack(1, 4242, 0xF123456789ABCDEF, revision)
        code, changed = c.call("sequence_publish_" + str(step), "publish", [handle + own + children, state])
        assert code == 0
        state = changed[1]
        fresh = oracle.pack(1, 4242, 0xF123456789ABCDEF, revision + 1)
        code, observed = c.call("sequence_snapshot_" + str(step), "snapshot", [fresh, state, b"v" * 264])
        assert code == 0
        values = observed[2]
        for selector in (0, 0xFFFFFFFF, 1, 0xF123456700000000,
                         0x81234567FFFFFFFF, 0x1234567800000001):
            code, projected = c.call("composed_getrusage_" + str((step, selector)), "getrusage",
                                    [values, b"g" * 288], which=selector)
            assert code == 0
            expected_raw = children if selector & 0xFFFFFFFF == 0xFFFFFFFF else own
            assert projected[1][:144] == oracle.project(expected_raw)
            compositions += 1
        if step % 16 == 0:
            c.call("stale_snapshot_after_update_" + str(step), "snapshot", [handle, state, b"old" * 88])
            c.call("duplicate_after_update_" + str(step), "publish", [handle + own + children, state])

    # Page/unit and task-handle boundaries, including full-bit incarnations.
    for page in (10, 12, 16, 63):
        for pid, incarnation in ((1, 1), ((1 << 31) - 1, oracle.MASK)):
            cfg = oracle.pack(1, pid, incarnation, page)
            _, initialized = c.call("boundary_init_" + str((page, pid)), "init", [cfg, bytes(328)])
            owner = initialized[1]
            raw_a = oracle.raw_value(page, tuple(edges[(i + page) % len(edges)] for i in range(9)))
            raw_b = oracle.raw_value(page, tuple(edges[(2 * i + page) % len(edges)] for i in range(9)))
            _, updated = c.call("boundary_publish_" + str((page, pid)), "publish",
                                [oracle.pack(1, pid, incarnation, 1) + raw_a + raw_b, owner])
            _, snap = c.call("boundary_snapshot_" + str((page, pid)), "snapshot",
                            [oracle.pack(1, pid, incarnation, 2), updated[1], b"b" * 264])
            for selector in (0, 1, oracle.MASK):
                c.call("boundary_project_" + str((page, pid, selector)), "getrusage",
                       [snap[2], b"p" * 288], which=selector)
                compositions += 1

    almost = patch_word(state, 32, oracle.MASK - 1)
    before_max = oracle.pack(1, 4242, 0xF123456789ABCDEF, oracle.MASK - 1)
    _, result = c.call("last_nonwrapping_publication", "publish", [before_max + own + children, almost])
    at_max = result[1]
    maximum = oracle.pack(1, 4242, 0xF123456789ABCDEF, oracle.MASK)
    c.call("exhausted_publication", "publish", [maximum + own + children, at_max])
    c.call("exhausted_snapshot_allowed", "snapshot", [maximum, at_max, b"m" * 264])
    c.call("stale_precedes_headroom", "publish", [before_max + own + children, at_max])
    malformed = patch_word(maximum + own + children, 32, 0)
    c.call("headroom_precedes_payload", "publish", [malformed, at_max])
    for selector in (2, 0xFFFFFFFE, 0xFFFFFFFF00000002):
        c.call("unsupported_project_" + str(selector), "getrusage", [state[64:], b"n" * 288], which=selector)
    return dict(native_composed_getrusage_calls=compositions, consecutive_publications=192,
                physical_usercopy_calls=0, guest_executions=0, live_scheduler_samples=0)


def verify_saved(path):
    path = Path(path).resolve()
    output = path.parent
    result = json.loads(path.read_bytes())
    assert result["schema"] == "heptakernel.task-accounting-owner-native.v1" and result["status"] == "PASS"
    check_sources(output, result["source_inputs"])
    for name, row in result["artifacts"].items():
        raw = (output / name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], name
    counts = collections.Counter()
    previous_index = -1
    for line in (output / "calls.jsonl").read_text().splitlines():
        row = json.loads(line)
        assert row["index"] == previous_index + 1
        validate_row(row)
        previous_index = row["index"]
        counts[row["operation"]] += 1
    assert dict(counts) == result["native_calls_by_operation"]
    assert previous_index + 1 == result["native_subject_entries"]
    assert sum(counts.values()) == result["native_subject_entries"]
    relative = Path(result["library_relative"])
    assert not relative.is_absolute() and ".." not in relative.parts
    library = output / relative
    assert sha(library.read_bytes()) == result["library"]["sha256"]
    measured = measure_stack(library)
    expected_stack = result["stack"]
    for key in ("exports", "capacity_bytes", "multiple", "reserve_bytes",
                "maximum_required_bytes", "full_runtime_stack_proved"):
        assert measured[key] == expected_stack[key], key
    for key in ("analyzer", "decoder"):
        assert {k: measured[key][k] for k in ("bytes", "sha256")} == {
            k: expected_stack[key][k] for k in ("bytes", "sha256")}, key
    return dict(status="SAVED_REPLAY_PASS", rechecked_observations=previous_index + 1,
                native_subject_entries=0, guest_executions=0, stack_recomputed=True,
                source_inputs_checked=len(result["source_inputs"]))


def run(output, core_compiler, disjoint_compiler_dir):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="heptakernel.task-accounting-owner-native.v1", status="FAIL",
                  output=str(output), base_commit="2f4781f6f4899a6b0313ff1a7e2df8956489ef38",
                  native_subject_entries=0, guest_executions=0, live_scheduler_samples=0,
                  physical_usercopy_calls=0, full_linux_acceptance="HOLD")
    try:
        assert (ROOT / SOURCE_NAMES[0]).read_bytes() == author.render().encode("ascii")
        contract = json.loads((ROOT / "compatibility/task-accounting-owner-abi.json").read_bytes())
        assert sha((ROOT / SOURCE_NAMES[0]).read_bytes()) == contract["source_sha256"]
        assert contract["unchanged_providers"] == FIXED
        for name, value in FIXED.items():
            assert sha((ROOT / name).read_bytes()) == value
        inputs = save_sources(output)
        result["source_inputs"] = inputs
        core = core_compiler.resolve()
        directory = disjoint_compiler_dir.resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        result["compiler_qualification"] = disjoint.validate_compiler(directory)
        compiler = directory / "compiler-rebuilt-2"
        result["compilers"] = dict(core=identity(core), disjoint=identity(compiler))
        objects = output / "objects"
        objects.mkdir()
        compiled = [linking.strict.compile_twice(compiler, objects, Path(name).stem,
                                               (ROOT / name).read_bytes()) for name in SOURCE_NAMES]
        owner_records = abi_records(Path(compiled[0]["path"]))
        actual = [[row["name"], row["kind"], row["parameters"], row["result"], row["effects"],
                   row["register_words"], row["calls"], row["contract"]] for row in owner_records]
        assert actual == [[NAMES["init"], 2, [6, 7], 1, 14, 4, 0, 1],
                          [NAMES["publish"], 2, [6, 7], 1, 14, 4, 0, 1],
                          [NAMES["snapshot"], 2, [6, 6, 7], 1, 14, 6, 0, 1]]
        result["compiled_objects"] = compiled
        admission = output / "admission"
        admission.mkdir()
        graph = linking.admit_and_link(core, admission, [Path(row["path"]) for row in compiled],
                                       exported=NAMES["init"],
                                       expected_object_sha256=[row["object_sha256"] for row in compiled])
        result["graph"] = graph
        assert graph["prelink"]["objects"] == 3 and graph["prelink"]["object_capacity"] == 24
        library = Path(graph["linked"]["path"])
        result["library"] = identity(library)
        result["library_relative"] = str(library.relative_to(output))
        result["stack"] = measure_stack(library)
        parsed = elf(library.read_bytes())
        loaded = C.CDLL(str(library))
        result["loaded_before"] = bind_loaded(loaded, parsed)
        c = Campaign(output, loaded)
        try:
            result["campaign"] = campaign(c)
        finally:
            c.close()
            result["native_subject_entries"] = c.total
            result["native_calls_by_operation"] = dict(c.counts)
        result["loaded_after"] = bind_loaded(loaded, parsed)
        assert result["loaded_before"] == result["loaded_after"]
        check_sources(output, inputs)
        result["artifacts"] = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
                               if path.is_file() and not path.is_relative_to(output / "inputs") and path.name != "report.json"}
        result["status"] = "PASS"
        write_json(output / "report.json", result)
        replay = verify_saved(output / "report.json")
        write_json(output / "saved-replay.json", replay)
        return result, replay
    except BaseException as error:
        result["error"] = repr(error)
        write_json(output / "report.json", result)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-saved", type=Path)
    args = parser.parse_args()
    if args.verify_saved:
        assert not any((args.core_compiler, args.disjoint_compiler_dir, args.output))
        print(json.dumps(verify_saved(args.verify_saved), sort_keys=True))
        return
    assert all((args.core_compiler, args.disjoint_compiler_dir, args.output))
    result, replay = run(args.output, args.core_compiler, args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"], native_subject_entries=result["native_subject_entries"],
                          native_calls_by_operation=result["native_calls_by_operation"],
                          graph_objects=result["graph"]["prelink"]["objects"],
                          stack_maximum_bytes=result["stack"]["maximum_required_bytes"],
                          replay=replay, report=str(args.output / "report.json")), sort_keys=True))


if __name__ == "__main__":
    main()
