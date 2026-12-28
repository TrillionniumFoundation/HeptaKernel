#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real HIA cold-to-anonymous-memory phase transfer.

The host fixtures provide successful or refused cold-owner results explicitly.
This gate proves the transfer's byte contract; real boot and VM adoption require
their own complete guest graph.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native phase-transfer assertions must remain enabled")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import build_hia_vfs_linked_io as strict
from hia_link_disjoint_support import ExactGuardedView, isolated_call
from hia_link_views_support import abi_records
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_bitmap_anon_handoff_v1.hepta"
ABI = ROOT / "compatibility/disk-init-bitmap-anon-handoff-v1.json"
EXPORT = "native_disk_init_bitmap_anon_handoff"
SCHEMA = "heptakernel.disk-init-bitmap-anon-handoff-native.v1"
MASK = (1 << 64) - 1
INVALID, BUSY = (-22) & MASK, (-16) & MASK
STATE_BYTES, PHASE_BYTES, COUNTERS_AT = 77920, 8, 77888
CLEAR = ((12288, 16384), (20480, 53248))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

def source_binding():
    raw = SOURCE.read_bytes()
    contract = json.loads(ABI.read_bytes())
    assert contract["schema"] == "heptakernel.disk-init-bitmap-anon-handoff.v1"
    assert contract["source"] == str(SOURCE.relative_to(ROOT))
    assert contract["source_sha256"] == sha(raw)
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["export"] == EXPORT
    assert contract["arguments"] == ["state:mutbuf", "phase:mutbuf", "cold_status:u64"]
    assert contract["scalar_register_words"] == 5
    assert contract["exact_buffer_bytes"] == [STATE_BYTES, PHASE_BYTES]
    assert contract["clear_intervals"] == [list(pair) for pair in CLEAR]
    assert contract["counter_words"] == [1, 0, 1, 0]
    assert contract["counter_offset"] == COUNTERS_AT
    assert contract["caller_requires_disjoint_mutable_roots"] is True
    assert contract["default_runtime_installed"] is False
    assert contract["full_linux_acceptance"] == "HOLD"
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert re.findall(rb"^exports\(([^)]+)\)$", raw, re.M) == [EXPORT.encode()]
    assert not re.findall(rb"^import ", raw, re.M)
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [
        EXPORT.encode(), b"handoff_read_word", b"handoff_clear"]
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract)

def pattern(size, salt):
    unit = bytes((i * 29 + salt) & 255 for i in range(256))
    return (unit * ((size + 255) // 256))[:size]

def fixture(*, salt=83, state_size=STATE_BYTES, phase_size=PHASE_BYTES,
            phase_value=0, counters=(1, 0, 1, 0)):
    state = bytearray(pattern(state_size, salt))
    if state_size >= STATE_BYTES:
        struct.pack_into("<QQQQ", state, COUNTERS_AT, *counters)
    phase = bytearray(phase_size)
    if phase_size >= PHASE_BYTES:
        struct.pack_into("<Q", phase, 0, phase_value)
    return [bytes(state), bytes(phase)]

def predict(before, cold_status):
    original, phase = before
    if len(original) != STATE_BYTES or len(phase) != PHASE_BYTES:
        return INVALID, before
    if int.from_bytes(phase, "little") != 0:
        return BUSY, before
    if cold_status != 0:
        return cold_status, before
    if struct.unpack_from("<QQQQ", original, COUNTERS_AT) != (1, 0, 1, 0):
        return INVALID, before
    after = bytearray(original)
    for begin, end in CLEAR:
        after[begin:end] = bytes(end - begin)
    return 0, [bytes(after), (1).to_bytes(8, "little")]

def cases():
    result = []
    for salt in (0, 1, 83, 255):
        result.append((f"success-pattern-{salt}", fixture(salt=salt), 0, 2))
    for size in (0, 1, 12288, 16384, 20480, 53248, 77888, STATE_BYTES - 1, STATE_BYTES + 1):
        result.append((f"state-shape-{size}", fixture(state_size=size), 0, 1))
    for size in (0, 1, 7, 9):
        result.append((f"phase-shape-{size}", fixture(phase_size=size), 0, 1))
    for bit in range(64):
        result.append((f"phase-bit-{bit}", fixture(phase_value=1 << bit), 0, 1))
    for word in range(4):
        for bit in range(64):
            values = [1, 0, 1, 0]
            values[word] ^= 1 << bit
            result.append((f"receipt-word-{word}-bit-{bit}",
                           fixture(counters=tuple(values)), 0, 1))
    for value in (1, 0xFFFFFFFF, 0x100000000, 0x8000000000000000,
                  0xDEADBEEF01234567, INVALID, BUSY, MASK):
        result.append((f"cold-result-{value:016x}", fixture(), value, 1))
    result.append(("phase-precedes-cold", fixture(phase_value=1), MASK, 1))
    result.append(("shape-precedes-phase", fixture(state_size=1, phase_value=1), MASK, 1))
    return result

def mutations(raw):
    replacements = {
        "overwrite-allocator-metadata": (
            b'context_tail_at:usize = const() {"value":20480}',
            b'context_tail_at:usize = const() {"value":16384}'),
        "leave-retired-boot-byte": (
            b'context_head_at:usize = const() {"value":12288}',
            b'context_head_at:usize = const() {"value":12289}'),
        "accept-repeated-transfer": (
            b"phase_fresh:bool = compare.eq(phase_word,phase_zero)",
            b"phase_fresh:bool = compare.eq(phase_word,phase_word)"),
        "ignore-cold-failure": (
            b"cold_ok:bool = compare.eq(cold_result,cold_zero)",
            b"cold_ok:bool = compare.eq(cold_result,cold_result)"),
        "truncate-pmm-count": (
            b"  pmm_count_ok:bool = compare.eq(pmm_count,count_one)",
            b'  count_narrow:u32 = int.cast(pmm_count) {"mode":"wrap"}\n'
            b'  count_wide:u64 = int.cast(count_narrow) {"mode":"wrap"}\n'
            b"  pmm_count_ok:bool = compare.eq(count_wide,count_one)"),
        "wrong-phase-commit": (
            b'committed:u8 = const() {"value":1}',
            b'committed:u8 = const() {"value":2}')}
    changed = {}
    for label, (old, new) in replacements.items():
        assert raw.count(old) == 1, label
        changed[label] = raw.replace(old, new)
    return changed

def control_cases():
    return {
        "overwrite-allocator-metadata": (fixture(), 0),
        "leave-retired-boot-byte": (fixture(), 0),
        "accept-repeated-transfer": (fixture(phase_value=1), 0),
        "ignore-cold-failure": (fixture(), 0xDEADBEEF01234567),
        "truncate-pmm-count": (fixture(counters=(0x100000001, 0, 1, 0)), 0),
        "wrong-phase-commit": (fixture(), 0)}

def build_graph(label, raw, directory, compiler, core):
    objects = directory / "objects"
    objects.mkdir(parents=True)
    compiled = strict.compile_twice(compiler, objects, label, raw)
    records = abi_records(Path(compiled["path"]))
    assert len(records) == 1
    record = records[0]
    assert record["kind"] == 2 and record["name"] == EXPORT
    assert record["parameters"] == [7, 7, 1]
    assert record["result"] == 1 and record["effects"] == 14
    assert record["contract"] == 1 and record["register_words"] == 5
    assert compiled["empty_PATH_identical_compiles"] == 2
    stem = Path(compiled["path"]).with_suffix("")
    for index in range(2):
        assert not Path(str(stem) + f".compile-{index}.stderr").read_bytes()
    admission = directory / "admission"
    admission.mkdir()
    graph = linking.admit_and_link(core, admission, [Path(compiled["path"])],
        exported=EXPORT, expected_object_sha256=[compiled["object_sha256"]])
    assert (graph["prelink"]["objects"], graph["prelink"]["records"]) == (1, 1)
    return dict(compiled=compiled, graph=graph, library=identity(graph["linked"]["path"]))

def load_function(path):
    library = C.CDLL(str(path))
    function = getattr(library, EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.c_uint64]
    function.restype = C.c_uint64
    parsed = elf(Path(path).read_bytes())
    section = parsed["sections"][".text"]
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][EXPORT]["value"]
    def check():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
    check()
    return library, function, check

def invoke(function, before, cold_status, side, repeats):
    roots = [ExactGuardedView(raw, readonly=False, side=side, salt=0x39 + i)
             for i, raw in enumerate(before)]
    rows = []
    try:
        spans = sorted((root.base, root.base + len(root.mapping)) for root in roots)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
        current = before
        for repetition in range(repeats):
            expected, prediction = predict(current, cold_status)
            result = isolated_call(function, [value for root in roots
                for value in (root.address, root.length)] + [cold_status])
            after = [root.observed()[root.offset:root.offset + root.length] for root in roots]
            guards = []
            if result["signal"] is None:
                guards = [root.check(observed) for root, observed in zip(roots, after)]
            matched = result["signal"] is None and result["value"] == expected and after == prediction
            rows.append(dict(status="PASS" if matched else "DETECTED_DIFFERENCE",
                result=result, expected_return=expected, cold_status=cold_status,
                guard_side=side, repetition=repetition, guards=guards,
                before_hex=[raw.hex() for raw in current],
                after_hex=[raw.hex() for raw in after],
                complete_roots_match=after == prediction))
            current = after
            if result["signal"] is not None:
                break
        return rows
    finally:
        for root in roots:
            root.close()

def source_paths():
    paths = {SOURCE, ABI, Path(__file__).resolve()}
    for mod in tuple(sys.modules.values()):
        filename = getattr(mod, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    return paths

def run(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT), "Evidence must remain outside the source worktree"
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
        source_only=bool(args.source_only), guest_executions=0,
        physical_provider_behavior_qualified=False, cold_owner_result_is_host_fixture=True,
        final_guest_stack_qualified=False, default_runtime_installed=False,
        full_linux_acceptance="HOLD")
    try:
        report["binding"] = source_binding()
        report["source_inputs"] = {str(path.relative_to(ROOT)): identity(path)
            for path in sorted(source_paths())}
        for name, row in report["source_inputs"].items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(row["path"]).read_bytes())
        if args.source_only:
            report.update(status="PASS", native_calls=0, incorrect_calls=0)
            return report
        assert args.core_compiler and args.disjoint_compiler_directory
        core = args.core_compiler.resolve()
        directory = args.disjoint_compiler_directory.resolve()
        compiler = directory / "compiler-rebuilt-2"
        report["compiler_qualification"] = disjoint.validate_compiler(directory)
        assert sha(core.read_bytes()) == json.loads(
            (ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        report["tools"] = dict(core=identity(core), disjoint=identity(compiler),
                               python=identity(sys.executable))
        raw = SOURCE.read_bytes()
        variants = {"production": raw, **mutations(raw)}
        graphs = {name: build_graph(name, body, output / name, compiler, core)
                  for name, body in variants.items()}
        report["graphs"] = graphs
        report["compiler_invocations"] = 2 * len(graphs)
        report["prelink_invocations"] = len(graphs)
        libraries, native, controls = [], [], []
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8", compresslevel=6) as stream:
            library, function, check = load_function(graphs["production"]["library"]["path"])
            libraries.append(library)
            for label, before, cold_status, repeats in cases():
                for side in ("start", "end"):
                    for row in invoke(function, before, cold_status, side, repeats):
                        row.update(label=label, graph="production")
                        stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                        assert row["status"] == "PASS", (label, side, row["result"])
                        native.append({k: v for k, v in row.items()
                                       if k not in ("before_hex", "after_hex")})
            check()
            for name, (before, cold_status) in control_cases().items():
                library, function, check = load_function(graphs[name]["library"]["path"])
                libraries.append(library)
                row = invoke(function, before, cold_status, "end", 1)[0]
                row.update(label=name, graph=name)
                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                assert row["status"] == "DETECTED_DIFFERENCE", name
                assert row["result"]["signal"] is None, "Controls require semantic rejection"
                check()
                controls.append({k: v for k, v in row.items()
                                 if k not in ("before_hex", "after_hex")})
        assert set(report["source_inputs"]) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row, ("source changed", name)
            assert identity(output / "inputs" / name)["sha256"] == row["sha256"]
        for row in report["tools"].values():
            assert identity(row["path"]) == row
        for graph in graphs.values():
            assert identity(graph["compiled"]["path"])["sha256"] == graph["compiled"]["object_sha256"]
            assert identity(graph["library"]["path"]) == graph["library"]
        assert source_binding() == report["binding"]
        report.update(status="PASS", native_calls=len(native), incorrect_calls=len(controls),
            semantic_controls_detected=len(controls), native_cases=native,
            incorrect_controls=controls, calls=identity(output / "calls.jsonl.gz"),
            successful_phase_transfers=sum(row["expected_return"] == 0 for row in native),
            repeated_live_root_refusals=sum(row["repetition"] == 1 for row in native),
            source_unchanged_after_execution=True)
        report["artifacts"] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*")) if path.is_file() and path != output / "report.json"}
        return report
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save(output / "report.json", report)

def replay_guard(guard, initial, after, side, salt):
    size = guard["complete_accessible_bytes"]
    assert size >= max(4096, len(initial)) and size % 4096 == 0
    assert guard["length"] == len(initial) == len(after)
    assert guard["exact_guard_side"] == side and guard["readonly"] is False
    assert guard["all_bytes_and_canaries_match"] is True
    offset = 0 if side == "start" else size - len(initial)
    original = bytearray([salt]) * size
    original[offset:offset + len(initial)] = initial
    expected = bytearray([salt]) * size
    expected[offset:offset + len(after)] = after
    assert guard["initial_sha256"] == sha(bytes(original))
    assert guard["expected_sha256"] == sha(bytes(expected)) == guard["actual_sha256"]

def replay(path, output):
    def deny(event, arguments):
        if event in ("subprocess.Popen", "ctypes.dlopen", "os.system", "os.posix_spawn"):
            raise AssertionError("Saved replay forbids new execution: " + event)
    sys.addaudithook(deny)
    report = json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["source_only"] is False
    assert source_binding() == report["binding"]
    assert set(report["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for name, row in report["source_inputs"].items():
        assert identity(ROOT / name) == row
    for row in report["artifacts"].values():
        assert identity(row["path"]) == row
    fixtures = {label: (before, cold, repeats) for label, before, cold, repeats in cases()}
    control_fixtures = control_cases()
    expected_keys = {(label, side, repetition) for label, _, _, repeats in cases()
                     for side in ("start", "end") for repetition in range(repeats)}
    productions, controls, compared, mappings = {}, {}, 0, 0
    with gzip.open(report["calls"]["path"], "rt", encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            before = [bytes.fromhex(raw) for raw in row["before_hex"]]
            after = [bytes.fromhex(raw) for raw in row["after_hex"]]
            assert len(before) == len(after) == len(row["guards"]) == 2
            if row["graph"] == "production":
                key = (row["label"], row["guard_side"], row["repetition"])
                assert key in expected_keys and key not in productions
                initial, cold, repeats = fixtures[row["label"]]
                assert row["cold_status"] == cold
                canonical_before = initial
                for _ in range(row["repetition"]):
                    _, canonical_before = predict(canonical_before, cold)
                assert before == canonical_before
            else:
                assert row["label"] == row["graph"] and row["label"] in control_fixtures
                assert row["label"] not in controls
                initial, cold = control_fixtures[row["label"]]
                assert before == initial and row["cold_status"] == cold
                assert row["guard_side"] == "end" and row["repetition"] == 0
            expected, prediction = predict(before, row["cold_status"])
            assert expected == row["expected_return"]
            assert row["result"]["signal"] is None and row["result"]["exit"] == 0
            matches = row["result"]["value"] == expected and after == prediction
            assert row["complete_roots_match"] == (after == prediction)
            for index, guard in enumerate(row["guards"]):
                replay_guard(guard, initial[index], after[index], row["guard_side"], 0x39 + index)
                mappings += guard["complete_accessible_bytes"]
            compared += sum(map(len, before)) + sum(map(len, after))
            compact = {k: v for k, v in row.items() if k not in ("before_hex", "after_hex")}
            if row["graph"] == "production":
                assert matches and row["status"] == "PASS"
                productions[key] = compact
            else:
                assert not matches and row["status"] == "DETECTED_DIFFERENCE"
                controls[row["label"]] = compact
    assert len(productions) == len(expected_keys) == report["native_calls"]
    assert set(productions) == expected_keys
    assert list(productions.values()) == report["native_cases"]
    assert len(controls) == len(mutations(SOURCE.read_bytes())) == report["incorrect_calls"]
    assert set(controls) == set(mutations(SOURCE.read_bytes()))
    assert list(controls.values()) == report["incorrect_controls"]
    assert report["semantic_controls_detected"] == len(controls)
    assert report["successful_phase_transfers"] == sum(row["expected_return"] == 0 for row in productions.values())
    assert report["repeated_live_root_refusals"] == sum(row["repetition"] == 1 for row in productions.values())
    result = dict(schema=SCHEMA + ".replay", status="PASS", source_report=identity(path),
        saved_native_calls=len(productions), saved_incorrect_calls=len(controls),
        complete_before_after_bytes_checked=compared,
        complete_accessible_mapping_bytes_checked=mappings, new_compiler_invocations=0,
        new_native_calls=0, new_guest_executions=0, full_linux_acceptance="HOLD")
    assert not output.exists()
    save(output, result)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-directory", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.replay.resolve(), args.output.resolve()) if args.replay else run(args)
    print(json.dumps({key: result.get(key) for key in
        ("status", "source_only", "native_calls", "incorrect_calls",
         "successful_phase_transfers", "repeated_live_root_refusals",
         "saved_native_calls", "saved_incorrect_calls",
         "complete_before_after_bytes_checked", "new_native_calls")}, sort_keys=True))

if __name__ == "__main__":
    main()
