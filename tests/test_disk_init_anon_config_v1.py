#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native guarded tests and saved replay for the HIA anonymous configuration owner."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration-owner assertions must remain enabled")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_anon_config_v1 as author
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import build_hia_vfs_linked_io as strict
from hia_link_disjoint_support import ExactGuardedView, isolated_call
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
SCHEMA = "heptakernel.disk-init-anon-config-native.v1"
MASK = (1 << 64) - 1
INVALID, BUSY = (-22) & MASK, (-16) & MASK
STATE_BYTES = 65600
CLEAR = ((0, 4096), (8192, 40960))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def source_binding():
    raw = SOURCE.read_bytes()
    assert raw == author.module()
    assert ABI.read_bytes() == (json.dumps(author.contract(raw), indent=2, sort_keys=True) + "\n").encode()
    assert re.findall(rb"^exports\(([^)]+)\)$", raw, re.M) == [EXPORT.encode()]
    assert not re.findall(rb"^import ", raw, re.M)
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [EXPORT.encode(),
        b"config_geometry", b"config_empty", b"config_read_word", b"config_write_word"]
    assert raw.count(b"buffer.store(") == 1 and raw.count(b'"function":"config_write_word"') == 32
    assert raw.count(b'"function":"config_empty"') == 2
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(author.__file__),
                contract=json.loads(ABI.read_bytes()))


def pattern(size, salt):
    unit = bytes((i * 29 + salt) & 255 for i in range(256))
    return (unit * ((size + 255) // 256))[:size]


def fixture(*, salt=83, sizes=(STATE_BYTES, 8, 32), phase=8,
            request=(0x200000, 0x180000, 0x400000, 1), dirty=None):
    state = bytearray(pattern(sizes[0], salt))
    for start, end in CLEAR:
        if start < len(state):
            end = min(end, len(state))
            state[start:end] = bytes(end - start)
    if dirty is not None:
        state[dirty] = 0x81
    phase_bytes = bytearray(sizes[1])
    if len(phase_bytes) >= 8:
        struct.pack_into("<Q", phase_bytes, 0, phase)
    request_bytes = bytearray(sizes[2])
    if len(request_bytes) >= 32:
        struct.pack_into("<QQQQ", request_bytes, 0, *request)
    return [bytes(state), bytes(phase_bytes), bytes(request_bytes)]


def canonical_header(base, root, end):
    # Independent value oracle: do not derive words from the author or source.
    words = [int.from_bytes(b"HKVMC001", "little"), 1, 0x100000, end,
             root, root + 4096, root + 8192, root + 16384,
             base, 40960, base + 32768, base + 36864,
             0x40200000, 64, 0xC01000, 0x4000000,
             base + 40960, 12288, base + 53312, 12288, 4096, 544, 4096] + [0] * 9
    assert len(words) == 32
    return struct.pack("<32Q", *words)


def predict(before):
    state, phase, request = before
    if tuple(map(len, before)) != (65600, 8, 32):
        return INVALID, before
    if int.from_bytes(phase, "little") != 8:
        return BUSY, before
    base, root, end, version = struct.unpack("<4Q", request)
    valid = (version == 1 and 0x100000 <= end <= 0x5DF000 and
             all(value % 4096 == 0 for value in (base, root, end)) and
             0x100000 <= base and base + 65600 <= end and
             0x100000 <= root and root + 24576 <= end and
             (base + 65600 <= root or root + 24576 <= base))
    if not valid:
        return INVALID, before
    if any(any(state[start:end]) for start, end in CLEAR):
        return BUSY, before
    output = bytearray(state)
    output[0:256] = canonical_header(base, root, end)
    return 0, [bytes(output), phase, request]


def cases():
    result = []
    accepted = [(0x200000, 0x180000, 0x400000, 1),
                (0x100000, 0x111000, 0x117000, 1),
                (0x106000, 0x100000, 0x117000, 1),
                (0x5CE000, 0x100000, 0x5DF000, 1)]
    for index, request in enumerate(accepted):
        result.append((f"success-{index}", fixture(salt=index * 67, request=request), 2))
    for root_index, values in enumerate(((0, 1, 256, 4096, 8192, 40960, 65599, 65601),
                                        (0, 1, 7, 9), (0, 1, 8, 24, 31, 33))):
        for value in values:
            sizes = [65600, 8, 32]; sizes[root_index] = value
            result.append((f"shape-{root_index}-{value}", fixture(sizes=tuple(sizes)), 1))
    for bit in (0, 1, 3, 7, 31, 32, 63):
        result.append((f"phase-bit-{bit}", fixture(phase=8 ^ (1 << bit)), 1))
    for index in range(3):
        for value in (0, 1, 0xFF000, 0xFFFFF, 0x100001, 0x200001,
                      0x5DF000, 0x5E0000, 1 << 32, 1 << 63, MASK - 4095, MASK):
            request = [0x200000, 0x180000, 0x400000, 1]; request[index] = value
            result.append((f"geometry-{index}-{value:016x}", fixture(request=tuple(request)), 1))
    for bit in (0, 1, 3, 7, 31, 32, 63):
        result.append((f"version-bit-{bit}", fixture(request=(0x200000, 0x180000, 0x400000, 1 ^ (1 << bit))), 1))
    for offset in (-24576, -4096, 0, 4096, 65536, 69632):
        result.append((f"overlap-{offset}", fixture(request=(0x200000, 0x200000 + offset, 0x400000, 1)), 1))
    positions = set()
    for start, end in CLEAR:
        positions.update((start, start + 1, end - 2, end - 1))
        for edge in range(start, end + 1, 4096):
            positions.update(x for x in (edge - 1, edge) if start <= x < end)
    rng = random.Random(20261228)
    for _ in range(16):
        start, end = rng.choice(CLEAR); positions.add(rng.randrange(start, end))
    for position in sorted(positions):
        result.append((f"nonempty-{position}", fixture(dirty=position), 1))
    result.extend([
        ("shape-before-phase", fixture(sizes=(1, 8, 32), phase=0), 1),
        ("phase-before-geometry", fixture(phase=0, request=(0, 0, 0, 0)), 1),
        ("geometry-before-empty", fixture(request=(0, 0, 0, 0), dirty=0), 1)])
    assert len({name for name, _, _ in result}) == len(result)
    return result


def variants(raw):
    edits = {
        "ignore-phase": (b"phase_ready:bool = compare.eq(phase_word,phase_one)", b"phase_ready:bool = compare.eq(phase_one,phase_one)"),
        "truncate-phase": (b"  phase_ready:bool = compare.eq(phase_word,phase_one)",
            b'  narrow:u32 = int.cast(phase_word) {"mode":"wrap"}\n  wide_phase:u64 = int.cast(narrow) {"mode":"wrap"}\n  phase_ready:bool = compare.eq(wide_phase,phase_one)'),
        "skip-first-byte": (b'head_start:usize = const() {"value":0}', b'head_start:usize = const() {"value":1}'),
        "skip-last-byte": (b'tail_end:usize = const() {"value":40960}', b'tail_end:usize = const() {"value":40959}'),
        "allow-overlap": (b"apart:bool = bool.or(state_first,root_first)", b"apart:bool = compare.eq(db,db)"),
        "wrong-table-b": (b'word11_delta:u64 = const() {"value":36864}', b'word11_delta:u64 = const() {"value":32768}'),
        "wrong-header-offset": (b'word0_at:usize = const() {"value":0}', b'word0_at:usize = const() {"value":8}')}
    result = {}
    for name, (old, new) in edits.items():
        assert raw.count(old) == 1, name
        result[name] = raw.replace(old, new)
    return result


def control_cases():
    return {"ignore-phase": fixture(phase=0),
            "truncate-phase": fixture(phase=0x100000008),
            "skip-first-byte": fixture(dirty=0), "skip-last-byte": fixture(dirty=40959),
            "allow-overlap": fixture(request=(0x200000, 0x200000, 0x400000, 1)),
            "wrong-table-b": fixture(), "wrong-header-offset": fixture()}


def build_graph(name, raw, output, compiler, core):
    objects = output / "objects"; objects.mkdir(parents=True)
    compiled = strict.compile_twice(compiler, objects, name, raw)
    records = abi_records(Path(compiled["path"]))
    assert len(records) == 1
    row = records[0]
    assert (row["kind"], row["name"], row["parameters"], row["result"], row["effects"],
            row["contract"], row["register_words"]) == (2, EXPORT, [7, 6, 6], 1, 14, 1, 6)
    assert compiled["empty_PATH_identical_compiles"] == 2
    admission = output / "admission"; admission.mkdir()
    graph = linking.admit_and_link(core, admission, [Path(compiled["path"])], exported=EXPORT,
        expected_object_sha256=[compiled["object_sha256"]])
    assert (graph["prelink"]["objects"], graph["prelink"]["records"]) == (1, 1)
    return dict(compiled=compiled, graph=graph, library=identity(graph["linked"]["path"]))


def load_function(path):
    library = C.CDLL(str(path)); function = getattr(library, EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3; function.restype = C.c_uint64
    parsed = elf(Path(path).read_bytes()); section = parsed["sections"][".text"]
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][EXPORT]["value"]
    def check():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
    check()
    return library, function, check


def invoke(function, before, side, repeats):
    roots = [ExactGuardedView(raw, readonly=index > 0, side=side, salt=0x39 + index)
             for index, raw in enumerate(before)]
    rows = []
    try:
        spans = sorted((root.base, root.base + len(root.mapping)) for root in roots)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
        current = before
        for repetition in range(repeats):
            expected, prediction = predict(current)
            result = isolated_call(function, [value for root in roots for value in (root.address, root.length)])
            after = [root.observed()[root.offset:root.offset + root.length] for root in roots]
            guards = [root.check(observed) for root, observed in zip(roots, after)] if result["signal"] is None else []
            matched = result["signal"] is None and result["value"] == expected and after == prediction
            rows.append(dict(status="PASS" if matched else "DETECTED_DIFFERENCE", result=result,
                expected_return=expected, guard_side=side, repetition=repetition, guards=guards,
                before_hex=[raw.hex() for raw in current], after_hex=[raw.hex() for raw in after],
                complete_roots_match=after == prediction))
            current = after
            if result["signal"] is not None: break
        return rows
    finally:
        for root in roots: root.close()


def source_paths():
    paths = {SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
    paths.update(disjoint.input_paths()); paths.update(linking.prelink_input_paths())
    return paths


def run(args):
    output = args.output.resolve(); assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_only=bool(args.source_only),
        guest_executions=0, synthetic_numeric_addresses=True, actual_pointer_identity_qualified=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    try:
        report["binding"] = source_binding()
        report["source_inputs"] = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
        for name, row in report["source_inputs"].items():
            path = output / "inputs" / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Path(row["path"]).read_bytes())
        if args.source_only:
            report.update(status="PASS", native_calls=0, incorrect_calls=0); return report
        assert args.core_compiler and args.disjoint_compiler_directory
        core = args.core_compiler.resolve(); directory = args.disjoint_compiler_directory.resolve()
        compiler = directory / "compiler-rebuilt-2"
        report["compiler_qualification"] = disjoint.validate_compiler(directory)
        assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        report["tools"] = dict(core=identity(core), disjoint=identity(compiler), python=identity(sys.executable))
        raw = SOURCE.read_bytes()
        graphs = {name: build_graph(name, body, output / name, compiler, core)
                  for name, body in {"production": raw, **variants(raw)}.items()}
        report["graphs"] = graphs; report["compiler_invocations"] = 2 * len(graphs)
        report["prelink_invocations"] = len(graphs)
        libraries, native, controls = [], [], []
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8", compresslevel=6) as stream:
            library, function, check = load_function(graphs["production"]["library"]["path"]); libraries.append(library)
            for label, before, repeats in cases():
                for side in ("start", "end"):
                    for row in invoke(function, before, side, repeats):
                        row.update(label=label, graph="production")
                        stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                        assert row["status"] == "PASS", (label, side, row["result"])
                        native.append({k: v for k, v in row.items() if k not in ("before_hex", "after_hex")})
            check()
            for label, before in control_cases().items():
                library, function, check = load_function(graphs[label]["library"]["path"]); libraries.append(library)
                row = invoke(function, before, "end", 1)[0]; row.update(label=label, graph=label)
                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                assert row["status"] == "DETECTED_DIFFERENCE" and row["result"]["signal"] is None, label
                check(); controls.append({k: v for k, v in row.items() if k not in ("before_hex", "after_hex")})
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row and identity(output / "inputs" / name)["sha256"] == row["sha256"]
        for row in report["tools"].values(): assert identity(row["path"]) == row
        for row in graphs.values():
            assert identity(row["compiled"]["path"])["sha256"] == row["compiled"]["object_sha256"]
            assert identity(row["library"]["path"]) == row["library"]
        assert source_binding() == report["binding"]
        report.update(status="PASS", native_calls=len(native), incorrect_calls=len(controls),
            native_cases=native, incorrect_controls=controls, calls=identity(output / "calls.jsonl.gz"),
            successful_initializations=sum(row["expected_return"] == 0 for row in native),
            repeated_live_root_refusals=sum(row["repetition"] == 1 for row in native))
        report["artifacts"] = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
                               if path.is_file() and path != output / "report.json"}
        return report
    except BaseException as error:
        report["error"] = repr(error); raise
    finally:
        save(output / "report.json", report)


def replay_guard(guard, initial, after, side, index):
    size = guard["complete_accessible_bytes"]
    assert size >= max(4096, len(initial)) and size % 4096 == 0
    assert guard["length"] == len(initial) == len(after) and guard["exact_guard_side"] == side
    assert guard["readonly"] is (index > 0) and guard["all_bytes_and_canaries_match"] is True
    offset = 0 if side == "start" else size - len(initial)
    old = bytearray([0x39 + index]) * size; old[offset:offset + len(initial)] = initial
    new = bytearray([0x39 + index]) * size; new[offset:offset + len(after)] = after
    assert guard["initial_sha256"] == sha(bytes(old))
    assert guard["expected_sha256"] == sha(bytes(new)) == guard["actual_sha256"]


def replay(path, output):
    def deny(event, arguments):
        if event in ("subprocess.Popen", "ctypes.dlopen", "os.system", "os.posix_spawn"):
            raise AssertionError("Saved replay forbids execution: " + event)
    sys.addaudithook(deny)
    report = json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS" and report["source_only"] is False
    assert source_binding() == report["binding"]
    for name, row in report["source_inputs"].items(): assert identity(ROOT / name) == row
    for row in report["artifacts"].values(): assert identity(row["path"]) == row
    fixtures = {label: (before, repeats) for label, before, repeats in cases()}; controls = control_cases()
    keys = {(label, side, repeat) for label, _, repeats in cases() for side in ("start", "end") for repeat in range(repeats)}
    seen, detected, compared = {}, {}, 0
    with gzip.open(report["calls"]["path"], "rt", encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line); before = [bytes.fromhex(x) for x in row["before_hex"]]
            after = [bytes.fromhex(x) for x in row["after_hex"]]
            assert len(before) == len(after) == len(row["guards"]) == 3
            if row["graph"] == "production":
                key = (row["label"], row["guard_side"], row["repetition"])
                assert key in keys and key not in seen
                initial, _ = fixtures[row["label"]]; canonical = initial
                for _ in range(row["repetition"]): _, canonical = predict(canonical)
                assert before == canonical
            else:
                assert row["label"] == row["graph"] and row["label"] not in detected
                initial = controls[row["label"]]
                assert before == initial and row["guard_side"] == "end" and row["repetition"] == 0
            expected, predicted = predict(before)
            assert row["expected_return"] == expected and row["result"]["signal"] is None and row["result"]["exit"] == 0
            matches = row["result"]["value"] == expected and after == predicted
            assert row["complete_roots_match"] == (after == predicted)
            for index, guard in enumerate(row["guards"]): replay_guard(guard, initial[index], after[index], row["guard_side"], index)
            compared += sum(map(len, before)) + sum(map(len, after))
            compact = {k: v for k, v in row.items() if k not in ("before_hex", "after_hex")}
            if row["graph"] == "production":
                assert matches and row["status"] == "PASS"; seen[key] = compact
            else:
                assert not matches and row["status"] == "DETECTED_DIFFERENCE"; detected[row["label"]] = compact
    assert set(seen) == keys and list(seen.values()) == report["native_cases"]
    assert set(detected) == set(controls) == set(variants(SOURCE.read_bytes()))
    assert list(detected.values()) == report["incorrect_controls"]
    assert len(seen) == report["native_calls"] and len(detected) == report["incorrect_calls"]
    assert report["successful_initializations"] == sum(row["expected_return"] == 0 for row in seen.values())
    assert report["repeated_live_root_refusals"] == sum(row["repetition"] == 1 for row in seen.values())
    result = dict(schema=SCHEMA + ".replay", status="PASS", source_report=identity(path),
        saved_native_calls=len(seen), saved_incorrect_calls=len(detected),
        complete_before_after_bytes_checked=compared, new_compiler_invocations=0,
        new_native_calls=0, new_guest_executions=0, full_linux_acceptance="HOLD")
    assert not output.exists(); save(output, result); return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-directory", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    row = replay(args.replay.resolve(), args.output.resolve()) if args.replay else run(args)
    print(json.dumps({k: row.get(k) for k in ("status", "source_only", "native_calls", "incorrect_calls",
        "successful_initializations", "repeated_live_root_refusals", "saved_native_calls", "saved_incorrect_calls",
        "complete_before_after_bytes_checked", "new_native_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
