#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native guarded tests and saved replay for cold HIA paging-header configuration."""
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
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration-owner assertions must remain enabled")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_paging_config_v1 as author
import author_disk_init_paging_config_boot_v1 as boot_author
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import build_hia_vfs_linked_io as strict
from hia_link_disjoint_support import ExactGuardedView, isolated_call
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
SCHEMA = "heptakernel.disk-init-paging-config-native.v1"
MASK = (1 << 64) - 1
INVALID, BUSY = (-22) & MASK, (-16) & MASK
STATE_BYTES = 64
DOC = ROOT / "docs/native-disk-init-paging-config-v1.md"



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
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [
        EXPORT.encode(), b"paging_config_geometry", b"paging_config_extent", b"paging_config_disjoint",
        b"paging_config_empty", b"paging_config_read_word", b"paging_config_write_word"]
    assert raw.count(b"buffer.store(") == 1
    assert raw.count(b'"function":"paging_config_write_word"') == 8
    assert raw.count(b'"function":"paging_config_empty"') == 1
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(author.__file__),
                contract=json.loads(ABI.read_bytes()), caller_derivation=boot_author.check())


def fixture(*, sizes=(64, 8, 40), phase=2,
            request=(0x200000, 0x180000, 0x188000, 0x400000, 1), dirty=None):
    header = bytearray(sizes[0])
    if dirty is not None:
        header[dirty] = 0x81
    phase_bytes = bytearray(sizes[1])
    if len(phase_bytes) >= 8:
        struct.pack_into("<Q", phase_bytes, 0, phase)
    request_bytes = bytearray(sizes[2])
    if len(request_bytes) >= 40:
        struct.pack_into("<5Q", request_bytes, 0, *request)
    return [bytes(header), bytes(phase_bytes), bytes(request_bytes)]


def predict(before):
    header, phase, request = before
    if tuple(map(len, before)) != (64, 8, 40):
        return INVALID, before
    if int.from_bytes(phase, "little") != 2:
        return BUSY, before
    base, root, copy, end, version = struct.unpack("<5Q", request)
    spans = [(base, base + 64), (root, root + 24576), (copy, copy + 8192)]
    valid = (version == 1 and 0x100000 < end <= 0x5DF000 and end % 4096 == 0 and
             all(start % 4096 == 0 and 0x100000 <= start < limit <= end for start, limit in spans))
    ordered = sorted(spans)
    valid = valid and all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    if not valid:
        return INVALID, before
    if any(header):
        return BUSY, before
    # The independent oracle uses the original paging provider's eight-word ABI.
    result = struct.pack("<8Q", 3, 0x100000, end, root, 0, 0, 0, copy)
    return 0, [result, phase, request]

def cases():
    result = []
    accepted = [
        (0x200000, 0x180000, 0x188000, 0x400000, 1),
        (0x100000, 0x101000, 0x107000, 0x109000, 1),
        (0x106000, 0x100000, 0x107000, 0x109000, 1),
        (0x102000, 0x103000, 0x100000, 0x109000, 1),
        (0x100000, 0x5D9000, 0x200000, 0x5DF000, 1),
        (0x5DE000, 0x100000, 0x106000, 0x5DF000, 1)]
    for index, request in enumerate(accepted):
        result.append((f"success-{index}", fixture(request=request), 2))
    for root_index, values in enumerate(((0, 1, 7, 63, 65, 128),
                                        (0, 1, 7, 9, 16), (0, 1, 8, 32, 39, 41, 64))):
        for value in values:
            sizes = [64, 8, 40]; sizes[root_index] = value
            result.append((f"shape-{root_index}-{value}", fixture(sizes=tuple(sizes)), 1))
    for bit in range(64):
        result.append((f"phase-bit-{bit}", fixture(phase=2 ^ (1 << bit)), 1))
        result.append((f"version-bit-{bit}", fixture(request=(0x200000,0x180000,0x188000,0x400000,1 ^ (1 << bit))), 1))
    for index in range(4):
        for value in (0, 1, 0xFF000, 0xFFFFF, 0x100001, 0x400000,
                      0x5DF000, 0x5E0000, 1 << 32, 1 << 63, MASK - 4095, MASK):
            request = [0x200000, 0x180000, 0x188000, 0x400000, 1]; request[index] = value
            result.append((f"geometry-{index}-{value:016x}", fixture(request=tuple(request)), 1))
        for offset in (1, 7, 8, 63, 64, 2048, 4095):
            request = [0x200000, 0x180000, 0x188000, 0x400000, 1]; request[index] += offset
            result.append((f"alignment-{index}-{offset}", fixture(request=tuple(request)), 1))
    separated = [
        (0x200000, 0x1FA000, 0x300000), (0x200000, 0x1FB000, 0x300000),
        (0x200000, 0x200000, 0x300000), (0x200000, 0x201000, 0x300000),
        (0x200000, 0x300000, 0x1FE000), (0x200000, 0x300000, 0x1FF000),
        (0x200000, 0x300000, 0x200000), (0x200000, 0x300000, 0x201000),
        (0x100000, 0x200000, 0x1FE000), (0x100000, 0x200000, 0x1FF000),
        (0x100000, 0x200000, 0x200000), (0x100000, 0x200000, 0x205000),
        (0x100000, 0x200000, 0x206000)]
    for index, positions in enumerate(separated):
        result.append((f"extent-separation-{index}", fixture(request=(*positions,0x400000,1)), 1))
    for position in range(64):
        result.append((f"nonempty-{position}", fixture(dirty=position), 1))
    result.extend([
        ("shape-before-phase", fixture(sizes=(1,8,40), phase=0), 1),
        ("phase-before-geometry", fixture(phase=0,request=(0,0,0,0,0)), 1),
        ("geometry-before-empty", fixture(request=(0,0,0,0,0),dirty=0), 1)])
    assert len({name for name,_,_ in result}) == len(result)
    return result


def variants(raw):
    edits = {
        "ignore-phase": (b"phase_ready:bool = compare.eq(phase_word,phase_required)",
                         b"phase_ready:bool = compare.eq(phase_required,phase_required)"),
        "truncate-phase": (b"  phase_ready:bool = compare.eq(phase_word,phase_required)",
            b'  narrow:u32 = int.cast(phase_word) {"mode":"wrap"}\n  wide:u64 = int.cast(narrow) {"mode":"wrap"}\n  phase_ready:bool = compare.eq(wide,phase_required)'),
        "ignore-version": (b"version_ok:bool = compare.eq(version,version_one)",
                           b"version_ok:bool = compare.eq(version_one,version_one)"),
        "skip-first-byte": (b'first:usize = const() {"value":0}', b'first:usize = const() {"value":1}'),
        "skip-last-byte": (b'limit:usize = const() {"value":64}', b'limit:usize = const() {"value":63}'),
        "allow-overlap": (b"apart:bool = bool.or(left_first,right_first)", b"apart:bool = compare.eq(left,left)"),
        "allow-wrap": (b"no_wrap:bool = compare.gt(limit,base)", b"no_wrap:bool = compare.eq(base,base)"),
        "wrong-root": (b"word3:u64 = int.add.wrap(wr,word3_delta)", b"word3:u64 = int.add.wrap(wc,word3_delta)"),
        "wrong-header-offset": (b'word3_at:usize = const() {"value":24}', b'word3_at:usize = const() {"value":16}')}
    result = {}
    for name,(old,new) in edits.items():
        assert raw.count(old)==1,name
        result[name]=raw.replace(old,new)
    return result


def control_cases():
    return {"ignore-phase":fixture(phase=0), "truncate-phase":fixture(phase=0x100000002),
            "ignore-version":fixture(request=(0x200000,0x180000,0x188000,0x400000,0)),
            "skip-first-byte":fixture(dirty=0), "skip-last-byte":fixture(dirty=63),
            "allow-overlap":fixture(request=(0x200000,0x200000,0x300000,0x400000,1)),
            "allow-wrap":fixture(request=(0x200000,MASK-4095,0x188000,0x400000,1)),
            "wrong-root":fixture(), "wrong-header-offset":fixture()}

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
    # Follow this module's actual local dependency graph. Unrelated imports in
    # another caller must not change the frozen source catalog.
    paths = {SOURCE, ABI, DOC, boot_author.ORIGINAL, boot_author.TARGET}
    paths.update(ROOT / name for name in boot_author.ORDER_INPUTS)
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    pending = [sys.modules[__name__]]
    visited = set()
    while pending:
        module = pending.pop()
        if id(module) in visited:
            continue
        visited.add(id(module))
        filename = getattr(module, "__file__", None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        for value in tuple(vars(module).values()):
            if isinstance(value, Path):
                candidate = value.resolve()
                if candidate.is_relative_to(ROOT) and candidate.is_file():
                    paths.add(candidate)
            elif isinstance(value, types.ModuleType):
                pending.append(value)
            else:
                owner = getattr(value, "__module__", None)
                if isinstance(owner, str) and owner in sys.modules:
                    pending.append(sys.modules[owner])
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
        assert set(report["source_inputs"]) == {str(path.relative_to(ROOT)) for path in source_paths()}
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
        if event.startswith(("subprocess.", "ctypes.", "os.exec", "os.spawn", "os.posix_spawn")) or event in ("os.system", "os.fork", "os.forkpty", "pty.spawn"):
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
