#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA complete-ring list partition and rotation qualification."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native list checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import hia_primitives_native as native
import linux_list_partition_v1_cases as model
import author_linux_list_partition_v1 as author
from linux_list_partition_v1_cases import OPS, EXPORTS, INVALID, cases, expected_record

SOURCE = ROOT / "src/linux_list_partition_v1.hepta"
ABI = ROOT / "compatibility/native-linux-list-partition-v1-abi.json"
SPECS = {name: {"parameters": [7] + [1] * OPS[op], "effects": 14}
         for op, name in EXPORTS.items()}


def execute_cases(output, loaded):
    counters, groups, retained = Counter(), Counter(), None
    log_path = output / "observations.jsonl.gz"
    with log_path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
        for index, item in enumerate(cases()):
            expected = expected_record(index, item)
            before = bytes.fromhex(expected["before"])
            if item["group"].startswith("history/") and retained and retained[0] == item["group"]:
                memory = retained[1]
                assert memory.raw == before, ("history discontinuity", index)
            else:
                memory = C.create_string_buffer(before, len(before))
            address = C.addressof(memory) + 32 + item["alignment"]
            assert address % 8 == item["alignment"]
            actual_before = memory.raw.hex()
            result = loaded[EXPORTS[item["op"]]](address, item["length"], *item["args"])
            actual = {**expected, "before": actual_before, "result": result, "after": memory.raw.hex()}
            compressed.write((json.dumps(actual, sort_keys=True) + "\n").encode())
            assert actual == expected, (index, item["group"], item["op"], result, item["result"])
            counters[item["op"]] += 1
            groups[item["group"].split("/")[0]] += 1
            retained = (item["group"], memory)
    loaded.check()
    return {"native_calls": sum(counters.values()), "calls_by_operation": dict(counters),
            "case_groups": dict(groups), "log": native.identity(log_path),
            "complete_allocation_comparisons": sum(counters.values()), "host_alignments": list(range(8))}


def protected_worker(build_report):
    loaded = native.Loaded(build_report)
    system = C.CDLL(None)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    pointer = C.addressof(C.c_ubyte.from_buffer(page))
    assert system.mprotect(pointer, mmap.PAGESIZE, 0) == 0
    calls = 0
    for op, name in EXPORTS.items():
        for length in model.BAD_LENGTHS:
            assert loaded[name](pointer, length, *([0] * OPS[op])) == INVALID
            calls += 1
    args_by_operation = {"cut_position": [16, 0, 64], "rotate_to_front": [80, 0]}
    for op, args in args_by_operation.items():
        for index in range(len(args)):
            for bad in model.BAD_OFFSETS:
                invalid = args.copy()
                invalid[index] = bad
                assert loaded[EXPORTS[op]](pointer, 192, *invalid) == INVALID
                calls += 1
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    page[:64] = model.model_bytes(4, {0: [2, 3], 1: []})
    snapshot = page[:]
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ) == 0
    assert loaded[EXPORTS["cut_position"]](pointer, 64, 16, 0, 0) == 0
    assert loaded[EXPORTS["rotate_to_front"]](pointer, 64, 32, 0) == 0
    assert page[:] == snapshot
    calls += 2
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    page[:32] = model.model_bytes(2, {0: [], 1: []})
    snapshot = page[:]
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ) == 0
    assert loaded[EXPORTS["cut_position"]](pointer, 32, 16, 0, 0) == 0
    assert page[:] == snapshot
    calls += 1
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    page.close()
    loaded.check()
    return {"status": "PASS", "calls": calls, "invalid_offsets_use_prot_none": True,
            "invalid_views_use_prot_none": True, "readonly_noops": 3}


def control_sources():
    source = SOURCE.read_bytes()
    changes = {
        "cut-omits-source-publication": (
            b'  cut_source_next_written:u64 = call(cut_arena,cut_source,cut_after) {"function":"list_part_v1_store"}\n',
            b''),
        "rotate-is-noop": (
            b'  ch_already_front:bool = compare.eq(ch_first,ch_entry)',
            b'  ch_already_front:bool = compare.eq(ch_entry,ch_entry)'),
        "walk-stops-at-target": (
            b'  a_closed:bool = compare.eq(a_next,a_head)',
            b'  a_closed:bool = compare.eq(a_node,a_target)'),
        "walk-ignores-target": (
            b'  a_seen:bool = bool.or(a_found,a_match)',
            b'  a_seen:bool = compare.eq(a_node,a_node)'),
        "cut-accepts-nonempty-destination": (
            b'  d_detached:bool = bool.and(d_next_self,d_prev_self)',
            b'  d_detached:bool = compare.eq(d_head,d_head)'),
    }
    for name, (old, new) in changes.items():
        assert source.count(old) == 1
        yield name, source.replace(old, new)


def compiled_controls(output, core, directory):
    output.mkdir()
    rows = []
    for name, source in control_sources():
        path = output / (name + ".hepta")
        path.write_bytes(source)
        built = native.build(output / name, path, SPECS, core, directory)
        loaded = native.Loaded(built)
        calls = 0
        for index, item in enumerate(cases()):
            expected = expected_record(index, item)
            before = bytes.fromhex(expected["before"])
            memory = C.create_string_buffer(before, len(before))
            address = C.addressof(memory) + 32 + item["alignment"]
            result = loaded[EXPORTS[item["op"]]](address, item["length"], *item["args"])
            calls += 1
            actual = {**expected, "before": before.hex(), "after": memory.raw.hex(), "result": result}
            if actual != expected:
                rows.append({"name": name, "build_report": native.identity(output / name / "report.json"),
                             "calls_before_detection": calls, "case": expected, "observed": actual,
                             "detected": True})
                break
        else:
            raise AssertionError(("compiled incorrect implementation was accepted", name))
        loaded.check()
    return rows


def replay(report):
    output = Path(report["output"])
    assert report["status"] == "PASS" and report["schema"] == "heptakernel.linux-list-partition-v1-native.v1"
    for group in ("source_inputs", "artifacts"):
        for row in report[group].values():
            assert native.identity(row["path"]) == row
    native.verify_build(report["build"])
    counters = Counter()
    with gzip.open(output / "observations.jsonl.gz", "rt") as stream:
        for index, item in enumerate(cases()):
            row = json.loads(next(stream))
            assert row == expected_record(index, item)
            counters[item["op"]] += 1
        assert stream.read() == ""
    assert dict(counters) == report["host"]["calls_by_operation"]
    assert sum(counters.values()) == report["host"]["native_calls"]
    assert report["protected"] == json.loads((output / "protected.stdout").read_bytes())
    assert report["protected"]["status"] == "PASS" and report["protected"]["calls"] == 62
    controls = report["compiled_controls"]
    assert [r["name"] for r in controls] == [name for name, _ in control_sources()]
    for row in controls:
        assert native.identity(row["build_report"]["path"]) == row["build_report"]
        native.verify_build(json.loads(Path(row["build_report"]["path"]).read_bytes()))
        expected = next(expected_record(i, item) for i, item in enumerate(cases()) if i == row["case"]["index"])
        assert row["case"] == expected and row["calls_before_detection"] == expected["index"] + 1
        assert row["observed"] != expected and row["detected"] is True
    return {"status": "PASS", "records_replayed": sum(counters.values()),
            "compiled_controls_checked": len(controls), "new_subject_compiles": 0,
            "new_subject_calls": 0, "new_library_loads": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected-worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.protected_worker:
        print(json.dumps(protected_worker(json.loads(args.protected_worker.read_bytes())), sort_keys=True))
        return
    if args.verify_only:
        print(json.dumps(replay(json.loads(args.verify_only.read_bytes())), sort_keys=True))
        return
    if not all((args.core_compiler, args.disjoint_compiler_dir, args.output)):
        parser.error("--core-compiler, --disjoint-compiler-dir and --output are required")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "heptakernel.linux-list-partition-v1-native.v1", "status": "FAIL",
              "output": str(output), "guest_executions": 0, "default_runtime_integrated": False,
              "full_linux_acceptance": "HOLD"}
    try:
        assert SOURCE.read_text() == author.source()
        paths = [SOURCE, ABI, Path(__file__).resolve(), Path(model.__file__).resolve(),
                 Path(native.__file__).resolve(), Path(author.__file__).resolve(), author.HELPER_SOURCE]
        report["source_inputs"] = {str(p.relative_to(ROOT)): native.identity(p) for p in paths}
        report["build"] = native.build(output / "build", SOURCE, SPECS,
                                        args.core_compiler, args.disjoint_compiler_dir)
        loaded = native.Loaded(report["build"])
        report["host"] = execute_cases(output, loaded)
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(output / "build/report.json")]
        worker = subprocess.run(argv, capture_output=True, timeout=60)
        (output / "protected.stdout").write_bytes(worker.stdout)
        (output / "protected.stderr").write_bytes(worker.stderr)
        native.save(output / "protected.command.json", {"argv": argv, "exit_code": worker.returncode})
        assert worker.returncode == 0 and not worker.stderr, (worker.returncode, worker.stderr)
        report["protected"] = json.loads(worker.stdout)
        report["compiled_controls"] = compiled_controls(output / "controls", args.core_compiler, args.disjoint_compiler_dir)
        loaded.check()
        for row in report["source_inputs"].values():
            assert native.identity(row["path"]) == row
        report["artifacts"] = {str(p.relative_to(output)): native.identity(p)
                               for p in sorted(output.rglob("*")) if p.is_file()}
        report["status"] = "PASS"
        native.save(output / "report.json", report)
        report["saved"] = replay(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({"status": report["status"], "native_calls": report["host"]["native_calls"],
        "protected_calls": report["protected"]["calls"], "compiled_controls": len(report["compiled_controls"]),
        "replayed": report["saved"]["records_replayed"], "text_bytes": report["build"]["text_bytes"],
        "maximum_stack": max(r["required_stack_bytes"] for r in report["build"]["stack"].values())}, sort_keys=True))


if __name__ == "__main__":
    main()
