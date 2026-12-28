#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute both complete stat owners; replay binary full-root observations."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Stat owner qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import vfs_path_stat_root_string_v1_build_support as native
import vfs_path_stat_root_build_support as original_build
import vfs_path_stat_root_string_v1_cases as matrix
from hia_link_views_support import GuardedView

SCHEMA = "heptakernel.native-vfs-path-stat-root-string-v1-qualification.v1"
MAGIC = b"HKPSTR01"
RECORD = struct.Struct("<6Q")
INVALID = (1 << 64) - 22


class Buffer:
    def __init__(self, data, alignment):
        self.initial = wrap(data, alignment)
        self.owner = C.create_string_buffer(self.initial, len(self.initial))
        self.address = C.addressof(self.owner) + 32 + alignment
        native.require(self.address % 8 == alignment, "Host alignment differs")


def wrap(data, alignment):
    return bytes([0xA5]) * (32 + alignment) + bytes(data) + bytes([0x5A]) * 32


def images(roots):
    return [root.owner.raw for root in roots]


def wrapped(roots, index):
    return [wrap(data, (index + 3 * position) % 8) for position, data in enumerate(roots)]


def buffers(roots, index):
    return [Buffer(data, (index + 3 * position) % 8) for position, data in enumerate(roots)]


def invoke(function, roots, lengths):
    arguments = []
    for root, length in zip(roots, lengths):
        arguments.extend((root.address, length))
    return int(function(*arguments))


def original_stack(built, decoder):
    return native.native.reconstruct_stack(native.elf(Path(built["shared_library"]["path"]).read_bytes()),
        {original_build.EXPORT: dict(parameters=[6, 7, 6], effects=14)}, decoder)[original_build.EXPORT]


@contextmanager
def original_loaded(built):
    import _ctypes
    original_build.verify(built)
    item = built["shared_library"]
    with native.native.sealed_objects([item["path"]], [item["sha256"]]) as snapshot:
        library = C.CDLL(str(snapshot["paths"][0]))
        function = getattr(library, original_build.EXPORT)
        function.argtypes = [C.c_void_p, C.c_uint64] * 3
        function.restype = C.c_uint64
        parsed = native.elf(snapshot["payloads"][0])
        section = parsed["sections"][".text"]
        address = C.cast(function, C.c_void_p).value - parsed["symbols"][original_build.EXPORT]["value"] + section["address"]
        function.loaded_text = address, section["data"]

        def verify_snapshot():
            native.require(snapshot["paths"][0].read_bytes() == snapshot["payloads"][0] and
                C.string_at(address, len(section["data"])) == section["data"], "Original executable snapshot differs")
            return dict(actual_seals=snapshot["seals"])

        function.verify_sealed_library = verify_snapshot
        try:
            verify_snapshot()
            yield function
            verify_snapshot()
        finally:
            _ctypes.dlclose(library._handle)
            library._handle = 0


def encode(index, result, reference_result, before, after, reference_after):
    return RECORD.pack(index, result, reference_result, *map(len, before)) + b"".join(
        (*before, *after, *reference_after))


def execute(output, built, prior):
    counts, groups, phases = Counter(), Counter(), Counter()
    path = output / "observations.bin.gz"
    compared = 0
    with native.Loaded(built) as loaded, original_loaded(prior) as reference:
        with path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as stream:
            stream.write(MAGIC)
            for index, case in enumerate(matrix.cases()):
                wanted = matrix.prediction(case)
                roots, previous = buffers(case.before, index), buffers(case.before, index)
                before = images(roots)
                native.require(before == images(previous) == wrapped(case.before, index), "Initial root differs")
                lengths = tuple(map(len, case.before))
                result = invoke(loaded.function, roots, lengths)
                reference_result = invoke(reference, previous, lengths)
                after, reference_after = images(roots), images(previous)
                stream.write(encode(index, result, reference_result, before, after, reference_after))
                native.require(result == reference_result == wanted["status"] and
                    after == reference_after == wrapped(wanted["after"], index),
                    "Complete native owner differs: " + case.group + "/" + case.label)
                counts[str(matrix.old.signed(result))] += 1
                groups[case.group] += 1
                phases[wanted["phase"]] += 1
                compared += sum(map(len, before)) * 3
        loaded.check()
        address, text = reference.loaded_text
        native.require(C.string_at(address, len(text)) == text, "Original loaded text changed")
        sealed = reference.verify_sealed_library()
        native.require(sealed["actual_seals"] == loaded.sealed["seals"] == 15, "Executable snapshots are not sealed")
    total = sum(counts.values())
    return dict(calls=total, original_reference_calls=total, outcomes=dict(counts), groups=dict(groups),
        phases=dict(phases), journal=native.identity(path), binary_format="HKPSTR01 then 6 u64 fields and 9 complete guarded images",
        whole_memory_bytes_compared=compared, whole_allocations_observed=9 * total,
        loaded_libraries_sealed=True, complete_loaded_text_reread=True)


def protected_worker(build_report, original_report, output):
    built, prior = json.loads(Path(build_report).read_bytes()), json.loads(Path(original_report).read_bytes())
    original_build.verify(prior)
    output = Path(output)
    journal = output / "protected.jsonl.gz"
    invalid, guarded = 0, 0
    with native.Loaded(built) as loaded, original_loaded(prior) as reference:
        system = C.CDLL(None)
        system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        system.mprotect.restype = C.c_int
        page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        address = C.addressof(C.c_ubyte.from_buffer(page))
        native.require(system.mprotect(address, mmap.PAGESIZE, 0) == 0, "PROT_NONE setup failed")
        with journal.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as stream:
            for index, lengths in enumerate(matrix.malformed_lengths()):
                args = [value for length in lengths for value in (address, length)]
                result, old_result = int(loaded.function(*args)), int(reference(*args))
                native.require(result == old_result == INVALID, "Invalid shape touched payload or returned incorrectly")
                row = dict(kind="inaccessible-shape", index=index, lengths=list(lengths),
                           result=result, original_result=old_result)
                stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
                invalid += 1
            native.require(system.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0,
                           "PROT_NONE restoration failed")
            native.require(page[:] == bytes(mmap.PAGESIZE), "Invalid shapes changed memory")
            page.close()
            for index, case in enumerate(matrix.protected_cases()):
                wanted = matrix.prediction(case)
                roots = [GuardedView(data, guard_end=True, readonly=position != 1)
                         for position, data in enumerate(case.before)]
                previous = [GuardedView(data, guard_end=True, readonly=position != 1)
                            for position, data in enumerate(case.before)]
                try:
                    lengths = tuple(map(len, case.before))
                    result = invoke(loaded.function, roots, lengths)
                    old_result = invoke(reference, previous, lengths)
                    native.require(result == old_result == wanted["status"], "Protected result differs")
                    after = [root.check(data) for root, data in zip(roots, wanted["after"])]
                    old_after = [root.check(data) for root, data in zip(previous, wanted["after"])]
                    row = dict(kind="protected-roots", index=index, group=case.group, label=case.label,
                               result=result, original_result=old_result, after=after, original_after=old_after)
                    stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
                    guarded += 1
                finally:
                    for root in (*roots, *previous):
                        root.close()
        loaded.check()
        address, text = reference.loaded_text
        native.require(C.string_at(address, len(text)) == text, "Protected original text changed")
        reference.verify_sealed_library()
    return dict(status="PASS", invalid_prot_none_calls=invalid, guard_boundary_calls=guarded,
                calls=invalid + guarded, original_reference_calls=invalid + guarded,
                journal=native.identity(journal))


def control_sources():
    raw = native.SOURCE.read_bytes()
    marker = b'  scan_limit:u64 = const() {"value":64}'
    native.require(raw.count(marker) == 1, "Ambiguous scan limit")
    yield "count-63", raw.replace(marker, marker.replace(b"64}", b"63}"))
    yield "count-65", raw.replace(marker, marker.replace(b"64}", b"65}"))
    before = b"  branch scanned_fault fault() terminated(scanned_result)"
    native.require(raw.count(before) == 1, "Ambiguous bounded refusal mapping")
    yield "fault-as-long", raw.replace(before, b"  branch scanned_fault long_name() terminated(scanned_result)")
    before = b'  long_name_value:u64 = const() {"value":18446744073709551580}'
    native.require(raw.count(before) == 1, "Ambiguous missing terminator mapping")
    yield "long-as-fault", raw.replace(before, before.replace(b"18446744073709551580", b"18446744073709551602"))


def run_controls(output, args):
    output.mkdir()
    rows = []
    for name, source in control_sources():
        directory = output / name
        built = native.build(directory, core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir, caller_source=source, control_label=name)
        try:
            native.verify(built)
        except ValueError as error:
            native.require(str(error) == "Control graph cannot qualify production", "Unexpected control refusal")
        else:
            raise ValueError("Incorrect control admitted as production")
        case = matrix.control_case(name)
        wanted = matrix.prediction(case)
        with native.Loaded(built, allow_control=True) as loaded:
            roots = buffers(case.before, 5)
            before = images(roots)
            result = invoke(loaded.function, roots, tuple(map(len, case.before)))
            after = images(roots)
        expected = dict(result=wanted["status"], after=[data.hex() for data in wrapped(wanted["after"], 5)])
        observed = dict(result=result, after=[data.hex() for data in after])
        native.require(observed != expected, "Control failed to distinguish the complete owner: " + name)
        observation = directory / "observation.json"
        native.save(observation, dict(before=[data.hex() for data in before], expected=expected, observed=observed))
        rows.append(dict(name=name, calls=1, incorrect_implementation_detected=True,
            production_admission_refused=True, observation=native.identity(observation),
            build_report=native.identity(directory / "report.json")))
    return rows


def replay_memory(report):
    counts, groups, phases = Counter(), Counter(), Counter()
    compared = 0
    path = report["host"]["journal"]["path"]
    with gzip.open(path, "rb") as stream:
        native.require(stream.read(len(MAGIC)) == MAGIC, "Observation magic differs")
        for index, case in enumerate(matrix.cases()):
            wanted = matrix.prediction(case)
            before, after = wrapped(case.before, index), wrapped(wanted["after"], index)
            expected = encode(index, wanted["status"], wanted["status"], before, after, after)
            native.require(stream.read(len(expected)) == expected,
                           "Saved complete roots differ: " + case.group + "/" + case.label)
            counts[str(matrix.old.signed(wanted["status"]))] += 1
            groups[case.group] += 1
            phases[wanted["phase"]] += 1
            compared += sum(map(len, before)) * 3
        native.require(stream.read(1) == b"", "Trailing native observations")
    total = sum(counts.values())
    expected = dict(calls=total, original_reference_calls=total, outcomes=dict(counts), groups=dict(groups),
        phases=dict(phases), journal=native.identity(path), binary_format="HKPSTR01 then 6 u64 fields and 9 complete guarded images",
        whole_memory_bytes_compared=compared, whole_allocations_observed=9 * total,
        loaded_libraries_sealed=True, complete_loaded_text_reread=True)
    native.require(report["host"] == expected, "Saved observation totals differ")
    return total


def mapping_observation(before, after, position):
    length = len(before)
    size = ((length + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    offset = size - length
    first = bytes([0xA5]) * offset + before
    final = bytes([0xA5]) * offset + after
    return dict(logical_bytes=length, mapped_bytes=size, readonly_mapping=position != 1,
        initial_complete_mapping_sha256=native.sha(first), observed_complete_mapping_sha256=native.sha(final),
        expected_complete_mapping_sha256=native.sha(final), complete_mapping_matches=True,
        payload_hex=after.hex(), canaries_unchanged=True, exact_logical_end_has_prot_none_page=True)


def replay_protected(report):
    protected = report["protected"]
    count = 0
    with gzip.open(protected["journal"]["path"], "rt") as stream:
        for index, lengths in enumerate(matrix.malformed_lengths()):
            wanted = dict(kind="inaccessible-shape", index=index, lengths=list(lengths),
                          result=INVALID, original_result=INVALID)
            native.require(json.loads(next(stream)) == wanted, "Saved shape refusal differs")
            count += 1
        malformed = count
        for index, case in enumerate(matrix.protected_cases()):
            wanted = matrix.prediction(case)
            after = [mapping_observation(before, value, position) for position, (before, value)
                     in enumerate(zip(case.before, wanted["after"]))]
            expected = dict(kind="protected-roots", index=index, group=case.group, label=case.label,
                result=wanted["status"], original_result=wanted["status"], after=after, original_after=after)
            native.require(json.loads(next(stream)) == expected, "Saved protected whole mapping differs")
            count += 1
        native.require(stream.read() == "", "Trailing protected observations")
    expected = dict(status="PASS", invalid_prot_none_calls=malformed, guard_boundary_calls=count - malformed,
        calls=count, original_reference_calls=count, journal=native.identity(protected["journal"]["path"]))
    native.require(protected == expected, "Protected totals differ")
    output = Path(report["output"])
    native.require(json.loads((output / "protected.stdout").read_bytes()) == protected and
        not (output / "protected.stderr").read_bytes() and
        json.loads((output / "protected.command.json").read_bytes())["exit_code"] == 0,
        "Protected worker receipt differs")
    return count


def replay(report):
    native.require(report["schema"] == SCHEMA and report["status"] == "PASS", "Incomplete qualification")
    native.require(report["guest_executions"] == 0 and report["default_runtime_integrated"] is False and
        report["full_linux_acceptance"] == "HOLD", "Qualification scope differs")
    output = Path(report["output"])
    matrix.old.reread_inputs(output, report["source_inputs"])
    for row in report["artifacts"].values():
        native.require(native.identity(row["path"]) == row, "Qualification artifact changed")
    for key in ("build_report", "original_build_report"):
        native.require(native.identity(report[key]["path"]) == report[key], "Native build report changed")
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    prior = json.loads(Path(report["original_build_report"]["path"]).read_bytes())
    native.verify(built); original_build.verify(prior)
    previous = original_stack(prior, built["tools"]["objdump"]["path"])
    current = built["stack"]["entries"][native.EXPORT]
    native.require(report["stack_comparison"] == dict(original=previous, candidate=current,
        body_delta_bytes=current["body_bytes"] - previous["body_bytes"],
        required_delta_bytes=current["required_stack_bytes"] - previous["required_stack_bytes"],
        fixed_stack_bytes=65536, complete_linked_call_graph=True), "Stack comparison differs")
    total, protected = replay_memory(report), replay_protected(report)
    controls = list(control_sources())
    native.require([row["name"] for row in report["controls"]] == [name for name, _ in controls], "Control inventory differs")
    for row, (name, source) in zip(report["controls"], controls):
        native.require(native.identity(row["build_report"]["path"]) == row["build_report"] and
            native.identity(row["observation"]["path"]) == row["observation"], "Control receipt changed")
        control = json.loads(Path(row["build_report"]["path"]).read_bytes())
        native.verify(control, allow_control=True)
        native.require(not control["production"] and control["control_label"] == name and
            (Path(control["output"]) / "objects/path-stat-root.hepta").read_bytes() == source and
            (Path(control["output"]) / "objects/linux-string-span.hepta").read_bytes() == native.PROVIDER_SOURCE.read_bytes(),
            "Control graph source differs")
        case = matrix.control_case(name); wanted = matrix.prediction(case)
        saved = json.loads(Path(row["observation"]["path"]).read_bytes())
        expected = dict(result=wanted["status"], after=[data.hex() for data in wrapped(wanted["after"], 5)])
        native.require(saved["before"] == [data.hex() for data in wrapped(case.before, 5)] and
            saved["expected"] == expected and saved["observed"] != expected and row["calls"] == 1 and
            row["incorrect_implementation_detected"] is True and row["production_admission_refused"] is True,
            "Control did not distinguish the independently expected result")
    return dict(status="PASS", saved_production_calls=total, saved_original_reference_calls=total,
        protected_production_calls=protected, protected_original_calls=protected, controls_checked=len(controls),
        new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), guest_executions=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD")
    try:
        report["source_inputs"] = matrix.old.snapshot_inputs(output, matrix.old.input_paths(native))
        built = native.build(output / "build", core_compiler=args.core_compiler,
                             disjoint_compiler_dir=args.disjoint_compiler_dir)
        prior = original_build.build(output / "original", args)
        report["build_report"] = native.identity(output / "build/report.json")
        report["original_build_report"] = native.identity(output / "original/report.json")
        previous = original_stack(prior, built["tools"]["objdump"]["path"])
        current = built["stack"]["entries"][native.EXPORT]
        report["stack_comparison"] = dict(original=previous, candidate=current,
            body_delta_bytes=current["body_bytes"] - previous["body_bytes"],
            required_delta_bytes=current["required_stack_bytes"] - previous["required_stack_bytes"],
            fixed_stack_bytes=65536, complete_linked_call_graph=True)
        report["host"] = execute(output, built, prior)
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--protected-worker", str(output / "build/report.json"),
            "--original-report", str(output / "original/report.json"), "--output", str(output)]
        worker = subprocess.run(argv, capture_output=True, timeout=60)
        (output / "protected.stdout").write_bytes(worker.stdout)
        (output / "protected.stderr").write_bytes(worker.stderr)
        native.save(output / "protected.command.json", dict(argv=argv, exit_code=worker.returncode))
        native.require(worker.returncode == 0 and not worker.stderr, "Protected-memory worker failed")
        report["protected"] = json.loads(worker.stdout)
        report["controls"] = run_controls(output / "controls", args)
        native.verify(built); original_build.verify(prior)
        report["artifacts"] = {str(path.relative_to(output)): native.identity(path)
                               for path in sorted(output.rglob("*")) if path.is_file()}
        report["status"] = "PASS"
        report["saved"] = replay(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps(dict(status=report["status"], native_calls=report["host"]["calls"],
        original_reference_calls=report["host"]["original_reference_calls"],
        protected_calls=report["protected"]["calls"], control_calls=len(report["controls"]),
        stack=report["stack_comparison"], saved=report["saved"]), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler", "disjoint-compiler-dir", "views-compiler-dir", "output", "verify-only",
                 "protected-worker", "original-report"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.protected_worker:
        print(json.dumps(protected_worker(args.protected_worker, args.original_report, args.output), sort_keys=True)); return
    if args.verify_only:
        print(json.dumps(replay(json.loads(args.verify_only.read_bytes())), sort_keys=True)); return
    if not all((args.output, args.core_compiler, args.disjoint_compiler_dir, args.views_compiler_dir)):
        parser.error("qualification requires output and the Core, Disjoint and Views compilers")
    campaign(args)


if __name__ == "__main__":
    main()
