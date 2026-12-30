#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and independently replay the generic HIA bcmp adapter."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import traceback
from collections import Counter
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Native bcmp qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_bcmp_v1 as author
import hia_primitives_native as native
import linux_bcmp_v1_cases as catalog
import linux_bcmp_v1_reference as reference
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-bcmp-native.v1"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = author.ABI["exports"]
QUALIFIED_SUPPORT = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}


def c_exports():
    signatures = reference.c_signatures()
    require(signatures == {name:dict(result="signed-int32", parameters=["const-void-pointer",
            "const-void-pointer", "unsigned-size_t64"]) for name in ("oracle_bcmp", "oracle_memcmp")},
            "Original C ABI changed")
    return {name:([C.c_void_p, C.c_void_p, C.c_size_t], C.c_int) for name in signatures}


def source_paths():
    for name, (length, checksum) in QUALIFIED_SUPPORT.items():
        raw = (ROOT / name).read_bytes()
        require(len(raw) == length and sha(raw) == checksum, "Qualified transport or replay boundary changed")
    paths = set(author.source_paths()) | set(reference.source_paths()) | {
        Path(__file__).resolve(), Path(catalog.__file__).resolve(),
        ROOT / "tests/test_linux_bcmp_v1_cases.py", ROOT / "tests/test_linux_bcmp_v1_reference.py",
        ROOT / "docs/native-linux-bcmp-v1.md", ROOT / ".github/workflows/native-linux-bcmp-v1.yml",
        ROOT / "compatibility/hia-toolchain-lock.json", native.prelink.LOCK_PATH,
        ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json",
        *native.disjoint.input_paths(), native.stack.POLICY, native.prelink.SOURCE}
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock.get("source_inputs", {}))
    return sorted(transport.local_imports(paths))


def inputs():
    return {str(path.relative_to(ROOT)):identity(path) for path in source_paths()}


def artifacts(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def snapshot(output, frozen):
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (ROOT / name).read_bytes()
        require(sha(raw) == row["sha256"], "Input changed before snapshot")
        path.write_bytes(raw); path.chmod((ROOT / name).stat().st_mode & 0o777)


def verify_sources(output, frozen):
    require(frozen == inputs(), "Qualification input closure changed")
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        require(path.read_bytes() == (ROOT / name).read_bytes(), "Saved source changed: " + name)
        require(path.stat().st_mode & 0o777 == (ROOT / name).stat().st_mode & 0o777,
                "Saved source mode changed: " + name)


def variant_sources():
    source = author.render()
    return {"correct":source, **{name:text for name, text, _ in catalog.variants(source)}}


def build(output, core, compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_prelink_calls=0,
                  subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        save(output / "source-check.json", author.check())
        for name, text in variant_sources().items():
            path = author.SOURCE
            if name != "correct":
                path = output / (name + ".hepta"); path.write_text(text)
            built = native.build(output / name, path, EXPORTS, core, compiler_dir)
            report["builds"][name] = identity(output / name / "report.json")
            report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
            report["native_prelink_calls"] += 1
            save(output / "report.json", report)
        verify_sources(output, frozen)
        report.update(status="COMPILED", output_files=artifacts(output))
        save(output / "report.json", report); verify_build(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    return report


def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == BUILD_SCHEMA and
            report["status"] == "COMPILED", "Incomplete bcmp build")
    verify_sources(output, report["source_inputs"])
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == 5, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported bcmp ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 15 and report["native_prelink_calls"] == 5,
            "Wrong build process counts")
    require(report["subject_calls"] == report["guest_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(report["output_files"] == artifacts(output), "Build artifacts changed")
    return report


def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"), "Linux x86-64 required")
    require(sys.byteorder == "little" and C.sizeof(C.c_void_p) == C.sizeof(C.c_size_t) == C.sizeof(C.c_ulong) == 8
            and C.sizeof(C.c_int) == 4, "Little-endian LP64 and signed int32 reference bridge required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                size_t_bytes=C.sizeof(C.c_size_t), ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int))


class Buffers:
    def __init__(self, case, index, *, protected=False):
        self.index = index
        self.roots = [transport.Allocation(bytes.fromhex(raw), index, role,
                       protected=protected, readonly=True) for role, raw in enumerate(case["roots_hex"])]

    def update(self, case):
        require(len(case["roots_hex"]) == len(self.roots), "Retained root count changed")
        update = case["caller_update"]; root = self.roots[update["root"]]
        changed = bytearray(root.body()); changed[update["offset"]] = update["value"]
        root.update(bytes(changed))
        require([root.body().hex() for root in self.roots] == case["roots_hex"], "Unexpected caller mutation")

    def memory(self):
        return dict(allocation_index=self.index, roots=[dict(description=root.description(),
                    complete_hex=root.complete().hex()) for root in self.roots])

    def arguments(self, case, *, original_c=False):
        views = [(self.roots[row["root"]].address + row["offset"], row["length"]) for row in case["views"]]
        return ([views[0][0], views[1][0], case["count"]] if original_c else
                [word for view in views for word in view] + [case["count"]])

    def close(self):
        for root in self.roots: root.close()


def plan(protected=False):
    if protected:
        for case in catalog.protected_cases(): yield dict(group="protected", variant="correct", case=case)
        for case in catalog.raw_pointer_cases(): yield dict(group="raw-pointer", variant="correct", case=case)
        return
    for case in catalog.cases(): yield dict(group="ordinary", variant="correct", case=case)
    for case in catalog.persistent_cases(): yield dict(group="persistent", variant="correct", case=case)
    for name, _, case in catalog.variants(author.render()): yield dict(group="incorrect", variant=name, case=case)


def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True) + "\n"); stream.flush()


def invoke(index, side, library, buffers, case, events, counts, *, called=True, raw=False):
    audit.deny_subject_execution(side + "-entry")
    before = None if raw else buffers.memory()
    argv = ([0, case["left_length"], 0, case["right_length"], case["count"]] if raw else
            buffers.arguments(case, original_c=(side == "original_c")))
    binding_before = library.check(); integer_return = None
    if called:
        event(events, dict(index=index, side=side, event="attempt", argv=argv))
        counts[side + "_attempts"] += 1
        function = library.functions[catalog.EXPORT if side == "hia" else "oracle_bcmp"]
        integer_return = int(function(*argv))
        counts[side + "_returns"] += 1
        event(events, dict(index=index, side=side, event="return", integer_return=integer_return))
    return dict(called=called, argv=argv, before=before, after=None if raw else buffers.memory(),
                integer_return=integer_return, return_u64=None if integer_return is None else integer_return & catalog.MASK,
                library_before=binding_before, library_after=library.check())


def expected_library(path):
    raw = Path(path).read_bytes(); text = native.elf(raw)["sections"][".text"]["data"]
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text),
                text_sha256=sha(text), seals=sum(getattr(transport.fcntl, name) for name in transport.SEAL_NAMES))


def verify_memory(memory, case, index, *, protected):
    require(type(memory) is dict and set(memory) == {"allocation_index", "roots"}, "Wrong memory record")
    allocation_index = memory["allocation_index"]
    require(type(allocation_index) is int and 0 <= allocation_index <= index, "Wrong allocation index")
    require(len(memory["roots"]) == len(case["roots_hex"]), "Wrong physical root count")
    addresses, spans = [], []
    for role, (observed, encoded) in enumerate(zip(memory["roots"], case["roots_hex"], strict=True)):
        raw = bytes.fromhex(encoded); desc = observed["description"]
        require(set(observed) == {"description", "complete_hex"}, "Wrong memory root fields")
        require(set(desc) == {"base", "body_address", "offset", "length", "bytes", "protected",
                             "readonly_mapping", "exact_root_end_prot_none"}, "Wrong allocation description")
        require(all(type(desc[key]) is int for key in ("base", "body_address", "offset", "length", "bytes")),
                "Noninteger native geometry")
        if protected:
            size = ((len(raw)+64+4095)//4096)*4096; offset = size-len(raw)
            complete = bytes([0x91+role])*offset + raw
            require(desc["base"] > 0 and desc["base"] % 4096 == 0, "Guarded mapping alignment differs")
        else:
            offset = 64+(allocation_index*3+role*5)%16; size = offset+len(raw)+64
            complete = bytes([0x91+role])*offset + raw + bytes([0xB1+role])*64
            require(desc["base"] > 0, "Invalid ordinary allocation")
        require(desc["body_address"] == desc["base"]+offset and desc["length"] == len(raw) and
                desc["offset"] == offset and desc["bytes"] == size, "Complete allocation geometry differs")
        require(0 < desc["base"] < desc["base"] + size < 1 << 64, "Allocation escapes the pointer domain")
        require(all(desc["base"] + size <= start or end <= desc["base"] for start, end in spans),
                "Distinct complete physical roots overlap")
        spans.append((desc["base"], desc["base"] + size))
        require(all(desc[key] is protected for key in ("protected", "readonly_mapping", "exact_root_end_prot_none")),
                "Mapping protection evidence differs")
        require(observed["complete_hex"] == complete.hex(), "Complete root or guard differs")
        addresses.append(desc["body_address"])
    return addresses


def verify_row(row, spec, index, libraries, *, protected=False):
    require(set(row) == {"index", "spec", "correct_return", "hia", "original_c"} and
            type(row["index"]) is int and row["index"] == index and
            json.dumps(row["spec"], sort_keys=True, allow_nan=False) == json.dumps(spec, sort_keys=True, allow_nan=False),
            "Observation plan differs")
    case = spec["case"]; raw = spec["group"] == "raw-pointer"
    correct = case["expected"] if raw else catalog.model(case)
    require(type(row["correct_return"]) is int and row["correct_return"] == correct, "Correct model return differs")
    wanted = catalog.incorrect_result(spec["variant"]) if spec["group"] == "incorrect" else correct
    if spec["group"] == "incorrect": require(wanted != correct, "Incorrect variant is not detected")
    for side in ("hia", "original_c"):
        observed = row[side]
        if raw and side == "original_c":
            require(observed is None, "Raw invalid-pointer C call is forbidden"); continue
        require(type(observed) is dict and set(observed) == {"called", "argv", "before", "after", "integer_return",
                "return_u64", "library_before", "library_after"}, "Wrong call fields")
        library = libraries[spec["variant"] if side == "hia" else "original_c"]
        require(observed["library_before"] == observed["library_after"] == library, "Loaded sealed text differs")
        called = side == "hia" or correct != catalog.BAD
        require(observed["called"] is called, "Wrong C eligibility or missing HIA call")
        if raw:
            require(observed["before"] is None and observed["after"] is None, "Raw call fabricated memory")
            argv = [0, case["left_length"], 0, case["right_length"], case["count"]]
        else:
            addresses = verify_memory(observed["before"], case, index, protected=protected)
            require(observed["before"] == observed["after"], "Readonly memory changed")
            views = [(addresses[view["root"]]+view["offset"], view["length"]) for view in case["views"]]
            argv = ([views[0][0], views[1][0], case["count"]] if side == "original_c" else
                    [word for view in views for word in view] + [case["count"]])
        require(type(observed["argv"]) is list and all(type(word) is int and 0 <= word <= catalog.MASK for word in observed["argv"]) and observed["argv"] == argv,
                "Actual ABI argument words differ")
        value = wanted if side == "hia" else correct
        signed = value-(1 << 64) if side == "original_c" and value >> 63 else value
        if called:
            require(type(observed["integer_return"]) is int and type(observed["return_u64"]) is int,
                    "Actual return types differ")
        require(observed["return_u64"] == (value if called else None) and
                observed["integer_return"] == (signed if called else None), "Actual return differs")
    if not raw:
        def spans(side):
            return [(root["description"]["base"], root["description"]["base"] + root["description"]["bytes"])
                    for root in row[side]["before"]["roots"]]
        require(all(end <= other or other_end <= start for start, end in spans("hia")
                    for other, other_end in spans("original_c")), "HIA and original-C allocations overlap")


def run_part(output, build_path, reference_path, *, protected=False):
    built = verify_build(build_path); ref = reference.verify(reference_path)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=SCHEMA+".part", status="RUNNING", output=str(output), protected=protected,
                  build_report=identity(build_path), reference_report=identity(reference_path),
                  source_inputs=frozen, runtime=runtime_identity(), hia_calls=0, original_c_calls=0,
                  hia_attempts=0, hia_returns=0, original_c_attempts=0, original_c_returns=0,
                  readonly_alias_calls=0, raw_pointer_calls=0, persistent_calls=0, incorrect_calls=0,
                  libraries={}, new_hia_compilers=0, new_native_gate_calls=0, guest_executions=0,
                  default_runtime_adopted=False, full_linux_acceptance="HOLD")
    loaded = {}; retained = None
    save(output / "report.json", report)
    try:
        keys = ["correct"] if protected else list(built["builds"])
        for name in keys:
            graph = strict(Path(built["builds"][name]["path"]).read_bytes())
            loaded[name] = transport.SealedLibrary(graph["library"]["path"], EXPORTS, hia=True)
        loaded["original_c"] = transport.SealedLibrary(ref["library"]["path"], c_exports(), hia=False)
        report["libraries"] = {name:library.receipt() for name, library in loaded.items()}
        bindings = {name:library.check() for name, library in loaded.items()}
        with gzip.open(output / "observations.jsonl.gz", "xt") as journal, (output / "events.jsonl").open("x") as events:
            for index, spec in enumerate(plan(protected)):
                case = spec["case"]; raw = spec["group"] == "raw-pointer"
                correct = case["expected"] if raw else catalog.model(case)
                owned = None
                if not raw:
                    if spec["group"] == "persistent":
                        if retained is None: retained = [Buffers(case, index), Buffers(case, index)]
                        else:
                            for buffers in retained: buffers.update(case)
                        owned = retained
                    else:
                        owned = [Buffers(case, index, protected=protected), Buffers(case, index, protected=protected)]
                try:
                    hia = invoke(index, "hia", loaded[spec["variant"]], None if raw else owned[0], case, events, report, raw=raw)
                    original_c = None if raw else invoke(index, "original_c", loaded["original_c"], owned[1], case,
                                                         events, report, called=correct != catalog.BAD)
                    row = dict(index=index, spec=spec, correct_return=correct, hia=hia, original_c=original_c)
                    verify_row(row, spec, index, bindings, protected=protected)
                    journal.write(json.dumps(row, separators=(",", ":"), sort_keys=True)+"\n")
                    report["hia_calls"] += 1
                    report["original_c_calls"] += int(original_c is not None and original_c["called"])
                    report["readonly_alias_calls"] += int(not raw and len(case["roots_hex"]) == 1)
                    for key, group in (("raw_pointer_calls", "raw-pointer"), ("persistent_calls", "persistent"), ("incorrect_calls", "incorrect")):
                        report[key] += int(spec["group"] == group)
                    if index % 1024 == 0: save(output / "report.json", report)
                finally:
                    if owned is not None and owned is not retained:
                        for buffers in owned: buffers.close()
        verify_sources(output, frozen)
        report.update(status="PASS", observations=identity(output / "observations.jsonl.gz"), events=identity(output / "events.jsonl"),
                      subject_library_loads=len(loaded)-1, original_c_library_loads=1,
                      complete_roots_and_loaded_text_checked_each_call=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc()); raise
    finally:
        try:
            if retained is not None:
                for buffers in retained: buffers.close()
            for library in loaded.values(): library.close()
        except BaseException as error:
            report.update(status="FAIL", cleanup_error=repr(error), cleanup_traceback=traceback.format_exc()); raise
        finally:
            report["output_files"] = artifacts(output); save(output / "report.json", report)
    verify_part(output / "report.json")
    return report


def verify_library(receipt, path, exports, *, hia):
    require(set(receipt) == {"file", "sealed_path", "text_base", "binding", "exports"}, "Wrong sealed library receipt")
    require(receipt["file"] == identity(path) and receipt["exports"] == list(exports), "Sealed file/export identity differs")
    raw = Path(path).read_bytes()
    if hia: native.hia_ordinary_elf.validate(raw, native.elf(raw), list(exports))
    else: native.inspect_oracle_library(path, exports)
    require(receipt["binding"] == expected_library(path), "Complete sealed file/text binding differs")
    require(type(receipt["text_base"]) is int and 0 < receipt["text_base"] < 1 << 64, "Invalid loaded text address")
    require(type(receipt["sealed_path"]) is str and receipt["sealed_path"].startswith("/proc/self/fd/") and
            receipt["sealed_path"].rsplit("/", 1)[1].isdigit(), "Missing sealed loader path")


def verify_events(stream, row, side):
    observed = row[side]
    if observed is None or not observed["called"]: return
    attempted, returned = strict(next(stream)), strict(next(stream))
    require(type(attempted["index"]) is int and type(returned["index"]) is int and
            type(returned["integer_return"]) is int, "Noninteger FFI journal fields")
    require(type(attempted["argv"]) is list and all(type(word) is int for word in attempted["argv"]),
            "Noninteger FFI argument words")
    require(attempted == dict(index=row["index"], side=side, event="attempt", argv=observed["argv"]),
            "Missing or changed exact FFI attempt")
    require(returned == dict(index=row["index"], side=side, event="return", integer_return=observed["integer_return"]),
            "Missing or changed exact FFI return")


def verify_retained_transition(previous, row, case):
    update = case["caller_update"]
    require(set(update) == {"root", "offset", "value"} and all(type(value) is int for value in update.values()),
            "Exactly one caller byte assignment required")
    changes = []
    for side in ("hia", "original_c"):
        before, after = previous[side]["after"], row[side]["before"]
        require(before["allocation_index"] == after["allocation_index"] and
                [root["description"] for root in before["roots"]] == [root["description"] for root in after["roots"]],
                "Retained complete allocation identity changed")
        expected = copy.deepcopy(before)
        require(0 <= update["root"] < len(expected["roots"]) and 0 <= update["value"] <= 255,
                "Caller assignment escapes retained roots")
        selected = expected["roots"][update["root"]]
        require(0 <= update["offset"] < selected["description"]["length"], "Caller assignment escapes root bytes")
        raw = bytearray.fromhex(selected["complete_hex"])
        offset = selected["description"]["offset"] + update["offset"]
        changes.append(raw[offset] != update["value"]); raw[offset] = update["value"]
        selected["complete_hex"] = raw.hex()
        require(after == expected, "Retained previous-after / caller-update / next-before continuation differs")
    require(changes[0] == changes[1], "Caller assignments differ between the two transports")
    return changes[0]


def verify_part(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".part" and
            report["status"] == "PASS", "Incomplete native bcmp part")
    verify_sources(output, report["source_inputs"])
    require(report["runtime"] == runtime_identity(), "Execution runtime identity changed")
    for key in ("build_report", "reference_report", "observations", "events"): transport.check_identity(report[key])
    require(Path(report["observations"]["path"]) == output / "observations.jsonl.gz" and
            Path(report["events"]["path"]) == output / "events.jsonl", "Changed part-local journal paths")
    require(report["output_files"] == artifacts(output), "Complete native part artifacts changed")
    built = verify_build(report["build_report"]["path"]); ref = reference.verify(report["reference_report"]["path"])
    protected = report["protected"]; require(type(protected) is bool, "Explicit protected mode required")
    variants = ("correct",) if protected else tuple(variant_sources())
    require(set(report["libraries"]) == set(variants) | {"original_c"} and
            report["subject_library_loads"] == len(variants) and report["original_c_library_loads"] == 1,
            "Native library load inventory differs")
    for variant in variants:
        item = strict(Path(built["builds"][variant]["path"]).read_bytes())
        verify_library(report["libraries"][variant], item["library"]["path"], EXPORTS, hia=True)
    verify_library(report["libraries"]["original_c"], ref["library"]["path"], c_exports(), hia=False)
    bindings = {name:row["binding"] for name, row in report["libraries"].items()}
    counts = Counter(); retained = None; retained_index = None; candidates = {}
    with gzip.open(output / "observations.jsonl.gz", "rt") as journal, (output / "events.jsonl").open() as events:
        for index, spec in enumerate(plan(protected)):
            row = strict(next(journal)); verify_row(row, spec, index, bindings, protected=protected)
            raw = spec["group"] == "raw-pointer"; case = spec["case"]
            if spec["group"] == "persistent" and retained_index is None: retained_index = index
            allocation_index = retained_index if spec["group"] == "persistent" else index
            if not raw:
                for side in ("hia", "original_c"):
                    require(row[side]["before"]["allocation_index"] == allocation_index,
                            "Wrong isolated or retained allocation generation")
            for side in ("hia", "original_c"): verify_events(events, row, side)
            counts["hia_calls"] += 1
            c_called = row["original_c"] is not None and row["original_c"]["called"]
            counts["original_c_calls"] += c_called
            counts["original_c_skips"] += not c_called
            counts["raw_pointer_calls"] += raw
            counts["bounded_c_skips"] += not raw and not c_called
            alias = not raw and len(case["roots_hex"]) == 1
            counts["readonly_alias_calls"] += alias
            counts["original_c_readonly_alias_calls"] += alias and c_called
            counts["persistent_calls"] += spec["group"] == "persistent"
            counts["incorrect_calls"] += spec["group"] == "incorrect"
            counts["byte_pair_calls"] += not raw and case["id"].startswith("byte-pair/")
            counts["group/" + spec["group"]] += 1
            if spec["group"] == "persistent":
                if retained is not None:
                    changed = verify_retained_transition(retained, row, case)
                    counts["persistent_caller_byte_assignments"] += 1
                    counts["persistent_changed_byte_assignments"] += changed
                    candidates.setdefault("retained", (copy.deepcopy(row), copy.deepcopy(spec), index, copy.deepcopy(retained)))
                retained = row
            if spec["variant"] == "correct":
                candidates.setdefault("first", (row, spec, index, None))
                if raw:
                    candidates.setdefault("raw", (row, spec, index, None))
                    if case["count"] >= 1 << 32: candidates.setdefault("raw-count", (row, spec, index, None))
                else:
                    if c_called and row["original_c"]["integer_return"] < 0:
                        candidates.setdefault("negative", (row, spec, index, None))
                    if not c_called: candidates.setdefault("skipped", (row, spec, index, None))
                    if case["count"] >= 1 << 32: candidates.setdefault("count", (row, spec, index, None))
                    if alias: candidates.setdefault("alias", (row, spec, index, None))
        require(journal.read() == "" and events.read() == "", "Trailing or missing complete native observations")
    for key in ("hia_calls", "original_c_calls", "readonly_alias_calls", "raw_pointer_calls", "persistent_calls", "incorrect_calls"):
        require(report[key] == counts[key], "Native aggregate differs: " + key)
    for side in ("hia", "original_c"):
        require(report[side + "_attempts"] == report[side + "_returns"] == counts[side + "_calls"],
                "FFI attempt/return totals differ")
    require(report["complete_roots_and_loaded_text_checked_each_call"] is True and
            report["new_hia_compilers"] == report["new_native_gate_calls"] == report["guest_executions"] == 0 and
            report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD", "Changed native scope")
    controls = saved_controls(candidates, bindings, protected=protected)
    return dict(status="PASS", counts=dict(counts), persistent_sequences=int(retained_index is not None),
                saved_observation_controls=controls, new_subject_calls=0, new_original_c_calls=0,
                new_compilers=0, new_library_loads=0, new_guests=0)


def saved_controls(candidates, libraries, *, protected):
    if protected:
        definitions = (("raw-pointer-word", "raw"), ("raw-full-count-word", "raw-count"))
    else:
        definitions = (("hia-return", "first"), ("original-c-return", "first"),
                       ("signed-int32-extension", "negative"), ("left-root-byte", "first"),
                       ("right-root-byte", "first"), ("enclosing-canary", "first"),
                       ("full-count-word", "count"), ("readonly-alias-pointer", "alias"),
                       ("skipped-c-call", "skipped"), ("sealed-text", "first"),
                       ("distinct-root-overlap", "first"), ("retained-address", "retained"),
                       ("retained-caller-update", "retained"))
    observed = []
    for name, key in definitions:
        require(key in candidates, "Missing saved corruption witness: " + key)
        original, spec, index, previous = candidates[key]; row = copy.deepcopy(original)
        if name == "hia-return":
            row["hia"]["integer_return"] ^= 1; row["hia"]["return_u64"] ^= 1
        elif name == "original-c-return":
            row["original_c"]["integer_return"] ^= 1; row["original_c"]["return_u64"] ^= 1
        elif name == "signed-int32-extension": row["original_c"]["return_u64"] &= (1 << 32) - 1
        elif name in ("left-root-byte", "right-root-byte", "enclosing-canary"):
            side = "original_c" if name == "right-root-byte" else "hia"
            root = row[side]["after"]["roots"][1 if name == "right-root-byte" else 0]
            raw = bytearray.fromhex(root["complete_hex"])
            at = 0 if name == "enclosing-canary" else root["description"]["offset"]
            raw[at] ^= 1; root["complete_hex"] = raw.hex()
        elif name in ("full-count-word", "raw-full-count-word"): row["hia"]["argv"][4] &= (1 << 32) - 1
        elif name == "readonly-alias-pointer": row["hia"]["argv"][2] += 1
        elif name == "skipped-c-call": row["original_c"]["called"] = True
        elif name == "sealed-text": row["hia"]["library_after"]["text_sha256"] = "0" * 64
        elif name == "raw-pointer-word": row["hia"]["argv"][0] = 1
        elif name == "distinct-root-overlap":
            for phase in ("before", "after"):
                roots = row["original_c"][phase]["roots"]
                target = roots[1]["description"]; target["base"] = roots[0]["description"]["base"]
                target["body_address"] = target["base"] + target["offset"]
            row["original_c"]["argv"][1] = row["original_c"]["before"]["roots"][1]["description"]["body_address"]
        elif name == "retained-address":
            for phase in ("before", "after"):
                desc = row["hia"][phase]["roots"][0]["description"]
                desc["base"] += 1; desc["body_address"] += 1
            row["hia"]["argv"][0] += 1
        else:
            require(name == "retained-caller-update", "Unknown saved control")
            for phase in ("before", "after"):
                root = row["hia"][phase]["roots"][1]
                raw = bytearray.fromhex(root["complete_hex"]); raw[root["description"]["offset"] + 2] ^= 1
                root["complete_hex"] = raw.hex()
        require(row != original, "Saved corruption did not change the observation")
        try:
            if name.startswith("retained-"): verify_retained_transition(previous, row, spec["case"])
            else: verify_row(row, spec, index, libraries, protected=protected)
        except (ValueError, AssertionError, KeyError, IndexError): observed.append(name)
        else: raise ValueError("Changed saved observation admitted: " + name)
    return observed


def protected_process(output, build_path, reference_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--protected", str(Path(build_path).resolve()), "--reference-report", str(Path(reference_path).resolve()),
            "--output", str(output / "observed")]
    process = None; failure = None; stopped = False
    try:
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
            processes.wait_without_reaping(process, 300)
    except BaseException as error: failure = error
    finally:
        stopped = processes.stop_process_group(process)
        result = dict(argv=argv, timeout_seconds=300, exit=None if process is None else process.returncode,
                      process_group_stopped=stopped, error=None if failure is None else repr(failure),
                      stdout=identity(output / "stdout"), stderr=identity(output / "stderr"),
                      report_path=str(output / "observed/report.json"))
        save(output / "process.json", result)
    if failure is not None: raise failure
    require(result["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Protected bcmp worker failed")
    verify_part(output / "observed/report.json")
    return result


def campaign(output, build_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), build_report=identity(build_path),
                  new_hia_compilers=0, new_native_gate_calls=0, guest_executions=0,
                  default_runtime_adopted=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        verify_build(build_path); original = reference.build(output / "linux-reference")
        report["reference_report"] = identity(output / "linux-reference/report.json")
        ordinary = run_part(output / "ordinary", build_path, report["reference_report"]["path"])
        report["ordinary_report"] = identity(output / "ordinary/report.json")
        child = protected_process(output / "protected", build_path, report["reference_report"]["path"])
        report["protected_process"] = identity(output / "protected/process.json")
        report["protected_report"] = identity(child["report_path"])
        protected = strict(Path(child["report_path"]).read_bytes()); parts = (ordinary, protected)
        totals = {key:sum(part[key] for part in parts) for key in
                  ("hia_calls", "hia_attempts", "hia_returns", "original_c_calls", "original_c_attempts",
                   "original_c_returns", "readonly_alias_calls", "raw_pointer_calls", "persistent_calls", "incorrect_calls",
                   "subject_library_loads", "original_c_library_loads")}
        report.update(status="PASS", **totals, protected_hia_calls=protected["hia_calls"],
                      protected_original_c_calls=protected["original_c_calls"],
                      original_c_compilations=original["original_c_compilations"], output_files=artifacts(output))
        save(output / "report.json", report); verify_report(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        save(output / "report.json", report); raise


def verify_report(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA and report["status"] == "PASS",
            "Incomplete bcmp campaign")
    for key in ("build_report", "reference_report", "ordinary_report", "protected_report", "protected_process"):
        transport.check_identity(report[key])
    require(report["output_files"] == artifacts(output), "Complete campaign inventory changed")
    built = verify_build(report["build_report"]["path"]); original = reference.verify(report["reference_report"]["path"])
    parts = [strict(Path(report[key]["path"]).read_bytes()) for key in ("ordinary_report", "protected_report")]
    verified = [verify_part(report[key]["path"]) for key in ("ordinary_report", "protected_report")]
    require(parts[0]["protected"] is False and parts[1]["protected"] is True, "Changed native part modes")
    for part in parts:
        require(part["build_report"] == report["build_report"] and part["reference_report"] == report["reference_report"],
                "Native part substituted another build or reference")
    for key, relative in (("ordinary_report", "ordinary/report.json"), ("protected_report", "protected/observed/report.json"),
                          ("protected_process", "protected/process.json"), ("reference_report", "linux-reference/report.json")):
        require(Path(report[key]["path"]) == output / relative, "Campaign-local report path differs")
    child = strict(Path(report["protected_process"]["path"]).read_bytes())
    for key in ("stdout", "stderr"): transport.check_identity(child[key])
    require(child["exit"] == 0 and child["error"] is None and child["process_group_stopped"] is True and
            child["timeout_seconds"] == 300 and child["report_path"] == report["protected_report"]["path"] and
            not Path(child["stderr"]["path"]).read_bytes(), "Protected process did not complete")
    wanted = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
              "--protected", report["build_report"]["path"], "--reference-report", report["reference_report"]["path"],
              "--output", parts[1]["output"]]
    require(child["argv"] == wanted, "Wrong protected process command")
    for key in ("hia_calls", "hia_attempts", "hia_returns", "original_c_calls", "original_c_attempts", "original_c_returns",
                "readonly_alias_calls", "raw_pointer_calls", "persistent_calls", "incorrect_calls",
                "subject_library_loads", "original_c_library_loads"):
        require(report[key] == sum(part[key] for part in parts), "Campaign total differs: " + key)
    require(report["hia_calls"] == report["hia_attempts"] == report["hia_returns"] and
            report["original_c_calls"] == report["original_c_attempts"] == report["original_c_returns"], "Missing FFI completions")
    require(report["original_c_compilations"] == original["original_c_compilations"] == 2 and
            report["protected_hia_calls"] == parts[1]["hia_calls"] and
            report["protected_original_c_calls"] == parts[1]["original_c_calls"] and
            report["subject_library_loads"] == 6 and report["original_c_library_loads"] == 2,
            "Wrong compiler/load/protected inventory")
    require(report["new_hia_compilers"] == report["new_native_gate_calls"] == report["guest_executions"] == 0 and
            report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD", "Changed campaign scope")
    return dict(schema=SCHEMA + ".replay", status="PASS", original_report=identity(path),
                replayed_hia_calls=report["hia_calls"], replayed_original_c_calls=report["original_c_calls"],
                parts=verified, hia_build_processes=built["hia_compiler_processes"], new_subject_calls=0,
                new_original_c_calls=0, new_compilers=0, new_library_loads=0, new_guests=0,
                default_runtime_adopted=False, full_linux_acceptance="HOLD")


def saved_replay(output, path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA + ".replay", status="RUNNING", original_report=identity(path))
    save(output / "report.json", result); guard = None
    try:
        campaign_report = strict(Path(path).read_bytes()); transport.check_identity(campaign_report["build_report"])
        built = strict(Path(campaign_report["build_report"]["path"]).read_bytes()); libraries = {}
        for variant, row in built["builds"].items():
            transport.check_identity(row); libraries[variant] = strict(Path(row["path"]).read_bytes())["library"]["path"]
        require(set(libraries) == set(variant_sources()) and len(libraries) == 5, "Incomplete saved decoder inventory")
        guard = audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                 event_path=output / "execution-audit.jsonl")
        with guard: result = verify_report(path)
        receipt = guard.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 15 and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False, "Saved replay execution boundary differs")
        result["execution_audit"] = receipt; result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result); return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None: result["execution_audit"] = guard.receipt()
        save(output / "report.json", result); raise


def main():
    parser = argparse.ArgumentParser(description=__doc__); mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true"); mode.add_argument("--run", type=Path)
    mode.add_argument("--replay", type=Path); mode.add_argument("--protected", type=Path)
    parser.add_argument("--output", type=Path, required=True); parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path); parser.add_argument("--reference-report", type=Path)
    args = parser.parse_args()
    if args.build:
        require(args.core_compiler and args.disjoint_compiler_dir, "Qualified original compiler paths required")
        result = build(args.output, args.core_compiler, args.disjoint_compiler_dir)
    elif args.run: result = campaign(args.output, args.run)
    elif args.protected:
        require(args.reference_report, "Protected worker requires the qualified reference")
        result = run_part(args.output, args.protected, args.reference_report, protected=True)
    else: result = saved_replay(args.output, args.replay)
    print(json.dumps({key:result[key] for key in ("schema", "status", "hia_calls", "original_c_calls",
                                                "replayed_hia_calls", "replayed_original_c_calls") if key in result}, sort_keys=True))


if __name__ == "__main__": main()
