#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute, and replay six frozen bounded Linux UCS-2 HIA entries."""
from __future__ import annotations
import argparse, ctypes as C, json, lzma, os, platform, subprocess, sys, traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize: raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_ucs2_v1 as author
import author_linux_ucs2_compare_v1 as compare_author
import linux_ucs2_v1_cases as catalog
import linux_ucs2_compare_v1_cases as compare_catalog
import linux_ucs2_v1_independent_cases as independent
import linux_ucs2_v1_native_reference as reference
import linux_ucs2_v1_native_support as support
import linux_ucs2_v1_replay_audit as replay_audit
from linux_ucs2_v1_native_support import require, identity, save, sha, strict, MASK, BAD, CONVERT, COMPARE
native = support.native
SCHEMA = "heptakernel.linux-ucs2-six-native.v1"
BUILD_SCHEMA = "heptakernel.linux-ucs2-six-build.v1"
AUTHORS = {"ucs2": author, "compare": compare_author}
CATALOGS = {"ucs2": catalog, "compare": compare_catalog}

def role_for(case): return "compare" if case["export"] == COMPARE else "ucs2"

def contracts():
    return {role: strict(module.ABI.read_bytes()) for role, module in AUTHORS.items()}

def source_paths():
    paths = {Path(__file__).resolve(), Path(support.__file__).resolve(), Path(independent.__file__).resolve(),
             *reference.source_paths(), *native.disjoint.input_paths(), native.stack.POLICY,
             native.prelink.LOCK_PATH, native.prelink.SOURCE,
             ROOT / "tests/test_linux_ucs2_v1_independent_cases.py",
             ROOT / "tests/test_linux_ucs2_v1_replay_audit.py",
             ROOT / ".github/workflows/native-linux-ucs2-v1.yml",
             ROOT / "docs/native-linux-ucs2-v1-native-qualification.md"}
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock.get("source_inputs", {}))
    for role, module in AUTHORS.items():
        paths.update((Path(module.__file__).resolve(), module.SOURCE, module.ABI, module.LOCK,
                      Path(CATALOGS[role].__file__).resolve()))
        paths.update(ROOT / row["local_path"] for row in (*module.PINS, *module.PARENTS))
        for row in module.FRAMEWORK_REGIONS:
            paths.update((ROOT / row["donor_local_path"], ROOT / row["target_local_path"]))
    for directory in ("linux_ucs2_v1", "linux_ucs2_compare_v1"):
        paths.update(path for path in (ROOT / "tests/fixtures" / directory).rglob("*") if path.is_file())
    return sorted(support.local_imports(paths))

def inputs(): return {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}

def artifacts(output):
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}

def snapshot_sources(output, frozen):
    root = output / "source-inputs"; root.mkdir()
    for name, row in frozen.items():
        raw = (ROOT / name).read_bytes(); require(sha(raw) == row["sha256"], "Source changed before snapshot")
        path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)

def verify_sources(output, frozen):
    require(frozen == inputs(), "Native qualification input closure changed")
    for name, row in frozen.items():
        raw = (output / "source-inputs" / name).read_bytes()
        require(len(raw) == row["bytes"] and sha(raw) == row["sha256"] and raw == (ROOT / name).read_bytes(),
                "Saved complete source differs: " + name)

def build(output, core, compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot_sources(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_gate_calls=0, subject_calls=0,
                  subject_library_loads=0, guest_executions=0, default_runtime_adopted=False,
                  full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        for role, module in AUTHORS.items():
            save(output / (role + "-source-author.json"), module.check())
            exports = contracts()[role]["exports"]
            for variant in module.VARIANTS:
                key = role + "-" + variant
                source = module.SOURCE
                if variant != "correct":
                    source = output / (key + ".hepta"); source.write_bytes(module.generate(variant))
                built = native.build(output / key, source, exports, core, compiler_dir)
                require(built["status"] == "COMPILED", "UCS-2 native compilation failed")
                report["builds"][key] = identity(output / key / "report.json")
                report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
                report["native_gate_calls"] += 1
                save(output / "report.json", report)
        require(len(report["builds"]) == 8 and report["hia_compiler_processes"] == 24 and report["native_gate_calls"] == 8,
                "Incomplete correct and declared-incorrect build inventory")
        verify_sources(output, frozen)
        report["output_files"] = artifacts(output); report["status"] = "COMPILED"
        save(output / "report.json", report); verify_build(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); save(output / "report.json", report); raise

def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(report["schema"] == BUILD_SCHEMA and report["status"] == "COMPILED", "Incomplete UCS-2 build")
    require(path == output / "report.json", "Build report location changed")
    verify_sources(output, report["source_inputs"])
    expected = {role + "-" + variant for role, module in AUTHORS.items() for variant in module.VARIANTS}
    require(set(report["builds"]) == expected and len(expected) == 8, "Wrong subject variant inventory")
    for key, row in report["builds"].items():
        support.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        role, variant = key.split("-", 1); module = AUTHORS[role]
        require(Path(built["source"]["path"]).read_bytes() == module.generate(variant), "Wrong compiled UCS-2 source")
        require(built["exports"] == contracts()[role]["exports"], "Wrong public UCS-2 ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build crossed a subject execution boundary")
    require(report["hia_compiler_processes"] == 24 and report["native_gate_calls"] == 8, "Wrong compiler or gate totals")
    require(report["subject_calls"] == report["subject_library_loads"] == report["guest_executions"] == 0 and
            report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(report["output_files"] == artifacts(output), "Build artifact inventory changed")
    return report

def public_case(case):
    fields = compare_catalog.CASE_FIELDS if case["export"] == COMPARE else catalog.CASE_FIELDS
    return {name: case[name] for name in fields}

def prediction(case):
    result = independent.expected(case)
    original = CATALOGS[role_for(case)].expected(case)
    keys = ("return_code", "first_after_hex", "second_after_hex", "original_entries")
    require(all(result[key] == original[key] for key in keys), "Independent UCS-2 oracles disagree: " + case["id"])
    require(result["original_entries"] in (0, 1), "Original C eligibility must be explicit")
    return result

def plan_row(group, case, *, alias=False, variant="correct", wrong=None, reuse=None, updates=None):
    return dict(group=group, case=public_case(case), alias=alias, variant=variant,
                wrong=wrong, reuse=reuse, caller_updates={} if updates is None else updates)

def ordinary_plan():
    rows = []
    for role, module in CATALOGS.items():
        rows.extend(plan_row("ordinary-" + role, case) for case in module.cases())
    rows.extend(plan_row("independent-extra", case) for case in independent.extra_cases())
    for group, module, specs in (("readonly-alias", compare_catalog, compare_catalog.alias_specs()),
                                 ("independent-alias", independent, independent.extra_alias_specs())):
        rows.extend(plan_row(group, module.alias_case(spec), alias=True) for spec in specs)
    for role, module in CATALOGS.items():
        for sequence in module.reuse_sequences():
            first, second = bytes.fromhex(sequence["initial_first_hex"]), bytes.fromhex(sequence["initial_second_hex"])
            for index, step in enumerate(sequence["steps"]):
                update = step["update"]
                first = bytes.fromhex(update["first"]) if "first" in update else first
                second = bytes.fromhex(update["second"]) if "second" in update else second
                case = module.reuse_case(sequence, step, first, second, index)
                result = prediction(case)
                require(result["return_code"] == step["expected_return"], "Persistent literal differs")
                rows.append(plan_row("persistent-" + role, case, reuse=role + "/" + sequence["name"], updates=update))
                first, second = bytes.fromhex(result["first_after_hex"]), bytes.fromhex(result["second_after_hex"])
    for role, module in CATALOGS.items():
        for case in module.controls():
            wrong = {name: case["wrong_" + name] for name in ("return_code", "first_after_hex", "second_after_hex")}
            require(any(wrong[key] != prediction(public_case(case))[key] for key in wrong), "Incorrect witness is not distinct")
            rows.append(plan_row("incorrect-" + role, case, variant=case["variant"], wrong=wrong))
    return rows

def protected_plan():
    rows = []
    def add(entry, units, maximum=0, destination=b"", **geometry):
        case = catalog.make_case("protected-" + str(len(rows)), "exact-root-end-PROT_NONE", entry,
                                 catalog.unit_bytes(units), destination, maximum, **geometry)
        rows.append(plan_row("protected", case))
    for units, maximum in (([], 0), ([65], 1), ([65], 2), ([0], MASK)):
        add(catalog.STRNLEN, units, maximum)
    for units in ([], [0], [65]): add(catalog.STRLEN, units)
    for units, maximum in (([], 1), ([65], 2), ([65], 4), ([0], MASK)):
        add(catalog.STRSIZE, units, maximum)
    for units in ([], [0], [2048], [2048, 0]): add(catalog.UTF8SIZE, units)
    for units, maximum, destination in (([], 0, b""), ([65], 3, b"\xa5" * 3),
          ([2048], 3, b"\xa5" * 3), ([2048, 0], 3, b"\xa5" * 3),
          ([2048, 0], 2, b"\xa5" * 2), ([65, 0], 1, b"\xa5"),
          ([0], 1, b"\x00"), ([65, 0], 3, b"\xa5" * 3)):
        add(CONVERT, units, maximum, destination)
    add(catalog.STRNLEN, [], 0, first_length=1)
    add(CONVERT, [], 0, first_length=1)
    add(CONVERT, [], 0, second_length=1 << 63)
    for left, right, count in (([], [], 0), ([], [], 1), ([65], [], 1),
                              ([1], [2], MASK), ([65], [65], 1), ([65], [65], 2), ([0], [0], MASK)):
        case = compare_catalog.make_case("protected-" + str(len(rows)), "exact-root-end-PROT_NONE",
                                        catalog.unit_bytes(left), catalog.unit_bytes(right), count)
        rows.append(plan_row("protected", case))
    backend = catalog.unit_bytes([1, 0])
    case = compare_catalog.make_case("protected-alias-short-view", "independent-logical-end",
                                    backend, backend, MASK, first_length=2, second_length=4)
    rows.append(plan_row("protected-alias", case, alias=True))
    return rows

def invoke(library, buffers, entry, side, index, events, counts):
    replay_audit.deny_subject_execution("native-entry")
    arguments = buffers.arguments(); before = buffers.snapshots(); executable = library.check()
    observation = dict(geometry=buffers.geometry(), arguments=arguments, before=before,
                       executable_before=executable)
    prefix = dict(index=index, side=side, entry=entry, arguments=arguments,
                  before_sha256=[sha(bytes.fromhex(value)) for value in before], executable=executable)
    events.write(json.dumps(dict(prefix, phase="attempt"), sort_keys=True) + "\n"); events.flush()
    counts[side + "_attempts"] += 1
    value = library.functions[entry](*arguments)
    counts[side + "_returns"] += 1
    observation.update(raw_return=value, **{"return": value & MASK}, after=buffers.snapshots(),
                       executable_after=library.check())
    events.write(json.dumps(dict(prefix, phase="return", raw_return=value, return_code=value & MASK,
                                after_sha256=[sha(bytes.fromhex(v)) for v in observation["after"]]), sort_keys=True) + "\n")
    events.flush()
    return observation

def verify_observation(row, plan, index, libraries, reference_binding, *, protected=False, memory_index=None):
    require(row["index"] == index and all(row[key] == value for key, value in plan.items()), "Changed exact case plan")
    case = plan["case"]; expected = prediction(case)
    correct = plan["variant"] == "correct"; hia_expected = expected if correct else plan["wrong"]
    key = role_for(case) + "-" + plan["variant"]
    require(row["library"] == key, "Wrong compiled subject selected")
    require(row["hia"]["executable_before"] == row["hia"]["executable_after"] == libraries[key]["binding"],
            "Saved complete HIA text or sealed file changed")
    if memory_index is None: memory_index = index
    require(row["memory_index"] == memory_index, "Persistent allocation generation differs")
    hia_spans = support.verify_memory(row["hia"], case, hia_expected, side="hia", alias=plan["alias"],
                                      index=memory_index, protected=protected)
    require((row["c"] is not None) == bool(expected["original_entries"]), "Unsafe or missing original C call")
    if row["c"] is not None:
        require(row["c"]["executable_before"] == row["c"]["executable_after"] == reference_binding["binding"],
                "Saved original C text or sealed file changed")
        c_spans = support.verify_memory(row["c"], case, expected, side="c", alias=plan["alias"],
                                        index=memory_index, protected=protected)
        require(all(end <= other or other_end <= start for start, end in hia_spans for other, other_end in c_spans),
                "HIA and original-C live allocation roots overlap")
    if not correct:
        require(any(hia_expected[key] != expected[key] for key in ("return_code", "first_after_hex", "second_after_hex")),
                "Compiled incorrect variant escaped detection")
    return expected

def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"), "Linux x86-64 required")
    require(C.sizeof(C.c_ulong) == C.sizeof(C.c_void_p) == 8 and C.sizeof(C.c_int) == 4, "LP64 transport required")
    require(sys.byteorder == "little", "Little-endian host required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int))

def run_part(output, build_path, reference_path, *, protected=False):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot_sources(output, frozen)
    report = dict(schema=SCHEMA + ".part", status="RUNNING", output=str(output), protected=protected,
                  source_inputs=frozen, build_report=identity(build_path), reference_report=identity(reference_path),
                  runtime=runtime_identity(), libraries={}, calls=0, hia_attempts=0, hia_returns=0,
                  c_attempts=0, c_returns=0, new_hia_compilers=0, new_native_gate_calls=0,
                  guest_executions=0, default_runtime_adopted=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    libraries = {}; oracle = None; persistent = {}; opened = []
    try:
        built = verify_build(build_path); reference_report = reference.verify(reference_path)
        keys = {role + "-correct" for role in AUTHORS} if protected else set(built["builds"])
        for key in sorted(keys):
            item = strict(Path(built["builds"][key]["path"]).read_bytes())
            loaded = support.SealedLibrary(item["library"]["path"], item["exports"], hia=True)
            libraries[key] = loaded; report["libraries"][key] = loaded.receipt()
        oracle = support.SealedLibrary(reference_report["library"]["path"], support.c_signatures(), hia=False)
        report["reference_library"] = oracle.receipt()
        plans = protected_plan() if protected else ordinary_plan()
        with (output / "events.jsonl").open("x") as events, lzma.open(output / "observations.jsonl.xz", "wt", preset=1) as journal:
            for index, plan in enumerate(plans):
                case = plan["case"]; expected = prediction(case); group = plan["reuse"]
                if group is not None and group in persistent:
                    hia_buffers, c_buffers, memory_index = persistent[group]
                    hia_buffers.update_case(case, plan["caller_updates"])
                    if c_buffers is not None: c_buffers.update_case(case, plan["caller_updates"])
                else:
                    memory_index = index
                    hia_buffers = support.Buffers(case, index, alias=plan["alias"], protected=protected)
                    c_buffers = (support.Buffers(case, index, alias=plan["alias"], c_reference=True, protected=protected)
                                 if expected["original_entries"] or group is not None else None)
                    opened.extend(buffer for buffer in (hia_buffers, c_buffers) if buffer is not None)
                    if group is not None: persistent[group] = (hia_buffers, c_buffers, index)
                key = role_for(case) + "-" + plan["variant"]
                row = dict(plan, index=index, memory_index=memory_index, library=key)
                row["hia"] = invoke(libraries[key], hia_buffers, case["export"], "hia", index, events, report)
                row["c"] = (invoke(oracle, c_buffers, support.c_name(case["export"]), "c", index, events, report)
                            if expected["original_entries"] else None)
                journal.write(json.dumps(row, sort_keys=True) + "\n"); journal.flush()
                report["calls"] += 1
                verify_observation(row, plan, index, report["libraries"], report["reference_library"],
                                   protected=protected, memory_index=memory_index)
                if group is None:
                    for buffer in (hia_buffers, c_buffers):
                        if buffer is not None: buffer.close(); opened.remove(buffer)
                if index % 100 == 0: save(output / "report.json", report)
        for loaded in libraries.values(): loaded.check()
        oracle.check(); verify_sources(output, frozen)
        report.update(status="PASS", subject_library_loads=len(libraries), original_c_library_loads=1,
                      loaded_text_unchanged=True, full_backing_allocations_retained=True,
                      native_access_order_observed=False, source_interpreter_calls=0,
                      u32_conversion_wrap_resident_witness_executed=False)
        report["output_files"] = artifacts(output); save(output / "report.json", report)
        verify_part(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        save(output / "report.json", report); raise
    finally:
        for buffer in opened: buffer.close()
        for loaded in libraries.values(): loaded.close()
        if oracle is not None: oracle.close()

def verify_library_receipt(receipt, path, exports, *, hia):
    require(receipt["file"] == identity(path) and receipt["exports"] == list(exports), "Loaded library identity differs")
    raw = Path(path).read_bytes(); parsed = native.elf(raw)
    if hia: native.hia_ordinary_elf.validate(raw, parsed, list(exports))
    else: native.inspect_oracle_library(path, exports)
    text = parsed["sections"][".text"]["data"]
    expected = dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text), text_sha256=sha(text), seals=15)
    require(receipt["binding"] == expected and type(receipt["text_base"]) is int and receipt["text_base"] > 0,
            "Loaded file/text admission binding differs")
    require(receipt["sealed_path"].startswith("/proc/self/fd/") and receipt["sealed_path"].rsplit("/", 1)[1].isdigit(),
            "Missing sealed loader path")

def verify_event_pair(events, row, side):
    observed = row[side]; entry = row["case"]["export"] if side == "hia" else support.c_name(row["case"]["export"])
    prefix = dict(index=row["index"], side=side, entry=entry, arguments=observed["arguments"],
                  before_sha256=[sha(bytes.fromhex(value)) for value in observed["before"]],
                  executable=observed["executable_before"])
    require(strict(next(events)) == dict(prefix, phase="attempt"), "Missing or changed native attempt event")
    expected = dict(prefix, phase="return", raw_return=observed["raw_return"], return_code=observed["return"],
                    after_sha256=[sha(bytes.fromhex(value)) for value in observed["after"]])
    require(strict(next(events)) == expected, "Missing or changed native return event")

def verify_part(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(report["schema"] == SCHEMA + ".part" and report["status"] == "PASS" and path == output / "report.json",
            "Incomplete native part")
    verify_sources(output, report["source_inputs"])
    require(report["runtime"] == runtime_identity(), "Execution runtime identity changed")
    support.check_identity(report["build_report"]); support.check_identity(report["reference_report"])
    built = verify_build(report["build_report"]["path"])
    original = reference.verify(report["reference_report"]["path"])
    protected = report["protected"]; require(type(protected) is bool, "Protection mode must be explicit")
    keys = {role + "-correct" for role in AUTHORS} if protected else set(built["builds"])
    require(set(report["libraries"]) == keys and report["subject_library_loads"] == len(keys) and
            report["original_c_library_loads"] == 1, "Wrong actual library inventory")
    for key in keys:
        item = strict(Path(built["builds"][key]["path"]).read_bytes())
        verify_library_receipt(report["libraries"][key], item["library"]["path"], item["exports"], hia=True)
    verify_library_receipt(report["reference_library"], original["library"]["path"], support.c_signatures(), hia=False)
    require(report["output_files"] == artifacts(output), "Native part artifact inventory changed")
    plans = protected_plan() if protected else ordinary_plan()
    counts = Counter(); reuse = {}; control_candidates = {}
    with lzma.open(output / "observations.jsonl.xz", "rt") as stream, (output / "events.jsonl").open() as events:
        for index, plan in enumerate(plans):
            row = strict(next(stream)); group = plan["reuse"]
            memory_index = reuse[group]["memory_index"] if group in reuse else index
            expected = verify_observation(row, plan, index, report["libraries"], report["reference_library"],
                                          protected=protected, memory_index=memory_index)
            counts["calls"] += 1; counts["original_c_calls"] += expected["original_entries"]
            counts["incorrect_calls"] += plan["variant"] != "correct"
            counts["alias_calls"] += plan["alias"]; counts["persistent_calls"] += group is not None
            counts["aligned_c_projection_calls"] += row["c"] is not None and row["c"]["geometry"]["topology"] == "aligned_disjoint_projection"
            counts["entry/" + plan["case"]["export"]] += 1
            verify_event_pair(events, row, "hia")
            if row["c"] is not None: verify_event_pair(events, row, "c")
            if group is not None:
                if group not in reuse:
                    reuse[group] = dict(memory_index=index, hia=row["hia"]["geometry"],
                                        c=None if row["c"] is None else row["c"]["geometry"])
                else:
                    require(row["hia"]["geometry"] == reuse[group]["hia"], "Persistent HIA backing identity changed")
                    if row["c"] is not None:
                        require(row["c"]["geometry"] == reuse[group]["c"], "Persistent original-C backing identity changed")
            if not protected and plan["variant"] == "correct":
                control_candidates.setdefault("first", (row, plan, index, memory_index))
                if row["case"]["first_hex"]:
                    control_candidates.setdefault("source", (row, plan, index, memory_index))
                if row["case"]["export"] == CONVERT and row["hia"]["before"] != row["hia"]["after"]:
                    control_candidates.setdefault("conversion", (row, plan, index, memory_index))
                if plan["alias"]: control_candidates.setdefault("alias", (row, plan, index, memory_index))
                if row["case"]["export"] == COMPARE and row["case"]["raw_count"] >= 1 << 32:
                    control_candidates.setdefault("count", (row, plan, index, memory_index))
                if row["c"] is not None and row["c"]["raw_return"] == -1:
                    control_candidates.setdefault("negative", (row, plan, index, memory_index))
        require(stream.read() == "" and events.read() == "", "Trailing or unbound native observations")
    require(report["calls"] == report["hia_attempts"] == report["hia_returns"] == counts["calls"], "HIA attempt/return totals differ")
    require(report["c_attempts"] == report["c_returns"] == counts["original_c_calls"], "Original C attempt/return totals differ")
    require(report["loaded_text_unchanged"] is True and report["full_backing_allocations_retained"] is True,
            "Missing complete native observation")
    require(report["native_access_order_observed"] is False and report["u32_conversion_wrap_resident_witness_executed"] is False,
            "Unsupported native observation claim")
    require(report["new_hia_compilers"] == report["new_native_gate_calls"] == report["guest_executions"] ==
            report["source_interpreter_calls"] == 0 and report["default_runtime_adopted"] is False and
            report["full_linux_acceptance"] == "HOLD", "Native scope changed")
    controls = [] if protected else saved_controls(control_candidates, report)
    return dict(status="PASS", counts=dict(counts), persistent_sequences=len(reuse),
                saved_observation_controls=controls, new_subject_calls=0, new_original_c_calls=0,
                new_hia_compilers=0, new_library_loads=0, new_guests=0)

def saved_controls(candidates, report):
    require(set(candidates) == {"first", "source", "conversion", "alias", "count", "negative"}, "Missing replay-control witnesses")
    controls = []
    for name, candidate in (("wrong-return", "first"), ("complete-input-byte", "source"),
                             ("destination-guard", "conversion"), ("readonly-alias-pointer", "alias"),
                             ("full-u64-count", "count"), ("original-C-sign-extension", "negative"),
                             ("sealed-loaded-text", "first")):
        original, plan, index, memory_index = candidates[candidate]
        row = strict(json.dumps(original))
        if name == "wrong-return": row["hia"]["return"] ^= 1
        elif name == "complete-input-byte":
            raw = bytearray.fromhex(row["hia"]["after"][0])
            raw[row["hia"]["geometry"]["allocations"][0]["offset"]] ^= 1
            row["hia"]["after"][0] = raw.hex()
        elif name == "destination-guard":
            raw = bytearray.fromhex(row["hia"]["after"][1]); raw[-1] ^= 1
            row["hia"]["after"][1] = raw.hex()
        elif name == "readonly-alias-pointer": row["hia"]["geometry"]["views"][1]["address"] += 2
        elif name == "full-u64-count": row["hia"]["arguments"][-1] &= (1 << 32) - 1
        elif name == "original-C-sign-extension": row["c"]["raw_return"] = (1 << 32) - 1
        else: row["hia"]["executable_after"]["text_sha256"] = "0" * 64
        require(row != original, "Replay control did not alter observation")
        try:
            verify_observation(row, plan, index, report["libraries"], report["reference_library"], memory_index=memory_index)
        except (ValueError, AssertionError, KeyError, IndexError): controls.append(name)
        else: raise ValueError("Changed saved observation admitted: " + name)
    return controls

def protected_process(output, build_path, reference_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--protected", str(Path(build_path).resolve()), "--reference-report", str(Path(reference_path).resolve()),
            "--output", str(output / "observed")]
    process = None; stopped = False; failure = None
    try:
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
            reference.processes.wait_without_reaping(process, 300)
    except BaseException as error: failure = error
    finally:
        stopped = reference.processes.stop_process_group(process)
        row = dict(argv=argv, timeout_seconds=300, exit=None if process is None else process.returncode,
                   process_group_stopped=stopped, error=None if failure is None else repr(failure),
                   stdout=identity(output / "stdout"), stderr=identity(output / "stderr"),
                   report_path=str(output / "observed/report.json"))
        save(output / "process.json", row)
    if failure is not None: raise failure
    require(row["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Protected native child failed")
    verify_part(output / "observed/report.json")
    return row

def campaign(output, build_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), build_report=identity(build_path),
                  new_hia_compilers=0, new_native_gate_calls=0, guest_executions=0,
                  default_runtime_adopted=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        verify_build(build_path)
        original = reference.build(output / "linux-reference")
        report["reference_report"] = identity(output / "linux-reference/report.json")
        main = run_part(output / "ordinary", build_path, report["reference_report"]["path"])
        report["ordinary_report"] = identity(output / "ordinary/report.json")
        worker = protected_process(output / "protected", build_path, report["reference_report"]["path"])
        report["protected_process"] = identity(output / "protected/process.json")
        report["protected_report"] = identity(worker["report_path"])
        guarded = strict(Path(worker["report_path"]).read_bytes())
        report.update(status="PASS", native_calls=main["calls"] + guarded["calls"],
                      native_attempts=main["hia_attempts"] + guarded["hia_attempts"],
                      native_returns=main["hia_returns"] + guarded["hia_returns"],
                      original_c_calls=main["c_returns"] + guarded["c_returns"],
                      original_c_compilations=original["original_c_compilations"],
                      subject_library_loads=main["subject_library_loads"] + guarded["subject_library_loads"],
                      original_c_library_loads=main["original_c_library_loads"] + guarded["original_c_library_loads"],
                      protected_native_calls=guarded["calls"], output_files=artifacts(output))
        save(output / "report.json", report); verify_report(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        save(output / "report.json", report); raise

def verify_report(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and path == output / "report.json", "Incomplete qualification")
    for key in ("build_report", "reference_report", "ordinary_report", "protected_report", "protected_process"):
        support.check_identity(report[key])
    require(report["output_files"] == artifacts(output), "Complete campaign artifact inventory changed")
    built = verify_build(report["build_report"]["path"]); original = reference.verify(report["reference_report"]["path"])
    parts = [strict(Path(report[key]["path"]).read_bytes()) for key in ("ordinary_report", "protected_report")]
    verified = [verify_part(report[key]["path"]) for key in ("ordinary_report", "protected_report")]
    require(parts[0]["protected"] is False and parts[1]["protected"] is True, "Protected qualification modes differ")
    for part in parts:
        require(part["build_report"] == report["build_report"] and part["reference_report"] == report["reference_report"],
                "Native part substituted a different build or original-C reference")
    for key, relative in (("ordinary_report", "ordinary/report.json"),
                          ("protected_report", "protected/observed/report.json"),
                          ("protected_process", "protected/process.json"),
                          ("reference_report", "linux-reference/report.json")):
        require(Path(report[key]["path"]) == output / relative, "Campaign-local artifact path changed")
    process = strict(Path(report["protected_process"]["path"]).read_bytes())
    require(process["exit"] == 0 and process["error"] is None and process["process_group_stopped"] is True and
            process["timeout_seconds"] == 300 and process["report_path"] == report["protected_report"]["path"], "Protected subprocess did not pass")
    for key in ("stdout", "stderr"): support.check_identity(process[key])
    require(not Path(process["stderr"]["path"]).read_bytes(), "Protected subprocess diagnostics")
    expected_argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
                     "--protected", report["build_report"]["path"], "--reference-report", report["reference_report"]["path"],
                     "--output", parts[1]["output"]]
    require(process["argv"] == expected_argv, "Wrong protected native process")
    calls = sum(part["calls"] for part in parts); c_calls = sum(part["c_returns"] for part in parts)
    require(report["native_calls"] == report["native_attempts"] == report["native_returns"] == calls and
            report["original_c_calls"] == c_calls and report["original_c_compilations"] == original["original_c_compilations"] == 2,
            "Campaign call totals differ")
    require(report["protected_native_calls"] == parts[1]["calls"] and report["subject_library_loads"] == 10 and
            report["original_c_library_loads"] == 2, "Campaign library/protected totals differ")
    require(report["new_hia_compilers"] == report["new_native_gate_calls"] == report["guest_executions"] == 0 and
            report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD", "Campaign scope changed")
    return dict(schema=SCHEMA + ".replay", status="PASS", original_report=identity(path),
                replayed_native_calls=calls, replayed_original_c_calls=c_calls, parts=verified,
                hia_build_processes=built["hia_compiler_processes"], new_native_calls=0, new_original_c_calls=0,
                new_compilers=0, new_library_loads=0, new_guests=0, full_linux_acceptance="HOLD")

def saved_replay(output, path):
    output = Path(output).resolve(); require(not output.exists(), "Fresh replay output required")
    output.mkdir(parents=True)
    result = dict(schema=SCHEMA + ".replay", status="RUNNING", original_report=identity(path))
    save(output / "report.json", result); audit = None
    try:
        campaign_report = strict(Path(path).read_bytes())
        support.check_identity(campaign_report["build_report"])
        built = strict(Path(campaign_report["build_report"]["path"]).read_bytes())
        libraries = {}
        for key, row in built["builds"].items():
            support.check_identity(row)
            libraries[key] = strict(Path(row["path"]).read_bytes())["library"]["path"]
        require(set(libraries) == {role + "-" + variant for role, module in AUTHORS.items() for variant in module.VARIANTS},
                "Replay static decoder must bind the complete eight-library inventory")
        audit = replay_audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                        event_path=output / "execution-audit.jsonl")
        with audit:
            result = verify_report(path)
        receipt = audit.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 24 and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False,
                "Unexpected saved-replay execution attempt or incomplete audit scope")
        result["execution_audit"] = receipt
        result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result)
        return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if audit is not None: result["execution_audit"] = audit.receipt()
        save(output / "report.json", result); raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true"); mode.add_argument("--run", type=Path)
    mode.add_argument("--replay", type=Path); mode.add_argument("--protected", type=Path)
    parser.add_argument("--output", type=Path, required=True); parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path); parser.add_argument("--reference-report", type=Path)
    args = parser.parse_args()
    if args.build:
        require(args.core_compiler and args.disjoint_compiler_dir, "Both pinned compilers required")
        result = build(args.output, args.core_compiler, args.disjoint_compiler_dir)
    elif args.run: result = campaign(args.output, args.run)
    elif args.protected:
        require(args.reference_report, "Protected worker needs the built original-C reference")
        result = run_part(args.output, args.protected, args.reference_report, protected=True)
    else:
        result = saved_replay(args.output, args.replay)
    print(json.dumps({key: result[key] for key in ("schema", "status", "native_calls", "calls", "replayed_native_calls") if key in result}, sort_keys=True))

if __name__ == "__main__": main()
