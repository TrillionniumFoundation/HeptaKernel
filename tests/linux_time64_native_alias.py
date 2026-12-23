#!/usr/bin/env python3
"""Bounded native qualification and execution-free readback of readonly aliases."""
from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native
import linux_time64_readonly_alias_cases as cases
import linux_time64_readonly_alias_reference as reference

SCHEMA = "heptakernel.linux-time64-readonly-alias-native.v1"
OBSERVATION_SCHEMA = SCHEMA + ".observation"
FAMILIES = ("values", "arithmetic")
CASE_COUNT = 1728
OWN_INPUTS = ("tests/linux_time64_native_alias.py", "tests/test_linux_time64_native_alias.py")
LIMITATIONS = {
    "byte_canaries_protect_against_reads": False,
    "hardware_readonly_input_protection": False,
    "fault_qualification": False,
    "smp_qualification": False,
    "syscall_complete": False,
    "default_runtime_integrated": False,
    "guest_executions": 0,
    "full_linux_acceptance": "HOLD",
}
PROCESS_KINDS = ("subject_compiler", "gate_compiler", "linker", "symbol_inspector", "decoder")
KINDS = (*PROCESS_KINDS, "library_load", "admission_gate", "subject")


def encoded(value):
    """Canonical data comparison also distinguishes bools from integer words."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def same(actual, expected, label):
    assert encoded(actual) == encoded(expected), label


def word(value, *, positive=False):
    assert type(value) is int and int(positive) <= value <= reference.U64_MAX
    return value


def selected_cases():
    reference.check_pins(native.ROOT)
    rows = list(cases.selected_cases())
    assert len(rows) == CASE_COUNT and len({row["id"] for row in rows}) == CASE_COUNT
    assert {row["entry"] for row in rows} == set(reference.ENTRIES)
    contracts = {name: native.component(name) for name in FAMILIES}
    stimuli = set()
    for row in rows:
        reference.validate_case(row)
        family = "values" if row["entry"] in reference.ENTRIES[:2] else "arithmetic"
        assert row["family"] == family
        export = next(item for item in contracts[family]["exports"] if item["name"] == row["entry"])
        same(export["parameter_codes"], [6, 6, 7], "alias ABI must remain readbuf/readbuf/mutbuf")
        assert export["scalar_register_words"] == 6 and export["result_code"] == 1
        assert export["effect_mask"] == 14 and export["metadata_contract"] == 1
        stimulus = (row["entry"], tuple((group["base_alignment"], group["prefix"],
                    group["payload"], group["suffix"]) for group in row["groups"]),
                    tuple((view["group"], view["offset"], view["length"], view["access"])
                          for view in row["views"]))
        assert stimulus not in stimuli, "duplicate physical stimulus"
        stimuli.add(stimulus)
    return [row for family in FAMILIES for row in rows if row["family"] == family]


def input_paths():
    paths = {native.ROOT / name for name in (*reference.input_paths(), *OWN_INPUTS)}
    for family in FAMILIES:
        paths.update(native.source_paths(native.component(family)))
    return sorted(paths)


def freeze_inputs(output):
    rows = {}
    for path in input_paths():
        name = path.relative_to(native.ROOT).as_posix()
        rows[name] = native.identity(path)
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        target.chmod(rows[name]["mode"])
    verify_inputs(output, rows)
    return rows


def verify_inputs(output, rows):
    assert set(rows) == {path.relative_to(native.ROOT).as_posix() for path in input_paths()}
    saved_files = {path.relative_to(output / "inputs").as_posix()
                   for path in (output / "inputs").rglob("*") if path.is_file()}
    assert saved_files == set(rows)
    for name, row in rows.items():
        original, saved = native.ROOT / name, output / "inputs" / name
        assert not original.is_symlink() and not saved.is_symlink()
        same(native.identity(original), row, "live source identity")
        assert saved.read_bytes() == original.read_bytes()
        assert stat.S_IMODE(saved.stat().st_mode) == row["mode"]


def tool_paths(core, compiler_directory):
    paths = {Path(core).resolve(), Path(sys.executable).resolve()}
    paths.update(path.resolve() for path in Path(compiler_directory).rglob("*") if path.is_file())
    for name in ("ld", "nm", "objdump"):
        found = shutil.which(name)
        assert found, name
        paths.add(Path(found).resolve())
    return sorted(paths)


def freeze_tools(output, core, compiler_directory):
    rows = {}
    for index, path in enumerate(tool_paths(core, compiler_directory)):
        relative = "external-inputs/" + str(index).zfill(3) + "-" + path.name
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        row = native.identity(path)
        target.write_bytes(path.read_bytes())
        target.chmod(row["mode"])
        rows[str(path)] = {"identity": row, "saved": relative}
    return rows


def verify_tools(output, rows, core, compiler_directory):
    assert set(rows) == {str(path) for path in tool_paths(core, compiler_directory)}
    for path, row in rows.items():
        same(native.identity(path), row["identity"], "external tool identity")
        saved = output / row["saved"]
        assert saved.is_relative_to(output / "external-inputs") and not saved.is_symlink()
        assert saved.read_bytes() == Path(path).read_bytes()
        assert stat.S_IMODE(saved.stat().st_mode) == row["identity"]["mode"]


def mapped_views(case, bases):
    arguments = reference.bindings(case, bases)
    return [{**view, "address": arguments[2 * index],
             "address_mod8": arguments[2 * index] % 8,
             "group_id": case["groups"][view["group"]]["id"]}
            for index, view in enumerate(reference.geometry(case)["views"])]


def observation(case, index, bases, before, after, result):
    """Package supplied observations; never manufactures native before/after bytes."""
    roots = []
    for number, group in enumerate(case["groups"]):
        roots.append({"index": number, "id": group["id"], "mutable": group["mutable"],
                      "allocation_address": bases[number], "allocation_bytes": len(before[number]),
                      "payload_address": bases[number] + len(group["prefix"]),
                      "base_alignment": group["base_alignment"],
                      "prefix_bytes": len(group["prefix"]), "payload_bytes": len(group["payload"]),
                      "suffix_bytes": len(group["suffix"]), "before_hex": before[number].hex(),
                      "after_hex": after[number].hex()})
    return {"schema": OBSERVATION_SCHEMA, "execution_kind": "native_subject_call",
            "case_index": index, "id": case["id"], "entry": case["entry"], "family": case["family"],
            "tag": case["tag"], "nominal_delta": case["nominal_delta"],
            "scalar_arguments": list(reference.bindings(case, bases)),
            "views": mapped_views(case, bases), "roots": roots, "return_u64": result}


def prestate(observed):
    return {key: ([{field: value for field, value in root.items() if field != "after_hex"}
                   for root in item] if key == "roots" else item)
            for key, item in observed.items() if key != "return_u64"}


def validate_observation(case, index, observed):
    """Compare every byte and exact root/view/scalar mapping with an independent oracle."""
    roots = observed["roots"]
    assert type(roots) is list and len(roots) == 2, "exactly two physical roots required"
    bases = tuple(word(root["allocation_address"], positive=True) for root in roots)
    reference.bindings(case, bases)
    expected = reference.expected(case)
    word(observed["return_u64"])
    for argument in observed["scalar_arguments"]:
        word(argument)
    wanted = observation(case, index, bases, expected["groups_before"], expected["groups_after"],
                         expected["return_u64"])
    same(observed, wanted, "complete alias observation differs from independent oracle")
    return sum(map(len, expected["groups_before"])) + sum(map(len, expected["groups_after"]))


def coverage(rows, observations):
    counts = {entry: {"calls": 0, "successes": 0, "EINVAL": 0, "EOVERFLOW": 0,
                       "full_shape_exact_alias": 0, "full_shape_partial_alias": 0,
                       "wrong_shape": 0} for entry in reference.ENTRIES}
    for case, observed in zip(rows, observations):
        count = counts[case["entry"]]
        count["calls"] += 1
        status = {0: "successes", reference.values.EINVAL: "EINVAL",
                  reference.arithmetic.EOVERFLOW: "EOVERFLOW"}[observed["return_u64"]]
        count[status] += 1
        full = tuple(view["length"] for view in case["views"]) == (16, 16, reference.OUTPUT_BYTES[case["entry"]])
        kind = ("full_shape_exact_alias" if reference.geometry(case)["same_logical_view"] else
                "full_shape_partial_alias") if full else "wrong_shape"
        count[kind] += 1
    return counts


def event_counts(journal):
    counts = {kind + "_" + event: 0 for kind in KINDS for event in ("attempted", "returned", "raised")}
    for row in journal:
        assert row["kind"] in KINDS and row["event"] in ("attempted", "returned", "raised")
        counts[row["kind"] + "_" + row["event"]] += 1
    return counts


def event_pairs(journal):
    assert len(journal) % 2 == 0, "incomplete execution journal"
    pairs = []
    for token, offset in enumerate(range(0, len(journal), 2)):
        start, end = journal[offset:offset + 2]
        assert type(start["token"]) is type(end["token"]) is int
        assert start["token"] == end["token"] == token
        assert start["event"] == "attempted" and end["event"] == "returned"
        assert start["kind"] == end["kind"] and start["phase"] == end["phase"]
        assert set(start) == set(end) == {"token", "event", "kind", "phase", "details"}
        pairs.append((start, end))
    return pairs


def validate_observations(rows, observations, journal, saved_models):
    assert len(rows) == len(observations) == len(saved_models) == CASE_COUNT
    pairs = [(start, end) for start, end in event_pairs(journal) if start["kind"] == "subject"]
    assert len(pairs) == CASE_COUNT, "missing or extra subject calls"
    compared = 0
    for index, (case, observed, saved_model, (start, end)) in enumerate(zip(rows, observations, saved_models, pairs)):
        same(saved_model, reference.wire_record(case), "frozen model/case evidence")
        compared += validate_observation(case, index, observed)
        assert start["phase"] == "run:" + case["family"]
        same(start["details"], prestate(observed), "journal does not bind complete pre-call state")
        same(end["details"], {"return_u64": observed["return_u64"]}, "journal return differs")
    return {"case_count": len(rows), "verified_subject_calls": len(observations),
            "complete_before_after_root_bytes_compared": compared,
            "calls_by_export": coverage(rows, observations)}


class ExecutionJournal:
    """Transparent call instrumentation; the existing admission/loader logic is unchanged."""

    def __init__(self, output, core, compiler_directory):
        self.output = output
        self.core = str(Path(core).resolve())
        self.compiler = str(Path(compiler_directory).resolve() / "compiler-rebuilt-2")
        self.phase = "initialization"
        self.rows = []
        self.token = 0
        self.stream = None

    def emit(self, row):
        self.rows.append(row)
        native.append_json(self.stream, row)
        os.fsync(self.stream.fileno())

    def invoke(self, kind, function, details, returned):
        token = self.token
        self.token += 1
        base = {"token": token, "kind": kind, "phase": self.phase}
        self.emit({**base, "event": "attempted", "details": details})
        try:
            result = function()
        except subprocess.CalledProcessError as error:
            self.emit({**base, "event": "returned", "details": returned(error)})
            raise
        except BaseException as error:
            self.emit({**base, "event": "raised", "details": {"error": repr(error)}})
            raise
        self.emit({**base, "event": "returned", "details": returned(result)})
        return result

    @contextlib.contextmanager
    def instrument(self):
        original_run, original_cdll = subprocess.run, ctypes.CDLL
        original_gate = native.linking.gate_call
        logs = self.output / "execution"
        logs.mkdir()

        def run(argv, *arguments, **options):
            assert not arguments and not options.get("shell") and options.get("capture_output") is True
            command = [str(item) for item in argv]
            executable = Path(shutil.which(command[0]) or command[0]).resolve()
            if str(executable) == self.compiler:
                kind = "subject_compiler"
            elif str(executable) == self.core:
                kind = "gate_compiler"
            else:
                kind = {Path(shutil.which(name)).resolve(): label for name, label in
                        (("ld", "linker"), ("nm", "symbol_inspector"), ("objdump", "decoder"))}[executable]
            prefix = logs / str(self.token).zfill(5)
            raw = options.get("input")
            assert raw is None or type(raw) is bytes
            prefix.with_suffix(".stdin").write_bytes(raw or b"")
            passed_inputs = []
            for index, descriptor in enumerate(options.get("pass_fds", ())):
                target = prefix.with_suffix(".fd" + str(index))
                target.write_bytes(Path("/proc/self/fd/" + str(descriptor)).read_bytes())
                passed_inputs.append({"descriptor": descriptor, "snapshot": native.identity(target)})
            details = {"argv": command, "executable": native.identity(executable),
                       "stdin": native.identity(prefix.with_suffix(".stdin")), "stdin_supplied": raw is not None,
                       "environment": options.get("env"), "inherited_PATH": os.environ.get("PATH")
                       if options.get("env") is None else None,
                       "cwd": str(Path(options.get("cwd", os.getcwd())).resolve()),
                       "timeout_seconds": options.get("timeout"),
                       "pass_fds": list(options.get("pass_fds", ())), "passed_inputs": passed_inputs,
                       "check": options.get("check", False)}

            def finished(result):
                prefix.with_suffix(".stdout").write_bytes(result.stdout or b"")
                prefix.with_suffix(".stderr").write_bytes(result.stderr or b"")
                return {"returncode": result.returncode,
                        "stdout": native.identity(prefix.with_suffix(".stdout")),
                        "stderr": native.identity(prefix.with_suffix(".stderr"))}

            return self.invoke(kind, lambda: original_run(argv, **options), details, finished)

        def cdll(name, *arguments, **options):
            path = str(name) if name is not None else None
            raw = Path(path).read_bytes() if path is not None else None
            role = "process_symbols" if path is None else ("gate" if Path(path).name == "gate.so" else "subject")
            details = {"path": path, "role": role,
                       "bytes": len(raw) if raw is not None else None,
                       "sha256": native.sha(raw) if raw is not None else None,
                       "arguments": list(arguments), "options": options}
            return self.invoke("library_load", lambda: original_cdll(name, *arguments, **options),
                               details, lambda library: {"handle": word(library._handle, positive=True)})

        def gate(function, raw):
            def observed(*arguments):
                return self.invoke("admission_gate", lambda: function(*arguments),
                    {"scalar_arguments": list(arguments), "input_sha256": native.sha(raw)},
                    lambda result: {"return_u64": int(result)})
            return original_gate(observed, raw)

        with (self.output / "journal.jsonl").open("w") as self.stream:
            with mock.patch.object(subprocess, "run", run), mock.patch.object(ctypes, "CDLL", cdll), \
                    mock.patch.object(native.linking, "gate_call", gate):
                yield self


def read_lines(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def validate_loaded(build, subject, loaded):
    parsed = native.elf(Path(build["library"]["path"]).read_bytes())
    section = parsed["sections"][".text"]
    base = word(loaded["load_base"], positive=True)
    wanted = {"load_base": base, "text_address": base + section["address"],
              "text_bytes": section["size"], "text_sha256": native.sha(section["data"]),
              "function_addresses": {row["name"]: base + parsed["symbols"][row["name"]]["value"]
                                     for row in subject["exports"]}, "sealed_input": True}
    word(wanted["text_address"], positive=True)
    assert wanted["text_bytes"] <= (1 << 64) - wanted["text_address"]
    for address in wanted["function_addresses"].values():
        word(address, positive=True)
    same(loaded, wanted, "saved loaded ELF/text/export address binding")


def validate_execution(output, journal, builds, tools):
    pairs = event_pairs(journal)
    by_phase = Counter((start["phase"], start["kind"]) for start, _ in pairs)
    expected = Counter()
    for family in FAMILIES:
        expected.update({("build:" + family, "subject_compiler"): 2,
                         ("build:" + family, "gate_compiler"): 1,
                         ("build:" + family, "linker"): 2,
                         ("build:" + family, "symbol_inspector"): 3,
                         ("build:" + family, "decoder"): 1,
                         ("build:" + family, "library_load"): 3,
                         ("build:" + family, "admission_gate"): 1,
                         ("run:" + family, "library_load"): 1,
                         ("run:" + family, "subject"): CASE_COUNT // 2})
    assert by_phase == expected, "complete execution census differs"
    library_roles = Counter()
    for start, end in pairs:
        kind, detail, result = start["kind"], start["details"], end["details"]
        family = start["phase"].split(":")[1]
        build = builds[family]
        if kind in PROCESS_KINDS:
            executable = detail["executable"]
            same(executable, tools[executable["path"]]["identity"], "journal executable identity")
            for record in (detail["stdin"], result["stdout"], result["stderr"]):
                path = Path(record["path"])
                assert path.parent == output / "execution"
                same(native.identity(path), record, "complete command stream identity")
            assert [item["descriptor"] for item in detail["passed_inputs"]] == detail["pass_fds"]
            for item in detail["passed_inputs"]:
                path = Path(item["snapshot"]["path"])
                assert path.parent == output / "execution"
                same(native.identity(path), item["snapshot"], "sealed linker input snapshot")
                assert path.read_bytes() == Path(build["object"]["path"]).read_bytes()
            assert type(result["returncode"]) is int and result["returncode"] == 0
            assert Path(result["stderr"]["path"]).read_bytes() == b""
            raw = Path(detail["stdin"]["path"]).read_bytes()
            emitted = Path(result["stdout"]["path"]).read_bytes()
            if kind in ("subject_compiler", "gate_compiler"):
                compiler = build["compilers"]["disjoint" if kind == "subject_compiler" else "core"]
                same(executable, compiler, "compiler command identity")
                assert detail["argv"] == [compiler["path"]]
                same(detail["environment"], {"PATH": ""}, "compiler empty PATH")
                assert detail["stdin_supplied"] is True
                if kind == "subject_compiler":
                    assert raw == native.component(family)["source"].read_bytes()
                    assert emitted == Path(build["object"]["path"]).read_bytes()
                else:
                    assert raw == (Path(build["output"]) / "admission/gate.hepta").read_bytes()
                    assert emitted == (Path(build["output"]) / "admission/gate.o").read_bytes()
            else:
                assert not raw and detail["stdin_supplied"] is False
                assert detail["environment"] is None
                tool = {"linker": "ld", "symbol_inspector": "nm", "decoder": "objdump"}[kind]
                assert executable["path"] == str(Path(shutil.which(tool)).resolve())
                build_output = Path(build["output"])
                if kind == "decoder":
                    original = Path(build["output"]) / "decoder"
                    same(detail["argv"], json.loads((original / "objdump.json").read_bytes())["argv"],
                         "decoder command")
                    assert emitted == (original / "objdump.stdout").read_bytes()
                elif kind == "symbol_inspector":
                    assert detail["argv"] in [["nm", "-u", str(path)] for path in
                        (build_output / "admission/gate.o", build_output / "admission/gate.so",
                         Path(build["library"]["path"]))]
                    assert not emitted and not detail["pass_fds"]
                else:
                    if detail["pass_fds"]:
                        assert len(detail["pass_fds"]) == 1 and detail["check"] is True
                        target, source = build["library"]["path"], "/proc/self/fd/" + str(detail["pass_fds"][0])
                    else:
                        target, source = str(build_output / "admission/gate.so"), str(build_output / "admission/gate.o")
                    same(detail["argv"], ["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
                                          "-o", target, source], "ordinary graph linker command")
                    assert not emitted
            if kind != "linker":
                assert not detail["pass_fds"]
        elif kind == "library_load":
            role = detail["role"]
            library_roles[(start["phase"], role)] += 1
            word(result["handle"], positive=True)
            if role == "process_symbols":
                same(detail, {"path": None, "role": role, "bytes": None, "sha256": None,
                              "arguments": [], "options": {"use_errno": True}},
                     "process symbol handle")
            else:
                assert detail["arguments"] == [] and detail["options"] == {}
                path = Path(build["output"]) / "admission/gate.so" if role == "gate" else Path(build["library"]["path"])
                assert detail["bytes"] == path.stat().st_size
                assert detail["sha256"] == native.sha(path.read_bytes())
                if start["phase"].startswith("build:"):
                    assert detail["path"] == str(path)
                else:
                    assert role == "subject" and detail["path"].startswith("/proc/self/fd/")
        elif kind == "admission_gate":
            words = detail["scalar_arguments"]
            assert len(words) == 6
            for value in words:
                word(value, positive=True)
            payload = (Path(build["output"]) / "admission/bundle.bin").read_bytes()
            assert words[1::2] == [len(payload), 256, 65536]
            assert detail["input_sha256"] == native.sha(payload)
            same(result, {"return_u64": 0}, "admission return")
    wanted_roles = Counter()
    for family in FAMILIES:
        wanted_roles.update({("build:" + family, "gate"): 1,
                             ("build:" + family, "process_symbols"): 1,
                             ("build:" + family, "subject"): 1,
                             ("run:" + family, "subject"): 1})
    assert library_roles == wanted_roles
    return event_counts(journal)


def qualify(output, core, compiler_directory):
    output = native.fresh_output(output)
    core, compiler_directory = Path(core).resolve(), Path(compiler_directory).resolve()
    report = {"schema": SCHEMA, "status": "FAIL", "output": str(output),
              "core_compiler": str(core), "disjoint_compiler_directory": str(compiler_directory),
              "limitations": LIMITATIONS, "build_reports": {}, "loaded": {}}
    tracer = ExecutionJournal(output, core, compiler_directory)
    native.save_json(output / "report.json", report)
    try:
        rows = selected_cases()
        report["source_inputs"] = freeze_inputs(output)
        report["model_pins"] = reference.check_pins(native.ROOT)
        report["tool_inputs"] = freeze_tools(output, core, compiler_directory)
        with (output / "cases.jsonl").open("w") as stream:
            for case in rows:
                native.append_json(stream, reference.wire_record(case))
            os.fsync(stream.fileno())
        builds, subjects, observations = {}, {}, []
        with tracer.instrument(), (output / "observations.jsonl").open("w") as stream:
            for family in FAMILIES:
                tracer.phase = "build:" + family
                builds[family] = native.build(output / ("build-" + family), family, core, compiler_directory)
                report["build_reports"][family] = native.identity(output / ("build-" + family) / "report.json")
                subjects[family] = native.verify_build(builds[family])
            with contextlib.ExitStack() as libraries:
                exports = {}
                for family in FAMILIES:
                    tracer.phase = "run:" + family
                    functions, loaded = libraries.enter_context(native.loaded_exports(builds[family], subjects[family]))
                    exports[family] = functions
                    report["loaded"][family] = loaded
                for index, case in enumerate(rows):
                    tracer.phase = "run:" + case["family"]
                    initial = tuple(group["prefix"] + group["payload"] + group["suffix"]
                                    for group in case["groups"])
                    owners = tuple(ctypes.create_string_buffer(raw, len(raw)) for raw in initial)
                    bases = tuple(ctypes.addressof(owner) for owner in owners)
                    before = tuple(bytes(owner) for owner in owners)
                    assert before == initial
                    arguments = reference.bindings(case, bases)
                    pending = observation(case, index, bases, before, before, 0)
                    result = tracer.invoke("subject", lambda: exports[case["family"]][case["entry"]](*arguments),
                        prestate(pending), lambda value: {"return_u64": word(value)})
                    after = tuple(bytes(owner) for owner in owners)
                    observed = observation(case, index, bases, before, after, result)
                    native.append_json(stream, observed)
                    os.fsync(stream.fileno())
                    observations.append(observed)
                    validate_observation(case, index, observed)
            for family in FAMILIES:
                native.verify_build(builds[family])
        verify_inputs(output, report["source_inputs"])
        verify_tools(output, report["tool_inputs"], core, compiler_directory)
        report.update(validate_observations(rows, observations, tracer.rows, read_lines(output / "cases.jsonl")))
        report["counts"] = validate_execution(output, tracer.rows, builds, report["tool_inputs"])
        for family in FAMILIES:
            validate_loaded(builds[family], subjects[family], report["loaded"][family])
        report.update(status="PASS", artifact_files=native.artifacts(output))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        report["counts"] = event_counts(tracer.rows)
        native.save_json(output / "report.json", report)
    return report


def verify_saved(report_path):
    """Only read saved bytes and run integer/data validators; never execute the subject."""
    with native.no_execution():
        report_path = Path(report_path).resolve()
        report = json.loads(report_path.read_bytes())
        assert report["schema"] == SCHEMA and report["status"] == "PASS"
        output = Path(report["output"])
        assert output.is_absolute() and output.resolve() == output and report_path == output / "report.json"
        same(report["limitations"], LIMITATIONS, "bounded scope")
        verify_inputs(output, report["source_inputs"])
        same(report["model_pins"], reference.check_pins(native.ROOT), "pinned independent model identities")
        verify_tools(output, report["tool_inputs"], report["core_compiler"], report["disjoint_compiler_directory"])
        same(native.artifacts(output), report["artifact_files"], "complete saved artifact inventory")
        assert set(report["build_reports"]) == set(report["loaded"]) == set(FAMILIES)
        builds = {}
        for family in FAMILIES:
            record = report["build_reports"][family]
            assert Path(record["path"]) == output / ("build-" + family) / "report.json"
            same(native.identity(record["path"]), record, "saved build report")
            build = json.loads(Path(record["path"]).read_bytes())
            assert build["component"] == family
            subject = native.verify_build(build)
            validate_loaded(build, subject, report["loaded"][family])
            builds[family] = build
        rows = selected_cases()
        journal, observations = read_lines(output / "journal.jsonl"), read_lines(output / "observations.jsonl")
        checked = validate_observations(rows, observations, journal, read_lines(output / "cases.jsonl"))
        for key, value in checked.items():
            same(report[key], value, "saved summary: " + key)
        counts = validate_execution(output, journal, builds, report["tool_inputs"])
        same(report["counts"], counts, "saved attempted/returned execution counts")
        return {"schema": SCHEMA + ".replay", "status": "SAVED_READBACK", "original_report": native.identity(report_path),
                "rechecked_calls": len(observations), "original_counts": counts, **checked,
                "new_subject_calls": 0, "new_library_loads": 0, "new_compilers": 0,
                "new_decoders": 0, "new_admission_gate_calls": 0, "new_subprocesses": 0,
                "execution_barrier": "linux_time64_native.no_execution", "limitations": LIMITATIONS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("qualify")
    run.add_argument("--core-compiler", type=Path, required=True)
    run.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    replay = commands.add_parser("verify")
    replay.add_argument("--report", type=Path, required=True)
    replay.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "qualify":
        result = qualify(args.output, args.core_compiler, args.disjoint_compiler_dir)
    else:
        output = native.fresh_output(args.output)
        result = {"schema": SCHEMA + ".replay", "status": "FAIL"}
        try:
            result = verify_saved(args.report)
        except BaseException as error:
            result["error"] = repr(error)
            raise
        finally:
            native.save_json(output / "report.json", result)
    print(json.dumps({key: result[key] for key in ("status", "verified_subject_calls", "rechecked_calls",
          "new_subject_calls", "counts", "limitations") if key in result}, sort_keys=True))


if __name__ == "__main__":
    main()
