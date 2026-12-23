#!/usr/bin/env python3
"""Bounded native qualification and execution-free readback of readonly aliases."""
from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import ctypes
import json
import os
import re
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
import hia_link_scalar_support as gate_support

SCHEMA = "heptakernel.linux-time64-readonly-alias-native.v2"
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
EXECUTION_EVENTS = frozenset(("subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
    "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.exec", "os.spawn", "os.spawnv",
    "os.spawnve", "os.spawnvp", "os.spawnvpe", "socket.__new__", "socket.connect", "socket.getaddrinfo"))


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
    contracts = complete_contracts()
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


class PhaseBoundary(contextlib.AbstractContextManager):
    """Retain allowed/refused audit events, including caught refusals.

    This observes process/load audit events. Actual C export calls remain
    counted by ExecutionJournal, rather than inferred from audit-hook traffic.
    Module-import initialization precedes this operation-stage boundary.
    """
    def __init__(self, mode, gate_path=None):
        assert mode in ("readonly", "build", "native")
        self.mode = mode
        self.gate_path = str(Path(gate_path).resolve()) if gate_path is not None else None
        assert (mode == "build") == (self.gate_path is not None)
        self.active = False
        self.events, self.allowed, self.refusals = [], [], []

    def observe(self, event, arguments):
        if not self.active or event not in EXECUTION_EVENTS:
            return
        row = {"event": event, "arguments": repr(arguments)}
        if event == "ctypes.dlopen" and len(arguments) == 1:
            value = arguments[0]
            row["library"] = value if value is None or type(value) is str else repr(value)
        self.events.append(row)
        allowed = self.mode == "build" and event == "subprocess.Popen"
        if event == "ctypes.dlopen" and len(arguments) == 1:
            name = arguments[0]
            allowed = (self.mode == "build" and name in (None, self.gate_path))
            allowed = allowed or (self.mode == "native" and type(name) is str
                                  and re.fullmatch(r"/proc/self/fd/[0-9]+", name) is not None)
        if allowed:
            self.allowed.append(row)
        else:
            self.refusals.append(row)
            raise AssertionError(("Readonly-alias phase refused execution", row))

    def __enter__(self):
        assert not self.active
        self.active = True
        sys.addaudithook(self.observe)
        return self

    def __exit__(self, kind, error, traceback):
        self.active = False
        if kind is None:
            assert not self.refusals, self.refusals
        return False

    def record(self):
        return {"mode": self.mode, "gate_path": self.gate_path, "events": self.events,
                "allowed": self.allowed, "refusals": self.refusals}


@contextlib.contextmanager
def recorded_phase(report, output, name, mode, counts, *, gate_path=None):
    """Write phase evidence and actual journal counts on every exit."""
    assert re.fullmatch(r"[a-z][a-z0-9-]*", name)
    phases = report.setdefault("phases", {})
    assert name not in phases
    boundary = PhaseBoundary(mode, gate_path)
    row = {"name": name, "status": "RUNNING", "counts_before": counts(),
           "counts_after": counts(), "execution": boundary.record()}
    phases[name] = row
    native.save_json(output / ("phase-" + name + ".json"), row)
    native.save_json(output / "report.json", report)
    try:
        with boundary:
            yield boundary
    except BaseException as error:
        row.update(status="FAIL", error=repr(error))
        report.update(status="FAIL", error=repr(error))
        raise
    else:
        row["status"] = "PASS"
    finally:
        row["counts_after"] = counts()
        row["execution"] = json.loads(encoded(boundary.record()))
        report["counts"] = counts()
        native.save_json(output / ("phase-" + name + ".json"), row)
        native.save_json(output / "report.json", report)


def verify_phases(report, output, journal):
    """Bind complete phase evidence to the original ordered execution journal."""
    names = ["preflight", *("build-" + family for family in FAMILIES), "native", "readback"]
    assert set(report["phases"]) == set(names)
    consumed = []
    for name in names:
        row = report["phases"][name]
        before = event_counts(consumed)
        if name.startswith("build-"):
            family = name.removeprefix("build-")
            phase_rows = [item for item in journal if item["phase"] == "build:" + family]
            mode = "build"
            gate_path = str(output / ("build-" + family) / "admission/gate.so")
        elif name == "native":
            phase_rows = [item for item in journal if item["phase"].startswith("run:")]
            mode, gate_path = "native", None
        else:
            phase_rows = []
            mode, gate_path = "readonly", None
        consumed.extend(phase_rows)
        execution = row["execution"]
        assert set(execution) == {"mode", "gate_path", "events", "allowed", "refusals"}
        assert execution["mode"] == mode and execution["gate_path"] == gate_path
        assert type(execution["events"]) is list and execution["refusals"] == []
        same(execution["allowed"], execution["events"], "all phase events were allowed")
        if mode == "readonly":
            assert execution["events"] == []
        else:
            observed = Counter(item["event"] for item in execution["events"])
            expected = Counter()
            attempts = [item for item in phase_rows if item["event"] == "attempted"]
            children = sum(item["kind"] in PROCESS_KINDS for item in attempts)
            loads = [item for item in attempts if item["kind"] == "library_load"]
            if children:
                expected["subprocess.Popen"] = children
            if loads:
                expected["ctypes.dlopen"] = len(loads)
            same(dict(observed), dict(expected), "phase audit/journal event census")
            actual_loads = [item["library"] for item in execution["events"] if item["event"] == "ctypes.dlopen"]
            same(actual_loads, [item["details"]["path"] for item in loads], "phase load paths")
            for item in execution["events"]:
                assert set(item) == ({"event", "arguments", "library"} if item["event"] == "ctypes.dlopen"
                                     else {"event", "arguments"})
                assert type(item["arguments"]) is str
        wanted = {"name": name, "status": "PASS", "counts_before": before,
                  "counts_after": event_counts(consumed), "execution": execution}
        same(row, wanted, "complete original phase state")
        same(json.loads((output / ("phase-" + name + ".json")).read_bytes()), row,
             "saved phase record")
    same(consumed, journal, "phase order covers the complete execution journal")


def complete_contracts():
    """Retain both complete public ABIs while selecting four alias entries."""
    reference.check_pins(native.ROOT)
    contracts = {name: native.component(name) for name in FAMILIES}
    expected = {"values": tuple(reference.values.EXPORTS),
                "arithmetic": tuple(reference.arithmetic.EXPORTS)}
    for name, count in (("values", 5), ("arithmetic", 3)):
        subject = contracts[name]
        contract = json.loads(subject["abi"].read_bytes())
        same(subject["contract"], contract, "complete on-disk ABI")
        same(subject["exports"], contract["exports"], "complete component ABI")
        assert type(contract["export_count"]) is int and contract["export_count"] == count
        assert len(contract["exports"]) == len(expected[name]) == count
        same([row["name"] for row in contract["exports"]], list(expected[name]),
             "complete ordered ABI export list")
        assert contract["import_count"] == 0 and contract["imports"] == []
    assert "native_linux_set_normalized_timespec64_v1" in expected["arithmetic"]
    assert "native_linux_set_normalized_timespec64_v1" not in reference.ENTRIES
    return contracts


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

    def invoke(self, kind, function, details, returned, failed=None):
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
            failure = {"error": repr(error)}
            if failed is not None:
                try:
                    failure.update(failed(error))
                except BaseException as capture_error:
                    failure["stream_capture_error"] = repr(capture_error)
            self.emit({**base, "event": "raised", "details": failure})
            raise
        self.emit({**base, "event": "returned", "details": returned(result)})
        return result

    @contextlib.contextmanager
    def instrument(self):
        original_run, original_cdll = subprocess.run, ctypes.CDLL
        original_gate = gate_support.gate_call
        logs = self.output / "execution"
        logs.mkdir()

        def run(argv, *arguments, **options):
            assert not arguments and not options.get("shell")
            assert type(argv) in (list, tuple) and type(options.get("pass_fds", ())) is tuple
            assert not options.get("text") and not options.get("universal_newlines")
            assert options.get("encoding") is None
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
            assert options.get("stdin") is None
            prefix.with_suffix(".stdin").write_bytes(raw or b"")
            passed_inputs = []
            for index, descriptor in enumerate(options.get("pass_fds", ())):
                target = prefix.with_suffix(".fd" + str(index))
                target.write_bytes(Path("/proc/self/fd/" + str(descriptor)).read_bytes())
                passed_inputs.append({"descriptor": descriptor, "snapshot": native.identity(target)})
            files = {}
            if options.get("capture_output") is True:
                assert options.get("stdout") is None and options.get("stderr") is None
                transport = {"mode": "captured"}
            else:
                assert options.get("capture_output", False) is False
                transport = {"mode": "files"}
                for label in ("stdout", "stderr"):
                    target = options[label]
                    descriptor = target.fileno()
                    assert stat.S_ISREG(os.fstat(descriptor).st_mode)
                    path = Path(target.name).resolve()
                    assert path.is_relative_to(self.output) and not path.is_symlink()
                    assert os.path.samefile(path, "/proc/self/fd/" + str(descriptor))
                    files[label] = target
                    transport[label] = {"path": str(path), "descriptor": descriptor}
            details = {"argv": command, "executable": native.identity(executable),
                       "stdin": native.identity(prefix.with_suffix(".stdin")), "stdin_supplied": raw is not None,
                       "environment": options.get("env"), "inherited_PATH": os.environ.get("PATH")
                       if options.get("env") is None else None,
                       "cwd": str(Path(options.get("cwd", os.getcwd())).resolve()),
                       "timeout_seconds": options.get("timeout"),
                       "pass_fds": list(options.get("pass_fds", ())), "passed_inputs": passed_inputs,
                       "check": options.get("check", False), "stream_transport": transport}

            def finished(result):
                records = {"returncode": getattr(result, "returncode", None)}
                available = {}
                for label in ("stdout", "stderr"):
                    if files:
                        # Reopen the actual regular descriptor for reading. Do not
                        # seek/flush/replace the caller's original stream object.
                        descriptor = files[label].fileno()
                        payload = Path("/proc/self/fd/" + str(descriptor)).read_bytes()
                        available[label] = True
                    else:
                        payload = getattr(result, label, None)
                        if label == "stdout" and payload is None:
                            payload = getattr(result, "output", None)
                        available[label] = payload is not None
                        assert payload is None or type(payload) is bytes
                        payload = payload or b""
                    target = prefix.with_suffix("." + label)
                    target.write_bytes(payload)
                    records[label] = native.identity(target)
                records["stream_available"] = available
                return records

            def failed(error):
                records = finished(error)
                records["timed_out"] = isinstance(error, subprocess.TimeoutExpired)
                if records["timed_out"]:
                    records["timeout_seconds"] = error.timeout
                return records

            # Forward the same objects and options. In particular, a static
            # helper's file redirection is never rewritten as capture_output.
            return self.invoke(kind, lambda: original_run(argv, *arguments, **options),
                               details, finished, failed)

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
                    mock.patch.object(gate_support, "gate_call", gate):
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


def expected_execution_census():
    expected = Counter()
    for family in FAMILIES:
        expected.update({("build:" + family, "subject_compiler"): 2,
                         ("build:" + family, "gate_compiler"): 1,
                         ("build:" + family, "linker"): 2,
                         ("build:" + family, "symbol_inspector"): 3,
                         ("build:" + family, "decoder"): 1,
                         ("build:" + family, "library_load"): 2,
                         ("build:" + family, "admission_gate"): 1,
                         ("run:" + family, "library_load"): 1,
                         ("run:" + family, "subject"): CASE_COUNT // 2})
    return expected


def validate_execution(output, journal, builds, tools):
    pairs = event_pairs(journal)
    by_phase = Counter((start["phase"], start["kind"]) for start, _ in pairs)
    expected = expected_execution_census()
    assert by_phase == expected, "complete execution census differs"
    library_roles = Counter()
    for start, end in pairs:
        kind, detail, result = start["kind"], start["details"], end["details"]
        family = start["phase"].split(":")[1]
        build = builds[family]
        assert build["schema"] == native.BUILD_SCHEMA and build["subject_library_loads"] == 0
        assert build["subject_library_load_attempts"] == build["subject_calls"] == 0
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
            same(result["stream_available"], {"stdout": True, "stderr": True}, "complete command streams")
            assert Path(result["stderr"]["path"]).read_bytes() == b""
            raw = Path(detail["stdin"]["path"]).read_bytes()
            emitted = Path(result["stdout"]["path"]).read_bytes()
            if kind in ("subject_compiler", "gate_compiler"):
                same(detail["stream_transport"], {"mode": "captured"}, "original compiler capture")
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
                    same(detail["stream_transport"], {"mode": "captured"}, "original decoder capture")
                    original = Path(build["output"]) / "decoder"
                    same(detail["argv"], json.loads((original / "objdump.json").read_bytes())["argv"],
                         "decoder command")
                    assert emitted == (original / "objdump.stdout").read_bytes()
                elif kind == "symbol_inspector" and detail["stream_transport"]["mode"] == "captured":
                    assert detail["argv"] in [["nm", "-u", str(path)] for path in
                        (build_output / "admission/gate.o", build_output / "admission/gate.so")]
                    same(detail["stream_transport"], {"mode": "captured"}, "unchanged gate symbol inspection")
                    assert not emitted and not detail["pass_fds"]
                elif kind == "linker" and not detail["pass_fds"]:
                    target, source = str(build_output / "admission/gate.so"), str(build_output / "admission/gate.o")
                    same(detail["argv"], ["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
                                          "-o", target, source], "unchanged ordinary gate linker command")
                    same(detail["stream_transport"], {"mode": "captured"}, "unchanged gate linker capture")
                    assert not emitted and detail["check"] is False
                else:
                    static_output = build_output / "admission"
                    static = json.loads((static_output / "static-link-report.json").read_bytes())
                    assert static["status"] == "STATIC_LINKED"
                    assert static["subject_library_loaded"] is False and static["subject_entry_calls"] == 0
                    label = "subject-link" if kind == "linker" else "subject-undefined-symbols"
                    rows = [row for row in static["commands"] if row["label"] == label]
                    assert len(rows) == 1
                    command = rows[0]
                    same(detail["argv"], command["arguments"], "exact original static command")
                    assert command["returncode"] == result["returncode"]
                    assert detail["timeout_seconds"] == 60 and detail["check"] is False
                    transport = detail["stream_transport"]
                    assert set(transport) == {"mode", "stdout", "stderr"} and transport["mode"] == "files"
                    for channel in ("stdout", "stderr"):
                        target = static_output / (label + "." + channel)
                        same(native.static_admission.identity(target), command[channel], "original redirected stream")
                        assert transport[channel]["path"] == str(target)
                        assert type(transport[channel]["descriptor"]) is int and transport[channel]["descriptor"] >= 0
                        assert Path(result[channel]["path"]).read_bytes() == target.read_bytes()
                    same(native.static_admission.identity(executable["path"]),
                         static["tools"]["ld" if kind == "linker" else "nm"],
                         "exact static tool identity")
                    if kind == "linker":
                        assert len(detail["pass_fds"]) == 1
                        source = "/proc/self/fd/" + str(detail["pass_fds"][0])
                        same(detail["argv"], [executable["path"], "-shared", "--no-undefined", "-Bsymbolic",
                                              "--hash-style=gnu", "-z", "noexecstack", "-o",
                                              build["library"]["path"], source], "static subject linker command")
                    else:
                        assert kind == "symbol_inspector" and not detail["pass_fds"]
                        same(detail["argv"], [executable["path"], "-u", build["library"]["path"]],
                             "static subject symbol inspection")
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
                             ("run:" + family, "subject"): 1})
    assert library_roles == wanted_roles
    return event_counts(journal)


def qualify(output, core, compiler_directory):
    output = native.fresh_output(output)
    core, compiler_directory = Path(core).resolve(), Path(compiler_directory).resolve()
    report = {"schema": SCHEMA, "status": "FAIL", "output": str(output),
              "core_compiler": str(core), "disjoint_compiler_directory": str(compiler_directory),
              "limitations": LIMITATIONS, "build_reports": {}, "loaded": {},
              "execution_audit_scope": "operation phases after module imports; calls come from the original journal"}
    tracer = ExecutionJournal(output, core, compiler_directory)
    counts = lambda: event_counts(tracer.rows)
    native.save_json(output / "report.json", report)
    try:
        with recorded_phase(report, output, "preflight", "readonly", counts):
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
                with recorded_phase(report, output, "build-" + family, "build", counts,
                                    gate_path=output / ("build-" + family) / "admission/gate.so"):
                    builds[family] = native.build(output / ("build-" + family), family, core, compiler_directory)
                    report["build_reports"][family] = native.identity(output / ("build-" + family) / "report.json")
                    subjects[family] = native.verify_build(builds[family])
            with recorded_phase(report, output, "native", "native", counts):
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
        with recorded_phase(report, output, "readback", "readonly", counts):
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
        report["counts"] = counts()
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
        assert report["execution_audit_scope"] == "operation phases after module imports; calls come from the original journal"
        verify_phases(report, output, journal)
        return {"schema": SCHEMA + ".replay", "status": "SAVED_READBACK", "original_report": native.identity(report_path),
                "rechecked_calls": len(observations), "original_counts": counts, **checked,
                "new_subject_calls": 0, "new_library_loads": 0, "new_compilers": 0,
                "new_decoders": 0, "new_admission_gate_calls": 0, "new_subprocesses": 0,
                "execution_barrier": "linux_time64_native.no_execution", "limitations": LIMITATIONS}


def run_saved_verification(output, report_path):
    """Persist saved-readback failures in a fresh, separate evidence directory."""
    output, report_path = Path(output), Path(report_path)
    assert output.is_absolute() and output.resolve() == output
    assert report_path.is_absolute() and report_path.resolve() == report_path
    for protected in (native.ROOT, report_path.parent):
        assert not output.is_relative_to(protected) and not protected.is_relative_to(output)
    output = native.fresh_output(output)
    result = {"schema": SCHEMA + ".replay", "status": "RUNNING",
              "output": str(output), "requested_report": str(report_path)}
    counts = lambda: event_counts([])
    native.save_json(output / "report.json", result)
    try:
        with recorded_phase(result, output, "readback", "readonly", counts):
            result.update(verify_saved(report_path))
        result["artifact_files"] = native.artifacts(output)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        result["counts"] = counts()
        native.save_json(output / "report.json", result)
    return result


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
        result = run_saved_verification(args.output, args.report)
    print(json.dumps({key: result[key] for key in ("status", "verified_subject_calls", "rechecked_calls",
          "new_subject_calls", "counts", "limitations") if key in result}, sort_keys=True))


if __name__ == "__main__":
    main()
