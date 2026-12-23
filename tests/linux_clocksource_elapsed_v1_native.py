#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Call and replay only the supplied-value elapsed entry in one admitted ordinary graph."""
from __future__ import annotations
import argparse, ast, contextlib, ctypes, hashlib, json, os, re, stat, sys, traceback
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_clocksource_elapsed_v1_build_support as build_support
import linux_clocksource_elapsed_v1_cases as cases
import linux_clocksource_elapsed_v1_reference as reference
from hia_link_scalar_support import elf
from hia_link_views_support import parameter_ffi
from hia_object_snapshot import sealed_objects, verify_originals

HOST_SCHEMA = "heptakernel.linux-clocksource-elapsed-v1-native-host.v1"
SAVED_SCHEMA = "heptakernel.linux-clocksource-elapsed-v1-native-replay.v1"
ENTRY = build_support.ENTRY
GUARD = 32
ALIGNMENTS = (0, 1)
KINDS = {1: "u64", 6: "readbuf", 7: "mutbuf"}
COPIED_FUNCTIONS = ("guard", "validate_observation", "encoded_arguments", "append_json")
PARENT = build_support.NATIVE_PARENT
PARENT_GIT = build_support.NATIVE_PARENT_GIT
sha, identity, save_json = build_support.sha, build_support.identity, build_support.write_json
SOURCE_NAMES = build_support.NEW_FILES

def native_source_binding():
    before, current = (ROOT / PARENT).read_bytes(), Path(__file__).read_bytes()
    assert build_support.git_blob(before) == PARENT_GIT
    result = {}
    for name in COPIED_FUNCTIONS:
        original = build_support.python_function_bytes(before, name)
        actual = build_support.python_function_bytes(current, name)
        assert original == actual, name
        result[name] = dict(bytes=len(actual), sha256=sha(actual), complete_function_equal=True)
    def class_text(raw):
        source = raw.decode()
        nodes = [node for node in ast.parse(source).body if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
        assert len(nodes) == 1
        return ast.get_source_segment(source, nodes[0]).encode()
    assert class_text(before) == class_text(current)
    result["GuardedRoot"] = dict(bytes=len(class_text(current)), sha256=sha(class_text(current)),
                                complete_class_equal=True)
    return result

def subject():
    contract = json.loads(build_support.ROLE_ABIS["elapsed"].read_bytes())
    assert [row["name"] for row in contract["exports"]] == [ENTRY]
    assert contract["exports"][0]["parameter_codes"] == [6, 7]
    assert contract["exports"][0]["result_code"] == 1
    return dict(name="clocksource_elapsed", exports=contract["exports"],
                cases=SimpleNamespace(selected_cases=cases.selected_cases, expected=reference.expected))

def validate_cases(subject_data):
    rows = tuple(cases.selected_cases())
    assert len(rows) == 25059 and len({row["id"] for row in rows}) == 25059
    assert Counter(row["origin"] for row in rows) == {
        "complete-delta-parent": 19900, "complete-cyc2ns-parent": 4964, "shape-cross-product": 195}
    assert subject_data["exports"][0]["name"] == ENTRY
    for row in rows:
        assert row["entry"] == ENTRY and type(row["id"]) is str and row["id"]
        assert row["output_index"] == 1 and len(row["args"]) == 2
        assert all(type(value) in (bytes, bytearray) for value in row["args"])
        expected, roots = reference.expected(row)
        assert type(expected) is int and expected in (0, (1 << 64) - 22)
        assert bytes(roots[0]) == bytes(row["args"][0])
        assert len(roots[1]) == len(row["args"][1])
    return rows

def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255 for offset in range(length))

def validate_observation(case, alignment, observation, subject):
    assert observation["id"] == case["id"] and observation["entry"] == case["entry"]
    assert type(observation["alignment"]) is int and observation["alignment"] == alignment
    assert observation["arguments"] == encoded_arguments(case["args"])
    expected_result, expected_args = subject["cases"].expected(case)
    assert type(observation["result"]) is int and observation["result"] == expected_result
    expected_indices = [index for index, value in enumerate(case["args"]) if not isinstance(value, int)]
    roots = observation["roots"]
    assert [row["index"] for row in roots] == expected_indices
    spans = []
    total = 0
    for row in roots:
        index = row["index"]
        initial = bytes(case["args"][index])
        expected = bytes(expected_args[index])
        prefix, suffix = guard(index, 0, GUARD + alignment), guard(index, 1, GUARD)
        assert row["before_hex"] == (prefix + initial + suffix).hex()
        assert row["after_hex"] == (prefix + expected + suffix).hex()
        assert type(row["allocation_address"]) is int and 0 < row["allocation_address"] < (1 << 64)
        assert type(row["address"]) is int and row["address"] == row["allocation_address"] + len(prefix)
        assert row["address"] % 8 == alignment
        end = row["allocation_address"] + len(prefix) + len(initial) + len(suffix)
        assert end < (1 << 64)
        spans.append((row["allocation_address"], end))
        total += len(prefix) + len(expected) + len(suffix)
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    return total

def encoded_arguments(arguments):
    return [{"word": value} if isinstance(value, int) else {"hex": bytes(value).hex()}
            for value in arguments]

def append_json(stream, row):
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    stream.flush()

class GuardedRoot:
    def __init__(self, index, payload, alignment):
        self.prefix = guard(index, 0, GUARD + alignment)
        self.suffix = guard(index, 1, GUARD)
        self.payload = bytes(payload)
        raw = self.prefix + self.payload + self.suffix
        self.owner = ctypes.create_string_buffer(raw, len(raw))
        assert bytes(self.owner) == raw
        self.base = ctypes.addressof(self.owner)
        self.address = self.base + len(self.prefix)
        assert self.address % 8 == alignment

    def observe(self, index):
        return {"index": index, "allocation_address": self.base, "address": self.address,
                "before_hex": (self.prefix + self.payload + self.suffix).hex(),
                "after_hex": bytes(self.owner).hex()}


def validate_complete_observation(case, alignment, observed, subject_data):
    assert type(observed["result"]) is int and 0 <= observed["result"] < (1 << 64)
    compared = validate_observation(case, alignment, observed, subject_data)
    assert observed["origin"] == case["origin"] and observed["parent_id"] == case.get("parent_id")
    assert len(observed["roots"]) == 2
    roots = observed["roots"]
    assert observed["flat_arguments"] == [
        roots[0]["address"], len(case["args"][0]), roots[1]["address"], len(case["args"][1])]
    return compared

class PhaseBoundary:
    """Persist allowed and refused events even if a phase raises or catches a refusal."""
    def __init__(self, output):
        self.path = Path(output) / "execution-boundary.json"
        self.active = False
        self.installed = False
        self.phase = None
        self.allowed_library = None
        self.public_address = None
        self.call_active = False
        self.state = dict(status="RUNNING", phases=[], forbidden_events=[],
            subject_load_attempts=0, completed_subject_loads=0,
            attempted_calls=0, returned_calls=0, raised_calls=0)
        self.current = None

    def flush(self):
        save_json(self.path, self.state)

    def audit(self, event, arguments):
        if not self.active:
            return
        process = event in {"subprocess.Popen", "os.system", "os.fork", "os.forkpty",
            "os.posix_spawn", "os.posix_spawnp", "os.exec", "os.spawn", "os.spawnv",
            "os.spawnve", "os.spawnvp", "os.spawnvpe"}
        if not process and event not in ("ctypes.dlopen", "ctypes.call_function"):
            return
        item = dict(event=event, arguments=repr(arguments))
        allowed = False
        if event == "ctypes.dlopen":
            name = arguments[0] if len(arguments) == 1 else None
            allowed = self.phase == "native" and name is not None and os.fsdecode(name) == self.allowed_library
            self.state["subject_load_attempts"] += 1
            allowed = allowed and self.state["subject_load_attempts"] == 1
        elif event == "ctypes.call_function":
            allowed = self.phase == "native" and self.call_active and arguments and arguments[0] == self.public_address
        self.current["events"].append(dict(item, allowed=bool(allowed)))
        if not allowed:
            self.state["forbidden_events"].append(item)
        self.flush()
        if not allowed:
            raise AssertionError(("Forbidden execution in phase", self.phase, event))

    @contextlib.contextmanager
    def enter(self, phase):
        assert not self.active and phase in ("preflight", "native", "readback", "saved")
        self.phase = phase
        self.current = dict(phase=phase, status="RUNNING", events=[])
        self.state["phases"].append(self.current)
        self.active = True
        if not self.installed:
            sys.addaudithook(self.audit)
            self.installed = True
        self.flush()
        try:
            yield self
            assert not self.state["forbidden_events"], "Caught refusals remain fatal"
            self.current["status"] = "PASS"
        except BaseException as error:
            self.current.update(status="FAIL", error=repr(error))
            self.state["status"] = "FAIL"
            raise
        finally:
            self.active = False
            self.flush()

    def finish(self, status):
        assert status in ("PASS", "FAIL")
        self.state["status"] = status if not self.state["forbidden_events"] else "FAIL"
        self.flush()

@contextlib.contextmanager
def loaded_exports(report, boundary):
    path = Path(report["library"]["path"])
    parsed = elf(path.read_bytes())
    text = parsed["sections"][".text"]
    all_exports = {row[0]: row for role in build_support.LINK_ORDER
                   for row in build_support.ROLE_RECORDS[role] if row[1] == 2}
    assert set(all_exports) == set(build_support.EXPORTS)
    with sealed_objects([path], [report["library"]["sha256"]]) as snapshot:
        boundary.allowed_library = str(snapshot["paths"][0])
        library = ctypes.CDLL(boundary.allowed_library)
        boundary.state["completed_subject_loads"] += 1
        boundary.flush()
        functions, addresses, bases = {}, {}, set()
        for name in build_support.EXPORTS:
            function = getattr(library, name)
            function.argtypes = parameter_ffi([KINDS[code] for code in all_exports[name][2]])
            function.restype = ctypes.c_uint64
            address = ctypes.cast(function, ctypes.c_void_p).value
            assert type(address) is int and address > 0
            bases.add(address - parsed["symbols"][name]["value"])
            functions[name], addresses[name] = function, address
        assert len(bases) == 1
        base = bases.pop()
        assert ctypes.string_at(base + text["address"], text["size"]) == text["data"]
        boundary.public_address = addresses[ENTRY]
        loaded = dict(load_base=base, text_address=base + text["address"], text_bytes=text["size"],
            text_sha256=sha(text["data"]), function_addresses=addresses,
            sealed_input=True, linux_memfd_seals=snapshot["seals"],
            exposed_public_entry=ENTRY, provider_exports_bound_but_not_directly_called=True)
        try:
            yield functions[ENTRY], loaded
        finally:
            assert ctypes.string_at(base + text["address"], text["size"]) == text["data"]
            verify_originals([path], snapshot["payloads"])
            boundary.allowed_library = boundary.public_address = None

def verify_loaded(data, loaded):
    parsed = elf(Path(data["library"]["path"]).read_bytes())
    text = parsed["sections"][".text"]
    assert type(loaded["load_base"]) is int and 0 < loaded["load_base"] < (1 << 64)
    assert loaded["text_address"] == loaded["load_base"] + text["address"]
    assert loaded["text_bytes"] == text["size"] and loaded["text_sha256"] == sha(text["data"])
    assert loaded["function_addresses"] == {
        name: loaded["load_base"] + parsed["symbols"][name]["value"] for name in build_support.EXPORTS}
    assert loaded["sealed_input"] is True and loaded["linux_memfd_seals"] == 15
    assert loaded["exposed_public_entry"] == ENTRY
    assert loaded["provider_exports_bound_but_not_directly_called"] is True

def corpus_fingerprint(rows):
    digest = hashlib.sha256()
    for case in rows:
        record = dict(id=case["id"], entry=case["entry"], origin=case["origin"],
            parent_id=case.get("parent_id"), output_index=case["output_index"],
            arguments=encoded_arguments(case["args"]))
        digest.update((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return dict(cases=len(rows), sha256=digest.hexdigest(), alignments=list(ALIGNMENTS),
                expected_public_calls=len(rows) * len(ALIGNMENTS))

def run_host(output, build_report):
    build_report = Path(build_report).resolve()
    data = json.loads(build_report.read_bytes())
    excluded = [Path(data["output"]), *(Path(row["path"]).parent for row in data["compilers"].values())]
    build_support.check_temporary(excluded)
    output = build_support.fresh_output(output, excluded=excluded)
    boundary = PhaseBoundary(output)
    report = dict(schema=HOST_SCHEMA, status="RUNNING", output=str(output),
        build_report=identity(build_report),
        attempted_calls=0, returned_calls=0, raised_calls=0, provider_direct_calls=0,
        observed_dynamic_provider_calls=None, guest_executions=0, privileged_operations=0,
        new_compilers=0, new_decoders=0, new_gate_calls=0,
        default_runtime_integrated=False, hardware_clock_access=False, full_linux_acceptance="HOLD")
    save_json(output / "report.json", report)
    try:
        with boundary.enter("preflight"):
            report["source_binding"] = native_source_binding()
            build_support.verify_build(data)
            subject_data = subject()
            rows = validate_cases(subject_data)
            report["corpus"] = corpus_fingerprint(rows)
            report["source_before"] = {str(path): build_support.exact_file(path) for path in build_support.source_paths()}
            report["graph_before"] = dict(files=build_support.files(Path(data["output"])),
                modes=build_support.output_modes(Path(data["output"])), report=identity(build_report))
            report["qualified_before"] = build_support.qualifications(data["compilers"])
        counts, compared = Counter(), 0
        with (output / "observations.jsonl").open("x") as observations, (output / "journal.jsonl").open("x") as journal:
            with boundary.enter("native"):
                with loaded_exports(data, boundary) as (function, loaded):
                    report["loaded"] = loaded
                    for alignment in ALIGNMENTS:
                        for case in rows:
                            roots = [GuardedRoot(index, value, alignment) for index, value in enumerate(case["args"])]
                            flat = [roots[0].address, len(case["args"][0]), roots[1].address, len(case["args"][1])]
                            entry = dict(id=case["id"], entry=ENTRY, alignment=alignment)
                            append_json(journal, dict(entry, event="started", flat_arguments=flat))
                            boundary.state["attempted_calls"] += 1
                            boundary.call_active = True
                            try:
                                value = function(*flat)
                                assert type(value) is int and 0 <= value < (1 << 64)
                            except BaseException as error:
                                boundary.state["raised_calls"] += 1
                                append_json(journal, dict(entry, event="raised", error=repr(error)))
                                raise
                            finally:
                                boundary.call_active = False
                            boundary.state["returned_calls"] += 1
                            append_json(journal, dict(entry, event="returned", result=value))
                            observation = dict(entry, result=value, flat_arguments=flat,
                                arguments=encoded_arguments(case["args"]),
                                origin=case["origin"], parent_id=case.get("parent_id"),
                                roots=[root.observe(index) for index, root in enumerate(roots)])
                            append_json(observations, observation)
                            compared += validate_complete_observation(case, alignment, observation, subject_data)
                            counts[ENTRY] += 1
                            if boundary.state["returned_calls"] % 128 == 0:
                                boundary.flush()
                    boundary.flush()
        with boundary.enter("readback"):
            build_support.verify_build(data)
            verify_loaded(data, report["loaded"])
            assert report["source_before"] == {str(path): build_support.exact_file(path) for path in build_support.source_paths()}
            assert report["graph_before"] == dict(files=build_support.files(Path(data["output"])),
                modes=build_support.output_modes(Path(data["output"])), report=identity(build_report))
            assert report["qualified_before"] == build_support.qualifications(data["compilers"])
            assert boundary.state["attempted_calls"] == boundary.state["returned_calls"] == 50118
            assert boundary.state["raised_calls"] == 0
            assert boundary.state["subject_load_attempts"] == boundary.state["completed_subject_loads"] == 1
        report.update(status="PASS", calls_by_export=dict(counts),
            complete_root_and_guard_bytes_compared=compared, graph_unchanged=True, sources_unchanged=True)
        boundary.finish("PASS")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        boundary.finish("FAIL")
        raise
    finally:
        for name in ("attempted_calls", "returned_calls", "raised_calls"):
            report[name] = boundary.state[name]
        report["execution_boundary"] = boundary.state
        report["artifact_files"], report["artifact_modes"] = build_support.files(output), build_support.output_modes(output)
        save_json(output / "report.json", report)
    return report

def validate_journal_pair(entry, observed, started, returned):
    assert started == dict(entry, event="started", flat_arguments=observed["flat_arguments"])
    assert returned == dict(entry, event="returned", result=observed["result"])
    assert type(returned["result"]) is int and 0 <= returned["result"] < (1 << 64)

def verify_saved(report_path, *, output):
    report_path = Path(report_path).resolve()
    original = json.loads(report_path.read_bytes())
    data_path = Path(original["build_report"]["path"])
    data = json.loads(data_path.read_bytes())
    source_output = Path(original["output"])
    excluded = [source_output, Path(data["output"]),
                *(Path(row["path"]).parent for row in data["compilers"].values())]
    output = build_support.fresh_output(output, excluded=excluded)
    boundary = PhaseBoundary(output)
    result = dict(schema=SAVED_SCHEMA, status="RUNNING", output=str(output),
        original_report=identity(report_path), new_compilers=0, new_decoders=0,
        new_gate_calls=0, new_subject_loads=0, new_subject_calls=0,
        new_privileged_operations=0, new_guest_executions=0)
    try:
        with boundary.enter("saved"):
            assert original["schema"] == HOST_SCHEMA and original["status"] == "PASS"
            assert identity(data_path) == original["build_report"]
            build_support.verify_build(data)
            assert native_source_binding() == original["source_binding"]
            assert build_support.files(source_output) == original["artifact_files"]
            assert build_support.output_modes(source_output) == original["artifact_modes"]
            assert original["source_before"] == {str(path): build_support.exact_file(path) for path in build_support.source_paths()}
            assert original["graph_before"] == dict(files=build_support.files(Path(data["output"])),
                modes=build_support.output_modes(Path(data["output"])), report=identity(data_path))
            assert original["qualified_before"] == build_support.qualifications(data["compilers"])
            subject_data, compared, counts = subject(), 0, Counter()
            rows = validate_cases(subject_data)
            assert corpus_fingerprint(rows) == original["corpus"]
            with (source_output / "observations.jsonl").open() as observations, (source_output / "journal.jsonl").open() as journal:
                for alignment in ALIGNMENTS:
                    for case in rows:
                        observed = json.loads(next(observations))
                        compared += validate_complete_observation(case, alignment, observed, subject_data)
                        entry = dict(id=case["id"], entry=ENTRY, alignment=alignment)
                        validate_journal_pair(entry, observed, json.loads(next(journal)), json.loads(next(journal)))
                        counts[ENTRY] += 1
                assert next(observations, None) is None and next(journal, None) is None
            assert original["calls_by_export"] == dict(counts) == {ENTRY: 50118}
            assert original["attempted_calls"] == original["returned_calls"] == 50118 and original["raised_calls"] == 0
            assert original["complete_root_and_guard_bytes_compared"] == compared
            assert original["provider_direct_calls"] == 0 and original["observed_dynamic_provider_calls"] is None
            verify_loaded(data, original["loaded"])
            observed_boundary = json.loads((source_output / "execution-boundary.json").read_bytes())
            assert observed_boundary == original["execution_boundary"] and observed_boundary["status"] == "PASS"
            assert observed_boundary["forbidden_events"] == []
            assert observed_boundary["subject_load_attempts"] == observed_boundary["completed_subject_loads"] == 1
            assert observed_boundary["attempted_calls"] == observed_boundary["returned_calls"] == 50118
            assert observed_boundary["raised_calls"] == 0
            assert [phase["phase"] for phase in observed_boundary["phases"]] == ["preflight", "native", "readback"]
            assert all(phase["status"] == "PASS" for phase in observed_boundary["phases"])
            for name in ("new_compilers", "new_decoders", "new_gate_calls", "guest_executions", "privileged_operations"):
                assert original[name] == 0
            assert original["default_runtime_integrated"] is False and original["hardware_clock_access"] is False
            assert identity(report_path) == result["original_report"]
            assert build_support.files(source_output) == original["artifact_files"]
            assert build_support.output_modes(source_output) == original["artifact_modes"]
            build_support.verify_build(data)
            result.update(status="PASS", rechecked_public_calls=50118, case_count=25059,
                          complete_root_and_guard_bytes_compared=compared)
        boundary.finish("PASS")
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        boundary.finish("FAIL")
        raise
    finally:
        result["execution_boundary"] = boundary.state
        result["artifact_files"], result["artifact_modes"] = build_support.files(output), build_support.output_modes(output)
        save_json(output / "report.json", result)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("run")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--build-report", type=Path, required=True)
    saved = actions.add_parser("verify")
    saved.add_argument("--report", type=Path, required=True)
    saved.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run_host(args.output, args.build_report) if args.action == "run" else verify_saved(args.report, output=args.output)
    print(json.dumps(dict(status=result["status"], output=str(args.output),
        public_calls=result.get("returned_calls", 0), rechecked_calls=result.get("rechecked_public_calls", 0)), sort_keys=True))

if __name__ == "__main__":
    main()
