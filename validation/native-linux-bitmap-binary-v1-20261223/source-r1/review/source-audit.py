#!/usr/bin/env python3
"""One isolated bounded paired bitmap binary source suite with exact bytes/modes and six original streams."""
import argparse
import ast
import contextlib
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import unittest

FIELDS = ("bytes", "sha256", "git_blob", "mode")
LISTS = (("CORPUS_OBSERVATIONS", "corpus"), ("GOLDEN_OBSERVATIONS", "goldens"),
         ("PROPERTY_OBSERVATIONS", "properties"), ("MUTANT_OBSERVATIONS", "mutants"),
         ("PARSER_OBSERVATIONS", "parser-refusals"),
         ("REFUSAL_OBSERVATIONS", "python-observer-pin-refusals"))
MODULE = "test_linux_bitmap_binary_v1"
SELECTION_SHA256 = "62fbc8a94bc3f9fa71c6adfc0b026071a541b223adc623407eba2c7d153d2cc3"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve() == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "canonical regular input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "changed during read: " + str(path))
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def inside(path, root):
    return path == root or root in path.parents

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink in source tree")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special source-tree entry")
        _, result[path.relative_to(root).as_posix()] = stable(path)
    return result

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)
    path.chmod(0o644)
    return identity(raw, 0o644)

class Audit:
    def __init__(self, root, output, declared, modules):
        self.root, self.output = root, output
        self.declared, self.modules = set(declared), set(modules)
        self.phase = "snapshot"
        self.reads = {}
        self.forbidden = []
        self.python_exec_events = 0
        self.stdlib_imports = set()
        self.fd_reads = []
        self.stdlib_roots = tuple(Path(p).resolve() for p in
                                  (sys.base_prefix, sys.base_exec_prefix, "/usr/lib", "/usr/local/lib"))
        self.enabled = True

    def reject(self, event, args, reason):
        self.forbidden.append({"phase": self.phase, "event": event,
                               "arguments": repr(args), "reason": reason})
        raise PermissionError(reason)

    def __call__(self, event, args):
        if not self.enabled:
            return
        if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                      "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
                event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
            self.reject(event, args, "source-only execution boundary")
        if event == "exec":
            self.python_exec_events += 1
        if event == "import":
            name = args[0]
            top = name.split(".", 1)[0]
            if name not in self.modules and top not in sys.stdlib_module_names and top not in sys.builtin_module_names:
                self.reject(event, args, "undeclared Python module")
            if name not in self.modules:
                self.stdlib_imports.add(name)
        if event == "open":
            value, mode, flags = args
            if isinstance(value, int):
                self.fd_reads.append({"phase": self.phase, "fd": value, "mode": mode, "flags": flags})
                if value not in (0, 1, 2):
                    self.reject(event, args, "unexpected descriptor open")
                return
            if not isinstance(value, (str, bytes, os.PathLike)):
                self.reject(event, args, "unrecognized path carrier")
            path = Path(os.fsdecode(value))
            if not path.is_absolute():
                path = Path.cwd() / path
            path = path.resolve()
            writes = bool((flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            writes = writes or (isinstance(mode, str) and any(c in mode for c in "wax+"))
            if inside(path, self.output):
                return
            if inside(path, self.root):
                relative = path.relative_to(self.root).as_posix()
                if writes or relative not in self.declared:
                    self.reject(event, args, "source mutation or undeclared source read")
                self.reads.setdefault(self.phase, set()).add(relative)
                return
            if not writes and any(inside(path, allowed) for allowed in self.stdlib_roots):
                return
            self.reject(event, args, "file access outside source/stdlib/fresh output")
        if event in ("os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.chmod", "os.link", "os.symlink", "os.truncate"):
            values = args[:2] if event in ("os.rename", "os.link", "os.symlink") else args[:1]
            for value in values:
                if isinstance(value, (str, bytes, os.PathLike)):
                    path = Path(os.fsdecode(value))
                    if not path.is_absolute():
                        path = Path.cwd() / path
                    if not inside(path.resolve(), self.output):
                        self.reject(event, args, "filesystem mutation outside fresh output")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--inputs-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "required -I -S -B process")
    selection_raw, selection_identity = stable(args.selection)
    require(selection_identity["sha256"] == SELECTION_SHA256, "exact selection")
    selection = json.loads(selection_raw)
    inputs_raw, inputs_identity = stable(args.inputs)
    require(inputs_identity["sha256"] == args.inputs_sha256, "exact measured input manifest")
    inputs = json.loads(inputs_raw)
    expected = {r["path"]: {k: r[k] for k in FIELDS} for r in selection["files"]}
    require(len(expected) == len(selection["files"]) == 40, "exact40 declarations")
    require(inputs["files"] == expected and inputs["root"] == selection["root"],
            "prepared declaration equals selection")
    root = Path(selection["root"])
    output = args.output
    require(root.is_absolute() and root.resolve() == root and root.is_dir(), "canonical source root")
    require(output.is_absolute() and output.resolve() == output and
            not inside(output, root) and not inside(root, output), "absolute separate output")
    require(not output.exists(), "fresh output required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    suite_output = output / "suite"
    original_cache = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    audit = Audit(root, output, expected, selection["expected_project_modules"])
    sys.addaudithook(audit)
    started = time.time_ns()
    report = {"schema": "heptakernel.linux-bitmap-binary-v1-source-audit.v1",
              "status": "FAILED", "scope": "Python source interpreter and independent integer models only",
              "root": str(root), "output": str(output),
              "selection": selection_identity, "inputs_manifest": inputs_identity,
              "pycache_prefix": {"old": original_cache, "new": sys.pycache_prefix},
              "started_unix_ns": started,
              "source_read_scope": "Phase-separated full outer snapshots and suite reads. The suite itself snapshots all declared files, including documentation; suite paths are not claimed to be a pure functional dependency closure."}
    module = None
    fatal = None
    before, after, observations, loaded = {}, {}, {}, {}
    inner_report = None
    inner_identity = None
    suite_returncode = None
    stdout_path, stderr_path = output / "stdout.txt", output / "stderr.txt"
    with stdout_path.open("w", encoding="utf-8", newline="") as stdout, \
            stderr_path.open("w", encoding="utf-8", newline="") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                before = inventory(root)
                require(before == expected, "complete source tree before differs")
                snapshots = output / "sources"
                snapshots.mkdir()
                for relative, pin in before.items():
                    raw, actual = stable(root / relative)
                    require(actual == pin, "snapshot input changed")
                    target = snapshots / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                    target.chmod(pin["mode"])
                    require(stable(target)[1] == pin, "snapshot bytes/mode mismatch")
                sys.path[:0] = [str(root / "tools"), str(root / "tests")]
                audit.phase = "suite"
                module = importlib.import_module(MODULE)
                observed_names = sorted(name for name in vars(module.Controls) if name.startswith("test_"))
                require(observed_names == sorted(selection["test_methods"]) and len(observed_names) == 20,
                        "exact original 20 source methods")
                saved_argv = sys.argv[:]
                sys.argv = [str(root / "tests/test_linux_bitmap_binary_v1.py"), "--output", str(suite_output)]
                try:
                    module.main()
                    suite_returncode = 0
                except SystemExit as error:
                    suite_returncode = 0 if error.code is None else error.code
                    if suite_returncode != 0:
                        raise
                finally:
                    sys.argv = saved_argv
            except BaseException as error:
                fatal = {"type": type(error).__name__, "message": str(error)}
                traceback.print_exc(file=stderr)
            finally:
                audit.phase = "evidence"
                try:
                    inner_raw, inner_identity = stable(suite_output / "report.json")
                    inner_report = json.loads(inner_raw)
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-binary-v1-source-controls.v1",
                            "actual original suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(len(rows) == len(mapping) == 40 and mapping == expected,
                                "suite complete bytes and modes: " + key)
                    require(inner_report["source_inputs_unchanged"], "suite unchanged flag")
                    require(set(inner_report["observation_streams"]) == {stem for _, stem in LISTS},
                            "exact six original observation streams")
                    for name, stem in LISTS:
                        rows = getattr(module, name, None)
                        require(type(rows) is list, name + " is original list")
                        supplied = inner_report["observation_streams"][stem]
                        path = suite_output / (stem + ".jsonl")
                        require(supplied["path"] == str(path), "original stream path")
                        raw, actual = stable(path)
                        require(all(supplied[field] == actual[field]
                                    for field in ("bytes", "sha256", "git_blob")),
                                "original stream complete byte identity")
                        require(supplied["rows"] == len(rows) == raw.count(b"\n"),
                                "original list/report/full stream row count")
                        require(not raw or raw.endswith(b"\n"), "complete final JSONL line")
                        observations[name] = {"path": str(path), "rows": len(rows), **actual}
                    require(selection["planned_observation_counts"] == {
                        "corpus": 4640, "goldens": 1536, "properties": 9056, "mutants": 160,
                        "parser-refusals": 32, "python-observer-pin-refusals": 476},
                        "reviewed six fixed stream counts, distinct from actual results")
                    actual_counts = {stem: observations[name]["rows"] for name, stem in LISTS}
                    require(actual_counts == selection["planned_observation_counts"],
                            "all original corpus/literals/properties/mutants/parser/refusal rows")
                    export_names = tuple(selection["export_order"])
                    require(tuple(module.EXPORTS) == export_names and len(export_names) == 8,
                            "eight original ordered public exports")
                    expected_per_entry = {entry: 580 for entry in export_names}
                    require(selection["planned_corpus_per_export"] == expected_per_entry and
                            inner_report["corpus_per_entry"] == expected_per_entry and
                            inner_report["literal_vectors"] == 192 and
                            inner_report["semantic_mutants"] == 160 and
                            inner_report["parser_refusals"] == 32 and
                            inner_report["corpus_cases"] == 4640 and
                            inner_report["corpus_alignment_offset"] == 0 and
                            inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["all_left_bytes"] == list(range(256)) and
                            inner_report["right_byte_patterns"] == ["zero", "ones", "same", "complement"] and
                            inner_report["first_byte_offset_rule"] == "(left_value + pattern_index) % 8" and
                            inner_report["public_exports"] == list(export_names) and
                            inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["max_pair_bytes"] == 8192 and
                            inner_report["max_logical_bitmap_bytes"] == 4096 and inner_report["max_bits"] == 32768 and
                            inner_report["right_offset_profile"] == "full raw u64" and
                            inner_report["wrapper_abi"] == [6, 1, 1, 7],
                            "actual child bounded profiles,192 facts/eight offsets and full declared corpus")
                    # Inspect existing observation objects only; no oracle, parser, VM or validator is called again.
                    ordinary_rows = 0
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        for row in getattr(module, list_name):
                            require(type(row) is dict and set(row) == {
                                "case", "entry", "raw_nbits", "raw_right_offset", "offset", "captured_pair", "output_before",
                                "return_u64", "exception", "expected_return_u64", "required_bytes",
                                "input_root_before", "input_root_after", "output_root_before", "output_root_after",
                                "expected_output_root_after", "actual_interpreter"}, "complete original observation")
                            require(type(row["case"]) is str and type(row["entry"]) is str and
                                    row["entry"] in export_names and
                                    all(type(row[key]) is int and 0 <= row[key] < (1 << 64)
                                        for key in ("raw_nbits", "raw_right_offset", "return_u64", "expected_return_u64")) and
                                    type(row["offset"]) is int and 0 <= row["offset"] < 8,
                                    "original raw word and result carriers are exact integers")
                            index = export_names.index(row["entry"])
                            width, operation = (32 if index < 4 else 64), ("and", "or", "xor", "andnot")[index % 4]
                            masked = operation in ("and", "andnot")
                            decoded = {}
                            for field in ("captured_pair", "output_before", "input_root_before", "input_root_after",
                                          "output_root_before", "output_root_after", "expected_output_root_after"):
                                require(type(row[field]) is str, "original exact hexadecimal string")
                                decoded[field] = bytes.fromhex(row[field])
                                require(decoded[field].hex() == row[field], "complete canonical hexadecimal data")
                            prefix = 32 + row["offset"]
                            pair = decoded["captured_pair"]
                            require(decoded["output_root_before"] ==
                                    b"\xc7" * prefix + decoded["output_before"] + b"\x59" * 32 and
                                    decoded["input_root_before"] == b"\xa3" * prefix + pair + b"\x7d" * 32 and
                                    decoded["input_root_after"] == decoded["input_root_before"],
                                    "complete separate paired-input and destination allocations")
                            nbits, right = row["raw_nbits"] & ((1 << 32) - 1), row["raw_right_offset"]
                            admissible_capture = len(decoded["output_before"]) <= 4096 and len(pair) <= 8192
                            required = ((nbits + width - 1) // width) * (width // 8)
                            admitted = admissible_capture and (nbits == 0 or
                                (nbits <= 32768 and required <= len(decoded["output_before"]) and
                                 required <= len(pair) and right <= len(pair) and required <= len(pair) - right))
                            extent = required if admitted else None
                            wanted = decoded["output_before"]
                            return_value = (1 << 64) - 22
                            if admitted:
                                data = bytearray()
                                for at in range(required):
                                    left_byte, right_byte = pair[at], pair[right + at]
                                    if operation == "and":
                                        value = left_byte & right_byte
                                    elif operation == "or":
                                        value = left_byte | right_byte
                                    elif operation == "xor":
                                        value = left_byte ^ right_byte
                                    else:
                                        value = left_byte & (255 - right_byte)
                                    if masked:
                                        bits = min(8, max(0, nbits - 8 * at))
                                        value &= (1 << bits) - 1
                                    data.append(value)
                                return_value = int(any(data)) if masked else 0
                                wanted = bytes(data) + wanted[required:]
                            require(row["return_u64"] == row["expected_return_u64"] == return_value and
                                    (row["required_bytes"] is None if extent is None else
                                     type(row["required_bytes"]) is int and row["required_bytes"] == extent),
                                    "actual low32 admission,full-u64 right offset and optional full-word extent")
                            wanted_root = b"\xc7" * prefix + wanted + b"\x59" * 32
                            require(decoded["output_root_after"] == decoded["expected_output_root_after"] == wanted_root,
                                    "complete expected byte prefix,unmodified suffix and both guards")
                            actual = row["actual_interpreter"]
                            require(row["exception"] is None and type(actual) is dict and set(actual) == {
                                "return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"},
                                "complete original successful interpreter record")
                            require(type(actual["return"]) is int and actual["return"] == return_value and
                                    type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1 and
                                    type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
                                    type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192 and
                                    type(actual["block_visits"]) is dict and actual["block_visits"] and
                                    all(type(key) is str and key.startswith(row["entry"] + ":") and
                                        key.split(":", 1)[1] in module.PROGRAM[row["entry"]]["blocks"] and
                                        type(value) is int and value > 0
                                        for key, value in actual["block_visits"].items()) and
                                    sum(actual["block_visits"].values()) == actual["blocks"],
                                    "complete exact bounded interpreter counters")
                            require(type(actual["loads"]) is list and type(actual["stores"]) is list,
                                    "original exact load/store containers")
                            count = required if admitted else 0
                            active = (nbits + 7) // 8 if admitted and count and masked else count
                            require(len(actual["stores"]) == count and len(actual["loads"]) == 2 * active,
                                    "complete original left/right loads and complete-word output stores")
                            for event_index, event in enumerate(actual["loads"]):
                                at = event_index // 2
                                address = at if event_index % 2 == 0 else right + at
                                require(type(event) is tuple and len(event) == 3 and type(event[0]) is str and
                                        event[0] == row["entry"] and type(event[1]) is int and event[1] == address and
                                        type(event[2]) is int and event[2] == pair[address],
                                        "alternating original left/right byte loads with full-u64 address")
                            for at, event in enumerate(actual["stores"]):
                                require(type(event) is tuple and len(event) == 2 and
                                        type(event[0]) is int and event[0] == at and
                                        type(event[1]) is int and event[1] == wanted[at],
                                        "ascending complete original destination stores")
                            if admitted:
                                if count == 0:
                                    expected_instructions, expected_blocks = 15, 4
                                elif masked:
                                    full_bytes, partial = nbits // 8, int(nbits % 8 != 0)
                                    padding = count - full_bytes - partial
                                    expected_instructions = 59 + (12 if operation == "and" else 13) * full_bytes + (
                                        15 if operation == "and" else 16) * partial + 5 * padding
                                    expected_blocks = count + 13
                                else:
                                    expected_instructions = 43 + (11 if operation == "or" else 13) * count
                                    expected_blocks = count + 10
                                require(actual["instructions"] == expected_instructions and
                                        actual["blocks"] == expected_blocks,
                                        "unchanged exact zero/full-byte/partial/padding operation costs")
                            else:
                                require(decoded["output_root_before"] == decoded["output_root_after"],
                                        "bounded EINVAL preserves both complete allocations and performs no byte access")
                            ordinary_rows += 1
                    require(ordinary_rows == 15232, "all existing ordinary observations inspected without new calls")
                    mutant_errors = []
                    for row in module.MUTANT_OBSERVATIONS:
                        require(type(row) is dict and row["distinguished"] is True and
                                type(row["label"]) is str and row["entry"] in export_names,
                                "every original semantic witness distinguished")
                        actual = row["actual"]
                        require(type(actual) is dict and actual["entry"] == row["entry"],
                                "original complete semantic observation")
                        if row["label"] == row["entry"] + "/right-remaining":
                            require(actual["exception"] == {"type": "ValueError", "message": "checked byte load"} and
                                    actual["return_u64"] is None and actual["actual_interpreter"] is None and
                                    type(actual["expected_return_u64"]) is int and
                                    actual["expected_return_u64"] == (1 << 64) - 22 and
                                    actual["expected_output_root_after"] == actual["output_root_before"],
                                    "the exact eight right-extent mutants reach bounded byte-load refusal")
                            mutant_errors.append(row["label"])
                        else:
                            require(actual["exception"] is None and type(actual["actual_interpreter"]) is dict and
                                    type(actual["return_u64"]) is int and
                                    (actual["return_u64"], actual["output_root_after"]) !=
                                    (actual["expected_return_u64"], actual["expected_output_root_after"]),
                                    "all152 other scoped semantic witnesses return a distinguishable result or whole output")
                    require(sorted(mutant_errors) == sorted(entry + "/right-remaining" for entry in export_names),
                            "complete eight original bounded-refusal mutant labels")
                    refusal_counts = {}
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and row["refused"] is True and
                                type(row["kind"]) is str, "original deliberate refusal record")
                        family = row["kind"].split("/", 1)[0]
                        refusal_counts[family] = refusal_counts.get(family, 0) + 1
                        if "roots_before" in row:
                            require(type(row["roots_before"]) is list and type(row["roots_after"]) is list and
                                    row["roots_after"] == row["roots_before"] and
                                    all(type(value) is str and bytes.fromhex(value).hex() == value
                                        for value in row["roots_before"]),
                                    "Python admission refusal preserves every complete caller allocation")
                        if family == "instruction-fuel":
                            require(type(row["initial"]) is str and type(row["after"]) is str and
                                    bytes.fromhex(row["initial"]).hex() == row["initial"] and
                                    row["initial"] == row["after"], "one-instruction fuel refusal performs no stores")
                    require(refusal_counts == selection["planned_refusal_counts"] == {
                        "python-scalar": 128, "readonly-output": 8, "strided-output": 8, "strided-input": 8,
                        "aliased-input-output": 8, "input-type": 8, "arity": 8,
                        "observer": 256, "observer-empty": 32, "pin": 4, "instruction-fuel": 8},
                        "all476 exact original refusal records; raw per-field scalar labels retained")
                    require(all(type(row) is dict and row["refused"] is True
                                for row in module.PARSER_OBSERVATIONS), "all32 original parser refusal records")
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and set(counters) == {
                        "parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"} and
                        all(type(value) is int and value >= 0 for value in counters.values()),
                        "unchanged complete original typed-interpreter counters")
                    require(selection["planned_counter_subset"] ==
                            {"parses": 193, "calls": 15416, "returns": 15400, "internal_calls": 0} and
                            all(counters[key] == value for key, value in selection["planned_counter_subset"].items()) and
                            counters["calls"] - counters["returns"] ==
                            refusal_counts["instruction-fuel"] + len(mutant_errors) == 16,
                            "eight actual short-fuel plus eight bounded-byte-load mutant calls have no return")
                    report["actual_observation_counts"] = actual_counts
                    report["ordinary_existing_rows_inspected"] = ordinary_rows
                    report["literal_facts"] = 192
                    report["literal_source_offsets"] = list(range(8))
                    report["vm_counters"] = counters
                    report["vm_calls_minus_returns"] = counters["calls"] - counters["returns"]
                    report["actual_refusal_counts"] = refusal_counts
                    report["semantic_bounded_refusal_labels"] = mutant_errors
                    report["counter_scope"] = (
                        "Original six observation lists and original COUNTERS only. Eight explicit short-instruction-fuel "
                        "calls and eight named right-remaining mutant byte-load refusals have no return. "
                        "Python preflight and observer/pin refusals do not become VM calls. "
                        "No CALL_EVENTS list exists in this frozen source; no journal is synthesized.")
                    require(all(inner_report[field] == 0 for field in
                                ("compiler_invocations", "decoder_invocations", "gate_calls",
                                 "native_loads", "native_calls", "guest_executions")),
                            "original source-only execution census")
                    require(inner_report["tests_run"] == 20, "all original tests were attempted")
                    require(inner_report["status"] == "PASS" and inner_report["failures"] == 0 and
                            inner_report["errors"] == 0 and suite_returncode == 0, "original suite successful")
                except BaseException as error:
                    fatal = fatal or {"type": type(error).__name__, "message": str(error)}
                    traceback.print_exc(file=stderr)
                try:
                    for name, imported in sorted(sys.modules.items()):
                        location = getattr(imported, "__file__", None)
                        if not location:
                            continue
                        path = Path(location).resolve()
                        if inside(path, root):
                            relative = path.relative_to(root).as_posix()
                            require(relative in expected, "undeclared project module path")
                            loaded[name] = {"path": relative, **stable(path)[1]}
                    audit.phase = "after"
                    after = inventory(root)
                    require(after == expected == before, "source input changed during suite")
                    require(not audit.forbidden, "forbidden operations observed")
                    require(set(loaded) == set(selection["expected_project_modules"]),
                            "exact loaded project module closure")
                except BaseException as error:
                    fatal = fatal or {"type": type(error).__name__, "message": str(error)}
                    traceback.print_exc(file=stderr)
    audit.phase = "final"
    stdout_raw, stdout_identity = stable(stdout_path)
    stderr_raw, stderr_identity = stable(stderr_path)
    test_lines = [line for line in stderr_raw.decode("utf-8").splitlines() if line.startswith("test_")]
    observed_methods = [line.split(" ", 1)[0] for line in test_lines]
    if inner_report is not None and inner_report.get("status") == "PASS":
        if (sorted(observed_methods) != sorted(selection["test_methods"]) or len(test_lines) != 20 or
                not all(line.endswith(" ... ok") for line in test_lines)):
            fatal = fatal or {"type": "EvidenceError", "message": "complete 20 original verbose method results"}
    report.update({"source_inputs_before": before, "source_inputs_after": after,
                   "source_input_count": len(expected), "source_bytes_modes_unchanged": before == after == expected,
                   "source_reads_by_phase": {phase: sorted(paths) for phase, paths in audit.reads.items()},
                   "suite_read_paths": sorted(audit.reads.get("suite", set())),
                   "actual_read_paths": sorted(set().union(*audit.reads.values()) if audit.reads else set()),
                   "loaded_project_modules": loaded, "loaded_project_module_count": len(loaded),
                   "raw_observations": observations, "forbidden_attempts": audit.forbidden,
                   "standard_library_imports": sorted(audit.stdlib_imports),
                   "python_code_exec_events": audit.python_exec_events, "descriptor_open_events": audit.fd_reads,
                   "tests": 0 if inner_report is None else inner_report["tests_run"],
                   "failures": None if inner_report is None else inner_report["failures"],
                   "errors": None if inner_report is None else inner_report["errors"],
                   "observed_original_methods": observed_methods,
                   "suite_returncode": suite_returncode,
                   "original_suite_report": {"path": str(suite_output / "report.json"), "identity": inner_identity},
                   "fatal": fatal, "stdout": stdout_identity, "stderr": stderr_identity,
                   "execution": {"compiler": 0, "decoder": 0, "gate": 0,
                                 "subject_loads": 0, "subject_calls": 0, "guest": 0,
                                 "observer": "Python audit hook rejects subprocess/exec/spawn/fork/ctypes/socket events before project imports"}})
    if (inner_report is not None and inner_report["status"] == "PASS" and
            inner_report["tests_run"] == 20 and fatal is None and not audit.forbidden and
            before == after == expected):
        report["status"] = "PASS"
    report["finished_unix_ns"] = time.time_ns()
    report_identity = write_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "tests": report["tests"],
                      "failures": report["failures"], "errors": report["errors"],
                      "source_inputs": len(expected), "project_modules": len(loaded),
                      "corpus_observations": observations.get("CORPUS_OBSERVATIONS", {}).get("rows", 0),
                      "report": str(output / "report.json"), "report_sha256": report_identity["sha256"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
