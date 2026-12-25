#!/usr/bin/env python3
"""One isolated bounded bitmap/arr32 conversion source suite with exact bytes/modes and six original streams."""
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
MODULE = "test_linux_bitmap_arr32_v1"
SELECTION_SHA256 = "9725abbe821d176a0d9092ec72f67fc20fe0b9a3dd74be49f9e702de390b44d3"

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

def arr32_mathematics(capture, initial, raw_count, width, direction):
    """Independent per-bit conversion with separate complete array/bitmap extents."""
    count = raw_count & ((1 << 32) - 1)
    invalid = (1 << 64) - 22
    if len(initial) > 4096 or len(capture) > 4096:
        return invalid, None, None, initial
    if count == 0:
        return 0, 0, 0, initial
    if count > 32768:
        return invalid, None, None, initial
    array_bytes = ((count + 31) // 32) * 4
    bitmap_bytes = ((count + width - 1) // width) * (width // 8)
    source_bytes, output_bytes = ((array_bytes, bitmap_bytes) if direction == "from"
                                  else (bitmap_bytes, array_bytes))
    if output_bytes > len(initial) or source_bytes > len(capture):
        return invalid, None, None, initial
    result = bytearray(initial)
    result[:output_bytes] = b"\0" * output_bytes
    for bit_index in range(count):
        bit = (capture[bit_index // 8] >> (bit_index % 8)) & 1
        result[bit_index // 8] |= bit << (bit_index % 8)
    return 0, source_bytes, output_bytes, bytes(result)


def arr32_path(capture, initial, raw_count, width, direction):
    """Closed-form original admission and byte-loop path; never executes HIA."""
    visits = {"start": 1}
    if len(initial) > 4096:
        visits["invalid"] = 1
        return 6, visits, [], []
    visits["capture_source"] = 1
    if len(capture) > 4096:
        visits["invalid"] = 1
        return 10, visits, [], []
    visits["normalize"] = 1
    count = raw_count & ((1 << 32) - 1)
    if count == 0:
        visits["success"] = 1
        return 15, visits, [], []
    visits["bound"] = 1
    if count > 32768:
        visits["invalid"] = 1
        return 18, visits, [], []
    visits["extent"] = 1
    array_bytes = ((count + 31) // 32) * 4
    bitmap_bytes = ((count + width - 1) // width) * (width // 8)
    source_bytes, output_bytes = ((array_bytes, bitmap_bytes) if direction == "from"
                                  else (bitmap_bytes, array_bytes))
    if output_bytes > len(initial):
        visits["invalid"] = 1
        return 29 if width == 32 else 34, visits, [], []
    visits["source_extent"] = 1
    if source_bytes > len(capture):
        visits["invalid"] = 1
        return 33 if width == 32 else 38, visits, [], []
    visits["initialize"] = 1
    used = (count + 7) // 8
    if used > 1:
        visits["copy"] = used - 1
    visits["tail"] = 1
    if output_bytes > used:
        visits["zero_pad"] = output_bytes - used
    visits["success"] = 1
    return ((51 if width == 32 else 56) + used + 4 * output_bytes,
            visits, list(range(used)), list(range(output_bytes)))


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
    require(len(expected) == len(selection["files"]) == 55, "exact55 declarations")
    require(inputs["schema"] == "heptakernel.linux-bitmap-arr32-v1-source-inputs.v1" and
            inputs["files"] == expected and inputs["root"] == selection["root"],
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
    report = {"schema": "heptakernel.linux-bitmap-arr32-v1-source-audit.v1",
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
                sys.argv = [str(root / "tests/test_linux_bitmap_arr32_v1.py"), "--output", str(suite_output)]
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
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-arr32-v1-source-controls.v1",
                            "actual original suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(len(rows) == len(mapping) == 55 and mapping == expected,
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
                        "corpus": 2784, "goldens": 1024, "properties": 9068, "mutants": 96,
                        "parser-refusals": 48, "python-observer-pin-refusals": 244},
                        "reviewed six fixed stream counts, distinct from actual results")
                    actual_counts = {stem: observations[name]["rows"] for name, stem in LISTS}
                    require(actual_counts == selection["planned_observation_counts"],
                            "all original corpus/literals/properties/mutants/parser/refusal rows")
                    export_names = tuple(selection["export_order"])
                    require(tuple(module.EXPORTS) == export_names ==
                            ("native_linux_bitmap_from_arr32_32_v1", "native_linux_bitmap_to_arr32_32_v1",
                              "native_linux_bitmap_from_arr32_64_v1", "native_linux_bitmap_to_arr32_64_v1"),
                            "four original ordered array/bitmap conversion exports")
                    widths = dict(zip(export_names, (32, 32, 64, 64)))
                    directions = dict(zip(export_names, ("from", "to", "from", "to")))
                    expected_per_entry = {entry: 696 for entry in export_names}
                    require(selection["planned_corpus_per_export"] == expected_per_entry and
                            inner_report["corpus_per_entry"] == expected_per_entry and
                            inner_report["literal_vectors"] == 128 and
                            inner_report["semantic_mutants"] == 96 and inner_report["parser_refusals"] == 48 and
                            inner_report["corpus_cases"] == 2784 and inner_report["corpus_alignment_offset"] == 0 and
                            inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["all_first_bytes_exhausted_at_offsets"] == list(range(8)) and
                            inner_report["public_exports"] == list(export_names) and
                            inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["max_captured_bytes"] == 4096 and inner_report["max_bits"] == 32768 and
                            inner_report["array_element_bits"] == 32 and
                            inner_report["direction_specific_extents"] is True,
                            "actual two directions/two word widths,128 facts and all eight offsets")
                    # Inspect existing objects only. Never call a project validator, oracle, parser or VM again.
                    row_fields = {"case", "entry", "raw_nbits", "offset", "captured", "output_before",
                                  "return_u64", "exception", "expected_return_u64", "required_bytes", "input_required_bytes",
                                  "input_root_before", "input_root_after", "output_root_before",
                                  "output_root_after", "expected_output_root_after", "actual_interpreter"}
                    interpreter_fields = {"return", "instructions", "blocks", "loads", "stores",
                                          "block_visits", "active_frames_max"}
                    hex_fields = ("captured", "output_before", "input_root_before", "input_root_after",
                                  "output_root_before", "output_root_after", "expected_output_root_after")
                    ordinary_rows, verified_loads, verified_stores = 0, 0, 0
                    all_ordinary = []
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        rows = getattr(module, list_name)
                        for row in rows:
                            require(type(row) is dict and set(row) == row_fields and
                                    type(row["case"]) is str and type(row["entry"]) is str and
                                    row["entry"] in widths and
                                    all(type(row[key]) is int and 0 <= row[key] < (1 << 64)
                                        for key in ("raw_nbits", "return_u64", "expected_return_u64")) and
                                    type(row["offset"]) is int and 0 <= row["offset"] < 8,
                                    "complete ordinary row with exact raw integer carriers")
                            decoded = {}
                            for field in hex_fields:
                                require(type(row[field]) is str, "exact complete hexadecimal string")
                                decoded[field] = bytes.fromhex(row[field])
                                require(decoded[field].hex() == row[field], "canonical complete hex")
                            capture, initial = decoded["captured"], decoded["output_before"]
                            result, source_required, required, output_bytes = arr32_mathematics(
                                capture, initial, row["raw_nbits"],
                                widths[row["entry"]], directions[row["entry"]])
                            require(row["return_u64"] == row["expected_return_u64"] == result and
                                    (row["required_bytes"] is None if required is None else
                                     type(row["required_bytes"]) is int and row["required_bytes"] == required) and
                                    (row["input_required_bytes"] is None if source_required is None else
                                     type(row["input_required_bytes"]) is int and row["input_required_bytes"] == source_required),
                                    "independent complete original result and both direction-specific optional extents")
                            prefix = 32 + row["offset"]
                            expected_input = b"\xa3" * prefix + capture + b"\x7d" * 32
                            expected_before = b"\xc7" * prefix + initial + b"\x59" * 32
                            expected_after = b"\xc7" * prefix + output_bytes + b"\x59" * 32
                            require(decoded["input_root_before"] == decoded["input_root_after"] == expected_input and
                                    decoded["output_root_before"] == expected_before and
                                    decoded["output_root_after"] == decoded["expected_output_root_after"] == expected_after,
                                    "complete independent input/output roots, both guards and untouched suffix")
                            if result:
                                require(expected_before == expected_after,
                                        "all rejection paths preserve every destination byte")
                            actual = row["actual_interpreter"]
                            require(row["exception"] is None and type(actual) is dict and set(actual) == interpreter_fields and
                                    type(actual["return"]) is int and actual["return"] == result and
                                    type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1 and
                                    type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
                                    type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192,
                                    "one real call-free interpreted return with bounded exact counters")
                            instructions, visits, load_indices, store_indices = arr32_path(
                                capture, initial, row["raw_nbits"],
                                widths[row["entry"]], directions[row["entry"]])
                            prefixed_visits = {row["entry"] + ":" + key: value for key, value in visits.items()}
                            require(type(actual["block_visits"]) is dict and
                                    all(type(key) is str and type(value) is int and value > 0
                                        for key, value in actual["block_visits"].items()) and
                                    actual["block_visits"] == prefixed_visits and
                                    actual["instructions"] == instructions and actual["blocks"] == sum(visits.values()),
                                    "every exact admitted/refused path, block visit and original instruction count")
                            loads, stores = actual["loads"], actual["stores"]
                            require(type(loads) is list and type(stores) is list and
                                    len(loads) == len(load_indices) and len(stores) == len(store_indices) == (required or 0),
                                    "both memory-event containers and exact retained-source/full-destination extents")
                            for index, event in zip(load_indices, loads):
                                require(type(event) in (tuple, list) and len(event) == 3 and
                                        type(event[0]) is str and event[0] == row["entry"] and
                                        type(event[1]) is int and event[1] == index and
                                        type(event[2]) is int and event[2] == capture[index],
                                        "each original readonly byte load in the exact directional order")
                            for index, event in zip(store_indices, stores):
                                require(type(event) in (tuple, list) and len(event) == 2 and
                                        type(event[0]) is int and event[0] == index and
                                        type(event[1]) is int and event[1] == output_bytes[index],
                                        "each complete destination byte store in the exact prefix/copy/tail order")
                            ordinary_rows += 1
                            verified_loads += len(loads)
                            verified_stores += len(stores)
                            all_ordinary.append(row)
                    require(ordinary_rows == 2784 + 1024 + 9068 == 12876 and
                            {entry: sum(row["entry"] == entry for row in module.CORPUS_OBSERVATIONS)
                             for entry in export_names} == expected_per_entry and
                            len({row["case"] for row in module.CORPUS_OBSERVATIONS}) == 2784 and
                            all(row["offset"] == 0 for row in module.CORPUS_OBSERVATIONS),
                            "all original full corpus rows and all existing ordinary observations inspected")
                    golden_labels = {}
                    for row in module.GOLDEN_OBSERVATIONS:
                        golden_labels.setdefault((row["case"], row["entry"]), []).append(row["offset"])
                    require(len(golden_labels) == 128 and
                            all(sorted(offsets) == list(range(8)) for offsets in golden_labels.values()),
                            "each original literal appears at all eight allocation offsets exactly once")
                    planned_mutants = {row["label"]: row for row in selection["mutation_plan"]}
                    require(len(planned_mutants) == 96, "all original numeric mutant descriptors")
                    mutant_labels = []
                    for row in module.MUTANT_OBSERVATIONS:
                        require(type(row) is dict and set(row) == {
                            "label", "entry", "mutated_source", "actual", "distinguished"} and
                            type(row["label"]) is str and row["label"] in planned_mutants and
                            row["distinguished"] is True, "complete original numeric mutant record")
                        planned, actual = planned_mutants[row["label"]], row["actual"]
                        require(row["entry"] == planned["entry"] and
                                row["mutated_source"] == {field: planned["mutated_source"][field]
                                    for field in ("bytes", "sha256", "git_blob")} and
                                type(actual) is dict and set(actual) == row_fields and
                                actual["case"] == row["label"] and actual["entry"] == row["entry"] and
                                type(actual["raw_nbits"]) is int and
                                actual["raw_nbits"] == int(planned["raw_nbits_decimal"]) and
                                type(actual["offset"]) is int and actual["offset"] == 0 and
                                actual["captured"] == planned["captured_hex"] and
                                actual["output_before"] == planned["initial_hex"],
                                "complete original mutation identity and full raw witness fields")
                        decoded = {}
                        for field in hex_fields:
                            require(type(actual[field]) is str, "mutant full canonical hexadecimal fields")
                            decoded[field] = bytes.fromhex(actual[field])
                            require(decoded[field].hex() == actual[field], "mutant original canonical bytes")
                        capture, initial = decoded["captured"], decoded["output_before"]
                        result, source_required, required, output_bytes = arr32_mathematics(
                            capture, initial, actual["raw_nbits"],
                            widths[row["entry"]], directions[row["entry"]])
                        wanted_root = b"\xc7" * 32 + output_bytes + b"\x59" * 32
                        require(type(actual["expected_return_u64"]) is int and
                                actual["expected_return_u64"] == result == int(planned["correct_result_decimal"]) and
                                (actual["required_bytes"] is None if required is None else
                                 type(actual["required_bytes"]) is int and actual["required_bytes"] == required) and
                                (actual["input_required_bytes"] is None if source_required is None else
                                 type(actual["input_required_bytes"]) is int and actual["input_required_bytes"] == source_required) and
                                decoded["expected_output_root_after"] == wanted_root and
                                hashlib.sha256(output_bytes).hexdigest() == planned["correct_output_sha256"] and
                                decoded["input_root_before"] == decoded["input_root_after"] ==
                                    b"\xa3" * 32 + capture + b"\x7d" * 32 and
                                decoded["output_root_before"] == b"\xc7" * 32 + initial + b"\x59" * 32,
                                "each mutant retains the independent original mathematical expectation and roots")
                        changed = decoded["output_root_after"]
                        require(len(changed) == len(initial) + 64 and
                                changed[:32] == b"\xc7" * 32 and changed[-32:] == b"\x59" * 32 and
                                hashlib.sha256(changed[32:-32]).hexdigest() == planned["predicted_mutant_output_sha256"] and
                                type(actual["return_u64"]) is int and
                                actual["return_u64"] == int(planned["predicted_mutant_result_decimal"]) and
                                (actual["return_u64"], actual["output_root_after"]) !=
                                (result, actual["expected_output_root_after"]),
                                "each actual mutant returns its distinct predicted full buffer or status")
                        observed = actual["actual_interpreter"]
                        require(actual["exception"] is None and type(observed) is dict and
                                set(observed) == interpreter_fields and
                                type(observed["return"]) is int and observed["return"] == actual["return_u64"] and
                                type(observed["active_frames_max"]) is int and observed["active_frames_max"] == 1 and
                                type(observed["instructions"]) is int and 0 < observed["instructions"] <= 65536 and
                                type(observed["blocks"]) is int and 0 < observed["blocks"] <= 8192 and
                                type(observed["block_visits"]) is dict and observed["block_visits"] and
                                all(type(key) is str and key.startswith(row["entry"] + ":") and
                                    type(value) is int and value > 0
                                    for key, value in observed["block_visits"].items()) and
                                sum(observed["block_visits"].values()) == observed["blocks"] and
                                type(observed["loads"]) is list and type(observed["stores"]) is list,
                                "all96 semantic mutants returned normally with exact original event types")
                        reconstructed = bytearray(initial)
                        for event in observed["loads"]:
                            require(type(event) in (tuple, list) and len(event) == 3 and
                                    type(event[0]) is str and event[0] == row["entry"] and
                                    type(event[1]) is int and 0 <= event[1] < len(capture) and
                                    type(event[2]) is int and event[2] == capture[event[1]],
                                    "mutant original readonly load address/value")
                        for event in observed["stores"]:
                            require(type(event) in (tuple, list) and len(event) == 2 and
                                    type(event[0]) is int and 0 <= event[0] < len(initial) and
                                    type(event[1]) is int and 0 <= event[1] <= 255,
                                    "mutant original bounded destination byte event")
                            reconstructed[event[0]] = event[1]
                        require(bytes(reconstructed) == changed[32:-32],
                                "all mutant stores reconstruct the complete actual changed destination")
                        mutant_labels.append(row["label"])
                    require(sorted(mutant_labels) == sorted(planned_mutants),
                            "all96 original numeric mutation labels exactly once")
                    parser_plans = {row["label"]: row for row in selection["parser_plan"]}
                    parser_labels = []
                    for row in module.PARSER_OBSERVATIONS:
                        require(type(row) is dict and set(row) == {"label", "source", "source_text", "refused"} and
                                row["refused"] is True and type(row["label"]) is str and
                                row["label"] in parser_plans and type(row["source_text"]) is str and
                                row["source"] == {field: parser_plans[row["label"]]["mutated_source"][field]
                                    for field in ("bytes", "sha256", "git_blob")} and
                                identity(row["source_text"].encode("ascii"), 0o644) ==
                                    parser_plans[row["label"]]["mutated_source"],
                                "all48 original parser failures retain the complete exact mutated source text")
                        parser_labels.append(row["label"])
                    require(len(parser_plans) == 48 and sorted(parser_labels) == sorted(parser_plans),
                            "all original parser labels exactly once")
                    refusal_counts, interrupted_entries, observer_labels, empty_containers = {}, {}, {}, {}
                    controlled_plans = {(item["kind"], item["entry"]): item
                                        for item in selection["controlled_mutation_plan"]}
                    require(len(controlled_plans) == 8 and set(controlled_plans) ==
                            {(kind, entry) for kind in ("block-fuel", "checked-shift") for entry in export_names},
                            "eight complete fixed deliberate nonreturn source identities")
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and row["refused"] is True and
                                type(row["kind"]) is str, "original deliberate refusal record")
                        family = row["kind"]
                        refusal_counts[family] = refusal_counts.get(family, 0) + 1
                        if family != "pin":
                            require(type(row["entry"]) is str and row["entry"] in widths,
                                    "original refusal belongs to a fixed arr32 export")
                        if family in ("instruction-fuel", "block-fuel", "checked-shift"):
                            fields = {"kind", "entry", "initial", "after", "refused"}
                            if family != "instruction-fuel":
                                fields.add("source")
                                planned = controlled_plans[(family, row["entry"])]
                                require(row["source"] == {key: planned["mutated_source"][key]
                                        for key in ("bytes", "sha256", "git_blob")},
                                        "original interrupted mutated source full identity")
                            if family == "block-fuel":
                                fields.add("experimental_nonreturn_may_store_first_byte")
                                require(row["experimental_nonreturn_may_store_first_byte"] is True and
                                        row["after"] == "3c" + "a5" * 7,
                                        "zero-increment experimental loop may repeatedly store only byte0")
                            else:
                                require(row["after"] == "a5" * 8,
                                        "short instruction/checked-shift interruption precedes every store")
                            require(set(row) == fields and row["initial"] == "a5" * 8,
                                    "complete original nonreturn record with explicit first-byte exception")
                            interrupted_entries.setdefault(family, []).append(row["entry"])
                        elif family == "observer":
                            require(type(row["label"]) is str and type(row["actual"]) is dict,
                                    "original strict observer negative record")
                            observer_labels.setdefault(row["entry"], []).append(row["label"])
                        elif family == "observer-empty":
                            require(type(row["label"]) is str and row["label"] in tuple(str(i) for i in range(8)) and
                                    type(row["actual"]) is dict,
                                    "original eight empty-result observer negatives per export")
                            index = int(row["label"])
                            if index < 4:
                                field = "required_bytes" if index < 2 else "input_required_bytes"
                                value = row["actual"][field]
                                expected_type = bool if index % 2 == 0 else float
                                require(type(value) is expected_type and value == 0,
                                        "empty zero extent requires exact int, not bool or float")
                                signature = (field, type(value).__name__)
                            else:
                                field = "stores" if index < 6 else "loads"
                                value = row["actual"]["actual_interpreter"][field]
                                expected_type = dict if index % 2 == 0 else str
                                require(type(value) is expected_type and not value,
                                        "empty event container requires exact list")
                                signature = (field, type(value).__name__)
                            empty_containers.setdefault(row["entry"], []).append(signature)
                    require(refusal_counts == selection["planned_refusal_counts"] == {
                        "python-scalar": 32, "readonly-output": 4, "strided-source": 4,
                        "strided-output": 4, "typed-source": 4, "typed-output": 4,
                        "aliased-roots": 4, "trace-type": 16, "instruction-fuel": 4,
                        "block-fuel": 4, "checked-shift": 4, "observer": 124,
                        "observer-empty": 32, "pin": 4} and
                        set(interrupted_entries) == {"instruction-fuel", "block-fuel", "checked-shift"} and
                        all(sorted(entries) == sorted(export_names) for entries in interrupted_entries.values()) and
                        all(sorted(observer_labels.get(entry, [])) == sorted(str(i) for i in range(31))
                            for entry in export_names) and
                        all(sorted(empty_containers.get(entry, [])) == sorted([
                            ("required_bytes", "bool"), ("required_bytes", "float"),
                            ("input_required_bytes", "bool"), ("input_required_bytes", "float"),
                            ("loads", "dict"), ("loads", "str"), ("stores", "dict"), ("stores", "str")])
                            for entry in export_names),
                        "all244 original Python/alias/observer/pin/fuel/shift refusal records")
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and set(counters) == {
                        "parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"} and
                        all(type(value) is int and value >= 0 for value in counters.values()),
                        "unchanged complete original typed-interpreter counters")
                    require(selection["planned_counter_subset"] ==
                            {"parses": 153, "calls": 12992, "returns": 12980, "internal_calls": 0} and
                            all(counters[key] == value for key, value in selection["planned_counter_subset"].items()) and
                            counters["calls"] - counters["returns"] ==
                            sum(len(entries) for entries in interrupted_entries.values()) == 12 and
                            counters["loads"] >= verified_loads and counters["stores"] >= verified_stores,
                            "four short-instruction, four block-fuel and four checked-shift calls have no return")
                    report["actual_observation_counts"] = actual_counts
                    report["ordinary_existing_rows_inspected"] = ordinary_rows
                    report["ordinary_load_events_inspected"] = verified_loads
                    report["ordinary_store_events_inspected"] = verified_stores
                    report["literal_facts"] = 128
                    report["literal_source_offsets"] = list(range(8))
                    report["vm_counters"] = counters
                    report["vm_calls_minus_returns"] = counters["calls"] - counters["returns"]
                    report["actual_refusal_counts"] = refusal_counts
                    report["controlled_nonreturn_entries"] = interrupted_entries
                    report["numeric_mutant_labels"] = mutant_labels
                    report["counter_scope"] = (
                        "Original six observation lists and original COUNTERS only. Four short-instruction-fuel, "
                        "four block-fuel and four checked-shift calls have no return. Eight strict-observer baseline "
                        "calls return but are not inserted into the six lists. Python preflight and observer/pin "
                        "refusals do not become VM calls. No journal is synthesized and no project validator, "
                        "parser, oracle or VM is called again.")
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
