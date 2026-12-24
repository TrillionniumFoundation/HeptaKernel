#!/usr/bin/env python3
"""One isolated readonly bitmap predicates source suite with exact bytes/modes and six original streams."""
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
MODULE = "test_linux_bitmap_predicates_v1"
SELECTION_SHA256 = "eb3362fa0fad7d712f823813e11070679bb6cb350ab5ce0d6f87247dc99d2af2"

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

def readonly_mathematics(capture, raw_count, right, width, operation):
    """Independent whole-integer logical-bit result; no project model or VM call."""
    paired = operation in ("equal", "intersects", "subset")
    count = raw_count & ((1 << 32) - 1)
    invalid = (1 << 64) - 22
    if len(capture) > (8192 if paired else 4096):
        return invalid, None
    if count == 0:
        return int(operation in ("empty", "full", "equal", "subset")), 0
    required = ((count + width - 1) // width) * (width // 8)
    if count > 32768 or required > len(capture) or (
            paired and (right > len(capture) or required > len(capture) - right)):
        return invalid, None
    mask = (1 << count) - 1
    left = int.from_bytes(capture[:required], "little") & mask
    other = int.from_bytes(capture[right:right + required], "little") & mask if paired else 0
    if operation == "empty":
        result = int(left == 0)
    elif operation == "full":
        result = int(left == mask)
    elif operation == "equal":
        result = int(left == other)
    elif operation == "intersects":
        result = int((left & other) != 0)
    elif operation == "subset":
        result = int((left & (mask ^ other)) == 0)
    else:
        require(operation == "weight", "one fixed readonly mathematical operation")
        result = left.bit_count()
    return result, required


def readonly_path(capture, raw_count, right, width, operation, result):
    """Original frozen block costs and byte-load positions, derived without execution."""
    paired, count = operation in ("equal", "intersects", "subset"), raw_count & ((1 << 32) - 1)
    visits = {"start": 1}
    if len(capture) > (8192 if paired else 4096):
        visits["invalid"] = 1
        return 6, visits, []
    visits["normalize"] = 1
    if count == 0:
        visits["return_one" if operation in ("empty", "full", "equal", "subset") else "return_zero"] = 1
        return 11, visits, []
    if paired:
        visits["bound"] = 1
        if count > 32768:
            visits["invalid"] = 1
            return 14, visits, []
    visits["extent"] = 1
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(capture):
        visits["invalid"] = 1
        return (23 if paired else 20), visits, []
    if paired:
        visits["right_offset"] = 1
        if right > len(capture):
            visits["invalid"] = 1
            return 25, visits, []
        visits["right_extent"] = 1
        if required > len(capture) - right:
            visits["invalid"] = 1
            return 28, visits, []
    visits["initialize"] = 1
    if operation == "weight":
        chunks = (count + 31) // 32
        visits["constants"] = 1
        for label in ("work_low", "work_high", "popcount", "accumulate"):
            visits[label] = chunks
        visits["mask_last"] = visits["finish"] = 1
        return 51 + 40 * chunks, visits, list(range(4 * chunks))
    full, remainder = divmod(count, 8)
    if full:
        visits["work"] = full
    visits["tail"] = 1
    if remainder:
        visits["partial"] = 1
    visits["finish"] = visits["return_one" if result else "return_zero"] = 1
    base, whole, partial = {
        "empty": (36, 6, 8), "full": (37, 7, 9), "equal": (45, 10, 13),
        "intersects": (45, 10, 12), "subset": (45, 11, 13)}[operation]
    indices = [address for index in range(full + int(remainder != 0))
               for address in ((index, right + index) if paired else (index,))]
    return base + whole * full + partial * int(remainder != 0), visits, indices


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
    require(len(expected) == len(selection["files"]) == 57, "exact57 declarations")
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
    report = {"schema": "heptakernel.linux-bitmap-predicates-v1-source-audit.v1",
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
                sys.argv = [str(root / "tests/test_linux_bitmap_predicates_v1.py"), "--output", str(suite_output)]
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
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-predicates-v1-source-controls.v1",
                            "actual original suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(len(rows) == len(mapping) == 57 and mapping == expected,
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
                        "corpus": 11316, "goldens": 1536, "properties": 24492, "mutants": 90,
                        "parser-refusals": 36, "python-observer-pin-refusals": 784},
                        "reviewed six fixed stream counts, distinct from actual results")
                    actual_counts = {stem: observations[name]["rows"] for name, stem in LISTS}
                    require(actual_counts == selection["planned_observation_counts"],
                            "all original corpus/literals/properties/mutants/parser/refusal rows")
                    export_names = tuple(selection["export_order"])
                    operations = ("empty", "full", "equal", "intersects", "subset", "weight")
                    export_info = {entry: (32 if index < 6 else 64, operations[index % 6])
                                   for index, entry in enumerate(export_names)}
                    require(tuple(module.EXPORTS) == export_names and len(export_names) == 12,
                            "twelve original ordered readonly exports")
                    expected_per_entry = {
                        entry: 1021 if operation in ("equal", "intersects", "subset") else 865
                        for entry, (_, operation) in export_info.items()}
                    require(selection["planned_corpus_per_export"] == expected_per_entry and
                            inner_report["corpus_per_entry"] == expected_per_entry and
                            inner_report["literal_vectors"] == 192 and
                            inner_report["semantic_mutants"] == 90 and
                            inner_report["parser_refusals"] == 36 and
                            inner_report["corpus_cases"] == 11316 and
                            inner_report["corpus_alignment_offset"] == 0 and
                            inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["first_byte_patterns"] == 256 and
                            inner_report["partial_bit_counts"] == list(range(1, 8)) and
                            inner_report["partial_bit_alignment_rule"] ==
                                "allocation offset equals count minus one; not an additional cross product" and
                            inner_report["public_exports"] == list(export_names) and
                            inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["max_unary_capture_bytes"] == 4096 and
                            inner_report["max_paired_capture_bytes"] == 8192 and
                            inner_report["max_logical_bitmap_bits"] == 32768 and inner_report["mutable_roots"] == 0 and
                            inner_report["admitted_expected_exceptions"] == {
                                "instruction_fuel": 12, "block_fuel": 12, "checked_shift_mutants": 12} and
                            inner_report["static_maximum"] == {
                                "empty": {"instructions": 24614, "blocks": 4103},
                                "full": {"instructions": 28711, "blocks": 4103},
                                "equal": {"instructions": 41008, "blocks": 4106},
                                "intersects": {"instructions": 41007, "blocks": 4106},
                                "subset": {"instructions": 45103, "blocks": 4106},
                                "weight": {"instructions": 41011, "blocks": 4103}},
                            "actual readonly profiles,192 facts/eight offsets and complete original census")
                    # Inspect existing observation objects only; no project oracle, parser, VM or validator is called again.
                    ordinary_rows = traced_rows = 0
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        for row in getattr(module, list_name):
                            require(type(row) is dict and set(row) == {
                                "case", "entry", "raw_count", "raw_right", "offset", "capture_before", "capture_after",
                                "return_u64", "exception", "expected_return_u64", "capture_root_before",
                                "capture_root_after", "actual_interpreter"}, "complete original readonly observation")
                            require(type(row["case"]) is str and type(row["entry"]) is str and
                                    row["entry"] in export_names and
                                    all(type(row[key]) is int and 0 <= row[key] < (1 << 64)
                                        for key in ("raw_count", "return_u64", "expected_return_u64")) and
                                    type(row["offset"]) is int and 0 <= row["offset"] < 8,
                                    "original raw word and result carriers are exact integers")
                            width, operation = export_info[row["entry"]]
                            paired = operation in ("equal", "intersects", "subset")
                            require((type(row["raw_right"]) is int and 0 <= row["raw_right"] < (1 << 64))
                                    if paired else row["raw_right"] is None,
                                    "full raw right carrier or exact absent unary parameter")
                            decoded = {}
                            for field in ("capture_before", "capture_after", "capture_root_before", "capture_root_after"):
                                require(type(row[field]) is str, "original exact hexadecimal string")
                                decoded[field] = bytes.fromhex(row[field])
                                require(decoded[field].hex() == row[field], "complete canonical hexadecimal data")
                            prefix, captured = 32 + row["offset"], decoded["capture_before"]
                            require(decoded["capture_root_before"] == b"\xc7" * prefix + captured + b"\x59" * 32 and
                                    decoded["capture_root_after"] == decoded["capture_root_before"] and
                                    decoded["capture_after"] == captured,
                                    "complete unchanged capture allocation, meaningful bits, suffix and both guards")
                            wanted, extent = readonly_mathematics(
                                captured, row["raw_count"], row["raw_right"], width, operation)
                            require(row["return_u64"] == row["expected_return_u64"] == wanted,
                                    "independent masked whole-integer truth and population count")
                            actual = row["actual_interpreter"]
                            fields = {"return", "instructions", "blocks", "loads", "stores",
                                      "block_visits", "active_frames_max"}
                            require(row["exception"] is None and type(actual) is dict and
                                    (set(actual) == fields or set(actual) == fields | {"block_states"}),
                                    "complete original returned interpreter record")
                            require(type(actual["return"]) is int and actual["return"] == wanted and
                                    type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1 and
                                    type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
                                    type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192,
                                    "complete exact bounded interpreter counters")
                            instructions, visits, indices = readonly_path(
                                captured, row["raw_count"], row["raw_right"], width, operation, wanted)
                            full_visits = {row["entry"] + ":" + key: value for key, value in visits.items()}
                            require(type(actual["block_visits"]) is dict and
                                    all(type(key) is str and type(value) is int and value > 0
                                        for key, value in actual["block_visits"].items()) and
                                    actual["block_visits"] == full_visits and
                                    actual["instructions"] == instructions and actual["blocks"] == sum(visits.values()),
                                    "exact original path cost and full visited block census")
                            require(type(actual["loads"]) is list and type(actual["stores"]) is list and
                                    actual["stores"] == [] and len(actual["loads"]) == len(indices),
                                    "complete readonly byte-load schedule and exact empty stores")
                            for event, address in zip(actual["loads"], indices):
                                require(type(event) is tuple and len(event) == 3 and type(event[0]) is str and
                                        type(event[1]) is int and type(event[2]) is int and
                                        event == (row["entry"], address, captured[address]),
                                        "complete original byte-load order, full address and value")
                            if "block_states" in actual:
                                states = actual["block_states"]
                                require(type(states) is list and len(states) == actual["blocks"],
                                        "complete optional original block-state trace")
                                census = {}
                                for state in states:
                                    require(type(state) is dict and set(state) == {"block", "scalars"} and
                                            type(state["block"]) is str and state["block"] in full_visits and
                                            type(state["scalars"]) is dict, "exact trace container and block identity")
                                    block_name = state["block"].split(":", 1)[1]
                                    block = module.PROGRAM[row["entry"]]["blocks"][block_name]
                                    types = {name: typ for name, typ in block["parameters"] if typ != "readbuf"}
                                    limits = {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1, "u8": 255, "bool": 1}
                                    require(set(state["scalars"]) == set(types) and
                                            all(type(value) is int and 0 <= value <= limits[types[name]]
                                                for name, value in state["scalars"].items()),
                                            "every original scalar block parameter with exact type")
                                    census[state["block"]] = census.get(state["block"], 0) + 1
                                require(census == full_visits and states[0]["block"] == row["entry"] + ":start" and
                                        states[0]["scalars"]["raw_nbits"] == row["raw_count"] and
                                        (not paired or states[0]["scalars"]["raw_right_offset"] == row["raw_right"]),
                                        "complete trace census and unmodified incoming full-width carriers")
                                traced_rows += 1
                            if extent is None or extent == 0:
                                require(actual["loads"] == [], "failed admission and zero count perform no loads")
                            ordinary_rows += 1
                    require(ordinary_rows == 37344 and traced_rows == 84,
                            "all existing ordinary and explicit trace observations inspected without new calls")
                    planned_mutants = {row["label"]: row for row in selection["mutation_plan"]}
                    numeric_labels, shift_entries = [], []
                    for row in module.MUTANT_OBSERVATIONS:
                        require(type(row) is dict and row["kind"] in ("numeric", "checked-shift") and
                                row["entry"] in export_names, "every original numeric or checked-shift witness")
                        entry, kind = row["entry"], row["kind"]
                        label = row["label"] if kind == "numeric" else entry + "/checked-shift"
                        planned = planned_mutants[label]
                        require(planned["kind"] == kind and planned["entry"] == entry and
                                row["old"] == planned["old"] and row["new"] == planned["new"] and
                                row["source_identity"] == {field: planned["mutated_source"][field]
                                    for field in ("bytes", "sha256", "git_blob")},
                                "complete original scoped replacement and whole mutated-source identity")
                        actual = row["observation"]
                        require(type(actual) is dict and actual["entry"] == entry and
                                type(actual["capture_root_before"]) is str and
                                actual["capture_root_after"] == actual["capture_root_before"] and
                                actual["capture_after"] == actual["capture_before"],
                                "every semantic mutant preserves the complete readonly capture")
                        capture = bytes.fromhex(actual["capture_before"])
                        width, operation = export_info[entry]
                        expected_result, _ = readonly_mathematics(
                            capture, actual["raw_count"], actual["raw_right"], width, operation)
                        require(type(actual["expected_return_u64"]) is int and
                                actual["expected_return_u64"] == expected_result,
                                "independent original mathematical result for every actual mutant input")
                        if kind == "numeric":
                            require(actual["exception"] is None and type(actual["actual_interpreter"]) is dict and
                                    type(actual["return_u64"]) is int and type(row["predicted_mutant_result"]) is int and
                                    actual["return_u64"] == row["predicted_mutant_result"] ==
                                        int(planned["predicted_mutant_result_decimal"]) and
                                    expected_result == int(planned["correct_result_decimal"]) and
                                    actual["return_u64"] != expected_result and
                                    actual["actual_interpreter"]["stores"] == [],
                                    "all78 actual numeric witnesses return the exact distinct predicted result")
                            numeric_labels.append(label)
                        else:
                            require(actual["exception"] == {"type": "ValueError", "message": "checked shift range"} and
                                    actual["return_u64"] is None and actual["actual_interpreter"] is None,
                                    "all12 exact checked-shift mutant calls refuse without a return")
                            shift_entries.append(entry)
                    require(sorted(numeric_labels) == sorted(row["label"] for row in selection["mutation_plan"]
                                if row["kind"] == "numeric") and sorted(shift_entries) == sorted(export_names),
                            "complete78 numeric and12 checked-shift original witnesses")
                    parser_plans = {row["label"]: row for row in selection["parser_plan"]}
                    parser_labels = []
                    for row in module.PARSER_OBSERVATIONS:
                        require(type(row) is dict and row["refused"] is True and
                                row["label"] in parser_plans and
                                row["entry"] == parser_plans[row["label"]]["entry"] and
                                row["source_identity"] == {field: parser_plans[row["label"]]["mutated_source"][field]
                                    for field in ("bytes", "sha256", "git_blob")} and
                                type(row["message"]) is str,
                                "all36 actual original parser failures bind complete candidate bytes")
                        parser_labels.append(row["label"])
                    require(sorted(parser_labels) == sorted(parser_plans), "all original parser labels exactly once")
                    refusal_counts, fuel_counts = {}, {}
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and row["refused"] is True and
                                type(row["kind"]) is str, "original deliberate refusal record")
                        family = row["kind"]
                        refusal_counts[family] = refusal_counts.get(family, 0) + 1
                        if family == "fuel":
                            require(row["fuel_kind"] in ("instruction", "block") and
                                    type(row["capture_before"]) is str and
                                    bytes.fromhex(row["capture_before"]).hex() == row["capture_before"] and
                                    row["capture_after"] == row["capture_before"],
                                    "every admitted fuel interruption preserves the complete readonly allocation")
                            fuel_counts[row["fuel_kind"]] = fuel_counts.get(row["fuel_kind"], 0) + 1
                    require(refusal_counts == selection["planned_refusal_counts"] == {
                        "python": 108, "buffer-shape": 48, "arity": 24, "fuel-shape": 48,
                        "trace-shape": 48, "fuel": 24, "observer": 384, "observer-right": 24,
                        "observer-empty": 72, "pin": 4} and fuel_counts == {"instruction": 12, "block": 12},
                        "all784 original strict Python/observer/pin/fuel refusals")
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and set(counters) == {
                        "parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"} and
                        all(type(value) is int and value >= 0 for value in counters.values()),
                        "unchanged complete original typed-interpreter counters")
                    require(selection["planned_counter_subset"] ==
                            {"parses": 127, "calls": 37482, "returns": 37446, "internal_calls": 0, "stores": 0} and
                            all(counters[key] == value for key, value in selection["planned_counter_subset"].items()) and
                            counters["calls"] - counters["returns"] == sum(fuel_counts.values()) + len(shift_entries) == 36,
                            "24 actual fuel plus12 checked-shift calls have no return")
                    report["actual_observation_counts"] = actual_counts
                    report["ordinary_existing_rows_inspected"] = ordinary_rows
                    report["original_trace_rows_inspected"] = traced_rows
                    report["literal_facts"] = 192
                    report["literal_source_offsets"] = list(range(8))
                    report["vm_counters"] = counters
                    report["vm_calls_minus_returns"] = counters["calls"] - counters["returns"]
                    report["actual_refusal_counts"] = refusal_counts
                    report["actual_fuel_refusal_counts"] = fuel_counts
                    report["numeric_mutant_labels"] = numeric_labels
                    report["checked_shift_mutant_entries"] = shift_entries
                    report["counter_scope"] = (
                        "Original six observation lists and original COUNTERS only. Twelve explicit short-instruction-fuel, "
                        "twelve block-fuel and twelve checked-shift mutant calls have no return. "
                        "Python preflight and observer/pin refusals do not become VM calls. "
                        "No journal is synthesized and no project validator, parser, oracle or VM is called again.")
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
