#!/usr/bin/env python3
"""One isolated bounded readonly bitmap-pos-to-ord suite with complete original streams and measured counters."""
import argparse
import ast
import contextlib
import copy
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
MODULE = "test_linux_bitmap_pos_to_ord_v1"
SELECTION_SHA256 = "ea94fa017d2bceb098a432f2e84222c87b46025954444ed4f487e0fb891b3e29"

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

def pos_to_ord_mathematics(original, raw_pos, raw_nbits, width):
    """Independent whole-integer strict-prefix rank; preserve every captured byte."""
    pos, nbits, unit = raw_pos & ((1 << 32) - 1), raw_nbits & ((1 << 32) - 1), width // 8
    first = (pos // width) * unit
    required = first + unit
    facts = {"word_bits": width, "word_bytes": unit, "captured_length": len(original),
             "pos": pos, "nbits": nbits, "target_word_begin": first, "target_word_end": required}
    reason = "capture-cap" if len(original) > 4096 else "nbits-cap" if nbits > 32768 else None
    if reason is not None:
        facts.update({"admitted": False, "reason": reason, "path": "refusal", "required_bytes": 0})
        return (1 << 64) - 22, original, facts
    if pos >= nbits:
        facts.update({"admitted": True, "reason": None, "path": "pos-outside", "required_bytes": 0})
        return (1 << 64) - 1, original, facts
    if required > len(original):
        facts.update({"admitted": False, "reason": "target-word-extent",
                      "path": "refusal", "required_bytes": required})
        return (1 << 64) - 22, original, facts
    facts.update({"admitted": True, "reason": None, "path": "target-word", "required_bytes": required})
    integer = int.from_bytes(original, "little")
    result = ((integer & ((1 << pos) - 1)).bit_count() if (integer >> pos) & 1 else (1 << 64) - 1)
    return result, original, facts

def pos_to_ord_path(entry, original, result, facts, block_costs):
    """Independent short-circuit multiplicities and every ordered readonly byte load."""
    visits = {"start": 1}
    reason, unit, pos = facts["reason"], facts["word_bytes"], facts["pos"]
    if reason != "capture-cap":
        visits["normalize"] = 1
        if reason != "nbits-cap":
            visits["bounds"] = 1
            if facts["path"] != "pos-outside":
                visits["target_extent"] = 1
                if reason != "target-word-extent":
                    visits.update({"target_initialize": 1, "target_loop": unit, "target_test": 1})
    loads = []
    if not facts["admitted"]:
        visits["invalid"] = 1
        wanted = {"capture-cap": (6, 2), "nbits-cap": (12, 3),
                  "target-word-extent": (23, 5)}[reason]
    elif facts["path"] == "pos-outside":
        visits["return_not_set"] = 1
        wanted = (14, 4)
    else:
        loads = [(entry, index, original[index])
                 for index in range(facts["target_word_begin"], facts["target_word_end"])]
        if not ((original[pos // 8] >> (pos % 8)) & 1):
            visits["return_not_set"] = 1
            wanted = (35 + 10 * unit, 7 + unit)
        else:
            visits["rank_gate"] = 1
            if pos == 0:
                visits["return_zero"] = 1
                wanted = (38 + 10 * unit, 8 + unit)
            else:
                count = (pos + 31) // 32
                visits.update({"initialize": 1, "constants": 1, "work_low": count,
                               "work_high": count, "mask_last": 1, "popcount": count,
                               "accumulate": count, "finish": 1})
                loads.extend((entry, index, original[index]) for index in range(4 * count))
                wanted = (64 + 10 * unit + 45 * count, 11 + unit + 4 * count)
    cost = {"instructions": sum(block_costs[name] * count for name, count in visits.items()),
            "blocks": sum(visits.values()), "loads": len(loads), "stores": 0}
    require((cost["instructions"], cost["blocks"]) == wanted,
            "independent complete path formulas and original block costs")
    return cost, visits, loads

def pos_to_ord_observation(row, shapes, *, mathematical=True, interrupted=None):
    """Inspect retained data only; never call a project parser, validator, oracle or VM."""
    fields = {"case", "entry", "raw_pos", "raw_nbits", "offset", "input_before",
              "input_after", "return_u64", "exception", "expected_return_u64",
              "input_root_before", "input_root_after", "expected_input_root_after", "actual_interpreter"}
    require(type(row) is dict and set(row) == fields and type(row["case"]) is str and
            type(row["entry"]) is str and row["entry"] in shapes, "exact original observation schema")
    entry = row["entry"]
    words = tuple(row[name] for name in ("raw_pos", "raw_nbits"))
    require(all(type(value) is int and 0 <= value < (1 << 64) for value in words) and
            type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact two raw-u64 words and offset")
    decoded = {}
    for name in ("input_before", "input_after", "input_root_before", "input_root_after",
                 "expected_input_root_after"):
        require(type(row[name]) is str, "exact full hex text")
        value = bytes.fromhex(row[name])
        require(value.hex() == row[name], "canonical whole capture hex")
        decoded[name] = value
    original, after = decoded["input_before"], decoded["input_after"]
    require(len(original) == len(after) <= 4097, "complete capture including cap+1 witnesses")
    result, wanted, facts = pos_to_ord_mathematics(
        original, *words, 32 if entry == "native_linux_bitmap_pos_to_ord32_v1" else 64)
    whole = b"\xc7" * (32 + row["offset"]) + original + b"\x59" * 32
    require(after == original == wanted and decoded["input_root_before"] == whole and
            decoded["input_root_after"] == whole == decoded["expected_input_root_after"] and
            type(row["expected_return_u64"]) is int and row["expected_return_u64"] == result,
            "whole readonly capture, both guards and independent expected result")
    if interrupted is not None:
        require(type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                row["exception"]["type"] == "ValueError" and type(row["exception"]["message"]) is str and
                interrupted in row["exception"]["message"] and row["return_u64"] is None and
                row["actual_interpreter"] is None, "exact retained controlled interruption")
        return {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}, facts
    require(row["exception"] is None and type(row["return_u64"]) is int and
            0 <= row["return_u64"] < (1 << 64), "completed exact u64 return")
    actual = row["actual_interpreter"]
    vm_fields = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
    require(type(actual) is dict and set(actual) in (vm_fields, vm_fields | {"block_states"}) and
            type(actual["return"]) is int and actual["return"] == row["return_u64"] and
            type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1 and
            type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
            type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192,
            "complete strict original VM fields and unchanged bounds; no invented memory_events")
    shape = shapes[entry]
    by_name = {block["name"]: block for block in shape["block_costs"]}
    visits = actual["block_visits"]
    require(type(visits) is dict and visits and all(
        type(key) is str and key.startswith(entry + ":") and key.split(":", 1)[1] in by_name and
        type(value) is int and value > 0 for key, value in visits.items()) and
        sum(visits.values()) == actual["blocks"], "exact complete block census")
    loads, stores = actual["loads"], actual["stores"]
    require(type(loads) is list and type(stores) is list and stores == [] and all(
        type(item) is tuple and len(item) == 3 and type(item[0]) is str and item[0] == entry and
        type(item[1]) is int and 0 <= item[1] < len(original) and
        type(item[2]) is int and 0 <= item[2] < 256 and item[2] == original[item[1]] for item in loads),
        "every original exact typed readonly byte event and zero stores")
    if mathematical:
        cost, expected_visits, expected_loads = pos_to_ord_path(
            entry, original, wanted, facts, {name: block["instructions"] for name, block in by_name.items()})
        require(row["return_u64"] == result and
                all(actual[name] == cost[name] for name in ("instructions", "blocks")) and
                visits == {entry + ":" + name: count for name, count in expected_visits.items()} and
                loads == expected_loads and len(loads) == cost["loads"],
                "independent short-circuit result, exact path and every ordered load")
        if not facts["admitted"] or facts["path"] == "pos-outside":
            require(not loads, "EINVAL or outside-pos path reads no captured byte")
        elif result == (1 << 64) - 1:
            require(len(loads) == facts["word_bytes"], "in-range clear target reads only the complete target word")
    if "block_states" in actual:
        states = actual["block_states"]
        require(type(states) is list and len(states) == actual["blocks"], "complete optional block states")
        census, previous = {}, None
        edges = {(edge["from"], edge["to"]) for edge in shape["edges"]}
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"} and
                    type(state["block"]) is str and state["block"] in visits and
                    type(state["scalars"]) is dict, "strict traced block schema")
            name = state["block"].split(":", 1)[1]
            parameters = {key: kind for key, kind in by_name[name]["parameters"] if kind != "readbuf"}
            require(set(state["scalars"]) == set(parameters) and all(
                type(value) is int and 0 <= value <= ({"u8": 255, "bool": 1}.get(parameters[key], (1 << 64) - 1))
                for key, value in state["scalars"].items()), "all exact original typed trace parameters")
            require(name == "start" if previous is None else (previous, name) in edges,
                    "complete trace follows frozen CFG edges")
            previous = name
            census[state["block"]] = census.get(state["block"], 0) + 1
        require(census == visits and previous in ("finish", "return_zero", "invalid", "return_not_set"),
                "complete terminal trace census")
    return {"instructions": actual["instructions"], "blocks": actual["blocks"],
            "loads": len(loads), "stores": 0}, facts

def pos_to_ord_counter_delta(before, after):
    fields = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    require(type(before) is dict and type(after) is dict and set(before) == set(after) == fields and
            all(type(row[name]) is int and row[name] >= 0 for row in (before, after) for name in fields),
            "all eight exact original counter values")
    result = {name: after[name] - before[name] for name in fields}
    require(all(value >= 0 for value in result.values()), "monotone original counter snapshots")
    return result

def pos_to_ord_negative_observation(baseline, label):
    """Reconstruct only a recorded data mutation; no project call."""
    changed = copy.deepcopy(baseline)
    entry = baseline["entry"]
    if "/" in label:
        field, kind = label.split("/", 1)
        require(field in ("raw_pos", "raw_nbits") and kind in ("bool", "float", "negative", "wide"),
                "known raw-word negative")
        value = {"bool": True, "float": float(baseline[field]), "negative": -1, "wide": 1 << 64}[kind]
        changed[field] = value
        return changed
    fields = {
        "case-bool": ("case", False), "entry-unknown": ("entry", "native_linux_bitmap_pos_to_ord128_v1"),
        "offset-bool": ("offset", False), "offset-float": ("offset", 0.0),
        "return-bool": ("return_u64", False), "return-float": ("return_u64", float(baseline["return_u64"])),
        "expected-return-bool": ("expected_return_u64", False),
        "input-uppercase": ("input_before", baseline["input_before"].upper()),
        "input-nonhex": ("input_before", "zz"), "input-truncated": ("input_after", baseline["input_after"][:-2]),
        "root-truncated": ("input_root_after", baseline["input_root_after"][:-2]),
        "root-wrong-byte": ("input_root_after", "00" + baseline["input_root_after"][2:]),
        "exception-empty": ("exception", {}), "vm-list": ("actual_interpreter", []),
        "vm-empty-dict": ("actual_interpreter", {}), "extra-field": ("unexpected", 0)}
    if label in fields:
        name, value = fields[label]
        changed[name] = value
        return changed
    actual = changed["actual_interpreter"]
    choices = {"vm-bool-instructions": ("instructions", True),
               "vm-float-blocks": ("blocks", float(actual["blocks"])),
               "loads-empty-dict": ("loads", {}), "stores-empty-string": ("stores", ""),
               "trace-empty-dict": ("block_states", {}), "frame-bool": ("active_frames_max", True)}
    if label in choices:
        name, value = choices[label]
        actual[name] = value
    else:
        require(label in ("load-bool-index", "load-float-index"), "known exact strict-observer label")
        actual["loads"][0] = (entry, False if label == "load-bool-index" else 0.0, actual["loads"][0][2])
    return changed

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
    require(len(expected) == len(selection["files"]) == 61, "exact61 declarations")
    require(inputs["schema"] == "heptakernel.linux-bitmap-pos-to-ord-v1-source-inputs.v1" and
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
    report = {"schema": "heptakernel.linux-bitmap-pos-to-ord-v1-source-audit.v1",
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
                sys.argv = [str(root / "tests/test_linux_bitmap_pos_to_ord_v1.py"), "--output", str(suite_output)]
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
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-pos-to-ord-v1-source-controls.v1",
                            "actual original pos-to-ord suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(type(rows) is list and len(rows) == len(mapping) == 61 and mapping == expected,
                                "suite complete source bytes/modes: " + key)
                    require(inner_report["source_inputs_unchanged"] is True, "suite unchanged flag")
                    require(set(inner_report["observation_streams"]) == {stem for _, stem in LISTS},
                            "all six original streams")
                    for name, stem in LISTS:
                        rows = getattr(module, name, None)
                        require(type(rows) is list, name + " is original list")
                        supplied = inner_report["observation_streams"][stem]
                        path = suite_output / (stem + ".jsonl")
                        require(set(supplied) == {"path", "rows", "bytes", "sha256", "git_blob", "lf_count"} and
                                supplied["path"] == str(path), "exact original stream record/path")
                        raw, actual = stable(path)
                        require(all(supplied[field] == actual[field] for field in ("bytes", "sha256", "git_blob")) and
                                type(supplied["rows"]) is int and type(supplied["lf_count"]) is int and
                                supplied["rows"] == supplied["lf_count"] == len(rows) == raw.count(b"\n") and
                                (not raw or raw.endswith(b"\n")), "full original stream identity, row count and EOF")
                        for line, row in zip(raw.splitlines(), rows):
                            require(line == json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"),
                                    "every retained original list row equals its original JSONL bytes")
                        observations[name] = {"path": str(path), "rows": len(rows), **actual}
                        del raw
                    actual_counts = {stem: observations[name]["rows"] for name, stem in LISTS}
                    require(actual_counts == selection["planned_observation_counts"] == {
                        "corpus": 5316, "goldens": 1024, "properties": 508, "mutants": 34,
                        "parser-refusals": 32, "python-observer-pin-refusals": 310},
                        "all six complete original lists")
                    export_names = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
                    require(tuple(module.EXPORTS) == tuple(selection["export_order"]) == export_names,
                            "two exact ordered readonly exports")
                    shapes = {row["entry"]: row for row in selection["hia_shape_census"]}
                    require(set(shapes) == set(export_names), "two frozen complete static graph records")
                    require(inner_report["corpus_per_entry"] == selection["planned_corpus_per_export"] ==
                            {entry: 2658 for entry in export_names} and inner_report["literal_vectors"] == 128 and
                            inner_report["semantic_mutants"] == 34 and inner_report["parser_refusals"] == 32 and
                            inner_report["corpus_cases"] == 5316 and inner_report["corpus_alignment_offset"] == 0 and
                            inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["public_exports"] == list(export_names) and inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["max_captured_bytes"] == 4096 and inner_report["max_bitmap_bits"] == 32768 and
                            inner_report["admitted_expected_exceptions"] == {"fuel": 4, "checked_shift_mutants": 2} and
                            inner_report["optimized_maximum"] == {"instructions": 46224, "blocks": 4115, "loads": 4104, "stores": 0},
                            "actual original readonly-domain and fixed-budget declarations")
                    require(inner_report["alias_contract"] ==
                            "One complete readonly capture; readonly aliases to a stable owner are admissible and all original bytes remain unchanged." and
                            inner_report["zero_nbits_contract"] ==
                            "After capture/count admission, pos>=nbits returns sign-extended -1 without memory reads.",
                            "original short-circuit and readonly alias contract")
                    totals = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}
                    maxima = dict(totals)
                    ordinary_rows = 0
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        for row in getattr(module, list_name):
                            actual, _ = pos_to_ord_observation(row, shapes)
                            ordinary_rows += 1
                            for key in totals:
                                totals[key] += actual[key]
                                maxima[key] = max(maxima[key], actual[key])
                    require(ordinary_rows == 6848 and maxima == inner_report["optimized_maximum"],
                            "all6848 ordinary records and exact observed maxima")
                    corpus = module.CORPUS_OBSERVATIONS
                    require(all(row["offset"] == 0 for row in corpus) and len({row["case"] for row in corpus}) == 5310 and
                            {entry: sum(row["entry"] == entry for row in corpus) for entry in export_names} ==
                            selection["planned_corpus_per_export"],
                            "all5316 corpus rows and5310 labels retain their deliberate duplicates")
                    for entry in export_names:
                        duplicates = [row for row in corpus
                                      if row["case"] == entry + "/intentional-identical-duplicate"]
                        require(len(duplicates) == 4 and all(row == duplicates[0] for row in duplicates),
                                "four complete identical original rows per profile")
                        visited = {name.split(":", 1)[1] for row in corpus if row["entry"] == entry
                                   for name in row["actual_interpreter"]["block_visits"]}
                        require(visited == {block["name"] for block in shapes[entry]["block_costs"]},
                                "original corpus visits every frozen block")
                    literal_raw, _ = stable(root / "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt")
                    literal_tree = ast.parse(literal_raw.decode("ascii"))
                    assignments = [node.value for node in literal_tree.body if isinstance(node, ast.Assign) and
                                   len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "GOLDENS"]
                    require(len(assignments) == 1, "one complete literal assignment")
                    literals = ast.literal_eval(assignments[0])
                    require(type(literals) is tuple and len(literals) == 128, "128 complete original facts")
                    for index, fact in enumerate(literals):
                        entry, before_hex, pos, nbits, result, after_hex = fact
                        for offset in range(8):
                            row = module.GOLDEN_OBSERVATIONS[index * 8 + offset]
                            actual_tuple = (row["entry"], row["input_before"], row["raw_pos"],
                                            row["raw_nbits"], row["return_u64"], row["input_after"])
                            require(actual_tuple == fact and row["case"] == "literal/%d" % index and
                                    row["offset"] == offset, "all1024 ordered six-field literal observations")
                    mutant_labels, interrupted = [], []
                    nonreturn = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}
                    for row, plan in zip(module.MUTANT_OBSERVATIONS, selection["mutation_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {
                            "label", "mutation", "mutated_source", "counts_before", "counts_after", "observation"} and
                            row["label"] == descriptor["label"] and row["mutation"] == descriptor and
                            row["mutated_source"] == {key: plan["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")},
                            "complete original mutation descriptor and whole changed-source identity")
                        observed = row["observation"]
                        require(observed["entry"] == descriptor["entry"] and observed["case"] == descriptor["label"] and
                                observed["input_before"] == descriptor["initial_hex"] and
                                all(observed[name] == int(descriptor[name]) for name in ("raw_pos", "raw_nbits")) and
                                observed["offset"] == 0, "both complete raw words, label and full capture retained")
                        trapped = descriptor["expected_checked_shift_exception"]
                        actual, _ = pos_to_ord_observation(observed, shapes, mathematical=False,
                            interrupted="checked shift range" if trapped else None)
                        delta = pos_to_ord_counter_delta(row["counts_before"], row["counts_after"])
                        require(delta["parses"] == delta["internal_calls"] == 0 and delta["calls"] == 1,
                                "counter snapshots surround exactly the one original mutant call")
                        if trapped:
                            require(delta == {"parses": 0, "calls": 1, "returns": 0, "instructions": 14,
                                              "blocks": 4, "internal_calls": 0, "loads": 0, "stores": 0},
                                    "checked shift charges its exact14IR/4blocks before any load")
                            for key in nonreturn:
                                nonreturn[key] += delta[key]
                            interrupted.append({"kind": "checked-shift", "entry": observed["entry"], "label": row["label"]})
                        else:
                            require(delta["returns"] == 1 and all(delta[key] == actual[key] for key in totals) and
                                    str(observed["return_u64"]) == plan["static_mutant_result_not_execution"] and
                                    str(observed["expected_return_u64"]) == plan["original_expectation"]["result_decimal"] and
                                    observed["return_u64"] != observed["expected_return_u64"],
                                    "32 actual numeric mutants differ exactly while preserving the entire readonly root")
                            for key in totals:
                                totals[key] += actual[key]
                        mutant_labels.append(row["label"])
                    require(len(mutant_labels) == len(set(mutant_labels)) == 34 and len(interrupted) == 2,
                            "all32 numeric and two original checked-shift records")
                    for row, plan in zip(module.PARSER_OBSERVATIONS, selection["parser_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {
                            "label", "mutation", "mutated_source", "exception", "counts_before", "counts_after"} and
                            row["label"] == descriptor["label"] and row["mutation"] == descriptor and
                            row["mutated_source"] == {key: plan["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")} and
                            type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                            row["exception"]["type"] in ("TypeError", "ValueError") and
                            type(row["exception"]["message"]) is str and row["exception"]["message"],
                            "all original malformed-source identities and strict refusal messages")
                        require(pos_to_ord_counter_delta(row["counts_before"], row["counts_after"]) ==
                                {"parses": 1, "calls": 0, "returns": 0, "instructions": 0, "blocks": 0,
                                 "internal_calls": 0, "loads": 0, "stores": 0},
                                "one original rejected parse adds no invocation or byte access")
                    fixed_observer_labels = {
                        "case-bool", "entry-unknown", "offset-bool", "offset-float", "return-bool", "return-float",
                        "expected-return-bool", "input-uppercase", "input-nonhex", "input-truncated",
                        "root-truncated", "root-wrong-byte", "exception-empty", "vm-list", "vm-empty-dict",
                        "vm-bool-instructions", "vm-float-blocks", "load-bool-index", "load-float-index",
                        "loads-empty-dict", "stores-empty-string", "trace-empty-dict", "frame-bool", "extra-field"}
                    expected_observer_labels = fixed_observer_labels | {
                        field + "/" + kind for field in ("raw_pos", "raw_nbits")
                        for kind in ("bool", "float", "negative", "wide")}
                    baselines = {}
                    for entry in export_names:
                        rows = [row for row in module.PROPERTY_OBSERVATIONS
                                if row["entry"] == entry and row["case"] == "observer-baseline"]
                        require(len(rows) == 1, "one original strict-observer baseline per profile")
                        baselines[entry] = rows[0]
                    refusal_counts, observer_labels, raw_bad, capture_bad, fuel_bad = {}, {}, {}, {}, {}
                    pin_seen, fuel_seen = set(), set()
                    pins = {pin["path"]: pin for pin in selection["author_pins"]}
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and type(row.get("kind")) is str, "exact refusal kind")
                        kind = row["kind"]
                        refusal_counts[kind] = refusal_counts.get(kind, 0) + 1
                        if kind == "raw-carrier":
                            require(set(row) == {"kind", "entry", "index", "value", "error", "counts_before", "counts_after"} and
                                    row["entry"] in export_names and type(row["index"]) is int and row["index"] in (1, 2) and
                                    type(row["error"]) is str and row["error"],
                                    "exact original invalid raw-word record")
                            require(all(value == 0 for value in pos_to_ord_counter_delta(
                                row["counts_before"], row["counts_after"]).values()),
                                "carrier rejection before every original counter increment")
                            raw_bad.setdefault((row["entry"], row["index"]), []).append((type(row["value"]).__name__, repr(row["value"])))
                        elif kind == "readonly-carrier":
                            require(set(row) == {"kind", "entry", "python_type", "error"} and
                                    row["entry"] in export_names and type(row["python_type"]) is str and
                                    type(row["error"]) is str and row["error"], "exact original invalid root record")
                            capture_bad.setdefault(row["entry"], []).append(row["python_type"])
                        elif kind == "fuel-admission":
                            require(set(row) == {"kind", "entry", "value", "error"} and row["entry"] in export_names and
                                    type(row["error"]) is str and row["error"], "exact rejected fuel carrier")
                            fuel_bad.setdefault(row["entry"], []).append((type(row["value"]).__name__, repr(row["value"])))
                        elif kind == "actual-fuel-exception":
                            require(set(row) == {"kind", "fuel_kind", "counts_before", "counts_after", "observation"} and
                                    row["fuel_kind"] in ("instruction", "block"), "exact admitted fuel record")
                            observed = row["observation"]
                            pos_to_ord_observation(observed, shapes, mathematical=False,
                                interrupted="transitive " + row["fuel_kind"] + " fuel")
                            entry = observed["entry"]
                            require((entry, row["fuel_kind"]) not in fuel_seen and
                                    observed["case"] == "first-" + row["fuel_kind"] + "-fuel" and
                                    observed["input_before"] == "ff" * 8 and
                                    (observed["raw_pos"], observed["raw_nbits"], observed["offset"]) == (5, 8, 0),
                                    "four exact original controlled no-load witnesses")
                            delta = pos_to_ord_counter_delta(row["counts_before"], row["counts_after"])
                            require(delta == {"parses": 0, "calls": 1, "returns": 0,
                                              "instructions": 2 if row["fuel_kind"] == "instruction" else 0,
                                              "blocks": 1, "internal_calls": 0, "loads": 0, "stores": 0},
                                    "instruction fuel1 and block fuel0 preserve their original distinct charges")
                            for key in nonreturn:
                                nonreturn[key] += delta[key]
                            fuel_seen.add((entry, row["fuel_kind"]))
                            interrupted.append({"kind": row["fuel_kind"] + "-fuel", "entry": entry})
                        elif kind == "strict-observer":
                            require(set(row) == {"kind", "label", "entry", "observation", "exception"} and
                                    row["entry"] in export_names and row["label"] in expected_observer_labels and
                                    type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                                    row["exception"]["type"] == "ValueError" and
                                    type(row["exception"]["message"]) is str and row["exception"]["message"],
                                    "all original complete strict-observer witnesses")
                            negative = pos_to_ord_negative_observation(baselines[row["entry"]], row["label"])
                            require(json.dumps(negative, sort_keys=True, separators=(",", ":"), allow_nan=False) ==
                                    json.dumps(row["observation"], sort_keys=True, separators=(",", ":"), allow_nan=False),
                                    "exact changed negative data including bool/float and empty containers")
                            rejected = False
                            try:
                                pos_to_ord_observation(row["observation"], shapes)
                            except (ValueError, TypeError):
                                rejected = True
                            require(rejected, "independent reader rejects the retained original negative")
                            observer_labels.setdefault(row["entry"], []).append(row["label"])
                        elif kind == "pin-refusal":
                            require(set(row) == {"kind", "path", "mutation", "content_identity", "error"} and
                                    row["path"] in pins and row["mutation"] in ("bytes", "mode", "boolean-mode", "boolean-size") and
                                    (row["path"], row["mutation"]) not in pin_seen and
                                    type(row["error"]) is str and row["error"], "all50 original four-way data-pin refusals")
                            raw, pin = stable(root / row["path"])
                            require(pin == {key: pins[row["path"]][key] for key in FIELDS}, "exact unchanged original pin")
                            changed = ((bytes((raw[0] ^ 1,)) + raw[1:]) if raw else b"x") if row["mutation"] == "bytes" else raw
                            wanted = identity(changed, pin["mode"])
                            require(row["content_identity"] == {key: wanted[key] for key in ("bytes", "sha256", "git_blob")},
                                    "complete retained pin-refusal byte identity")
                            pin_seen.add((row["path"], row["mutation"]))
                        else:
                            raise ValueError("unknown refusal family")
                    require(refusal_counts == selection["planned_refusal_counts"] == {
                        "raw-carrier": 24, "readonly-carrier": 10, "fuel-admission": 8,
                        "actual-fuel-exception": 4, "strict-observer": 64, "pin-refusal": 200},
                        "all310 original refusal records")
                    for entry in export_names:
                        wanted_raw = [("int", "-1"), ("int", "18446744073709551616"), ("bool", "True"),
                                      ("float", "1.0"), ("NoneType", "None"), ("str", "'1'")]
                        require(all(raw_bad.get((entry, index)) == wanted_raw for index in (1, 2)) and
                                capture_bad.get(entry) == ["NoneType", "str", "list", "memoryview", "memoryview"] and
                                fuel_bad.get(entry) == [("bool", "False"), ("int", "0"), ("int", "65537"), ("float", "1.5")] and
                                set(observer_labels.get(entry, [])) == expected_observer_labels and
                                len(observer_labels[entry]) == 32,
                                "exact ordered raw/root/fuel/observer negative families")
                    require(len(pin_seen) == 200 and fuel_seen == {(entry, kind) for entry in export_names
                            for kind in ("instruction", "block")} and len(interrupted) == 6 and
                            nonreturn == {"instructions": 32, "blocks": 12, "loads": 0, "stores": 0},
                            "all four actual fuel and two checked-shift nonreturns; original counters never zeroed")
                    for key in totals:
                        totals[key] += nonreturn[key]
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and
                            all(value == 0 for value in pos_to_ord_counter_delta(counters, counters).values()) and
                            selection["planned_counter_subset"] == {
                                "parses": 67, "calls": 6886, "returns": 6880, "internal_calls": 0, "stores": 0} and
                            all(counters[name] == value for name, value in selection["planned_counter_subset"].items()) and
                            all(counters[name] == totals[name] for name in totals) and
                            counters["calls"] - counters["returns"] == len(interrupted),
                            "all original returned records plus six measured nonreturn prefixes close every counter")
                    report.update({
                        "actual_observation_counts": actual_counts, "ordinary_existing_rows_inspected": ordinary_rows,
                        "ordinary_and_mutant_counter_totals": totals, "actual_maximum_ordinary_path": maxima,
                        "literal_facts": 128, "literal_source_offsets": list(range(8)), "vm_counters": counters,
                        "vm_calls_minus_returns": 6, "actual_refusal_counts": refusal_counts,
                        "controlled_nonreturn_entries": interrupted, "original_nonreturn_counter_contribution": nonreturn,
                        "numeric_and_checked_shift_mutant_labels": mutant_labels,
                        "component_block_limit": {"parent": 40, "candidate": 40, "actual_per_function": [19, 19]},
                        "counter_scope": "The six original lists and COUNTERS are retained without project reruns. "
                                         "All6848 ordinary rows and32 completed mutants contribute their original loads; "
                                         "two instruction-fuel, two block-fuel and two checked-shift calls return no result. "
                                         "All complete input allocations remain unchanged; memory_events is not an original VM field."})
                    require(all(type(inner_report[field]) is int and inner_report[field] == 0 for field in
                                ("compiler_invocations", "decoder_invocations", "gate_calls", "native_loads", "native_calls",
                                 "guest_executions")), "original source-only execution census")
                    require(type(inner_report["tests_run"]) is int and inner_report["tests_run"] == 20 and
                            type(inner_report["failures"]) is int and type(inner_report["errors"]) is int and
                            inner_report["status"] == "PASS" and inner_report["failures"] == inner_report["errors"] == 0 and
                            suite_returncode == 0, "all20 original methods actually passed")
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
