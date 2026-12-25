#!/usr/bin/env python3
"""One isolated bounded single-arena bitmap-replace suite with complete original streams and measured counters."""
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
MODULE = "test_linux_bitmap_replace_v1"
SELECTION_SHA256 = "cd8510824baeeede2f44e78dda68d63cb32b6c4060e1d121e509179eae4ae4c0"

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

def replace_mathematics(original, packed_dst_old, packed_new_mask, raw_nbits, width):
    """Independent current-word bit selection over the complete captured arena."""
    low32 = (1 << 32) - 1
    count, unit = raw_nbits & low32, width // 8
    offsets = (packed_dst_old & low32, packed_dst_old >> 32,
               packed_new_mask & low32, packed_new_mask >> 32)
    needed = ((count + width - 1) // width) * unit
    facts = {"word_bits": width, "word_bytes": unit, "captured_length": len(original),
             "nbits": count, "required_bytes": needed,
             **{name + "_offset": value for name, value in
                zip(("destination", "old", "new", "mask"), offsets)}}
    reason = "arena-cap" if len(original) > 16384 else None
    if reason is None and count:
        if count > 32768:
            reason = "nbits-cap"
        else:
            for name, offset in zip(("destination", "old", "new", "mask"), offsets):
                if offset > len(original):
                    reason = name + "-offset"
                    break
                if needed > len(original) - offset:
                    reason = name + "-prefix"
                    break
    facts.update({"admitted": reason is None, "reason": reason})
    if reason is not None:
        return (1 << 64) - 22, original, facts
    require(count == 0 or needed <= 4096, "four bounded complete logical prefixes")
    result = bytearray(original)
    destination, old, new, mask = offsets
    for relative in range(0, needed, unit):
        bits = []
        for bit in range(width):
            selected = (result[mask + relative + bit // 8] >> (bit % 8)) & 1
            source = new if selected else old
            bits.append((result[source + relative + bit // 8] >> (bit % 8)) & 1)
        # The complete word's RHS is captured before its first store.
        for byte in range(unit):
            result[destination + relative + byte] = sum(bits[8 * byte + bit] << bit for bit in range(8))
    return 0, bytes(result), facts

def replace_path(entry, original, result, facts, block_costs):
    """Independent block multiplicities and chronological current-word byte events."""
    visits = {"start": 1}
    if facts["reason"] != "arena-cap":
        visits["count"] = 1
        if facts["nbits"]:
            visits["bit_cap"] = 1
            if facts["reason"] != "nbits-cap":
                visits.update({"decode": 1, "layout": 1})
                for name, block in (("destination", "dst"), ("old", "old"), ("new", "new"), ("mask", "mask")):
                    visits[block + "_offset"] = 1
                    if facts["reason"] == name + "-offset":
                        break
                    visits[block + "_extent"] = 1
                    if facts["reason"] == name + "-prefix":
                        break
    loads, stores, events = [], [], []
    if not facts["admitted"]:
        visits["invalid"] = 1
    else:
        visits["success"] = 1
        if facts["nbits"]:
            visits["setup"] = 1
            unit, needed = facts["word_bytes"], facts["required_bytes"]
            words = needed // unit
            for byte in range(unit):
                visits["read" + str(byte)] = words
            visits["write0"] = words
            if unit == 8:
                visits["write4"] = words
            arena = bytearray(original)
            destination, old, new, mask = (facts[name + "_offset"] for name in ("destination", "old", "new", "mask"))
            for relative in range(0, needed, unit):
                selected = []
                for byte in range(unit):
                    indexes = (old + relative + byte, new + relative + byte, mask + relative + byte)
                    old_byte, new_byte, mask_byte = (arena[index] for index in indexes)
                    for index, value in zip(indexes, (old_byte, new_byte, mask_byte)):
                        loads.append((entry, index, value))
                        events.append(("load", index, value))
                    selected.append(sum(((new_byte if mask_byte & (1 << bit) else old_byte) >> bit & 1) << bit
                                        for bit in range(8)))
                for byte, value in enumerate(selected):
                    index = destination + relative + byte
                    arena[index] = value
                    stores.append((index, value))
                    events.append(("store", index, value))
            require(bytes(arena) == result, "independent complete event sequence agrees with whole-word bit selection")
    cost = {"instructions": sum(block_costs[name] * count for name, count in visits.items()),
            "blocks": sum(visits.values()), "loads": len(loads), "stores": len(stores)}
    if not facts["admitted"]:
        reason = facts["reason"]
        if reason == "arena-cap":
            wanted = (6, 2)
        elif reason == "nbits-cap":
            wanted = (14, 4)
        else:
            name, kind = reason.rsplit("-", 1)
            index = ("destination", "old", "new", "mask").index(name)
            wanted = ((31 if kind == "offset" else 34) + 5 * index,
                      (7 if kind == "offset" else 8) + 2 * index)
    elif facts["nbits"] == 0:
        wanted = (11, 3)
    else:
        words = facts["required_bytes"] // facts["word_bytes"]
        wanted = (57 + (54 if facts["word_bits"] == 32 else 107) * words,
                  15 + (5 if facts["word_bits"] == 32 else 10) * words)
    require((cost["instructions"], cost["blocks"]) == wanted, "independent path formula and exact frozen block costs")
    return cost, visits, loads, stores, events

def replace_observation(row, shapes, *, mathematical=True, interrupted=None):
    """Inspect existing evidence only; no project parser, validator, oracle or VM calls."""
    fields = {"case", "entry", "packed_dst_old", "packed_new_mask", "raw_nbits", "offset",
              "arena_before", "arena_after", "return_u64", "exception", "expected_return_u64",
              "output_root_before", "output_root_after", "expected_output_root_after", "actual_interpreter"}
    require(type(row) is dict and set(row) == fields and type(row["case"]) is str and
            type(row["entry"]) is str and row["entry"] in shapes, "exact original observation schema")
    entry = row["entry"]
    words = tuple(row[name] for name in ("packed_dst_old", "packed_new_mask", "raw_nbits"))
    require(all(type(value) is int and 0 <= value < (1 << 64) for value in words) and
            type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact raw words and offset")
    decoded = {}
    for name in ("arena_before", "arena_after", "output_root_before", "output_root_after",
                 "expected_output_root_after"):
        require(type(row[name]) is str, "exact hex text")
        value = bytes.fromhex(row[name])
        require(value.hex() == row[name], "canonical complete hex")
        decoded[name] = value
    original, after = decoded["arena_before"], decoded["arena_after"]
    require(len(original) == len(after) <= 16385, "bounded full original arena including cap+1 witnesses")
    width = 32 if entry == "native_linux_bitmap_replace32_v1" else 64
    result, wanted, facts = replace_mathematics(original, *words, width)
    prefix, suffix = b"\xc7" * (32 + row["offset"]), b"\x59" * 32
    require(decoded["output_root_before"] == prefix + original + suffix and
            decoded["output_root_after"] == prefix + after + suffix and
            decoded["expected_output_root_after"] == prefix + wanted + suffix and
            type(row["expected_return_u64"]) is int and row["expected_return_u64"] == result,
            "entire arena and both allocation guards; independent expected result")
    if interrupted is not None:
        require(type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                row["exception"]["type"] == "ValueError" and type(row["exception"]["message"]) is str and
                interrupted in row["exception"]["message"] and row["return_u64"] is None and
                row["actual_interpreter"] is None and after == original and
                decoded["output_root_after"] == decoded["output_root_before"], "original admitted controlled interruption")
        return {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}, facts
    require(row["exception"] is None and type(row["return_u64"]) is int and
            0 <= row["return_u64"] < (1 << 64), "completed exact u64 result")
    actual = row["actual_interpreter"]
    vm_fields = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max", "memory_events"}
    require(type(actual) is dict and set(actual) in (vm_fields, vm_fields | {"block_states"}) and
            type(actual["return"]) is int and actual["return"] == row["return_u64"] and
            type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1 and
            type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
            type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192,
            "complete strict original interpreter result and unchanged execution bounds")
    shape = shapes[entry]
    by_name = {block["name"]: block for block in shape["block_costs"]}
    visits = actual["block_visits"]
    require(type(visits) is dict and visits and all(
        type(key) is str and key.startswith(entry + ":") and key.split(":", 1)[1] in by_name and
        type(value) is int and value > 0 for key, value in visits.items()) and
        sum(visits.values()) == actual["blocks"], "complete exact block census")
    loads, stores = actual["loads"], actual["stores"]
    require(type(loads) is list and type(stores) is list, "exact access-list containers")
    require(all(type(item) is tuple and len(item) == 3 and type(item[0]) is str and item[0] == entry and
                type(item[1]) is int and 0 <= item[1] < len(original) and
                type(item[2]) is int and 0 <= item[2] < 256 for item in loads),
            "all original exact typed load events")
    require(all(type(item) is tuple and len(item) == 2 and type(item[0]) is int and
                0 <= item[0] < len(original) and type(item[1]) is int and 0 <= item[1] < 256
                for item in stores), "all original exact typed store events")
    events = actual["memory_events"]
    require(type(events) is list and len(events) == len(loads) + len(stores) and all(
        type(item) is tuple and len(item) == 3 and type(item[0]) is str and item[0] in ("load", "store") and
        type(item[1]) is int and 0 <= item[1] < len(original) and
        type(item[2]) is int and 0 <= item[2] < 256 for item in events),
        "complete chronological memory-event schema; booleans/floats are not indexes")
    require([(entry, index, value) for kind, index, value in events if kind == "load"] == loads and
            [(index, value) for kind, index, value in events if kind == "store"] == stores,
            "chronological stream includes every original load/store in its original order")
    reconstructed = bytearray(original)
    for kind, index, value in events:
        if kind == "load":
            require(reconstructed[index] == value, "load observes the arena after all earlier original stores")
        else:
            reconstructed[index] = value
    require(bytes(reconstructed) == after, "complete original event sequence reconstructs the final arena")
    if mathematical:
        cost, expected_visits, expected_loads, expected_stores, expected_events = replace_path(
            entry, original, wanted, facts,
            {name: block["instructions"] for name, block in by_name.items()})
        require(row["return_u64"] == result and after == wanted and
                all(actual[name] == cost[name] for name in ("instructions", "blocks")) and
                visits == {entry + ":" + name: count for name, count in expected_visits.items()} and
                loads == expected_loads and stores == expected_stores and events == expected_events and
                len(loads) == cost["loads"] and len(stores) == cost["stores"],
                "independent complete-word bit selection, path costs and every chronological original byte event")
        if result:
            require(not loads and not stores and original == after,
                    "ordinary admission refusal precedes every byte access")
    if "block_states" in actual:
        states = actual["block_states"]
        require(type(states) is list and len(states) == actual["blocks"], "complete optional trace")
        census, previous = {}, None
        edges = {(edge["from"], edge["to"]) for edge in shape["edges"]}
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"} and
                    type(state["block"]) is str and state["block"] in visits and
                    type(state["scalars"]) is dict, "strict traced block schema")
            name = state["block"].split(":", 1)[1]
            parameters = {key: kind for key, kind in by_name[name]["parameters"]
                          if kind not in ("readbuf", "mutbuf")}
            require(set(state["scalars"]) == set(parameters) and all(
                type(value) is int and 0 <= value <= ({"u8": 255, "bool": 1}.get(parameters[key], (1 << 64) - 1))
                for key, value in state["scalars"].items()), "complete exact typed trace parameters")
            require(name == "start" if previous is None else (previous, name) in edges,
                    "trace follows only frozen CFG edges")
            previous = name
            census[state["block"]] = census.get(state["block"], 0) + 1
        require(census == visits and previous in ("success", "invalid"), "complete terminal trace census")
    return {"instructions": actual["instructions"], "blocks": actual["blocks"],
            "loads": len(loads), "stores": len(stores)}, facts


def replace_counter_delta(before, after):
    fields = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    require(type(before) is dict and type(after) is dict and set(before) == set(after) == fields and
            all(type(row[name]) is int and row[name] >= 0 for row in (before, after) for name in fields),
            "all eight exact original counter values")
    result = {name: after[name] - before[name] for name in fields}
    require(all(value >= 0 for value in result.values()), "monotone original counter snapshots")
    return result

def replace_negative_observation(baseline, label):
    """Rebuild only a retained negative's data mutation; no project call."""
    changed = copy.deepcopy(baseline)
    scalar = ("packed_dst_old", "packed_new_mask", "raw_nbits", "offset", "return_u64", "expected_return_u64")
    hexes = ("arena_before", "arena_after", "output_root_before", "output_root_after", "expected_output_root_after")
    if "/" in label:
        field, kind = label.split("/", 1)
        if field in scalar and kind in ("bool", "float"):
            path, value = (field,), False if kind == "bool" else float(baseline[field])
        elif field in hexes and kind in ("truncated", "whitespace"):
            path, value = (field,), baseline[field][:-2] if kind == "truncated" else baseline[field] + " "
        else:
            raise ValueError("unknown original observer mutation")
    else:
        choices = {
            "unknown-entry": (("entry",), "unknown"), "nontext-case": (("case",), 1),
            "exception": (("exception",), {}),
            "instructions-bool": (("actual_interpreter", "instructions"), True),
            "blocks-float": (("actual_interpreter", "blocks"), float(baseline["actual_interpreter"]["blocks"])),
            "return-bool": (("actual_interpreter", "return"), False),
            "frames-bool": (("actual_interpreter", "active_frames_max"), True),
            "loads-dict": (("actual_interpreter", "loads"), {}),
            "stores-tuple": (("actual_interpreter", "stores"), tuple(baseline["actual_interpreter"]["stores"])),
            "events-dict": (("actual_interpreter", "memory_events"), {}),
            "events-missing": (("actual_interpreter", "memory_events"), baseline["actual_interpreter"]["memory_events"][:-1]),
            "states-dict": (("actual_interpreter", "block_states"), {}),
            "visits-bool": (("actual_interpreter", "block_visits", baseline["entry"] + ":start"), True)}
        require(label in choices, "known original strict observer label")
        path, value = choices[label]
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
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
    require(len(expected) == len(selection["files"]) == 53, "exact53 declarations")
    require(inputs["schema"] == "heptakernel.linux-bitmap-replace-v1-source-inputs.v1" and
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
    report = {"schema": "heptakernel.linux-bitmap-replace-v1-source-audit.v1",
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
                sys.argv = [str(root / "tests/test_linux_bitmap_replace_v1.py"), "--output", str(suite_output)]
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
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-replace-v1-source-controls.v1",
                            "actual original replace suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(type(rows) is list and len(rows) == len(mapping) == 53 and mapping == expected,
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
                        "corpus": 3328, "goldens": 1024, "properties": 1698, "mutants": 50,
                        "parser-refusals": 32, "python-observer-pin-refusals": 312}, "six actual original counts")
                    export_names = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
                    require(tuple(module.EXPORTS) == tuple(selection["export_order"]) == export_names,
                            "two original ordered one-arena exports")
                    shapes = {row["entry"]: row for row in selection["hia_shape_census"]}
                    require(set(shapes) == set(export_names), "two frozen complete static graph records")
                    require(inner_report["corpus_per_entry"] == selection["planned_corpus_per_export"] ==
                            {entry: 1664 for entry in export_names} and inner_report["literal_vectors"] == 128 and
                            inner_report["semantic_mutants"] == 50 and inner_report["parser_refusals"] == 32 and
                            inner_report["corpus_cases"] == 3328 and inner_report["corpus_alignment_offset"] == 0 and
                            inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["public_exports"] == list(export_names) and inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["max_captured_bytes"] == 16384 and inner_report["max_logical_prefix_bytes"] == 4096 and
                            inner_report["max_bitmap_bits"] == 32768 and
                            inner_report["admitted_expected_exceptions"] == {"fuel": 4, "checked_shift_mutants": 2} and
                            inner_report["optimized_maximum"] == {"instructions": 55353, "blocks": 5135, "loads": 12288, "stores": 4096},
                            "actual full arena/offset/source budget declarations")
                    require(inner_report["alias_contract"] ==
                            "One complete mutable arena; four independent complete prefixes may overlap. Every full word is read before its stores; later words see earlier writes." and
                            inner_report["zero_nbits_contract"] ==
                            "After the complete arena cap, zero low32 count succeeds without offset checks or memory access.",
                            "exact original full-word overlap and zero-count contract")
                    totals = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}
                    maxima = dict(totals)
                    ordinary_rows = 0
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        for row in getattr(module, list_name):
                            actual, _ = replace_observation(row, shapes)
                            ordinary_rows += 1
                            for key in totals:
                                totals[key] += actual[key]
                                maxima[key] = max(maxima[key], actual[key])
                    require(ordinary_rows == 6050 and maxima == inner_report["optimized_maximum"],
                            "all6050 ordinary rows, complete chronological events and actual maxima checked")
                    corpus = module.CORPUS_OBSERVATIONS
                    require(all(row["offset"] == 0 for row in corpus) and len({row["case"] for row in corpus}) == 3328 and
                            {entry: sum(row["entry"] == entry for row in corpus) for entry in export_names} ==
                            selection["planned_corpus_per_export"], "original unique corpus and exact per-entry totals")
                    for entry in export_names:
                        visited = {name.split(":", 1)[1] for row in corpus if row["entry"] == entry
                                   for name in row["actual_interpreter"]["block_visits"]}
                        require(visited == {block["name"] for block in shapes[entry]["block_costs"]},
                                "actual original corpus visits every frozen block")
                    literal_raw, _ = stable(root / "tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt")
                    literal_tree = ast.parse(literal_raw.decode("ascii"))
                    assignments = [node.value for node in literal_tree.body if isinstance(node, ast.Assign) and
                                   len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "GOLDENS"]
                    require(len(assignments) == 1, "one exact original GOLDENS assignment")
                    literals = ast.literal_eval(assignments[0])
                    require(type(literals) is tuple and len(literals) == 128, "128 original complete literal facts")
                    for index, fact in enumerate(literals):
                        entry, label, before_hex, packed_do, packed_nm, nbits, result, extent, after_hex = fact
                        for offset in range(8):
                            row = module.GOLDEN_OBSERVATIONS[index * 8 + offset]
                            actual_tuple = (row["entry"], label, row["arena_before"], row["packed_dst_old"],
                                            row["packed_new_mask"], row["raw_nbits"], row["return_u64"], extent, row["arena_after"])
                            _, _, facts = replace_mathematics(bytes.fromhex(before_hex), packed_do, packed_nm, nbits,
                                                             32 if entry == export_names[0] else 64)
                            require(actual_tuple == fact and extent == (facts["required_bytes"] if facts["admitted"] else None) and
                                    row["case"] == "literal/" + label and row["offset"] == offset,
                                    "all1024 ordered nine-field literal/offset observations")
                    mutant_labels, interrupted = [], []
                    for row, plan in zip(module.MUTANT_OBSERVATIONS, selection["mutation_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {"label", "entry", "expected_exception", "observation"} and
                                row["entry"] == descriptor["entry"] and row["label"] == descriptor["label"] and
                                type(row["expected_exception"]) is bool and row["expected_exception"] == descriptor["expected_exception"],
                                "actual original mutant wrapper and exact exception flag")
                        observed = row["observation"]
                        require(observed["entry"] == row["entry"] and observed["case"] == row["label"] and
                                observed["arena_before"] == descriptor["initial_hex"] and
                                all(observed[name] == int(descriptor[name]) for name in ("packed_dst_old", "packed_new_mask", "raw_nbits")) and
                                observed["offset"] == 0, "unchanged original mutation carriers and whole arena")
                        actual, _ = replace_observation(observed, shapes, mathematical=False,
                                                       interrupted="checked shift range" if row["expected_exception"] else None)
                        if row["expected_exception"]:
                            interrupted.append({"kind": "checked-shift", "entry": row["entry"], "label": row["label"]})
                        else:
                            require((str(observed["return_u64"]), observed["arena_after"]) ==
                                    (descriptor["mutant_status"], descriptor["mutant_after_hex"]) and
                                    (str(observed["expected_return_u64"]), bytes.fromhex(observed["expected_output_root_after"])[32:-32].hex()) ==
                                    (descriptor["original_status"], descriptor["original_after_hex"]) and
                                    (observed["return_u64"], observed["output_root_after"]) !=
                                    (observed["expected_return_u64"], observed["expected_output_root_after"]),
                                    "all48 value mutants have their exact declared complete differing result")
                            for key in totals:
                                totals[key] += actual[key]
                        mutant_labels.append((row["entry"], row["label"]))
                    require(len(mutant_labels) == len(set(mutant_labels)) == 50 and len(interrupted) == 2,
                            "48 numeric and2 checked-shift original witnesses retained")
                    for row, plan in zip(module.PARSER_OBSERVATIONS, selection["parser_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {"label", "entry", "source_identity", "error"} and
                                row["label"] == descriptor["label"] and row["entry"] == descriptor["entry"] and
                                row["source_identity"] == {key: plan["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")} and
                                type(row["error"]) is str and descriptor["expected_message"] in row["error"],
                                "all32 exact original malformed-source identities and refusal messages")
                    fixed_observer_labels = {
                        "unknown-entry", "nontext-case", "exception", "instructions-bool", "blocks-float",
                        "return-bool", "frames-bool", "loads-dict", "stores-tuple", "events-dict",
                        "events-missing", "states-dict", "visits-bool"}
                    expected_observer_labels = fixed_observer_labels | {
                        field + "/" + kind for field in
                        ("packed_dst_old", "packed_new_mask", "raw_nbits", "offset", "return_u64", "expected_return_u64")
                        for kind in ("bool", "float")} | {
                        field + "/" + kind for field in
                        ("arena_before", "arena_after", "output_root_before", "output_root_after", "expected_output_root_after")
                        for kind in ("truncated", "whitespace")}
                    baselines = {}
                    for entry in export_names:
                        rows = [row for row in module.PROPERTY_OBSERVATIONS
                                if row["entry"] == entry and row["case"] == "observer-baseline"]
                        require(len(rows) == 1, "one retained original strict observer baseline per entry")
                        baselines[entry] = rows[0]
                    refusal_counts, observer_labels, raw_bad, arena_bad, event_bad, container_bad = {}, {}, {}, {}, {}, {}
                    pin_seen, fuel_seen = set(), set()
                    pins = {pin["path"]: pin for pin in selection["author_pins"]}
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and type(row.get("kind")) is str, "original refusal kind")
                        kind = row["kind"]
                        refusal_counts[kind] = refusal_counts.get(kind, 0) + 1
                        require(type(row.get("error", "")) is str, "refusal error text when present")
                        if kind == "typed-carrier-refusal":
                            require(set(row) == {"kind", "entry", "argument_index", "value_type", "value", "error"} and
                                    row["entry"] in export_names and type(row["argument_index"]) is int and
                                    1 <= row["argument_index"] <= 3 and type(row["value_type"]) is str and
                                    type(row["value"]) is str and row["error"], "exact original invalid scalar record")
                            raw_bad.setdefault((row["entry"], row["argument_index"]), []).append((row["value_type"], row["value"]))
                        elif kind == "typed-root-refusal":
                            require(set(row) == {"kind", "entry", "value_type", "error"} and
                                    row["entry"] in export_names and type(row["value_type"]) is str and row["error"],
                                    "exact original invalid root record")
                            arena_bad.setdefault(row["entry"], []).append(row["value_type"])
                        elif kind == "actual-fuel-exception":
                            require(set(row) == {"kind", "limit", "observation"} and row["limit"] in ("instructions", "blocks"),
                                    "exact admitted original instruction/block fuel record")
                            observed = row["observation"]
                            _, facts = replace_observation(observed, shapes, mathematical=False,
                                interrupted="instruction fuel" if row["limit"] == "instructions" else "block fuel")
                            entry = observed["entry"]
                            require((entry, row["limit"]) not in fuel_seen and observed["case"] == "controlled-fuel" and
                                    observed["arena_before"] == bytes((61 + 37 * i + (i * i) % 251) & 255 for i in range(128)).hex() and
                                    observed["packed_dst_old"] == (24 << 32) and
                                    observed["packed_new_mask"] == 48 | (72 << 32) and
                                    observed["raw_nbits"] == (33 if entry == export_names[0] else 65) and observed["offset"] == 0 and
                                    facts["admitted"], "four fixed original no-access interrupted witnesses")
                            fuel_seen.add((entry, row["limit"]))
                            interrupted.append({"kind": row["limit"] + "-fuel", "entry": entry})
                        elif kind == "observer-refusal":
                            require(set(row) == {"kind", "entry", "mutation", "error"} and
                                    row["entry"] in export_names and row["mutation"] in expected_observer_labels and row["error"],
                                    "every original strict observer negative label")
                            negative = replace_negative_observation(baselines[row["entry"]], row["mutation"])
                            rejected = False
                            try:
                                replace_observation(negative, shapes)
                            except (ValueError, TypeError):
                                rejected = True
                            require(rejected, "independent evidence reader rejects the same reconstructed original negative data")
                            observer_labels.setdefault(row["entry"], []).append(row["mutation"])
                        elif kind == "observer-event-refusal":
                            require(set(row) == {"kind", "entry", "field", "value_type", "error"} and
                                    row["entry"] in export_names and row["field"] in ("loads", "stores", "memory_events") and
                                    row["value_type"] in ("bool", "float") and row["error"], "exact event-carrier rejection")
                            negative = copy.deepcopy(baselines[row["entry"]])
                            at = 0 if row["field"] == "stores" else 1
                            event = list(negative["actual_interpreter"][row["field"]][0])
                            event[at] = False if row["value_type"] == "bool" else 0.0
                            negative["actual_interpreter"][row["field"]][0] = tuple(event)
                            rejected = False
                            try:
                                replace_observation(negative, shapes)
                            except (ValueError, TypeError):
                                rejected = True
                            require(rejected, "independent reader preserves strict event-index rejection")
                            event_bad.setdefault(row["entry"], []).append((row["field"], row["value_type"]))
                        elif kind == "observer-container-refusal":
                            require(set(row) == {"kind", "entry", "value_type", "error"} and row["entry"] in export_names and
                                    row["value_type"] in ("dict", "str", "list", "tuple") and row["error"],
                                    "four original empty container rejections per entry")
                            containers = {"dict": {}, "str": "", "list": [], "tuple": ()}
                            rejected = False
                            try:
                                replace_observation(containers[row["value_type"]], shapes)
                            except (ValueError, TypeError):
                                rejected = True
                            require(rejected, "independent reader rejects original empty container")
                            container_bad.setdefault(row["entry"], []).append(row["value_type"])
                        elif kind == "pin-refusal":
                            require(set(row) == {"kind", "path", "mutation", "content_identity", "error"} and
                                    row["path"] in pins and row["mutation"] in ("bytes", "mode", "boolean-mode", "boolean-size") and
                                    (row["path"], row["mutation"]) not in pin_seen and row["error"],
                                    "all42 original data-pin four-way rejections")
                            raw, pin = stable(root / row["path"])
                            require(pin == {key: pins[row["path"]][key] for key in FIELDS}, "original pin remains exact")
                            content = ((bytes((raw[0] ^ 1,)) + raw[1:]) if raw else b"x") if row["mutation"] == "bytes" else raw
                            wanted = identity(content, pin["mode"])
                            require(row["content_identity"] == {key: wanted[key] for key in ("bytes", "sha256", "git_blob")},
                                    "full original content identity of each pin refusal")
                            pin_seen.add((row["path"], row["mutation"]))
                        else:
                            raise ValueError("unknown refusal family")
                    require(refusal_counts == selection["planned_refusal_counts"] == {
                        "typed-carrier-refusal": 42, "typed-root-refusal": 8, "actual-fuel-exception": 4,
                        "observer-refusal": 70, "observer-event-refusal": 12, "observer-container-refusal": 8, "pin-refusal": 168},
                        "all312 original refusal records")
                    for entry in export_names:
                        wanted_raw = [("bool", "True"), ("bool", "False"), ("float", "1.0"), ("int", "-1"),
                                      ("int", "18446744073709551616"), ("str", "'1'"), ("NoneType", "None")]
                        require(all(raw_bad.get((entry, index)) == wanted_raw for index in range(1, 4)) and
                                arena_bad.get(entry) == ["bytes", "list", "memoryview", "int"] and
                                set(observer_labels.get(entry, [])) == expected_observer_labels and len(observer_labels[entry]) == 35 and
                                event_bad.get(entry) == [(field, kind) for field in ("loads", "stores", "memory_events")
                                                         for kind in ("bool", "float")] and
                                container_bad.get(entry) == ["dict", "str", "list", "tuple"],
                                "complete exact ordered raw/root/observer/event/container rejection families")
                    require(len(pin_seen) == 168 and fuel_seen == {(entry, kind) for entry in export_names
                            for kind in ("instructions", "blocks")} and len(interrupted) == 6,
                            "all original pin witnesses and two instruction/two block/two checked-shift nonreturns")
                    # The original VM charges before testing limits. Instruction fuel1 charges2 instructions/1block;
                    # block fuel1 charges the full4-instruction start block and the rejected second block.
                    # Each checked shift stops at decode instruction4 after start4/count5/bit_cap3.
                    nonreturn = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}
                    for entry in export_names:
                        costs = {block["name"]: block["instructions"] for block in shapes[entry]["block_costs"]}
                        require(costs["start"] == 4 and costs["count"] == 5 and costs["bit_cap"] == 3,
                                "exact fixed instruction prefixes for original controlled nonreturns")
                        nonreturn["instructions"] += 2 + costs["start"] + costs["start"] + costs["count"] + costs["bit_cap"] + 4
                        nonreturn["blocks"] += 1 + 2 + 4
                    require(nonreturn == {"instructions": 44, "blocks": 14, "loads": 0, "stores": 0},
                            "six original pre-access nonreturn charges; never fabricate missing returns")
                    for key in totals:
                        totals[key] += nonreturn[key]
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and
                            all(value == 0 for value in replace_counter_delta(counters, counters).values()) and
                            selection["planned_counter_subset"] == {"parses": 83, "calls": 6104, "returns": 6098, "internal_calls": 0} and
                            all(counters[name] == value for name, value in selection["planned_counter_subset"].items()) and
                            all(counters[name] == totals[name] for name in totals) and
                            counters["calls"] - counters["returns"] == len(interrupted),
                            "all actual original counters close against returned event records plus six exact nonreturn prefixes")
                    report.update({
                        "actual_observation_counts": actual_counts, "ordinary_existing_rows_inspected": ordinary_rows,
                        "ordinary_and_mutant_counter_totals": totals, "actual_maximum_ordinary_path": maxima,
                        "literal_facts": 128, "literal_source_offsets": list(range(8)),
                        "vm_counters": counters, "vm_calls_minus_returns": 6,
                        "actual_refusal_counts": refusal_counts, "controlled_nonreturn_entries": interrupted,
                        "original_nonreturn_counter_contribution": nonreturn,
                        "numeric_and_checked_shift_mutant_labels": mutant_labels,
                        "component_block_limit": {"parent": 40, "candidate": 40, "actual_per_function": [21, 26]},
                        "counter_scope": "Original six lists and original COUNTERS remain unchanged. All6050 ordinary records "
                                         "and48 completed mutants contribute complete measured events; the two instruction-fuel, "
                                         "two block-fuel and two checked-shift calls return no result. "
                                         "No project parser, oracle, validator, test or VM is rerun. "
                                         "The outer reader checks the chronological memory stream and full word RHS barrier."})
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
