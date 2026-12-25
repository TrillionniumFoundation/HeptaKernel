#!/usr/bin/env python3
"""One isolated two-root readonly bitmap-bitremap suite; complete original streams and transitive counters."""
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
MODULE = "test_linux_bitmap_bitremap_v1"
SELECTION_SHA256 = "fcfe9af152f259eef4b1448b1263cb2ada311c3059a44122d106b62db6eaf503"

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

def bitremap_mathematics(old, new, raw_oldbit, raw_bits, width):
    """Private per-bit rank/selection over complete stable captured values; no project imports."""
    require(type(old) is bytes and type(new) is bytes and width in (32, 64), "two complete captured values")
    require(all(type(value) is int and 0 <= value < (1 << 64)
                for value in (raw_oldbit, raw_bits)), "two exact raw-u64 words")
    pos, count = raw_oldbit & ((1 << 32) - 1), raw_bits & ((1 << 32) - 1)
    signed_pos = pos if pos < (1 << 31) else pos - (1 << 32)
    signed_count = count if count < (1 << 31) else count - (1 << 32)
    identity_word, invalid = signed_pos & ((1 << 64) - 1), (1 << 64) - 22
    new_extent = ((count + width - 1) // width) * (width // 8)
    old_extent = ((pos // width) + 1) * (width // 8) if pos < count else 0
    facts = {"word_bits": width, "old_length": len(old), "new_length": len(new),
             "oldbit_low32": pos, "oldbit_signed32": signed_pos,
             "bits_low32": count, "bits_signed32": signed_count,
             "identity_u64": identity_word, "new_required_bytes": new_extent,
             "old_target_required_bytes": old_extent, "admitted": False,
             "reason": None, "weight_new": None, "rank_old": None,
             "selected_ordinal": None, "selected_bit": None}
    for refused, reason in ((len(old) > 4096, "old-capture-cap"),
                            (len(new) > 4096, "new-capture-cap"),
                            (not 0 <= signed_count <= 32768, "bits-domain"),
                            (new_extent > len(new), "new-extent")):
        if refused:
            facts["reason"] = reason
            return invalid, old, new, facts
    # Complete new weight is computed before inspecting any old data.
    positions = [bit for bit in range(count) if (new[bit // 8] >> (bit % 8)) & 1]
    weight = len(positions)
    facts["weight_new"] = weight
    if pos >= count:
        facts.update(admitted=True, rank_old=-1)
        return identity_word, old, new, facts
    if old_extent > len(old):
        facts["reason"] = "old-target-extent"
        return invalid, old, new, facts
    if not ((old[pos // 8] >> (pos % 8)) & 1):
        facts.update(admitted=True, rank_old=-1)
        return identity_word, old, new, facts
    # This prefix is required even when the already computed new weight is zero.
    rank = sum((old[bit // 8] >> (bit % 8)) & 1 for bit in range(pos))
    facts.update(admitted=True, rank_old=rank)
    if weight == 0:
        return identity_word, old, new, facts
    ordinal = rank % weight
    selected = positions[ordinal]
    facts.update(selected_ordinal=ordinal, selected_bit=selected)
    return selected, old, new, facts

def bitremap_path(entry, old, new, raw_oldbit, raw_bits, shapes):
    """Closed-form phase visits and access order, independent of VM execution."""
    facts = bitremap_mathematics(old, new, raw_oldbit, raw_bits, 32 if entry.endswith("32_v1") else 64)[3]
    width, pos, count = facts["word_bits"], facts["oldbit_low32"], facts["bits_low32"]
    unit = width // 8
    visits, loads = {}, []
    internal_calls, frames = 1, 2
    engine, counter = "bitmap_bitremap_engine", "bitmap_bitremap_count"
    ranker, packer, selector = "bitmap_bitremap_rank", "bitmap_bitremap_pack", "bitmap_bitremap_select"
    def visit(function, block, number=1):
        if number:
            key = function + ":" + block
            visits[key] = visits.get(key, 0) + number
    def finish():
        instructions = sum(number * shapes[function]["block_costs"][block]
                           for key, number in visits.items()
                           for function, block in (key.split(":", 1),))
        return {"instructions": instructions, "blocks": sum(visits.values()),
                "loads": loads, "stores": [], "block_visits": visits,
                "internal_calls": internal_calls, "active_frames_max": frames}
    def identity_path():
        visit(engine, "identity")
        visit(engine, "negative" if pos >= (1 << 31) else "positive")
        return finish()
    def count_phase(root, begin, ceiling, bits):
        visit(counter, "start")
        visit(counter, "bounds")
        stop = min(bits, ceiling * 8)
        if begin * 8 >= stop:
            visit(counter, "empty")
            return
        visit(counter, "initialize")
        whole, tail = stop // 8, stop % 8
        chunks, remaining = divmod(whole - begin, 16)
        for index in range(8):
            visit(counter, "fast" + str(index), chunks)
        visit(counter, "remainder_gate")
        visit(counter, "remainder", remaining)
        visit(counter, "tail_gate")
        visit(counter, "tail" if tail else "finish")
        data = old if root == 0 else new
        loads.extend((counter, root, at, data[at]) for at in range(begin, (stop + 7) // 8))
    visit(entry, "start")
    visit(engine, "start")
    if len(old) > 4096:
        visit(engine, "invalid")
        return finish()
    visit(engine, "new_cap")
    if len(new) > 4096:
        visit(engine, "invalid")
        return finish()
    visit(engine, "normalize")
    if count > 32768:
        visit(engine, "invalid")
        return finish()
    visit(engine, "zero_check")
    if count == 0:
        return identity_path()
    visit(engine, "new_extent")
    if ((count + width - 1) // width) * unit > len(new):
        visit(engine, "invalid")
        return finish()
    frames = 4
    for index in range(4):
        visit(engine, "summaries" + str(index))
    for pack in range(8):
        internal_calls += 1
        visit(packer, "start")
        visit(packer, "finish")
        for group in range(4):
            internal_calls += 1
            count_phase(1, pack * 512 + group * 128, pack * 512 + (group + 1) * 128, count)
    visit(engine, "weight0")
    visit(engine, "weight1")
    visit(engine, "rank")
    internal_calls += 1
    visit(ranker, "start")
    if pos >= count:
        visit(ranker, "not_set")
        visit(engine, "identity_test")
        return identity_path()
    visit(ranker, "extent")
    if ((pos // width) + 1) * unit > len(old):
        visit(ranker, "invalid")
        visit(engine, "invalid")
        return finish()
    visit(ranker, "initialize")
    visit(ranker, "target", unit)
    visit(ranker, "test")
    first = (pos // width) * unit
    loads.extend((ranker, 0, at, old[at]) for at in range(first, first + unit))
    if not ((old[pos // 8] >> (pos % 8)) & 1):
        visit(ranker, "not_set")
        visit(engine, "identity_test")
        return identity_path()
    visit(ranker, "prefix")
    internal_calls += 1
    count_phase(0, 0, 4096, pos)
    visit(engine, "identity_test")
    visit(engine, "weight_test")
    if facts["weight_new"] == 0:
        return identity_path()
    selected = facts["selected_bit"]
    if type(selected) is not int or not 0 <= selected < count:
        raise ValueError("stable weight guarantees a present ordinal")
    visit(engine, "ordinal")
    at, bit = divmod(selected, 8)
    chunk, group, begin = at // 512, (at // 128) % 4, (at // 128) * 128
    for index in range(chunk + 1):
        visit(engine, "locate" + str(index))
    visit(engine, "selected")
    internal_calls += 1
    visit(selector, "start")
    visit(selector, "group", group + 1)
    visit(selector, "extent")
    visit(selector, "initialize")
    prior, partial = at - begin, at == count // 8
    visit(selector, "byte", prior + (0 if partial else 1))
    visit(selector, "advance", prior)
    if partial:
        for block in ("partial_guard", "partial_bits", "partial"):
            visit(selector, block)
    loads.extend((selector, 1, index, new[index]) for index in range(begin, at + 1))
    visit(selector, "bit_initialize")
    lower_set = sum((new[at] >> lower) & 1 for lower in range(bit))
    visit(selector, "bit_loop", bit + 1)
    visit(selector, "bit_rank", lower_set + 1)
    visit(selector, "bit_decrement", lower_set)
    visit(selector, "bit_advance", bit)
    visit(selector, "position")
    return finish()

def bitremap_counter_delta(before, after):
    fields = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    require(type(before) is dict and type(after) is dict and set(before) == set(after) == fields and
            all(type(before[key]) is int and type(after[key]) is int and 0 <= before[key] <= after[key]
                for key in fields), "exact complete monotonic original counters")
    return {key: after[key] - before[key] for key in fields}

def bitremap_observation(row, shapes, *, mathematical=True, interrupted=None):
    """Data-only independent arithmetic, complete root/access/counter and typed trace checks."""
    fields = {"case", "entry", "case_ordinal", "offset", "readonly_alias", "raw_oldbit", "raw_bits",
              "old_before", "new_before", "old_after", "new_after",
              "old_root_before", "new_root_before", "old_root_after", "new_root_after",
              "expected_old_root_after", "expected_new_root_after", "return_u64", "expected_return_u64",
              "expected_admitted", "expected_reason", "exception", "actual_interpreter", "counter_delta"}
    exports = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
    require(type(row) is dict and set(row) == fields and type(row["case"]) is str and
            type(row["entry"]) is str and row["entry"] in exports, "exact original two-root observation")
    require(row["case_ordinal"] is None or (type(row["case_ordinal"]) is int and row["case_ordinal"] >= 0),
            "exact original corpus ordinal")
    require(type(row["offset"]) is int and 0 <= row["offset"] <= 7 and
            type(row["readonly_alias"]) is bool and
            all(type(row[key]) is int and 0 <= row[key] < (1 << 64) for key in ("raw_oldbit", "raw_bits")),
            "original offset, alias and both full raw-u64 words")
    decoded = {}
    for name in ("old_before", "new_before", "old_after", "new_after",
                 "old_root_before", "new_root_before", "old_root_after", "new_root_after",
                 "expected_old_root_after", "expected_new_root_after"):
        require(type(row[name]) is str, "exact full hex string")
        data = bytes.fromhex(row[name])
        require(data.hex() == row[name], "canonical lower-case complete hex")
        decoded[name] = data
    old, new = decoded["old_before"], decoded["new_before"]
    require(len(old) <= 4097 and len(new) <= 4097 and
            (not row["readonly_alias"] or old == new), "complete captures including cap-plus-one and stable aliases")
    result, old_after, new_after, facts = bitremap_mathematics(
        old, new, row["raw_oldbit"], row["raw_bits"], 32 if row["entry"] == exports[0] else 64)
    require(type(row["expected_return_u64"]) is int and row["expected_return_u64"] == result and
            type(row["expected_admitted"]) is bool and row["expected_admitted"] is facts["admitted"] and
            (row["expected_reason"] is None or type(row["expected_reason"]) is str) and
            row["expected_reason"] == facts["reason"], "independent mathematical result and exact admission")
    for name, value, after in (("old", old, old_after), ("new", new, new_after)):
        whole = b"\xc7" * (32 + row["offset"]) + value + b"\x59" * 32
        require(value == after == decoded[name + "_after"] and
                decoded[name + "_root_before"] == whole == decoded[name + "_root_after"] ==
                decoded["expected_" + name + "_root_after"], "both complete readonly roots and every guard byte")
    delta = row["counter_delta"]
    keys = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    require(type(delta) is dict and set(delta) == keys and
            all(type(value) is int and value >= 0 for value in delta.values()) and
            delta["parses"] == 0 and delta["calls"] == 1 and delta["stores"] == 0,
            "complete original per-call counter delta")
    if interrupted is not None:
        require(type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                row["exception"]["type"] == "ValueError" and type(row["exception"]["message"]) is str and
                interrupted in row["exception"]["message"] and row["return_u64"] is None and
                row["actual_interpreter"] is None and delta["returns"] == 0,
                "original controlled nonreturn with its charged prefix")
        return delta, facts
    require(row["exception"] is None and type(row["return_u64"]) is int and
            0 <= row["return_u64"] < (1 << 64), "completed exact u64 return")
    actual = row["actual_interpreter"]
    vm_keys = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
    require(type(actual) is dict and set(actual) in (vm_keys, vm_keys | {"block_states"}) and
            type(actual["return"]) is int and actual["return"] == row["return_u64"] and
            all(type(actual[key]) is int for key in ("instructions", "blocks", "active_frames_max")) and
            0 < actual["instructions"] <= 65536 and 0 < actual["blocks"] <= 8192 and
            1 <= actual["active_frames_max"] <= 4, "complete original VM result and unchanged fuel/frame bounds")
    visits = actual["block_visits"]
    require(type(visits) is dict and visits and all(
        type(key) is str and key.count(":") == 1 and key.split(":")[0] in shapes and
        key.split(":")[1] in shapes[key.split(":")[0]]["block_costs"] and
        type(value) is int and value > 0 for key, value in visits.items()), "all original block visit keys and exact counts")
    measured_ir = sum(number * shapes[function]["block_costs"][block]
                      for key, number in visits.items() for function, block in (key.split(":"),))
    measured_calls = sum(number * len(shapes[function]["call_sites"][block])
                         for key, number in visits.items() for function, block in (key.split(":"),))
    require(sum(visits.values()) == actual["blocks"] and measured_ir == actual["instructions"],
            "complete measured block/IR census")
    loads, stores = actual["loads"], actual["stores"]
    require(type(loads) is list and type(stores) is list and stores == [] and all(
        type(item) is tuple and len(item) == 4 and type(item[0]) is str and item[0] in shapes and
        all(type(value) is int for value in item[1:]) and item[1] in (0, 1) and
        0 <= item[2] < len((old, new)[item[1]]) and 0 <= item[3] < 256 and
        item[3] == (old, new)[item[1]][item[2]] for item in loads),
        "all exact function/root/offset/value byte loads and strict empty store list")
    require(delta == {"parses": 0, "calls": 1, "returns": 1, "instructions": measured_ir,
                      "blocks": actual["blocks"], "internal_calls": measured_calls,
                      "loads": len(loads), "stores": 0}, "all original per-call counters close")
    if mathematical:
        plan = bitremap_path(row["entry"], old, new, row["raw_oldbit"], row["raw_bits"], shapes)
        require(row["return_u64"] == result and
                all(actual[key] == plan[key] for key in ("instructions", "blocks", "active_frames_max",
                                                        "block_visits", "loads", "stores")) and
                delta["internal_calls"] == plan["internal_calls"],
                "complete independent w-before-n-before-select schedule, arithmetic and every ordered byte load")
    if "block_states" in actual:
        states = actual["block_states"]
        require(type(states) is list and len(states) == actual["blocks"], "complete optional trace container")
        census = {}
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"} and
                    type(state["block"]) is str and state["block"] in visits and
                    type(state["scalars"]) is dict, "exact original block trace fields")
            function, block = state["block"].split(":")
            types = {name: typ for name, typ in shapes[function]["block_parameters"][block]
                     if typ not in ("readbuf", "mutbuf")}
            require(set(state["scalars"]) == set(types) and all(type(value) is int and
                    0 <= value <= {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1,
                                   "u8": 255, "bool": 1}[types[name]]
                    for name, value in state["scalars"].items()),
                    "every original typed scalar trace value")
            census[state["block"]] = census.get(state["block"], 0) + 1
        require(census == visits and states[0]["block"] == row["entry"] + ":start", "whole trace census and entry")
    return delta, facts

def bitremap_negative_observations(original):
    entry = original["entry"]
    MASK64 = (1 << 64) - 1
    def field(name, value):
        return lambda row: row.__setitem__(name, value)
    changes = [
        ("case-bool", field("case", False)),
        ("entry-unknown", field("entry", "native_linux_bitmap_bitremap128_v1")),
        ("ordinal-bool", field("case_ordinal", True)),
        ("ordinal-float", field("case_ordinal", 0.0)),
        ("offset-bool", field("offset", False)),
        ("offset-float", field("offset", 0.0)),
        ("alias-integer", field("readonly_alias", 0)),
        ("alias-different-captures", field("readonly_alias", True)),
        ("return-bool", field("return_u64", False)),
        ("return-float", field("return_u64", float(original["return_u64"]))),
        ("expected-return-bool", field("expected_return_u64", False)),
        ("expected-return-float", field("expected_return_u64", float(original["expected_return_u64"]))),
        ("admitted-integer", field("expected_admitted", 1)),
        ("reason-empty", field("expected_reason", "")),
        ("exception-dict", field("exception", {})),
        ("vm-list", field("actual_interpreter", [])),
        ("vm-empty", field("actual_interpreter", {})),
        ("vm-return-bool", lambda row: row["actual_interpreter"].__setitem__("return", False)),
        ("vm-return-float", lambda row: row["actual_interpreter"].__setitem__("return", float(row["return_u64"]))),
        ("frame-bool", lambda row: row["actual_interpreter"].__setitem__("active_frames_max", True)),
        ("instructions-bool", lambda row: row["actual_interpreter"].__setitem__("instructions", True)),
        ("blocks-float", lambda row: row["actual_interpreter"].__setitem__("blocks", float(row["actual_interpreter"]["blocks"]))),
        ("loads-dict", lambda row: row["actual_interpreter"].__setitem__("loads", {})),
        ("stores-string", lambda row: row["actual_interpreter"].__setitem__("stores", "")),
        ("visits-list", lambda row: row["actual_interpreter"].__setitem__("block_visits", [])),
        ("visit-count-bool", lambda row: row["actual_interpreter"]["block_visits"].__setitem__(entry + ":start", True)),
        ("trace-dict", lambda row: row["actual_interpreter"].__setitem__("block_states", {})),
        ("trace-scalar-bool", lambda row: row["actual_interpreter"]["block_states"][0]["scalars"].__setitem__("start_raw_pos", False)),
        ("load-root-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], True, 0, row["actual_interpreter"]["loads"][0][3]))),
        ("load-offset-float", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], 1, 0.0, row["actual_interpreter"]["loads"][0][3]))),
        ("load-value-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], 1, 0, False))),
        ("load-container-list", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, list(row["actual_interpreter"]["loads"][0]))),
        ("load-order", lambda row: row["actual_interpreter"]["loads"].reverse()),
        ("delta-bool", lambda row: row["counter_delta"].__setitem__("instructions", True)),
        ("delta-extra", lambda row: row["counter_delta"].__setitem__("extra", 0)),
        ("extra-field", field("unexpected", 0)),
        ("missing-field", lambda row: row.pop("counter_delta")),
    ]
    for name in ("raw_oldbit", "raw_bits"):
        changes.extend(((name + "/bool", field(name, True)),
                        (name + "/float", field(name, float(original[name]))),
                        (name + "/negative", field(name, -1)),
                        (name + "/wide", field(name, MASK64 + 1))))
    for name in ("old_before", "new_before", "old_after", "new_after",
                 "old_root_before", "new_root_before", "old_root_after", "new_root_after",
                 "expected_old_root_after", "expected_new_root_after"):
        changes.extend(((name + "/uppercase", field(name, original[name].upper())),
                        (name + "/nonhex", field(name, "zz")),
                        (name + "/truncated", field(name, original[name][:-2]))))
    require(len(changes) == 75 and len({label for label, _ in changes}) == 75, "75 exact original negative transformations")
    result = {}
    for label, mutate in changes:
        changed = copy.deepcopy(original)
        mutate(changed)
        result[label] = changed
    return result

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
    require(len(expected) == len(selection["files"]) == 65, "exact65 declarations")
    require(inputs["schema"] == "heptakernel.linux-bitmap-bitremap-v1-source-inputs.v1" and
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
    report = {"schema": "heptakernel.linux-bitmap-bitremap-v1-source-audit.v1",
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
                sys.argv = [str(root / "tests/test_linux_bitmap_bitremap_v1.py"), "--output", str(suite_output)]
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
                    require(inner_report["schema"] == "heptakernel.linux-bitmap-bitremap-v1-source-controls.v1",
                            "actual original pos-to-ord suite report schema")
                    for key in ("source_inputs_before", "source_inputs_after"):
                        rows = inner_report[key]
                        mapping = {row["path"]: {field: row[field] for field in FIELDS} for row in rows}
                        require(type(rows) is list and len(rows) == len(mapping) == 65 and mapping == expected,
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
                        "corpus": 4554, "goldens": 1024, "properties": 1396, "mutants": 36,
                        "parser-refusals": 32, "python-observer-pin-refusals": 441},
                        "all six complete original lists without regenerated observations")
                    export_names = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
                    require(tuple(module.EXPORTS) == tuple(selection["export_order"]) == export_names,
                            "two exact ordered public readonly exports")
                    shapes = {row["entry"]: row for row in selection["hia_static_census"]["functions"]}
                    require(len(shapes) == 7 and set(export_names) <= set(shapes), "seven original complete function graphs")
                    upper = {"32": {"instructions": 64878, "blocks": 4651, "loads": 8324, "stores": 0},
                             "64": {"instructions": 64910, "blocks": 4655, "loads": 8328, "stores": 0}}
                    require(inner_report["corpus_per_entry"] == selection["planned_corpus_per_export"] ==
                            {entry: 2277 for entry in export_names} and inner_report["literal_vectors"] == 128 and
                            inner_report["literal_fields"] == 11 and inner_report["semantic_mutants"] == 36 and
                            inner_report["parser_refusals"] == 32 and inner_report["corpus_cases"] == 4554 and
                            inner_report["corpus_alignment_offset"] == 0 and inner_report["alignment_offsets"] == list(range(8)) and
                            inner_report["original_duplicate_ordinals_retained"] is True and
                            inner_report["public_exports"] == list(export_names) and inner_report["word_profiles"] == [32, 64] and
                            inner_report["instruction_fuel"] == 65536 and inner_report["block_fuel"] == 8192 and
                            inner_report["maximum_active_frames"] == 4 and inner_report["optimized_maximum"] == upper and
                            inner_report["max_captured_bytes_per_root"] == 4096 and inner_report["readonly_roots"] == 2 and
                            inner_report["max_bitmap_bits"] == 32768 and inner_report["admitted_expected_exceptions"] ==
                            {"fuel": 4, "checked_shift_mutants": 2, "checked_remainder_mutants": 2} and
                            inner_report["nonreturn_counter_contributions"] ==
                            {"instructions": 1294, "blocks": 268, "loads": 2, "internal_calls": 84},
                            "actual original two-root domain,11-field facts and unchanged transitive budgets")
                    require(inner_report["alias_contract"] ==
                            "Two complete stable readonly captures may alias; both original roots and guards are retained unchanged." and
                            inner_report["zero_bits_contract"] ==
                            "Both capture caps and signed count domain precede zero; zero returns sign-extended oldbit with no byte reads." and
                            inner_report["sequence_contract"] ==
                            "New weight always precedes old position and prefix rank, including when new weight is zero." and
                            inner_report["raw_carriers"] ==
                            "Two complete original u64 words, each normalized independently to C int low32.",
                            "actual original sequence and C int normalization declarations")
                    totals = {key: 0 for key in ("calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores")}
                    maxima = {width: {key: 0 for key in ("instructions", "blocks", "loads", "stores")} for width in ("32", "64")}
                    ordinary_rows = 0
                    for list_name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS"):
                        for row in getattr(module, list_name):
                            delta, facts = bitremap_observation(row, shapes)
                            ordinary_rows += 1
                            for key in totals:
                                totals[key] += delta[key]
                            for key in maxima[str(facts["word_bits"])]:
                                maxima[str(facts["word_bits"])][key] = max(maxima[str(facts["word_bits"])][key], delta[key])
                    require(ordinary_rows == 6974 and maxima == upper,
                            "6974 ordinary records; separate measured coordinate maxima, not one fictitious combined witness")
                    corpus = module.CORPUS_OBSERVATIONS
                    require(all(row["offset"] == 0 and row["case_ordinal"] == index for index, row in enumerate(corpus)) and
                            {entry: sum(row["entry"] == entry for row in corpus) for entry in export_names} ==
                            selection["planned_corpus_per_export"],
                            "all4554 original ordinals and deliberate duplicate labels retained")
                    for entry in export_names:
                        duplicate = [row for row in corpus if row["entry"] == entry and
                                     row["case"].endswith("intentional-identical-duplicate")]
                        require(len(duplicate) == 4 and all(
                            {key: value for key, value in row.items() if key != "case_ordinal"} ==
                            {key: value for key, value in duplicate[0].items() if key != "case_ordinal"}
                            for row in duplicate), "four complete identical original cases with distinct ordinals")
                    require(sum(8 * (len(bytes.fromhex(row["old_before"])) + len(bytes.fromhex(row["new_before"]))) + 1080
                                for row in corpus) == 24935296, "complete eight-offset two-root census, including refusals")
                    literal_raw, _ = stable(root / "tests/fixtures/linux_bitmap_bitremap_v1/literal-goldens.py.txt")
                    assignments = [node.value for node in ast.parse(literal_raw.decode("ascii")).body
                                   if isinstance(node, ast.Assign) and len(node.targets) == 1 and
                                   isinstance(node.targets[0], ast.Name) and node.targets[0].id == "GOLDENS"]
                    require(len(assignments) == 1, "one complete literal assignment")
                    literals = ast.literal_eval(assignments[0])
                    require(type(literals) is tuple and len(literals) == 128, "128 original eleven-field facts")
                    for index, fact in enumerate(literals):
                        require(type(fact) is tuple and len(fact) == 11, "actual literal field count")
                        entry, label, old_hex, new_hex, pos, count, result, admitted, reason, new_extent, old_extent = fact
                        for offset in range(8):
                            row = module.GOLDEN_OBSERVATIONS[index * 8 + offset]
                            _, _, _, math = bitremap_mathematics(bytes.fromhex(old_hex), bytes.fromhex(new_hex), pos, count,
                                                                32 if entry == export_names[0] else 64)
                            require((row["entry"], row["case"], row["old_before"], row["new_before"],
                                     row["raw_oldbit"], row["raw_bits"], row["return_u64"], row["expected_admitted"],
                                     row["expected_reason"], math["new_required_bytes"], math["old_target_required_bytes"]) == fact and
                                    row["offset"] == offset and row["case_ordinal"] is None,
                                    "all1024 ordered full eleven-field literal observations")
                    mutant_labels, interrupted = [], []
                    nonreturn = {key: 0 for key in totals}
                    for row, plan in zip(module.MUTANT_OBSERVATIONS, selection["mutation_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {"label", "mutation", "mutated_source", "observation"} and
                                row["label"] == descriptor["label"] and row["mutation"] == descriptor and
                                row["mutated_source"] == {key: plan["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")},
                                "complete original mutated-source identity and descriptor")
                        observed = row["observation"]
                        require(observed["entry"] == descriptor["entry"] and observed["case"] == descriptor["label"] and
                                observed["case_ordinal"] is None and observed["offset"] == 0 and
                                all(observed[name] == int(descriptor[name]) for name in ("raw_oldbit", "raw_bits")) and
                                observed["old_before"] == descriptor["old_hex"] and observed["new_before"] == descriptor["new_hex"],
                                "all original mutant carrier words and both complete captures")
                        exception = descriptor["expected_exception"]
                        delta, _ = bitremap_observation(observed, shapes, mathematical=False, interrupted=exception)
                        require(str(observed["expected_return_u64"]) == descriptor["expected_return_u64"],
                                "independent original equation retained for every mutant")
                        if exception is None:
                            require(str(observed["return_u64"]) == descriptor["expected_mutated_return_u64"] and
                                    observed["return_u64"] != observed["expected_return_u64"],
                                    "32 normally returned exact wrong values, never parser failures")
                        else:
                            require(exception in ("checked shift range", "checked remainder divisor") and
                                    delta == {**descriptor["expected_counter_delta"], "parses": 0,
                                              "internal_calls": 1 if exception == "checked shift range" else 41},
                                    "four original checked-fault prefixes and all original charged counters")
                            for key in nonreturn:
                                nonreturn[key] += delta[key]
                            interrupted.append({"kind": exception, "entry": observed["entry"], "label": row["label"]})
                        for key in totals:
                            totals[key] += delta[key]
                        mutant_labels.append(row["label"])
                    require(len(mutant_labels) == len(set(mutant_labels)) == 36 and len(interrupted) == 4,
                            "32 numeric/two checked-shift/two checked-remainder witnesses")
                    for row, plan in zip(module.PARSER_OBSERVATIONS, selection["parser_plan"]):
                        descriptor = plan["descriptor"]
                        require(type(row) is dict and set(row) == {
                            "label", "mutation", "mutated_source", "exception", "counts_before", "counts_after"} and
                            row["label"] == descriptor["label"] and row["mutation"] == descriptor and
                            row["mutated_source"] == {key: plan["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")} and
                            type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                            row["exception"]["type"] in ("TypeError", "ValueError") and
                            type(row["exception"]["message"]) is str and row["exception"]["message"] and
                            bitremap_counter_delta(row["counts_before"], row["counts_after"]) ==
                            {"parses": 1, "calls": 0, "returns": 0, "instructions": 0, "blocks": 0,
                             "internal_calls": 0, "loads": 0, "stores": 0},
                            "all32 exact parser refusals each add one parse and no call/access")
                    baselines, negatives = {}, {}
                    for entry in export_names:
                        rows = [row for row in module.PROPERTY_OBSERVATIONS
                                if row["entry"] == entry and row["case"] == "observer-baseline"]
                        require(len(rows) == 1 and rows[0]["old_before"] == "ff" * 16 and
                                rows[0]["new_before"] == "ab" * 16 and
                                (rows[0]["raw_oldbit"], rows[0]["raw_bits"]) == (5, 128),
                                "one full original strict-observer baseline per export")
                        baselines[entry] = rows[0]
                        negatives[entry] = bitremap_negative_observations(rows[0])
                    refusal_counts, observer_labels, raw_bad, capture_bad, fuel_bad, trace_bad, arities = {}, {}, {}, {}, {}, {}, {}
                    pin_seen, fuel_seen, entry_bad = set(), set(), []
                    pins = {pin["path"]: pin for pin in selection["author_pins"]}
                    for row in module.REFUSAL_OBSERVATIONS:
                        require(type(row) is dict and type(row.get("kind")) is str, "exact refusal kind")
                        kind = row["kind"]
                        refusal_counts[kind] = refusal_counts.get(kind, 0) + 1
                        if kind == "raw-carrier":
                            require(set(row) == {"kind", "entry", "index", "value", "error", "counts_before", "counts_after"} and
                                    row["entry"] in export_names and type(row["index"]) is int and row["index"] in (2, 3) and
                                    type(row["error"]) is str and row["error"] and all(value == 0 for value in
                                    bitremap_counter_delta(row["counts_before"], row["counts_after"]).values()),
                                    "raw carrier rejected before every counter")
                            raw_bad.setdefault((row["entry"], row["index"]), []).append((type(row["value"]).__name__, repr(row["value"])))
                        elif kind == "readonly-carrier":
                            require(set(row) == {"kind", "entry", "index", "python_type", "error"} and
                                    row["entry"] in export_names and type(row["index"]) is int and row["index"] in (0, 1) and
                                    type(row["python_type"]) is str and type(row["error"]) is str and row["error"],
                                    "complete original invalid root carrier")
                            capture_bad.setdefault((row["entry"], row["index"]), []).append(row["python_type"])
                        elif kind in ("fuel-admission", "trace-admission"):
                            require(set(row) == {"kind", "entry", "value", "error"} and row["entry"] in export_names and
                                    type(row["error"]) is str and row["error"], "original rejected fuel/trace carrier")
                            (fuel_bad if kind == "fuel-admission" else trace_bad).setdefault(row["entry"], []).append(
                                (type(row["value"]).__name__, repr(row["value"])))
                        elif kind == "argument-count":
                            require(set(row) == {"kind", "entry", "arity", "error"} and row["entry"] in export_names and
                                    type(row["arity"]) is int and type(row["error"]) is str and row["error"],
                                    "original wrong arity record")
                            arities.setdefault(row["entry"], []).append(row["arity"])
                        elif kind == "entry-admission":
                            require(set(row) == {"kind", "value", "error"} and type(row["error"]) is str and row["error"],
                                    "original unknown-entry refusal")
                            entry_bad.append((type(row["value"]).__name__, repr(row["value"])))
                        elif kind == "actual-fuel-exception":
                            require(set(row) == {"kind", "fuel_kind", "observation"} and row["fuel_kind"] in ("instruction", "block"),
                                    "exact original fuel record")
                            observed = row["observation"]
                            delta, _ = bitremap_observation(observed, shapes, mathematical=False,
                                                           interrupted="transitive " + row["fuel_kind"] + " fuel")
                            entry = observed["entry"]
                            require((entry, row["fuel_kind"]) not in fuel_seen and
                                    observed["case"] == row["fuel_kind"] + "-fuel" and
                                    observed["old_before"] == observed["new_before"] == "ff" * 8 and
                                    (observed["raw_oldbit"], observed["raw_bits"], observed["offset"]) == (5, 8, 0) and
                                    delta == {"parses": 0, "calls": 1, "returns": 0,
                                              "instructions": 2 if row["fuel_kind"] == "instruction" else 0,
                                              "blocks": 1, "internal_calls": 0, "loads": 0, "stores": 0},
                                    "four original no-load fuel prefixes, labels and complete counters")
                            for key in totals:
                                totals[key] += delta[key]
                                nonreturn[key] += delta[key]
                            fuel_seen.add((entry, row["fuel_kind"]))
                            interrupted.append({"kind": row["fuel_kind"] + "-fuel", "entry": entry})
                        elif kind == "strict-observer":
                            require(set(row) == {"kind", "label", "entry", "observation", "exception"} and
                                    row["entry"] in negatives and row["label"] in negatives[row["entry"]] and
                                    type(row["exception"]) is dict and set(row["exception"]) == {"type", "message"} and
                                    row["exception"]["type"] == "ValueError" and
                                    type(row["exception"]["message"]) is str and row["exception"]["message"],
                                    "all150 complete strict negative records")
                            changed = negatives[row["entry"]][row["label"]]
                            require(json.dumps(changed, sort_keys=True, separators=(",", ":"), allow_nan=False) ==
                                    json.dumps(row["observation"], sort_keys=True, separators=(",", ":"), allow_nan=False),
                                    "exact original negative transformation including bool/float and empty containers")
                            rejected = False
                            try:
                                bitremap_observation(row["observation"], shapes)
                            except (ValueError, TypeError):
                                rejected = True
                            require(rejected, "independent retained-data reader rejects each original negative")
                            observer_labels.setdefault(row["entry"], []).append(row["label"])
                        elif kind == "pin-refusal":
                            require(set(row) == {"kind", "path", "mutation", "content_identity", "error"} and
                                    row["path"] in pins and row["mutation"] in ("bytes", "mode", "boolean-mode", "boolean-size") and
                                    (row["path"], row["mutation"]) not in pin_seen and type(row["error"]) is str and row["error"],
                                    "216 original four-way pin refusals")
                            raw, pin = stable(root / row["path"])
                            require(pin == {key: pins[row["path"]][key] for key in FIELDS}, "unchanged original pin")
                            changed = ((bytes((raw[0] ^ 1,)) + raw[1:]) if raw else b"x")
                            wanted = identity(changed if row["mutation"] == "bytes" else raw, pin["mode"])
                            require(row["content_identity"] == {key: wanted[key] for key in ("bytes", "sha256", "git_blob")},
                                    "complete original rejected-content identity")
                            pin_seen.add((row["path"], row["mutation"]))
                        else:
                            raise ValueError("unknown original refusal family")
                    require(refusal_counts == selection["planned_refusal_counts"] ==
                            {"raw-carrier": 24, "readonly-carrier": 20, "fuel-admission": 8, "trace-admission": 6,
                             "argument-count": 10, "entry-admission": 3, "actual-fuel-exception": 4,
                             "strict-observer": 150, "pin-refusal": 216}, "all441 original refusal records")
                    for entry in export_names:
                        wanted_raw = [("int", "-1"), ("int", "18446744073709551616"), ("bool", "True"),
                                      ("float", "1.0"), ("NoneType", "None"), ("str", "'1'")]
                        require(all(raw_bad.get((entry, index)) == wanted_raw for index in (2, 3)) and
                                all(capture_bad.get((entry, index)) == ["NoneType", "str", "list", "memoryview", "memoryview"]
                                    for index in (0, 1)) and
                                fuel_bad.get(entry) == [("bool", "False"), ("int", "0"), ("int", "65537"), ("float", "1.5")] and
                                trace_bad.get(entry) == [("int", "0"), ("int", "1"), ("NoneType", "None")] and
                                arities.get(entry) == [0, 1, 2, 3, 5] and
                                set(observer_labels.get(entry, [])) == set(negatives[entry]) and len(observer_labels[entry]) == 75,
                                "complete ordered original negative families")
                    require(entry_bad == [("str", "'unknown'"), ("bool", "False"), ("NoneType", "None")] and
                            len(pin_seen) == 216 and fuel_seen == {(entry, kind) for entry in export_names
                            for kind in ("instruction", "block")} and len(interrupted) == 8 and
                            nonreturn == {"calls": 8, "returns": 0, "instructions": 1294, "blocks": 268,
                                          "internal_calls": 84, "loads": 2, "stores": 0},
                            "all original charged nonreturn prefixes including two loaded checked remainders")
                    counters = dict(module.vm.COUNTERS)
                    require(inner_report["counts"] == counters and
                            all(value == 0 for value in bitremap_counter_delta(counters, counters).values()) and
                            selection["planned_counter_subset"] == {"parses": 69, "calls": 7014, "returns": 7006, "stores": 0} and
                            all(counters[name] == value for name, value in selection["planned_counter_subset"].items()) and
                            all(counters[name] == totals[name] for name in totals) and
                            counters["calls"] - counters["returns"] == len(interrupted),
                            "all original returned and interrupted records close every original counter")
                    report.update({
                        "actual_observation_counts": actual_counts, "ordinary_existing_rows_inspected": ordinary_rows,
                        "ordinary_and_mutant_counter_totals": totals, "actual_maximum_ordinary_path": maxima,
                        "literal_facts": 128, "literal_fields": 11, "literal_source_offsets": list(range(8)),
                        "vm_counters": counters, "vm_calls_minus_returns": 8, "actual_refusal_counts": refusal_counts,
                        "controlled_nonreturn_entries": interrupted, "original_nonreturn_counter_contribution": nonreturn,
                        "numeric_and_checked_mutant_labels": mutant_labels,
                        "component_block_limit": {"parent": 40, "candidate": 40,
                                                  "actual_per_function": [row["blocks"] for row in shapes.values()]},
                        "counter_scope": "Six original lists and all COUNTERS are retained without project reruns. "
                                         "6974 ordinary and32 completed mutant rows plus8 original nonreturn deltas close the counters. "
                                         "Both complete captured roots stay unchanged; no invented memory_events field."})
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
