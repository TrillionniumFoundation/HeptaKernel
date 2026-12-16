#!/usr/bin/env python3
"""Deterministic HIA source author for a ledger-bound metadata lifetime.

Constructs and checks source text only. No compiler, linker, native entry,
guest, library, or HIA source evaluator is invoked by this author.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = "src/task_mm_policy_lifetime.hepta"
ABI_PATH = "compatibility/task-mm-policy-lifetime-abi.json"
PROOF_PATH = "compatibility/task-mm-policy-lifetime-static-proof.json"
DOC_PATH = "docs/task-mm-policy-lifetime.md"
PROFILE = "hepta.hia.program.link-views.v1"
EXPORTS = ("native_task_mm_policy_init", "native_task_mm_policy_replace",
           "native_task_mm_policy_invalidate")
MAGIC_BYTES = b"HIAMPL01"
MAGIC = int.from_bytes(MAGIC_BYTES, "little")
MAX = (1 << 64) - 1
STATUS = {
    "success": 0, "shape_refused": 1,
    "proposal_ledger_invalid_or_not_live_child": 2,
    "initial_target_not_all_zero": 3,
    "expected_record_malformed_or_not_live": 4,
    "stale_expected_record_or_changed_ledger": 5,
    "association_generation_exhausted": 6,
    "proposal_payload_format_refused": 7,
    "bounded_association_continuity_refused": 8,
}
READ = ("read", "trap")
WRITE = ("write", "trap")
READ_WRITE = ("read", "write", "trap")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Function:
    def __init__(self, name, params, result, effects):
        self.name, self.params, self.result, self.effects = name, list(params), result, effects
        self.lines, self.counter = [], 0

    def block(self, label, params=None):
        params = self.params if params is None and label == "start" else (params or [])
        names = {name: label + "_" + name for name, _ in params}
        arguments = ",".join(names[name] + ":" + typ for name, typ in params)
        self.lines.append("block " + label + "(" + arguments + ")")
        return names

    def value(self, typ, op, args=(), attrs=None):
        self.counter += 1
        name = "v" + str(self.counter)
        line = "  " + name + ":" + typ + " = " + op + "(" + ",".join(args) + ")"
        if attrs is not None:
            line += " " + json.dumps(attrs, separators=(",", ":"))
        self.lines.append(line)
        return name

    def const(self, value, typ="u64"):
        return self.value(typ, "const", attrs={"value": value})

    def call(self, typ, function, *args):
        return self.value(typ, "call", args, {"function": function})

    def word(self, root, offset):
        return self.call("u64", "tw_read", root, self.const(offset))

    def branch(self, condition, yes, yes_args, no, no_args=()):
        self.lines.append("  branch " + condition + " " + yes + "(" + ",".join(yes_args)
                          + ") " + no + "(" + ",".join(no_args) + ")")

    def jump(self, target, *args):
        self.lines.append("  jump " + target + "(" + ",".join(args) + ")")

    def ret(self, value):
        self.lines.append("  ret(" + value + ")")

    def store(self, buffer, index, value):
        self.lines.append("  _ = buffer.store(" + ",".join((buffer, index, value)) + ")")

    def all(self, *conditions):
        require(conditions, "empty conjunction")
        value = conditions[0]
        for other in conditions[1:]:
            value = self.value("bool", "bool.and", (value, other))
        return value

    def exact_lengths(self, pairs):
        return self.all(*(self.value("bool", "compare.eq",
            (self.value("usize", "buffer.len", (name,)), self.const(size, "usize")))
            for name, size in pairs))

    def status_block(self, label, status):
        self.block(label, [])
        self.ret(self.const(status, "u32"))

    def render(self):
        args = ",".join("start_" + name + ":" + typ for name, typ in self.params)
        return ("fn " + self.name + "(" + args + ") -> (" + self.result + ") effects("
                + ",".join(self.effects) + ") entry(start)\n"
                + "\n".join(self.lines) + "\nend\n")


def public_init():
    f = Function(EXPORTS[0], [("proposed", "readbuf"), ("current", "mutbuf")], "u32", READ_WRITE)
    p = f.block("start")
    good = f.exact_lengths(((p["proposed"], 320), (p["current"], 352)))
    f.branch(good, "ledger", tuple(p.values()), "shape")
    p = f.block("ledger", f.params)
    valid = f.call("bool", "mpl_ledger_valid", p["proposed"], f.const(0))
    live = f.value("bool", "compare.eq", (f.word(p["proposed"], 80), f.const(1)))
    f.branch(f.all(valid, live), "payload", tuple(p.values()), "bad_ledger")
    p = f.block("payload", f.params)
    checked = f.call("u32", "mm_policy_payload_format_validate", p["proposed"], f.const(128, "usize"))
    good = f.value("bool", "compare.eq", (checked, f.const(0, "u32")))
    f.branch(good, "empty", tuple(p.values()), "bad_payload")
    p = f.block("empty", f.params)
    zero = f.call("bool", "mpl_target_zero", p["current"])
    f.branch(zero, "commit", tuple(p.values()), "not_empty")
    p = f.block("commit", f.params)
    f.call("u32", "mpl_copy_proposed", p["proposed"], p["current"])
    for offset, value in ((8, 1), (16, 1), (24, 1), (0, MAGIC)):
        f.call("u32", "tw_write", p["current"], f.const(offset), f.const(value))
    f.ret(f.const(0, "u32"))
    for name, code in (("shape", 1), ("bad_ledger", 2), ("not_empty", 3), ("bad_payload", 7)):
        f.status_block(name, code)
    return f.render()


def public_replace():
    f = Function(EXPORTS[1], [("proposed", "readbuf"), ("expected", "readbuf"), ("current", "mutbuf")],
                 "u32", READ_WRITE)
    p = f.block("start")
    good = f.exact_lengths(((p["proposed"], 320), (p["expected"], 352), (p["current"], 352)))
    f.branch(good, "expected", tuple(p.values()), "shape")
    p = f.block("expected", f.params)
    valid = f.call("bool", "mpl_live_record_valid", p["expected"])
    f.branch(valid, "current", tuple(p.values()), "bad_record")
    p = f.block("current", f.params)
    same = f.call("bool", "mpl_expected_matches_current", p["expected"], p["current"])
    f.branch(same, "ledger", tuple(p.values()), "stale")
    p = f.block("ledger", f.params)
    same = f.call("bool", "mpl_proposed_ledger_matches", p["proposed"], p["expected"])
    f.branch(same, "payload", tuple(p.values()), "stale")
    p = f.block("payload", f.params)
    checked = f.call("u32", "mm_policy_payload_format_validate", p["proposed"], f.const(128, "usize"))
    good = f.value("bool", "compare.eq", (checked, f.const(0, "u32")))
    f.branch(good, "continuity", tuple(p.values()), "bad_payload")
    p = f.block("continuity", f.params)
    same_association = f.call("bool", "mpl_payload_continuity", p["proposed"], p["expected"])
    f.branch(same_association, "headroom", tuple(p.values()), "discontinuous")
    p = f.block("headroom", f.params)
    generation = f.word(p["expected"], 24)
    room = f.value("bool", "compare.lt", (generation, f.const(MAX)))
    f.branch(room, "commit", tuple(p.values()), "exhausted")
    p = f.block("commit", f.params)
    successor = f.value("u64", "int.add.wrap", (f.word(p["expected"], 24), f.const(1)))
    f.call("u32", "mpl_copy_proposed", p["proposed"], p["current"])
    f.call("u32", "tw_write", p["current"], f.const(24), successor)
    f.ret(f.const(0, "u32"))
    for name, code in (("shape", 1), ("bad_record", 4), ("stale", 5), ("exhausted", 6),
                       ("bad_payload", 7), ("discontinuous", 8)):
        f.status_block(name, code)
    return f.render()


def public_invalidate():
    f = Function(EXPORTS[2], [("expected", "readbuf"), ("current", "mutbuf")], "u32", READ_WRITE)
    p = f.block("start")
    good = f.exact_lengths(((p["expected"], 352), (p["current"], 352)))
    f.branch(good, "expected", tuple(p.values()), "shape")
    p = f.block("expected", f.params)
    valid = f.call("bool", "mpl_live_record_valid", p["expected"])
    f.branch(valid, "current", tuple(p.values()), "bad_record")
    p = f.block("current", f.params)
    same = f.call("bool", "mpl_expected_matches_current", p["expected"], p["current"])
    f.branch(same, "headroom", tuple(p.values()), "stale")
    p = f.block("headroom", f.params)
    generation = f.word(p["expected"], 24)
    room = f.value("bool", "compare.lt", (generation, f.const(MAX)))
    f.branch(room, "commit", tuple(p.values()), "exhausted")
    p = f.block("commit", f.params)
    successor = f.value("u64", "int.add.wrap", (f.word(p["expected"], 24), f.const(1)))
    f.call("u32", "tw_write", p["current"], f.const(16), f.const(2))
    f.call("u32", "tw_write", p["current"], f.const(24), successor)
    f.ret(f.const(0, "u32"))
    for name, code in (("shape", 1), ("bad_record", 4), ("stale", 5), ("exhausted", 6)):
        f.status_block(name, code)
    return f.render()


def live_record_valid():
    f = Function("mpl_live_record_valid", [("record", "readbuf")], "bool", READ)
    p = f.block("start")
    good = f.exact_lengths(((p["record"], 352),))
    f.branch(good, "header", tuple(p.values()), "no")
    p = f.block("header", f.params)
    conditions = [f.value("bool", "compare.eq", (f.word(p["record"], offset), f.const(value)))
                  for offset, value in ((0, MAGIC), (8, 1), (16, 1))]
    conditions.append(f.value("bool", "compare.gt", (f.word(p["record"], 24), f.const(0))))
    f.branch(f.all(*conditions), "ledger", tuple(p.values()), "no")
    p = f.block("ledger", f.params)
    valid = f.call("bool", "mpl_ledger_valid", p["record"], f.const(32))
    live = f.value("bool", "compare.eq", (f.word(p["record"], 112), f.const(1)))
    f.branch(f.all(valid, live), "payload", tuple(p.values()), "no")
    p = f.block("payload", f.params)
    checked = f.call("u32", "mm_policy_payload_format_validate", p["record"], f.const(160, "usize"))
    f.ret(f.value("bool", "compare.eq", (checked, f.const(0, "u32"))))
    f.block("no", [])
    f.ret(f.const(False, "bool"))
    return f.render()


def target_zero():
    f = Function("mpl_target_zero", [("current", "mutbuf")], "bool", READ)
    p = f.block("start")
    f.jump("loop", p["current"], f.const(0))
    params = [("current", "mutbuf"), ("i", "u64")]
    p = f.block("loop", params)
    more = f.value("bool", "compare.lt", (p["i"], f.const(352)))
    f.branch(more, "byte", tuple(p.values()), "yes")
    p = f.block("byte", params)
    at = f.value("usize", "int.cast", (p["i"],), {"mode": "wrap"})
    value = f.value("u8", "buffer.load", (p["current"], at))
    zero = f.value("bool", "compare.eq", (value, f.const(0, "u8")))
    f.branch(zero, "next", tuple(p.values()), "no")
    p = f.block("next", params)
    f.jump("loop", p["current"], f.value("u64", "int.add.wrap", (p["i"], f.const(1))))
    for label, result in (("yes", True), ("no", False)):
        f.block(label, [])
        f.ret(f.const(result, "bool"))
    return f.render()


def expected_matches_current():
    f = Function("mpl_expected_matches_current", [("expected", "readbuf"), ("current", "mutbuf")],
                 "bool", READ)
    p = f.block("start")
    f.jump("loop", p["expected"], p["current"], f.const(0))
    params = f.params + [("i", "u64")]
    p = f.block("loop", params)
    more = f.value("bool", "compare.lt", (p["i"], f.const(352)))
    f.branch(more, "byte", tuple(p.values()), "yes")
    p = f.block("byte", params)
    at = f.value("usize", "int.cast", (p["i"],), {"mode": "wrap"})
    a = f.value("u8", "buffer.load", (p["expected"], at))
    b = f.value("u8", "buffer.load", (p["current"], at))
    f.branch(f.value("bool", "compare.eq", (a, b)), "next", tuple(p.values()), "no")
    p = f.block("next", params)
    successor = f.value("u64", "int.add.wrap", (p["i"], f.const(1)))
    f.jump("loop", p["expected"], p["current"], successor)
    for label, result in (("yes", True), ("no", False)):
        f.block(label, [])
        f.ret(f.const(result, "bool"))
    return f.render()


def proposed_ledger_matches():
    f = Function("mpl_proposed_ledger_matches", [("proposed", "readbuf"), ("expected", "readbuf")],
                 "bool", READ)
    p = f.block("start")
    f.jump("loop", p["proposed"], p["expected"], f.const(0))
    params = f.params + [("i", "u64")]
    p = f.block("loop", params)
    more = f.value("bool", "compare.lt", (p["i"], f.const(128)))
    f.branch(more, "byte", tuple(p.values()), "yes")
    p = f.block("byte", params)
    source_at = f.value("usize", "int.cast", (p["i"],), {"mode": "wrap"})
    shifted = f.value("u64", "int.add.wrap", (p["i"], f.const(32)))
    record_at = f.value("usize", "int.cast", (shifted,), {"mode": "wrap"})
    a = f.value("u8", "buffer.load", (p["proposed"], source_at))
    b = f.value("u8", "buffer.load", (p["expected"], record_at))
    f.branch(f.value("bool", "compare.eq", (a, b)), "next", tuple(p.values()), "no")
    p = f.block("next", params)
    successor = f.value("u64", "int.add.wrap", (p["i"], f.const(1)))
    f.jump("loop", p["proposed"], p["expected"], successor)
    for label, result in (("yes", True), ("no", False)):
        f.block(label, [])
        f.ret(f.const(result, "bool"))
    return f.render()


def payload_continuity():
    """A bounded association cannot silently rebind ELF/geometry or roll epochs back."""
    f = Function("mpl_payload_continuity", [("proposed", "readbuf"), ("expected", "readbuf")],
                 "bool", READ)
    p = f.block("start")
    same = []
    for offset in list(range(0, 48, 8)) + [48 + at for at in (0, 8, 24, 40, 48, 56)]:
        new = f.word(p["proposed"], 128 + offset)
        old = f.word(p["expected"], 160 + offset)
        same.append(f.value("bool", "compare.eq", (new, old)))
    f.branch(f.all(*same), "epochs", tuple(p.values()), "no")
    p = f.block("epochs", f.params)
    monotonic = []
    for offset in (48 + 16, 144, 152, 160):
        new = f.word(p["proposed"], 128 + offset)
        old = f.word(p["expected"], 160 + offset)
        monotonic.append(f.value("bool", "compare.ge", (new, old)))
    f.branch(f.all(*monotonic), "brk_epoch", tuple(p.values()), "no")
    p = f.block("brk_epoch", f.params)
    new = f.word(p["proposed"], 128 + 48 + 16)
    old = f.word(p["expected"], 160 + 48 + 16)
    equal = f.value("bool", "compare.eq", (new, old))
    f.branch(equal, "same_brk", tuple(p.values()), "yes")
    p = f.block("same_brk", f.params)
    same = []
    for offset in range(0, 64, 8):
        new = f.word(p["proposed"], 128 + 48 + offset)
        old = f.word(p["expected"], 160 + 48 + offset)
        same.append(f.value("bool", "compare.eq", (new, old)))
    f.ret(f.all(*same))
    for label, value in (("yes", True), ("no", False)):
        f.block(label, [])
        f.ret(f.const(value, "bool"))
    return f.render()


def copy_proposed():
    f = Function("mpl_copy_proposed", [("proposed", "readbuf"), ("current", "mutbuf")],
                 "u32", READ_WRITE)
    p = f.block("start")
    f.jump("loop", p["proposed"], p["current"], f.const(0))
    params = f.params + [("i", "u64")]
    p = f.block("loop", params)
    more = f.value("bool", "compare.lt", (p["i"], f.const(320)))
    f.branch(more, "byte", tuple(p.values()), "done")
    p = f.block("byte", params)
    source_at = f.value("usize", "int.cast", (p["i"],), {"mode": "wrap"})
    shifted = f.value("u64", "int.add.wrap", (p["i"], f.const(32)))
    record_at = f.value("usize", "int.cast", (shifted,), {"mode": "wrap"})
    value = f.value("u8", "buffer.load", (p["proposed"], source_at))
    f.store(p["current"], record_at, value)
    successor = f.value("u64", "int.add.wrap", (p["i"], f.const(1)))
    f.jump("loop", p["proposed"], p["current"], successor)
    f.block("done", [])
    f.ret(f.const(0, "u32"))
    return f.render()


def ledger_access_helpers():
    read = Function("mpl_ledger_word", [("root", "readbuf"), ("prefix", "u64"), ("at", "u64")],
                    "u64", READ)
    p = read.block("start")
    at = read.value("u64", "int.add.wrap", (p["prefix"], p["at"]))
    read.ret(read.call("u64", "tw_read", p["root"], at))
    zero = Function("mpl_ledger_zero",
                    [("root", "readbuf"), ("prefix", "u64"), ("at", "u64"), ("size", "u64")],
                    "bool", READ)
    p = zero.block("start")
    at = zero.value("u64", "int.add.wrap", (p["prefix"], p["at"]))
    zero.ret(zero.call("bool", "tw_zero", p["root"], at, p["size"]))
    return read.render(), zero.render()


def extract_functions(raw):
    text = raw.decode("ascii")
    starts = list(re.finditer(r"^fn ([A-Za-z_][A-Za-z_0-9]*)\(", text, re.M))
    result = {}
    for i, match in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        body = text[match.start():end].rstrip("\n") + "\n"
        require(body.endswith("\nend\n") and "\n\n" not in body, "noncanonical function")
        require(match[1] not in result, "duplicate function")
        result[match[1]] = body
    return result


def adapt_ledger_validator(original):
    """Retain every original predicate/CFG edge; route reads through fixed prefix."""
    blocks = {}
    for line in original.splitlines():
        match = re.fullmatch(r"block (\w+)\((.*)\)", line)
        if match:
            params = match[2].split(",") if match[2] else []
            require(not params or (len(params) == 1 and params[0].endswith(":readbuf")),
                    "unexpected original ledger block")
            blocks[match[1]] = bool(params)
    result = []
    current = None
    for line in original.splitlines():
        if line.startswith("fn "):
            require(line.startswith("fn tw_ledger_valid(start_ledger:readbuf)"), "ledger entry changed")
            result.append(line.replace("fn tw_ledger_valid(start_ledger:readbuf)",
                "fn mpl_ledger_valid(start_ledger:readbuf,start_prefix:u64)"))
            continue
        match = re.fullmatch(r"block (\w+)\((.*)\)", line)
        if match:
            current = match[1]
            if blocks[current]:
                line = "block " + current + "(" + match[2] + "," + current + "_prefix:u64)"
            result.append(line)
            continue
        if '"function":"tw_read"' in line or '"function":"tw_zero"' in line:
            require(current is not None and blocks[current], "read outside ledger-view block")
            call = re.search(r"call\(([^)]*)\)", line)
            require(call is not None, "unrecognized retained call")
            args = call[1].split(",")
            args.insert(1, current + "_prefix")
            line = line[:call.start()] + "call(" + ",".join(args) + ")" + line[call.end():]
            line = line.replace('"function":"tw_read"', '"function":"mpl_ledger_word"')
            line = line.replace('"function":"tw_zero"', '"function":"mpl_ledger_zero"')
        if line.lstrip().startswith(("branch ", "jump ")):
            for destination, has_view in blocks.items():
                if has_view:
                    pattern = r"(?<![A-Za-z_0-9])" + re.escape(destination) + r"\(([^)]*)\)"
                    def add_prefix(match):
                        require(current is not None and blocks[current], "missing source prefix")
                        return destination + "(" + match[1] + "," + current + "_prefix)"
                    line = re.sub(pattern, add_prefix, line)
        result.append(line)
    return "\n".join(result) + "\n"


def typed_parameters(text):
    if not text:
        return []
    result = []
    for item in text.split(","):
        match = re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*):([A-Za-z_][A-Za-z_0-9]*)", item)
        require(match is not None, "invalid typed parameter")
        result.append((match[1], match[2]))
    require(len({name for name, _ in result}) == len(result), "duplicate block parameter")
    return result


def inspect_source(raw):
    """Static names/types/call/CFG inventory only; no HIA execution."""
    text = raw.decode("ascii")
    require(raw.endswith(b"\n") and b"\r" not in raw and b"\n\n" not in raw,
            "canonical nonblank LF source required")
    require(not any(token in text for token in
            ("x86.", "buffer.address", "borrow.", "loan.", "\nimport ")),
            "unsupported privileged/address/subview/import operation")
    functions = extract_functions(raw)
    signatures = {}
    blocks = {}
    fn_pattern = r"fn (\w+)\((.*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)"
    for name, body in functions.items():
        lines = body.splitlines()
        match = re.fullmatch(fn_pattern, lines[0])
        require(match is not None and match[1] == name, "function signature")
        params = typed_parameters(match[2])
        effects = tuple(match[4].split(",")) if match[4] else ()
        signatures[name] = (params, match[3], effects, match[5])
        labels = {}
        for line in lines[1:]:
            block = re.fullmatch(r"block (\w+)\((.*)\)", line)
            if block:
                require(block[1] not in labels, "duplicate block")
                labels[block[1]] = typed_parameters(block[2])
        require(match[5] in labels and labels[match[5]] == params, "entry parameters")
        blocks[name] = labels
    count = dict(functions=len(functions), blocks=0, value_instructions=0,
                 terminators=0, local_call_sites=0, typed_cfg_edges=0,
                 buffer_load_sites=0, buffer_store_sites=0)
    operator_counts = {}
    call_graph = {name: [] for name in functions}
    integer_types = {"u8", "u16", "u32", "u64", "usize"}
    for name, body in functions.items():
        params, result_type, declared_effects, entry = signatures[name]
        labels = blocks[name]
        seen = set()
        env = {}
        terminated = True
        def types(args):
            require(all(arg in env for arg in args), "unknown local name in " + name)
            return [env[arg] for arg in args]
        def edge(target, arg_text):
            args = arg_text.split(",") if arg_text else []
            require(target in labels and types(args) == [t for _, t in labels[target]],
                    "typed CFG edge " + name + " -> " + target)
            count["typed_cfg_edges"] += 1
        for line in body.splitlines()[1:]:
            block = re.fullmatch(r"block (\w+)\((.*)\)", line)
            if block:
                require(terminated, "unterminated block")
                env = dict(typed_parameters(block[2]))
                require(not (seen & set(env)), "reused function-local parameter name")
                seen.update(env)
                count["blocks"] += 1
                terminated = False
                continue
            if line == "end":
                require(terminated, "unterminated function")
                continue
            require(line.startswith("  ") and not terminated, "statement after terminator")
            stripped = line.strip()
            branch = re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)", stripped)
            jump = re.fullmatch(r"jump (\w+)\(([^)]*)\)", stripped)
            ret = re.fullmatch(r"ret\(([^)]*)\)", stripped)
            if branch:
                require(types([branch[1]]) == ["bool"], "non-Boolean branch")
                edge(branch[2], branch[3]); edge(branch[4], branch[5])
            elif jump:
                edge(jump[1], jump[2])
            elif ret:
                require(types([ret[1]]) == [result_type], "return type")
            if branch or jump or ret:
                count["terminators"] += 1
                terminated = True
                continue
            value = re.fullmatch(
                r"(?:(\w+):(\w+)|(_)) = ([A-Za-z_.0-9]+)\(([^)]*)\)(?: (\{.*\}))?", stripped)
            require(value is not None, "unsupported source statement " + stripped)
            dest, typ, discard, op = value[1], value[2], value[3], value[4]
            args = value[5].split(",") if value[5] else []
            attrs = json.loads(value[6]) if value[6] else None
            ts = types(args)
            required_effects = set()
            if op == "const":
                require(not args and attrs is not None and set(attrs) == {"value"}, "constant shape")
                literal = attrs["value"]
                if typ == "bool":
                    require(type(literal) is bool, "Boolean constant")
                else:
                    width = 64 if typ == "usize" else int(typ[1:]) if typ in integer_types else 0
                    require(type(literal) is int and 0 <= literal < 1 << width, "integer constant")
            elif op == "call":
                require(attrs is not None and set(attrs) == {"function"}, "call target")
                target = attrs["function"]
                require(target in signatures, "undefined private call " + target)
                expected, expected_result, effects, _ = signatures[target]
                require(ts == [t for _, t in expected] and typ == expected_result, "call signature")
                required_effects.update(effects)
                count["local_call_sites"] += 1
                call_graph[name].append(target)
            elif op == "buffer.len":
                require(len(ts) == 1 and ts[0] in ("readbuf", "mutbuf") and typ == "usize",
                        "buffer.len types")
            elif op == "buffer.load":
                require(len(ts) == 2 and ts[0] in ("readbuf", "mutbuf")
                        and ts[1] == "usize" and typ == "u8", "buffer.load types")
                required_effects.update(("read", "trap"))
                count["buffer_load_sites"] += 1
            elif op == "buffer.store":
                require(ts == ["mutbuf", "usize", "u8"] and discard == "_", "buffer.store types")
                required_effects.update(("write", "trap"))
                count["buffer_store_sites"] += 1
            elif op == "int.cast":
                require(len(ts) == 1 and ts[0] in integer_types and typ in integer_types
                        and attrs == {"mode": "wrap"}, "cast contract")
            elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap", "bit.or", "bit.and", "bit.xor"):
                require(len(ts) == 2 and ts[0] == ts[1] == typ and typ in integer_types,
                        "word operation type")
            elif op in ("int.shl.checked", "int.shr.checked"):
                require(len(ts) == 2 and ts[0] == ts[1] == typ and typ in integer_types,
                        "checked shift type")
                required_effects.add("trap")
            elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le",
                        "compare.gt", "compare.ge"):
                require(len(ts) == 2 and ts[0] == ts[1] and ts[0] in integer_types
                        and typ == "bool", "comparison types")
            elif op in ("bool.and", "bool.or"):
                require(ts == ["bool", "bool"] and typ == "bool", "Boolean operation")
            elif op == "bool.not":
                require(ts == ["bool"] and typ == "bool", "Boolean not")
            else:
                raise ValueError("unlisted source operation " + op)
            require(required_effects <= set(declared_effects), "undeclared source effects")
            if dest:
                require(dest not in seen, "reused function-local SSA name")
                seen.add(dest); env[dest] = typ
            count["value_instructions"] += 1
            operator_counts[op] = operator_counts.get(op, 0) + 1
        require(terminated, "final block not terminated")
    count["total_instructions"] = count["value_instructions"] + count["terminators"]
    require(count["functions"] <= 128 and count["blocks"] <= 1536
            and count["total_instructions"] <= 8192, "released source capacity exceeded")
    public_rows = []
    for name, root_sizes in zip(EXPORTS, ([320, 352], [320, 352, 352], [352, 352])):
        params, result, effects, _ = signatures[name]
        words = sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in params)
        require(len(params) <= 6 and words <= 6, "released public register-word limit")
        require(result == "u32" and effects == READ_WRITE, "public result/effects")
        public_rows.append(dict(name=name, parameters=[typ for _, typ in params],
                                root_bytes=root_sizes, machine_argument_words=words,
                                result=result, effects=list(effects)))
    def visit(name, chain):
        require(name not in chain, "recursive source call graph")
        for child in call_graph[name]:
            visit(child, chain + [name])
    for name in EXPORTS:
        visit(name, [])
    return dict(counts=count, operator_counts=operator_counts, exports=public_rows,
                function_order=list(functions), call_graph=call_graph,
                all_names_types_and_cfg_edges_checked=True, source_instructions_executed=0)


def restore_ledger_validator(adapted):
    """Mechanically undo only the offset transport, for exact original-body equality."""
    blocks = {}
    for line in adapted.splitlines():
        match = re.fullmatch(r"block (\w+)\((.*)\)", line)
        if match:
            blocks[match[1]] = bool(match[2])
    result = []
    current = None
    for line in adapted.splitlines():
        if line.startswith("fn "):
            result.append(line.replace("fn mpl_ledger_valid(start_ledger:readbuf,start_prefix:u64)",
                                       "fn tw_ledger_valid(start_ledger:readbuf)"))
            continue
        match = re.fullmatch(r"block (\w+)\((.*)\)", line)
        if match:
            current = match[1]
            if blocks[current]:
                suffix = "," + current + "_prefix:u64"
                require(match[2].endswith(suffix), "missing adapted ledger prefix")
                line = "block " + current + "(" + match[2][:-len(suffix)] + ")"
            result.append(line)
            continue
        if '"function":"mpl_ledger_word"' in line or '"function":"mpl_ledger_zero"' in line:
            call = re.search(r"call\(([^)]*)\)", line)
            require(call is not None, "adapted read call")
            args = call[1].split(",")
            require(len(args) >= 3 and args[1] == current + "_prefix", "adapted read prefix")
            del args[1]
            line = line[:call.start()] + "call(" + ",".join(args) + ")" + line[call.end():]
            line = line.replace('"function":"mpl_ledger_word"', '"function":"tw_read"')
            line = line.replace('"function":"mpl_ledger_zero"', '"function":"tw_zero"')
        if line.lstrip().startswith(("branch ", "jump ")):
            for destination, has_view in blocks.items():
                if has_view:
                    pattern = r"(?<![A-Za-z_0-9])" + re.escape(destination) + r"\(([^)]*)\)"
                    def remove_prefix(match):
                        suffix = "," + current + "_prefix"
                        require(match[1].endswith(suffix), "adapted edge prefix")
                        return destination + "(" + match[1][:-len(suffix)] + ")"
                    line = re.sub(pattern, remove_prefix, line)
        result.append(line)
    return "\n".join(result) + "\n"


def inspect_public_commit_boundaries(raw):
    functions = extract_functions(raw)
    effects = {name: body.splitlines()[0].split("effects(", 1)[1].split(")", 1)[0].split(",")
               for name, body in functions.items()}
    required = {
        EXPORTS[0]: ["start", "ledger", "payload", "empty"],
        EXPORTS[1]: ["start", "expected", "current", "ledger", "payload", "continuity", "headroom"],
        EXPORTS[2]: ["start", "expected", "current", "headroom"],
    }
    rows = {}
    for name in EXPORTS:
        edges = {}
        writes = []
        current = None
        for line in functions[name].splitlines():
            block = re.fullmatch(r"block (\w+)\((.*)\)", line)
            if block:
                current = block[1]
                edges[current] = []
            if line.strip().startswith(("branch ", "jump ")):
                edges[current] = re.findall(r"(\w+)\([^)]*\)", line)
            if " = buffer.store(" in line:
                raise ValueError("public store bypasses isolated commit helper")
            if " = call(" in line:
                target = json.loads("{" + line.split(" {", 1)[1])["function"]
                if "write" in effects[target]:
                    require(current == "commit", "write-capable public call before commit")
                    writes.append(target)
        reachable = {"start"}
        while True:
            after = reachable | {dst for src in reachable for dst in edges[src]}
            if after == reachable:
                break
            reachable = after
        require(reachable == set(edges), "unreachable authored public block")
        predecessors = {label: {src for src, dsts in edges.items() if label in dsts} for label in edges}
        dominators = {label: ({"start"} if label == "start" else set(reachable)) for label in edges}
        while True:
            changed = False
            for label in edges:
                if label == "start":
                    continue
                parents = predecessors[label]
                require(parents, "block has no predecessor")
                updated = {label} | set.intersection(*(dominators[p] for p in parents))
                if updated != dominators[label]:
                    dominators[label] = updated
                    changed = True
            if not changed:
                break
        require(set(required[name]) <= dominators["commit"], "precommit gate omitted")
        rows[name] = dict(commit_block="commit", write_capable_calls=writes,
                          required_dominating_blocks=required[name],
                          actual_commit_dominators=sorted(dominators["commit"]),
                          commit_predecessors=sorted(predecessors["commit"]),
                          every_write_capable_public_call_in_commit=True)
    return rows


PINS = {
    "compatibility/disk-init-brk-plan-abi.json": (8553,
        "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1",
        "98488b3cd8f1dc1740e8c037fdeac8f939b8187e"),
    "compatibility/disk-init-elf-accounting-abi.json": (10136,
        "91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07",
        "a99484286d24d7c8a8a65c470ea187e4677856f3"),
    "compatibility/disk-init-exit-publish-abi.json": (2040,
        "478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121",
        "53846bd15d75648c3eaea9d0e3de4e8abd656353"),
    "compatibility/disk-init-mm-policy-payload-abi.json": (18569,
        "e0dda8e18f5153f7c40e40bb37113964b24be8fb8ac05e936b63418ed56bb303",
        "c00260d0697caa0fe2ad576f0b0d31c4e53c1169"),
    "compatibility/disk-init-shared-vm-coordinator-contract.json": (10785,
        "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c",
        "80652761c06583c9b2c590777d1b789b06f7a1c4"),
    "compatibility/disk-init-shared-vm-v2.json": (3484,
        "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a",
        "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a"),
    "compatibility/disk-init-user-context-abi.json": (3203,
        "6a7f7b7f97bbec20efa2851737ac8c3f6646f075966c66566a9cfa9afc6820b5",
        "2c000c03318e167ca5d43b0ce44298250f16b912"),
    "compatibility/hia-link-views-toolchain-lock.json": (2823,
        "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
        "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"),
    "compatibility/task-terminal-wait-abi.json": (7285,
        "5adde66fd226165e619d8390e669c90e7f9b3f2a5e4dd84107c8d9418509b0fd",
        "8f58387d296d8013efe3cdc8336e96a2c5e209c8"),
    "src/disk_init_brk_plan.hepta": (23253,
        "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29",
        "8e21f07008993d3a0522e86b69d9a23bc49e0f21"),
    "src/disk_init_mm_policy_payload.hepta": (48007,
        "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb",
        "1bac77bc92323f375e7e7fe0fe8924078b16ceb1"),
    "src/task_terminal_wait.hepta": (37192,
        "04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669",
        "4e3b888353dc359f717af19304c7177f189d80a3"),
    "tools/hia_link_views_overlay.py": (13305,
        "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
        "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"),
}

PAYLOAD_HELPERS = ("mm_policy_payload_format_validate", "mm_policy_observations_validate",
                   "mm_policy_brk_valid_state", "mm_policy_read_word", "brk_read_word")
TASK_HELPERS = ("tw_zero", "tw_read", "tw_write")


def bound_inputs():
    result = {}
    for path, (size, digest, blob) in PINS.items():
        raw = (ROOT / path).read_bytes()
        require((len(raw), sha(raw), git_blob(raw)) == (size, digest, blob),
                "pinned dependency changed: " + path)
        result[path] = raw
    lock = json.loads(result["compatibility/hia-link-views-toolchain-lock.json"])
    require(lock["profile"] == PROFILE and lock["compiler_sha256"] ==
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
            "released views producer identity")
    require(lock["ordinary_core_limits"] ==
            dict(functions=128, blocks=1536, instructions=8192), "source capacities")
    require(lock["public_view_runtime_alias_check"] is False and
            lock["metadata_contract"] == 1, "borrowed view contract")
    return result


def input_identities():
    return {path: dict(bytes=row[0], sha256=row[1], git_blob=row[2])
            for path, row in sorted(PINS.items())}


def body_identity(text):
    raw = text.encode("ascii")
    return dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def build_source(inputs):
    task = extract_functions(inputs["src/task_terminal_wait.hepta"])
    payload = extract_functions(inputs["src/disk_init_mm_policy_payload.hepta"])
    payload_abi = json.loads(inputs["compatibility/disk-init-mm-policy-payload-abi.json"])
    copied = {}
    for name in PAYLOAD_HELPERS:
        body = payload[name]
        row = payload_abi["private_format_validator"]["all_helpers"][name]
        require((len(body.encode("ascii")), sha(body.encode("ascii"))) ==
                (row["bytes"], row["sha256"]), "payload helper body changed: " + name)
        copied[name] = dict(source="src/disk_init_mm_policy_payload.hepta",
                            **body_identity(body), byte_identical=True)
    for name in TASK_HELPERS:
        copied[name] = dict(source="src/task_terminal_wait.hepta",
                            **body_identity(task[name]), byte_identical=True)
    adapted = adapt_ledger_validator(task["tw_ledger_valid"])
    require(restore_ledger_validator(adapted) == task["tw_ledger_valid"],
            "ledger predicates or CFG changed during prefix adaptation")
    parts = [public_init(), public_replace(), public_invalidate(), live_record_valid(),
             target_zero(), expected_matches_current(), proposed_ledger_matches(),
             payload_continuity(), copy_proposed(), *ledger_access_helpers(), adapted,
             *(task[name] for name in TASK_HELPERS), *(payload[name] for name in PAYLOAD_HELPERS)]
    header = "hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n"
    source = (header + "".join(parts)).encode("ascii")
    inventory = inspect_source(source)
    boundaries = inspect_public_commit_boundaries(source)
    require(inventory["exports"][0]["parameters"] == ["readbuf", "mutbuf"] and
            inventory["exports"][1]["parameters"] == ["readbuf", "readbuf", "mutbuf"] and
            inventory["exports"][2]["parameters"] == ["readbuf", "mutbuf"], "public view types")
    derivation = dict(
        copied_private_functions=copied,
        ledger_validator=dict(source="src/task_terminal_wait.hepta",
                              original_name="tw_ledger_valid",
                              original=body_identity(task["tw_ledger_valid"]),
                              adapted_name="mpl_ledger_valid",
                              adapted=body_identity(adapted),
                              prefix_domain=[0, 32],
                              inverse_adaptation_byte_identical=True,
                              new_predicates=False,
                              preserved_original_task_authority_preconditions=True),
        public_commit_boundaries=boundaries)
    return source, inventory, derivation


def scope():
    return dict(
        qualification="SOURCE_ONLY_STATIC_STRUCTURE_AND_MANUAL_DERIVATION",
        independent_source_model="SEPARATE_PENDING_RECEIPT",
        native_compiler_invocations=0, linker_invocations=0, native_subject_calls=0,
        native_libraries_loaded=0, prelink_entries_executed=0,
        privileged_executions=0, guest_executions=0,
        author_executes_hia_source=False, runtime_activation=False,
        source_model_is_native_execution=False,
        task_or_mm_authority_established=False, live_snapshot_coherence_established=False,
        kernel_lifetime_or_synchronization_implemented=False,
        full_linux_acceptance="HOLD")



def abi_document(source, inventory, derivation):
    rows = inventory["exports"]
    for row in rows:
        row["parameters_type_ids"] = [6 if typ == "readbuf" else 7 for typ in row["parameters"]]
        row["result_type_id"] = 3
        row["effects_mask"] = 14
        row["view_contract"] = 1
    return dict(
        schema="heptakernel.task-mm-policy-lifetime-abi.v1",
        profile=PROFILE, source=SOURCE_PATH, source_bytes=len(source), source_sha256=sha(source),
        exports=rows, imports=[], metadata=dict(
            magic="HIALVW01", version=1, header_bytes=32, record_bytes=320,
            export_records=3, import_records=0, total_bytes=992, external_call_sites=0,
            status="EXPECTED_FROM_RELEASED_SOURCE_ABI_NOT_NATIVE_OBSERVATION"),
        record=dict(bytes=352, byte_order="little", magic_ascii="HIAMPL01", version=1,
                    fields={"0": "format_magic", "8": "version", "16": "state",
                            "24": "private_association_generation",
                            "32": "complete_task_terminal_ledger128",
                            "160": "mm_policy_payload192"},
                    state_values={"empty": "all 352 bytes zero", "live": 1, "tombstone": 2},
                    minimum_live_generation=1, maximum_generation=str(MAX),
                    zero_or_tombstone_rebind_operation=False),
        proposed=dict(bytes=320, ledger_offset=0, ledger_bytes=128,
                      payload_offset=128, payload_bytes=192),
        payload=dict(bytes=192, source_abi="compatibility/disk-init-mm-policy-payload-abi.json",
                     fields={"0": "ELF_accounting48", "48": "brk_state64",
                             "112": "DATA_soft_u64", "120": "DATA_hard_u64",
                             "128": "MEMLOCK_soft_u64", "136": "MEMLOCK_hard_u64",
                             "144": "global_mapping_epoch", "152": "anonymous_generation",
                             "160": "heap_generation", "168": "anonymous_active_index",
                             "176": "locked_vm_pages", "184": "default_locked_boolean_encoding"},
                     validation="five exact private format helpers from the pinned payload source",
                     complete_ELF_image_provenance_validated_here=False,
                     observed_page_tables_or_occupied_sets=False,
                     capability_or_authorization_fields=False),
        statuses=STATUS,
        alias_contract=dict(
            shared_read_views_may_alias=True,
            mutable_current_disjoint_from_every_live_read_view=True,
            fixed_complete_resident_allocations=True, inputs_stable_until_return=True,
            exclusive_current_access_throughout_operation=True,
            external_pointer_or_alias_authentication_performed=False,
            writes_are_atomic=False, compare_is_atomic_compare_exchange=False),
        operations={
            "init": dict(preconditions_in_order=["exact lengths", "canonical live-child ledger",
                        "payload format", "all-zero current352"],
                         success="copy proposed320 into current[32:352]; set version=1,state=1,generation=1; magic last",
                         failure="current352 byte-identical"),
            "replace": dict(preconditions_in_order=["exact lengths", "canonical live expected352",
                           "all352 expected bytes equal current", "all128 proposed ledger bytes equal expected ledger",
                           "new payload format", "bounded continuity", "private generation below UINT64_MAX"],
                            success="copy proposed320 into current[32:352], then set private generation to old+1",
                            identical_payload_consumes_generation=True,
                            failure="current352 byte-identical"),
            "invalidate": dict(preconditions_in_order=["exact lengths", "canonical live expected352",
                              "all352 expected bytes equal current", "private generation below UINT64_MAX"],
                               success="set state=2 and private generation=old+1; preserve ledger128 and payload192",
                               authenticated_task_exit_or_MM_teardown=False,
                               failure="current352 byte-identical")},
        continuity=dict(
            applies_only="replacement within one externally guarded bounded association",
            equal_payload_byte_ranges=[[0, 48]],
            equal_brk_word_offsets=[0, 8, 24, 40, 48, 56],
            nondecreasing_payload_word_offsets=[64, 144, 152, 160],
            equal_brk_epoch_requires_identical_brk64=True,
            exact_global_relation="anonymous_generation + (heap_generation - 1), checked against UINT64_MAX",
            active_relation="(anonymous_generation - 1) & 1",
            heap_not_ahead_of_brk_epoch=True,
            accounting_equality_is_whole_image_identity=False,
            monotonic_epochs_establish_authority_or_cross_root_coherence=False,
            exec_or_MM_replacement_requires_external_invalidation_and_new_guarded_producer=True),
        caller_obligations=[
            "Authenticate the actual task identity, current-frame association and lifetime before supplying its ledger.",
            "Hold one real task/MM policy guard across capture, compare, bytewise mutation and any use of a returned snapshot.",
            "Bind the complete ELF admission and all brk, limits, mapping and lock observations to that same live MM.",
            "Provide actual DATA/MEMLOCK limits, locked_vm_pages and default_locked facts; no synthesized defaults.",
            "Provide canonical live ledger with the real PID/incarnation and registry history; no pointer-derived credentials.",
            "Keep one allocation exclusively owned and stable; do not zero, restore, reuse or rebind it while stale references exist.",
            "Enforce policy-change permissions externally; successful component status is only a metadata transition.",
            "Before a future snapshot is used, bind current real live ledger plus association generation/full record under that guard."],
        generation_domains={
            "association": "private local metadata version; increments on each successful replace/invalidate",
            "registry": "existing complete task-terminal ledger epoch, preserved byte-for-byte during replace",
            "brk": "existing byte-state epoch; byte-only changes may advance it alone",
            "global_mapping": "checked shared-v2 aggregate of independent anonymous and heap generations",
            "authority": "none of these integers is a capability, nonce, current MM identity or lifetime pin"},
        source_structure=inventory["counts"], operators=inventory["operator_counts"],
        private_function_derivation=derivation, dependencies=input_identities(), scope=scope())


def proof_document(source, inventory, derivation, abi):
    return dict(
        schema="heptakernel.task-mm-policy-lifetime-static-derivation.v1",
        source=SOURCE_PATH, source_bytes=len(source), source_sha256=sha(source),
        abi=ABI_PATH, abi_sha256=sha(json_bytes(abi)),
        proof_kind="conditional manual source derivation plus deterministic syntactic/type/CFG checks",
        machine_or_compiler_correctness_proved=False,
        mathematical_scope=[
            "Assume the documented source operators, byte-view bounds, fixed-width arithmetic and caller alias/stability contract.",
            "Each target store is confined to a public commit phase dominated by all stated validation blocks.",
            "Every status-bearing refusal precedes all target stores and preserves all 352 bytes.",
            "A checked nonzero generation below UINT64_MAX has an exact nonwrapping u64 successor.",
            "A complete expected352 match binds all previously saved bytes under exclusive stable access; it is not an atomic primitive."],
        static_inventory=inventory, public_commit_boundaries=derivation["public_commit_boundaries"],
        copied_functions=derivation["copied_private_functions"],
        ledger_adaptation=derivation["ledger_validator"],
        task_identity_derivation={
            "canonical_validator": "exact tw_ledger_valid predicates/CFG with only an inverse-checked base offset transport",
            "live_requirement": "child_state word80 in proposed ledger / word112 in record equals1",
            "replacement": "all128 ledger bytes, including registry epoch and both PID/incarnation pairs, remain identical",
            "source_identity_limits": "the retained ledger format itself assumes authenticated, exclusive external ownership"},
        byte_bounds=[
            dict(operation="init target zero scan", iteration="0 <= i < 352", root="current352", bytes=[0, 352]),
            dict(operation="complete expected compare", iteration="0 <= i < 352", roots=["expected352", "current352"], bytes=[0, 352]),
            dict(operation="ledger compare", iteration="0 <= i < 128", proposed_bytes=[0, 128], expected_bytes=[32, 160]),
            dict(operation="copy proposed", iteration="0 <= i < 320", source_bytes=[0, 320], target_bytes=[32, 352]),
            dict(operation="record header stores", offsets=[0, 8, 16, 24], word_bytes=8, maximum_end=32),
            dict(operation="canonical ledger reads", prefixes=[0, 32], original_bytes=[0, 128],
                 actual_root_bytes=[320, 352], highest_read_end=160),
            dict(operation="payload helpers", prefixes=[128, 160], extent=192,
                 exact_lengths=[320, 352], guard="len >= extent then base <= len - extent"),
            dict(operation="continuity word reads", proposed_payload_base=128, expected_payload_base=160,
                 maximum_relative_word_offset=160, word_bytes=8, maximum_end_in_record=328)],
        loop_arguments=[
            "Zero and equality loops start at i=0, test an unsigned bound before loading, and add1 only for i<bound.",
            "The copy loop writes exactly 320 one-byte destinations [32,352); all its indices are below352.",
            "Retained tw_read/tw_write and brk_read_word execute eight lanes with shifts0,8,...,56.",
            "The retained ledger zero helper scans the exact original bounded empty-ledger range, only with prefix0 or32.",
            "No dynamic address, subview, retained borrow, allocation, external call, recursion or privileged opcode is emitted."],
        continuity_derivation={
            "ELF48_and_geometry": "same bounded association cannot change its admitted accounting record or fixed brk geometry",
            "source_for_brk": "src/disk_init_brk_plan.hepta: brk_decision refuses changes at MAX; brk_commit only writes offsets32 and16",
            "brk_same_epoch": "retained successful changes advance epoch; equal epoch therefore requires all64 old bytes unchanged",
            "source_for_VM": "compatibility/disk-init-shared-vm-v2.json and disk-init-shared-vm-coordinator-contract.json",
            "VM_equation": "global = anon + (heap - 1), after anon <= MAX - (heap - 1); active=(anon-1)&1",
            "byte_only_change": "brk epoch may advance while both mapping generations and global remain unchanged",
            "skipped_observations": "allow increases greater than1; no invented equality between brk and heap generations",
            "limits": "each soft/hard pair remains unsigned ordered; zero, MAX and limits below usage remain representable",
            "incomplete": "monotonic metadata neither proves actual state coherence nor observes physical PTEs, occupied sets or permissions"},
        anti_replay_scope={
            "prevents_under_preconditions": "using an old exact record after a successful local replacement/invalidation",
            "not_prevented": ["external record reset/reuse", "forged expected and proposed bytes",
                              "concurrent writers", "task/MM identity replacement", "unsynchronized mixed snapshots"],
            "tombstone": "never accepted as a live expected record or all-zero init target",
            "exhaustion": "replace and invalidate at MAX return6 without any target mutation"},
        native_metadata=abi["metadata"],
        caller_obligations=abi["caller_obligations"], scope=scope(),
        dependencies=input_identities())



def documentation(source, inventory):
    counts = inventory["counts"]
    return f"""# Task-bound MM policy metadata lifetime

## Qualification and purpose

This is an inactive HIA source component with deterministic source generation,
static name/type/CFG checks and a conditional source derivation. Its source is
`{SOURCE_PATH}`, SHA256 `{sha(source)}`. There is no native compilation,
linking, subject call, library loading, guest execution or runtime activation in
this delivery. A separately recorded source-model check is not native execution
or a compiler/object correctness proof.

The component gives a bounded metadata association a private monotonic generation,
a complete expected-record comparison, and a retained tombstone. It uses the real
128-byte task-terminal ledger representation. It does not implement a current-task
or MM authority producer. The existing ledger itself requires authenticated,
exclusive external ownership; copying its bytes does not create that authority.

## Public interface

| Export | Complete roots in order | Machine words | Result |
| --- | --- | ---: | --- |
| `native_task_mm_policy_init` | proposed320 read; current352 mutable | 4 | u32 |
| `native_task_mm_policy_replace` | proposed320 read; expected352 read; current352 mutable | 6 | u32 |
| `native_task_mm_policy_invalidate` | expected352 read; current352 mutable | 4 | u32 |

The profile is `{PROFILE}`. Every export declares read, write and trap effects
(mask14). There are no external imports. The expected ABI metadata is HIALVW01
version1, contract1, three 320-byte export records after a 32-byte header: 992
bytes total. These are source ABI requirements, not an observation of a compiled
object. Internal source calls do not create external metadata call sites.

The fixed views lock permits at most six logical arguments and six register
words; a read or mutable view consumes two words. The pinned
`tools/hia_link_views_overlay.py` implements this in `view_signature`. This
component uses base offsets inside complete roots and requires no subview profile,
fourth external view, stack argument ABI or compiler-lock change.

All supplied roots must be honest, resident allocations of the declared size.
Read views may alias one another. The mutable current view must be disjoint from
every live argument and exclusively owned throughout the operation. Inputs remain
stable until return. The source checks lengths and bounded indices; it does not
authenticate pointers or detect arbitrary external aliasing.

## Representation

All words are little-endian u64. Proposed320 contains a complete canonical
ledger128 followed by payload192. Record352 is:

| Byte interval | Meaning |
| --- | --- |
| 0..7 | ASCII `HIAMPL01` format magic |
| 8..15 | Version1 |
| 16..23 | State1 live or state2 tombstone |
| 24..31 | Private association generation |
| 32..159 | Complete canonical task-terminal ledger128 |
| 160..351 | MM policy payload192 |

The only fresh target is all352 zero bytes. There is no reset, tombstone reuse or
rebind entry. The format magic is a discriminator, not a credential or default
authorization token.

Payload192 keeps the frozen payload builder's layout:

| Payload offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 48 | ELF accounting from the complete admitted image |
| 48 | 64 | Original brk state |
| 112 | 32 | DATA soft/hard and MEMLOCK soft/hard byte limits |
| 144 | 32 | Global, anonymous, heap generations and anonymous active index |
| 176 | 8 | Observed locked_vm page count |
| 184 | 8 | Observed default_locked encoding0 or1 |

The five copied payload format helpers are byte-identical to their frozen source.
They check representation and fixed geometry. They do not rerun complete ELF
admission or prove that any observation came from the current task/MM.
The original payload builder's complete ELF admission must be bound by a future
real producer to the same image and same guarded MM.

The format preserves real byte limits, including zero, UINT64_MAX and limits
below current usage, with unsigned soft<=hard. The brk absolute address ceiling
is a different field and unit. `locked_vm` is in pages; it is neither derived
from occupied heap pages nor filled with a default. No capability or authorized
Boolean is accepted.

## Transitions and refusal ordering

Initialization checks exact shapes, the canonical live-child ledger, payload
format, then all-zero current352. It copies all320 proposed bytes into
current[32:352], writes version1, state1 and generation1, and writes magic last.
Magic-last is an ordering detail under exclusive ownership, not an atomic
publication or memory-ordering protocol.

Replacement checks exact shapes, a canonical live expected record, every one
of its352 bytes against current, every proposed ledger byte against the saved
ledger, the new payload format, continuity, and generation headroom. Only then
does it copy320 bytes and write the successor private generation. A byte-identical
payload still consumes one private generation.

Invalidation checks exact shapes, a canonical live expected record, its complete
match with current, and generation headroom. It changes state to tombstone and
generation to old+1 while preserving the full ledger and payload. It does not
authenticate task exit or perform MM teardown.

All status-bearing refusals occur before the first target store. Under the stated
allocation, alias and stability preconditions, current352 remains byte-identical
on refusal. Writes are ordinary byte operations and are not atomic. A hardware
fault or violated external precondition is not a status-bearing refusal guarantee.

| u32 status | Meaning |
| ---: | --- |
| 0 | Metadata transition completed |
| 1 | Exact root shape refused |
| 2 | Proposed task ledger malformed or child not live |
| 3 | Initialization target has a nonzero byte |
| 4 | Expected record malformed or not live |
| 5 | Complete expected record stale, or proposed ledger changed |
| 6 | Private association generation exhausted |
| 7 | Proposed payload format refused |
| 8 | Bounded association continuity refused |

These are local component statuses. Zero is not a Linux syscall result, task
authorization or proof that physical mappings or permission changes occurred.

## Continuity within one bounded association

Replacement preserves every ELF accounting byte and the six fixed brk words at
offsets0,8,24,40,48,56. These are magic, version, minimum, absolute byte-address
ceiling and arena bounds. A changed image or MM requires real external
invalidation/lifetime handling and a new guarded producer; this interface cannot
silently rebind the record. Equality of ELF accounting48 is also not equality of
the complete image.

The new brk, global mapping, anonymous and heap epochs must not be smaller than
their saved values. Equal brk epoch additionally requires identical brk64. This
comes from the pinned brk decision/commit path: a changed byte break is refused
at maximum epoch, and a successful change writes the new current break and
successor epoch while retaining fixed geometry. Skipped observations may advance
an epoch by more than1.

The payload validator separately preserves the actual shared-v2 relationships:
global = anonymous + (heap - 1), with the unsigned overflow guard; active =
(anonymous - 1) & 1; heap<=brk epoch; heap generation1 requires the initial empty
break. There is no invented equality between heap and brk epochs. Byte-only brk
changes may advance the brk epoch while mapping generations remain unchanged.
Maximum epochs remain readable; mutation of the private association generation
at UINT64_MAX refuses before writes. Max-1 can transition once to Max.

The association generation, registry epoch, brk byte epoch and mapping
generations have different domains. Their monotonicity does not authenticate a
task, identify an MM, prove cross-root coherence, or provide a kernel lifetime
pin. Replaying an earlier full record fails only while the same exclusive
allocation is preserved and cannot be externally reset or reused.

## Reused real identity and source checks

The pinned `tw_ledger_valid` predicates and CFG are retained. The sole adaptation
adds a prefix parameter to view-carrying blocks and routes reads through prefix
offsets0 or32. The author mechanically reverses that transport and requires the
original function body byte-for-byte. Original `tw_read`, `tw_write` and
`tw_zero` are copied unchanged. The live child condition is checked explicitly;
the entire128-byte ledger, including registry epoch and both PID/incarnation
pairs, stays unchanged during replacement.

Generated source currently has {counts['functions']} functions,
{counts['blocks']} blocks, {counts['value_instructions']} value statements,
{counts['terminators']} terminators, {counts['local_call_sites']} local call sites
and {counts['typed_cfg_edges']} typed CFG edges. The author checks names/types,
call effects, public shape, nonrecursive calls, canonical LF text and the released
source capacities. A separate CFG dominance check requires every public
write-capable call to be in a commit block dominated by its validation chain.

These static checks support the manual source derivation. They do not execute
the HIA, prove the full HIA semantics, or qualify a native compiler or machine.
Expected loops scan352,128 or320 bytes with bounded unsigned indices; retained
word helpers use eight lanes with shift counts0..56. No raw address, allocation,
subview, external import or privileged opcode is emitted.

## Real producer work that remains

A real route must construct and authenticate task incarnation/current-frame to MM
binding, retain the MM lifetime, and hold one actual policy guard across capture
and use. It must read DATA and MEMLOCK limits, locked_vm and default lock state
from their genuine owner; tie ELF accounting to the actual admitted image; and
capture brk plus mapping generations from the same coherent state. None of those
facts may be inferred from this format magic, a pointer, a slot, a generation
number or guessed defaults.

The default32-byte disk-init process record has only terminal state, exit status,
terminating syscall and cleanup status. Its user-context descriptor supplies
machine/frame data with external authentication preconditions. Neither provides
the missing PID/incarnation/current-MM/limits authority binding.

A future snapshot consumer must compare the then-current complete live ledger
and association generation or exact record while holding that same lifetime and
synchronization guard. This component has no snapshot entry or synchronization
primitive. Exec, task-slot reuse and MM replacement require explicit producer and
invalidation edits. Actual physical ownership/PTE validation, permission checks,
live brk integration and the wider Linux system gates remain outside this source
milestone.

## Reproduction of source artifacts

Run `python3 -I -S -B tools/author_task_mm_policy_lifetime.py` to regenerate HIA,
ABI, conditional derivation and this document from pinned inputs. Add `--check`
to require exact existing bytes. Both modes perform ordinary Python source work
only. All13 dependencies are identity-checked and reread, and every output is
read back before a success receipt. No compiler, linker, native library, HIA
source interpreter, subject, prelink entry or guest is invoked.
""".encode("ascii")


def compose():
    inputs = bound_inputs()
    source, inventory, derivation = build_source(inputs)
    abi = abi_document(source, inventory, derivation)
    proof = proof_document(source, inventory, derivation, abi)
    outputs = {SOURCE_PATH: source, ABI_PATH: json_bytes(abi),
               PROOF_PATH: json_bytes(proof), DOC_PATH: documentation(source, inventory)}
    return outputs, inputs, inventory, derivation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check exact generated source/ABI/derivation/doc bytes without writing")
    args = parser.parse_args()
    try:
        outputs, inputs, inventory, derivation = compose()
        identities = {}
        for path, raw in outputs.items():
            destination = ROOT / path
            if args.check:
                require(destination.read_bytes() == raw, "generated artifact differs: " + path)
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
            require(destination.read_bytes() == raw, "artifact readback differs: " + path)
            identities[path] = dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))
        for path, raw in inputs.items():
            require((ROOT / path).read_bytes() == raw, "input changed during source generation: " + path)
        author_raw = Path(__file__).read_bytes()
        report = dict(schema="heptakernel.task-mm-policy-lifetime-author.v1",
                      status="PASS_SOURCE_ONLY", mode="check" if args.check else "write",
                      author=dict(path="tools/author_task_mm_policy_lifetime.py",
                                  bytes=len(author_raw), sha256=sha(author_raw),
                                  git_blob=git_blob(author_raw)),
                      artifacts=identities, inputs=input_identities(),
                      static_inventory=inventory,
                      public_commit_boundaries=derivation["public_commit_boundaries"],
                      inverse_ledger_adaptation_byte_identical=True,
                      inputs_reread=len(inputs), outputs_reread=len(outputs),
                      scope=scope())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="FAIL_SOURCE_ONLY", error=str(error))), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())



