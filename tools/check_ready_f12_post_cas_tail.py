#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a fixed post-CAS tail by symbolic data relations, without executing code.

The normal primitive contract is an explicit premise, not a proved runtime
admission. No old checker, input source, compiler, machine code, or emulator is
imported or invoked. The modeled domain begins after the LOCK instruction.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import stat
import struct
import sys
import traceback
from decimal import Decimal

PINS = {
  "source": {
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "decoder": {
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "execution": {
    "bytes": 9327,
    "sha256": "e4e0e7d9de7defab55ae3aeb8b8890c0ab5a754013d5f7e4321a826625aa6d24",
    "git_blob": "272e4c3f28c7a9cd9192352c104afdb006114463"
  },
  "stdout": {
    "bytes": 1307,
    "sha256": "83a57b01d6adbf8506a4cdda5fb107ecbbd8d49914e98533e2a1b7f79ce8c0b7",
    "git_blob": "b676b84ee70ecc21ffca7865c8f322a3daf752da"
  },
  "stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "primitive": {
    "bytes": 8815,
    "sha256": "e084de60c2762414d8f5165bb5aa3b29bfd09af58ade17b8830e1635575a1dcf",
    "git_blob": "522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65"
  }
}
METHOD_SCHEMA = "heptakernel.ready-selector-f12-post-cas-tail-relation.v1"
EXPECTED_METHOD = {"bytes": 65405, "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
                   "git_blob": "c225159382f26028c93b974d06a973c92960ded1"}
FN_PIN = {"bytes": 3613, "sha256": "5ca9990d135a3eac720a5374914cbd2d53f4fcf0c44ad8f63a4547b3b70509f8",
          "git_blob": "d2ca96708288209b36773c066e6fdb644f098555"}
TEXT_PIN = {"bytes": 72470, "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a",
            "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be"}
INTERVALS = ((24887, 24993), (25033, 25073))
ARITH_FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
MAX_FILE = 2 * 1024 * 1024
FRAME = 2224
ACTIVATION = (-4432, 16)
SCOPES = {"target_execution": False, "CPU_emulation": False, "compiler_invocation": False,
          "old_method_invocation": False, "atomic_instruction_transfer": False,
          "physical_atomicity_or_memory_ordering_proved": False,
          "pre_LOCK_value_relation_adopted": False, "runtime_admission": False,
          "whole_caller_unconditional_refinement": False, "whole_kernel_qualification": False}

class Refusal(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refusal(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def triple(value):
    require(type(value) is dict, "identity record")
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}


def stable_read(path, pin=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= MAX_FILE, "bounded regular file")
        if pin is not None:
            require(before.st_size == pin["bytes"], "complete declared input size")
        pieces, total = [], 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            total += len(part)
            require(total <= MAX_FILE, "whole input byte cap")
            pieces.append(part)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, k) == getattr(after, k) for k in fields), "stable complete input")
    finally:
        os.close(fd)
    raw = b"".join(pieces)
    require(len(raw) == before.st_size, "no short input")
    observed = identity(raw)
    if pin is not None:
        require(observed == pin, "complete input identity")
    return raw, observed


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def exact_json(raw):
    def reject_constant(token):
        raise Refusal("nonfinite JSON token " + token)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                      parse_int=int, parse_float=Decimal, parse_constant=reject_constant)


def json_bytes(value):
    def decimal_metadata(item):
        if isinstance(item, Decimal):
            return {"uninterpreted_metadata_decimal": str(item)}
        raise TypeError(type(item).__name__)
    return (json.dumps(value, sort_keys=True, indent=2, default=decimal_metadata) + "\n").encode()


def write_new(path, raw):
    require(len(raw) <= MAX_FILE, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            amount = os.write(fd, raw[offset:])
            require(amount > 0, "output write progress")
            offset += amount
        os.fsync(fd)
    finally:
        os.close(fd)
    reread, ident = stable_read(path)
    require(reread == raw and stat.S_IMODE(os.stat(path, follow_symlinks=False).st_mode) == 0o600,
            "whole output readback and mode")
    return ident

def parameters(text):
    if not text:
        return []
    items = []
    for field in text.split(","):
        match = re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)", field)
        require(match is not None, "source parameter grammar")
        items.append((match[1], match[2]))
    return items


def parse_source(module):
    starts = [m.start() for m in re.finditer(rb"(?m)^fn f12\(", module)]
    require(len(starts) == 1, "one complete f12 source")
    start = starts[0]
    end = module.find(b"\nend\n", start)
    require(end >= 0, "complete source end")
    raw = module[start:end + 5]
    require(identity(raw) == FN_PIN and start == 27355, "whole f12 source identity and offset")
    lines = raw.decode("ascii").splitlines()
    header = re.fullmatch(r"fn f12\(([^()]*)\) -> \(u64\) effects\(privilege,atomic,read,write,trap\) entry\(start\)", lines[0])
    require(header is not None, "fixed public source header")
    args = parameters(header[1])
    require(len(args) == 5, "f12 source arity")
    declarations = list(args)
    declared = dict(args)
    blocks, current = {}, None
    for line in lines[1:-1]:
        block = re.fullmatch(r"block ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)", line)
        if block:
            if current is not None:
                require(current["terminator"] is not None, "complete source block")
            name, params = block[1], parameters(block[2])
            require(name not in blocks, "unique source block")
            for var, ty in params:
                if var in declared:
                    require(name == "start" and (var, ty) in args, "only entry parameters repeat")
                else:
                    declared[var] = ty
                    declarations.append((var, ty))
            current = {"name": name, "parameters": params, "operations": [], "terminator": None}
            blocks[name] = current
            continue
        require(current is not None and current["terminator"] is None, "source instruction position")
        op = re.fullmatch(r"  (?:(\w+):(u64|u32|bool)|(_)) = ([A-Za-z_][A-Za-z_0-9.]*)\(([^()]*)\)(?: (\{.*\}))?", line)
        if op:
            name, ty = (op[1], op[2]) if op[1] else (None, None)
            if name is not None:
                require(name not in declared, "unique SSA name")
                declared[name] = ty
                declarations.append((name, ty))
            operands = [] if not op[5] else op[5].split(",")
            attrs = {} if op[6] is None else exact_json(op[6].encode())
            current["operations"].append({"result": name, "type": ty, "op": op[4],
                                          "args": operands, "attrs": attrs, "line": line})
            continue
        branch = re.fullmatch(r"  branch (\w+) (\w+)\(([^()]*)\) (\w+)\(([^()]*)\)", line)
        jump = re.fullmatch(r"  jump (\w+)\(([^()]*)\)", line)
        ret = re.fullmatch(r"  ret\((\w+)\)", line)
        if branch:
            current["terminator"] = {"kind": "branch", "condition": branch[1],
                                     "true": branch[2], "true_args": [] if not branch[3] else branch[3].split(","),
                                     "false": branch[4], "false_args": [] if not branch[5] else branch[5].split(",")}
        elif jump:
            current["terminator"] = {"kind": "jump", "target": jump[1],
                                     "args": [] if not jump[2] else jump[2].split(",")}
        elif ret:
            current["terminator"] = {"kind": "ret", "value": ret[1]}
        else:
            raise Refusal("unrecognized complete HIA source statement")
    require(lines[-1] == "end" and current is not None and current["terminator"] is not None,
            "complete final source block")
    require(list(blocks) == ["start", "decode", "check", "choose", "enter", "claim", "remove",
                             "compensate", "success", "invalid", "stale"], "complete fixed source blocks")
    require(len(declarations) == len(declared) == 102, "complete distinct source declarations")
    slots = {name: -32 - 16 * i for i, (name, ty) in enumerate(declarations)}
    return {"identity": identity(raw), "source_offset": start, "source_text": raw.decode("ascii"),
            "parameters": args, "blocks": blocks, "slots": slots,
            "declarations": [{"name": name, "type": ty, "offset": slots[name]}
                             for name, ty in declarations],
            "layout_convention": "Named SSA qwords in full declaration order, 16-byte stride from RBP-32; RBP-8 is separately saved output pointer. Padding is not assigned a value or control role."}


def source_tail_contract(parsed):
    blocks = parsed["blocks"]
    ops = blocks["compensate"]["operations"]
    require(len(ops) >= 2, "compensate tail")
    primitive, same = ops[-2:]
    require(primitive["op"] == "x86.atomic.cmpxchg64" and primitive["result"] == "seen"
            and primitive["type"] == "u64" and primitive["args"] == ["address", "afterword", "restored"]
            and primitive["attrs"] == {}, "source primitive result boundary")
    require(same["op"] == "compare.eq" and same["type"] == "bool" and same["result"] == "same"
            and same["args"] == ["seen", "afterword"] and same["attrs"] == {}, "source postprimitive comparison")
    term = blocks["compensate"]["terminator"]
    require(term == {"kind": "branch", "condition": "same", "true": "success", "true_args": [],
                     "false": "stale", "false_args": []}, "source branch uses returned-old equality")
    routes = {}
    for block_name in ("success", "stale"):
        block = blocks[block_name]
        require(block["parameters"] == [], "tail source has no phi arguments")
        active = block["operations"]
        fences = [op for op in active if op["op"] == "x86.fence.mfence"]
        constants = [op for op in active if op["op"] == "const"]
        require(len(constants) == 1 and len(active) == len(fences) + 1, "tail source operation domain")
        for fence in fences:
            require(fence["result"] is None and fence["args"] == [] and fence["attrs"] == {}, "source fence form")
        value = constants[0]
        require(value["type"] == "u64" and value["args"] == [] and set(value["attrs"]) == {"value"},
                "source return constant")
        n = value["attrs"]["value"]
        require(type(n) is int and 0 <= n < (1 << 64), "source return is a u64 constant")
        require(block["terminator"] == {"kind": "ret", "value": value["result"]}, "source return binding")
        routes[block_name] = {"constant": n, "variable": value["result"], "fences": len(fences)}
        require(active[-1] == value and active[:-1] == fences, "source fences precede constant/return")
    require(routes == {"success": {"constant": 0, "variable": "result", "fences": 1},
                       "stale": {"constant": 66, "variable": "retry", "fences": 0}},
            "source normal outcomes")
    expected_slots = {"afterword": -1552, "restored": -1568, "seen": -1584, "same": -1600,
                      "result": -1616, "bad": -1632, "retry": -1648}
    require(all(parsed["slots"][name] == off for name, off in expected_slots.items()),
            "whole source declaration layout including excluded invalid variable")
    return {"primitive_line": primitive["line"], "comparison_line": same["line"], "branch": term,
            "routes": routes, "source_derived_slots": expected_slots,
            "source_Q_instantiated_only_under_normal_primitive_premise": "q",
            "excluded_block": "invalid", "excluded_machine_interval": [24993, 25033],
            "source_invalid_return_is_not_proved_by_this_checker": True}


def text_bytes(raw):
    require(raw[:16] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "ELF64 little-endian identity")
    require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "x86-64 relocatable input")
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    entsize, count, names_index = struct.unpack_from("<HHH", raw, 58)
    require(entsize == 64 and 1 <= count <= 64 and names_index < count
            and shoff + count * 64 <= len(raw), "bounded full section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * 64) for i in range(count)]
    names = sections[names_index]
    require(names[1] == 3 and names[4] + names[5] <= len(raw), "section name string table")
    strings = raw[names[4]:names[4] + names[5]]
    found = []
    for index, sec in enumerate(sections):
        require(sec[0] < len(strings), "section name offset")
        end = strings.find(b"\0", sec[0])
        require(end >= 0, "terminated section name")
        if strings[sec[0]:end] == b".text":
            found.append((index, sec))
    require(len(found) == 1, "unique complete text")
    index, sec = found[0]
    require(sec[1] == 1 and sec[2] == 6 and sec[4] + sec[5] <= len(raw), "ordinary nonwritable text bytes")
    text = raw[sec[4]:sec[4] + sec[5]]
    require(identity(text) == TEXT_PIN, "whole text identity")
    return text, {"section_index": index, "file_offset": sec[4], "identity": identity(text)}

def register(name, access):
    table = {"rax": ("rax", 64), "rcx": ("rcx", 64), "rdx": ("rdx", 64),
             "rbp": ("rbp", 64), "rsp": ("rsp", 64), "al": ("rax", 8), "eax": ("rax", 32)}
    require(name in table, "fixed register domain")
    parent, width = table[name]
    writes = access in ("write", "read_write")
    return {"kind": "register", "name": name, "parent": parent, "width": width, "bit_offset": 0,
            "access": access, "write_zeroes_parent_bits": [32, 64] if writes and width == 32 else None,
            "write_preserves_parent_bits": [8, 64] if writes and width == 8 else None}


def memory(base, displacement, access):
    return {"kind": "memory", "base": base, "index": None, "scale": 1, "displacement": displacement,
            "width": 64, "address_width": 64, "segment": "default",
            "address_arithmetic": "modulo_2^64; validity is not proved",
            "rip_next_offset": None, "rip_relative_target": None, "access": access}


def immediate(raw, operation_width, interpretation):
    value = int.from_bytes(raw, "little")
    signed = int.from_bytes(raw, "little", signed=True)
    return {"kind": "immediate", "raw_hex": raw.hex(), "encoded_width": len(raw) * 8,
            "operation_width": operation_width, "unsigned_value": value, "signed_value": signed,
            "effective_value": signed if interpretation == "sign_extend" else value,
            "interpretation": interpretation, "access": "read"}


def flag_shape(op):
    all_flags = list(ARITH_FLAGS)
    out = {"read": [], "defined": [], "undefined": [], "constant": {},
           "preserved": all_flags, "conditional": None}
    if op == "cmp":
        out.update(defined=all_flags, preserved=[])
    elif op == "test":
        out.update(defined=["PF", "ZF", "SF"], undefined=["AF"],
                   constant={"CF": 0, "OF": 0}, preserved=[])
    elif op in ("sete", "je"):
        out["read"] = ["ZF"]
    return out


def raw_shape(at, raw):
    require(type(at) is int and type(raw) is bytes and 1 <= len(raw) <= 10, "bounded fixed raw shape")
    size = len(raw)
    rex, modrm = None, None
    opcode, op, width = None, None, None
    operands, implicit, effect, sync, condition = [], [], None, None, None
    control = {"kind": "fallthrough", "target": None, "fallthrough": at + size,
               "trap": None, "call_fallthrough_requires_normal_return": False}
    if raw[:1] == b"\x48":
        rex = {"byte": 72, "W": 1, "R": 0, "X": 0, "B": 0}
    if size == 7 and raw[:2] in (b"\x48\x89", b"\x48\x8b"):
        opcode, op, width = raw[1:2].hex(), "mov", 64
        byte = raw[2]
        allowed = {0x85: ("rax", "rbp"), 0x8d: ("rcx", "rbp"),
                   0x95: ("rdx", "rbp"), 0x82: ("rax", "rdx")}
        require(byte in allowed, "fixed tail ModRM memory form")
        target, base = allowed[byte]
        disp = int.from_bytes(raw[3:7], "little", signed=True)
        modrm = {"byte": byte, "mode": 2, "reg": (byte >> 3) & 7, "rm": byte & 7,
                 "sib": None, "displacement": {"bytes": 4, "raw_hex": raw[3:].hex(), "signed": disp}}
        if raw[1] == 0x89:
            operands = [memory(base, disp, "write"), register(target, "read")]
        else:
            operands = [register(target, "write"), memory(base, disp, "read")]
    elif raw in (b"\x48\x39\xc8", b"\x48\x85\xc0", b"\x0f\x94\xc0", b"\x0f\xb6\xc0"):
        forms = {b"\x48\x39\xc8": ("cmp", "39", 64),
                 b"\x48\x85\xc0": ("test", "85", 64),
                 b"\x0f\x94\xc0": ("sete", "0f94", 8),
                 b"\x0f\xb6\xc0": ("movzbl", "0fb6", 32)}
        op, opcode, width = forms[raw]
        byte = raw[-1]
        modrm = {"byte": byte, "mode": 3, "reg": (byte >> 3) & 7, "rm": byte & 7,
                 "sib": None, "displacement": {"bytes": 0, "raw_hex": "", "signed": 0}}
        if op == "cmp":
            operands = [register("rax", "read"), register("rcx", "read")]
        elif op == "test":
            operands = [register("rax", "read"), register("rax", "read")]
        elif op == "sete":
            operands = [register("al", "write")]
            condition = {"flags_read": ["ZF"], "predicate": "ZF == 1"}
        else:
            operands = [register("eax", "write"), register("al", "read")]
    elif size == 10 and raw[:2] == b"\x48\xb8":
        opcode, op, width = "b8", "movabs", 64
        operands = [register("rax", "write"), immediate(raw[2:], 64, "bit_pattern")]
    elif (size == 6 and raw[:2] == b"\x0f\x84") or (size == 5 and raw[:1] == b"\xe9"):
        conditional = raw[0] == 15
        opcode, op = ("0f84", "je") if conditional else ("e9", "jmp")
        encoded = immediate(raw[-4:], 64, "sign_extend")
        target = at + size + encoded["signed_value"]
        operands = [{"kind": "relative_target", "text_offset": target, "encoding": encoded, "access": "control"}]
        control.update(kind="conditional_branch" if conditional else "direct_jump", target=target,
                       fallthrough=at + size if conditional else None)
        if conditional:
            condition = {"flags_read": ["ZF"], "predicate": "ZF == 1"}
    elif raw == b"\x0f\xae\xf0":
        opcode, op = "0fae", "mfence"
        modrm = {"byte": 240, "mode": 3, "reg": 6, "rm": 0, "sib": None,
                 "displacement": {"bytes": 0, "raw_hex": "", "signed": 0}}
        sync = {"kind": "MFENCE_encoding_annotation", "required_architectural_feature": "SSE2",
                "platform_feature_checked": False, "instruction_stream_serialization_claimed": False,
                "memory_ordering_or_physical_execution_proved": False}
    elif raw == b"\xc9":
        opcode, op, width = "c9", "leave", 64
        implicit = [register("rbp", "read_write"), register("rsp", "write")]
        effect = {"rsp_after": "old_rbp + 8", "rbp_after": "qword[old_rbp]",
                  "memory": [{"access": "read", "address": "old_rbp", "width": 64}]}
    elif raw == b"\xc3":
        opcode, op, width = "c3", "ret", 64
        implicit = [register("rsp", "read_write")]
        effect = {"rsp_change": 8, "rip_after": "qword[old_rsp]",
                  "memory": [{"access": "read", "address": "old_rsp", "width": 64}],
                  "platform_shadow_stack_effects": "outside stated execution model"}
        control.update(kind="return", fallthrough=None)
    else:
        raise Refusal("encoding outside post-CAS tail data profile")
    return {"function": "f12", "text_offset": at, "next_offset": at + size, "size": size,
            "raw_hex": raw.hex(), "mnemonic": op, "operand_width": width,
            "operand_order": "semantic destination/lhs first", "operands": operands,
            "implicit_operands": implicit, "encoding": {"legacy_prefixes": [], "rex": rex,
                                                       "opcode_hex": opcode, "modrm": modrm},
            "flags": flag_shape(op), "condition": condition, "control": control,
            "stack_effect": effect, "synchronization": sync}


def validate_rows(rows, text):
    require(type(rows) is list and len(rows) == 27, "27 exact post-CAS records")
    by_at, covered = {}, set()
    for row in rows:
        require(type(row) is dict and type(row.get("text_offset")) is int
                and type(row.get("size")) is int, "integer raw record framing")
        at, size = row["text_offset"], row["size"]
        require(at not in by_at and any(a <= at < at + size <= b for a, b in INTERVALS),
                "unique record wholly inside selected interval")
        raw = text[at:at + size]
        require(raw.hex() == row["raw_hex"], "saved record equals original object bytes")
        require(exact_equal(row, raw_shape(at, raw)), "independent full raw/operand/flags/control shape")
        for position in range(at, at + size):
            require(position not in covered, "no overlapping selected instruction")
            covered.add(position)
        by_at[at] = row
    expected = {i for a, b in INTERVALS for i in range(a, b)}
    require(covered == expected and len(covered) == 146, "complete two-interval byte coverage")
    require([r["text_offset"] for r in rows] == sorted(by_at), "ascending original record order")
    edges = []
    for at, row in by_at.items():
        c = row["control"]
        if c["kind"] == "return":
            successors = ["return"]
        elif c["kind"] == "conditional_branch":
            successors = [c["target"], c["fallthrough"]]
        elif c["kind"] == "direct_jump":
            successors = [c["target"]]
        else:
            require(c["kind"] == "fallthrough", "no CALL/atomic/trap transfer in post-CAS tail")
            successors = [c["fallthrough"]]
        for target in successors:
            require(target == "return" or target in by_at, "every tail edge is covered or a normal RET")
            edges.append({"from": at, "to": target})
    require(len(edges) == 28 and len({(e["from"], e["to"]) for e in edges}) == 28,
            "complete fixed tail CFG")
    require([r["text_offset"] for r in rows if r["mnemonic"] == "ret"] == [24992, 25072],
            "exact two return boundaries")
    require([r["text_offset"] for r in rows if r["mnemonic"] == "mfence"] == [24950],
            "exact retained fence")
    return by_at, edges

def exact_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(exact_equal(left[k], right[k]) for k in left)
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(exact_equal(a, b) for a, b in zip(left, right))
    return left == right


def bind_saved_evidence(inputs, parsed, text):
    decoder = exact_json(inputs["decoder"])
    execution = exact_json(inputs["execution"])
    summary = exact_json(inputs["stdout"])
    contract = exact_json(inputs["primitive"])
    require(inputs["stderr"] == b"" and execution["stderr"]["text"] == "", "complete original decoder stderr")
    require(execution["stdout"]["text"].encode() == inputs["stdout"], "complete original stdout bytes")
    require(triple(execution["stdout"]) == PINS["stdout"]
            and triple(execution["stderr"]) == PINS["stderr"], "original stream identities")
    terminal = execution["original_terminal"]
    require(execution["original_initial"] == terminal and execution["session"] is None,
            "same original synchronous terminal")
    require(type(terminal["exit_code"]) is int and terminal["exit_code"] == 0
            and terminal["chunk_id"] == "26e5b0" and terminal["output"] == ""
            and "session_id" not in terminal, "original decoder successful terminal")
    require(execution["new_decoder_calls"] == 1 and execution["old_decoder_calls"] == 0
            and execution["target_calls"] == 0, "original invocation scope")
    require(execution["launch"]["source"] == EXPECTED_METHOD
            and decoder["method"] == EXPECTED_METHOD, "actual decoder source identity")
    require(triple(execution["report"]) == PINS["decoder"] and summary["report"] == PINS["decoder"],
            "whole original report bound to streams and terminal")
    require(decoder["status"] == summary["status"] == "FIXED_F12_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS"
            and decoder["schema"] == "heptakernel.ready-selector-f12-suffix-data-decode.v1",
            "completed fixed data decoder result")
    require(decoder["complete_postreads_equal"] is True and summary["postreads_equal"] is True,
            "original input/output postreads")
    require(decoder["inputs"]["source"] == PINS["source"]
            and decoder["inputs"]["object"] == PINS["object"]
            and triple(decoder["text_section"]) == TEXT_PIN, "same complete module and object")
    require(decoder["source_binding"]["name"] == "f12"
            and decoder["source_binding"]["whole_function_identity"] == parsed["identity"],
            "same complete f12 source")
    for key in ("target_execution", "object_loading", "compiler_invocation", "old_project_method_execution",
                "CMPXCHG_or_MFENCE_executed", "physical_atomicity_or_memory_ordering_proved"):
        require(decoder["scope"][key] is False, "decoder evidence stays data-only")
    require(len(decoder["instructions"]) == decoder["instruction_count"] == 231, "complete original suffix records")
    selected = [r for r in decoder["instructions"]
                if any(a <= r["text_offset"] < b for a, b in INTERVALS)]
    boundary = [r for r in decoder["instructions"] if r["text_offset"] == 24882]
    require(len(boundary) == 1 and text[24882:24887] == bytes.fromhex("f0480fb10a"),
            "one fixed preceding atomic boundary")
    locked = boundary[0]
    require(locked["raw_hex"] == "f0480fb10a" and locked["size"] == 5
            and locked["mnemonic"] == "cmpxchg" and locked["control"]["fallthrough"] == 24887
            and locked["encoding"]["legacy_prefixes"] == ["f0"]
            and locked["implicit_operands"] == [register("rax", "conditional_read_write")],
            "saved LOCK fields bound without transfer")
    require(contract["schema"] == "heptakernel.f12-normal-atomic-fence-contract.v1"
            and contract["status"] == "CONDITIONAL_NORMAL_PRIMITIVE_CONTRACT_DRAFT"
            and contract["scope"]["documentation_only"] is True, "primitive is a conditional written contract")
    evidence = contract["fixed_evidence"]
    require(evidence["whole_hia_source"] == PINS["source"] and evidence["whole_object"] == PINS["object"]
            and evidence["f12_function"] == FN_PIN, "primitive contract fixed to same source/object")
    require(evidence["cmpxchg_bytes"]["text_offset"] == 24882
            and evidence["cmpxchg_bytes"]["raw_hex"] == locked["raw_hex"], "same single atomic boundary")
    primitive = contract["normal_cmpxchg64"]
    require(primitive["encoding"] == "f0 48 0f b1 0a"
            and primitive["prestate"] == {"RDX": "a", "RAX": "e", "RCX": "d"}
            and primitive["operation"] == "compare_exchange_old64(S,e,d)", "normal primitive contract form")
    require(primitive["cases"] == [
                {"when": "q==e", "destination_write": "d", "RAX": "q (equal to e)", "ZF": 1},
                {"when": "q!=e", "destination_write": "q", "RAX": "q", "ZF": 0}],
            "normal returned old value is q under either event case")
    require(contract["environment"]["f12_stack"]["complete_activation_half_open"] == list(ACTIVATION)
            and contract["environment"]["f12_stack"]["geometry_is_not_mapping_or_physical_separation"] is True,
            "retain complete caller/helper/control activation premise")
    require(contract["normal_mfence"]["encoding"] == "0f ae f0", "same existing fence contract")
    binding = {
        "decoder": PINS["decoder"], "decoder_original_execution": PINS["execution"],
        "decoder_method": EXPECTED_METHOD, "original_terminal": terminal,
        "original_stdout": PINS["stdout"], "original_stderr": PINS["stderr"],
        "primitive_contract": PINS["primitive"], "primitive_status": contract["status"],
        "primitive_is_adopted_only_as_explicit_conditional_premise": True,
        "preceding_LOCK_record_bound_not_transferred": locked,
        "no_pre_LOCK_proof_is_adopted": True,
        "complete_contract_environment_preserved": contract["environment"],
        "normal_fence_limits_preserved": contract["normal_mfence"],
        "q_is_event_value_not_entry_or_return_time_shared_memory": contract["cell"]["q"]
    }
    return selected, binding

Q = ("variable64", "q")
E = ("variable64", "e")
OUT = ("symbolic_pointer", "saved_output")
P = ("frame_address", "P", 0)
OLD_BP = ("variable64", "saved_caller_BP")
RETURN_PC = ("variable64", "saved_return_PC")


def const(value, width=64):
    require(type(value) is int and 0 <= value < (1 << width), "bounded bitvector constant")
    return ("constant", width, value)


def eq64(left, right):
    if left == right:
        return ("boolean", True)
    if left[0] == right[0] == "constant":
        return ("boolean", left[2] == right[2])
    return ("eq64", left, right)


def negated(value):
    if value[0] == "boolean":
        return ("boolean", not value[1])
    if value[0] == "not":
        return value[1]
    return ("not", value)


def bool_word(value, width):
    require(width in (8, 64), "boolean bitvector width")
    if value[0] == "boolean":
        return const(int(value[1]), width)
    return ("boolean_word", width, value)


def low_byte(value):
    if value[0] == "replace_low8":
        return value[2]
    if value[0] == "constant":
        return const(value[2] & 255, 8)
    return ("extract_low8", value)


def zero_extend_byte(value):
    if value[0] == "boolean_word" and value[1] == 8:
        return bool_word(value[2], 64)
    if value[0] == "constant" and value[1] == 8:
        return const(value[2], 64)
    return ("zero_extend_8_to_64", value)


def is_zero(value):
    if value[0] == "constant":
        return ("boolean", value[2] == 0)
    if value[0] == "boolean_word":
        return negated(value[2])
    return ("eq_zero64", value)


def condition_truth(value, equal_case):
    if value == ("eq64", Q, E):
        return equal_case
    if value[0] == "boolean":
        return value[1]
    if value[0] == "not":
        return not condition_truth(value[1], equal_case)
    raise Refusal("branch condition not established by q/e equality partition")


def initial_state():
    return {"registers": {"rax": Q, "rcx": ("unknown", "volatile_rcx"),
                          "rdx": ("unknown", "volatile_rdx"), "rbp": P,
                          "rsp": ("frame_address", "P", -FRAME)},
            "memory": {-1552: {"value": E, "writer": "preserved_postprimitive_premise"},
                       -8: {"value": OUT, "writer": "preserved_postprimitive_premise"},
                       0: {"value": OLD_BP, "writer": "preserved_control_premise"},
                       8: {"value": RETURN_PC, "writer": "preserved_control_premise"}},
            "flags": {flag: {"value": ("unknown", "forgotten_CAS_" + flag), "writer": None}
                      for flag in ARITH_FLAGS},
            "output_writes": [], "fences": [], "returned": None, "trace": []}

def read_register(state, name):
    parent = "rax" if name in ("al", "eax") else name
    require(parent in state["registers"], "tracked register read")
    value = state["registers"][parent]
    require(value[0] != "unknown", "no dependence on forgotten volatile register")
    if name == "al":
        return low_byte(value)
    require(name != "eax", "no unmodeled 32-bit source read")
    return value


def read_operand(state, operand, event):
    kind = operand["kind"]
    if kind == "register":
        value = read_register(state, operand["name"])
        event["register_reads"].append({"register": operand["name"], "value": value})
        return value
    if kind == "immediate":
        return const(operand["effective_value"])
    require(kind == "memory" and operand["base"] == "rbp"
            and read_register(state, "rbp") == P, "fixed private frame read")
    offset = operand["displacement"]
    require(offset in state["memory"], "no assumed initialization of unused frame or padding")
    cell = state["memory"][offset]
    event["memory_reads"].append({"region": "private_activation", "offset": offset,
                                  "bytes": 8, "value": cell["value"], "writer": cell["writer"]})
    return cell["value"]


def write_operand(state, operand, value, event, slots):
    if operand["kind"] == "register":
        require(operand["width"] == 64 and operand["name"] in ("rax", "rcx", "rdx"),
                "ordinary whole-register assignment")
        state["registers"][operand["name"]] = value
        event["register_writes"].append({"register": operand["name"], "value": value})
        return
    require(operand["kind"] == "memory" and operand["width"] == 64, "qword write form")
    if operand["base"] == "rbp":
        require(read_register(state, "rbp") == P, "same frame base before epilogue")
        offset = operand["displacement"]
        allowed = {slots[name] for name in ("seen", "same", "result", "retry")}
        require(offset in allowed, "only source-derived post-CAS private result cells written")
        require(ACTIVATION[0] <= offset and offset + 8 <= 0, "private write in full activation")
        for protected in (-1552, -8, 0, 8):
            require(offset + 8 <= protected or protected + 8 <= offset, "preserved expected/output/control cells")
        state["memory"][offset] = {"value": value, "writer": event["offset"]}
        event["memory_writes"].append({"region": "private_activation", "offset": offset,
                                       "bytes": 8, "value": value})
    else:
        require(operand["base"] == "rdx" and operand["displacement"] == 0
                and read_register(state, "rdx") == OUT, "same saved external result pointer")
        write = {"region": "external_result", "pointer": OUT, "bytes": 8,
                 "value": value, "offset": event["offset"],
                 "physical_nonaliasing_is_explicit_premise": True}
        state["output_writes"].append(write)
        event["memory_writes"].append(write)


def read_flag(state, flag, event):
    cell = state["flags"][flag]
    require(cell["writer"] is not None and cell["value"][0] not in ("unknown", "undefined"),
            "flag consumer has no post-boundary definition")
    event["flags_read"].append({"flag": flag, "writer": cell["writer"], "value": cell["value"]})
    return cell["value"]


def set_flag(state, flag, value, event):
    state["flags"][flag] = {"value": value, "writer": event["offset"]}
    event["flags_written"][flag] = value

def symbolic_step(state, row, slots, equal_case):
    at, op = row["text_offset"], row["mnemonic"]
    event = {"offset": at, "raw_hex": row["raw_hex"], "op": op,
             "register_reads": [], "register_writes": [], "memory_reads": [],
             "memory_writes": [], "flags_read": [], "flags_written": {}}
    operands = row["operands"]
    next_pc = row["control"]["fallthrough"]
    if op in ("mov", "movabs"):
        value = read_operand(state, operands[1], event)
        write_operand(state, operands[0], value, event, slots)
    elif op == "cmp":
        left = read_operand(state, operands[0], event)
        right = read_operand(state, operands[1], event)
        for flag in ARITH_FLAGS:
            value = eq64(left, right) if flag == "ZF" else ("comparison_flag", flag, left, right)
            set_flag(state, flag, value, event)
    elif op == "sete":
        pred = read_flag(state, "ZF", event)
        old = read_register(state, "rax")
        value = ("replace_low8", old, bool_word(pred, 8))
        state["registers"]["rax"] = value
        event["register_reads"].append({"register": "rax_high_56_preserved", "value": old})
        event["register_writes"].append({"register": "al", "value": bool_word(pred, 8),
                                         "whole_parent": value, "preserved_bits": [8, 64]})
    elif op == "movzbl":
        byte = read_operand(state, operands[1], event)
        value = zero_extend_byte(byte)
        state["registers"]["rax"] = value
        event["register_writes"].append({"register": "eax", "whole_parent": value,
                                         "zero_extension_into_bits": [8, 64]})
    elif op == "test":
        left = read_operand(state, operands[0], event)
        right = read_operand(state, operands[1], event)
        require(left == right, "fixed TEST of the same register expression")
        for flag in ARITH_FLAGS:
            if flag in ("CF", "OF"):
                value = ("boolean", False)
            elif flag == "AF":
                value = ("undefined", "logical_TEST_AF")
            elif flag == "ZF":
                value = is_zero(left)
            else:
                value = ("logical_result_flag", flag, left)
            set_flag(state, flag, value, event)
    elif op == "je":
        pred = read_flag(state, "ZF", event)
        taken = condition_truth(pred, equal_case)
        next_pc = row["control"]["target"] if taken else row["control"]["fallthrough"]
        event["branch"] = {"condition": pred, "taken": taken, "next": next_pc,
                           "partition": "q == e" if equal_case else "q != e"}
    elif op == "jmp":
        next_pc = row["control"]["target"]
    elif op == "mfence":
        state["fences"].append(at)
        event["normal_MFENCE_completion_is_a_premise"] = True
        event["physical_ordering_or_shared_value_at_return_proved"] = False
    elif op == "leave":
        require(state["registers"]["rbp"] == P
                and state["registers"]["rsp"] == ("frame_address", "P", -FRAME),
                "unchanged current frame base and stack pointer before LEAVE")
        saved = state["memory"][0]
        require(saved["value"] == OLD_BP, "preserved saved caller BP")
        event["memory_reads"].append({"region": "control", "offset": 0, "bytes": 8,
                                      "value": OLD_BP, "writer": saved["writer"]})
        state["registers"]["rbp"] = OLD_BP
        state["registers"]["rsp"] = ("frame_address", "P", 8)
        event["normal_LEAVE_memory_read_is_a_premise"] = True
    elif op == "ret":
        require(state["registers"]["rbp"] == OLD_BP
                and state["registers"]["rsp"] == ("frame_address", "P", 8),
                "RET consumes original incoming control word")
        saved = state["memory"][8]
        require(saved["value"] == RETURN_PC, "preserved original return PC")
        event["memory_reads"].append({"region": "control", "offset": 8, "bytes": 8,
                                      "value": RETURN_PC, "writer": saved["writer"]})
        state["registers"]["rsp"] = ("frame_address", "P", 16)
        state["returned"] = {"ret_offset": at, "return_pc": RETURN_PC, "caller_BP": OLD_BP,
                             "post_RET_RSP": ("frame_address", "P", 16)}
        event["normal_RET_validity_and_platform_premises_required"] = True
        next_pc = "return"
    else:
        raise Refusal("operation outside symbolic tail statement domain")
    event["next"] = next_pc
    state["trace"].append(event)
    return next_pc


def prove_tail(by_at, edges, source):
    slots, source_contract = source["slots"], source_tail_contract(source)
    routes, all_offsets, used_edges = [], set(), set()
    for equal_case in (True, False):
        state = initial_state()
        pc, visited = 24887, set()
        while pc != "return":
            require(pc in by_at and pc not in visited and len(visited) < 28,
                    "bounded acyclic covered tail path")
            visited.add(pc)
            before = pc
            pc = symbolic_step(state, by_at[before], slots, equal_case)
            used_edges.add((before, pc))
        name = "success" if equal_case else "stale"
        route = source_contract["routes"][name]
        result = const(route["constant"])
        require(len(state["output_writes"]) == 1 and state["output_writes"][0]["value"] == result,
                "machine result vector equals source return")
        require(state["registers"]["rax"] == result, "final whole RAX value from exact source constant")
        require(state["fences"] == ([24950] if route["fences"] == 1 else []),
                "source and machine fence route agree under normal completion")
        require(state["memory"][slots["seen"]]["value"] == Q, "source seen receives normal event q")
        require(state["memory"][slots["same"]]["value"] == bool_word(eq64(Q, E), 64),
                "full qword normalized source comparison result")
        require(state["memory"][slots[route["variable"]]]["value"] == result,
                "source return constant stored in its declared slot")
        require(state["memory"][-1552]["value"] == E and state["memory"][-8]["value"] == OUT
                and state["memory"][0]["value"] == OLD_BP and state["memory"][8]["value"] == RETURN_PC,
                "expected value, output pointer and both controls preserved")
        flags_read = [{"instruction": event["offset"], **read}
                      for event in state["trace"] for read in event["flags_read"]]
        require([(x["instruction"], x["flag"], x["writer"]) for x in flags_read] ==
                [(24911, "ZF", 24908), (24934, "ZF", 24931)],
                "both ZF consumers use fresh non-CAS definitions")
        require(state["returned"]["ret_offset"] == (24992 if equal_case else 25072),
                "correct source route reaches exact RET")
        reads = [x for event in state["trace"] for x in event["memory_reads"]]
        writes = [x for event in state["trace"] for x in event["memory_writes"]]
        require({x["offset"] for x in reads if x["region"] == "control"} == {0, 8},
                "both original control qwords are explicit reads")
        require(all(x["region"] in ("private_activation", "external_result") for x in writes),
                "no shared S read or write modeled in this tail")
        all_offsets.update(visited)
        routes.append({"partition": "q == e" if equal_case else "q != e",
                       "source_block": name, "source_return_constant": route["constant"],
                       "trace": state["trace"], "instructions_on_path": len(state["trace"]),
                       "flags_read": flags_read, "memory_reads": reads, "memory_writes": writes,
                       "normal_fences": state["fences"], "output_write": state["output_writes"][0],
                       "returned": state["returned"],
                       "no_return_is_asserted_if_fence_or_epilogue_fails": True,
                       "no_shared_value_at_return_is_inferred": True})
    require(all_offsets == set(by_at), "two exhaustive q/e partitions cover every selected instruction")
    require(used_edges == {(e["from"], e["to"]) for e in edges}, "every selected CFG edge covered")
    return {"domain": "All q,e in unsigned 64-bit bit patterns; two complementary equality classes.",
            "partition_exhaustiveness": "q=e or q!=e; no numeric sample representatives are used.",
            "routes": routes, "complete_instruction_coverage": sorted(all_offsets),
            "complete_CFG_edges": edges, "source_tail": source_contract,
            "CAS_flags_at_entry": {f: "UNKNOWN" for f in ARITH_FLAGS},
            "CAS_flags_consumed": False, "distinct_ZF_consumers": 2,
            "ZF_writer_relation": [{"consumer": 24911, "writer": 24908},
                                   {"consumer": 24934, "writer": 24931}],
            "other_arithmetic_flag_values_are_not_part_of_the_return_value_theorem": True}


def refusal_controls(rows, text, slots):
    cases = []
    def rejected(label, mutated):
        try:
            validate_rows(mutated, text)
        except Refusal as error:
            cases.append({"name": label, "result": "REJECT", "message": str(error)})
        else:
            raise Refusal("synthetic metadata mutation unexpectedly admitted: " + label)
    mutated = copy.deepcopy(rows)
    next(r for r in mutated if r["text_offset"] == 24911)["operands"][0]["parent"] = "rcx"
    rejected("SETE wrong 64-bit parent", mutated)
    mutated = copy.deepcopy(rows)
    next(r for r in mutated if r["text_offset"] == 24914)["operands"][0]["write_zeroes_parent_bits"] = None
    rejected("MOVZX loses high-zero metadata", mutated)
    mutated = copy.deepcopy(rows)
    next(r for r in mutated if r["text_offset"] == 24901)["operands"][1]["displacement"] = -1568
    rejected("expected-value load names desired-value cell", mutated)
    mutated = copy.deepcopy(rows)
    next(r for r in mutated if r["text_offset"] == 24934)["control"]["target"] = 24950
    rejected("conditional branch metadata disagrees with rel32", mutated)
    mutated = copy.deepcopy(rows)
    next(r for r in mutated if r["text_offset"] == 24950)["flags"]["undefined"] = ["ZF"]
    rejected("MFENCE wrongly invalidates ZF", mutated)
    try:
        symbolic_step(initial_state(), next(r for r in rows if r["text_offset"] == 24911), slots, True)
    except Refusal as error:
        cases.append({"name": "SETE with only forgotten CAS flags", "result": "REJECT", "message": str(error)})
    else:
        raise Refusal("unknown CAS flags unexpectedly usable")
    require(len(cases) == 6, "finite meaningful metadata/state refusal controls")
    return {"count": len(cases), "cases": cases,
            "scope": "Synthetic decoded metadata and abstract flags only; no target inputs or execution."}

def explicit_premises(source):
    return {
        "classification": "Sufficient symbolic entry and environment premises; not measured runtime facts.",
        "entry_text_offset": 24887,
        "normal_primitive": "The separately fixed normal contract has completed at 24882 and reached 24887 with RAX=q.",
        "symbolic_values": {"q": "arbitrary u64 value at that atomic event", "e": "arbitrary u64 expected value",
                            "source_seen": "q only under the normal primitive premise",
                            "source_afterword": "e only under the separate pre-LOCK value relation"},
        "registers": {"RAX": "q", "RBP": "P", "RSP": "P-2224",
                      "other_volatile_values": "Forgotten until written by covered instructions."},
        "private_qwords": [
            {"offset": source["slots"]["afterword"], "bytes": 8, "value": "e"},
            {"offset": -8, "bytes": 8, "value": "saved external result pointer"},
            {"offset": 0, "bytes": 8, "value": "saved caller BP"},
            {"offset": 8, "bytes": 8, "value": "original incoming return PC"}],
        "flags": {flag: "UNKNOWN; no CMPXCHG flag is used" for flag in ARITH_FLAGS},
        "complete_activation_half_open": list(ACTIVATION),
        "normal_memory": [
            "Actual complete activation, admitted code, input/result lifetimes and translations remain valid with appropriate permissions; address arithmetic does not wrap.",
            "S is physically disjoint from the complete activation [-4432,16), code, arguments, results and private proof-owned cells.",
            "External result bytes and input regions are physically disjoint from the complete activation and code, retaining the stronger preproof ownership assumptions.",
            "Private frame, expected value, saved result pointer and both control qwords do not suffer asynchronous or other-actor interference.",
            "Different virtual addresses are not accepted as proof of physical separation.",
            "The unused frame padding, including [-24,-8), is neither initialized nor assigned control semantics by this model."],
        "normal_completion": [
            "Every covered instruction on a claimed normal path completes normally.",
            "The success path requires availability and normal completion of the retained MFENCE at 24950.",
            "LEAVE and RET require valid readable saved controls and all existing code, return, platform and CET premises.",
            "If the event commits and later MFENCE or epilogue fails, this theorem asserts no normal return and no automatic rollback."],
        "shared_cell_at_return": "Unconstrained: other admitted actors may change S after the event.",
        "pre_LOCK_relation_actual_result_adopted": False,
        "primitive_runtime_admission": False
    }


def run(paths, output):
    own_raw, own_id = stable_read(os.path.abspath(__file__))
    inputs, identities = {}, {}
    for role, pin in PINS.items():
        inputs[role], identities[role] = stable_read(paths[role], pin)
    source = parse_source(inputs["source"])
    text, section = text_bytes(inputs["object"])
    selected, evidence = bind_saved_evidence(inputs, source, text)
    by_at, edges = validate_rows(selected, text)
    relation = prove_tail(by_at, edges, source)
    controls = refusal_controls(selected, text, source["slots"])
    for role, pin in PINS.items():
        again, again_id = stable_read(paths[role], pin)
        require(again == inputs[role] and again_id == identities[role], "complete original input postread")
    require(stable_read(os.path.abspath(__file__)) == (own_raw, own_id), "whole checker source postread")
    joined = b"".join(text[a:b] for a, b in INTERVALS)
    report = {
        "schema": METHOD_SCHEMA, "status": "CONDITIONAL_POST_CAS_TAIL_RELATION_PASS",
        "requires_original_successful_process_terminal_and_complete_stderr": True,
        "method": own_id, "inputs": identities, "text": section,
        "source": {"whole_module": identities["source"], "whole_function": source["identity"],
                   "function": "f12", "byte_offset": source["source_offset"],
                   "full_function_text": source["source_text"], "declarations": source["declarations"],
                   "layout_convention": source["layout_convention"]},
        "intervals": [list(x) for x in INTERVALS], "instruction_count": 27,
        "selected_bytes": 146, "concatenated_selected_raw_identity": identity(joined),
        "instructions": selected, "complete_CFG_edges": edges, "CFG_edge_count": len(edges),
        "original_data_evidence": evidence,
        "explicit_premises": explicit_premises(source), "conditional_relation": relation,
        "controls": controls, "complete_input_and_source_postreads_equal": True,
        "scope": SCOPES,
        "remaining_obligations": [
            "A separately completed and bound pre-LOCK value relation for this exact object/source.",
            "Actual satisfaction of the written primitive, memory, physical separation and normal completion premises.",
            "Original successful process terminal and complete stderr for this new checker.",
            "Independent source review and any higher-level conditional composition.",
            "No inference about shared memory at return, complete scheduler protocols, SMP behavior or Linux completeness."
        ]
    }
    report_id = write_new(os.path.join(output, "post-cas-tail-report.json"), json_bytes(report))
    summary = {"schema": "heptakernel.ready-selector-f12-post-cas-tail-terminal.v1",
               "status": report["status"], "report": report_id, "instructions": 27, "bytes": 146,
               "CFG_edges": len(edges), "symbolic_partitions": ["q == e", "q != e"],
               "normal_source_returns": [0, 66], "ZF_consumers": 2, "negative_controls": controls["count"],
               "complete_postreads_equal": True,
               "original_decoder_terminal_bound": "26e5b0",
               "requires_original_exit_zero_and_no_failure_marker": True, "scope": SCOPES}
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux required")
    require(sys.flags.isolated == sys.flags.ignore_environment == sys.flags.no_site ==
            sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run python3 -I -S -B without optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({role: os.path.abspath(getattr(args, role)) for role in PINS}, output)
    except BaseException as error:
        failure = {"schema": "heptakernel.ready-selector-f12-post-cas-tail-failure.v1",
                   "status": "FAIL", "error_type": type(error).__name__, "message": str(error),
                   "traceback": traceback.format_exc(), "scope": SCOPES,
                   "any_success_file_is_not_authoritative": True}
        try:
            write_new(os.path.join(output, "failure.json"), json_bytes(failure))
        except BaseException as retention_error:
            sys.stderr.write("failure-retention-error: " + type(retention_error).__name__ + "\n")
        raise


if __name__ == "__main__":
    main()
