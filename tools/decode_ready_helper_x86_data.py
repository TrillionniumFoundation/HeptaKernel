#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read fixed data; decode a deliberately restricted x86-64 instruction profile.

This is not an emulator. It never loads or executes input objects, invokes a
disassembler/compiler, or imports project modules. ISA effect descriptions are
annotations for subsequent review, not a proof of source-to-machine equivalence.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import stat
import struct
import sys
import traceback

START, MID, END = 70373, 71924, 72371
MAX_OUTPUT = 4 * 1024 * 1024
PINS = {
    "object": {"bytes": 73120, "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
               "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
    "disassembly": {"bytes": 656037, "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
                    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"},
    "source": {"bytes": 85613, "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
               "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"},
}
RANGE_PIN = {"bytes": 1998, "sha256": "a1249f61b79a4ce9dff8d6b18aa165ec79a014d0f0354d2187e52361679f6bd1",
             "git_blob": "9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"}
R64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
R32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
R8 = ("al", "cl", "dl", "bl", "ah", "ch", "dh", "bh")
REX8 = ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil")
ARITH_FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
CONDITIONS = {
    "b": {"flags_read": ["CF"], "predicate": "CF == 1"},
    "be": {"flags_read": ["CF", "ZF"], "predicate": "CF == 1 or ZF == 1"},
    "e": {"flags_read": ["ZF"], "predicate": "ZF == 1"},
    "ne": {"flags_read": ["ZF"], "predicate": "ZF == 0"},
}
SCOPES = {
    "target_execution": False, "cpu_emulation": False,
    "compiler_invocation": False, "new_disassembler_invocation": False,
    "old_project_method_execution": False, "object_loading": False,
    "guest_execution": False, "HIA_semantic_equivalence_proved": False,
    "whole_kernel_qualified": False,
}


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def stable_read(path, expected=None, maximum=4 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "input is not a regular file")
        require(0 <= before.st_size <= maximum, "input size exceeds fixed bound")
        pieces, total = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - total))
            if not part:
                break
            pieces.append(part)
            total += len(part)
            require(total <= maximum, "input grew beyond fixed bound")
        after = os.fstat(fd)
        a = (before.st_dev, before.st_ino, before.st_mode, before.st_size,
             before.st_mtime_ns, before.st_ctime_ns)
        b = (after.st_dev, after.st_ino, after.st_mode, after.st_size,
             after.st_mtime_ns, after.st_ctime_ns)
        require(a == b and total == before.st_size, "input changed while reading")
        raw = b"".join(pieces)
        got = identity(raw)
        require(expected is None or got == expected, "complete input identity mismatch: " + path)
        return raw, got
    finally:
        os.close(fd)


def text_section(raw):
    require(len(raw) >= 64, "truncated ELF header")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    require(h[0] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "unexpected ELF identification")
    require(h[1:4] == (1, 62, 1), "not fixed x86-64 relocatable ELF")
    require(h[4] == 0 and h[5] == 0 and h[7] == 0, "unexpected ELF entry/program header/flags")
    require(h[8] == 64 and h[9] in (0, 56) and h[10] == 0 and h[11] == 64 and h[12] == 7,
            "unexpected fixed ELF header shape")
    shoff, count, names_index = h[6], h[12], h[13]
    require(0 < names_index < count and shoff + 64 * count == len(raw), "bad section table span")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]
    name_sh = sections[names_index]
    require(name_sh[1] == 3 and name_sh[4] + name_sh[5] <= shoff, "bad section names")
    names = raw[name_sh[4]:name_sh[4] + name_sh[5]]
    named = {}
    for n, sh in enumerate(sections):
        require(sh[0] < len(names), "name offset outside string table")
        end = names.find(b"\0", sh[0])
        require(end >= 0, "unterminated section name")
        name = names[sh[0]:end].decode("ascii")
        require(name not in named, "duplicate section name")
        named[name] = sh
        if sh[1] != 8:
            require(sh[4] + sh[5] <= len(raw), "section outside object")
    require(".text" in named, "missing text section")
    s = named[".text"]
    require(s[1] == 1 and s[2] == 6 and s[3] == 0 and s[4] == 64 and s[5] == 72470,
            "fixed text section profile changed")
    text = raw[s[4]:s[4] + s[5]]
    require(identity(text[START:END]) == RANGE_PIN, "complete helper interval identity mismatch")
    return text, {"file_offset": s[4], **identity(text), "scope": "ELF framing only; not a load admission"}


def reg(number, width, access, rex=False):
    require(0 <= number < 8 and width in (8, 32, 64), "unsupported register")
    if width == 8:
        name = (REX8 if rex else R8)[number]
        parent_number = number if rex or number < 4 else number - 4
        bit_offset = 0 if rex or number < 4 else 8
    else:
        name = (R64 if width == 64 else R32)[number]
        parent_number, bit_offset = number, 0
    writes = access in ("write", "read_write", "conditional_read_write")
    return {"kind": "register", "name": name, "parent": R64[parent_number],
            "width": width, "bit_offset": bit_offset, "access": access,
            "write_zeroes_parent_bits": [32, 64] if writes and width == 32 else None,
            "write_preserves_parent_bits": ([bit_offset + 8, 64] if bit_offset == 0 else
                                            [[0, bit_offset], [bit_offset + 8, 64]])
            if writes and width == 8 else None}


def set_access(operand, access):
    if operand["kind"] == "register":
        name = operand["name"]
        if operand["width"] == 8:
            rex = name in REX8[4:]
            number = (REX8 if rex else R8).index(name)
        else:
            rex = False
            number = (R64 if operand["width"] == 64 else R32).index(name)
        return reg(number, operand["width"], access, rex)
    value = dict(operand)
    value["access"] = access
    return value


class Bytes:
    def __init__(self, raw, start, limit):
        require(0 <= start < limit <= len(raw), "invalid decode interval")
        self.raw, self.start, self.pos, self.limit = raw, start, start, limit

    def take(self, count):
        require(count >= 0 and self.pos + count <= self.limit, "truncated instruction field")
        require(self.pos + count - self.start <= 15, "instruction exceeds architectural length")
        value = self.raw[self.pos:self.pos + count]
        self.pos += count
        return value

    def byte(self):
        return self.take(1)[0]


def modrm(cursor, width, rex):
    byte = cursor.byte()
    mode, r, rm = byte >> 6, (byte >> 3) & 7, byte & 7
    enc = {"byte": byte, "mode": mode, "reg": r, "rm": rm, "sib": None,
           "displacement": {"bytes": 0, "raw_hex": "", "signed": 0}}
    if mode == 3:
        return reg(rm, width, "unspecified", rex), r, enc
    base, index, scale = None, None, 1
    disp_size = 0
    if rm == 4:
        sib = cursor.byte()
        scale_bits, idx, b = sib >> 6, (sib >> 3) & 7, sib & 7
        scale = 1 << scale_bits
        index = None if idx == 4 else R64[idx]
        base = None if mode == 0 and b == 5 else R64[b]
        enc["sib"] = {"byte": sib, "scale_bits": scale_bits, "index_bits": idx, "base_bits": b}
        if base is None:
            disp_size = 4
    elif mode == 0 and rm == 5:
        base, disp_size = "rip", 4
    else:
        base = R64[rm]
    if mode == 1:
        disp_size = 1
    elif mode == 2:
        disp_size = 4
    disp_raw = cursor.take(disp_size)
    disp = int.from_bytes(disp_raw, "little", signed=True) if disp_raw else 0
    enc["displacement"] = {"bytes": disp_size, "raw_hex": disp_raw.hex(), "signed": disp}
    operand = {"kind": "memory", "address_width": 64, "width": width, "access": "unspecified",
               "base": base, "index": index, "scale": scale, "displacement": disp,
               "rip_next_offset": None, "rip_relative_target": None,
               "segment": "default", "address_arithmetic": "modulo_2^64; validity is not proved"}
    return operand, r, enc


def immediate(cursor, nbytes, operation_width, sign_extend):
    raw = cursor.take(nbytes)
    unsigned = int.from_bytes(raw, "little")
    signed = int.from_bytes(raw, "little", signed=True)
    effective = signed if sign_extend else unsigned
    return {"kind": "immediate", "access": "read", "encoded_width": nbytes * 8,
            "raw_hex": raw.hex(), "unsigned_value": unsigned, "signed_value": signed,
            "interpretation": "sign_extend" if sign_extend else "bit_pattern",
            "operation_width": operation_width,
            "effective_value": effective % (1 << operation_width)}


def flags_for(mnemonic):
    result = {"read": [], "defined": [], "constant": {}, "undefined": [],
              "preserved": list(ARITH_FLAGS), "conditional": None}
    if mnemonic in ("cmp", "sub", "add"):
        result["defined"] = list(ARITH_FLAGS)
        result["preserved"] = []
    elif mnemonic in ("and", "test"):
        result.update(defined=["PF", "ZF", "SF"], constant={"CF": 0, "OF": 0},
                      undefined=["AF"], preserved=[])
    elif mnemonic in ("shl", "shr"):
        result.update(preserved=[], conditional={
            "effective_count": "CL & 63",
            "count_zero": {"preserved": list(ARITH_FLAGS)},
            "count_nonzero": {"defined": ["CF", "PF", "ZF", "SF"], "undefined": ["AF"]},
            "count_one": {"OF": "MSB(result) xor CF" if mnemonic == "shl" else "MSB(original_operand)"},
            "count_gt_one": {"undefined": ["OF"]},
        })
    elif mnemonic in ("setb", "setbe", "sete", "setne"):
        result["read"] = list(CONDITIONS[mnemonic[3:]]["flags_read"])
    elif mnemonic in ("je", "jb"):
        result["read"] = list(CONDITIONS[mnemonic[1:]]["flags_read"])
    return result


def decode_one(raw, offset, limit):
    cursor = Bytes(raw, offset, limit)
    first = cursor.byte()
    rex = False
    if 0x40 <= first <= 0x4f:
        require(first == 0x48, "unsupported REX outside the fixed W-only profile")
        rex = True
        first = cursor.byte()
    require(first not in (0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65),
            "legacy prefix outside restricted profile")
    require(not 0x40 <= first <= 0x4f, "duplicate REX prefix")
    opcode = [first]
    width = 64 if rex else 32
    operands, enc, implicit, stack = [], None, [], None
    flow, relative, condition = "fallthrough", None, None
    if first == 0x55:
        require(not rex, "unexpected prefix on PUSH profile")
        mnemonic, width = "push", 64
        operands = [reg(5, 64, "read")]
        implicit = [reg(4, 64, "read_write")]
        stack = {"rsp_change": -8, "memory": [{"access": "write", "width": 64, "address": "old_rsp - 8"}]}
    elif first in (0x89, 0x8b, 0x39, 0x21, 0x85, 0x01, 0x29, 0x8d):
        require(rex or first == 0x89, "non-REX opcode width outside restricted profile")
        rm, r, enc = modrm(cursor, width, rex)
        rr = reg(r, width, "unspecified", rex)
        if first in (0x89, 0x8b):
            mnemonic = "mov"
            dest, source = (rm, rr) if first == 0x89 else (rr, rm)
            operands = [set_access(dest, "write"), set_access(source, "read")]
        elif first == 0x8d:
            require(rm["kind"] == "memory", "LEA requires a memory addressing form")
            mnemonic = "lea"
            rm["width"] = None
            operands = [set_access(rr, "write"), set_access(rm, "address")]
        else:
            mnemonic = {0x39: "cmp", 0x21: "and", 0x85: "test", 0x01: "add", 0x29: "sub"}[first]
            operands = [set_access(rm, "read" if mnemonic in ("cmp", "test") else "read_write"),
                        set_access(rr, "read")]
    elif first in (0x81, 0x83):
        require(rex, "group-1 requires REX.W in restricted profile")
        rm, extension, enc = modrm(cursor, 64, rex)
        require(extension in (4, 5, 7), "unsupported group-1 opcode extension")
        mnemonic = {4: "and", 5: "sub", 7: "cmp"}[extension]
        operands = [set_access(rm, "read" if mnemonic == "cmp" else "read_write"),
                    immediate(cursor, 4 if first == 0x81 else 1, 64, True)]
    elif 0xb8 <= first <= 0xbf:
        require(rex, "only imm64 MOV opcode-register form is supported")
        mnemonic = "movabs"
        operands = [reg(first - 0xb8, 64, "write", True), immediate(cursor, 8, 64, False)]
    elif first == 0xd3:
        require(rex, "only 64-bit CL shifts are supported")
        rm, extension, enc = modrm(cursor, 64, rex)
        require(extension in (4, 5), "unsupported shift opcode extension")
        mnemonic = "shl" if extension == 4 else "shr"
        operands = [set_access(rm, "conditional_read_write"), reg(1, 8, "read")]
    elif first == 0x0f:
        second = cursor.byte()
        opcode.append(second)
        require(not rex, "two-byte opcode REX form outside restricted profile")
        if second in (0x92, 0x96, 0x94, 0x95):
            rm, extension, enc = modrm(cursor, 8, False)
            require(extension == 0, "SETcc nonzero ignored reg field rejected by profile")
            mnemonic = {0x92: "setb", 0x96: "setbe", 0x94: "sete", 0x95: "setne"}[second]
            operands = [set_access(rm, "write")]
            condition = dict(CONDITIONS[mnemonic[3:]])
            width = 8
        elif second == 0xb6:
            rm, r, enc = modrm(cursor, 8, False)
            mnemonic, width = "movzbl", 32
            operands = [reg(r, 32, "write"), set_access(rm, "read")]
        elif second == 0x84:
            mnemonic, flow, width = "je", "conditional_branch", None
            relative = immediate(cursor, 4, 64, True)
            condition = dict(CONDITIONS["e"])
        elif second == 0x0b:
            mnemonic, flow, width = "ud2", "trap", None
        else:
            raise Refusal("unsupported two-byte opcode")
    elif first in (0xe8, 0xe9, 0x72):
        require(not rex, "unexpected prefix on direct control transfer")
        mnemonic = {0xe8: "call", 0xe9: "jmp", 0x72: "jb"}[first]
        flow = {"call": "direct_call", "jmp": "direct_jump", "jb": "conditional_branch"}[mnemonic]
        relative, width = immediate(cursor, 1 if first == 0x72 else 4, 64, True), None
        if mnemonic == "jb":
            condition = dict(CONDITIONS["b"])
        if mnemonic == "call":
            implicit = [reg(4, 64, "read_write")]
            stack = {"rsp_change_at_transfer": -8, "memory": [{"access": "write", "width": 64,
                     "address": "old_rsp - 8", "value": "next_offset"}],
                     "callee_effects": "not modeled by the decoder"}
    elif first in (0xc9, 0xc3):
        require(not rex, "unexpected prefix on epilogue profile")
        width = 64
        if first == 0xc9:
            mnemonic = "leave"
            implicit = [reg(5, 64, "read_write"), reg(4, 64, "write")]
            stack = {"rsp_after": "old_rbp + 8", "rbp_after": "qword[old_rbp]",
                     "memory": [{"access": "read", "width": 64, "address": "old_rbp"}]}
        else:
            mnemonic, flow = "ret", "return"
            implicit = [reg(4, 64, "read_write")]
            stack = {"rsp_change": 8, "rip_after": "qword[old_rsp]",
                     "memory": [{"access": "read", "width": 64, "address": "old_rsp"}],
                     "platform_shadow_stack_effects": "outside stated execution model"}
    else:
        raise Refusal("unknown opcode in restricted profile: " + hex(first))
    next_offset = cursor.pos
    for operand in operands:
        if operand["kind"] == "memory" and operand["base"] == "rip":
            operand["rip_next_offset"] = next_offset
            operand["rip_relative_target"] = next_offset + operand["displacement"]
    target = next_offset + relative["signed_value"] if relative else None
    if relative:
        operands = [{"kind": "relative_target", "access": "control", "text_offset": target,
                     "encoding": relative}]
    return {
        "text_offset": offset, "next_offset": next_offset, "size": next_offset - offset,
        "raw_hex": raw[offset:next_offset].hex(), "mnemonic": mnemonic, "operand_width": width,
        "encoding": {"legacy_prefixes": [], "rex": {"byte": 0x48, "W": 1, "R": 0, "X": 0, "B": 0}
                     if rex else None, "opcode_hex": bytes(opcode).hex(), "modrm": enc},
        "operands": operands, "operand_order": "semantic destination/lhs first",
        "implicit_operands": implicit, "flags": flags_for(mnemonic), "condition": condition,
        "stack_effect": stack,
        "control": {"kind": flow, "target": target, "fallthrough":
                    next_offset if flow in ("fallthrough", "conditional_branch", "direct_call") else None,
                    "call_fallthrough_requires_normal_return": flow == "direct_call",
                    "trap": "#UD" if flow == "trap" else None},
    }


def decode_interval(raw, start, end):
    decoded, at = [], start
    while at < end:
        instruction = decode_one(raw, at, end)
        require(instruction["next_offset"] > at, "decoder did not advance")
        decoded.append(instruction)
        at = instruction["next_offset"]
    require(at == end, "interval does not end on an instruction boundary")
    return decoded


def split_att_operands(text):
    parts, start, depth = [], 0, 0
    for i, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            require(depth >= 0, "unbalanced AT&T operand")
        elif char == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    require(depth == 0, "unbalanced AT&T memory operand")
    if text:
        parts.append(text[start:].strip())
    require(all(parts), "empty AT&T operand")
    return parts


def att_register(token):
    require(token.startswith("%"), "not an AT&T register")
    name = token[1:]
    if name in R64:
        return {"kind": "register", "name": name, "width": 64}
    if name in R32:
        return {"kind": "register", "name": name, "width": 32}
    if name in set(R8) | set(REX8):
        return {"kind": "register", "name": name, "width": 8}
    raise Refusal("AT&T register outside profile")


def att_operand(token, width):
    if token.startswith("%"):
        parsed = att_register(token)
        require(parsed["width"] == width, "AT&T explicit register width mismatch")
        return parsed
    if token.startswith("$"):
        require(re.fullmatch(r"\$-?0x[0-9a-f]+", token) is not None, "bad AT&T immediate")
        value = int(token[1:], 16)
        require(-(1 << (width - 1)) <= value < (1 << width), "AT&T immediate outside operand width")
        return {"kind": "immediate", "width": width, "effective_value": value % (1 << width)}
    m = re.fullmatch(r"(-?0x[0-9a-f]+)?\((%[a-z0-9]+)?(?:,(%[a-z0-9]+),(1|2|4|8))?\)", token)
    require(m is not None, "AT&T memory form outside profile")
    base = m[2][1:] if m[2] else None
    index = m[3][1:] if m[3] else None
    require(base in R64 or base in (None, "rip"), "AT&T non-64-bit address base")
    require(index in R64 or index is None, "AT&T non-64-bit address index")
    require(base is not None or index is not None, "empty AT&T address")
    return {"kind": "memory", "width": width, "base": base, "index": index,
            "scale": int(m[4]) if m[4] else 1,
            "displacement": int(m[1], 16) if m[1] else 0}


def normalize_att(assembly):
    # Neither object bytes nor decode results enter this parser.
    pieces = assembly.strip().split(None, 1)
    require(pieces, "empty AT&T instruction")
    mnemonic = pieces[0]
    rest = pieces[1] if len(pieces) == 2 else ""
    if mnemonic in ("je", "jb", "jmp", "call"):
        m = re.fullmatch(r"([0-9a-f]+)(?: <[^<>]+>)?", rest)
        require(m is not None, "bad listing control target")
        return {"mnemonic": mnemonic,
                "operands": [{"kind": "relative_target", "text_offset": int(m[1], 16)}]}
    require(mnemonic in ("push", "mov", "movabs", "sub", "cmp", "setb", "setbe", "sete", "setne",
                         "movzbl", "and", "test", "ud2", "shr", "shl", "add", "lea", "leave", "ret"),
            "unknown AT&T mnemonic")
    tokens = split_att_operands(rest)
    if mnemonic in ("leave", "ret", "ud2"):
        require(not tokens, "unexpected operand on zero-operand instruction")
        return {"mnemonic": mnemonic, "operands": []}
    if mnemonic in ("push", "setb", "setbe", "sete", "setne"):
        require(len(tokens) == 1, "wrong unary operand count")
        width = 64 if mnemonic == "push" else 8
        return {"mnemonic": mnemonic, "operands": [att_operand(tokens[0], width)]}
    require(len(tokens) == 2, "wrong binary AT&T operand count")
    if mnemonic == "movzbl":
        source, destination = att_operand(tokens[0], 8), att_operand(tokens[1], 32)
    elif mnemonic in ("shr", "shl"):
        source, destination = att_operand(tokens[0], 8), att_operand(tokens[1], 64)
        require(source == {"kind": "register", "name": "cl", "width": 8}, "shift must use CL")
    elif mnemonic == "lea":
        source, destination = att_operand(tokens[0], None), att_operand(tokens[1], 64)
        require(source["kind"] == "memory" and destination["kind"] == "register", "bad LEA operands")
    else:
        # Unsuffixed GNU mnemonics in this listing retain an explicit GPR width.
        registers = [att_register(token) for token in tokens if token.startswith("%")]
        require(registers, "ambiguous AT&T operation width")
        widths = {item["width"] for item in registers}
        require(len(widths) == 1 and next(iter(widths)) in (32, 64), "mixed AT&T operation widths")
        width = next(iter(widths))
        require(mnemonic != "movabs" or width == 64, "MOVABS must be imm64 to register")
        source, destination = att_operand(tokens[0], width), att_operand(tokens[1], width)
    return {"mnemonic": mnemonic, "operands": [destination, source]}


def projected_decode(instruction):
    operands = []
    for operand in instruction["operands"]:
        kind = operand["kind"]
        if kind == "register":
            item = {key: operand[key] for key in ("kind", "name", "width")}
        elif kind == "memory":
            item = {key: operand[key] for key in ("kind", "width", "base", "index", "scale", "displacement")}
        elif kind == "immediate":
            item = {"kind": kind, "width": operand["operation_width"],
                    "effective_value": operand["effective_value"]}
        elif kind == "relative_target":
            item = {"kind": kind, "text_offset": operand["text_offset"]}
        else:
            raise Refusal("unknown decoded operand kind")
        operands.append(item)
    return {"mnemonic": instruction["mnemonic"], "operands": operands}


def listing_rows(raw):
    rows = []
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)", line)
        if match is None:
            continue
        at = int(match[1], 16)
        if START <= at < END:
            byte_text = match[2].strip()
            require(re.fullmatch(r"[0-9a-f]{2}(?: [0-9a-f]{2})*", byte_text) is not None,
                    "noncanonical listing byte field")
            raw_instruction = bytes.fromhex(byte_text)
            require(1 <= len(raw_instruction) <= 15, "bad listing instruction length")
            rows.append({"text_offset": at, "raw_hex": raw_instruction.hex(),
                         "size": len(raw_instruction), "assembly": match[3], "original_line": line,
                         "normalized": normalize_att(match[3])})
    require(len(rows) == 328, "unexpected number of listing rows")
    cursor = START
    for row in rows:
        require(row["text_offset"] == cursor, "listing has gap or duplicate address")
        cursor += row["size"]
    require(cursor == END, "listing has incomplete interval")
    return rows


def compare_listing(decoded, rows):
    require(len(decoded) == len(rows), "decoded/listing instruction count mismatch")
    output = []
    for instruction, row in zip(decoded, rows):
        for key in ("text_offset", "raw_hex", "size"):
            require(instruction[key] == row[key], "raw/listing framing mismatch at " + hex(row["text_offset"]))
        normalized = projected_decode(instruction)
        require(normalized == row["normalized"], "independent operand mismatch at " + hex(row["text_offset"]))
        output.append({"text_offset": row["text_offset"], "original_line": row["original_line"],
                       "normalized": row["normalized"], "equal_to_independent_decode": True})
    return output


def validate_graph(decoded):
    starts = {row["text_offset"] for row in decoded}
    require(len(starts) == len(decoded) and START in starts and MID in starts, "bad function boundaries")
    per_function, calls, traps, returns = [], [], [], []
    for name, begin, end in (("f38", START, MID), ("f39", MID, END)):
        body = [row for row in decoded if begin <= row["text_offset"] < end]
        require(body and body[0]["text_offset"] == begin and body[-1]["next_offset"] == end,
                "function boundary splits an instruction")
        histogram = collections.Counter(row["mnemonic"] for row in body)
        edges = []
        for row in body:
            flow = row["control"]
            if flow["target"] is not None:
                require(flow["target"] in starts, "control target not an instruction boundary")
                if flow["kind"] == "direct_call":
                    require(name == "f38" and flow["target"] == MID, "call outside fixed two-function relation")
                    calls.append({"at": row["text_offset"], "target": flow["target"]})
                else:
                    require(begin <= flow["target"] < end, "branch crosses function boundary")
                edges.append({"from": row["text_offset"], "to": flow["target"], "kind": flow["kind"]})
            if flow["fallthrough"] is not None:
                require(begin <= flow["fallthrough"] < end and flow["fallthrough"] in starts,
                        "fallthrough escapes function or enters middle of instruction")
            if flow["kind"] == "trap":
                traps.append(row["text_offset"])
            if flow["kind"] == "return":
                returns.append(row["text_offset"])
        per_function.append({"name": name, "start": begin, "end": end, "bytes": end - begin,
                             "instructions": len(body), "mnemonics": dict(sorted(histogram.items())),
                             "control_edges": edges})
    require(len(decoded) == 328 and len(calls) == 1 and len(traps) == 3 and len(returns) == 4,
            "fixed profile cardinality mismatch")
    return {"functions": per_function, "direct_calls": calls, "trap_sites": traps, "return_sites": returns,
            "all_numeric_targets_on_instruction_boundaries": True,
            "all_noncall_branches_within_original_function": True,
            "reachability_and_trap_unreachability_proved": False}


def source_relation(raw):
    source = raw.decode("ascii")
    result = []
    for name, begin, end in (("f38", START, MID), ("f39", MID, END)):
        starts = [m.start() for m in re.finditer(r"(?m)^fn " + name + r"\(", source)]
        require(len(starts) == 1, "source helper declaration not unique")
        start = starts[0]
        stop = source.find("\nend\n", start)
        require(stop >= 0, "unterminated source helper")
        body = source[start:stop + 5].encode("ascii")
        result.append({"name": name, "source_byte_offset": start, "identity": identity(body),
                       "machine_start": begin, "machine_end": end,
                       "binding": "fixed source and object provenance; not semantic refinement"})
    require([item["identity"]["bytes"] for item in result] == [2095, 626], "source helper shape changed")
    return result


def data_controls(text, decoded):
    # All inputs below are byte/string data. No instruction is executed.
    results = []
    accepts = [
        ("disp8_negative", "488b45f8", {"mnemonic": "mov", "source_disp": -8}),
        ("sib_scaled", "488b448df8", {"mnemonic": "mov", "source_base": "rbp",
                                    "source_index": "rcx", "source_scale": 4, "source_disp": -8}),
        ("sib_no_base", "488b042578563412", {"mnemonic": "mov", "source_base": None,
                                           "source_index": None, "source_disp": 0x12345678}),
        ("rip_relative_negative", "488b05fcffffff", {"mnemonic": "mov", "source_base": "rip",
                                                    "rip_target": 3}),
        ("imm8_sign_extension", "4883e0ff", {"mnemonic": "and", "immediate": (1 << 64) - 1}),
        ("imm32_sign_extension", "4881e800000080", {"mnemonic": "sub", "immediate": (1 << 64) - (1 << 31)}),
        ("eax_write_zeroes_high32", "89c0", {"mnemonic": "mov", "zeroes": [32, 64]}),
        ("setcc_al_partial_write", "0f92c0", {"mnemonic": "setb", "preserves": [8, 64]}),
        ("movzx_al_eax", "0fb6c0", {"mnemonic": "movzbl", "source_width": 8, "zeroes": [32, 64]}),
        ("lea_does_not_read_memory", "488d45f8", {"mnemonic": "lea", "source_access": "address"}),
        ("rel8_backward", "72fe", {"mnemonic": "jb", "target": 0}),
        ("rel32_backward", "e9fbffffff", {"mnemonic": "jmp", "target": 0}),
        ("rexb8_imm64_bit_pattern", "48b8ffffffffffffffff", {"mnemonic": "movabs",
                                                            "immediate": (1 << 64) - 1}),
    ]
    for name, raw_hex, expected in accepts:
        raw = bytes.fromhex(raw_hex)
        row = decode_one(raw, 0, len(raw))
        require(row["size"] == len(raw) and row["mnemonic"] == expected["mnemonic"], "control framing: " + name)
        operands = row["operands"]
        actual = {"mnemonic": row["mnemonic"]}
        if len(operands) > 1:
            src = operands[1]
            if src["kind"] == "memory":
                actual.update(source_disp=src["displacement"], source_base=src["base"],
                              source_index=src["index"], source_scale=src["scale"],
                              rip_target=src["rip_relative_target"], source_access=src["access"])
            if src["kind"] == "immediate":
                actual["immediate"] = src["effective_value"]
            actual["source_width"] = src.get("width")
        if operands and operands[0]["kind"] == "register":
            actual.update(zeroes=operands[0]["write_zeroes_parent_bits"],
                          preserves=operands[0]["write_preserves_parent_bits"])
        actual["target"] = row["control"]["target"]
        require(all(actual.get(k) == v for k, v in expected.items()), "accepted control semantics: " + name)
        results.append({"name": name, "raw_hex": raw_hex, "expected": expected, "status": "ACCEPTED_DATA"})
    rejects = [
        ("unknown_opcode", "90"), ("legacy_operand_prefix", "6689c0"),
        ("unadmitted_rex", "4989c0"), ("duplicate_rex", "484889c0"),
        ("invalid_lea_register", "488dc0"), ("unknown_group_extension", "4883c001"),
        ("unknown_two_byte_opcode", "0fff"), ("group_unsupported_shift", "48d3f8"),
        ("ignored_setcc_field_rejected", "0f92c8"), ("truncated_modrm", "488b"),
        ("truncated_sib", "488b04"), ("truncated_disp32", "488b85ff"),
        ("truncated_imm64", "48b800"), ("truncated_rel32", "e9000000"),
    ]
    for name, raw_hex in rejects:
        try:
            decode_one(bytes.fromhex(raw_hex), 0, len(bytes.fromhex(raw_hex)))
        except Refusal as error:
            results.append({"name": name, "raw_hex": raw_hex, "status": "REJECTED_DATA", "reason": str(error)})
        else:
            raise Refusal("negative decode control accepted: " + name)
    # One-byte truncation of every complete actual instruction must be refused.
    for row in decoded:
        try:
            decode_one(text, row["text_offset"], row["next_offset"] - 1)
        except Refusal:
            pass
        else:
            raise Refusal("truncated actual instruction accepted at " + hex(row["text_offset"]))
    try:
        normalize_att("mov %eax,%rax")
    except Refusal:
        pass
    else:
        raise Refusal("mixed-width listing accepted")
    actual_call = next(row for row in decoded if row["mnemonic"] == "call")
    changed = normalize_att("call 118f5 <data-only-mutated-target>")
    require(changed != projected_decode(actual_call), "listing target mutation not distinguishable")
    actual_u32 = next(row for row in decoded if row["raw_hex"] == "89c0")
    require(normalize_att("mov %rax,%rax") != projected_decode(actual_u32),
            "listing register-width mutation not distinguishable")
    return {"byte_controls": results, "accepted_byte_controls": len(accepts), "rejected_byte_controls": len(rejects),
            "actual_instruction_last_byte_truncations_rejected": len(decoded),
            "listing_mixed_width_rejected": True, "listing_target_mutation_detected": True,
            "listing_register_width_mutation_detected": True,
            "scope": "Decoder/string-parser checks only; no CPU, HIA, compiler, or target execution"}


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def write_new(path, raw):
    require(len(raw) <= MAX_OUTPUT, "output exceeds maximum")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            require(count > 0, "short output write")
            written += count
        os.fsync(fd)
    finally:
        os.close(fd)
    readback, got = stable_read(path, identity(raw), MAX_OUTPUT)
    require(readback == raw, "output readback differs")
    return got


def run(paths, output):
    method_raw, method_id = stable_read(os.path.abspath(__file__))
    inputs, input_ids = {}, {}
    for role in ("object", "disassembly", "source"):
        inputs[role], input_ids[role] = stable_read(paths[role], PINS[role], PINS[role]["bytes"])
    text, section = text_section(inputs["object"])
    # The full raw interval is decoded before the listing is parsed or joined.
    decoded = decode_interval(text, START, END)
    graph = validate_graph(decoded)
    rows = listing_rows(inputs["disassembly"])
    joined = compare_listing(decoded, rows)
    controls = data_controls(text, decoded)
    sources = source_relation(inputs["source"])
    for role in ("object", "disassembly", "source"):
        post, post_id = stable_read(paths[role], input_ids[role], PINS[role]["bytes"])
        require(post == inputs[role], "input postread bytes differ: " + role)
    post_method, _ = stable_read(os.path.abspath(__file__), method_id)
    require(post_method == method_raw, "method changed during check")
    report = {
        "schema": "heptakernel.ready-helper-restricted-x86-data-decode.v1",
        "status": "FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS",
        "requires_successful_original_terminal": True,
        "method": method_id, "inputs": input_ids,
        "text_section": section, "interval": {"start": START, "middle": MID, "end": END, **RANGE_PIN},
        "accepted_profile": {
            "execution_mode": "x86-64 long mode, 64-bit address size",
            "prefixes": ["none", "single 48 REX.W with R=X=B=0"],
            "legacy_prefixes": "all rejected",
            "unsupported_encoding": "raises Refusal; no fallback to listing or external disassembler",
            "operand_order": "semantic destination/lhs first; source second",
            "memory_effects": "read/write/address recorded; actual mapping/permission/alias validity unproved",
            "flags": "ISA effect annotations; conditional shift flags not assigned a concrete CPU value",
            "control": "relative signed displacements resolved against independently decoded instruction end",
        },
        "graph": graph, "source_bindings": sources, "instructions": decoded,
        "independent_saved_listing_join": joined, "data_controls": controls,
        "complete_postreads_equal": True, "scope": SCOPES,
        "remaining_obligations": [
            "Independent review of the limited decoder implementation and its ISA annotations.",
            "HIA-to-machine block correspondence and all parallel edge-copy relations.",
            "Full u32 normalization, f39 loop induction, and f38 checked-shift trap unreachability.",
            "Concrete argument/result/stack mapping, nonaliasing, lifetime and saved-control preconditions.",
            "No general decoder, compiler-correctness, caller CAS/concurrency, asynchronous or kernel qualification.",
        ],
    }
    raw = json_bytes(report)
    report_id = write_new(os.path.join(output, "decoded-report.json"), raw)
    summary = {"schema": "heptakernel.ready-helper-restricted-x86-data-decode-terminal.v1",
               "status": report["status"], "report": report_id,
               "instructions": len(decoded), "bytes": END - START,
               "function_instruction_counts": [f["instructions"] for f in graph["functions"]],
               "listing_rows_equal": len(joined), "postreads_equal": True,
               "requires_original_exit_zero_and_no_failure_marker": True,
               "scope": SCOPES}
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", required=True)
    parser.add_argument("--disassembly", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux required")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1
            and sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run with python3 -I -S -B and no optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({"object": os.path.abspath(args.object), "disassembly": os.path.abspath(args.disassembly),
             "source": os.path.abspath(args.source)}, output)
    except BaseException as error:
        failure = {"schema": "heptakernel.ready-helper-restricted-x86-data-decode-failure.v1",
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
