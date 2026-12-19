#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode only the fixed f31 suffix as data; never load or execute its object.

The prior prefix report is joined as saved data, not recomputed. The sole ISA
extension is the exact 48 09 c8 register OR encoding. Full caller semantics and
callee correctness remain separate obligations.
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

MAX_OUTPUT = 4 * 1024 * 1024
START, END, FUNCTION_START = 57743, 58697, 56698
OR_AT, TRAP_AT = 58549, 58476
EXPECTED_RETURNS = (58656, 58696)
EXPECTED_LEAVES = (58655, 58695)
FN_PIN = {"bytes": 2097, "git_blob": "b498735c3f13f44a891156606db9bc8be05bcdb6",
          "sha256": "b927332bcbd4abb3bb33af0ed64c32c6b637c7b44d924357a440c1de77b0f5a7"}
PINS = {
  "object": {
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "disassembly": {
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "source": {
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "stack": {
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "prefix": {
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "baseline": {
    "bytes": 53756,
    "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349",
    "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c"
  }
}
# The prior three CALLs are used only for complete saved-listing byte custody.
PREFIXES = [
  {
    "name": "f12",
    "start": 22013,
    "end": 23664,
    "call": 23659,
    "full_end": 25073,
    "frame": 2224,
    "parameters": 5,
    "instructions": 274
  },
  {
    "name": "f10",
    "start": 25073,
    "end": 27052,
    "call": 27047,
    "full_end": 27612,
    "frame": 1808,
    "parameters": 6,
    "instructions": 309
  },
  {
    "name": "f31",
    "start": 56698,
    "end": 57743,
    "call": 57738,
    "full_end": 58697,
    "frame": 1584,
    "parameters": 2,
    "instructions": 177
  }
]
TEXT_PIN = {"bytes": 72470,
            "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a",
            "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be"}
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
    "callee_correctness_assumed_without_contract": False,
    "full_caller_semantics_proved": False, "whole_kernel_qualified": False,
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

def triple(value):
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}

def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON input key")
        result[key] = value
    return result

def exact_json(raw):
    def invalid(value):
        raise Refusal("nonfinite JSON input")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs, parse_int=int,
                      parse_float=lambda value: {"uninterpreted_timing_decimal": value},
                      parse_constant=invalid)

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
    require(identity(text) == TEXT_PIN, "complete current text identity mismatch")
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
    elif mnemonic in ("and", "or", "test"):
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
    elif first in (0x89, 0x8b, 0x39, 0x21, 0x85, 0x01, 0x29, 0x8d, 0x09):
        require(rex or first == 0x89, "non-REX opcode width outside restricted profile")
        rm, r, enc = modrm(cursor, width, rex)
        if first == 0x09:
            require(rex and enc["mode"] == 3 and enc["byte"] == 0xc8,
                    "only fixed REX.W register OR RCX into RAX is admitted")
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
            mnemonic = {0x39: "cmp", 0x21: "and", 0x85: "test", 0x01: "add", 0x29: "sub", 0x09: "or"}[first]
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
                         "movzbl", "and", "or", "test", "ud2", "shr", "shl", "add", "lea", "leave", "ret"),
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
    if mnemonic == "or":
        require(destination == {"kind": "register", "name": "rax", "width": 64} and
                source == {"kind": "register", "name": "rcx", "width": 64},
                "only fixed 64-bit register OR operands are admitted")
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

def complete_listing_data(raw, text, object_raw, stack):
    # Parse saved text only. This function does not decode instructions outside
    # the three admitted ranges or use the listing to repair a decode failure.
    records = []
    for original in raw.decode("ascii").splitlines(keepends=True):
        line = original[:-1] if original.endswith("\n") else original
        match = re.fullmatch(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)", line)
        if match is None:
            continue
        byte_text = match[2].strip()
        require(re.fullmatch(r"[0-9a-f]{2}(?: [0-9a-f]{2})*", byte_text) is not None,
                "noncanonical saved raw byte field")
        encoded = bytes.fromhex(byte_text)
        require(1 <= len(encoded) <= 15, "saved instruction length")
        records.append({"text_offset": int(match[1], 16), "size": len(encoded),
                        "raw_hex": encoded.hex(), "assembly": match[3],
                        "original_line": line, "original_line_with_newline": original})
    require(len(records) == stack["complete_old_disassembly_instruction_count"] == 12069,
            "complete saved listing cardinality")
    cursor = 0
    for row in records:
        require(row["text_offset"] == cursor, "whole saved raw coverage gap/overlap")
        cursor += row["size"]
    old_text = bytes.fromhex("".join(row["raw_hex"] for row in records))
    require(cursor == len(text) == 72470 and identity(old_text) == triple(stack["old_text"]),
            "whole old listing raw text identity")
    replacement = bytearray(old_text)
    reverse = bytearray(object_raw)
    patches = {}
    required_calls = {p["call"] for p in PREFIXES}
    for patch in stack["operand_patches"]:
        at = patch["text_call_address"]
        require(at in required_calls and at not in patches, "only three frozen CALL operand patches")
        old = bytes.fromhex(patch["old_instruction_hex"])
        new = bytes.fromhex(patch["new_instruction_hex"])
        require(len(old) == len(new) == 5 and old[0] == new[0] == 0xe8, "E8 rel32-only replacement")
        require(old_text[at:at + 5] == old and text[at:at + 5] == new and
                patch["operand_bytes"] == 4 and patch["object_operand_offset"] == 64 + at + 1,
                "frozen complete old/new CALL bytes")
        require(at + 5 + int.from_bytes(old[1:], "little", signed=True) == patch["old_target_address"] and
                at + 5 + int.from_bytes(new[1:], "little", signed=True) ==
                patch["new_target_address"] == 70373 and patch["new_target_name"] == "f38",
                "explicit old/new relative target arithmetic")
        replacement[at + 1:at + 5] = new[1:]
        reverse[64 + at + 1:64 + at + 5] = old[1:]
        patches[at] = patch
    require(set(patches) == required_calls and bytes(replacement) == text and
            identity(bytes(reverse)) == triple(stack["old_object"]),
            "complete text forward and whole object inverse relation")
    return records, patches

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

def context_binding(inputs, prefix, stack, text):
    require(prefix["schema"] == "heptakernel.ready-selector-three-caller-prefix-data-decode.v1"
            and prefix["status"] == "FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS",
            "fixed prior prefix report")
    require(prefix["method"] == PINS["baseline"] and
            all(prefix["inputs"][role] == PINS[role] for role in
                ("object", "disassembly", "source", "stack")), "prior report whole input/source binding")
    require(prefix["complete_postreads_equal"] is True and
            prefix["requires_successful_original_terminal"] is True,
            "prior report custody statements")
    require(stack["status"] == "EXACT_THREE_CALL_OPERAND_DELTA_CONDITIONAL_STACK_LIMIT_MET"
            and triple(stack["new_object"]) == PINS["object"]
            and triple(stack["new_text"]) == TEXT_PIN, "fixed whole object difference context")
    require(prefix["whole_listing_relation"]["three_frozen_CALL_rel32_operand_replacements"] ==
            stack["operand_patches"], "same three historical operand deltas")
    require(prefix["whole_listing_relation"]["operand_bytes_replaced"] == 12 and
            prefix["whole_listing_relation"]["complete_old_text_plus_replacements_equals_current_text"] is True,
            "prior full byte relation")
    prior_body = [row for row in prefix["instructions"] if row["prefix"] == "f31"]
    require(len(prior_body) == 177, "prior f31 prefix cardinality")
    at = FUNCTION_START
    for row in prior_body:
        require(type(row["text_offset"]) is int and row["text_offset"] == at
                and type(row["size"]) is int and 1 <= row["size"] <= 15,
                "prior complete instruction framing")
        raw = bytes.fromhex(row["raw_hex"])
        require(len(raw) == row["size"] and text[at:at + len(raw)] == raw
                and row["next_offset"] == at + len(raw), "prior raw records equal current object")
        at += len(raw)
    require(at == START and prior_body[-1]["text_offset"] == 57738
            and prior_body[-1]["raw_hex"] == "e856310000",
            "prior final CALL ends exactly at new suffix")
    prior_graphs = [row for row in prefix["graph"]["prefixes"] if row["name"] == "f31"]
    require(len(prior_graphs) == 1, "unique prior f31 graph")
    boundaries = prior_graphs[0]["boundary_exits"]
    expected = {(57677, 58657, "direct_jump"),
                (57738, START, "normal_call_return_continuation")}
    require(len(boundaries) == 2 and
            {(e["from"], e["to"], e["kind"]) for e in boundaries} == expected
            and all(e["coverage"] == "boundary_exit" and
                    e["target_instruction_decoded_here"] is False for e in boundaries),
            "two exact historical prefix boundary entries")
    for edge in boundaries:
        if edge["kind"] == "normal_call_return_continuation":
            require(edge["requires_callee_normal_return"] is True, "callee return remains conditional")
    source = inputs["source"].decode("ascii")
    declarations = list(re.finditer(r"(?m)^fn f31\(", source))
    require(len(declarations) == 1, "unique complete f31 declaration")
    begin = declarations[0].start()
    end = source.find("\nend\n", begin)
    require(end >= 0, "complete f31 terminator")
    full = source[begin:end + 5].encode("ascii")
    require(identity(full) == FN_PIN, "complete fixed HIA function")
    binding = [row for row in prefix["source_bindings"] if row["name"] == "f31"]
    require(len(binding) == 1 and binding[0]["whole_function_identity"] == FN_PIN
            and binding[0]["complete_machine_function"] == [FUNCTION_START, END]
            and binding[0]["decoded_prefix"] == [FUNCTION_START, START]
            and binding[0]["frame_allocation"] == 1584
            and binding[0]["declared_parameter_count"] == 2
            and binding[0]["final_CALL"] == 57738,
            "same complete HIA function and fixed interval/frame metadata")
    blocks = re.findall(rb"(?m)^block ([A-Za-z0-9_]+)\(", full)
    require(blocks == [b"start", b"choose", b"nopeer", b"comparepick", b"yes", b"invalid"],
            "complete six source blocks")
    require(full.count(b'{"function":"f38"}') == 1 and
            len(re.findall(rb"(?m)^  [A-Za-z0-9_]+:[a-z0-9_]+ = call\(", full)) == 1,
            "one source CALL, covered by prior prefix")
    return prior_body, boundaries, {
        "name": "f31", "source_byte_offset": begin, "whole_function_identity": FN_PIN,
        "source_block_names": [b.decode("ascii") for b in blocks],
        "complete_machine_interval": [FUNCTION_START, END],
        "source_operation_or_phi_semantics_proved": False}

def suffix_listing_join(decoded, records, patches):
    selected = [row for row in records if START <= row["text_offset"] < END]
    require(len(selected) == len(decoded) == 154, "complete suffix row count")
    require(all(at + 5 <= START or at >= END for at in patches),
            "historical CALL patches must not enter suffix")
    joined = []
    for insn, row in zip(decoded, selected):
        require(insn["text_offset"] == row["text_offset"]
                and insn["size"] == row["size"] and insn["raw_hex"] == row["raw_hex"],
                "new raw suffix equals verbatim historical raw fields")
        parsed = normalize_att(row["assembly"])
        projected = projected_decode(insn)
        require(parsed == projected, "independent suffix operand/listing agreement")
        joined.append({
            "text_offset": insn["text_offset"], "original_line": row["original_line"],
            "original_line_with_newline": row["original_line_with_newline"],
            "historical_normalized": parsed, "new_independent_projection": projected,
            "any_listing_operand_transformed": False,
            "raw_framing_and_effective_operands_match": True})
    return joined

def suffix_graph(decoded, prior_body, prior_boundaries):
    starts = {row["text_offset"] for row in decoded}
    prior_starts = {row["text_offset"] for row in prior_body}
    require(len(starts) == 154 and START in starts and decoded[-1]["next_offset"] == END,
            "complete suffix boundaries")
    edges, outside, returns, traps = [], [], [], []
    def numeric_edge(at, target, kind):
        require(type(target) is int, "numeric control target")
        if target in starts:
            edge = {"from": at, "to": target, "kind": kind,
                    "coverage": "within_new_suffix", "target_decoded_here": True}
        else:
            require(target in prior_starts and FUNCTION_START <= target < START,
                    "target outside the two fixed data-covered intervals")
            edge = {"from": at, "to": target, "kind": kind,
                    "coverage": "boundary_exit_to_prior_prefix", "target_decoded_here": False}
            outside.append(edge)
        edges.append(edge)
    for row in decoded:
        at, op, flow = row["text_offset"], row["mnemonic"], row["control"]
        require(flow["kind"] != "direct_call", "no additional CALL in suffix")
        if flow["kind"] in ("direct_jump", "conditional_branch"):
            numeric_edge(at, flow["target"], flow["kind"])
        if flow["fallthrough"] is not None:
            require(flow["fallthrough"] == row["next_offset"] and flow["fallthrough"] in starts,
                    "normal suffix continuation must be covered")
            numeric_edge(at, flow["fallthrough"], "fallthrough")
        if flow["kind"] == "return":
            require(op == "ret" and flow["fallthrough"] is None, "RET endpoint")
            returns.append(at)
            edge = {"from": at, "to": "return_to_caller", "kind": "return",
                    "coverage": "architectural_return_boundary", "target_decoded_here": False,
                    "return_address_and_CET_validity_proved": False}
            edges.append(edge); outside.append(edge)
        elif flow["kind"] == "trap":
            require(op == "ud2" and flow["trap"] == "#UD", "UD2 endpoint")
            traps.append(at)
            edge = {"from": at, "to": "#UD", "kind": "trap",
                    "coverage": "architectural_trap_boundary", "target_decoded_here": False}
            edges.append(edge); outside.append(edge)
        else:
            require(flow["kind"] in ("fallthrough", "conditional_branch", "direct_jump", "return"),
                    "unaccounted suffix control class")
    require(returns == list(EXPECTED_RETURNS) and traps == [TRAP_AT],
            "two exact RETs and one preserved UD2")
    by_offset = {row["text_offset"]: row for row in decoded}
    leaves = [row["text_offset"] for row in decoded if row["mnemonic"] == "leave"]
    require(leaves == list(EXPECTED_LEAVES), "two exact LEAVEs")
    for leave, ret in zip(EXPECTED_LEAVES, EXPECTED_RETURNS):
        require(by_offset[leave]["raw_hex"] == "c9" and by_offset[leave]["next_offset"] == ret
                and by_offset[ret]["raw_hex"] == "c3", "complete LEAVE/RET raw pairing")
    guard = by_offset[58474]
    require(guard["mnemonic"] == "jb" and guard["control"]["target"] == 58478
            and guard["control"]["fallthrough"] == TRAP_AT
            and by_offset[58478]["mnemonic"] == "shr", "additional checked-shift branch/trap shape")
    ors = [row for row in decoded if row["mnemonic"] == "or"]
    require(len(ors) == 1 and ors[0]["text_offset"] == OR_AT
            and ors[0]["raw_hex"] == "4809c8" and ors[0]["operand_width"] == 64,
            "sole fixed OR occurrence")
    require(ors[0]["flags"]["constant"] == {"CF": 0, "OF": 0}
            and ors[0]["flags"]["defined"] == ["PF", "ZF", "SF"]
            and ors[0]["flags"]["undefined"] == ["AF"] and not ors[0]["flags"]["preserved"],
            "OR architectural flag annotations")
    entries = []
    for original in prior_boundaries:
        require(original["to"] in starts, "prior boundary enters a newly decoded instruction")
        entries.append({
            "entry_offset": original["to"], "predecessor_offset": original["from"],
            "kind": original["kind"], "complete_original_prefix_edge": original,
            "new_target_instruction_decoded": True,
            "requires_callee_normal_return": original["kind"] == "normal_call_return_continuation",
            "callee_return_state_or_correctness_proved_here": False,
            "register_and_flag_values_initialized_or_simulated_here": False})
    require({entry["entry_offset"] for entry in entries} == {START, 58657}, "two exact entry offsets")
    require(len({(e["from"], e["to"], e["kind"]) for e in edges}) == len(edges),
            "unique complete suffix edges")
    return {
        "edges": edges, "edge_count": len(edges), "incoming_entries": entries,
        "outside_boundaries": outside, "returns": returns, "traps": traps,
        "LEAVE_RET_pairs": [list(pair) for pair in zip(EXPECTED_LEAVES, EXPECTED_RETURNS)],
        "new_checked_shift": {"JB": 58474, "UD2": TRAP_AT, "SHR": 58478,
                              "guard_truth_or_trap_unreachability_proved": False},
        "OR": {"offset": OR_AT, "encoding": "4809c8", "operation": "64-bit register RCX OR into RAX",
               "flags": ors[0]["flags"], "operand_values_not_evaluated": True},
        "callee_or_prior_prefix_code_executed": False,
        "source_value_or_full_return_correctness_proved": False}

def suffix_data_controls(text, decoded, prior_body, prior_boundaries):
    def rejected(label, operation):
        try:
            operation()
        except Refusal as error:
            return {"label": label, "result": "REJECTED", "reason": str(error)}
        raise Refusal("negative data control accepted: " + label)
    truncated = []
    for row in decoded:
        at, end = row["text_offset"], row["next_offset"]
        truncated.append(rejected("final-byte-truncation@" + str(at),
                                   lambda a=at, e=end: decode_one(text, a, e - 1)))
    require(len(truncated) == 154, "one truncation control for each new instruction")
    narrow = []
    for label, raw in (
        ("OR-without-REX.W", bytes.fromhex("09c8")),
        ("OR-memory-form", bytes.fromhex("480908")),
        ("OR-other-source-register", bytes.fromhex("4809d0")),
        ("OR-other-REX", bytes.fromhex("4909c8")),
    ):
        narrow.append(rejected(label, lambda data=raw: decode_one(data, 0, len(data))))
    narrow.append(rejected("saved-listing-OR-memory-form",
                           lambda: normalize_att("or %rcx,(%rax)")))
    mutated = []
    changed = 0
    for row in decoded:
        if not changed and row["control"]["kind"] == "conditional_branch":
            mutated.append({**row, "control": {**row["control"], "target": START + 1}})
            changed += 1
        else:
            mutated.append(row)
    require(changed == 1 and START + 1 not in {row["text_offset"] for row in decoded},
            "control targets a real interior byte")
    narrow.append(rejected("branch-to-interior-byte",
                           lambda: suffix_graph(mutated, prior_body, prior_boundaries)))
    require(len(narrow) == 6, "fixed finite rejection controls")
    return {"truncated_instruction_rejections": truncated,
            "restricted_profile_and_boundary_rejections": narrow,
            "total_rejections": len(truncated) + len(narrow),
            "scope": "New pure-data profile refusals; not CPU behavior tests or ISA completeness."}

def run(paths, output):
    method_raw, method_id = stable_read(os.path.abspath(__file__))
    inputs, input_ids = {}, {}
    for role in PINS:
        inputs[role], input_ids[role] = stable_read(paths[role], PINS[role], PINS[role]["bytes"])
    prefix, stack = exact_json(inputs["prefix"]), exact_json(inputs["stack"])
    text, section = text_section(inputs["object"])

    # Raw decoding precedes parsing any saved listing mnemonics or operands.
    decoded = decode_interval(text, START, END)
    require(len(decoded) == 154 and END - START == 954, "fixed new suffix coverage")
    prior_body, boundaries, source_binding = context_binding(inputs, prefix, stack, text)
    all_rows, patches = complete_listing_data(inputs["disassembly"], text, inputs["object"], stack)
    joins = suffix_listing_join(decoded, all_rows, patches)
    graph = suffix_graph(decoded, prior_body, boundaries)
    combined_raw = bytes.fromhex("".join(row["raw_hex"] for row in prior_body + decoded))
    require(len(prior_body) + len(decoded) == 331 and len(combined_raw) == 1999
            and combined_raw == text[FUNCTION_START:END],
            "saved prior prefix plus newly decoded suffix covers complete f31 bytes")
    controls = suffix_data_controls(text, decoded, prior_body, boundaries)
    for role in PINS:
        post, _ = stable_read(paths[role], input_ids[role], PINS[role]["bytes"])
        require(post == inputs[role], "complete input postread differs: " + role)
    post_method, _ = stable_read(os.path.abspath(__file__), method_id)
    require(post_method == method_raw, "new method changed during check")
    report = {
        "schema": "heptakernel.ready-selector-f31-suffix-data-decode.v1",
        "status": "FIXED_F31_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS",
        "requires_successful_original_terminal": True,
        "method": method_id, "inputs": input_ids, "text_section": section,
        "interval": {"start": START, "end": END, "bytes": END - START,
                     "identity": identity(text[START:END]), "instruction_count": len(decoded)},
        "instruction_count": len(decoded),
        "accepted_profile": {
            "execution_mode": "x86-64 long mode, 64-bit address size",
            "prefixes": ["none", "single 48 REX.W with R=X=B=0"],
            "legacy_prefixes": "all rejected",
            "new_encoding": "Only 48 09 c8, the 64-bit register RCX OR into RAX form.",
            "unsupported_encoding": "Refusal; no listing fallback or external disassembler.",
            "operand_order": "semantic destination/lhs first; source second",
            "flags": "Architectural annotations only; shift zero/one/larger cases remain distinct.",
            "memory": "Fields and access annotations only; mapping, permissions and physical aliases unproved.",
            "RET": "Explicit return boundary; no return address, CET or actual return success is inferred."
        },
        "instructions": [{"function": "f31", **row} for row in decoded],
        "graph": graph, "source_binding": source_binding,
        "independent_saved_listing_join": joins,
        "saved_prefix_join": {
            "prefix_report": input_ids["prefix"], "prefix_method": input_ids["baseline"],
            "prior_interval": [FUNCTION_START, START], "prior_instruction_count": len(prior_body),
            "complete_original_boundary_edges": boundaries,
            "prior_instruction_raw_fields_equal_current_object": True,
            "prior_decoder_reexecuted": False,
            "prior_execution_or_terminal_reverified_here": False,
            "complete_function_interval": [FUNCTION_START, END],
            "complete_function_raw_identity": identity(combined_raw),
            "combined_raw_bytes": len(combined_raw), "combined_instruction_count": 331,
            "saved_prefix_plus_new_suffix_covers_complete_function_bytes": True,
            "complete_function_instruction_semantics_or_HIA_refinement_proved_here": False,
            "normal_return_entry_requires_separate_callee_contract": True,
            "incoming_values_flags_and_memory_are_not_initialized_or_simulated": True
        },
        "whole_listing_relation": {
            "complete_saved_instruction_rows": len(all_rows),
            "complete_saved_text_bytes": len(text),
            "three_frozen_CALL_rel32_operand_replacements": [patches[p["call"]] for p in PREFIXES],
            "operand_bytes_replaced_outside_new_suffix": 12,
            "complete_old_text_plus_replacements_equals_current_text": True,
            "inverse_complete_old_object_identity_equal": True,
            "all_154_suffix_listing_lines_and_operands_retained_without_transformation": True,
            "whole_listing_used_as_saved_data_not_reexecuted_disassembler": True
        },
        "data_controls": controls, "complete_postreads_equal": True, "scope": SCOPES,
        "remaining_obligations": [
            "Independent source review and original successful process terminal with complete stderr.",
            "Full f31 HIA operations, phi transfers, branch values and return-value correspondence.",
            "A proved and correctly instantiated f38/f39 callee contract at the preceding CALL.",
            "Initial and returned values, normal memory, lifetimes, control words and physical nonaliasing.",
            "Actual RET validity, asynchronous IRQ/trap behavior, CET and platform constraints.",
            "No kernel runtime, concurrency, IRQ, complete scheduler or general compiler qualification."
        ]
    }
    report_id = write_new(os.path.join(output, "suffix-decoded-report.json"), json_bytes(report))
    summary = {
        "schema": "heptakernel.ready-selector-f31-suffix-data-decode-terminal.v1",
        "status": report["status"], "report": report_id,
        "suffix_interval": [START, END], "suffix_instructions": len(decoded), "suffix_bytes": 954,
        "prior_prefix_instructions_joined_as_data": len(prior_body),
        "combined_raw_instructions": 331, "combined_raw_bytes": 1999,
        "listing_rows_equal": len(joins), "returns": graph["returns"], "traps": graph["traps"],
        "OR_offset": OR_AT, "postreads_equal": True, "negative_data_controls": controls["total_rejections"],
        "requires_original_exit_zero_and_no_failure_marker": True, "scope": SCOPES
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    sys.stdout.flush()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux required")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1
            and sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run with python3 -I -S -B and no optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({role: os.path.abspath(getattr(args, role)) for role in PINS}, output)
    except BaseException as error:
        failure = {"schema": "heptakernel.ready-selector-f31-suffix-data-decode-failure.v1",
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
