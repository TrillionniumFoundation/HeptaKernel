#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode fixed complete f10 bytes as data, without executing any target.

The c225 restricted raw decoder and independent AT&T parser are copied unchanged.
Raw bytes establish instruction boundaries before the saved listing is parsed.
External CALL edges identify encoded destinations; callee behavior is not inferred.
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
START, END = 25073, 27612
FUNCTION_START = START
FRAME = 1808
INSTRUCTION_COUNT = 400
EXPECTED_RETURNS = (27445, 27571, 27611)
EXPECTED_LEAVES = (27444, 27570, 27610)
EXPECTED_CALLS = (
    (27047, 70373, "f38", "e839a90000", 71924),
    (27404, 18083, "f11", "e892dbffff", 20002),
    (27530, 22013, "f12", "e86eeaffff", 25073),
)
FN_PIN = {"bytes":2168,"sha256":"fd305a95facef16fb32a490579c5e68aceaf12dbfb773c3d823e524a669f0fcf","git_blob":"387f0dac2588676c318e9761d266f2eb48bfa1ca"}
OLD_FN_PIN = {"bytes":2168,"sha256":"2876be80133878f79f47f0c34ad54a752f20abe2f2b66825c352d4871839a6e1","git_blob":"99a284585924b89032a4fdb3d1cb4beeb2e34825"}
RAW_FUNCTION_PIN = {"bytes":2539,"sha256":"41698d28f67daa83ea0deaef138e79ca5649852df03142e0e0289bad06237d2d","git_blob":"cc24ba39fa895e3250c0f85fa047fc95eaeeaa41"}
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
  "baseline": {
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  }
}
# Three historical CALL replacements bind the complete saved listing only.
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
    "physical_atomicity_or_memory_ordering_proved": False,
    "CMPXCHG_or_MFENCE_executed": False, "platform_features_or_memory_validated": False,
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
    if mnemonic in ("cmp", "sub", "add", "cmpxchg"):
        result["defined"] = list(ARITH_FLAGS)
        result["preserved"] = []
    elif mnemonic in ("and", "or", "xor", "test"):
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
    lock = first == 0xf0
    if lock:
        first = cursor.byte()
    rex = False
    if 0x40 <= first <= 0x4f:
        require(first == 0x48, "unsupported REX outside the fixed W-only profile")
        rex = True
        first = cursor.byte()
    require(first not in (0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65),
            "legacy prefix outside restricted profile")
    require(not 0x40 <= first <= 0x4f, "duplicate REX prefix")
    require(not lock or (rex and first == 0x0f), "LOCK is admitted only before fixed REX.W CMPXCHG")
    opcode = [first]
    width = 64 if rex else 32
    operands, enc, implicit, stack = [], None, [], None
    synchronization = None
    flow, relative, condition = "fallthrough", None, None
    if first == 0x55:
        require(not rex, "unexpected prefix on PUSH profile")
        mnemonic, width = "push", 64
        operands = [reg(5, 64, "read")]
        implicit = [reg(4, 64, "read_write")]
        stack = {"rsp_change": -8, "memory": [{"access": "write", "width": 64, "address": "old_rsp - 8"}]}
    elif first in (0x89, 0x8b, 0x39, 0x21, 0x85, 0x01, 0x29, 0x8d, 0x09, 0x31):
        require(rex or first == 0x89, "non-REX opcode width outside restricted profile")
        rm, r, enc = modrm(cursor, width, rex)
        if first in (0x09, 0x31):
            require(rex and enc["mode"] == 3 and enc["byte"] == 0xc8,
                    "only fixed REX.W register OR/XOR RCX into RAX is admitted")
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
            mnemonic = {0x39: "cmp", 0x21: "and", 0x85: "test", 0x01: "add", 0x29: "sub", 0x09: "or", 0x31: "xor"}[first]
            operands = [set_access(rm, "read" if mnemonic in ("cmp", "test") else "read_write"),
                        set_access(rr, "read")]
    elif first == 0xf6:
        require(not rex and not lock, "byte TEST profile has no prefixes")
        rm, extension, enc = modrm(cursor, 8, False)
        value = immediate(cursor, 1, 8, False)
        require(extension == 0 and enc["byte"] == 0xc2 and
                rm == reg(2, 8, "unspecified") and value["unsigned_value"] == 7,
                "only exact F6 C2 07 TEST DL,7 is admitted")
        mnemonic, width = "test", 8
        operands = [set_access(rm, "read"), value]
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
        if second == 0xb1:
            require(lock and rex, "CMPXCHG profile requires exact LOCK then REX.W")
            rm, r, enc = modrm(cursor, 64, True)
            require(enc["byte"] == 0x0a and enc["mode"] == 0 and r == 1 and
                    rm["kind"] == "memory" and rm["base"] == "rdx" and
                    rm["index"] is None and rm["displacement"] == 0,
                    "only fixed LOCK CMPXCHG qword[RDX],RCX is admitted")
            mnemonic, width = "cmpxchg", 64
            operands = [set_access(rm, "read_write"), reg(1, 64, "read", True)]
            implicit = [reg(0, 64, "conditional_read_write", True)]
            synchronization = {
                "kind": "LOCK_CMPXCHG64_encoding_annotation",
                "implicit_accumulator": "RAX comparison input and conditional destination",
                "destination_access": "Architectural read/write form, including writeback on mismatch",
                "comparison_flags": "RAX minus the destination value; values are not evaluated",
                "normal_completion_required_for_following_control": True,
                "physical_atomicity_or_ordering_proved": False,
                "memory_access_validity_or_alignment_proved": False,
                "result_or_linearization_point_proved": False,
            }
        else:
            require(not rex and not lock, "other two-byte opcodes have no admitted prefix")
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
            elif second == 0xae:
                ignored_rm, extension, enc = modrm(cursor, 64, False)
                require(enc["byte"] == 0xf0 and extension == 6, "only exact 0F AE F0 MFENCE is admitted")
                mnemonic, width = "mfence", None
                synchronization = {
                    "kind": "MFENCE_encoding_annotation",
                    "required_architectural_feature": "SSE2",
                    "platform_feature_checked": False,
                    "instruction_stream_serialization_claimed": False,
                    "memory_ordering_or_physical_execution_proved": False,
                }
            else:
                raise Refusal("unsupported two-byte opcode")
    elif first in (0xe8, 0xe9, 0x72, 0x74):
        require(not rex, "unexpected prefix on direct control transfer")
        mnemonic = {0xe8: "call", 0xe9: "jmp", 0x72: "jb", 0x74: "je"}[first]
        flow = {"call": "direct_call", "jmp": "direct_jump", "jb": "conditional_branch", "je": "conditional_branch"}[mnemonic]
        relative, width = immediate(cursor, 1 if first in (0x72, 0x74) else 4, 64, True), None
        if mnemonic in ("jb", "je"):
            condition = dict(CONDITIONS[mnemonic[1:]])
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
        "encoding": {"legacy_prefixes": ["f0"] if lock else [], "rex": {"byte": 0x48, "W": 1, "R": 0, "X": 0, "B": 0}
                     if rex else None, "opcode_hex": bytes(opcode).hex(), "modrm": enc},
        "operands": operands, "operand_order": "semantic destination/lhs first",
        "implicit_operands": implicit, "flags": flags_for(mnemonic), "condition": condition,
        "stack_effect": stack, "synchronization": synchronization,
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
    if mnemonic == "lock":
        locked = rest.split(None, 1)
        require(len(locked) == 2 and locked[0] == "cmpxchg", "only fixed LOCK CMPXCHG listing form")
        tokens = split_att_operands(locked[1])
        require(len(tokens) == 2, "LOCK CMPXCHG explicit operands")
        source, destination = att_operand(tokens[0], 64), att_operand(tokens[1], 64)
        require(source == {"kind": "register", "name": "rcx", "width": 64} and
                destination == {"kind": "memory", "width": 64, "base": "rdx",
                                "index": None, "scale": 1, "displacement": 0},
                "exact fixed LOCK CMPXCHG listing operands")
        return {"mnemonic": "cmpxchg", "operands": [destination, source], "lock": True}
    if mnemonic in ("je", "jb", "jmp", "call"):
        m = re.fullmatch(r"([0-9a-f]+)(?: <[^<>]+>)?", rest)
        require(m is not None, "bad listing control target")
        return {"mnemonic": mnemonic,
                "operands": [{"kind": "relative_target", "text_offset": int(m[1], 16)}]}
    require(mnemonic in ("push", "mov", "movabs", "sub", "cmp", "setb", "setbe", "sete", "setne",
                         "movzbl", "and", "or", "xor", "test", "ud2", "shr", "shl", "add", "lea", "leave", "ret", "mfence"),
            "unknown AT&T mnemonic")
    tokens = split_att_operands(rest)
    if mnemonic in ("leave", "ret", "ud2", "mfence"):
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
        require(len(widths) == 1, "mixed AT&T operation widths")
        width = next(iter(widths))
        require(width in (32, 64) or
                (mnemonic == "test" and tokens == ["$0x7", "%dl"] and width == 8),
                "only fixed byte TEST supplements prior 32/64-bit listing widths")
        require(mnemonic != "movabs" or width == 64, "MOVABS must be imm64 to register")
        source, destination = att_operand(tokens[0], width), att_operand(tokens[1], width)
    if mnemonic in ("or", "xor"):
        require(destination == {"kind": "register", "name": "rax", "width": 64} and
                source == {"kind": "register", "name": "rcx", "width": 64},
                "only fixed 64-bit register OR/XOR operands are admitted")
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
    result = {"mnemonic": instruction["mnemonic"], "operands": operands}
    if instruction["mnemonic"] == "cmpxchg":
        require(instruction["encoding"]["legacy_prefixes"] == ["f0"], "fixed LOCK projection")
        result["lock"] = True
    return result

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

def inherited_source_relation(method_raw, baseline_raw):
    current = method_raw.decode("ascii")
    prior = baseline_raw.decode("ascii")
    begin = "class " + "Refusal(ValueError):"
    stop_current = "def " + "inherited_source_relation("
    stop_prior = "def " + "saved_callsite_binding("
    require(current.count(begin) == prior.count(begin) == 1, "unique core start")
    require(current.count(stop_current) == prior.count(stop_prior) == 1, "unique core end")
    a = current[current.index(begin):current.index(stop_current)]
    b = prior[prior.index(begin):prior.index(stop_prior)]
    require(a == b, "all copied raw/parser/IO definitions exactly equal baseline")
    common_current = current[current.index("TEXT_PIN ="):current.index(begin)]
    common_prior = prior[prior.index("TEXT_PIN ="):prior.index(begin)]
    require(common_current == common_prior, "copied register/flags/profile constants")
    names = re.findall(r"(?m)^(?:def|class) ([A-Za-z0-9_]+)", a)
    require(len(names) == 24, "exact inherited definition count")
    return {"baseline": PINS["baseline"], "complete_core_identity": identity(a.encode("ascii")),
            "definition_names": names, "definitions": len(names),
            "complete_common_constants_identity": identity(common_current.encode("ascii")),
            "raw_decoder_and_listing_parser_byte_equal": True,
            "ISA_extension": False, "prior_module_imported_or_executed": False}

def function_source_binding(source_raw, stack, decoded, text):
    source = source_raw.decode("ascii")
    declarations = list(re.finditer(r"(?m)^fn f10\(", source))
    require(len(declarations) == 1, "unique f10 source declaration")
    begin = declarations[0].start()
    end = source.find("\nend\n", begin)
    require(begin == 30968 and end >= 0, "complete fixed source position and terminator")
    full = source[begin:end + 5].encode("ascii")
    require(identity(full) == FN_PIN, "complete fixed f10 source identity")
    header = full.split(b"\n", 1)[0].decode("ascii")
    require(header == "fn f10(slot:u64,before:u64,count:u64,current:u64,selected:u64,reason:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)",
            "fixed complete declaration")
    blocks = re.findall(rb"(?m)^block ([A-Za-z0-9_]+)\(", full)
    require(blocks == [b"start", b"topology", b"idlemode", b"runningmode", b"checkblock",
                       b"preempt", b"compensate", b"blockpath", b"invalid"],
            "complete source block names")
    source_calls = re.findall(rb'(?m)^  ([A-Za-z0-9_]+):u64 = call\(([A-Za-z0-9_,]+)\) \{"function":"(f[0-9]+)"\}$', full)
    require(source_calls == [(b"pick", b"bits,realn,pc", b"f38"),
                             (b"cr", b"cs,cw,cn,cc,ct", b"f11"),
                             (b"xr", b"xs,xw,xn,xc,xt", b"f12")],
            "three exact source call sites and argument tokens")
    require(not re.search(rb"= int\.(?:shr|shl)\.checked\(", full) and
            b"x86.atomic." not in full and b"x86.fence." not in full,
            "no direct checked-shift or synchronization source operation")
    require(full.count(b'{"function":"f38"}') == 1 and
            identity(full.replace(b'{"function":"f38"}', b'{"function":"f13"}')) == OLD_FN_PIN,
            "exact previous source differs only in one function-name token")
    require(stack["status"] == "EXACT_THREE_CALL_OPERAND_DELTA_CONDITIONAL_STACK_LIMIT_MET" and
            triple(stack["new_object"]) == PINS["object"] and
            triple(stack["new_text"]) == TEXT_PIN, "saved whole object relation context")
    frames = [r for r in stack["all_frame_records"] if r["name"] == "f10"]
    definitions = [r for r in stack["source_functions"] if r["name"] == "f10"]
    require(len(frames) == len(definitions) == 1, "unique saved frame/source record")
    f, d = frames[0], definitions[0]
    require(f["address"] == START and f["end"] == END and f["bytes"] == END - START and
            f["allocation_bytes"] == FRAME and f["instruction_count"] == INSTRUCTION_COUNT and
            f["new_calls"] == ["f38", "f11", "f12"] and
            f["old_calls"] == ["f13", "f11", "f12"], "saved interval/frame fields")
    require(d["header"] == header and d["new_definition"] == FN_PIN and
            d["old_definition"] == OLD_FN_PIN and
            d["new_calls"] == ["f38", "f11", "f12"] and d["old_calls"] == ["f13", "f11", "f12"],
            "saved complete HIA source fields")
    prologue = [(START, "55"), (START + 1, "4889e5"),
                (START + 4, "4881ec10070000"), (START + 11, "488b0424")]
    for row, (offset, encoded) in zip(decoded, prologue):
        require(row["text_offset"] == offset and row["raw_hex"] == encoded,
                "exact prologue encodings including actual stack read")
    callees = []
    for call, entry, name, encoded, last in EXPECTED_CALLS:
        records = [r for r in stack["all_frame_records"] if r["name"] == name]
        require(len(records) == 1 and records[0]["address"] == entry and
                records[0]["end"] == last, "saved exact callee interval only")
        require(text[entry:entry + 4] == bytes.fromhex("554889e5"),
                "raw fixed callee entry bytes only")
        callees.append({"call": call, "name": name, "entry": entry, "end": last,
                        "entry_bytes": "554889e5", "callee_decoded_or_proved_here": False})
    return {"name": "f10", "source_byte_offset": begin, "whole_function_identity": FN_PIN,
            "previous_function_identity": OLD_FN_PIN,
            "declaration": header, "source_block_names": [x.decode("ascii") for x in blocks],
            "complete_machine_interval": [START, END], "raw_function_identity": RAW_FUNCTION_PIN,
            "declared_u64_parameters": 6, "declared_u64_results": 1,
            "source_checked_shifts": 0, "direct_source_atomic_operations": 0, "direct_source_fences": 0,
            "source_calls": [{"result": a.decode("ascii"), "argument_tokens": b.decode("ascii").split(","),
                              "function": c.decode("ascii")} for a, b, c in source_calls],
            "saved_frame_allocation": FRAME, "callee_entry_data": callees,
            "exact_prologue_raw_fields": [{"offset": o, "raw_hex": h} for o, h in prologue],
            "saved_frame_and_source_fields_equal": True,
            "saved_stack_runtime_or_bound_qualification_adopted": False,
            "prior_record_terminal_reverified_here": False,
            "HIA_operations_values_or_ABI_correctness_proved": False}

def function_listing_join(decoded, records, patches):
    selected = [row for row in records if START <= row["text_offset"] < END]
    require(len(selected) == len(decoded) == INSTRUCTION_COUNT, "complete f10 listing row count")
    inside = [at for at in patches if START <= at < END]
    require(inside == [27047] and all(at + 5 <= START or at >= END or at == 27047 for at in patches),
            "exactly the historical f38 CALL replacement lies in f10")
    joined, transformed_count = [], 0
    for insn, row in zip(decoded, selected):
        at = insn["text_offset"]
        require(at == row["text_offset"] and insn["size"] == row["size"], "full listing/raw framing equality")
        parsed = normalize_att(row["assembly"])
        projected = projected_decode(insn)
        transformed, patch = parsed, None
        if at in patches:
            patch = patches[at]
            require(at == 27047 and row["raw_hex"] == patch["old_instruction_hex"] == "e876e4ffff" and
                    insn["raw_hex"] == patch["new_instruction_hex"] == "e839a90000" and
                    parsed == {"mnemonic": "call", "operands": [{"kind": "relative_target", "text_offset": 20002}]} and
                    insn["control"]["kind"] == "direct_call" and insn["control"]["target"] == 70373,
                    "single fixed historical CALL operand relation")
            transformed = {"mnemonic": "call", "operands": [{"kind": "relative_target", "text_offset": 70373}]}
            transformed_count += 1
        else:
            require(insn["raw_hex"] == row["raw_hex"], "unmodified complete instruction bytes")
        require(transformed == projected, "independent current function operand/listing agreement")
        joined.append({"text_offset": at, "original_line": row["original_line"],
                       "original_line_with_newline": row["original_line_with_newline"],
                       "historical_normalized": parsed, "current_normalized": transformed,
                       "new_independent_projection": projected,
                       "any_listing_operand_transformed": patch is not None,
                       "frozen_rel32_patch": patch,
                       "raw_framing_and_effective_operands_match": True})
    require(transformed_count == 1, "exactly one explicitly recorded f10 operand replacement")
    return joined

def function_graph(decoded):
    starts = {row["text_offset"] for row in decoded}
    require(len(starts) == INSTRUCTION_COUNT and START in starts and
            decoded[-1]["next_offset"] == END, "complete full-function boundaries")
    by_offset = {row["text_offset"]: row for row in decoded}
    calls_expected = {at: (target, name, encoded, end) for at, target, name, encoded, end in EXPECTED_CALLS}
    edges, returns, traps, calls = [], [], [], []
    predecessors = {at: [] for at in starts}
    def internal(at, target, kind, callee_return=False):
        require(type(target) is int and target in starts, "branch/continuation outside decoded function starts")
        item = {"from": at, "to": target, "kind": kind,
                "coverage": "within_full_function", "target_decoded_here": True}
        if callee_return:
            item["requires_callee_returns_normally_to_exact_continuation"] = True
            item["callee_contract_adopted"] = False
        edges.append(item)
        predecessors[target].append(at)
    for row in decoded:
        at, op, flow = row["text_offset"], row["mnemonic"], row["control"]
        if flow["kind"] == "direct_call":
            require(at in calls_expected, "no additional full-function CALL")
            target, name, encoded, end = calls_expected[at]
            require(op == "call" and row["raw_hex"] == encoded and row["size"] == 5 and
                    row["next_offset"] == at + 5 and flow["target"] == target and
                    row["operands"] == [{"kind": "relative_target", "access": "control",
                                         "text_offset": target, "encoding": row["operands"][0]["encoding"]}],
                    "fixed CALL bytes, signed destination and operand")
            require(row["operands"][0]["encoding"]["encoded_width"] == 32 and
                    row["operands"][0]["encoding"]["signed_value"] == target - (at + 5) and
                    row["stack_effect"]["rsp_change_at_transfer"] == -8 and
                    row["stack_effect"]["callee_effects"] == "not modeled by the decoder",
                    "fixed rel32 and architectural transfer annotation")
            calls.append(at)
            edges.append({"from": at, "to": target, "kind": "direct_call",
                          "coverage": "external_fixed_callee_entry", "target_decoded_here": False,
                          "callee": name, "callee_interval": [target, end],
                          "callee_contract_adopted": False})
        if flow["kind"] in ("direct_jump", "conditional_branch"):
            internal(at, flow["target"], flow["kind"])
        if flow["fallthrough"] is not None:
            require(flow["fallthrough"] == row["next_offset"], "exact continuation offset")
            internal(at, flow["fallthrough"], "fallthrough", flow["kind"] == "direct_call")
        if flow["kind"] == "return":
            require(op == "ret" and flow["fallthrough"] is None, "RET endpoint")
            returns.append(at)
            edges.append({"from": at, "to": "return_to_caller", "kind": "return",
                          "coverage": "architectural_return_boundary", "target_decoded_here": False,
                          "return_address_and_CET_validity_proved": False})
        elif flow["kind"] == "trap":
            traps.append(at)
        else:
            require(flow["kind"] in ("fallthrough", "conditional_branch", "direct_jump", "direct_call"),
                    "unaccounted control class")
    require(returns == list(EXPECTED_RETURNS) and traps == [] and calls == [x[0] for x in EXPECTED_CALLS],
            "three exact CALLs, three returns and no direct traps")
    leaves = [row["text_offset"] for row in decoded if row["mnemonic"] == "leave"]
    require(leaves == list(EXPECTED_LEAVES), "three exact LEAVEs")
    for leave, ret in zip(EXPECTED_LEAVES, EXPECTED_RETURNS):
        require(by_offset[leave]["raw_hex"] == "c9" and by_offset[leave]["next_offset"] == ret and
                by_offset[ret]["raw_hex"] == "c3", "complete LEAVE/RET raw pairs")
    require(not any(row["mnemonic"] in ("shl", "shr", "cmpxchg", "mfence", "ud2") for row in decoded),
            "no direct checked shift, atomic, fence or trap in f10")
    require(len({(e["from"], e["to"], e["kind"]) for e in edges}) == len(edges) == 409,
            "complete distinct full-function graph")
    normal = [e for e in edges if e["coverage"] == "within_full_function"]
    require(len(normal) == 403 and len(edges) - len(normal) == 6, "403 internal and six external/return edges")
    require(predecessors[START] == [] and predecessors[START + 1] == [START] and
            predecessors[START + 4] == [START + 1], "no internal prologue entry or reentry")
    adjacency = collections.defaultdict(list)
    for edge in normal:
        adjacency[edge["from"]].append(edge["to"])
    reachable, queue = set(), [START]
    while queue:
        at = queue.pop()
        if at in reachable:
            continue
        reachable.add(at)
        queue.extend(adjacency[at])
    require(reachable == starts, "all records reachable in conservative graph with hypothetical normal callee continuations")
    return {"entry": START, "edges": edges, "edge_count": len(edges),
            "normal_internal_edge_count": len(normal), "external_call_edge_count": 3,
            "terminal_return_edge_count": 3,
            "predecessors": {str(k): sorted(v) for k, v in sorted(predecessors.items())},
            "entry_has_no_internal_predecessor": True,
            "syntactically_reachable_instruction_count": len(reachable),
            "syntactic_paths_not_claimed_concretely_reachable": True,
            "returns": returns, "traps": traps, "machine_calls": len(calls),
            "calls": [{"offset": at, "target": target, "callee": name, "raw_hex": encoded,
                       "normal_continuation": at + 5, "callee_contract_adopted": False}
                      for at, target, name, encoded, end in EXPECTED_CALLS],
            "LEAVE_RET_pairs": [list(pair) for pair in zip(EXPECTED_LEAVES, EXPECTED_RETURNS)],
            "callee_effects_and_normal_return_are_not_qualified": True,
            "source_value_return_atomic_or_fence_semantics_proved": False}

def function_data_controls(text, decoded):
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
    require(len(truncated) == INSTRUCTION_COUNT, "one final-byte truncation for each full-function instruction")
    narrow = []
    encodings = (
        ("XOR-without-REX.W", "31c8"),
        ("XOR-memory-form", "483108"),
        ("TEST-other-byte-register", "f6c107"),
        ("TEST-other-immediate", "f6c208"),
        ("TEST-with-REX", "48f6c207"),
        ("CMPXCHG-without-LOCK", "480fb10a"),
        ("LOCK-CMPXCHG-without-REX.W", "f00fb10a"),
        ("LOCK-CMPXCHG-register-destination", "f0480fb1c8"),
        ("LOCK-CMPXCHG-other-memory-base", "f0480fb108"),
        ("REX-before-LOCK", "48f00fb10a"),
        ("MFENCE-with-LOCK", "f00faef0"),
        ("MFENCE-unobserved-ignored-rm-encoding", "0faef1"),
        ("short-JE-with-REX", "487402"),
        ("duplicate-LOCK-prefix", "f0f0480fb10a"),
    )
    for label, encoded in encodings:
        raw = bytes.fromhex(encoded)
        narrow.append(rejected(label, lambda data=raw: decode_one(data, 0, len(data))))
    for label, assembly in (
        ("saved-TEST-wrong-byte-register", "test $0x7,%dh"),
        ("saved-CMPXCHG-missing-LOCK", "cmpxchg %rcx,(%rdx)"),
        ("saved-MFENCE-with-operand", "mfence %rax"),
    ):
        narrow.append(rejected(label, lambda text=assembly: normalize_att(text)))
    mutated, changed = [], 0
    for row in decoded:
        if not changed and row["control"]["kind"] == "conditional_branch":
            mutated.append({**row, "control": {**row["control"], "target": START + 2}})
            changed += 1
        else:
            mutated.append(row)
    require(changed == 1 and START + 2 not in {row["text_offset"] for row in decoded},
            "chosen branch control points to instruction interior")
    narrow.append(rejected("branch-to-interior-byte", lambda: function_graph(mutated)))
    for call, target, name, encoded, end in EXPECTED_CALLS:
        changed_call = [{**row, "control": {**row["control"], "target": target + 1}}
                        if row["text_offset"] == call else row for row in decoded]
        narrow.append(rejected("wrong-external-call-target@" + str(call),
                               lambda rows=changed_call: function_graph(rows)))
    return {"truncated_instruction_rejections": truncated,
            "restricted_profile_and_boundary_rejections": narrow,
            "total_rejections": len(truncated) + len(narrow),
            "scope": "New data-profile and saved-control refusals only. Some refused encodings are legal outside this fixed profile. No target or callee is executed."}

def run(paths, output):
    method_raw, method_id = stable_read(os.path.abspath(__file__))
    inputs, input_ids = {}, {}
    for role in PINS:
        inputs[role], input_ids[role] = stable_read(paths[role], PINS[role], PINS[role]["bytes"])
    inheritance = inherited_source_relation(method_raw, inputs["baseline"])
    stack = exact_json(inputs["stack"])
    text, section = text_section(inputs["object"])
    # Obtain all boundaries from bytes before any saved mnemonic or operand parsing.
    decoded = decode_interval(text, START, END)
    require(len(decoded) == INSTRUCTION_COUNT and END - START == 2539 and
            identity(text[START:END]) == RAW_FUNCTION_PIN,
            "complete new raw decode framing and whole function identity")
    source_binding = function_source_binding(inputs["source"], stack, decoded, text)
    all_rows, patches = complete_listing_data(inputs["disassembly"], text, inputs["object"], stack)
    joins = function_listing_join(decoded, all_rows, patches)
    graph = function_graph(decoded)
    controls = function_data_controls(text, decoded)
    require(controls["total_rejections"] == 421, "fixed finite data-control count")
    for role in PINS:
        post, _ = stable_read(paths[role], input_ids[role], PINS[role]["bytes"])
        require(post == inputs[role], "complete input postread differs: " + role)
    post_method, _ = stable_read(os.path.abspath(__file__), method_id)
    require(post_method == method_raw, "new method changed during data check")
    report = {
        "schema": "heptakernel.ready-selector-f10-full-data-decode.v1",
        "status": "FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS",
        "requires_successful_original_terminal": True,
        "method": method_id, "inputs": input_ids, "text_section": section,
        "interval": {"start": START, "end": END, "bytes": END - START,
                     "identity": identity(text[START:END]), "instruction_count": len(decoded)},
        "instruction_count": len(decoded),
        "accepted_profile": {
            "execution_mode": "x86-64 long mode, 64-bit address size",
            "ISA_extension_from_fixed_baseline": False,
            "unsupported_encoding": "Refusal; no listing fallback, dynamic code or external disassembler.",
            "operand_order": "semantic destination/lhs first; source second",
            "flags": "Architectural metadata only; no source value or path interpretation.",
            "CALL": "Exact E8 rel32 and continuation metadata; external callee instructions, effects, ABI and return are not proved.",
            "memory": "Encoding and access metadata; mapping, permissions, aliases and actual access success unproved.",
            "RET": "Explicit return boundary; valid saved control, CET and normal return remain unproved."
        },
        "instructions": [{"function": "f10", **row} for row in decoded],
        "graph": graph, "source_binding": source_binding,
        "independent_saved_listing_join": joins, "source_inheritance": inheritance,
        "whole_listing_relation": {
            "complete_saved_instruction_rows": len(all_rows),
            "complete_saved_text_bytes": len(text),
            "three_frozen_CALL_rel32_operand_replacements": [patches[p["call"]] for p in PREFIXES],
            "operand_bytes_replaced_inside_f10": 4, "operand_bytes_replaced_outside_f10": 8,
            "complete_old_text_plus_replacements_equals_current_text": True,
            "inverse_complete_old_object_identity_equal": True,
            "f10_lines_retained_with_one_explicit_rel32_target_transformation": True,
            "untransformed_f10_rows": INSTRUCTION_COUNT - 1,
            "whole_listing_used_as_saved_data_not_reexecuted_disassembler": True,
            "prior_report_proofs_or_terminals_adopted": False
        },
        "data_controls": controls, "complete_postreads_equal": True, "scope": SCOPES,
        "remaining_obligations": [
            "Bind this new method to its original successful process terminal, complete stdout/stderr and absence of any failure marker.",
            "Independent source review and saved-data peer verification of the complete rich records.",
            "Full HIA assignment/phi/branch and three-call argument/result correspondence.",
            "All three callee contracts and preserved frame/control cells through their actual call interfaces.",
            "Exact ABI and frame/control/memory lifetime, authority, physical nonaliasing and normal-access premises.",
            "Effectful f11/f12 normal primitive/fence/fault conditions, return/CET, interrupts and concurrency.",
            "No general compiler, complete scheduler or whole-kernel qualification."
        ]
    }
    report_id = write_new(os.path.join(output, "f10-decoded-report.json"), json_bytes(report))
    summary = {
        "schema": "heptakernel.ready-selector-f10-full-data-decode-terminal.v1",
        "status": report["status"], "report": report_id, "interval": [START, END],
        "instructions": len(decoded), "bytes": END - START, "listing_rows_equal": len(joins),
        "CFG_edges": graph["edge_count"], "internal_CFG_edges": graph["normal_internal_edge_count"],
        "returns": graph["returns"], "traps": graph["traps"], "machine_calls": graph["machine_calls"],
        "call_offsets": [r[0] for r in EXPECTED_CALLS],
        "copied_core_definitions": inheritance["definitions"], "ISA_extension": False,
        "postreads_equal": True, "negative_data_controls": controls["total_rejections"],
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
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1 and
            sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run with python3 -I -S -B and no optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({role: os.path.abspath(getattr(args, role)) for role in PINS}, output)
    except BaseException as error:
        failure = {"schema": "heptakernel.ready-selector-f10-full-data-decode-failure.v1",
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
