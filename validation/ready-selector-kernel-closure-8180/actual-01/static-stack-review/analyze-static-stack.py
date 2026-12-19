# SPDX-License-Identifier: GPL-2.0-only
"""Read fixed object/disassembly data and check conditional normal-call stack bounds.
No project imports, subprocess calls, compiler invocation, or target execution.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

ROOT = Path("/tmp/heptakernel-8180-ready-static-stack-k-01")
EXPECTED = {
  "object.data": {
    "bytes": 73120,
    "sha256": "e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4",
    "git_blob": "8bf6013c3dcbc8e5db53f79d1e816caa570f180c"
  },
  "source.hepta.txt": {
    "bytes": 85613,
    "sha256": "3cee9d0d4aaf031b1029504c0a446bb6299e4964e01f37218a9c18c9d4fcf1b7",
    "git_blob": "5830f63c108abc299d63ced1e45cbdebade3f0fe"
  },
  "old-bound-reference.py.txt": {
    "bytes": 12605,
    "sha256": "50e7567093f1641f068fbe32446f559c58fc0720b7167b562476e23ccc0a786a",
    "git_blob": "e36dd669ace3086fc3b94f18baa584815c316e72"
  },
  "disassembly.stdout": {
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "disassembly.stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "input-identities.json": {
    "bytes": 857,
    "sha256": "049cffc1283c3eade66bf09369ea2d8f64a265c127fe379bc93ddedbae62def7",
    "git_blob": "eae99be133f67e890ad91a105dddf8dc2894e0ee"
  },
  "disassembler-execution.json": {
    "bytes": 836,
    "sha256": "6f19db67819687ec5d334d1624441314c3118544d019d0642c28cd833a06fa91",
    "git_blob": "b7c2235f0e3b3a8d209c63d2c38381562eaf37a1"
  }
}
LIMIT = 15352
FRAME_REG = r"%(?:rsp|esp|sp|spl|rbp|ebp|bp|bpl)\b"
ALLOWED = {
    "push", "mov", "sub", "movabs", "or", "and", "cmp", "sete", "movzbl",
    "setne", "setb", "setbe", "setae", "test", "je", "jmp", "rdmsr", "shl",
    "ud2", "lock", "mfence", "leave", "ret", "seta", "lea", "call", "jb",
    "add", "shr", "xor",
}

def need(value, why):
    if not value:
        raise ValueError(why)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") +
                                     b"\0" + raw).hexdigest()}

def fixed_stat(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def read_data(path, maximum=2 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
             "regular bounded data required")
        chunks, left = [], before.st_size
        while left:
            value = os.read(fd, min(left, 65536))
            need(value, "short data read")
            chunks.append(value)
            left -= len(value)
        need(os.read(fd, 1) == b"", "data grew")
        after = os.fstat(fd)
        need(fixed_stat(before) == fixed_stat(after), "data changed during read")
        need(fixed_stat(os.stat(path, follow_symlinks=False)) == fixed_stat(after),
             "data path changed")
        return b"".join(chunks), fixed_stat(after)
    finally:
        os.close(fd)

def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        need(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj

def parse_json(raw):
    return json.loads(raw, object_pairs_hook=no_duplicates)

def save(path, obj):
    raw = (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view)
            need(size > 0, "short output write")
            view = view[size:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(path.read_bytes() == raw, "saved result readback")
    return ident(raw)

def object_text(raw):
    need(raw[:16] == b"\x7fELF\x02\x01\x01" + bytes(9), "ELF identifier")
    fields = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    kind, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = fields
    need((kind, machine, version, entry, phoff, flags, ehsize, phnum, shentsize) ==
         (1, 62, 1, 0, 0, 0, 64, 0, 64), "fixed ET_REL header")
    need(shnum == 7 and shoff + 64 * shnum == len(raw) and shstrndx < shnum,
         "bounded section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i)
                for i in range(shnum)]
    string_section = sections[shstrndx]
    names = raw[string_section[4]:string_section[4] + string_section[5]]
    table = {}
    for index, s in enumerate(sections):
        name_offset, section_type, section_flags, address, offset, size, link, info, alignment, entry_bytes = s
        need(offset + size <= len(raw) and name_offset < len(names), "section extent")
        end = names.find(b"\0", name_offset)
        need(end >= name_offset, "section name termination")
        name = names[name_offset:end].decode("ascii")
        need(name not in table, "duplicate section")
        table[name] = {"index": index, "type": section_type, "flags": section_flags,
                       "offset": offset, "bytes": size, "link": link,
                       "entry_bytes": entry_bytes}
        if section_type in (4, 9):
            need(size == 0, "object relocations require separate handling")
    need(set(table) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                        ".note.GNU-stack", ".rela.text"}, "fixed section names")
    section = table[".text"]
    need((section["type"], section["flags"], section["offset"], section["bytes"])
         == (1, 6, 64, 72470), "fixed complete text span")
    text = raw[64:64 + 72470]
    need(hashlib.sha256(text).hexdigest() ==
         "1bc1323fc6b982cddbd2e825a0e5dd2eb2631b3d74c888720f79430360ba4058",
         "text identity")
    sym, strings = table[".symtab"], table[".strtab"]
    need(sym["entry_bytes"] == 24 and sym["bytes"] % 24 == 0, "symbol width")
    string_data = raw[strings["offset"]:strings["offset"] + strings["bytes"]]
    exports = []
    for offset in range(sym["offset"], sym["offset"] + sym["bytes"], 24):
        name, info, other, section_index, value, size = struct.unpack_from("<IBBHQQ", raw, offset)
        if info >> 4 == 1 and info & 15 == 2:
            end = string_data.find(b"\0", name)
            need(0 <= name <= end < len(string_data), "symbol name")
            need(section_index == section["index"] and other == 0, "defined text export")
            exports.append({"name": string_data[name:end].decode("ascii"),
                            "address": value, "bytes": size})
    need(exports == [{"name": "f0", "address": 72371, "bytes": 99}], "fixed export")
    return text, exports[0]

def source_functions(raw):
    text = raw.decode("ascii")
    need(text.startswith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"),
         "fixed kernel profile and public ABI")
    pattern = r"^fn (f[0-9]+)\(([^)]*)\) -> \((u64|u32)\) effects\(([^)]*)\) entry\(([^)]*)\)\n"
    declarations = list(re.finditer(pattern, text, re.MULTILINE))
    need(len(declarations) == 32, "32 source declarations")
    result = []
    for i, declaration in enumerate(declarations):
        name, arguments, result_type, effects, entry = declaration.groups()
        args = arguments.split(",") if arguments else []
        need(1 <= len(args) <= 6 and all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*:u64", a)
                                       for a in args), "fixed scalar source arguments")
        body = text[declaration.start():
                    declarations[i + 1].start() if i + 1 < len(declarations) else len(text)]
        calls = re.findall(r'\bcall\([^\n]*\)\s*\{"function":"(f[0-9]+)"\}', body)
        need(body.count(" = call(") == len(calls), "all source call statements decoded")
        result.append({"name": name, "arity": len(args), "result": result_type,
                       "calls": calls, "whole_definition": ident(body.encode("ascii"))})
    need(len({r["name"] for r in result}) == len(result), "unique source functions")
    need(all(c in {r["name"] for r in result} for r in result for c in r["calls"]),
         "source local call closure")
    return result

def instructions(raw, text):
    result = []
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*", line)
        if match:
            address = int(match[1], 16)
            data = bytes.fromhex(match[2])
            operation = " ".join(match[3].split())
            mnemonic = operation.split(" ", 1)[0]
            need(1 <= len(data) <= 15 and mnemonic in ALLOWED, "unknown instruction")
            result.append({"address": address, "raw": data, "operation": operation,
                           "mnemonic": mnemonic, "next": address + len(data)})
        else:
            stripped = line.strip()
            need(not stripped or stripped == str(ROOT / "object.data") + ":     file format elf64-x86-64"
                 or stripped == "Disassembly of section .text:"
                 or re.fullmatch(r"[0-9a-f]+ <[^>]+>:", stripped),
                 "unaccounted disassembly line")
    cursor = 0
    for item in result:
        need(item["address"] == cursor and
             item["raw"] == text[cursor:item["next"]], "whole instruction-byte coverage")
        cursor = item["next"]
    need(cursor == len(text), "complete text decoded")
    return result

def branch_destination(item):
    raw = item["raw"]
    mnemonic = item["mnemonic"]
    if mnemonic == "call":
        need(raw[:1] == b"\xe8" and len(raw) == 5, "direct CALL encoding")
        delta = struct.unpack("<i", raw[1:])[0]
    elif mnemonic == "jmp":
        if len(raw) == 5 and raw[0] == 0xe9:
            delta = struct.unpack("<i", raw[1:])[0]
        else:
            need(len(raw) == 2 and raw[0] == 0xeb, "direct JMP encoding")
            delta = struct.unpack("<b", raw[1:])[0]
    else:
        op = {"je": (0x74, 0x84), "jb": (0x72, 0x82)}[mnemonic]
        if len(raw) == 2 and raw[0] == op[0]:
            delta = struct.unpack("<b", raw[1:])[0]
        else:
            need(len(raw) == 6 and raw[:2] == bytes((0x0f, op[1])),
                 "direct conditional branch encoding")
            delta = struct.unpack("<i", raw[2:])[0]
    target = item["next"] + delta
    reported = re.fullmatch(mnemonic + r" ([0-9a-f]+)(?: <[^>]+>)?",
                            item["operation"])
    need(reported is not None and int(reported[1], 16) == target,
         "branch text and encoded relative target differ")
    return target

def frame_table(ins, declarations, export):
    starts = [i for i, item in enumerate(ins) if item["mnemonic"] == "push"]
    need(len(starts) == 33 and starts[0] == 0, "32 body frames plus one wrapper")
    result = []
    for index, first in enumerate(starts):
        body = ins[first:starts[index + 1] if index + 1 < len(starts) else len(ins)]
        need(len(body) >= 5 and body[0]["raw"] == b"\x55" and
             body[0]["operation"] == "push %rbp" and
             body[1]["raw"] == b"\x48\x89\xe5" and
             body[1]["operation"] == "mov %rsp,%rbp" and
             len(body[2]["raw"]) == 7 and body[2]["raw"][:3] == b"\x48\x81\xec",
             "exact compiler frame prologue")
        allocation = struct.unpack("<I", body[2]["raw"][3:])[0]
        need(allocation > 0 and allocation % 16 == 0 and allocation < 65536 and
             body[2]["operation"] == "sub $0x%x,%%rsp" % allocation,
             "fixed aligned frame allocation")
        declaration = declarations[index] if index < len(declarations) else {
            "name": "export_wrapper_f0", "arity": 6, "result": "u64", "calls": ["f0"]}
        result.append({"name": declaration["name"], "address": body[0]["address"],
                       "end": body[-1]["next"], "allocation": allocation,
                       "body": body, "declaration": declaration,
                       "wrapper": index == len(declarations)})
    need(result[-1]["address"] == export["address"] and
         result[-1]["end"] - result[-1]["address"] == export["bytes"],
         "export wrapper full extent")
    return result

def check_frame(frame, by_address):
    body = frame["body"]
    allocation = frame["allocation"]
    address_map = {item["address"]: i for i, item in enumerate(body)}
    need(len(address_map) == len(body), "unique frame instruction addresses")
    arity = frame["declaration"]["arity"]
    wrapper = frame["wrapper"]
    if not wrapper:
        need(body[3]["raw"] == b"\x48\x8b\x04\x24" and
             body[3]["operation"] == "mov (%rsp),%rax", "single allocated stack probe")
        need(body[4]["raw"] == b"\x48\x89\xb5\xf8\xff\xff\xff" and
             body[4]["operation"] == "mov %rsi,-0x8(%rbp)", "saved return-buffer slot")
        for arg in range(arity):
            load, store = body[5 + arg * 2:7 + arg * 2]
            need(load["operation"] == "mov 0x%x(%%rdi),%%rax" % (16 * arg) and
                 load["raw"] == b"\x48\x8b\x87" + struct.pack("<i", 16 * arg),
                 "complete bounded parameter-vector read")
            need(re.fullmatch(r"mov %rax,-0x[0-9a-f]+\(%rbp\)", store["operation"]),
                 "argument captured into direct local slot")
        body_entry = body[5 + 2 * arity]["address"]
    else:
        need(len(body) == 21 and allocation == 160, "fixed six-register wrapper")
        for arg, register in enumerate(("rdi", "rsi", "rdx", "rcx", "r8", "r9")):
            need(body[3 + arg * 2]["operation"] == "mov %" + register + ",%rax",
                 "wrapper register argument")
            need(body[4 + arg * 2]["operation"] ==
                 "mov %%rax,-0x%x(%%rbp)" % (160 - 16 * arg),
                 "wrapper direct argument slot")
        body_entry = body[3]["address"]
    framed = (-8 - allocation, -8)
    states = {}
    after = {}
    successors = {}
    predecessors = {a: set() for a in address_map}
    calls = []
    direct_frame_references = 0
    return_count = 0
    trap_count = 0
    branch_count = 0
    lea_addresses = set()
    external_memory_bases = collections.Counter()
    for i, item in enumerate(body):
        address, mnemonic, op, raw = item["address"], item["mnemonic"], item["operation"], item["raw"]
        if i == 0:
            states[address], after[address] = (0, None), (-8, None)
        elif i == 1:
            states[address], after[address] = (-8, None), (-8, -8)
        elif i == 2:
            states[address], after[address] = (-8, -8), framed
        elif mnemonic == "leave":
            need(raw == b"\xc9" and op == "leave", "LEAVE encoding")
            states[address], after[address] = framed, (0, None)
            if not wrapper:
                need(i >= 3 and body[i - 2]["raw"] ==
                     b"\x48\x8b\x95\xf8\xff\xff\xff" and
                     body[i - 2]["operation"] == "mov -0x8(%rbp),%rdx" and
                     body[i - 1]["raw"] == b"\x48\x89\x82\x00\x00\x00\x00" and
                     body[i - 1]["operation"] == "mov %rax,0x0(%rdx)",
                     "return writes exactly eight bytes through saved return-buffer pointer")
            else:
                need(body[i - 1]["operation"] == "mov -0x40(%rbp),%rax",
                     "wrapper scalar result read")
        elif mnemonic == "ret":
            need(raw == b"\xc3" and op == "ret" and i > 0 and
                 body[i - 1]["mnemonic"] == "leave", "balanced RET encoding")
            states[address], after[address] = (0, None), (8, None)
            return_count += 1
        else:
            states[address] = after[address] = framed
            need(mnemonic != "push", "no later push")
        if i >= 3:
            cleaned = op
            for offset in re.findall(r"(-?0x[0-9a-f]+)?\(%rbp\)", op):
                displacement = int(offset or "0", 16)
                need(-allocation <= displacement and displacement + 8 <= 0,
                     "direct frame reference fits allocated eight-byte window")
                direct_frame_references += 1
            cleaned = re.sub(r"(?:-?0x[0-9a-f]+)?\(%rbp\)", "FRAME", cleaned)
            if "%rsp" in cleaned:
                need(not wrapper and i == 3 and op == "mov (%rsp),%rax",
                     "only fixed first stack probe uses RSP")
                cleaned = cleaned.replace("(%rsp)", "PROBE")
            need(re.search(FRAME_REG, cleaned) is None,
                 "unknown explicit stack/base-register use")
            if op.endswith(",-0x8(%rbp)"):
                need(not wrapper and i == 4 and op == "mov %rsi,-0x8(%rbp)",
                     "saved return-buffer slot is never overwritten directly")
            if mnemonic == "lea":
                need(re.fullmatch(r"lea -0x[0-9a-f]+\(%rbp\),%r(?:di|si)", op),
                     "frame address escapes only as immediate call vectors")
                lea_addresses.add(address)
            if mnemonic == "lock":
                need(raw[:1] == b"\xf0" and op.startswith("lock cmpxchg "),
                     "known atomic non-stack instruction")
            for simple, encoding in (("ud2", b"\x0f\x0b"), ("rdmsr", b"\x0f\x32"),
                                     ("mfence", b"\x0f\xae\xf0")):
                if mnemonic == simple:
                    need(raw == encoding and op == simple, "known implicit operand instruction")
            for base in re.findall(r"\(%([a-z0-9]+)\)", op):
                if base not in ("rbp", "rsp", "rdi"):
                    external_memory_bases[base] += 1
            if not wrapper and "%rdi" in op:
                need((5 <= i < 5 + 2 * arity and (i - 5) % 2 == 0)
                     or mnemonic == "lea" and op.endswith(",%rdi"),
                     "parameter-vector register has only checked use")
            if not wrapper and "%rsi" in op:
                need(i == 4 or mnemonic == "lea" and op.endswith(",%rsi"),
                     "return-vector register has only checked use")
        if mnemonic == "call":
            target = branch_destination(item)
            need(target in by_address, "all direct callees are exact known function entries")
            calls.append({"address": address, "target_address": target,
                          "target_name": by_address[target]["name"], "instruction_index": i})
        if mnemonic in ("jmp", "je", "jb"):
            target = branch_destination(item)
            need(target in address_map and target >= body_entry,
                 "branch stays within body and cannot repeat frame or parameter prologue")
            successors[address] = [target] if mnemonic == "jmp" else list({target, item["next"]})
            branch_count += 1
        elif mnemonic in ("ret", "ud2"):
            successors[address] = []
            if mnemonic == "ud2":
                trap_count += 1
        else:
            successors[address] = [item["next"]]
        for target in successors[address]:
            need(target in address_map, "no fallthrough into another function")
            predecessors[target].add(address)
    need(body[-1]["mnemonic"] in ("ret", "ud2"), "function terminates")
    for address, destinations in successors.items():
        for target in destinations:
            need(after[address] == states[target], "CFG join/stack state mismatch")
    need(predecessors[frame["address"]] == set(), "frame entry cannot be reached internally")
    used_leas = set()
    call_records = []
    for call in calls:
        i = call["instruction_index"]
        need(i >= 2, "call setup extent")
        arg, out = body[i - 2], body[i - 1]
        need(arg["mnemonic"] == out["mnemonic"] == "lea" and
             len(arg["raw"]) == len(out["raw"]) == 7 and
             arg["raw"][:3] == b"\x48\x8d\xbd" and
             out["raw"][:3] == b"\x48\x8d\xb5", "fixed relative frame-vector LEAs")
        arg_offset = struct.unpack("<i", arg["raw"][3:])[0]
        out_offset = struct.unpack("<i", out["raw"][3:])[0]
        need(arg["operation"] == "lea -0x%x(%%rbp),%%rdi" % (-arg_offset) and
             out["operation"] == "lea -0x%x(%%rbp),%%rsi" % (-out_offset),
             "vector LEA operands match signed encoded displacement")
        callee = by_address[call["target_address"]]
        arg_bytes = 16 * (callee["declaration"]["arity"] - 1) + 8
        need(-allocation <= arg_offset and arg_offset + arg_bytes <= -8 and
             -allocation <= out_offset and out_offset + 8 <= -8,
             "complete argument/read and return/write spans stay in caller frame")
        need(arg_offset + arg_bytes <= out_offset or out_offset + 8 <= arg_offset,
             "argument and return vectors are disjoint")
        need(predecessors[out["address"]] == {arg["address"]} and
             predecessors[call["address"]] == {out["address"]},
             "every call path initializes both local vector pointers")
        need(body[i + 1]["operation"] == "mov -0x%x(%%rbp),%%rax" % (-out_offset),
             "caller reads exact checked result slot")
        used_leas.update((arg["address"], out["address"]))
        call_records.append({
            "address": call["address"], "target_address": call["target_address"],
            "target_name": call["target_name"], "argument_count": callee["declaration"]["arity"],
            "argument_offset_from_RBP": arg_offset,
            "argument_read_extent": arg_bytes,
            "return_offset_from_RBP": out_offset, "return_write_extent": 8,
            "callee_return_type": callee["declaration"]["result"],
            "call_vector_initialization_dominates_call": True,
            "argument_and_result_spans_in_frame_and_disjoint": True,
        })
    need(used_leas == lea_addresses, "every compiler-created frame address escape accounted for")
    need(collections.Counter(c["target_name"] for c in call_records) ==
         collections.Counter(frame["declaration"]["calls"]),
         "complete source and machine direct-call edge multiplicities")
    reached = set()
    todo = [frame["address"]]
    while todo:
        address = todo.pop()
        if address in reached:
            continue
        reached.add(address)
        todo.extend(successors[address])
    frame["calls"] = call_records
    return {
        "name": frame["name"], "address": frame["address"], "end": frame["end"],
        "bytes": frame["end"] - frame["address"],
        "allocation_bytes": allocation, "entry_return_and_saved_rbp_bytes": 16,
        "one_frame_bound_bytes": allocation + 16,
        "instruction_count": len(body), "entry_reachable_instructions": len(reached),
        "unreachable_instructions_statically_checked": len(body) - len(reached),
        "cfg_edges_checked": sum(len(v) for v in successors.values()),
        "cfg_join_nodes": sum(len(v) > 1 for v in predecessors.values()),
        "branches_checked": branch_count, "return_sites_checked": return_count,
        "trap_terminators": trap_count,
        "direct_frame_memory_or_address_references_checked": direct_frame_references,
        "compiler_created_frame_pointer_escapes_checked": len(lea_addresses),
        "all_cfg_stack_states_and_returns_balanced": True,
        "caller_internal_vector_spans_proved": True,
        "other_memory_operand_bases_without_general_alias_proof": dict(external_memory_bases),
        "calls": call_records,
    }

def graph_bounds(frames, export):
    by_address = {f["address"]: f for f in frames}
    active, memo = set(), {}
    def visit(address):
        if address in memo:
            return memo[address]
        need(address not in active, "recursive direct call graph")
        active.add(address)
        frame = by_address[address]
        children = [visit(c["target_address"]) for c in frame["calls"]]
        child = max(children, key=lambda item: item["bytes"]) if children else {"bytes": 0, "chain": []}
        result = {"bytes": frame["allocation"] + 16 + child["bytes"],
                  "chain": [frame["name"]] + child["chain"]}
        active.remove(address)
        memo[address] = result
        return result
    for address in by_address:
        visit(address)
    helper = next(f["address"] for f in frames if f["name"] == "f38")
    helper_memo = {}
    def through_helper(address):
        if address in helper_memo:
            return helper_memo[address]
        if address == helper:
            return memo[address]
        frame = by_address[address]
        candidates = [through_helper(c["target_address"]) for c in frame["calls"]]
        candidates = [item for item in candidates if item is not None]
        if not candidates:
            result = None
        else:
            child = max(candidates, key=lambda item: item["bytes"])
            result = {"bytes": frame["allocation"] + 16 + child["bytes"],
                      "chain": [frame["name"]] + child["chain"]}
        helper_memo[address] = result
        return result
    return memo, memo[export["address"]], through_helper(export["address"])

def main():
    os.umask(0o077)
    need(len(sys.argv) == 1, "fixed data-only invocation")
    output = ROOT / "analysis-01"
    output.mkdir(mode=0o700)
    own_source, own_stat = read_data(Path(__file__))
    inputs, snapshots = {}, {}
    for name, expected in EXPECTED.items():
        raw, snapshot = read_data(ROOT / name)
        need(ident(raw) == expected, "fixed complete input identity: " + name)
        inputs[name], snapshots[name] = raw, snapshot
    tool_execution = parse_json(inputs["disassembler-execution.json"])
    need(tool_execution["terminal"]["chunk_id"] == "7d6195" and
         tool_execution["terminal"]["exit_code"] == 0 and
         tool_execution["terminal"]["output"] == "", "original data-tool terminal")
    need(tool_execution["argv"] == [
        "/usr/bin/x86_64-linux-gnu-objdump", "-d", "-w", "-j", ".text",
        str(ROOT / "object.data")], "fixed disassembler argv")
    need(inputs["disassembly.stderr"] == b"", "complete disassembler stderr")
    tool = parse_json(inputs["input-identities.json"])["disassembler"]
    tool_raw, tool_stat = read_data(Path(tool["path"]))
    need(ident(tool_raw) == {k: tool[k] for k in ("bytes", "sha256", "git_blob")},
         "complete original data-tool identity")
    old_reference = inputs["old-bound-reference.py.txt"].decode("ascii")
    for literal in ("USABLE=16376", "OVERHEAD=512", "CANARY=512",
                    "LIMIT=USABLE-OVERHEAD-CANARY"):
        need(old_reference.splitlines().count(literal) == 1, "fixed declared budget source")
    need(16376 - 512 - 512 == LIMIT, "unchanged declared budget arithmetic")
    text, export = object_text(inputs["object.data"])
    declarations = source_functions(inputs["source.hepta.txt"])
    decoded = instructions(inputs["disassembly.stdout"], text)
    frames = frame_table(decoded, declarations, export)
    by_address = {f["address"]: f for f in frames}
    function_results = [check_frame(f, by_address) for f in frames]
    bounds, root_bound, helper_bound = graph_bounds(frames, export)
    for item in function_results:
        item["transitive_fixed_frame_bound"] = bounds[item["address"]]
    for name in inputs:
        post, post_stat = read_data(ROOT / name)
        need(post == inputs[name] and post_stat == snapshots[name], "complete input postread")
    post, post_stat = read_data(Path(tool["path"]))
    need(post == tool_raw and post_stat == tool_stat, "data-tool postread")
    post, post_stat = read_data(Path(__file__))
    need(post == own_source and post_stat == own_stat, "analysis source postread")
    within = root_bound["bytes"] <= LIMIT
    result = {
        "schema": "heptakernel.ready-selector-static-stack-data-review.v1",
        "status": "STATIC_FIXED_FRAME_LIMIT_MET_WITH_CONDITIONS" if within
                  else "HOLD_FIXED_FRAME_LIMIT_EXCEEDED",
        "analysis_source": ident(own_source),
        "inputs": EXPECTED,
        "data_tool": tool,
        "data_tool_terminal": tool_execution["terminal"],
        "complete_input_and_tool_and_analysis_source_postread": True,
        "text": ident(text), "export": export,
        "source_functions": len(declarations), "machine_frames": len(frames),
        "export_wrappers": 1, "complete_decoded_instructions": len(decoded),
        "all_text_bytes_equal_complete_decoded_raw_instructions": True,
        "all_instruction_mnemonics_in_checked_normal_stack_semantics": True,
        "unknown_instructions": 0, "unknown_direct_call_targets": 0,
        "recursive_direct_calls": False,
        "machine_direct_call_sites": sum(len(f["calls"]) for f in frames),
        "source_direct_call_sites": sum(len(f["calls"]) for f in declarations),
        "source_and_machine_call_multiplicities_equal": True,
        "all_fixed_frame_cfg_edges_and_joins_balanced": True,
        "all_normal_returns_restore_entry_rsp_and_rbp": True,
        "direct_frame_references_checked":
            sum(f["direct_frame_memory_or_address_references_checked"] for f in function_results),
        "compiler_created_frame_pointer_escapes_checked":
            sum(f["compiler_created_frame_pointer_escapes_checked"] for f in function_results),
        "call_vector_argument_and_return_ranges_checked": sum(len(f["calls"]) for f in frames),
        "all_generated_call_vectors_within_caller_allocations": True,
        "all_generated_call_vectors_disjoint_from_saved_frame_control_slots": True,
        "cfg_edges_checked": sum(f["cfg_edges_checked"] for f in function_results),
        "cfg_join_nodes_checked": sum(f["cfg_join_nodes"] for f in function_results),
        "return_sites_checked": sum(f["return_sites_checked"] for f in function_results),
        "trap_sites_not_modelled_as_normal_returns":
            sum(f["trap_terminators"] for f in function_results),
        "declared_budget": {
            "usable_bytes": 16376, "external_overhead_reserve_bytes": 512,
            "canary_reserve_bytes": 512, "fixed_frame_limit_bytes": LIMIT,
            "budget_unchanged": True,
            "reserves_are_declared_contract_values_not_new_measurements": True,
        },
        "conditional_export_fixed_frame_bound": root_bound,
        "conditional_export_path_via_new_selector_bound": helper_bound,
        "fixed_frame_margin_bytes": LIMIT - root_bound["bytes"],
        "fixed_frame_limit_met": within,
        "recurrence": "B(f) = allocation(f) + 8 saved RBP + 8 entry return address + max(B(callee)); max(empty)=0",
        "peak_reference": "Before the external CALL pushes the wrapper entry return address.",
        "branch_feasibility": "Every syntactic direct call is included; conditional branches are not pruned.",
        "model_conditions": [
            "One synchronous, nonnested call to the exact preserved export wrapper.",
            "Normal direct call/return control flow with valid unmodified code and saved control slots.",
            "Caller-supplied object/state addresses and their writes do not alias active stack control or live stack frames.",
            "Interrupt, exception, trap-handler, nonlocal transfer and external callback frames are outside this bound.",
            "The declared external overhead and canary reserves have not been remeasured in a runtime setting.",
        ],
        "unresolved_qualification": {
            "status": "HOLD_RUNTIME_AND_GENERAL_STACK_AUTHORITY",
            "external_memory_pointer_aliases_proved_safe": False,
            "exception_or_interrupt_stack_qualified": False,
            "nested_callback_stack_qualified": False,
            "caller_stack_region_or_guard_pages_observed": False,
            "scheduler_or_CAS_runtime_qualified": False,
            "old_196_case_runtime_reused": False,
            "general_stack_authority": False,
        },
        "functions": function_results,
        "actions": {
            "compiler_calls": 0, "target_executions": 0,
            "old_bound_or_project_method_calls": 0,
            "object_library_loads": 0, "guest_boots": 0,
            "this_method_reads_saved_disassembly_without_launching_tools": True,
        },
        "handoff_requires_successful_analysis_terminal_and_complete_stderr": True,
    }
    result_identity = save(output / "static-stack-review.json", result)
    print(json.dumps({
        "status": result["status"],
        "bound_bytes": root_bound["bytes"], "limit_bytes": LIMIT,
        "margin_bytes": LIMIT - root_bound["bytes"], "chain": root_bound["chain"],
        "new_selector_path": helper_bound, "complete_instructions": len(decoded),
        "frames": len(frames), "calls": result["machine_direct_call_sites"],
        "cfg_edges": result["cfg_edges_checked"], "cfg_joins": result["cfg_join_nodes_checked"],
        "return_sites": result["return_sites_checked"],
        "runtime_and_general_stack_authority": "HOLD",
        "result": result_identity, "target_executions": 0,
    }, sort_keys=True), flush=True)

if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        failure = {"status": "HOLD_ANALYSIS_INCOMPLETE", "type": type(error).__name__,
                   "message": str(error), "target_execution_observed": False}
        try:
            save(ROOT / "analysis-01" / "analysis-failure.json", failure)
        except BaseException as preservation_error:
            print("failure-record-write: " + repr(preservation_error), file=sys.stderr)
        print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        raise
