#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect fixed original gate files as data before any future library load.

SOURCE ONLY: compatibility of this profile with the saved binary is unobserved.
This checker never loads or calls a library and never starts another process.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys

POLICY = json.loads(r'''{
  "schema": "heptakernel.ordinary32-saved-gate-data-policy.v1",
  "status": "SOURCE_ONLY_SAVED_BINARY_PROFILE_UNOBSERVED",
  "profile": "heptakernel.hia-view-prelink32.v1",
  "object": {
    "bytes": 151384,
    "sha256": "373a57f1ae1f8ace1d2489d2552415b0fe185fb9076dbfeb3cbfa5483ba2711b"
  },
  "shared": {
    "bytes": 160552,
    "sha256": "f37cc4762e77f1cd573f29a271c4a30e39b1305d306052e22e42223df52f0723"
  },
  "complete_text_sha256": "417a7ef09dd460f0672a5942a7833ecfc933ed53495711ae8d9ee2299d6881a9",
  "locked_source": {
    "path": "src/hia_view_prelink32.hepta",
    "sha256": "917036282f62fe65766ae357827629bd956b2e502b0df1487a2fd0d7f5a9595d"
  },
  "lock": {
    "path": "compatibility/hia-view-prelink32-lock.json",
    "git_blob": "fddb15d8354c034338ead2193573bc0a968aa8c4",
    "sha256": "519391c3cef0b2915faeedea00c3e443c61c4a231d6cc1ba955a44a59d759a3e"
  },
  "entry": "f0",
  "entry_signature": [
    "void*",
    "u64",
    "void*",
    "u64",
    "void*",
    "u64"
  ],
  "entry_result": "u32",
  "input_magic": "HIALVS01",
  "output_magic": "HIALVO01",
  "object_capacity": 32,
  "output_bytes": 320,
  "workspace_bytes": 65536,
  "required_runtime_relocations": 0,
  "allowed_dynamic_tags": {
    "4": "DT_HASH",
    "5": "DT_STRTAB",
    "6": "DT_SYMTAB",
    "10": "DT_STRSZ",
    "11": "DT_SYMENT",
    "16": "DT_SYMBOLIC",
    "24": "DT_BIND_NOW",
    "30": "DT_FLAGS",
    "1879047925": "DT_GNU_HASH",
    "1879048187": "DT_FLAGS_1"
  },
  "allowed_DT_FLAGS_bits": 10,
  "allowed_DT_FLAGS_1_bits": 1,
  "require_symbolic_binding": true,
  "forbidden_before_any_native_load": [
    "DT_NEEDED/dependency chains",
    "DT_INIT/DT_FINI and all init/fini/preinit array tags or sections",
    "DT_TEXTREL or DF_TEXTREL",
    "REL/RELA/RELR/PLT/Android packed runtime relocations",
    "IFUNC/TLS/undefined dynamic symbols",
    "PT_INTERP/PT_TLS",
    "writable executable or conflicting page mappings",
    "dynamic functions absent from original object text",
    "unrecognized dynamic tags"
  ],
  "elf_profile": {
    "elf_class": 64,
    "machine": 62,
    "object_type": 1,
    "shared_type": 3,
    "section_limit": 4096,
    "symbol_limit": 8192,
    "program_limit": 32,
    "page_bytes": 4096
  },
  "future_worker_requirements": [
    "observe successful data-checker exit and full stderr; reject failure markers",
    "copy/load only exactly checked bytes with fixed file custody",
    "bind loaded whole text and every dynamic function address before first f0 call",
    "independently own/bound one worker and retain first failure without retry",
    "preserve complete three input/output/workspace buffers and canaries",
    "do not call any historical gate fixture or rebuild gate/compiler"
  ],
  "source_only": true,
  "actual_gate_binary_parsed": false,
  "actual_gate_loaded": false,
  "gate_calls": 0,
  "full_linux_acceptance": "HOLD"
}''')
ELF = struct.Struct("<16sHHIQQQIHHHHHH")
SH = struct.Struct("<IIQQQQIIQQ")
PH = struct.Struct("<IIQQQQQQ")
SYM = struct.Struct("<IBBHQQ")
DYN = struct.Struct("<qQ")
PAGE = 4096
MAX_FILE = 1 << 20
MAX_REPORT = 1 << 20
GNU_HASH = 0x6ffffef5
FLAGS_1 = 0x6ffffffb


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def fixed_identity(raw, expected, label):
    need(type(raw) is bytes and len(raw) == expected["bytes"] and
         hashlib.sha256(raw).hexdigest() == expected["sha256"], label + " complete fixed original identity")
    return identity(raw)


def extent(raw, at, size):
    need(type(at) is int and type(size) is int and at >= 0 and size >= 0 and
         at <= len(raw) and size <= len(raw) - at, "bounded complete ELF extent")
    return raw[at:at + size]


def power2(value):
    return value > 0 and value & (value - 1) == 0


def parse_elf(raw, expected_type):
    need(type(raw) is bytes and 64 <= len(raw) <= MAX_FILE, "whole bounded ELF")
    values = ELF.unpack_from(raw)
    ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = values
    need(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3) and ident[8:] == bytes(8) and
         kind == expected_type and machine == 62 and version == 1 and flags == 0 and ehsize == 64,
         "fixed ELF64 little-endian x86-64 identity")
    need(shsize == 64 and 2 <= shnum <= 4096 and 0 < shstr < shnum and
         shoff >= 64 and shoff + shnum * 64 == len(raw), "complete ordinary section table through EOF")
    sections = []
    for index in range(shnum):
        row = SH.unpack_from(raw, shoff + 64 * index)
        name, typ, bits, address, offset, size, link, info, alignment, stride = row
        need(address < 1 << 47 and size <= MAX_FILE and
             (alignment in (0, 1) or power2(alignment)), "section bounds/alignment")
        need(not bits & 0x400, "no TLS section flag")
        if typ != 8:
            extent(raw, offset, size)
        else:
            need(size == 0, "gate profile has no nonempty NOBITS state")
        need(typ not in (14, 15, 16), "no constructor/destructor/preinit array section")
        need(not (typ in (4, 9, 19) and size), "no static or runtime relocation section payload")
        need(not (bits & 1 and bits & 4), "no writable executable section")
        sections.append({"index": index, "name_offset": name, "type": typ, "flags": bits,
                         "address": address, "offset": offset, "bytes": size, "link": link,
                         "info": info, "align": alignment, "stride": stride})
    need(SH.unpack_from(raw, shoff) == (0,) * 10, "complete null section")
    strings = sections[shstr]
    need(strings["type"] == 3 and strings["bytes"] > 0, "section string table")
    names_raw = extent(raw, strings["offset"], strings["bytes"])
    need(names_raw[:1] == b"\0" and names_raw[-1:] == b"\0", "whole terminated section string table")
    by_name = {}
    occupied = [(0, 64, "ELF header"), (shoff, len(raw), "section headers")]
    if expected_type == 1:
        need(entry == phoff == phnum == 0 and phsize in (0, 56), "relocatable object has no entry/program table")
    else:
        need(entry == 0 and phsize == 56 and 1 <= phnum <= 32 and phoff >= 64,
             "bounded shared-object program table and no executable entry")
        extent(raw, phoff, phnum * phsize)
        occupied.append((phoff, phoff + phnum * phsize, "program headers"))
    for section in sections:
        at = section["name_offset"]
        need(at < len(names_raw), "section name offset")
        end = names_raw.find(b"\0", at)
        need(end >= at, "terminated section name")
        name = names_raw[at:end].decode("ascii")
        need(name not in by_name, "unique section name")
        need(name not in (".init", ".fini", ".ctors", ".dtors", ".preinit_array", ".init_array", ".fini_array"),
             "no initializer or finalizer section name")
        section["name"] = name
        by_name[name] = section
        if section["bytes"] and section["type"] != 8:
            occupied.append((section["offset"], section["offset"] + section["bytes"], name))
        if section["flags"] & 4 and section["bytes"]:
            need(name == ".text" and section["type"] == 1 and section["flags"] == 6, "one AX code section")
    occupied.sort()
    need(all(left[1] <= right[0] for left, right in zip(occupied, occupied[1:])), "all section/header file extents disjoint")
    need(".text" in by_name and by_name[".text"]["bytes"] > 0 and
         by_name[".text"]["type"] == 1 and by_name[".text"]["flags"] == 6, "positive AX text")
    programs = []
    for index in range(phnum):
        typ, bits, offset, address, physical, size, memory, alignment = PH.unpack_from(raw, phoff + index * 56)
        need(bits & ~7 == 0 and 0 <= address < 1 << 47 and memory <= MAX_FILE and
             memory <= (1 << 47) - address and size <= memory, "bounded program flags and memory")
        extent(raw, offset, size)
        need(alignment in (0, 1) or power2(alignment), "program power-of-two alignment")
        if alignment > 1:
            need(address % alignment == offset % alignment, "program congruent alignment")
        need(typ in (0, 1, 2, 4, 6, 0x6474e550, 0x6474e551, 0x6474e552),
             "known inert/load/dynamic/stack/relro program type; no interpreter/TLS")
        need(not (bits & 1 and bits & 2), "no writable executable segment")
        programs.append({"index": index, "type": typ, "flags": bits, "offset": offset, "address": address,
                         "physical_address": physical, "file_bytes": size, "memory_bytes": memory, "align": alignment})
    return {"sections": by_name, "rows": sections, "programs": programs, "kind": kind}


def section_data(raw, section):
    need(section["type"] != 8, "file-backed data section")
    return extent(raw, section["offset"], section["bytes"])


def symbol_table(raw, parsed, name, typ):
    need(name in parsed["sections"], "required symbol table " + name)
    table = parsed["sections"][name]
    need(table["type"] == typ and table["stride"] == 24 and
         24 <= table["bytes"] <= 8192 * 24 and table["bytes"] % 24 == 0 and
         0 < table["link"] < len(parsed["rows"]), "complete bounded symbol table")
    count = table["bytes"] // 24
    need(1 <= table["info"] <= count, "symbol local/global boundary")
    strings = parsed["rows"][table["link"]]
    need(strings["type"] == 3, "symbol string table")
    names = section_data(raw, strings)
    need(names[:1] == b"\0" and names[-1:] == b"\0", "terminated symbol strings")
    rows, exports, seen = [], {}, set()
    for index in range(count):
        string_at, info, other, section_index, value, size = SYM.unpack_from(raw, table["offset"] + 24 * index)
        need(string_at < len(names), "bounded symbol name")
        end = names.find(b"\0", string_at)
        need(end >= string_at, "terminated symbol name")
        label = names[string_at:end].decode("ascii")
        binding, kind = info >> 4, info & 15
        need(binding in (0, 1, 2) and kind not in (6, 10) and other & ~3 == 0,
             "ordinary symbol binding; no TLS, IFUNC or reserved visibility")
        need((binding == 0) == (index < table["info"]), "complete symbol local/global ordering")
        if index == 0:
            need(SYM.unpack_from(raw, table["offset"]) == (0,) * 6, "complete null symbol")
        else:
            need(section_index != 0, "no undefined symbol or implicit dynamic dependency")
            need(section_index < len(parsed["rows"]) or section_index == 0xfff1, "ordinary defined symbol section")
        row = {"index": index, "name": label, "info": info, "visibility": other,
               "section_index": section_index, "value": value, "bytes": size}
        rows.append(row)
        if binding:
            need(kind == 2 and other == 0 and label and label not in seen, "only unique default-visible function exports")
            seen.add(label)
            text = parsed["sections"][".text"]
            base = 0 if parsed["kind"] == 1 else text["address"]
            need(section_index == text["index"] and base <= value < base + text["bytes"] and
                 size <= base + text["bytes"] - value, "export within whole bound text")
            exports[label] = {**row, "text_offset": value - base}
    need("f0" in exports and exports["f0"]["info"] == 18 and exports["f0"]["text_offset"] == 0,
         "global f0 anchors the original whole text at offset zero")
    return {"section": table, "strings": strings, "rows": rows, "exports": exports}


def mapped_file(parsed, address, size, *, writable=False, executable=False):
    need(0 <= address < 1 << 47 and 0 <= size <= MAX_FILE, "bounded mapped-file query")
    hits = []
    for row in parsed["programs"]:
        if row["type"] == 1 and row["address"] <= address and size <= row["file_bytes"] - (address - row["address"]):
            need(row["flags"] & 4 and (not writable or row["flags"] & 2) and
                 (not executable or row["flags"] & 1), "required mapping permissions")
            hits.append(row["offset"] + address - row["address"])
    need(len(hits) == 1, "one unambiguous complete file-backed LOAD mapping")
    return hits[0]


def verify_mappings(raw, parsed):
    loads = [row for row in parsed["programs"] if row["type"] == 1 and row["memory_bytes"]]
    need(loads and loads == sorted(loads, key=lambda row: row["address"]), "ascending nonempty LOAD segments")
    need(all(row["flags"] & 4 and row["address"] % PAGE == row["offset"] % PAGE for row in loads),
         "readable congruent page mappings")
    for left, right in zip(loads, loads[1:]):
        need(left["address"] + left["memory_bytes"] <= right["address"], "LOAD memory intervals do not overlap")
        left_end = (left["address"] + left["memory_bytes"] + PAGE - 1) & -PAGE
        right_start = right["address"] & -PAGE
        if left_end > right_start:
            need(left["flags"] == right["flags"] and
                 left["offset"] - left["address"] == right["offset"] - right["address"],
                 "no conflicting page mappings or aliases")
    text = parsed["sections"][".text"]
    executable = [row for row in loads if row["flags"] & 1]
    need(len(executable) == 1, "one executable mapping")
    code = executable[0]
    need((code["offset"], code["address"], code["file_bytes"], code["memory_bytes"], code["flags"]) ==
         (text["offset"], text["address"], text["bytes"], text["bytes"], 5), "whole RX mapping is exactly fixed text")
    stacks = [row for row in parsed["programs"] if row["type"] == 0x6474e551]
    need(len(stacks) == 1 and stacks[0]["flags"] == 6 and stacks[0]["file_bytes"] == stacks[0]["memory_bytes"] == 0,
         "explicit nonexecutable stack")
    for section in parsed["rows"]:
        if section["flags"] & 2 and section["bytes"]:
            need(mapped_file(parsed, section["address"], section["bytes"],
                             writable=bool(section["flags"] & 1), executable=bool(section["flags"] & 4)) == section["offset"],
                 "every allocated section has an exact complete file mapping")
    return {"loads": loads, "complete_RX_text": code, "nonexecutable_stack": stacks[0],
            "page_permissions_unambiguous": True}


def sysv_hash(name):
    value = 0
    for byte in name.encode("ascii"):
        value = (value << 4) + byte
        high = value & 0xf0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value & 0xffffffff


def gnu_hash(name):
    value = 5381
    for byte in name.encode("ascii"):
        value = (value * 33 + byte) & 0xffffffff
    return value


def check_hash_tables(raw, parsed, dynamic, symbols):
    rows = symbols["rows"]
    exports = symbols["exports"]
    observed = {}
    need(4 in dynamic or GNU_HASH in dynamic, "one known dynamic symbol hash table")
    if 4 in dynamic:
        section = parsed["sections"].get(".hash")
        need(section is not None and section["type"] == 5 and section["address"] == dynamic[4],
             "DT_HASH names whole SysV hash section")
        need(section["flags"] == 2 and mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
             "whole SysV hash is read from the exact loader mapping")
        data = section_data(raw, section)
        need(len(data) >= 8, "SysV hash header")
        buckets, chains = struct.unpack_from("<2I", data)
        need(1 <= buckets <= 8192 and chains == len(rows) and len(data) == 8 + 4 * (buckets + chains),
             "whole SysV table extents and dynsym count")
        table = struct.unpack_from("<" + "I" * (buckets + chains), data, 8)
        need(all(index < chains for index in table), "bounded SysV bucket and chain indices")
        covered = set()
        for bucket_index in range(buckets):
            cursor = table[bucket_index]
            while cursor:
                need(cursor not in covered and sysv_hash(rows[cursor]["name"]) % buckets == bucket_index,
                     "all SysV chains terminate uniquely in their correct bucket")
                covered.add(cursor)
                cursor = table[buckets + cursor]
        need(covered == {row["index"] for row in exports.values()}, "all dynamic exports occur exactly once in SysV hash chains")
        for label, target in exports.items():
            cursor, visited = table[sysv_hash(label) % buckets], set()
            found = None
            while cursor:
                need(cursor not in visited, "acyclic SysV hash lookup")
                visited.add(cursor)
                if rows[cursor]["name"] == label:
                    found = cursor
                    break
                cursor = table[buckets + cursor]
            need(found == target["index"], "exact SysV dynamic export lookup")
        observed["sysv"] = {"identity": identity(data), "buckets": buckets, "chains": chains, "all_exports_reachable": True}
    if GNU_HASH in dynamic:
        section = parsed["sections"].get(".gnu.hash")
        need(section is not None and section["type"] == 0x6ffffff6 and section["address"] == dynamic[GNU_HASH],
             "DT_GNU_HASH names whole GNU hash section")
        need(section["flags"] == 2 and mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
             "whole GNU hash is read from the exact loader mapping")
        data = section_data(raw, section)
        need(len(data) >= 16, "GNU hash header")
        buckets, first_symbol, bloom_count, shift = struct.unpack_from("<4I", data)
        need(1 <= buckets <= 8192 and 1 <= first_symbol <= len(rows) and
             power2(bloom_count) and bloom_count <= 8192 and shift < 32, "bounded GNU hash header")
        chain_count = len(rows) - first_symbol
        need(len(data) == 16 + 8 * bloom_count + 4 * buckets + 4 * chain_count, "complete GNU hash extent")
        bloom = struct.unpack_from("<" + "Q" * bloom_count, data, 16)
        bucket_at = 16 + 8 * bloom_count
        bucket_values = struct.unpack_from("<" + "I" * buckets, data, bucket_at)
        chain_at = bucket_at + 4 * buckets
        chain_values = struct.unpack_from("<" + "I" * chain_count, data, chain_at)
        need(all(value == 0 or first_symbol <= value < len(rows) for value in bucket_values), "bounded GNU buckets")
        covered = set()
        for bucket_index, start in enumerate(bucket_values):
            cursor = start
            while cursor:
                need(first_symbol <= cursor < len(rows) and cursor not in covered, "all GNU chains terminate without aliases")
                covered.add(cursor)
                value = gnu_hash(rows[cursor]["name"])
                hashed = chain_values[cursor - first_symbol]
                need(value % buckets == bucket_index and (hashed | 1) == (value | 1), "every complete GNU chain hash matches its symbol and bucket")
                if hashed & 1:
                    break
                cursor += 1
        need(covered == {row["index"] for row in exports.values()}, "all dynamic exports occur exactly once in GNU hash chains")
        for label, target in exports.items():
            value = gnu_hash(label)
            word = bloom[(value // 64) & (bloom_count - 1)]
            need(word & (1 << (value % 64)) and word & (1 << ((value >> shift) % 64)), "GNU bloom admits exact export")
            cursor = bucket_values[value % buckets]
            found = None
            while cursor:
                need(first_symbol <= cursor < len(rows), "bounded terminating GNU chain")
                hashed = chain_values[cursor - first_symbol]
                if (hashed | 1) == (value | 1) and rows[cursor]["name"] == label:
                    found = cursor
                    break
                if hashed & 1:
                    break
                cursor += 1
            need(found == target["index"], "exact GNU dynamic export lookup")
        observed["gnu"] = {"identity": identity(data), "buckets": buckets, "first_symbol": first_symbol,
                           "bloom_words": bloom_count, "shift": shift, "all_exports_reachable": True}
    return observed


def dynamic_profile(raw, parsed, symbols):
    sections = [row for row in parsed["rows"] if row["type"] == 6]
    programs = [row for row in parsed["programs"] if row["type"] == 2]
    need(len(sections) == len(programs) == 1, "one SHT_DYNAMIC/PT_DYNAMIC pair")
    section, program = sections[0], programs[0]
    need(section["name"] == ".dynamic" and section["stride"] == 16 and
         16 <= section["bytes"] <= 4096 and section["bytes"] % 16 == 0 and
         section["link"] == symbols["strings"]["index"], "whole bounded dynamic section linked to dynstr")
    need((program["offset"], program["address"], program["file_bytes"], program["memory_bytes"]) ==
         (section["offset"], section["address"], section["bytes"], section["bytes"]) and
         not program["flags"] & 1 and
         mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
         "whole dynamic section equals file-backed dynamic segment")
    allowed = {int(tag) for tag in POLICY["allowed_dynamic_tags"]}
    data = section_data(raw, section)
    tags, entries, ended = {}, [], False
    for at in range(0, len(data), 16):
        tag, value = DYN.unpack_from(data, at)
        if ended:
            need(tag == value == 0, "complete dynamic padding after DT_NULL")
            continue
        if tag == 0:
            need(value == 0, "canonical zero DT_NULL")
            ended = True
            continue
        need(tag in allowed and tag not in tags, "only known unique nonexecuting dynamic tags")
        tags[tag] = value
        entries.append({"tag": tag, "name": POLICY["allowed_dynamic_tags"][str(tag)], "value": value})
    need(ended and {5, 6, 10, 11} <= set(tags), "terminated complete dynamic symbol descriptors")
    need(tags[5] == symbols["strings"]["address"] and tags[10] == symbols["strings"]["bytes"] and
         tags[6] == symbols["section"]["address"] and tags[11] == 24, "exact whole dynamic strings/symbol table binding")
    need(mapped_file(parsed, tags[5], tags[10]) == symbols["strings"]["offset"] and
         mapped_file(parsed, tags[6], symbols["section"]["bytes"]) == symbols["section"]["offset"],
         "dynamic string/symbol extents wholly mapped")
    need(tags.get(30, 0) & ~POLICY["allowed_DT_FLAGS_bits"] == 0 and
         tags.get(FLAGS_1, 0) & ~POLICY["allowed_DT_FLAGS_1_bits"] == 0, "no textrel/TLS/origin/extra dynamic flags")
    need(16 not in tags or tags[16] == 0, "canonical DT_SYMBOLIC marker")
    need(24 not in tags or tags[24] == 0, "canonical DT_BIND_NOW marker")
    need(16 in tags or tags.get(30, 0) & 2, "original symbolic local binding")
    hashes = check_hash_tables(raw, parsed, tags, symbols)
    for section_name, tag in ((".hash", 4), (".gnu.hash", GNU_HASH)):
        if section_name in parsed["sections"] and parsed["sections"][section_name]["bytes"]:
            need(tag in tags, "all dynamic hash sections accounted for")
    return {"entries": entries, "whole_dynamic": identity(data), "hash_tables": hashes,
            "needed_libraries": [], "constructors": [], "finalizers": [], "runtime_relocations": [],
            "symbolic_binding": True, "all_dynamic_semantics_accounted_for": True}


def inspect_original_gate(object_raw, shared_raw):
    obj_id = fixed_identity(object_raw, POLICY["object"], "original gate object")
    shared_id = fixed_identity(shared_raw, POLICY["shared"], "original already linked gate")
    obj = parse_elf(object_raw, 1)
    shared = parse_elf(shared_raw, 3)
    object_text = section_data(object_raw, obj["sections"][".text"])
    shared_text = section_data(shared_raw, shared["sections"][".text"])
    need(object_text == shared_text and hashlib.sha256(object_text).hexdigest() == POLICY["complete_text_sha256"],
         "whole original object text equals whole fixed shared text")
    object_symbols = symbol_table(object_raw, obj, ".symtab", 2)
    shared_symbols = symbol_table(shared_raw, shared, ".symtab", 2)
    dynamic_symbols = symbol_table(shared_raw, shared, ".dynsym", 11)
    need(set(object_symbols["exports"]) == set(shared_symbols["exports"]) == set(dynamic_symbols["exports"]),
         "every dynamic function comes from exactly the original gate object")
    exports = []
    for name, original in object_symbols["exports"].items():
        for linked in (shared_symbols["exports"][name], dynamic_symbols["exports"][name]):
            need((original["text_offset"], original["bytes"], original["info"], original["visibility"]) ==
                 (linked["text_offset"], linked["bytes"], linked["info"], linked["visibility"]),
                 "exact original/linked/dynamic export relation")
        exports.append({"name": name, "text_offset": original["text_offset"], "bytes": original["bytes"],
                        "linked_address": dynamic_symbols["exports"][name]["value"]})
    mappings = verify_mappings(shared_raw, shared)
    dynamic = dynamic_profile(shared_raw, shared, dynamic_symbols)
    return {"schema": "heptakernel.ordinary32-saved-gate-data-check.v1", "status": "GATE_DATA_PROFILE_PASS",
            "object": obj_id, "shared": shared_id, "whole_text": identity(shared_text),
            "whole_text_file_offset": shared["sections"][".text"]["offset"],
            "whole_text_virtual_address": shared["sections"][".text"]["address"],
            "exports": exports, "mappings": mappings, "dynamic": dynamic,
            "object_sections": obj["rows"], "shared_sections": shared["rows"],
            "complete_objects_read_and_hashed": True, "ELF_load_semantics_checked": True, "gate_loaded": False, "gate_calls": 0,
            "compiler_calls": 0, "linker_calls": 0, "native_fixture_calls": 0, "guest_calls": 0,
            "new32_graph_admitted": False, "runtime_qualified": False, "full_linux_acceptance": "HOLD",
            "future_worker_requirements": POLICY["future_worker_requirements"]}


def read_regular(path, limit, mode=None):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path and not path.is_symlink(), "canonical whole input path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit, "bounded single-link regular input")
    if mode is not None:
        need(stat.S_IMODE(before.st_mode) == mode, "explicit nonexecuting data-copy mode")
    fields = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        need(fields(os.fstat(fd)) == fields(before), "stable opened input")
        chunks, remaining = [], before.st_size
        while remaining:
            part = os.read(fd, min(65536, remaining))
            need(part, "complete input read")
            chunks.append(part)
            remaining -= len(part)
        need(os.read(fd, 1) == b"" and fields(os.fstat(fd)) == fields(before) == fields(path.lstat()), "whole stable EOF readback")
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def write_data(root, name, raw):
    need(name in ("gate.o", "gate.so", "policy.json", "report.json", "gate-inspection-failure.json"), "fixed output basename")
    need(len(raw) <= MAX_REPORT, "bounded complete data output")
    fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            need(count > 0, "whole output progress")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    actual, row = read_regular(root / name, MAX_REPORT, 0o600)
    need(actual == raw, "whole output readback")
    return row


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", type=Path, required=True)
    parser.add_argument("--shared", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "use Python -I -S -B without optimization")
    need(sys.platform.startswith("linux"), "Linux no-follow file transport")
    output = args.output.absolute()
    need(not output.exists() and not output.is_symlink() and output.parent.resolve(strict=True) == output.parent,
         "fresh canonical output directory")
    for path in (args.object.absolute(), args.shared.absolute(), Path(__file__).resolve(strict=True)):
        need(path != output and output not in path.parents, "output disjoint from original inputs")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    report = {"schema": "heptakernel.ordinary32-saved-gate-data-check.v1", "status": "FAIL",
              "gate_loaded": False, "gate_calls": 0, "compiler_calls": 0, "linker_calls": 0,
              "native_fixture_calls": 0, "guest_calls": 0, "full_linux_acceptance": "HOLD"}
    succeeded = False
    try:
        object_raw, object_row = read_regular(args.object, MAX_FILE, 0o600)
        shared_raw, shared_row = read_regular(args.shared, MAX_FILE, 0o600)
        source_raw, source_row = read_regular(Path(__file__).resolve(strict=True), 128 << 10)
        report["original_inputs"] = {"object": object_row, "shared": shared_row, "source": source_row}
        checked = inspect_original_gate(object_raw, shared_raw)
        copies = {name: write_data(output, name, raw) for name, raw in
                  (("gate.o", object_raw), ("gate.so", shared_raw), ("policy.json", encoded(POLICY)))}
        for original, expected_raw, expected_row in (
                (args.object, object_raw, object_row), (args.shared, shared_raw, shared_row),
                (Path(__file__).resolve(strict=True), source_raw, source_row)):
            current_raw, current_row = read_regular(original, MAX_FILE)
            need(current_raw == expected_raw and current_row == expected_row, "whole original identity/mode unchanged")
        for row in copies.values():
            need(read_regular(Path(row["path"]), MAX_REPORT, 0o600)[1] == row, "whole data copy unchanged")
        report.update(checked)
        report.update(source=source_row, original_inputs={"object": object_row, "shared": shared_row},
                      data_copies=copies, all_inputs_and_copies_reread=True,
                      requires_successful_process_exit=True, failure_marker="gate-inspection-failure.json")
        succeeded = True
    except BaseException as error:
        report["status"] = "FAIL"
        report["first_failure"] = {"type": type(error).__name__, "message": str(error)[:2000]}
    try:
        write_data(output, "report.json", encoded(report))
    except BaseException as error:
        succeeded = False
        marker = {"schema": "heptakernel.gate-data-check-finalization-failure.v1", "status": "FAIL_REPORT_FINALIZATION",
                  "reported_status_before_write": report["status"], "first_failure": report.get("first_failure"),
                  "report_error": {"type": type(error).__name__, "message": str(error)[:2000]},
                  "reject_report_json": True, "gate_calls": 0, "automatic_retry": False}
        try:
            write_data(output, "gate-inspection-failure.json", encoded(marker))
        except BaseException as marker_error:
            marker["marker_error"] = {"type": type(marker_error).__name__, "message": str(marker_error)[:2000]}
        print(json.dumps(marker, sort_keys=True, ensure_ascii=False), file=sys.stderr)
    print(json.dumps({"status": report["status"] if succeeded else "FAIL", "gate_calls": 0,
                      "report": str(output / "report.json")}, sort_keys=True))
    return 0 if succeeded else 1


if __name__ == "__main__":
    raise SystemExit(main())
