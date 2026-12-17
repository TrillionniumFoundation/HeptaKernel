#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved scalar data review. Reads bytes and integer data only.
No imported project module, subprocess, HIA parser, compiler, solver or native call.
"""
import gzip
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
import time

ROOT = Path("/workspace/scratch/8180d1087e74/scalar-local-work")
OUT = Path("/workspace/scratch/8180d1087e74/runtime-scalar-saved-review")
MASK = (1 << 64) - 1
EXPECTED_ARCHIVE = {"bytes": 11187618, "sha256": "02600b05f71b3d4212cbafaa97479ac12b68f8d2e1b48d648f8f2ac6afcf21f6", "git_blob": "da1336a5550d163867d34fa150df42f7d6bf1750"}
EXPECTED_MANIFEST = {"bytes": 142484, "sha256": "a43b8798fb9a4c266b4b5d7177d55eb4c099e1ce65252f196184ba1e62e98835", "git_blob": "d66a4e3c60ba49ff7121de0d126a187044bd4e5e"}
EXPECTED_ROOT_REVIEW = {"bytes": 14029, "sha256": "8517810da7ac679a8d18de222c18cc8f7d54b482a48ba260c9df3fbbf6590c78", "git_blob": "aab3e6dd1ab71e66973ed28f697685166b739605"}
EXPECTED_TAR = {"bytes": 35112960, "sha256": "2dbb04c2fe5d4a418af1fc400dc1cde1ee6776f9c4a5c6677205fb3226b8c571", "git_blob": "c392c8be87c2f0a19e0825ae0c7318bf9ef35c17"}
HARNESS_SHA = "382e6221ca5df3968c267790a44f45af9282d7fa"
READER_SHA = "195d693bdcf40e0d258edfec6e0dff46c5c6c759"
ORIGINAL_COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
C_FLAGS = ["-std=c11", "-m64", "-O2", "-fno-builtin", "-fno-lto", "-mno-popcnt", "-Wall", "-Wextra", "-Werror", "-fno-pie", "-no-pie", "-save-temps=obj", "-v", "-Wl,-z,noexecstack"]
MODULES = {
    "sqrt": {"export": "int_sqrt", "params": [1], "kind": 1, "regular": 1772, "refs": 1, "object_files": 46, "native_files": 43, "source": "83a2b8935219c06c846d42b9895727f15c524522", "object": "8ec8aff57f384a1ec1a1a0d59538f5195eb228e7", "units": ["harness", "linux_sqrt"]},
    "gcd": {"export": "gcd", "params": [1, 1], "kind": 2, "regular": 2496, "refs": 2, "object_files": 46, "native_files": 47, "source": "9836c7fd0bf6ccd48cb4071b5365da450f847d87", "object": "fd5e1fa79f2769ce3069cf617f6d458eb4d7086b", "units": ["harness", "linux_gcd_fallback", "linux_gcd_ffs"]},
    "pow": {"export": "int_pow", "params": [1, 3], "kind": 3, "regular": 2528, "refs": 1, "object_files": 48, "native_files": 39, "source": "a8eeb1594398c38d56df8b5bdb9f70d628c7002a", "object": "f50180ce71b94ce2b8112c96b2ef1b2606eea60f", "units": ["harness", "linux_pow"]}
}
EDGES = [0,1,2,3,4,5,7,8,9,15,16,17,31,32,33,0xffffffff,0x100000000,0x7fffffffffffffff,0x8000000000000000,0x8000000000000001,0xfffffffffffffffe,0xffffffffffffffff,0xaaaaaaaaaaaaaaaa,0x5555555555555555]

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def three(row):
    return {k: row[k] for k in ("bytes", "sha256", "git_blob")}

def checked_identity(raw, expected, label):
    actual = identity(raw)
    need(actual == three(expected), "complete original identity: " + label)
    return actual

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def json_data(raw):
    def reject(x):
        raise ValueError("nonfinite JSON token " + x)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)

def disk_read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= 64*1024*1024, "ordinary bounded saved file " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    signature = lambda v: (v.st_dev, v.st_ino, v.st_size, v.st_mode, v.st_mtime_ns, v.st_ctime_ns)
    need(signature(before) == signature(after) and len(raw) == before.st_size, "unchanged complete read " + str(path))
    return raw, stat.S_IMODE(before.st_mode)

def safe_name(name):
    p = PurePosixPath(name)
    need(name and str(p) == name and not p.is_absolute() and "\\" not in name
         and all(x not in ("", ".", "..") for x in p.parts), "safe original name")
    return name

def octal(field):
    cleaned = field.strip(b"\0 ")
    need(cleaned == b"" or re.fullmatch(b"[0-7]+", cleaned), "USTAR octal field")
    return int(cleaned or b"0", 8)

def read_ustar(raw):
    need(len(raw) % 512 == 0, "complete USTAR blocks")
    result, rows, offset = {}, [], 0
    while offset + 512 <= len(raw):
        header = raw[offset:offset+512]
        if header == b"\0"*512:
            need(len(raw)-offset >= 1024 and not any(raw[offset:]), "full zero USTAR ending")
            return result, rows
        need(header[257:263] == b"ustar\0" and header[263:265] == b"00", "original USTAR format")
        need(header[156:157] in (b"0", b"\0"), "ordinary USTAR member only")
        need(octal(header[148:156]) == sum(header[:148]) + 8*32 + sum(header[156:]), "USTAR header checksum")
        name = header[:100].split(b"\0", 1)[0].decode("utf-8")
        prefix = header[345:500].split(b"\0", 1)[0].decode("utf-8")
        name = safe_name(prefix + "/" + name if prefix else name)
        need(name not in result, "unique USTAR path")
        size, mode = octal(header[124:136]), octal(header[100:108])
        need(size <= 64*1024*1024 and mode <= 0o777, "bounded member and original permission bits")
        start = offset + 512
        end = start + size
        padded = (end + 511) // 512 * 512
        need(padded <= len(raw) and not any(raw[end:padded]), "complete member with zero padding")
        data = raw[start:end]
        result[name] = data
        rows.append({"path": name, **identity(data), "mode": mode})
        offset = padded
    raise ValueError("missing USTAR ending")

def relative_original(path):
    prefix = str(ROOT) + "/"
    need(path.startswith(prefix), "saved original absolute path is within task root")
    return safe_name(path[len(prefix):])

def verify_map(mapping, data, base="", absolute=False, require_mode=False):
    for name, spec in mapping.items():
        rel = relative_original(name) if absolute else safe_name(base + name)
        need(rel in data, "required saved role " + rel)
        checked_identity(data[rel], spec, rel)
        if require_mode or "mode" in spec:
            need(ROWS[rel]["mode"] == spec["mode"], "saved role original mode " + rel)
    return len(mapping)

def elf_sections(raw, wanted_type):
    need(len(raw) >= 64 and raw[:16] == b"\x7fELF\x02\x01\x01" + b"\0"*9, "ELF64 little-endian original")
    hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", raw, 0)
    need(hdr[1] == wanted_type and hdr[2] == 62 and hdr[3] == 1 and hdr[8] == 64
         and hdr[11] == 64 and 0 < hdr[12] < 128 and hdr[13] < hdr[12], "bounded original x86-64 ELF header")
    off, count = hdr[6], hdr[12]
    need(off <= len(raw) and count*64 <= len(raw)-off, "complete ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, off+i*64) for i in range(count)]
    string_row = sections[hdr[13]]
    need(string_row[1] == 3 and string_row[4]+string_row[5] <= len(raw), "section-name table")
    names = raw[string_row[4]:string_row[4]+string_row[5]]
    by_name = {}
    for index, section in enumerate(sections):
        at = section[0]
        need(at < len(names) and b"\0" in names[at:], "complete section name")
        name = names[at:names.index(0, at)].decode("ascii")
        need(name not in by_name, "unique original section name")
        if section[1] != 8:
            need(section[4] <= len(raw) and section[5] <= len(raw)-section[4], "bounded original section")
        by_name[name] = (index, section)
    return hdr, sections, by_name

def canonical_object(raw, module, metadata_hex):
    spec = MODULES[module]
    hdr, sections, names = elf_sections(raw, 1)
    need([hdr[i] for i in (4,5,7,9,10,12,13)] == [0,0,0,0,0,8,4], "original ET_REL header profile")
    need(hdr[6] + 512 == len(raw), "entire original ELF end")
    labels = ["", ".text", ".symtab", ".strtab", ".shstrtab", ".note.GNU-stack", ".rela.text", ".hia.abi"]
    need(list(names) == labels, "exact eight original sections")
    text_len = sections[1][5]
    sym = (64 + text_len + 7)//8*8
    strings = b"\0" + spec["export"].encode("ascii") + b"\0"
    section_strings = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    strs = sym+72
    shstr = strs+len(strings)
    meta_at = (shstr+len(section_strings)+7)//8*8
    expected_sections = [
        (0,0,0,0,0,0,0,0,0,0),
        (1,1,6,0,64,text_len,0,0,16,0),
        (7,2,0,0,sym,72,3,2,8,24),
        (15,3,0,0,strs,len(strings),0,0,1,0),
        (23,3,0,0,shstr,len(section_strings),0,0,1,0),
        (33,1,0,0,shstr+len(section_strings),0,0,0,1,0),
        (49,4,0,0,meta_at,0,2,1,8,24),
        (60,1,0,0,meta_at,352,0,0,8,0)
    ]
    need(sections == expected_sections and hdr[6] == meta_at+352, "complete canonical section rows")
    symbol = struct.unpack_from("<IBBHQQ", raw, sym+48)
    need(symbol[:4] == (1,18,0,1) and symbol[5] > 0 and symbol[4]+symbol[5] == text_len, "exact global scalar wrapper symbol")
    wrapper_at, wrapper_size = symbol[4:]
    expected = bytearray(len(raw))
    struct.pack_into("<16sHHIQQQIHHHHHH", expected, 0, b"\x7fELF\x02\x01\x01"+b"\0"*9,
                     1,62,1,0,0,meta_at+352,0,64,0,0,64,8,4)
    text = raw[64:64+text_len]
    expected[64:64+text_len] = text
    struct.pack_into("<IBBHQQ", expected, sym+24, 0,3,0,1,0,0)
    struct.pack_into("<IBBHQQ", expected, sym+48, 1,18,0,1,wrapper_at,wrapper_size)
    expected[strs:strs+len(strings)] = strings
    expected[shstr:shstr+len(section_strings)] = section_strings
    expected[meta_at:meta_at+8] = b"HIALVW01"
    struct.pack_into("<3Q", expected, meta_at+8, 1,1,320)
    record = meta_at+32
    struct.pack_into("<5Q", expected, record, 2,len(spec["export"]),len(spec["params"]),1,8)
    for i, t in enumerate(spec["params"]):
        struct.pack_into("<Q", expected, record+40+i*8, t)
    expected[record+168:record+168+len(spec["export"])] = spec["export"].encode("ascii")
    struct.pack_into("<3Q", expected, record+296, 2,0,1)
    for i, row in enumerate(expected_sections):
        struct.pack_into("<IIQQQQIIQQ", expected, hdr[6]+i*64, *row)
    need(bytes(expected) == raw, "all non-text original ELF bytes independently reconstructed")
    metadata = raw[meta_at:meta_at+352]
    need(metadata == bytes.fromhex(metadata_hex.decode("ascii")), "complete frozen expected metadata")
    return {"object":identity(raw), "text":identity(text), "metadata":identity(metadata),
            "whole_original_ELF_reconstruction_equal":True, "all_non_text_bytes_reconstructed":len(raw)-len(text),
            "sections":labels, "external_relocations":0, "imports":[], "export":spec["export"],
            "parameters":spec["params"], "result":1, "effects":8, "contract":1,
            "wrapper":{"name":spec["export"], "offset":wrapper_at, "bytes":wrapper_size},
            "opaque_text_executed_by_reviewer":False}, text, wrapper_at

def linked_text_binding(executable, original_text, wrapper_offset, module):
    hdr, sections, names = elf_sections(executable, 2)
    need(".text" in names and ".symtab" in names, "native executable full static symbol table")
    _, sym = names[".symtab"]
    need(sym[1] == 2 and sym[9] == 24 and sym[5] % 24 == 0 and sym[6] < len(sections), "native ELF symbols")
    strings_row = sections[sym[6]]
    strings = executable[strings_row[4]:strings_row[4]+strings_row[5]]
    hits = []
    for at in range(sym[4],sym[4]+sym[5],24):
        row = struct.unpack_from("<IBBHQQ", executable, at)
        need(row[0] < len(strings), "native symbol string range")
        end = strings.find(b"\0",row[0]); need(end >= 0, "terminated native symbol string")
        name = strings[row[0]:end].decode("ascii")
        if name == MODULES[module]["export"]:
            hits.append(row)
    need(len(hits) == 1 and hits[0][1] == 18 and hits[0][2] == 0, "unique original HIA function in linked native image")
    row = hits[0]
    text_index, text_section = names[".text"]
    need(row[3] == text_index, "native HIA wrapper lies in original executable text")
    base = row[4] - wrapper_offset
    offset = base - text_section[3]
    need(0 <= offset and offset+len(original_text) <= text_section[5], "full original object text within linked native section")
    raw_at = text_section[4] + offset
    need(executable[raw_at:raw_at+len(original_text)] == original_text,
         "every original HIA .text byte is unchanged inside the actual native executable")
    return {"executable":identity(executable), "export_address":row[4],
            "original_object_text_virtual_address":base, "original_text_file_offset":raw_at,
            "full_original_text":identity(original_text), "whole_embedded_text_equal":True,
            "native_execution_by_reviewer":False}

def fixture(module):
    state = 0x58c8180c0ffee123
    def word():
        nonlocal state
        state = (state*6364136223846793005+1442695040888963407) & MASK
        return state
    out = []
    def add(a,b=0,fault=None,mutant=None):
        out.append((a,b,fault,mutant))
    if module == "sqrt":
        for x in range(1024): add(x)
        for bit in range(64):
            p = 1 << bit
            for x in (p-1,p,p+1): add(x)
        for r in (0,1,2,3,15,16,17,65535,65536,65537,2147483648,4294967295):
            s = r*r
            for x in (max(s-1,0),s,s+1): add(x)
        for x in EDGES[16:]: add(x)
        for _ in range(512): add(word())
        add(4,0,"identity_instead_of_sqrt",4)
        add(2,0,"ceil_instead_of_floor",2)
        add(0x100000000,0,"truncate_input_to_u32",0)
    elif module == "gcd":
        for a in range(32):
            for b in range(32): add(a,b)
        for a in EDGES:
            for b in EDGES: add(a,b)
        for bit in range(64):
            p = 1 << bit
            for a,b in ((0,p),(p,0),(p,p),(p,p-1),(p-1,p),(p,MASK)): add(a,b)
        for _ in range(512):
            a=word(); b=word(); add(a,b)
        add(0,5,"and_instead_of_or_for_zero",0)
        add(6,4,"lcm_instead_of_gcd",12)
        add(0x100000000,0,"truncate_to_u32",0)
    else:
        exponents=(0,1,2,3,4,5,7,8,15,16,17,31,32,33,63,64,0x7fffffff,0x80000000,0xfffffffe,0xffffffff)
        for a in EDGES:
            for b in exponents: add(a,b)
        for bit in range(64):
            p=1 << bit
            for b in (0,1,2,3,31,32,0x80000000,0xffffffff):
                for a in (p-1,p,p+1): add(a,b)
        for _ in range(512):
            a=word(); b=word() & 0xffffffff; add(a,b)
        add(0,0,"zero_instead_of_empty_product",0)
        add(0x100000000,1,"truncate_base_to_u32",0)
        add(3,2,"double_instead_of_square",6)
    need(len(out) == MODULES[module]["regular"]+3, "complete independent finite fixture count")
    return out

def numerical_rows(raw, module):
    spec=MODULES[module]
    need(len(raw)<=1024*1024 and raw.endswith(b"\n") and b"\r" not in raw, "original full bounded LF output")
    lines=raw.splitlines()
    cases=fixture(module)
    need(len(lines)==len(cases)+1 and all(lines), "complete original numeric rows and final receipt")
    checksum=0xcbf29ce484222325
    field_set={"kind","index","a","b","hia","oracle","linux","fault","mutant"}
    negative=[]
    for ordinal, (a,b,fault,mutant) in enumerate(cases,1):
        need(0<=a<=MASK and 0<=b<=MASK, "complete full-width numeric inputs")
        if module == "sqrt":
            need(b==0, "scalar sqrt argument")
            expected=math.isqrt(a)
            need(expected*expected<=a<(expected+1)*(expected+1), "defining exact floor-root inequalities")
        elif module == "gcd":
            expected=math.gcd(a,b)
            need((a==b==expected==0) or (expected>0 and a%expected==b%expected==0), "exact gcd divisibility")
        else:
            need(b<=0xffffffff, "u32 exponent")
            expected=pow(a,b,1 << 64)
        row=json_data(lines[ordinal-1])
        need(isinstance(row,dict) and set(row)==field_set and type(row["index"]) is int
             and row["index"]==ordinal, "exact original row keys and order")
        expected_row={"kind":"negative" if fault else "case","index":ordinal,
                      "a":format(a,"016x"),"b":format(b,"016x"),"hia":format(expected,"016x"),
                      "oracle":format(expected,"016x"),"linux":[format(expected,"016x")]*spec["refs"],
                      "fault":fault,"mutant":None if mutant is None else format(mutant,"016x")}
        need(row==expected_row, "complete independent original numerical row " + module + ":" + str(ordinal))
        if fault:
            need(expected!=mutant, "original negative control is actually distinguished")
            negative.append(expected_row)
        for value in (a,b,expected):
            checksum=((checksum^value)*1099511628211) & MASK
    receipt={"schema":"heptakernel.linux-scalar-math-native-abi.v1","status":"NATIVE_ABI_PASS",
             "module":module,"data_model":"LP64","regular_cases":spec["regular"],
             "negative_controls_detected":3,"hia_calls":len(cases),"reference_calls":len(cases)*spec["refs"],
             "checksum_hex":format(checksum,"016x"),"ILP32_native_ABI_qualified":False,"kernel_runtime_qualified":False}
    last=json_data(lines[-1])
    need(last==receipt and all(type(last[k]) is int for k in
        ("regular_cases","negative_controls_detected","hia_calls","reference_calls")), "entire original receipt")
    return {"complete_stdout":identity(raw),"original_receipt":receipt,
            "ordinary_rows":spec["regular"],"negative_rows":negative,
            "all_input_order_and_numeric_rows_independently_checked":True,
            "all_Linux_reference_results_checked":len(cases)*spec["refs"],
            "original_reader_executions":0,"native_executions":0}

def main():
    started=time.perf_counter()
    manifest_raw,_=disk_read(ROOT/"publication/archive-manifest.json")
    checked_identity(manifest_raw,EXPECTED_MANIFEST,"whole original archive manifest")
    manifest=json_data(manifest_raw)
    root_raw,_=disk_read(ROOT/"root-results-review.json")
    checked_identity(root_raw,EXPECTED_ROOT_REVIEW,"whole original root review")
    root_review=json_data(root_raw)
    archive_raw,_=disk_read(ROOT/"publication/complete-originals.tar.gz")
    checked_identity(archive_raw,EXPECTED_ARCHIVE,"whole original gzip")
    tar=gzip.decompress(archive_raw)
    checked_identity(tar,EXPECTED_TAR,"entire gzip CRC/ISIZE and USTAR payload")
    data, rows=read_ustar(tar)
    global ROWS
    ROWS={r["path"]:r for r in rows}
    need(len(rows)==511 and len(data)==511 and sum(x["bytes"] for x in rows)==34717073, "complete511 original payload")
    expected={r["path"]:r for r in manifest["files"]}
    need(len(expected)==511 and set(expected)==set(data), "complete original manifest namespace")
    for row in rows:
        need(row==expected[row["path"]], "complete archive member identity and mode")
        raw,mode=disk_read(ROOT/row["path"])
        need(raw==data[row["path"]] and mode==row["mode"], "every archived byte equals the preserved original file")
    need(data["root-results-review.json"]==root_raw, "original root receipt is itself archived")
    materialization=json_data(data["source-materialization.json"])
    need(materialization["status"]=="EXACT147_SOURCE_FILES_MATERIALIZED"
         and len(materialization["sources"])==147, "original source materialization")
    for entry in materialization["sources"]:
        name="repo/"+safe_name(entry["path"])
        checked_identity(data[name],entry,name)
        need(ROWS[name]["mode"]==entry["mode"], "original source mode")
    need(sum(x["bytes"] for x in materialization["sources"])==10809928, "all147 original source payload")
    catalog=json_data(data["sqrt-native-02/source/configuration-catalog.json"])
    source_roles=catalog["fixed_files"]+catalog["current_HEAD_sources"]
    need(len(source_roles)==147 and len({r["path"] for r in source_roles})==147,"complete frozen145+2 source catalog")
    for row in source_roles:
        checked_identity(data["repo/"+row["path"]],row,"catalog "+row["path"])
    need(identity(data["repo/tests/linux_scalar_math_native/harness.c"])["git_blob"]==HARNESS_SHA
         and identity(data["repo/tools/check_linux_scalar_math_numeric_results.py.in"])["git_blob"]==READER_SHA,
         "unchanged original native harness and reader source")
    need(identity(data["repo/tools/check_linux_scalar_math_integrated_ci.py"])["git_blob"]=="5addc1eec6935a1c7c09200eb8105e59bfa8c303",
         "exact frozen configuration source, never imported")
    restore=json_data(data["restored-toolchain-02/report.json"])
    need(restore["status"]=="PASS" and restore["selected_restored_file_count"]==44, "original restoration receipt")
    verify_map(restore["artifacts"],data,"restored-toolchain-02/",require_mode=True)
    failed_restoration=json_data(data["restore-capacity-recovery.json"])
    need(failed_restoration["exit_code"]==1 and failed_restoration["original_HIA_compiler_starts"]==0
         and failed_restoration["failed_partials_preserved"] is True, "failed data restoration remains distinct")
    results={}
    for module,spec in MODULES.items():
        objbase=module+"-objects/"
        natbase=module+"-native-02/"
        c=json_data(data[objbase+"report.json"])
        n=json_data(data[natbase+"report.json"])
        need(c["status"]=="PASS" and c["actual_original_compiler_calls"]==2, "original two compiler receipts")
        need(set(c["profiles"])=={"ordinary"}, "original ordinary-only compile")
        profile=c["profiles"]["ordinary"]
        need(profile["expected_signatures"]=={"exports":{spec["export"]:[spec["params"],1,8,0]},"imports":{}},
             "exact scalar signatures/effect8/no import")
        need(profile["source_calls"]==0 and profile["external_relocations"]==0
             and profile["original_wrapper_internal_calls"]==1, "HIA call0 distinct from one wrapper local CALL")
        need(len(profile["original_toolchain_files"])==43, "all original43 compiler files")
        verify_map(profile["original_toolchain_files"],data,"restored-toolchain-02/ordinary/")
        need(profile["original_compiler"]["bytes"]==810457
             and profile["original_compiler"]["sha256"]==ORIGINAL_COMPILER_SHA, "exact original58c compiler")
        verify_map(c["inputs"],data,absolute=True)
        verify_map(c["artifacts"],data,objbase,require_mode=True)
        verify_map(c["saved_input_copies"],data,objbase,require_mode=True)
        need(len([k for k in data if k.startswith(objbase)])==spec["object_files"]
             and len(c["artifacts"])==spec["object_files"]-1, "complete original object file inventory")
        object_raw=data[objbase+"ordinary/original.o"]
        need(identity(object_raw)["git_blob"]==spec["object"], "exact new original object identity")
        checked_identity(object_raw,profile["object"],"original object")
        source_raw=data[objbase+"ordinary/inputs/source.hepta"]
        need(identity(source_raw)["git_blob"]==spec["source"], "exact frozen HIA source")
        checked_identity(source_raw,profile["source"],"original source")
        checked_identity(data[objbase+"ordinary/inputs/source-abi.json"],profile["source_abi"],"original ABI")
        for i,cmd in enumerate(c["commands"],1):
            label="ordinary-compile-"+str(i)
            need(cmd["label"]==label and cmd["exit_code"]==0 and cmd["started"] is True
                 and cmd["timeout_seconds"]==120 and cmd["environment"]=={"LC_ALL":"C","PATH":""},
                 "exact original compiler command outcome")
            need(cmd["argv"]==[str(ROOT/objbase/"ordinary/inputs/original-compiler")]
                 and cmd["cwd"]==str(ROOT/objbase/"ordinary"), "unchanged original compiler invocation")
            checked_identity(source_raw,cmd["stdin"],"compiler original stdin")
            checked_identity(object_raw,cmd["stdout"],"compiler original stdout")
            need(data[objbase+"ordinary/"+label+".stdout"]==object_raw
                 and data[objbase+"ordinary/"+label+".stderr"]==b"", "both original complete binary outputs and empty error streams")
        need(len(c["commands"])==2, "exactly two original compiler commands")
        inv=json_data(data["invocation-"+module+"/result.json"])
        need(inv["exit_code"]==0 and inv["timed_out"] is False and inv["one_parent_process_start"]==1
             and inv["retry"] is False and inv["original_compiler_calls_expected"]==2, "parent original observer result")
        verify_map(inv["all147_source_inputs"],data,absolute=True,require_mode=True)
        verify_map(inv["outputs"],data,absolute=True,require_mode=True)
        checked_identity(data["invocation-"+module+"/stdout"],inv["stdout"],"original observer stdout")
        checked_identity(data["invocation-"+module+"/stderr"],inv["stderr"],"original observer stderr")
        need(data["invocation-"+module+"/stderr"]==b"", "original observer stderr empty")
        config=n["configuration"]
        need(config["export_name"]==spec["export"] and config["parameter_type_codes"]==spec["params"]
             and config["native_units"]==spec["units"], "actual native module config matches frozen source interface")
        metadata_hex=data["repo/"+config["paths"]["METADATA_HEX_PATH"]]
        elf,text,wrapper=canonical_object(object_raw,module,metadata_hex)
        need(elf["text"]==profile["canonical_layout"]["text"]
             and elf["metadata"]==profile["canonical_layout"]["metadata"]
             and profile["canonical_layout"]["export_spans"]==[elf["wrapper"]],
             "complete reconstructed object sections and original compiler report agree")
        need(n["status"]=="LOCAL_ORIGINAL_OBJECT_NATIVE_NUMERIC_PASS"
             and n["native_build_driver_processes"]==n["native_executions"]==1
             and n["original_HIA_compiler_calls_in_this_native_phase"]==0
             and n["C_flags"]==C_FLAGS, "exact native phase counts and flags")
        need(len([k for k in data if k.startswith(natbase)])==spec["native_files"],"complete native original namespace")
        for path in config["native_source_paths"]:
            src=path.removeprefix("tests/linux_scalar_math_native/")
            need(data[natbase+"native/src/"+src]==data["repo/"+path], "full original harness/reference C or stub source "+src)
        need(identity(data[natbase+"source/reader.py.in"])["git_blob"]==READER_SHA,"unchanged saved-data reader source")
        need(data[natbase+"source/original-compile-report.json"]==data[objbase+"report.json"],
             "original compile receipt copied whole")
        before=json_data(data[natbase+"environment-before.json"])
        after=json_data(data[natbase+"environment-after.json"])
        need(set(after)=={"all_original_object_outputs","all_source_inputs","selected_tools_and_runtime_libraries"},
             "exact environment-after sections")
        for key in after:
            need(after[key]==before[key],"actual recorded before/after unchanged "+key)
        verify_map(before["all_source_inputs"],data,absolute=True,require_mode=True)
        verify_map(before["all_original_object_outputs"],data,absolute=True,require_mode=True)
        need(len(before["all_source_inputs"])==147 and len(before["selected_tools_and_runtime_libraries"])==11,
             "complete original source and measured selected environment inventory")
        need(before["local_environment_equals_CI_claimed"] is False
             and before["official_GitHub_CI_result"] is None, "local/CI qualification kept separate")
        verify_map(n["complete_native_products"],data,natbase+"native/products/",require_mode=True)
        labels=["gcc-version","gcc-target","native-build","native-execution"]
        need([x["label"] for x in n["commands"]]==labels,"four original recorded direct commands")
        for index,command in enumerate(n["commands"]):
            label=labels[index]
            start=json_data(data[natbase+"commands/"+label+"-start.json"])
            result=json_data(data[natbase+"commands/"+label+"-result.json"])
            need(result==command and result["exit_code"]==0 and result["spawn_attempts"]==1
                 and result["process_starts"]==1 and result["problem"] is None,"complete original command result")
            for key,value in start.items():
                if key in ("spawn_attempts","process_starts"):
                    need(value==0,"start receipt precedes process")
                else:
                    need(result[key]==value,"start/result original immutable command field")
            need(result["executable_before"]==result["executable_after"],"actual recorded executable unchanged")
            need(result["timeout_seconds"]==(20 if index<2 else 120)
                 and result["per_file_bytes"]==67108864,"original timeout/file bounds")
            for stream in ("stdout","stderr"):
                checked_identity(data[natbase+"streams/"+label+"."+stream],command[stream],"original full command stream")
            if index in (0,1):
                need(command["argv"]==["/usr/bin/x86_64-linux-gnu-gcc-14",("--version" if index==0 else "-dumpmachine")],
                     "exact metadata command")
            elif index==2:
                expected=["/usr/bin/x86_64-linux-gnu-gcc-14"]+C_FLAGS+["-DMATH_KIND="+str(spec["kind"]),"-I",
                          str(ROOT/natbase/"native/src/reference/include"),str(ROOT/natbase/"native/src/harness.c")]
                expected += [str(ROOT/natbase/("native/src/reference/"+unit+".c")) for unit in spec["units"][1:]]
                expected += [str(ROOT/objbase/"ordinary/original.o"),"-o",str(ROOT/natbase/"native/products/math-abi")]
                need(command["argv"]==expected,"full exact build argv with unchanged original object")
            else:
                need(command["argv"]==[str(ROOT/natbase/"native/products/math-abi")],"one exact native argv")
                checked_identity(data[natbase+"native/products/math-abi"],command["executable_before"],"actual native executable")
        stdout=data[natbase+"streams/native-execution.stdout"]
        need(data[natbase+"streams/native-execution.stderr"]==b"","actual native stderr empty")
        numbers=numerical_rows(stdout,module)
        need(numbers["original_receipt"]==n["original_receipt"],"parent saved original final numeric receipt")
        reader=json_data(data[natbase+"numeric-results.json"])
        need(reader["status"]=="ORIGINAL_NATIVE_RECEIPT_ACCEPTED"
             and reader["original_receipt"]==numbers["original_receipt"]
             and reader["every_original_case_and_negative_row_checked"] is True,
             "original reader report matches separately recomputed rows")
        checked_identity(stdout,reader["stdout"],"original reader stdout identity")
        checked_identity(b"",reader["stderr"],"original reader stderr identity")
        checked_identity(data[natbase+"numeric-results.json"],n["numeric_readback"],"original numeric receipt")
        linked=linked_text_binding(data[natbase+"native/products/math-abi"],text,wrapper,module)
        parent=json_data(data[natbase+"parent-result.json"])
        need(parent["problem"] is None and parent["one_local_native_campaign_attempt"]==1,
             "complete original native parent result")
        checked_identity(data[natbase+"report.json"],parent["report"],"parent original native report")
        verify_map(parent["outputs_before_final_report"],data,absolute=True,require_mode=True)
        failure=json_data(data[module+"-native/failure.json"])
        need(failure["commands"]==[] and failure["all_partial_outputs_preserved"] is True,
             "original initial native parent error has no subject invocation")
        root_module=root_review["modules"][module]
        for key,original in (("compile_report",data[objbase+"report.json"]),("native_report",data[natbase+"report.json"]),
                             ("numeric_reader_report",data[natbase+"numeric-results.json"]),("native_stdout",stdout),
                             ("object",object_raw),("original_HIA_source",source_raw)):
            checked_identity(original,root_module[key],"root descriptive original "+module+"/"+key)
        need(root_module["receipt"]==numbers["original_receipt"],"root descriptive finite receipt")
        results[module]={"original_compiler_report":identity(data[objbase+"report.json"]),
                         "original_native_report":identity(data[natbase+"report.json"]),
                         "original_numeric_reader_report":identity(data[natbase+"numeric-results.json"]),
                         "independent_object_bytes":elf,"original_object_text_in_actual_executable":linked,
                         "independent_numerical_rows":numbers,"recorded_original_compiler_invocations":2,
                         "recorded_GCC_build_invocations":1,"recorded_native_invocations":1,
                         "recorded_metadata_invocations":2,"original_43_compiler_files_full_read":True,
                         "all147_source_files_full_read":True,"all_original_files_and_streams_full_read":True,
                         "selected_tools_before_after_agree":True,"original_native_first_path_failure_preserved":identity(data[module+"-native/failure.json"]),
                         "new_subject_or_original_reader_invocations":0}
    # Final custody boundary: original files and the complete gzip remain unchanged.
    for row in rows:
        raw,mode=disk_read(ROOT/row["path"])
        need(identity(raw)==three(row) and mode==row["mode"],"final original byte/mode reread")
    checked_identity(disk_read(ROOT/"publication/complete-originals.tar.gz")[0],EXPECTED_ARCHIVE,"final whole gzip")
    checked_identity(disk_read(ROOT/"publication/archive-manifest.json")[0],EXPECTED_MANIFEST,"final manifest")
    total_hia=sum(x["independent_numerical_rows"]["original_receipt"]["hia_calls"] for x in results.values())
    total_c=sum(x["independent_numerical_rows"]["original_receipt"]["reference_calls"] for x in results.values())
    need((total_hia,total_c)==(6805,9304),"complete three-module numeric totals")
    report={
        "schema":"heptakernel.scalar-math-local-independent-saved-data-review.v1",
        "status":"COMPLETE_ORIGINAL_SCALAR_BYTES_AND_FINITE_NATIVE_RESULTS_PASS",
        "blocking_findings":[],
        "original_archive":EXPECTED_ARCHIVE,"original_manifest":EXPECTED_MANIFEST,
        "original_root_review":EXPECTED_ROOT_REVIEW,"uncompressed_original_tar":EXPECTED_TAR,
        "verified_original_files":rows,"original_file_count":511,"original_payload_bytes":34717073,
        "full_gzip_CRC_ISIZE_and_USTAR_checksums":True,"all_original_disk_bytes_equal_archive":True,
        "all_original_files_final_reread_unchanged":True,"all_original_modes_preserved":True,
        "fixed_materialized_sources":147,"fixed_materialized_source_bytes":10809928,
        "modules":results,"total_recorded_original_HIA_compiler_calls":6,
        "total_recorded_GCC_builds":3,"total_recorded_native_executions":3,
        "total_original_HIA_numeric_rows":6805,"total_original_Linux_C_values":9304,"total_negative_controls":9,
        "review_method":{"byte_reader":"Python stdlib gzip/struct/hashlib and strict original USTAR",
                        "ELF_relation":"Mechanical byte-layout reconstruction of original16d27 ELF recipe; opaque .text is never executed",
                        "fixture":"Independent integer reconstruction of frozen C fixture order, all three original stdout files",
                        "numeric_oracle":"Defining isqrt inequalities, integer gcd, modular pow; all full original row fields",
                        "original_harness":HARNESS_SHA,"original_reader_source":READER_SHA,
                        "original_reader_executed":False,"project_module_imports":0,"compiler_calls":0,
                        "native_calls":0,"solver_calls":0,"HIA_parsers_or_interpreters":0},
        "scope":{"local_Linux_x86_64_LP64":True,"official_GitHub_CI_result":None,
                 "SMT_solver_results":None,"ILP32_native_ABI":False,"kernel_runtime":False,
                 "whole_HIA_machine_semantics_proof":False},
        "review_source":identity(Path(__file__).read_bytes()),
        "review_elapsed_seconds":time.perf_counter()-started
    }
    OUT.mkdir(mode=0o700,parents=True,exist_ok=True)
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode("utf-8")
    destination=OUT/"independent-review.json"
    with destination.open("xb") as stream:
        stream.write(raw)
    destination.chmod(0o600)
    need(destination.read_bytes()==raw,"complete new independent review save")
    print(json.dumps({"status":report["status"],"review":identity(raw),"file_count":511,
                      "hia_rows":6805,"C_values":9304,"negative_controls":9,
                      "new_compiler_native_solver_original_reader_calls":0},sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except BaseException as error:
        failure={"schema":"heptakernel.scalar-math-independent-data-review-failure.v1",
                 "status":"DATA_REVIEW_FAILED","problem":repr(error),"new_subject_processes":0}
        print(json.dumps(failure,sort_keys=True),file=sys.stderr)
        raise

