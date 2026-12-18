#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned all-architecture syscall source projections, using saved data only.

No subprocess, network, compiler, Kconfig evaluation or generated-header execution.
The old qualified compressed tree is consumed, never re-enumerated/reconstructed.
Profiles describe source selectors; they do not qualify kernel or userspace ABIs.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import gzip
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import re
import stat
import sys

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_ROOT = "d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"
TREE_XZ = {"bytes": 2746644, "sha256": "0d99506cfe8df0535122e67b61ea0df7f775c2167c01d367e839da189c6b6e2c", "git_blob": "12053d76eee5407ac9a44335a4c88ac22a1bf38f"}
TREE_RAW_BYTES = 9476661
TREE_RAW_SHA256 = "b9671ea2819c78d69937c28e8847cd36a54383bd610dc2a9054148bd3f2ced35"
RESOLVER_BLOB = "bed9c50ca41692958aafe12b395affdd3e455e97"
ARCHITECTURES = "alpha arc arm arm64 csky hexagon loongarch m68k microblaze mips nios2 openrisc parisc powerpc riscv s390 sh sparc um x86 xtensa".split()
MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024
NUM = re.compile(rb"(?:0|[1-9][0-9]*)\Z")
IDENT = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*\Z")
TAG = re.compile(rb"[A-Za-z0-9_]+\Z")
EXPLICIT_SOURCES = {
    "Makefile", "scripts/Makefile.asm-headers", "scripts/Kbuild.include",
    "scripts/syscallhdr.sh", "scripts/syscalltbl.sh", "scripts/syscallnr.sh",
    "include/asm-generic/Kbuild", "include/asm-generic/syscall.h",
    "include/uapi/asm-generic/Kbuild", "include/uapi/asm-generic/bitsperlong.h",
    "include/uapi/asm-generic/unistd.h", "include/uapi/linux/unistd.h",
    "include/linux/syscalls.h", "include/linux/compat.h",
    "arch/mips/include/uapi/asm/sgidefs.h", "arch/um/Kconfig",
    "arch/x86/Makefile.um", "arch/x86/um/asm/syscall.h",
    "arch/arm/kernel/entry-common.S", "arch/mips/kernel/scall32-o32.S",
    "arch/mips/kernel/scall64-o32.S", "arch/mips/kernel/scall64-n32.S",
    "arch/x86/entry/syscall_32.c", "arch/x86/entry/syscall_64.c",
    "arch/x86/um/sys_call_table_32.c", "arch/x86/um/sys_call_table_64.c",
    "arch/sparc/kernel/systbls_32.S", "arch/sparc/kernel/systbls_64.S",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def serial(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()


def jsonl(rows):
    return b"".join((json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


def encoded(raw):
    return base64.b64encode(raw).decode("ascii")


def read(path, limit=MAX_FILE):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular data input")
    need(before.st_size <= limit, "bounded input")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "stable complete input")
    need(len(raw) == before.st_size, "complete input length")
    return raw


def read_gzip(path, limit):
    raw = read(path)
    with gzip.GzipFile(fileobj=__import__("io").BytesIO(raw), mode="rb") as f:
        result = f.read(limit + 1)
        need(len(result) <= limit and f.read(1) == b"", "bounded gzip EOF")
    return raw, result


def old_tree(raw):
    """Consume a previously qualified whole ledger; do not rerun its tree proof."""
    need(identity(raw) == TREE_XZ, "exact previously qualified compressed tree")
    decoder = lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)
    payload = decoder.decompress(raw, max_length=TREE_RAW_BYTES + 1)
    need(decoder.eof and not decoder.unused_data and len(payload) == TREE_RAW_BYTES,
         "exact complete old XZ stream")
    need(hashlib.sha256(payload).hexdigest() == TREE_RAW_SHA256 and payload.endswith(b"\0"), "exact old raw ledger")
    nodes = {}
    for line in payload[:-1].split(b"\0"):
        meta, path = line.split(b"\t", 1)
        mode, kind, oid = (v.decode("ascii") for v in meta.split(b" "))
        need(path and path not in nodes and all(v not in (b"", b".", b"..") for v in path.split(b"/")), "canonical unique old tree path")
        need((mode, kind) in (("040000", "tree"), ("100644", "blob"), ("100755", "blob"), ("120000", "blob")), "qualified tree mode")
        need(re.fullmatch(r"[0-9a-f]{40}", oid), "tree OID")
        nodes[path] = {"path": path.decode("utf-8"), "path_b64": encoded(path), "mode": mode, "type": kind, "oid": oid}
    need(sum(x["type"] == "tree" for x in nodes.values()) == 6284 and sum(x["type"] == "blob" for x in nodes.values()) == 96081, "original tree counts, not a new enumeration")
    arch = sorted(p.split(b"/")[1].decode() for p, x in nodes.items() if x["type"] == "tree" and p.startswith(b"arch/") and p.count(b"/") == 1)
    need(arch == ARCHITECTURES, "all original architecture labels")
    return nodes


def selected(path):
    s = path.decode("utf-8")
    base = s.rsplit("/", 1)[-1]
    if s in EXPLICIT_SOURCES or (s.endswith(".tbl") and "syscall" in base):
        return True
    if not s.startswith("arch/"):
        return False
    return ((s.endswith("/Makefile") and s.count("/") == 2) or s.endswith("/tools/Makefile") or
            s.endswith("/kernel/Makefile.syscalls") or s.endswith("/syscalls/Makefile") or
            s.endswith("/syscallnr.sh") or
            ("/include/asm/" in s and (base in ("Kbuild", "compat.h") or base.startswith("syscall") and base.endswith(".h"))) or
            ("/include/" in s and base.startswith("unistd") and base.endswith(".h")) or
            ("/include/uapi/asm/" in s and base in ("Kbuild", "bitsperlong.h")))


def source_bundle(bundle, nodes):
    need(bundle.get("schema") == "heptakernel.linux-syscall-abi-sources.v1" and
         bundle.get("linux_commit") == LINUX_COMMIT and bundle.get("linux_root_tree") == LINUX_ROOT, "fixed source bundle")
    entries = bundle["entries"]
    need(type(entries) is list and len(entries) <= 512, "bounded source entries")
    expected = {p.decode(): x for p, x in nodes.items() if x["type"] == "blob" and selected(p)}
    need([x["path"] for x in entries] == sorted(expected), "complete exact source selector path set")
    need(set(bundle["blobs"]) == {x["oid"] for x in entries}, "exact unique source objects")
    blobs = {}
    for oid, text in bundle["blobs"].items():
        need(type(text) is str, "source text bytes")
        raw = text.encode("utf-8")
        need(len(raw) <= 1024 * 1024 and identity(raw)["git_blob"] == oid, "entire immutable source blob")
        blobs[oid] = raw
    sources = {}
    for row in entries:
        old = expected[row["path"]]
        need(set(row) == {"path", "mode", "type", "oid"} and all(row[k] == old[k] for k in row), "source path mode/OID bound to old tree")
        sources[row["path"]] = blobs[row["oid"]]
    return entries, sources, blobs


def parse_table(raw, path, oid):
    """Every active physical line must be a recognized, lossless table row."""
    need(type(raw) is bytes and b"\0" not in raw and b"\r" not in raw, "table uses NUL-free LF lines")
    out, seen, previous = [], set(), {}
    position = 0
    for line_number, line in enumerate(raw.split(b"\n"), 1):
        fields = line.partition(b"#")[0].split()
        if fields:
            need(3 <= len(fields) <= 6 and NUM.fullmatch(fields[0]) and TAG.fullmatch(fields[1]) and IDENT.fullmatch(fields[2]), "recognized syscall table columns")
            need(len(fields) < 4 or IDENT.fullmatch(fields[3]), "native handler identifier")
            need(len(fields) < 5 or fields[4] == b"-" or IDENT.fullmatch(fields[4]), "compat handler identifier")
            need(len(fields) < 6 or fields[5] == b"noreturn", "exact noreturn annotation")
            number = int(fields[0])
            abi = fields[1].decode("ascii")
            need(number < 2 ** 31 and number >= previous.get(abi, -1) and (number, abi) not in seen, "ordered unique number/tag pair")
            seen.add((number, abi)); previous[abi] = number
            out.append({"source_path": path, "source_blob": oid, "source_line": line_number,
                        "start_byte": position, "end_byte": position + len(line), "raw_b64": encoded(line),
                        "columns": [v.decode("ascii") for v in fields], "number": number,
                        "abi_tag": abi, "name": fields[2].decode("ascii"),
                        "native_entry": fields[3].decode("ascii") if len(fields) >= 4 else None,
                        "compat_entry": fields[4].decode("ascii") if len(fields) >= 5 and fields[4] != b"-" else None,
                        "noreturn": len(fields) == 6})
        position += len(line) + 1
    need(out, "nonempty syscall table")
    return out


def source_lines(raw):
    position = 0
    for number, line in enumerate(raw.split(b"\n"), 1):
        yield number, position, line
        position += len(line) + 1


def witness(sources, path, fragment):
    raw = sources[path]
    fragment = fragment.encode() if type(fragment) is str else fragment
    positions, start = [], 0
    while True:
        at = raw.find(fragment, start)
        if at < 0:
            break
        positions.append({"line": raw.count(b"\n", 0, at) + 1, "start_byte": at, "end_byte": at + len(fragment), "raw_b64": encoded(fragment)})
        start = at + len(fragment)
    need(fragment and positions, "required original source rule: " + path)
    return {"path": path, "source": identity(raw), "occurrences": positions}


def assignment_lines(raw):
    """Retain logical Make assignments without executing Make or substitutions."""
    rows, chunk, first, begin = [], b"", None, None
    for line, offset, text in source_lines(raw):
        if first is None:
            first, begin = line, offset
        continuation = text.endswith(b"\\")
        chunk += text[:-1] + b" " if continuation else text
        if continuation:
            continue
        statement = chunk.partition(b"#")[0].strip()
        match = re.fullmatch(rb"([A-Za-z0-9_\-$()%/.,: ]+?)\s*(:=|\+=|\?=|=)\s*(.*?)\s*", statement)
        if match:
            rows.append({"name": match[1].decode(), "operator": match[2].decode(), "value": match[3].decode(),
                         "start_line": first, "end_line": line, "start_byte": begin,
                         "end_byte": offset + len(text), "raw_b64": encoded(raw[begin:offset + len(text)])})
        chunk, first, begin = b"", None, None
    need(not chunk, "unterminated Make continuation")
    return rows


def generated_unistd(sources, arch):
    path = "arch/" + arch + "/include/uapi/asm/Kbuild"
    rows = assignment_lines(sources[path])
    result = []
    for row in rows:
        if row["name"] in ("generated-y", "syscall-y"):
            for word in row["value"].split():
                if word.startswith("unistd"):
                    need(re.fullmatch(r"unistd[_-][A-Za-z0-9]+\.h", word), "literal syscall header name")
                    result.append((word, row["name"], witness(sources, path, word)))
    need(len(result) == len({x[0] for x in result}), "unique UAPI header declarations")
    return result


def target_abis(sources, makefile, target):
    text = sources[makefile].decode()
    match = re.findall(re.escape(target) + r":\s*abis\s*:=\s*([A-Za-z0-9_,]+)", text)
    need(len(match) == 1, "one literal target ABI rule")
    return match[0].split(","), witness(sources, makefile, target + ": abis := " + match[0])


def derive_profiles(sources):
    """Interpret only the original finite syscall-selector rules, not Kbuild."""
    generic_make = "scripts/Makefile.asm-headers"
    common = {}
    for bits in ("32", "64"):
        base = [r for r in assignment_lines(sources[generic_make]) if r["name"] == "syscall_abis_" + bits]
        need(len(base) == 1 and base[0]["operator"] == "+=", "one generic ABI base")
        common[bits] = base[0]["value"].split(",")
        need(common[bits] == ["common", bits], "generic common plus word-size selection")
    profiles = []
    for arch in ARCHITECTURES:
        if arch == "um":
            continue
        headers = generated_unistd(sources, arch)
        if arch == "arm64":
            headers.append(("unistd_32.h", "kernel-compat", witness(sources, "arch/arm64/include/asm/Kbuild", "syscall-y += unistd_32.h")))
        if arch == "powerpc":
            headers.append(("syscall_table_spu.h", "kernel-spu", witness(sources, "arch/powerpc/include/asm/Kbuild", "generated-y += syscall_table_spu.h")))
        for header, kind, header_witness in headers:
            suffix = re.sub(r"^(?:unistd[_-]|syscall_table_)", "", header)[:-2]
            profile = {"id": arch + "/" + suffix, "architecture": arch, "header_variant": suffix,
                       "generated_header": header, "header_declaration_kind": kind,
                       "source_only": True, "active_configuration_qualified": False,
                       "abi_layout_or_register_behavior_qualified": False,
                       "number_addend": 0, "number_or_mask": 0,
                       "entry_selection": "BOTH_DECLARED_COLUMNS_RETAINED_NO_COMPAT_ACTIVATION",
                       "rule_witnesses": [header_witness]}
            special = "arch/" + arch + "/kernel/Makefile.syscalls"
            if special in sources:
                need(suffix in common, "generic profile width")
                tags = list(common[suffix]); table = "scripts/syscall.tbl"
                profile["rule_witnesses"].append(witness(sources, generic_make, "syscall_abis_" + suffix + "  += common," + suffix))
                for row in assignment_lines(sources[special]):
                    if row["name"] == "syscall_abis_" + suffix:
                        need(row["operator"] == "+=" and re.fullmatch(r"[a-z0-9_ ]*", row["value"]), "literal additional syscall tags")
                        tags.extend(row["value"].split())
                        profile["rule_witnesses"].append(witness(sources, special, base64.b64decode(row["raw_b64"])))
                    elif row["name"] == "syscalltbl":
                        need(row["operator"] in ("=", ":=") and row["value"] == "arch/arm64/tools/syscall_%.tbl", "known literal table substitution")
                        table = row["value"].replace("%", suffix)
                        profile["rule_witnesses"].append(witness(sources, special, base64.b64decode(row["raw_b64"])))
                profile.update(table_path=table, abi_tags=tags, selector_kind="GENERIC_BASE_PLUS_ARCH_ADDITIONS")
            elif arch == "arm":
                make = "arch/arm/tools/Makefile"
                need(suffix in ("eabi", "oabi"), "ARM header personality")
                profile.update(table_path="arch/arm/tools/syscall.tbl", abi_tags=["common", suffix], selector_kind="ARM_COMMON_PLUS_PERSONALITY",
                               number_addend=0 if suffix == "eabi" else 0x900000)
                profile["rule_witnesses"].extend([witness(sources, make, "--abis common,$*"), witness(sources, make, "--offset __NR_SYSCALL_BASE"),
                    witness(sources, "arch/arm/include/uapi/asm/unistd.h", "#define __NR_OABI_SYSCALL_BASE\t0x900000"),
                    witness(sources, "arch/arm/include/uapi/asm/unistd.h", "#if defined(__thumb__) || defined(__ARM_EABI__)\n#define __NR_SYSCALL_BASE\t0")])
            elif arch == "mips":
                need(suffix in ("o32", "n32", "n64"), "MIPS three declared personalities")
                base = {"o32": 4000, "n64": 5000, "n32": 6000}[suffix]
                profile.update(table_path="arch/mips/kernel/syscalls/syscall_" + suffix + ".tbl", abi_tags=None,
                               selector_kind="ALL_SOURCE_TAGS", number_addend=base)
                profile["rule_witnesses"].extend([witness(sources, "arch/mips/kernel/syscalls/Makefile", "--offset __NR_Linux"),
                    witness(sources, "arch/mips/include/uapi/asm/unistd.h", "#define __NR_Linux\t" + str(base) + "\n#include <asm/unistd_" + suffix + ".h>")])
            elif arch == "x86":
                make = "arch/x86/entry/syscalls/Makefile"
                tags, rule = target_abis(sources, make, "$(uapi)/" + header)
                need(suffix in ("32", "64", "x32"), "x86 personality")
                profile.update(table_path="arch/x86/entry/syscalls/syscall_" + ("32" if suffix == "32" else "64") + ".tbl", abi_tags=tags, selector_kind="TARGET_LITERAL_ABIS")
                profile["rule_witnesses"].append(rule)
                if suffix == "x32":
                    need(tags == ["common", "x32"], "x32 must inherit common rows")
                    profile["number_or_mask"] = 0x40000000
                    profile["rule_witnesses"].extend([witness(sources, make, "$(uapi)/unistd_x32.h: offset := __X32_SYSCALL_BIT"),
                        witness(sources, "arch/x86/include/uapi/asm/unistd.h", "#define __X32_SYSCALL_BIT\t0x40000000")])
            elif arch == "powerpc":
                make = "arch/powerpc/kernel/syscalls/Makefile"
                tags, rule = target_abis(sources, make, ("$(kapi)/" if suffix == "spu" else "$(uapi)/") + header)
                profile.update(table_path="arch/powerpc/kernel/syscalls/syscall.tbl", abi_tags=tags, selector_kind="TARGET_LITERAL_ABIS")
                profile["rule_witnesses"].append(rule)
            else:
                make = "arch/" + arch + "/kernel/syscalls/Makefile"
                text = sources[make]
                need(b"syscall := $(src)/syscall.tbl" in text, "fixed private table route")
                if b"--abis common,$*" in text:
                    tags, selector = ["common", suffix], "COMMON_PLUS_HEADER_WIDTH"
                    profile["rule_witnesses"].append(witness(sources, make, "--abis common,$*"))
                else:
                    need(b"cmd_systbl = $(CONFIG_SHELL) $(systbl) $< $@" in text, "unfiltered private table rule")
                    tags, selector = None, "ALL_SOURCE_TAGS"
                    profile["rule_witnesses"].append(witness(sources, make, "cmd_systbl = $(CONFIG_SHELL) $(systbl) $< $@"))
                profile.update(table_path="arch/" + arch + "/kernel/syscalls/syscall.tbl", abi_tags=tags, selector_kind=selector)
            need(profile["abi_tags"] is None or len(set(profile["abi_tags"])) == len(profile["abi_tags"]), "unique selected tags")
            profiles.append(profile)
    for width in ("32", "64"):
        parent = next(p for p in profiles if p["id"] == "x86/" + width)
        p = {**parent, "id": "um/x86_" + width, "architecture": "um", "header_declaration_kind": "HOST_X86_DELEGATION",
             "inherited_profile": parent["id"], "rule_witnesses": list(parent["rule_witnesses"])}
        p["rule_witnesses"].extend([witness(sources, "arch/um/Makefile", "HEADER_ARCH := x86"),
            witness(sources, "arch/um/Makefile", "ARCH=$(HEADER_ARCH) asm-generic archheaders"),
            witness(sources, "arch/x86/um/sys_call_table_" + width + ".c", "#include <asm/syscalls_" + width + ".h>")])
        profiles.append(p)
    need(set(p["architecture"] for p in profiles) == set(ARCHITECTURES), "all architectures have explicit source routes")
    return sorted(profiles, key=lambda p: p["id"])


def project(rows, profile):
    tags = profile["abi_tags"]
    selected_rows = [row for row in rows if tags is None or row["abi_tag"] in tags]
    need(selected_rows, "nonempty effective profile")
    seen_numbers, seen_names, result = set(), set(), []
    previous = -1
    for row in selected_rows:
        number = row["number"]
        mask = profile["number_or_mask"]
        need(not mask or number < mask, "no x32 source-number/flag collision")
        encoded_number = (number + profile["number_addend"]) | mask
        need(number > previous and encoded_number < 2 ** 32 and encoded_number not in seen_numbers and row["name"] not in seen_names, "effective dispatch order/number/name collision")
        previous = number
        seen_numbers.add(encoded_number); seen_names.add(row["name"])
        result.append({**row, "profile": profile["id"], "architecture": profile["architecture"],
                       "encoded_number": encoded_number, "dispatch_slot": number,
                       "declared_compat_or_native": row["compat_entry"] or row["native_entry"],
                       "missing_entry_placeholder": "sys_ni_syscall" if row["native_entry"] is None else None,
                       "implementation_status": "NOT_ASSESSED_BY_SOURCE_INVENTORY"})
    return result


def c_logical(raw):
    """C phase-2 LF/CRLF splicing followed by comment blanking, with provenance."""
    output, positions, i = bytearray(), [], 0
    while i < len(raw):
        if raw[i:i+2] == b"\\\n":
            i += 2; continue
        if raw[i:i+3] == b"\\\r\n":
            i += 3; continue
        output.append(raw[i]); positions.append(i); i += 1
    data = bytes(output); out = bytearray(data); i = 0
    while i < len(data):
        if data[i:i+2] == b"/*":
            end = data.find(b"*/", i+2); need(end >= 0, "complete C comment")
            for j in range(i, end+2):
                if out[j] != 10: out[j] = 32
            i = end + 2
        elif data[i:i+2] == b"//":
            end = data.find(b"\n", i+2); end = len(data) if end < 0 else end
            out[i:end] = b" " * (end-i); i = end
        elif data[i] in (34, 39):
            quote = data[i]; i += 1
            while i < len(data):
                if data[i] == 92: i += 2
                elif data[i] == quote: i += 1; break
                else: i += 1
            else: raise ValueError("complete quoted C token")
        else: i += 1
    return bytes(out), positions


def header_directives(raw, path, oid):
    """Conditional declaration ledger; deliberately no C preprocessing."""
    logical, positions = c_logical(raw)
    stack, output, offset = [], [], 0
    for line in logical.split(b"\n"):
        match = re.match(rb"[ \t]*#[ \t]*([A-Za-z_][A-Za-z_0-9]*)\b(.*)", line)
        call = re.match(rb"[ \t]*(__[A-Za-z_0-9]*SYSCALL[A-Za-z_0-9]*)\s*\(", line)
        if match or call:
            first = offset; last = offset + len(line)
            begin = positions[first] if first < len(positions) else len(raw)
            end = positions[last-1]+1 if last > first else begin
            op = match[1].decode() if match else "SYSCALL_MACRO_INVOCATION"
            operand = match[2].strip().decode("utf-8") if match else line.strip().decode("utf-8")
            output.append({"source_path": path, "source_blob": oid, "start_byte": begin, "end_byte": end,
                           "start_line": raw.count(b"\n", 0, begin)+1, "end_line": raw.count(b"\n", 0, max(begin,end-1))+1,
                           "raw_b64": encoded(raw[begin:end]), "directive": op, "operand": operand,
                           "conditional_context": [list(v) for v in stack], "status": "UNEVALUATED_SOURCE_DECLARATION"})
            if op in ("if", "ifdef", "ifndef"):
                stack.append([op + " " + operand])
            elif op in ("elif", "else"):
                need(stack and not stack[-1][-1].startswith("else"), "ordered conditional branch")
                stack[-1].append(op + (" " + operand if operand else ""))
            elif op == "endif":
                need(stack, "matched conditional end"); stack.pop()
        offset += len(line) + 1
    need(not stack, "complete header conditional structure")
    return output


def gap_ranges(numbers):
    numbers = set(numbers); end = max(numbers); ranges = []; begin = None
    for value in range(end + 1):
        if value not in numbers and begin is None: begin = value
        if value in numbers and begin is not None: ranges.append([begin, value]); begin = None
    if begin is not None: ranges.append([begin, end+1])
    return ranges


def build(nodes, entries, sources, blobs, resolver_class):
    by_path = {row["path"]: row for row in entries}
    leaves = {p: dict(row) for p, row in nodes.items() if row["type"] == "blob"}
    dirs = {p: row for p, row in nodes.items() if row["type"] == "tree"}
    for p, row in leaves.items():
        if row["oid"] in blobs: row["size"] = len(blobs[row["oid"]])
    resolver = resolver_class(leaves, dirs, lambda oid: blobs[oid])
    tables, table_rows, all_rows = [], {}, []
    for row in entries:
        if not (row["path"].endswith(".tbl") and "syscall" in row["path"].rsplit("/",1)[-1]): continue
        resolution = resolver.resolve(row["path"].encode())
        need(resolution["status"] == "RESOLVED", "complete table source resolution")
        raw = resolver.resolved_blob(resolution); target = resolution["target"]
        parsed = parse_table(raw, row["path"], target["oid"])
        table_rows[row["path"]] = parsed; all_rows.extend(parsed)
        tables.append({"path": row["path"], "source": {**row, **identity(sources[row["path"]])},
                       "resolution": resolution, "content": identity(raw), "rows": len(parsed),
                       "abi_tags": dict(sorted(Counter(x["abi_tag"] for x in parsed).items())),
                       "scope": "TOOLS_MIRROR" if row["path"].startswith("tools/") else "KERNEL_NUMBERING_SOURCE"})
    profiles = derive_profiles(sources)
    effective, profile_report = [], []
    for profile in profiles:
        rows = project(table_rows[profile["table_path"]], profile); effective.extend(rows)
        profile_report.append({**profile, "rows": len(rows), "max_source_number": max(r["number"] for r in rows),
                               "missing_native_entry": sum(r["native_entry"] is None for r in rows),
                               "declared_compat_overrides": sum(r["compat_entry"] is not None for r in rows),
                               "noreturn": sum(r["noreturn"] for r in rows),
                               "gap_ranges_end_exclusive": gap_ranges(r["number"] for r in rows),
                               "effective_rows": identity(jsonl(rows))})
    headers = []
    for row in entries:
        if row["path"].endswith(".h"):
            headers.extend(header_directives(sources[row["path"]], row["path"], row["oid"]))
    builds = []
    for row in entries:
        if "Makefile" in row["path"] or row["path"].endswith("/Kbuild"):
            for line in assignment_lines(sources[row["path"]]):
                if any(word in line["name"] + " " + line["value"] for word in ("syscall", "unistd", "HEADER_ARCH", "SUBARCH", "SRCARCH")):
                    builds.append({"source_path": row["path"], "source_blob": row["oid"], **line, "status": "UNEVALUATED_BUILD_SOURCE_RULE"})
    mirrors = []
    for path in sorted(table_rows):
        if not path.startswith("tools/"): continue
        if path == "tools/scripts/syscall.tbl": parent = "scripts/syscall.tbl"
        else:
            arch = path.split("/")[3]; file = path.rsplit("/",1)[-1]
            parent = ("arch/" + arch + "/tools/" + file if arch in ("arm", "arm64") else
                      "arch/" + arch + ("/entry/syscalls/" if arch == "x86" else "/kernel/syscalls/") + file)
        need(parent in table_rows, "mirror has explicit kernel parent")
        a = table_rows[path]; b = table_rows[parent]
        amap = {(r["number"],r["abi_tag"]):r["columns"] for r in a}; bmap = {(r["number"],r["abi_tag"]):r["columns"] for r in b}
        mirrors.append({"mirror": path, "kernel_parent": parent, "mirror_rows": len(a), "kernel_rows": len(b),
                        "same_source_bytes": next(t["content"] for t in tables if t["path"] == path) == next(t["content"] for t in tables if t["path"] == parent),
                        "only_in_kernel": [bmap[k] for k in sorted(bmap.keys()-amap.keys())],
                        "only_in_mirror": [amap[k] for k in sorted(amap.keys()-bmap.keys())],
                        "different_columns": [{"key":list(k),"kernel":bmap[k],"mirror":amap[k]} for k in sorted(amap.keys()&bmap.keys()) if amap[k]!=bmap[k]]})
    manifest = []
    for row in entries:
        s = row["path"]
        role = ("SYSCALL_TABLE_OR_LINK" if s.endswith(".tbl") else
                "NUMBERING_HEADER" if s.rsplit("/",1)[-1].startswith("unistd") else
                "GENERATOR_SCRIPT" if s.endswith(".sh") else
                "BUILD_SELECTION" if "Makefile" in s or s.endswith("Kbuild") else
                "ABI_OR_DISPATCH_SUPPORT_SOURCE")
        manifest.append({**row, **identity(sources[s]), "role": role})
    architecture_map = [{"architecture": arch, "profiles": [p["id"] for p in profiles if p["architecture"] == arch],
                         "source_paths": [r["path"] for r in entries if r["path"].startswith("arch/"+arch+"/")],
                         "activation_or_full_abi_qualified": False} for arch in ARCHITECTURES]
    data = {"source-manifest.json": serial(manifest), "table-resolutions.jsonl": jsonl(tables),
            "table-rows.jsonl": jsonl(all_rows), "profiles.json": serial(profile_report),
            "effective-rows.jsonl": jsonl(effective), "header-declarations.jsonl": jsonl(headers),
            "build-rules.jsonl": jsonl(builds), "mirror-comparisons.json": serial(mirrors),
            "architecture-source-map.json": serial(architecture_map)}
    report = {"schema": "heptakernel.linux-all-architecture-syscall-source-inventory.v1",
              "status": "COMPLETE_SELECTED_TABLE_SOURCES_AND_DECLARED_PROFILE_PROJECTIONS",
              "linux_commit": LINUX_COMMIT, "linux_root_tree": LINUX_ROOT,
              "original_tree_qualification_reused": True, "new_tree_enumerations": 0, "new_tree_reconstructions": 0,
              "kconfig_inventory_reexecutions": 0, "source_paths": len(entries), "distinct_source_blobs": len(blobs),
              "unique_source_bytes": sum(map(len, blobs.values())), "architecture_directories": len(ARCHITECTURES),
              "table_paths": len(tables), "kernel_table_paths": sum(t["scope"] == "KERNEL_NUMBERING_SOURCE" for t in tables),
              "tools_table_paths": sum(t["scope"] == "TOOLS_MIRROR" for t in tables),
              "resolved_table_symlinks": sum(t["source"]["mode"] == "120000" for t in tables),
              "table_source_rows_including_mirrors_and_aliases": len(all_rows), "profiles": len(profiles),
              "effective_profile_rows_including_shared_rows": len(effective), "header_source_declarations": len(headers),
              "build_rule_declarations": len(builds), "files": {k:identity(v) for k,v in data.items()},
              "inventory_complete": False, "full_rewrite_complete": False,
              "harness_or_kernel_subject_executions": 0,
              "limitations": ["Profiles are source build/header selectors, not evaluated Kconfig or proof of active architectures.",
                  "Shared rows, tool mirrors and generated-header route aliases are not distinct syscall implementations.",
                  "All native/compat handler columns are retained; C preprocessing, wrapper expansion, parameter/structure layout, register and errno behavior remain unqualified.",
                  "Header declarations preserve unevaluated conditions and include references; this is not a transitive C include closure.",
                  "Private ARM numbers, aliases and macro-generated constants remain in the header-declaration ledger rather than being invented as numbered table rows.",
                  "The original 17 Linux gates and all existing implementation/behavior obligations are unchanged."]}
    data["report.json"] = serial(report)
    return data, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--tree", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
         "Python -I -S -B with assertions enabled")
    resolver_path = Path(__file__).with_name("linux_inventory_symlinks.py")
    resolver_raw = read(resolver_path, 16384)
    need(identity(resolver_raw)["git_blob"] == RESOLVER_BLOB, "unchanged original resolver source")
    spec = importlib.util.spec_from_file_location("original_inventory_symlinks", resolver_path)
    resolver = importlib.util.module_from_spec(spec); spec.loader.exec_module(resolver)
    packed, source_raw = read_gzip(args.sources, 4 * 1024 * 1024)
    tree_raw = read(args.tree, 4 * 1024 * 1024)
    nodes = old_tree(tree_raw)
    entries, sources, blobs = source_bundle(json.loads(source_raw), nodes)
    output, report = build(nodes, entries, sources, blobs, resolver.GitBlobResolver)
    need(not args.out.exists(), "fresh output directory")
    need(sum(map(len, output.values())) + len(source_raw) + len(packed) + len(tree_raw) < MAX_ALL, "bounded data campaign")
    args.out.mkdir(mode=0o700)
    for name, raw in output.items():
        need(len(raw) <= MAX_FILE, "bounded output file")
        with (args.out/name).open("xb") as f: f.write(raw)
        (args.out/name).chmod(0o600)
        need(read(args.out/name) == raw, "complete output readback")
    print(json.dumps({k: v for k, v in report.items() if k not in ("files", "limitations")}, sort_keys=True))


if __name__ == "__main__":
    main()
