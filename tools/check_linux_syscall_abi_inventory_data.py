#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-source row oracle and finite parser rejection controls.

No Linux generator, Kconfig evaluator, compiler, native or guest is invoked.
The positive oracle reconstructs records from raw source bytes and an authored
profile table, without calling the candidate's parsing/projection functions.
Only the negative/edge controls call the candidate's ordinary data functions.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
import copy
import gzip
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import posixpath
import re
import sys

PARSER = "e79a779852f3a8a5fb60e8c843580b5c89c92a00"
RESOLVER = "bed9c50ca41692958aafe12b395affdd3e455e97"
BUNDLE = "bc9ad654908898ccf37558302711318db539203a"
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
ARCHES = "alpha arc arm arm64 csky hexagon loongarch m68k microblaze mips nios2 openrisc parisc powerpc riscv s390 sh sparc um x86 xtensa".split()

# Independently transcribed from the complete fixed Make/Kbuild/unistd sources.
# The variant is a source header label: alpha/32 is a 64-bit ABI's historical
# header filename; loongarch/32 is a declared generator route, not active ABI proof.
PROFILES = [
    ("alpha/32", "arch/alpha/kernel/syscalls/syscall.tbl", None, 0, 0, 500),
    ("arc/32", "scripts/syscall.tbl", "common 32 arc time32 renameat stat64 rlimit", 0, 0, 352),
    ("arm/eabi", "arch/arm/tools/syscall.tbl", "common eabi", 0, 0, 425),
    ("arm/oabi", "arch/arm/tools/syscall.tbl", "common oabi", 0x900000, 0, 437),
    ("arm64/32", "arch/arm64/tools/syscall_32.tbl", "common 32", 0, 0, 425),
    ("arm64/64", "arch/arm64/tools/syscall_64.tbl", "common 64 renameat rlimit memfd_secret", 0, 0, 328),
    ("csky/32", "scripts/syscall.tbl", "common 32 csky time32 stat64 rlimit", 0, 0, 348),
    ("hexagon/32", "scripts/syscall.tbl", "common 32 hexagon time32 stat64 rlimit renameat", 0, 0, 347),
    ("loongarch/32", "scripts/syscall.tbl", "common 32 memfd_secret", 0, 0, 317),
    ("loongarch/64", "scripts/syscall.tbl", "common 64 memfd_secret", 0, 0, 325),
    ("m68k/32", "arch/m68k/kernel/syscalls/syscall.tbl", None, 0, 0, 444),
    ("microblaze/32", "arch/microblaze/kernel/syscalls/syscall.tbl", None, 0, 0, 465),
    ("mips/n32", "arch/mips/kernel/syscalls/syscall_n32.tbl", None, 6000, 0, 400),
    ("mips/n64", "arch/mips/kernel/syscalls/syscall_n64.tbl", None, 5000, 0, 376),
    ("mips/o32", "arch/mips/kernel/syscalls/syscall_o32.tbl", None, 4000, 0, 446),
    ("nios2/32", "scripts/syscall.tbl", "common 32 nios2 time32 stat64 renameat rlimit", 0, 0, 348),
    ("openrisc/32", "scripts/syscall.tbl", "common 32 or1k time32 stat64 rlimit renameat", 0, 0, 348),
    ("parisc/32", "arch/parisc/kernel/syscalls/syscall.tbl", "common 32", 0, 0, 408),
    ("parisc/64", "arch/parisc/kernel/syscalls/syscall.tbl", "common 64", 0, 0, 387),
    ("powerpc/32", "arch/powerpc/kernel/syscalls/syscall.tbl", "common nospu 32", 0, 0, 453),
    ("powerpc/64", "arch/powerpc/kernel/syscalls/syscall.tbl", "common nospu 64", 0, 0, 425),
    ("powerpc/spu", "arch/powerpc/kernel/syscalls/syscall.tbl", "common spu", 0, 0, 337),
    ("riscv/32", "scripts/syscall.tbl", "common 32 riscv memfd_secret", 0, 0, 319),
    ("riscv/64", "scripts/syscall.tbl", "common 64 riscv rlimit memfd_secret", 0, 0, 329),
    ("s390/64", "arch/s390/kernel/syscalls/syscall.tbl", "common 64", 0, 0, 391),
    ("sh/32", "arch/sh/kernel/syscalls/syscall.tbl", None, 0, 0, 437),
    ("sparc/32", "arch/sparc/kernel/syscalls/syscall.tbl", "common 32", 0, 0, 442),
    ("sparc/64", "arch/sparc/kernel/syscalls/syscall.tbl", "common 64", 0, 0, 405),
    ("um/x86_32", "arch/x86/entry/syscalls/syscall_32.tbl", "i386", 0, 0, 462),
    ("um/x86_64", "arch/x86/entry/syscalls/syscall_64.tbl", "common 64", 0, 0, 386),
    ("x86/32", "arch/x86/entry/syscalls/syscall_32.tbl", "i386", 0, 0, 462),
    ("x86/64", "arch/x86/entry/syscalls/syscall_64.tbl", "common 64", 0, 0, 386),
    ("x86/x32", "arch/x86/entry/syscalls/syscall_64.tbl", "common x32", 0, 0x40000000, 375),
    ("xtensa/32", "arch/xtensa/kernel/syscalls/syscall.tbl", None, 0, 0, 418),
]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def jl(rows):
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


def lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def load_module(path, name, oid):
    check(ident(path.read_bytes())["git_blob"] == oid, "exact data module " + name)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def oracle_rows(raw, path, oid):
    records, offset = [], 0
    for number, physical in enumerate(raw.splitlines(keepends=True), 1):
        line = physical[:-1] if physical.endswith(b"\n") else physical
        words = line.split(b"#", 1)[0].split()
        if words:
            columns = [word.decode("ascii") for word in words]
            records.append({"source_path": path, "source_blob": oid,
                "source_line": number, "start_byte": offset, "end_byte": offset + len(line),
                "raw_b64": base64.b64encode(line).decode(), "columns": columns,
                "number": int(columns[0], 10), "abi_tag": columns[1], "name": columns[2],
                "native_entry": columns[3] if len(columns) > 3 else None,
                "compat_entry": columns[4] if len(columns) > 4 and columns[4] != "-" else None,
                "noreturn": len(columns) > 5 and columns[5] == "noreturn"})
        offset += len(physical)
    check(offset == len(raw), "whole physical table bytes")
    return records


def profile_oracle(raw_rows, spec):
    name, table, tag_string, addition, flag, total = spec
    tags = None if tag_string is None else tag_string.split()
    chosen = [row for row in raw_rows[table] if tags is None or row["abi_tag"] in tags]
    check(len(chosen) == total, "authored independent profile total " + name)
    output = []
    for row in chosen:
        number = row["number"] + addition + flag
        check(row["number"] < (flag or 2 ** 32), "nonoverlapping number flag")
        output.append({**row, "profile": name, "architecture": name.split("/")[0],
            "encoded_number": number, "dispatch_slot": row["number"],
            "declared_compat_or_native": row["compat_entry"] or row["native_entry"],
            "missing_entry_placeholder": "sys_ni_syscall" if row["native_entry"] is None else None,
            "implementation_status": "NOT_ASSESSED_BY_SOURCE_INVENTORY"})
    return output


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    check(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
          "isolated data-only invocation")
    root = args.root
    packed = (root / "sources.json.gz").read_bytes()
    source_raw = gzip.decompress(packed)
    check(ident(source_raw)["git_blob"] == BUNDLE, "whole immutable source bundle")
    bundle = json.loads(source_raw)
    check(bundle["linux_commit"] == COMMIT, "exact pinned Linux revision")
    entries = {row["path"]: row for row in bundle["entries"]}
    sources = {path: bundle["blobs"][row["oid"]].encode() for path, row in entries.items()}
    for path, raw in sources.items():
        check(ident(raw)["git_blob"] == entries[path]["oid"], "complete original source " + path)

    tree_path = root / "inputs/validation/linux-source-inventory-20261207/tracked-tree.ls-tree.z.xz"
    tree_packed = tree_path.read_bytes()
    check(ident(tree_packed)["git_blob"] == "12053d76eee5407ac9a44335a4c88ac22a1bf38f", "reuse qualified original compressed path ledger")
    tree_raw = lzma.decompress(tree_packed)
    check(len(tree_raw) == 9476661 and hashlib.sha256(tree_raw).hexdigest() == "b9671ea2819c78d69937c28e8847cd36a54383bd610dc2a9054148bd3f2ced35", "reuse qualified original raw path ledger")
    nodes = {}
    for record in tree_raw[:-1].split(b"\0"):
        prefix, path = record.split(b"\t", 1)
        mode, kind, oid = prefix.decode().split()
        nodes[path] = {"path": path.decode(), "mode": mode, "type": kind, "oid": oid}
    check(len(nodes) == 102365 and tree_raw.endswith(b"\0"), "old saved ledger shape only")
    for path, row in entries.items():
        check(row == nodes[path.encode()], "exact selected path mode/blob " + path)
    output = root / "output-03"
    report = json.loads((output / "report.json").read_bytes())
    check(report["linux_commit"] == COMMIT and report["inventory_complete"] is False and report["full_rewrite_complete"] is False, "unchanged global qualification boundary")
    for name, identity in report["files"].items():
        check(ident((output / name).read_bytes()) == identity, "whole output digest " + name)

    table_paths = sorted(path.decode() for path, row in nodes.items()
                         if row["type"] == "blob" and path.rsplit(b"/", 1)[-1].endswith(b".tbl")
                         and b"syscall" in path.rsplit(b"/", 1)[-1])
    check(len(table_paths) == 32 and all(path in sources for path in table_paths), "all syscall table leaf paths in saved ledger")
    raw_rows, targets, symbolic = {}, {}, []
    for path in table_paths:
        target = path
        if entries[path]["mode"] == "120000":
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), sources[path].decode()))
            check(target in sources and entries[target]["mode"] == "100644", "literal original link target")
            symbolic.append({"path": path, "raw_target": sources[path].decode(), "target": target})
        targets[path] = target
        raw_rows[path] = oracle_rows(sources[target], path, entries[target]["oid"])
    check(symbolic == [
        {"path": "arch/arm64/tools/syscall_64.tbl", "raw_target": "../../../scripts/syscall.tbl", "target": "scripts/syscall.tbl"},
        {"path": "tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl", "raw_target": "../../../../../scripts/syscall.tbl", "target": "tools/scripts/syscall.tbl"}], "both exact repository-only symlinks")
    expected_rows = [row for path in table_paths for row in raw_rows[path]]
    check(lines(output / "table-rows.jsonl") == expected_rows and len(expected_rows) == 14053,
          "independent complete table records/bytes/locations")

    expected_effective = [row for spec in PROFILES for row in profile_oracle(raw_rows, spec)]
    check(lines(output / "effective-rows.jsonl") == expected_effective and len(expected_effective) == 13453,
          "independent full effective numbering/name/native/compat/noreturn projections")
    profiles = json.loads((output / "profiles.json").read_bytes())
    check([p["id"] for p in profiles] == [p[0] for p in PROFILES], "all 34 profile routes")
    grouped = defaultdict(list)
    for row in expected_effective:
        grouped[row["profile"]].append(row)
    witnesses = 0
    for actual, spec in zip(profiles, PROFILES):
        name, table, tag_string, addition, flag, total = spec
        check((actual["table_path"], actual["abi_tags"], actual["number_addend"], actual["number_or_mask"], actual["rows"]) ==
              (table, None if tag_string is None else tag_string.split(), addition, flag, total), "exact independent profile selector " + name)
        expected = grouped[name]
        check(ident(jl(expected)) == actual["effective_rows"], "complete per-profile bytes " + name)
        check(actual["active_configuration_qualified"] is False and actual["abi_layout_or_register_behavior_qualified"] is False, "no ABI promotion")
        used = set(row["number"] for row in expected)
        missing = sorted(set(range(max(used) + 1)) - used)
        declared_missing = [n for a, b in actual["gap_ranges_end_exclusive"] for n in range(a, b)]
        check(missing == declared_missing, "complete gap ranges " + name)
        check(actual["declared_compat_overrides"] == sum(row["compat_entry"] is not None for row in expected), "compat count " + name)
        check(actual["noreturn"] == sum(row["noreturn"] for row in expected), "noreturn count " + name)
        for witness in actual["rule_witnesses"]:
            raw = sources[witness["path"]]
            check(ident(raw) == witness["source"], "whole selector witness source")
            for occurrence in witness["occurrences"]:
                start, end = occurrence["start_byte"], occurrence["end_byte"]
                check(base64.b64decode(occurrence["raw_b64"], validate=True) == raw[start:end] and raw.count(b"\n", 0, start) + 1 == occurrence["line"], "exact selector witness bytes/line")
                witnesses += 1
    check(Counter(row["abi_tag"] for row in grouped["x86/x32"]) == {"common": 339, "x32": 36}, "x32 common plus specific, never 36-only")
    coverage = {(row["source_blob"], row["source_line"]) for row in expected_effective}
    kernel_rows = [row for row in expected_rows if not row["source_path"].startswith("tools/")]
    check(all((row["source_blob"], row["source_line"]) in coverage for row in kernel_rows), "all actual kernel table rows represented by at least one profile")

    resolutions = lines(output / "table-resolutions.jsonl")
    check([row["path"] for row in resolutions] == table_paths, "all resolution records")
    for row in resolutions:
        path, target = row["path"], targets[row["path"]]
        check(row["content"] == ident(sources[target]) and row["resolution"]["target"]["path"] == target,
              "exact resolver target bytes")
        check(row["resolution"]["status"] == "RESOLVED" and row["rows"] == len(raw_rows[path]) and row["abi_tags"] == dict(Counter(r["abi_tag"] for r in raw_rows[path])), "complete resolution summary")
    mirrors = json.loads((output / "mirror-comparisons.json").read_bytes())
    divergent = []
    for pair in mirrors:
        a = {(row["number"], row["abi_tag"]): row["columns"] for row in raw_rows[pair["mirror"]]}
        b = {(row["number"], row["abi_tag"]): row["columns"] for row in raw_rows[pair["kernel_parent"]]}
        check(pair["only_in_kernel"] == [b[k] for k in sorted(b.keys()-a.keys())] and pair["only_in_mirror"] == [a[k] for k in sorted(a.keys()-b.keys())], "complete asymmetric mirror row differences")
        check(pair["different_columns"] == [{"key": list(k), "kernel": b[k], "mirror": a[k]} for k in sorted(a.keys() & b.keys()) if a[k] != b[k]], "complete shared-key mirror differences")
        if not pair["same_source_bytes"]:
            divergent.append(pair["mirror"])
    check(divergent == ["tools/perf/arch/alpha/entry/syscalls/syscall.tbl", "tools/perf/arch/arm64/entry/syscalls/syscall_32.tbl", "tools/perf/arch/parisc/entry/syscalls/syscall.tbl"], "three explicit divergent mirrors")
    declarations = lines(output / "header-declarations.jsonl")
    rules = lines(output / "build-rules.jsonl")
    for row in declarations + rules:
        raw = sources[row["source_path"]]
        check(row["source_blob"] == entries[row["source_path"]]["oid"] and base64.b64decode(row["raw_b64"], validate=True) == raw[row["start_byte"]:row["end_byte"]], "all declaration/rule original byte slices")
        check(raw.count(b"\n", 0, row["start_byte"]) + 1 == row["start_line"], "all declaration/rule original start lines")
    check(len(declarations) == 2299 and len(rules) == 245, "complete header/build ledger counts")
    check(b"#define __BITS_PER_LONG 64" in sources["arch/alpha/include/uapi/asm/bitsperlong.h"], "alpha generated 32 filename is not an ABI word-size claim")
    for width, names in (("32", ("sys_iopl", "sys_ioperm", "sys_vm86old", "sys_vm86")), ("64", ("sys_iopl", "sys_ioperm"))):
        raw = sources["arch/x86/um/sys_call_table_" + width + ".c"]
        check(all(("#define " + name + " sys_ni_syscall").encode() in raw for name in names), "UML raw handler overrides retained separately from numbered rows")

    # These finite controls exercise admitted data grammar and explicit failures.
    candidate = load_module(root / "source/linux_syscall_abi_inventory.py", "candidate_data_parser", PARSER)
    resolver = load_module(root / "source/linux_inventory_symlinks.py", "original_data_resolver", RESOLVER)
    controls = []

    def accepted(name, fn, expected):
        value = fn()
        check(value == expected, "positive control " + name)
        controls.append({"name": name, "expected": "ACCEPT", "status": "PASS"})

    def rejected(name, fn, diagnostic):
        try:
            fn()
        except ValueError as error:
            check(diagnostic in str(error), "specific rejection " + name + ": " + str(error))
            controls.append({"name": name, "expected": "REJECT", "diagnostic": str(error), "status": "PASS"})
        else:
            raise ValueError("mutation accepted: " + name)

    def table(raw):
        return candidate.parse_table(raw, "test.tbl", ident(raw)["git_blob"])

    accepted("comments_missing_handler_dash_and_noreturn", lambda: [(r["number"], r["native_entry"], r["compat_entry"], r["noreturn"]) for r in table(b"# header\n0 common zero\n1 common one sys_one -\n2 common two sys_two compat_two noreturn # note\n")], [(0, None, None, False), (1, "sys_one", None, False), (2, "sys_two", "compat_two", True)])
    accepted("independently_ordered_arch_specific_tags", lambda: [(r["number"], r["abi_tag"]) for r in table(b"244 arc a sys_a\n248 arc b sys_b\n244 csky c sys_c\n")], [(244, "arc"), (248, "arc"), (244, "csky")])
    for name, raw, diagnostic in [
        ("duplicate_same_number_tag", b"0 common a sys_a\n0 common b sys_b\n", "ordered unique"),
        ("decreasing_same_tag", b"2 common a sys_a\n1 common b sys_b\n", "ordered unique"),
        ("unrecognized_active_line", b"this is not a syscall\n", "recognized syscall"),
        ("negative_number", b"-1 common bad sys_bad\n", "recognized syscall"),
        ("noncanonical_leading_zero", b"01 common bad sys_bad\n", "recognized syscall"),
        ("hex_number_not_pinned_decimal_grammar", b"0x10 common bad sys_bad\n", "recognized syscall"),
        ("extra_column", b"0 common bad sys_bad - noreturn extra\n", "recognized syscall"),
        ("unknown_annotation", b"0 common bad sys_bad - returning\n", "exact noreturn"),
        ("native_handler_not_identifier", b"0 common bad sys-bad\n", "native handler"),
        ("compat_handler_not_identifier", b"0 common bad sys_bad bad.value\n", "compat handler"),
        ("number_limit", b"2147483648 common bad sys_bad\n", "ordered unique"),
        ("CR_table_rejected", b"0 common a sys_a\r\n", "NUL-free LF"),
        ("NUL_table_rejected", b"0 common a sys_a\0\n", "NUL-free LF"),
        ("empty_table", b"# comments only\n", "nonempty syscall"),
    ]:
        rejected(name, lambda raw=raw: table(raw), diagnostic)
    profile = {"id": "test/32", "architecture": "test", "abi_tags": ["common", "32"], "number_addend": 0, "number_or_mask": 0}
    accepted("cross_tag_same_number_not_selected", lambda: len(candidate.project(table(b"0 common a sys_a\n0 other b sys_b\n"), profile)), 1)
    for name, raw in [("selected_number_collision", b"0 common a sys_a\n0 32 b sys_b\n"),
                      ("selected_name_collision", b"0 common same sys_a\n1 32 same sys_b\n"),
                      ("selected_order_violation", b"1 common a sys_a\n0 32 b sys_b\n")]:
        rejected(name, lambda raw=raw: candidate.project(table(raw), profile), "effective dispatch order/number/name collision")
    rejected("x32_flag_overlap", lambda: candidate.project(table(b"1073741824 common a sys_a\n"), {**profile, "number_or_mask": 0x40000000}), "source-number/flag collision")
    rejected("encoded_u32_overflow", lambda: candidate.project(table(b"1 common a sys_a\n"), {**profile, "number_addend": 0xFFFFFFFF}), "effective dispatch")
    rejected("empty_profile", lambda: candidate.project(table(b"0 other a sys_a\n"), profile), "nonempty effective")
    broken = dict(sources); broken["arch/x86/entry/syscalls/Makefile"] = broken["arch/x86/entry/syscalls/Makefile"].replace(b"abis := common,x32", b"abis := x32")
    rejected("x32_common_omission", lambda: candidate.derive_profiles(broken), "x32 must inherit common rows")
    broken = dict(sources); broken["arch/arc/kernel/Makefile.syscalls"] += b"syscalltbl = $(shell false)\n"
    rejected("unsupported_computed_table_rule", lambda: candidate.derive_profiles(broken), "known literal table substitution")

    accepted("make_logical_continuation", lambda: [(r["name"], r["value"]) for r in candidate.assignment_lines(b"syscall_abis_32 += common " + bytes([92, 10]) + b" 32\n")], [("syscall_abis_32", "common   32")])
    accepted("make_target_assignment", lambda: candidate.assignment_lines(b"$(uapi)/unistd_x32.h: abis := common,x32\n")[0]["name"], "$(uapi)/unistd_x32.h: abis")
    rejected("unterminated_make_continuation", lambda: candidate.assignment_lines(b"syscall_abis_32 += common \\"), "unterminated Make")
    sample = b"/* #define HIDDEN 1 */\n#if FOO\n#define __NR_real " + bytes([92, 10]) + b" 3 // retained value\n#else\n__SYSCALL(4, sys_other)\n#endif\n"
    accepted("header_comments_splices_and_conditions", lambda: [(r["directive"], r["operand"]) for r in candidate.header_directives(sample, "test.h", ident(sample)["git_blob"])], [("if", "FOO"), ("define", "__NR_real  3"), ("else", ""), ("SYSCALL_MACRO_INVOCATION", "__SYSCALL(4, sys_other)"), ("endif", "")])
    for name, raw, diagnostic in [("unclosed_header_comment", b"/* x", "complete C comment"),
                                  ("unclosed_quoted_token", b'#define X "oops\n', "complete quoted"),
                                  ("unclosed_condition", b"#if X\n", "complete header"),
                                  ("extra_endif", b"#endif\n", "matched conditional"),
                                  ("else_without_if", b"#else\n", "ordered conditional"),
                                  ("elif_after_else", b"#if X\n#else\n#elif Y\n#endif\n", "ordered conditional")]:
        rejected(name, lambda raw=raw: candidate.header_directives(raw, "test.h", ident(raw)["git_blob"]), diagnostic)
    broken_bundle = copy.deepcopy(bundle); broken_bundle["entries"].pop()
    rejected("missing_selected_source_path", lambda: candidate.source_bundle(broken_bundle, nodes), "complete exact source selector")
    broken_bundle = copy.deepcopy(bundle); broken_bundle["entries"][0]["mode"] = "100755"
    rejected("source_mode_mismatch", lambda: candidate.source_bundle(broken_bundle, nodes), "source path mode/OID")
    broken_bundle = copy.deepcopy(bundle); key = next(iter(broken_bundle["blobs"])); broken_bundle["blobs"][key] += "\n"
    rejected("source_full_byte_mismatch", lambda: candidate.source_bundle(broken_bundle, nodes), "entire immutable source")
    broken_bundle = copy.deepcopy(bundle); broken_bundle["blobs"]["0" * 40] = ""
    rejected("extra_unattributed_blob", lambda: candidate.source_bundle(broken_bundle, nodes), "exact unique source")
    rejected("old_tree_compressed_mutation", lambda: candidate.old_tree(tree_packed[:-1] + bytes([tree_packed[-1] ^ 1])), "exact previously qualified")

    def resolution_status(target, data=b"0 common ok sys_ok\n", cycle=False):
        regular = {"path": "table.tbl", "mode": "100644", "type": "blob", "oid": ident(data)["git_blob"], "size": len(data)}
        link = {"path": "link.tbl", "mode": "120000", "type": "blob", "oid": ident(target)["git_blob"], "size": len(target)}
        objects = {regular["oid"]: data, link["oid"]: target}
        rr = resolver.GitBlobResolver({b"table.tbl": regular, b"link.tbl": link}, {}, objects.__getitem__)
        return rr.resolve(b"link.tbl")["status"]

    for name, target, status in [("regular_repository_link", b"table.tbl", "RESOLVED"),
                                 ("absolute_link", b"/table.tbl", "REPOSITORY_ESCAPE"),
                                 ("parent_escape", b"../table.tbl", "REPOSITORY_ESCAPE"),
                                 ("link_cycle", b"link.tbl", "CYCLE"),
                                 ("missing_link_target", b"missing.tbl", "MISSING_TARGET"),
                                 ("NUL_link_target", b"table.tbl\0", "INVALID_TARGET")]:
        accepted(name, lambda target=target: resolution_status(target), status)

    result = {"schema": "heptakernel.linux-syscall-abi-data-oracle.v1", "status": "PASS",
        "linux_commit": COMMIT, "parser": ident((root / "source/linux_syscall_abi_inventory.py").read_bytes()),
        "original_resolver": ident((root / "source/linux_inventory_symlinks.py").read_bytes()),
        "source_bundle_raw": ident(source_raw), "original_report": ident((output / "report.json").read_bytes()),
        "positive_saved_data": {"architectures": len(ARCHES), "source_paths": len(entries), "unique_source_blobs": len(bundle["blobs"]),
            "tables": len(table_paths), "complete_table_rows": len(expected_rows), "profiles": len(PROFILES),
            "complete_effective_rows": len(expected_effective), "all_kernel_rows_covered": True,
            "selector_witness_occurrences": witnesses, "header_declarations": len(declarations), "build_rules": len(rules),
            "symlinks": symbolic, "divergent_tools_mirrors": divergent,
            "x32_rows": {"common": 339, "specific": 36, "effective": 375}},
        "controls": controls, "control_count": len(controls),
        "negative_rejection_count": sum(r["expected"] == "REJECT" for r in controls),
        "positive_control_count": sum(r["expected"] == "ACCEPT" for r in controls),
        "scope": "Complete saved-source/data comparison plus finite ordinary data-function controls. No Linux generator or ABI runtime executed.",
        "subject_executions": 0, "new_tree_enumerations": 0, "tree_reconstructions": 0,
        "kconfig_executions": 0, "compiler_executions": 0, "native_executions": 0, "guest_executions": 0,
        "inventory_complete": False, "full_rewrite_complete": False}
    check(not args.output.exists(), "fresh oracle report")
    args.output.write_bytes(serial(result)); args.output.chmod(0o600)
    print(json.dumps({k: result[k] for k in ("status", "control_count", "negative_rejection_count", "positive_control_count", "subject_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
