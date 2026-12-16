#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only qualification of the frozen mlock-future scalar, with effect 8.

This dedicated checker does not change the effect-0 scalar checker or wrappers.
Only the locked original scalar compiler and a static linker may run in build().
No produced object, analysis ELF, native prelink entry, library or guest is run.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
from types import MappingProxyType

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
CHECKER_SOURCE = "tools/check_linux_mlock_future_compile.py"
SHARED_SOURCE = "tools/hia_linux_scalar_compile.py"
SHARED_SHA256 = "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
SHARED_GIT_BLOB = "038dbfc4f29edbac9016a25a4f3d798b3ed589d7"
SHARED_PATH = ROOT / SHARED_SOURCE
CHECKER_PATH = ROOT / CHECKER_SOURCE
if Path(__file__).resolve() != CHECKER_PATH:
    raise SystemExit("fixed mlock checker path required")
for _path in (CHECKER_PATH, SHARED_PATH):
    if _path.is_symlink() or not stat.S_ISREG(_path.stat().st_mode):
        raise SystemExit("regular project Python source required")
CHECKER_BYTES = CHECKER_PATH.read_bytes()
SHARED_BYTES = SHARED_PATH.read_bytes()
if hashlib.sha256(SHARED_BYTES).hexdigest() != SHARED_SHA256:
    raise SystemExit("frozen pure scalar helper identity")
if hashlib.sha1(b"blob " + str(len(SHARED_BYTES)).encode("ascii") +
                b"\0" + SHARED_BYTES).hexdigest() != SHARED_GIT_BLOB:
    raise SystemExit("frozen pure scalar helper Git identity")
_shared_spec = importlib.util.spec_from_file_location(
    "linux_mlock_future_frozen_scalar_helpers", SHARED_PATH)
if _shared_spec is None:
    raise SystemExit("fixed scalar helper module specification")
shared = importlib.util.module_from_spec(_shared_spec)
sys.modules[_shared_spec.name] = shared
exec(compile(SHARED_BYTES, str(SHARED_PATH), "exec", dont_inherit=True, optimize=0),
     shared.__dict__)

# These shared functions only parse, hash, copy and reread data. In particular,
# shared.build(), FrozenComponent and its effect-0 matcher are never called.
need = shared.need
sha = shared.sha
git_blob = shared.git_blob
file_bytes = shared.file_bytes
identity = shared.identity
inventory_tree = shared.inventory_tree
copy_snapshot = shared.copy_snapshot
json_write = shared.json_write
parse_elf = shared.parse_elf
ELF_HEADER = shared.ELF_HEADER
SECTION = shared.SECTION
SYMBOL = shared.SYMBOL
NAMES = shared.NAMES
need(shared.ROOT == ROOT, "shared helper repository root")

SOURCE = "src/linux_mlock_future.hepta"
ABI = "compatibility/linux-mlock-future-abi.json"
PROOF = "compatibility/linux-mlock-future-static-proof.json"
WORKFLOW = ".github/workflows/native-hia-linux-mlock-future.yml"
EXPORT = "native_linux_mlock_future_ok"
ARITY = 5
EFFECTS = 8
SOURCE_BYTES = 1860
SOURCE_SHA256 = "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809"
COMPILER_SHA = "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
FROZEN_INPUTS = MappingProxyType(dict(shared.COMMON_FROZEN, **{
    SHARED_SOURCE: SHARED_GIT_BLOB,
    SOURCE: "9f4291f389b4ef43ab6adf2f95141641c8c5fd92",
    ABI: "7f3818b1039315042cb05cd51270f3a2cfcb6116",
    PROOF: "1c0fd09525f097a8171c3f091ad39184739331cd",
    "tools/author_linux_mlock_future.py": "507618b6412ce0081324a4c90c2ead9b7518e648",
    "docs/linux-mlock-future.md": "896bd79ab836f939fb243b4a7a4d64818163548f",
}))
SOURCE_STRUCTURE = dict(functions=1, blocks=6, value_instructions=15,
    terminators=6, total_instructions=21, imports=0, calls=0,
    memory_operations=0, effects=["trap"], maximum_source_path_instructions=19)
NO_EXECUTION = dict(shared.NO_EXECUTION,
    capability_authentication_performed=False, vm_locked_authentication_performed=False,
    mm_owner_implemented=False, resource_limit_owner_implemented=False,
    locked_vm_accounting_updated=False, concurrent_snapshot_qualified=False,
    page_population_performed=False, check_brk_limits_implemented=False,
    get_unmapped_area_implemented=False, syscall_12_qualified=False,
    native_trap_behavior_qualified=False)


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON member: " + str(key))
        result[key] = value
    return result


def read_json(path):
    return json.loads(file_bytes(path), object_pairs_hook=unique_json)


def source_paths():
    return [ROOT / path for path in sorted({*FROZEN_INPUTS, CHECKER_SOURCE, WORKFLOW})]


EXPECTED_SOURCE_LINES = (
    "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf",
    "exports(native_linux_mlock_future_ok)",
    "fn native_linux_mlock_future_ok(is_vma_locked:u64,cap_ipc_lock:u64,bytes:u64,locked_vm_pages:u64,memlock_soft_bytes:u64) -> (u64) effects(trap) entry(begin)",
    "block begin(is_vma_locked:u64,cap_ipc_lock:u64,bytes:u64,locked_vm_pages:u64,memlock_soft_bytes:u64)",
    "  encoding_one:u64 = const() {\"value\":1}",
    "  locked_is_boolean:bool = compare.le(is_vma_locked,encoding_one)",
    "  cap_is_boolean:bool = compare.le(cap_ipc_lock,encoding_one)",
    "  encoding_valid:bool = bool.and(locked_is_boolean,cap_is_boolean)",
    "  branch encoding_valid locked_state(is_vma_locked,cap_ipc_lock,bytes,locked_vm_pages,memlock_soft_bytes) denied()",
    "block locked_state(checked_locked:u64,checked_cap:u64,checked_bytes:u64,checked_pages:u64,checked_limit:u64)",
    "  locked_zero:u64 = const() {\"value\":0}",
    "  is_unlocked:bool = compare.eq(checked_locked,locked_zero)",
    "  branch is_unlocked allowed() capability(checked_cap,checked_bytes,checked_pages,checked_limit)",
    "block capability(locked_cap:u64,locked_bytes:u64,locked_pages:u64,locked_limit:u64)",
    "  cap_one:u64 = const() {\"value\":1}",
    "  cap_permitted:bool = compare.eq(locked_cap,cap_one)",
    "  branch cap_permitted allowed() budget(locked_bytes,locked_pages,locked_limit)",
    "block budget(budget_bytes:u64,budget_locked_pages:u64,budget_limit_bytes:u64)",
    "  page_shift:u64 = const() {\"value\":12}",
    "  requested_pages:u64 = int.shr.checked(budget_bytes,page_shift)",
    "  total_locked_pages:u64 = int.add.wrap(requested_pages,budget_locked_pages)",
    "  limit_pages:u64 = int.shr.checked(budget_limit_bytes,page_shift)",
    "  within_limit:bool = compare.le(total_locked_pages,limit_pages)",
    "  branch within_limit allowed() denied()",
    "block allowed()",
    "  allowed_result:u64 = const() {\"value\":1}",
    "  ret(allowed_result)",
    "block denied()",
    "  denied_result:u64 = const() {\"value\":0}",
    "  ret(denied_result)",
    "end",
)


def audit_fixed_source(raw, abi, proof):
    """Read the closed source shape; this is not an HIA evaluator or CPU proof."""
    need(raw.endswith(b"\n") and b"\r" not in raw and b"\n\n" not in raw,
         "canonical nonblank LF source")
    lines = raw.decode("ascii").splitlines()
    need(lines == list(EXPECTED_SOURCE_LINES), "exact reviewed source statements")
    value_pattern = re.compile(
        r"  ([a-z][a-z0-9_]*):(u64|bool) = ([a-z][a-z0-9.]*)\(([^()]*)\)(?: (\{.*\}))?")
    operators = Counter()
    checked_shifts = []
    blocks = []
    terminators = 0
    current = None
    count_literal = None
    for line in lines[3:-1]:
        if line.startswith("block "):
            current = line[6:].split("(", 1)[0]
            need(current not in blocks, "duplicate source block")
            blocks.append(current)
            continue
        need(current is not None, "instruction outside source block")
        if line.startswith("  branch ") or line.startswith("  ret("):
            terminators += 1
            continue
        match = value_pattern.fullmatch(line)
        need(match is not None, "unrecognized source statement")
        name, result_type, operation, arguments, attributes = match.groups()
        operators[operation] += 1
        if name == "page_shift":
            need(current == "budget" and result_type == "u64" and
                 operation == "const" and arguments == "", "literal shift definition")
            constant = json.loads(attributes, object_pairs_hook=unique_json)
            need(constant == {"value": 12}, "fixed shift count")
            count_literal = constant["value"]
        if operation == "int.shr.checked":
            values = arguments.split(",")
            need(current == "budget" and result_type == "u64" and
                 len(values) == 2 and values[1] == "page_shift", "closed checked shift")
            checked_shifts.append(dict(block=current, input=values[0], result=name,
                count_operand=values[1], count=12, width=64, effect=8))
    expected_operators = {
        "const": 6, "compare.le": 3, "compare.eq": 2, "bool.and": 1,
        "int.shr.checked": 2, "int.add.wrap": 1,
    }
    need(dict(operators) == expected_operators, "fixed operator multiset")
    need(blocks == ["begin", "locked_state", "capability", "budget", "allowed", "denied"],
         "fixed block order")
    need(terminators == 6 and sum(operators.values()) == 15, "instruction counts")
    need(count_literal == 12 and 0 <= count_literal < 64, "source shift-count bound")
    expected_shifts = [
        dict(block="budget", input="budget_bytes", result="requested_pages",
             count_operand="page_shift", count=12, width=64, effect=8),
        dict(block="budget", input="budget_limit_bytes", result="limit_pages",
             count_operand="page_shift", count=12, width=64, effect=8),
    ]
    need(checked_shifts == expected_shifts, "two fixed checked-shift operands")
    need(proof["source_structure"] == proof["source_graph"]["structure"] ==
         SOURCE_STRUCTURE, "source structure proof")
    graph = proof["source_graph"]
    need(graph["checked_shifts"] == checked_shifts, "shift proof binding")
    need(graph["all_blocks_reachable"] is True and
         graph["all_operands_and_edges_type_checked"] is True and
         graph["loops"] == graph["source_instructions_evaluated"] == 0,
         "frozen source graph scope")
    need(len(graph["edges"]) == 8 and len(graph["paths"]) == 5 and
         sorted(row["instructions"] for row in graph["paths"]) == [7, 10, 13, 19, 19],
         "frozen acyclic source paths")
    need(abi["checked_shift_contract"] == {
        "count": 2, "declared_effect": "trap", "direction": "logical right",
        "effect_bit": 8, "fixed_count": 12, "fixed_count_is_below_width": True,
        "native_trap_behavior_qualified": False, "operand_type": "u64",
        "operation": "int.shr.checked",
        "trap_unreachable_under_declared_source_semantics": True, "width": 64,
    }, "declared checked-shift contract")
    return dict(
        source_sha256=sha(raw), exact_fixed_source_statements_compared=True,
        source_structure=dict(SOURCE_STRUCTURE), operator_counts=expected_operators,
        checked_shifts=checked_shifts, declared_effect_mask=8,
        shift_count_trap_unreachable_at_source=True,
        shift_count_reason="Both checked logical-right shifts use literal u64 12; 0 <= 12 < 64.",
        capability_authentication_performed=False,
        boolean_encoding_validation_only=True, no_infinity_shortcut=True,
        unsigned_page_addition_wraps=True, shift_before_add=True,
        source_instructions_evaluated=0, native_trap_behavior_qualified=False,
        native_instruction_semantics_qualified=False,
    )


def source_binding():
    rows = {}
    for path in source_paths():
        relative = path.relative_to(ROOT).as_posix()
        row = identity(path)
        if relative in FROZEN_INPUTS:
            need(row["git_blob"] == FROZEN_INPUTS[relative],
                 "reviewed input changed: " + relative)
        rows[relative] = row
    need(len(rows) == 13, "complete closed source inventory")
    need(file_bytes(CHECKER_PATH) == CHECKER_BYTES, "checker source changed after entry")
    need(file_bytes(SHARED_PATH) == SHARED_BYTES, "executed shared source changed")
    raw = file_bytes(ROOT / SOURCE)
    need(len(raw) == SOURCE_BYTES and sha(raw) == SOURCE_SHA256, "source identity")
    abi, proof = read_json(ROOT / ABI), read_json(ROOT / PROOF)
    lock = read_json(ROOT / "compatibility/hia-link-scalar-toolchain-lock.json")
    linux = read_json(ROOT / "compatibility/linux-source-lock.json")
    need(abi["schema"] == "heptakernel.linux-mlock-future-abi.v1", "ABI schema")
    need(abi["source"] == SOURCE and abi["source_sha256"] == SOURCE_SHA256, "ABI source")
    need(abi["profile"] == lock["profile"] == "hepta.hia.program.link-scalar.v1", "profile")
    need(abi["exports"] == [EXPORT] and abi["imports"] == abi["memory_roots"] == [],
         "closed scalar export")
    need(abi["effects"] == ["trap"], "explicit trap effect required")
    need([(row["name"], row["type"]) for row in abi["parameters"]] == [
        ("is_vma_locked", "u64"), ("cap_ipc_lock", "u64"), ("bytes", "u64"),
        ("locked_vm_pages", "u64"), ("memlock_soft_bytes", "u64")], "ordered scalar types")
    need(abi["result"] == "u64" and abi["machine_argument_words"] == ARITY and
         lock["public_parameters"].startswith("0..6"), "five scalar words")
    need(abi["calling_convention"]["arguments"] == ["rdi", "rsi", "rdx", "rcx", "r8"] and
         abi["calling_convention"]["result"] == "rax" and
         abi["calling_convention"]["c_bool_abi_identity_claimed"] is False and
         abi["calling_convention"]["linux_errno_result"] is False, "numeric u64 ABI scope")
    need(abi["compiler_contract"]["compiler_sha256"] == lock["compiler_sha256"] ==
         COMPILER_SHA, "original compiler lock")
    need(abi["compiler_contract"]["compiler_or_lock_modified"] is False,
         "original compiler contract")
    need(proof["schema"] == "heptakernel.linux-mlock-future-static-proof.v1" and
         proof["source"] == SOURCE and proof["source_sha256"] == SOURCE_SHA256 and
         proof["abi"] == ABI and proof["abi_sha256"] == sha(file_bytes(ROOT / ABI)),
         "source proof binding")
    need(abi["linux_basis"]["commit"] == linux["linux"]["commit"] == LINUX_COMMIT,
         "Linux baseline")
    expected_metadata = dict(
        expected_section_bytes=352, exports=[dict(call_sites=0, effects=8, kind=2,
            name=EXPORT, parameters=["u64"] * ARITY, result="u64")],
        imports=[], magic="HIALNK01", record_count=1, record_stride=320,
        section=".hia.abi", status="EXPECTED_FROM_RELEASED_CONTRACT_NOT_OBSERVED", version=1)
    need(abi["metadata"] == expected_metadata, "expected full effect-8 metadata")
    dependency_paths = [
        "compatibility/hia-link-scalar-toolchain-lock.json",
        "compatibility/linux-source-lock.json", "tools/hia_link_scalar_overlay.py",
        "docs/native-hia-scalar-link.md",
    ]
    dependencies = [{key: rows[path][key] for key in ("bytes", "git_blob", "sha256")}
                    | {"path": path} for path in dependency_paths]
    need(abi["source_inputs"] == proof["source_inputs"] == dependencies,
         "all frozen source dependencies")
    facts = abi["boolean_fact_contract"]
    need(facts["canonical_values"] == [0, 1] and facts["noncanonical_result"] == 0 and
         facts["authority_required_before_use"] is True and
         facts["encoding_validation_authenticates_permission"] is False and
         facts["encoding_validation_authenticates_vma_state"] is False,
         "fact encoding is not authority")
    numeric = abi["numeric_contract"]
    need(numeric["page_shift"] == 12 and numeric["word_bits"] == 64 and
         numeric["shift_before_add"] is True and numeric["infinity_shortcut"] is False and
         numeric["overflow_refusal"] is False and numeric["round_up"] is False and
         numeric["saturation"] is False, "frozen page arithmetic relation")
    need(proof["native_compilations"] == proof["native_libraries_loaded"] ==
         proof["subject_entries_executed"] == 0 and proof["runtime_activation"] is False,
         "source proof is not execution qualification")
    need(abi["qualification"] == proof["qualification"], "source qualification scope")
    for name in ("capability_authentication_performed", "vm_locked_authentication_performed",
                 "runtime_activation", "native_compilation", "check_brk_limits_implemented",
                 "get_unmapped_area_implemented", "syscall_12_qualified",
                 "full_runtime_stack_qualified", "full_hia_rewrite_complete"):
        need(abi["qualification"][name] is False, "source-only qualification: " + name)
    return rows, raw, audit_fixed_source(raw, abi, proof)


def inspect_object(raw):
    """Check the complete closed-one-export layout of the locked producer."""
    obj = parse_elf(raw)
    sections = obj["sections"]
    need(list(sections) == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                           ".note.GNU-stack", ".rela.text", ".hia.abi"], "canonical sections")
    text = sections[".text"]["data"]
    need(text, "empty text")
    symbols_at = (64 + len(text) + 7) & ~7
    strings = b"\0" + EXPORT.encode("ascii") + b"\0"
    strings_at = symbols_at + 72
    names_at = strings_at + len(strings)
    abi_at = (names_at + len(NAMES) + 7) & ~7
    headers_at = abi_at + 352
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + b"\0" * 9,
        1, 62, 1, 0, 0, headers_at, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header, "canonical ELF header")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, len(text), 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(NAMES), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, abi_at, 0, 2, 1, 8, 24),
        (60, 1, 0, 0, abi_at, 352, 0, 0, 8, 0),
    ]
    need(obj["rows"] == expected_rows, "canonical section fields")
    need(raw[64 + len(text):symbols_at] == b"\0" * (symbols_at - 64 - len(text)), "text padding")
    need(raw[names_at + len(NAMES):abi_at] == b"\0" * (abi_at - names_at - len(NAMES)), "metadata padding")
    need(sections[".strtab"]["data"] == strings and sections[".shstrtab"]["data"] == NAMES, "canonical string tables")
    symbols_raw = sections[".symtab"]["data"]
    need(symbols_raw[:48] == b"\0" * 24 + SYMBOL.pack(0, 3, 0, 1, 0, 0), "canonical local symbols")
    name, info, other, section, value, size = SYMBOL.unpack_from(symbols_raw, 48)
    need((name, info, other, section) == (1, 18, 0, 1), "single export symbol")
    need(size > 0 and value <= len(text) and size <= len(text) - value, "export text span")
    metadata = sections[".hia.abi"]["data"]
    record = struct.pack("<5Q", 2, len(EXPORT), ARITY, 1, EFFECTS)
    record += struct.pack("<16Q", *([1] * ARITY + [0] * (16 - ARITY)))
    record += EXPORT.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 0)
    expected_metadata = b"HIALNK01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete scalar ABI metadata")
    return obj, dict(magic="HIALNK01", version=1, records=1, metadata_bytes=352,
        export=EXPORT, kind=2, parameters=[1] * ARITY, result=1, effects=EFFECTS,
        symbol_index=2, source_call_sites=0, imports=0, external_relocations=0,
        complete_metadata_compared=True, complete_canonical_object_layout_checked=True,
        text_bytes=len(text), text_sha256=sha(text), metadata_sha256=sha(metadata),
        export_offset=value, export_bytes=size)


def inspect_link(original, raw):
    linked = parse_elf(raw)
    h, sections = linked["header"], linked["sections"]
    need(h[1] == 3 and h[4] == 0 and h[7] == 0, "analysis ELF type/entry")
    need(h[10] > 0 and h[9] == 56 and h[5] + 56 * h[10] <= len(raw), "program headers")
    stacks = []
    for index in range(h[10]):
        segment = struct.unpack_from("<IIQQQQQQ", raw, h[5] + index * 56)
        need(segment[2] <= len(raw) and segment[5] <= len(raw) - segment[2], "segment file bounds")
        need(segment[5] <= segment[6], "segment file/memory sizes")
        if segment[0] == 0x6474e551:
            stacks.append(segment)
            need(segment[1] & 1 == 0, "executable GNU stack")
    need(len(stacks) == 1, "one GNU stack declaration")
    for name, section in sections.items():
        row = section["row"]
        if row[2] & 4:
            need(name == ".text", "unexpected executable section")
        if row[1] in (4, 9):
            need(row[5] == 0, "unexpected linked relocation")
        if row[1] == 6:
            need(row[5] % 16 == 0, "dynamic table stride")
            for at in range(0, row[5], 16):
                tag, value = struct.unpack_from("<qQ", section["data"], at)
                need(tag not in (1, 12, 13, 25, 26, 32), "dynamic dependency or hook")
    original_text = original["sections"][".text"]["data"]
    original_abi = original["sections"][".hia.abi"]["data"]
    need(sections[".text"]["data"] == original_text, "whole linked text differs")
    need(sections[".hia.abi"]["data"] == original_abi, "whole linked ABI differs")
    exports = []
    for table_name, symbols in linked["symbols"].items():
        for index, symbol in enumerate(symbols):
            if index:
                need(symbol["section"] != 0, "undefined linked symbol")
            if symbol["name"] == EXPORT:
                need(symbol["info"] == 18 and symbol["other"] == 0, "linked export binding")
                need(symbol["section"] == sections[".text"]["index"], "linked export section")
                original_symbol = original["symbols"][".symtab"][2]
                need(symbol["value"] == sections[".text"]["address"] + original_symbol["value"], "linked export address")
                need(symbol["size"] == original_symbol["size"], "linked export size")
                exports.append(table_name)
    need(sorted(exports) == [".dynsym", ".symtab"], "linked export tables")
    return dict(
        original_complete_text_bytes=len(original_text),
        original_complete_text_sha256=sha(original_text),
        linked_complete_text_sha256=sha(sections[".text"]["data"]),
        complete_text_identical=True, complete_abi_identical=True,
        complete_abi_bytes=len(original_abi), complete_abi_sha256=sha(original_abi),
        permitted_text_relocation_changes=0, undefined_symbols=[],
        external_runtime_dependencies=[], elf_type="ET_DYN",
        entry_address=0, exported_symbol=EXPORT,
        original_export_offset=original["symbols"][".symtab"][2]["value"],
        linked_export_address=sections[".text"]["address"] + original["symbols"][".symtab"][2]["value"],
        nonexecutable_stack=True, subject_image_loaded=False,
    )


def command(output, label, argv, report, *, stdin=None, env=None):
    """Run a compiler/linker tool, retaining its original output on failure."""
    row = dict(label=label, argv=list(map(str, argv)), cwd=str(output),
               environment=env, stdin_sha256=None if stdin is None else sha(stdin),
               stdin_bytes=0 if stdin is None else len(stdin), started=False)
    report.setdefault("commands", []).append(row)
    try:
        row["started"] = True
        done = subprocess.run(row["argv"], input=stdin, cwd=output, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        stdout, stderr = done.stdout, done.stderr
        row["exit_code"] = done.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
        row["timed_out"] = True
        row["exit_code"] = None
    except OSError:
        row["started"] = False
        raise
    (output / (label + ".stdout")).write_bytes(stdout)
    (output / (label + ".stderr")).write_bytes(stderr)
    row["stdout"] = identity(output / (label + ".stdout"))
    row["stderr"] = identity(output / (label + ".stderr"))
    need(row["exit_code"] == 0, label + " failed; original output retained")
    return stdout, row


def build(output, scalar_directory, report):
    output = Path(output).resolve()
    scalar_directory = Path(scalar_directory).resolve(strict=True)
    need(not output.exists(), "output must be a fresh directory")
    need(not output.is_relative_to(scalar_directory) and not scalar_directory.is_relative_to(output),
         "output overlaps scalar compiler directory")
    output.mkdir(parents=True, exist_ok=False)
    report["output"] = str(output)
    sources, source, source_contract = source_binding()
    report["source_inputs"] = sources
    report["source_contract"] = source_contract
    report["source_input_paths"] = list(sources)
    need(sources[SHARED_SOURCE]["path"] == str(SHARED_PATH), "shared checker source path")
    need(sources[CHECKER_SOURCE]["path"] == str(CHECKER_PATH), "component wrapper source path")
    compiler_inputs = inventory_tree(scalar_directory)
    need(compiler_inputs, "empty compiler inventory")
    report["compiler_inputs"] = compiler_inputs
    report["scalar_compiler_directory"] = str(scalar_directory)
    bootstrap_path = ROOT / "tools/bootstrap_hia_link_scalar.py"
    bootstrap_raw = file_bytes(bootstrap_path)
    need(sha(bootstrap_raw) == sources["tools/bootstrap_hia_link_scalar.py"]["sha256"],
         "bootstrap execution bytes differ from frozen source")
    spec = importlib.util.spec_from_file_location(
        "linux_mlock_future_locked_bootstrap", bootstrap_path)
    need(git_blob(bootstrap_raw) == FROZEN_INPUTS["tools/bootstrap_hia_link_scalar.py"],
         "bootstrap raw Git identity")
    need(spec is not None, "bootstrap module specification")
    bootstrap = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bootstrap
    exec(compile(bootstrap_raw, str(bootstrap_path), "exec", dont_inherit=True, optimize=0),
         bootstrap.__dict__)
    report["bootstrap_source_execution"] = dict(
        path=str(bootstrap_path), sha256=sha(bootstrap_raw),
        git_blob=git_blob(bootstrap_raw), mode="verified-python-source-bytes",
        bytecode_cache_used=False)
    report["verified_project_python_module_sources"] = {
        SHARED_SOURCE: dict(path=str(SHARED_PATH), bytes=len(SHARED_BYTES),
            sha256=sha(SHARED_BYTES), git_blob=git_blob(SHARED_BYTES),
            mode="verified-python-source-bytes", bytecode_cache_used=False),
        "tools/bootstrap_hia_link_scalar.py": dict(
            report["bootstrap_source_execution"], bytes=len(bootstrap_raw)),
    }
    report["project_dependency_modules_loaded_from_verified_bytes"] = True
    report["compiler_qualification"] = bootstrap.validate_compiler(scalar_directory)
    compiler = scalar_directory / "compiler-rebuilt-2"
    need(identity(compiler)["sha256"] == COMPILER_SHA and identity(compiler)["bytes"] == 762835,
         "qualified scalar compiler")
    need(report["compiler_qualification"]["compiler_sha256"] == COMPILER_SHA, "bootstrap compiler identity")
    linker_name = shutil.which("ld")
    need(linker_name is not None, "ld unavailable")
    linker = Path(linker_name).resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    tools = dict(scalar_compiler=identity(compiler), linker=identity(linker), python=identity(python))
    report["tools"] = tools
    report["host_runtime"] = dict(python_version=sys.version,
        platform=sys.platform, compiler_environment=dict(PATH=""),
        tool_runtime_is_external_to_subject=True)
    report["source_snapshots"] = {}
    for relative, row in sources.items():
        saved = copy_snapshot(row["path"], output / "inputs/source" / relative)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "source snapshot identity")
        report["source_snapshots"][relative] = saved
    report["compiler_snapshots"] = {}
    for relative, row in compiler_inputs.items():
        saved = copy_snapshot(row["path"], output / "inputs/scalar-compiler" / relative)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "compiler snapshot identity")
        report["compiler_snapshots"][relative] = saved
    report["tool_snapshots"] = {}
    for name, row in tools.items():
        saved = copy_snapshot(row["path"], output / "inputs/tools" / name)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "tool snapshot identity")
        report["tool_snapshots"][name] = saved
    compiled = []
    report["compile_runs"] = []
    report["compiler_invocation_attempts"] = 0
    for index in (1, 2):
        report["compiler_invocation_attempts"] += 1
        raw, row = command(output, "compile-" + str(index), [compiler], report,
                           stdin=source, env={"PATH": ""})
        inspect_object(raw)
        compiled.append(raw)
        report["compile_runs"].append(row)
        report["native_compilations"] += 1
    need(compiled[0] == compiled[1], "two complete compiler outputs differ")
    object_path = output / "original.o"
    object_path.write_bytes(compiled[0])
    object_path.chmod(0o600)
    original, metadata = inspect_object(compiled[0])
    report["metadata"] = metadata
    report["identical_empty_PATH_compiles"] = 2
    report["original_object"] = identity(object_path)
    report["object_inventory"] = {"original.o": identity(object_path)}
    linked_path = output / "analysis.elf"
    _, link_command = command(output, "link", [
        linker, "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
        "-e", "0", "-o", linked_path, object_path], report, env={"PATH": "", "LC_ALL": "C"})
    linked_path.chmod(0o600)
    report["link_command"] = link_command
    report["static_link_invocations"] = 1
    report["text_binding"] = inspect_link(original, file_bytes(linked_path))
    report["analysis_elf"] = identity(linked_path)
    need(report["analysis_elf"]["mode"] & 0o111 == 0, "analysis artifact executable mode")
    need(file_bytes(object_path) == compiled[0], "original object changed during linking")
    final_sources, final_source, final_contract = source_binding()
    need(final_sources == sources and final_source == source and
         final_contract == source_contract, "source inputs or contract changed")
    for relative, row in report["verified_project_python_module_sources"].items():
        current = identity(ROOT / relative)
        need(all(current[key] == row[key] for key in ("path", "bytes", "sha256", "git_blob")),
             "verified project Python execution source changed")
    need(inventory_tree(scalar_directory) == compiler_inputs, "compiler inventory changed")
    need(bootstrap.validate_compiler(scalar_directory) == report["compiler_qualification"],
         "compiler qualification changed")
    need({key: identity(row["path"]) for key, row in tools.items()} == tools, "tool inputs changed")
    for collection in ("source_snapshots", "compiler_snapshots", "tool_snapshots"):
        for row in report[collection].values():
            need(identity(row["path"]) == row, "retained input changed")
    need(identity(object_path) == report["original_object"], "object readback")
    need(identity(linked_path) == report["analysis_elf"], "linked analysis readback")
    need(inspect_link(inspect_object(file_bytes(object_path))[0], file_bytes(linked_path)) == report["text_binding"],
         "complete static binding readback")
    for row in report["commands"]:
        for stream in ("stdout", "stderr"):
            need(identity(row[stream]["path"]) == row[stream], "original command stream changed")
    report["command_streams_reread_unchanged"] = True
    report["complete_input_readback"] = True
    report["complete_source_inventory_rechecked"] = True
    report["complete_compiler_inventory_rechecked"] = True
    report["complete_artifact_inventory_rechecked"] = True
    report["artifact_inventory"] = inventory_tree(output, exclude=("report.json",))
    need(inventory_tree(output, exclude=("report.json",)) == report["artifact_inventory"], "artifact inventory changed")
    report["artifact_inventory_excludes"] = ["report.json"]
    report["status"] = "PASS"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scalar-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = dict(schema="heptakernel.linux-mlock-future-compile.v1", status="STARTED",
        scope="compile-only-original-effect8-scalar-and-static-complete-byte-binding",
        native_compilations=0, static_link_invocations=0, **NO_EXECUTION)
    try:
        build(args.output, args.scalar_compiler_dir, report)
        receipt = Path(report["output"]) / "report.json"
        json_write(receipt, report)
        need(file_bytes(receipt) == (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
             "receipt complete-byte readback")
        need(read_json(receipt) == report, "receipt readback")
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error) as exc:
        report["status"] = "FAILED"
        report["error_type"] = type(exc).__name__
        report["error"] = str(exc)
        if "output" in report:
            receipt = Path(report["output"]) / "report.json"
            try:
                # Remove any unverified PASS before preserving the failure.
                receipt.unlink(missing_ok=True)
                report["artifact_inventory"] = inventory_tree(
                    Path(report["output"]), exclude=("report.json",))
                json_write(receipt, report)
                need(file_bytes(receipt) == (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                     "failed receipt complete-byte readback")
                need(read_json(receipt) == report, "failed receipt readback")
            except (OSError, ValueError, AssertionError, KeyError, TypeError) as receipt_error:
                report["failure_receipt_error"] = str(receipt_error)
                try:
                    receipt.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    report["failure_receipt_cleanup_error"] = str(cleanup_error)
        result = 1
    else:
        result = 0
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
