#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the exact three-export task MM-policy lifetime source.

This independent adapter keeps the released single-export views core unchanged.
It verifies one original source, one closed object with three ordered ABI records,
and one static analysis ELF. No source splitting, monkeypatching, subject entry,
native library mapping, prelink invocation or guest execution is implemented.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.task-mm-policy-lifetime-compile.v1"
CHECKER = "tools/check_task_mm_policy_lifetime_compile.py"
WORKFLOW = ".github/workflows/native-hia-task-mm-policy-lifetime.yml"
SOURCE = "src/task_mm_policy_lifetime.hepta"
ABI = "compatibility/task-mm-policy-lifetime-abi.json"
PROOF = "compatibility/task-mm-policy-lifetime-static-proof.json"
SOURCE_BYTES = 45999
SOURCE_SHA = "9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739"
PROFILE = "hepta.hia.program.link-views.v1"
EXPORTS = (
    ("native_task_mm_policy_init", (6, 7), (320, 352)),
    ("native_task_mm_policy_replace", (6, 6, 7), (320, 352, 352)),
    ("native_task_mm_policy_invalidate", (6, 7), (352, 352)),
)
EXPORT_NAMES = tuple(row[0] for row in EXPORTS)
SOURCE_COUNTS = dict(functions=20, blocks=118, value_instructions=710,
    terminators=118, total_instructions=828, local_call_sites=145,
    typed_cfg_edges=116, buffer_load_sites=9, buffer_store_sites=2)
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
COMPILER_BYTES = 810457
CORE = "tools/hia_linux_views_compile.py"
CORE_PATH = ROOT / CORE
CORE_SHA = "bd4329d077b697c24a4575c74563e0458dbc79b73fedbfdad20b581101f367ad"
SHARED_SHA = "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
if Path(__file__).is_symlink() or CORE_PATH.is_symlink():
    raise SystemExit("entry and pinned tooling core must be regular source files")
CHECKER_LOADED_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_CORE_SOURCE_BYTES = CORE_PATH.read_bytes()
if hashlib.sha256(_CORE_SOURCE_BYTES).hexdigest() != CORE_SHA:
    raise SystemExit("frozen views utility core changed")
_spec = importlib.util.spec_from_file_location("_mm_policy_lifetime_views_utilities", CORE_PATH)
if _spec is None or _spec.loader is None:
    raise SystemExit("fixed views utility module unavailable")
_views = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _views
# Load the exact hashed Python tooling bytes; never consult a project .pyc.
exec(compile(_CORE_SOURCE_BYTES, str(CORE_PATH), "exec",
             dont_inherit=True, optimize=0), _views.__dict__)
if _views.ROOT != ROOT:
    raise SystemExit("verified tooling root mismatch")
need = _views.need
sha = _views.sha
git_blob = _views.git_blob
file_bytes = _views.file_bytes
identity = _views.identity
inventory_tree = _views.inventory_tree
copy_snapshot = _views.copy_snapshot
json_write = _views.json_write
parse_elf = _views.parse_elf
ELF_HEADER = _views.ELF_HEADER
SYMBOL = _views.SYMBOL
NAMES = _views.NAMES
command = _views.command
NO_EXECUTION = dict(_views.NO_EXECUTION,
    task_or_mm_authority_established=False,
    live_snapshot_coherence_established=False,
    kernel_lifetime_or_synchronization_implemented=False,
    concurrent_snapshot_qualified=False, resource_limit_enforcement=False,
    syscall_12_qualified=False, architectural_return_qualified=False)
FROZEN = json.loads(r'''{
  "compatibility/disk-init-brk-plan-abi.json": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
  "compatibility/disk-init-elf-accounting-abi.json": "a99484286d24d7c8a8a65c470ea187e4677856f3",
  "compatibility/disk-init-exit-publish-abi.json": "53846bd15d75648c3eaea9d0e3de4e8abd656353",
  "compatibility/disk-init-mm-policy-payload-abi.json": "c00260d0697caa0fe2ad576f0b0d31c4e53c1169",
  "compatibility/disk-init-shared-vm-coordinator-contract.json": "80652761c06583c9b2c590777d1b789b06f7a1c4",
  "compatibility/disk-init-shared-vm-v2.json": "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a",
  "compatibility/disk-init-user-context-abi.json": "2c000c03318e167ca5d43b0ce44298250f16b912",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "compatibility/task-mm-policy-lifetime-abi.json": "82720d408b94dd9a54ac50dc775bc2f4310383af",
  "compatibility/task-mm-policy-lifetime-static-proof.json": "add9e164b94d2764163e53ebad4476ce8dd2199b",
  "compatibility/task-terminal-wait-abi.json": "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
  "docs/task-mm-policy-lifetime.md": "dd58d674054060a586e5003ddfee9177e72c5b8a",
  "src/disk_init_brk_plan.hepta": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
  "src/disk_init_mm_policy_payload.hepta": "1bac77bc92323f375e7e7fe0fe8924078b16ceb1",
  "src/task_mm_policy_lifetime.hepta": "3dbe4f55c5d70bc014ba256d9266e6fd17defb9b",
  "src/task_terminal_wait.hepta": "4e3b888353dc359f717af19304c7177f189d80a3",
  "tools/author_task_mm_policy_lifetime.py": "f1ee74b268d4e0252c5ae0fc27791501f2ddf5e1",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')



def source_paths():
    return tuple(ROOT / name for name in sorted({*FROZEN, CHECKER, WORKFLOW}))


def source_binding():
    """Read fixed source bytes and declarations; no project author/interpreter runs."""
    rows = {}
    for path in source_paths():
        relative = path.relative_to(ROOT).as_posix()
        row = identity(path)
        if relative in FROZEN:
            need(row["git_blob"] == FROZEN[relative], "reviewed source changed: " + relative)
        rows[relative] = row
    need(len(FROZEN) == 23 and len(rows) == 25, "complete fixed source inventory")
    need(rows[CHECKER]["path"] == str(Path(__file__).resolve())
         and rows[CHECKER]["sha256"] == CHECKER_LOADED_SHA256, "entry source changed")
    need(rows[CORE]["path"] == str(CORE_PATH.resolve()) and rows[CORE]["sha256"] == CORE_SHA
         and file_bytes(CORE_PATH) == _CORE_SOURCE_BYTES, "same verified core source bytes")
    need(rows["tools/hia_linux_scalar_compile.py"]["sha256"] == SHARED_SHA,
         "verified read-only parser identity")
    source = file_bytes(ROOT / SOURCE)
    need(len(source) == SOURCE_BYTES and sha(source) == SOURCE_SHA, "complete original source")
    header = "hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + ",".join(EXPORT_NAMES) + ")\n"
    need(source.startswith(header.encode("ascii")) and b"\r" not in source
         and b"\n\n" not in source and source.endswith(b"\n"),
         "unchanged canonical three-export source")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    need(abi["schema"] == "heptakernel.task-mm-policy-lifetime-abi.v1"
         and abi["profile"] == PROFILE and abi["source"] == SOURCE
         and abi["source_bytes"] == SOURCE_BYTES and abi["source_sha256"] == SOURCE_SHA,
         "fixed ABI and whole source identity")
    need(abi["imports"] == [] and len(abi["exports"]) == 3, "closed three-export ABI")
    for row, (name, types, extents) in zip(abi["exports"], EXPORTS):
        need(row == dict(
            name=name, parameters=["readbuf" if t == 6 else "mutbuf" for t in types],
            parameters_type_ids=list(types), root_bytes=list(extents),
            machine_argument_words=2*len(types), result="u32", result_type_id=3,
            effects=["read","write","trap"], effects_mask=14, view_contract=1),
            "exact ordered export declaration: " + name)
    need(abi["metadata"] == dict(
        magic="HIALVW01", version=1, header_bytes=32, record_bytes=320,
        export_records=3, import_records=0, total_bytes=992, external_call_sites=0,
        status="EXPECTED_FROM_RELEASED_SOURCE_ABI_NOT_NATIVE_OBSERVATION"),
        "complete expected metadata declaration")
    need(abi["source_structure"] == SOURCE_COUNTS, "full source inventory")
    need(proof["schema"] == "heptakernel.task-mm-policy-lifetime-static-derivation.v1"
         and proof["source"] == SOURCE and proof["source_bytes"] == SOURCE_BYTES
         and proof["source_sha256"] == SOURCE_SHA and proof["abi"] == ABI
         and proof["abi_sha256"] == rows[ABI]["sha256"]
         and proof["static_inventory"]["counts"] == SOURCE_COUNTS,
         "source derivation and ABI binding")
    text = source.decode("ascii")
    functions = {m[1]: m[0].encode("ascii") for m in
                 re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", text)}
    need(len(functions) == 20
         and list(functions) == proof["static_inventory"]["function_order"]
         and all(name in functions for name in EXPORT_NAMES), "all twenty original functions")
    need(len(re.findall(r"(?m)^block ", text)) == 118
         and len(re.findall(r" = call\(", text)) == 145,
         "original full block and internal call counts")
    need(proof["static_inventory"]["all_names_types_and_cfg_edges_checked"] is True
         and proof["static_inventory"]["source_instructions_executed"] == 0,
         "static authoring claim")
    derivation = abi["private_function_derivation"]
    need(derivation["ledger_validator"] == proof["ledger_adaptation"]
         and derivation["ledger_validator"]["inverse_adaptation_byte_identical"] is True
         and derivation["ledger_validator"]["new_predicates"] is False,
         "canonical task ledger prefix adaptation")
    copied = derivation["copied_private_functions"]
    need(copied == proof["copied_functions"] and len(copied) == 8,
         "eight original private functions retained")
    for name, row in copied.items():
        raw = functions[name]
        need(row["byte_identical"] is True
             and (len(raw), sha(raw), git_blob(raw)) ==
             (row["bytes"], row["sha256"], row["git_blob"]),
             "copied private function bytes: " + name)
    need(proof["public_commit_boundaries"] == derivation["public_commit_boundaries"]
         and set(proof["public_commit_boundaries"]) == set(EXPORT_NAMES),
         "three independent precommit boundaries")
    for row in proof["public_commit_boundaries"].values():
        need(row["every_write_capable_public_call_in_commit"] is True
             and row["commit_block"] == "commit", "source write boundary")
    need(abi["record"]["bytes"] == 352 and abi["record"]["version"] == 1
         and abi["record"]["magic_ascii"] == "HIAMPL01"
         and abi["record"]["maximum_generation"] == "18446744073709551615"
         and abi["record"]["zero_or_tombstone_rebind_operation"] is False
         and abi["proposed"] == dict(bytes=320,ledger_offset=0,ledger_bytes=128,
                                    payload_offset=128,payload_bytes=192),
         "complete proposed/record formats")
    need(abi["statuses"] == dict(
        success=0, shape_refused=1, proposal_ledger_invalid_or_not_live_child=2,
        initial_target_not_all_zero=3, expected_record_malformed_or_not_live=4,
        stale_expected_record_or_changed_ledger=5, association_generation_exhausted=6,
        proposal_payload_format_refused=7, bounded_association_continuity_refused=8),
        "component-only return status domain")
    need(abi["continuity"]["equal_brk_epoch_requires_identical_brk64"] is True
         and abi["continuity"]["equal_payload_byte_ranges"] == [[0,48]]
         and abi["continuity"]["equal_brk_word_offsets"] == [0,8,24,40,48,56]
         and abi["continuity"]["nondecreasing_payload_word_offsets"] == [64,144,152,160]
         and abi["continuity"]["monotonic_epochs_establish_authority_or_cross_root_coherence"] is False,
         "bounded association continuity and authority boundary")
    need(abi["alias_contract"]["mutable_current_disjoint_from_every_live_read_view"] is True
         and abi["alias_contract"]["writes_are_atomic"] is False
         and abi["alias_contract"]["compare_is_atomic_compare_exchange"] is False,
         "original externally valid borrowed-root transport")
    need(abi["dependencies"] == proof["dependencies"] and len(abi["dependencies"]) == 13,
         "complete authored input closure")
    for path, row in abi["dependencies"].items():
        need(row == {key: rows[path][key] for key in ("bytes","sha256","git_blob")},
             "author dependency identity: " + path)
    scope = abi["scope"]
    need(scope == proof["scope"] and scope["qualification"] ==
         "SOURCE_ONLY_STATIC_STRUCTURE_AND_MANUAL_DERIVATION"
         and scope["full_linux_acceptance"] == "HOLD",
         "source and future compilation have different scope")
    for key in ("runtime_activation", "task_or_mm_authority_established",
                "live_snapshot_coherence_established", "kernel_lifetime_or_synchronization_implemented",
                "author_executes_hia_source"):
        need(scope[key] is False, "unqualified source scope: " + key)
    need(all(scope[key] == 0 for key in (
        "native_compiler_invocations","linker_invocations","native_subject_calls",
        "native_libraries_loaded","prelink_entries_executed","privileged_executions","guest_executions")),
        "original source authorship counters")
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    need(lock["profile"] == PROFILE and lock["compiler_sha256"] == COMPILER_SHA
         and lock["compiler_bytes"] == COMPILER_BYTES and lock["metadata_contract"] == 1
         and lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
         and lock["public_view_runtime_alias_check"] is False
         and lock["ordinary_core_limits"] == dict(functions=128,blocks=1536,instructions=8192),
         "unchanged released views producer and contract")
    linux = json.loads(file_bytes(ROOT / "compatibility/linux-source-lock.json"))
    need(linux["linux"]["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
         "pinned Linux basis unchanged")
    return rows, source



def inspect_object(raw):
    """Exact 3-export layout derived from pinned link_finish/link_abi_record.

    link_finish appends all export wrappers in declaration order before computing
    text size. It emits two local symbols followed by one symbol per export;
    each symbol records wrapper start-64 and the writer's measured wrapper size.
    link_abi_record emits records in that same order with symbol indices i+2.
    The views overlay changes only the magic/contract and declared view types.
    """
    obj = parse_elf(raw)
    sections = obj["sections"]
    need(list(sections) == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                           ".note.GNU-stack", ".rela.text", ".hia.abi"],
         "complete canonical closed-object sections")
    text = sections[".text"]["data"]
    need(text, "empty original text")
    symbol_bytes = 5 * 24
    metadata_bytes = 32 + 3 * 320
    symbols_at = (64 + len(text) + 7) & ~7
    strings = b"\0" + b"".join(name.encode("ascii") + b"\0" for name in EXPORT_NAMES)
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    abi_at = (names_at + len(NAMES) + 7) & ~7
    headers_at = abi_at + metadata_bytes
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + b"\0" * 9,
        1, 62, 1, 0, 0, headers_at, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header, "canonical complete ELF header")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, len(text), 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(NAMES), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, abi_at, 0, 2, 1, 8, 24),
        (60, 1, 0, 0, abi_at, metadata_bytes, 0, 0, 8, 0),
    ]
    need(obj["rows"] == expected_rows, "complete canonical three-export section fields")
    need(raw[64 + len(text):symbols_at] == b"\0" * (symbols_at - 64 - len(text)),
         "canonical text padding")
    need(raw[names_at + len(NAMES):abi_at] == b"\0" * (abi_at - names_at - len(NAMES)),
         "canonical metadata padding")
    need(sections[".strtab"]["data"] == strings and sections[".shstrtab"]["data"] == NAMES,
         "complete canonical string tables")
    symbols_raw = sections[".symtab"]["data"]
    need(len(symbols_raw) == 120 and symbols_raw[:48] ==
         b"\0" * 24 + SYMBOL.pack(0, 3, 0, 1, 0, 0),
         "exact null/section symbols and five total symbols")
    need(set(obj["symbols"]) == {".symtab"} and len(obj["symbols"][".symtab"]) == 5,
         "one closed object symbol table")
    records = []
    expected_metadata = b"HIALVW01" + struct.pack("<3Q", 1, 3, 320)
    string_offset = 1
    previous_end = None
    for i, (name, params, extents) in enumerate(EXPORTS):
        symbol_index = i + 2
        name_at, info, other, section, value, size = SYMBOL.unpack_from(symbols_raw, symbol_index * 24)
        need((name_at, info, other, section) == (string_offset, 18, 0, 1),
             "ordered global FUNC symbol: " + name)
        need(size > 0 and value <= len(text) and size <= len(text) - value,
             "bounded measured export span: " + name)
        if previous_end is not None:
            need(value == previous_end, "wrappers are emitted consecutively in export order")
        previous_end = value + size
        need(obj["symbols"][".symtab"][symbol_index]["name"] == name,
             "symbol name/strtab binding: " + name)
        encoded = name.encode("ascii")
        record = struct.pack("<5Q", 2, len(encoded), len(params), 3, 14)
        record += struct.pack("<16Q", *(list(params) + [0] * (16 - len(params))))
        record += encoded.ljust(128, b"\0") + struct.pack("<3Q", symbol_index, 0, 1)
        need(len(record) == 320, "complete fixed ABI record")
        expected_metadata += record
        records.append(dict(
            name=name, kind=2, parameters=list(params), result=3, effects=14,
            register_words=2*len(params), contract=1, symbol_index=symbol_index,
            metadata_offset=32+i*320, metadata_call_sites=0,
            string_table_offset=string_offset, export_offset=value, export_bytes=size))
        string_offset += len(encoded) + 1
    need(previous_end == len(text), "last export wrapper ends the original complete text")
    need(string_offset == len(strings), "complete export string table")
    metadata = sections[".hia.abi"]["data"]
    need(len(expected_metadata) == 992 and metadata == expected_metadata,
         "all 992 metadata bytes, three ordered records and reserved fields")
    return obj, dict(
        magic="HIALVW01", version=1, records=3, metadata_bytes=992,
        exports=records, imports=0, external_relocations=0, metadata_call_sites=0,
        local_source_call_sites=145, symbol_count=5,
        complete_metadata_compared=True, complete_canonical_object_layout_checked=True,
        contiguous_ordered_export_wrappers_end_text=True,
        text_bytes=len(text), text_sha256=sha(text), metadata_sha256=sha(metadata))


def inspect_link(original, raw):
    """Bind the one original complete text/ABI and each of its three symbols."""
    linked = parse_elf(raw)
    h, sections = linked["header"], linked["sections"]
    need(h[1] == 3 and h[4] == 0 and h[7] == 0, "analysis ELF type/zero entry")
    need(h[10] > 0 and h[9] == 56 and h[5] + 56 * h[10] <= len(raw),
         "analysis program header bounds")
    stacks = []
    for index in range(h[10]):
        segment = struct.unpack_from("<IIQQQQQQ", raw, h[5] + index * 56)
        need(segment[2] <= len(raw) and segment[5] <= len(raw) - segment[2],
             "segment file bounds")
        need(segment[5] <= segment[6], "segment file/memory extents")
        if segment[0] == 0x6474e551:
            stacks.append(segment)
            need(segment[1] & 1 == 0, "nonexecutable GNU stack")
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
    need(sections[".hia.abi"]["data"] == original_abi and len(original_abi) == 992,
         "whole linked three-record ABI differs")
    need(set(linked["symbols"]) == {".dynsym", ".symtab"}, "exact linked symbol tables")
    locations = {name: {} for name in EXPORT_NAMES}
    for table_name, symbols in linked["symbols"].items():
        if table_name == ".dynsym":
            need(len(symbols) == 4, "exactly three public dynamic symbols")
        public_names = []
        for index, symbol in enumerate(symbols):
            if index:
                need(symbol["section"] != 0, "undefined linked symbol")
            binding = symbol["info"] >> 4
            if binding:
                need(symbol["name"] in EXPORT_NAMES and symbol["info"] == 18,
                     "unexpected public or weak linked symbol")
                public_names.append(symbol["name"])
            if symbol["name"] in locations:
                name = symbol["name"]
                need(table_name not in locations[name], "duplicate linked export name")
                source_index = EXPORT_NAMES.index(name) + 2
                source_symbol = original["symbols"][".symtab"][source_index]
                need(symbol["info"] == 18 and symbol["other"] == 0,
                     "linked export visibility/type: " + name)
                need(symbol["section"] == sections[".text"]["index"],
                     "linked export text section: " + name)
                need(symbol["value"] == sections[".text"]["address"] + source_symbol["value"]
                     and symbol["size"] == source_symbol["size"],
                     "original export offset/size preserved: " + name)
                locations[name][table_name] = index
        need(sorted(public_names) == sorted(EXPORT_NAMES), "complete exact linked public symbol set")
    bindings = []
    for i, name in enumerate(EXPORT_NAMES):
        need(set(locations[name]) == {".dynsym", ".symtab"}, "each export bound in both symbol tables")
        source_symbol = original["symbols"][".symtab"][i+2]
        bindings.append(dict(name=name, original_symbol_index=i+2,
            original_export_offset=source_symbol["value"], export_bytes=source_symbol["size"],
            linked_export_address=sections[".text"]["address"]+source_symbol["value"],
            linked_symbol_indices=locations[name]))
    return dict(
        original_complete_text_bytes=len(original_text),
        original_complete_text_sha256=sha(original_text),
        linked_complete_text_sha256=sha(sections[".text"]["data"]),
        complete_text_identical=True, complete_abi_identical=True,
        complete_abi_bytes=len(original_abi), complete_abi_sha256=sha(original_abi),
        permitted_text_relocation_changes=0, undefined_symbols=[],
        external_runtime_dependencies=[], elf_type="ET_DYN", entry_address=0,
        exported_symbols=bindings, complete_three_export_binding=True,
        nonexecutable_stack=True, subject_image_loaded=False)


def build(output, views_directory, report):
    output = Path(output).resolve()
    views_directory = Path(views_directory).resolve(strict=True)
    need(not output.exists(), "output must be a fresh directory")
    need(not output.is_relative_to(views_directory) and not views_directory.is_relative_to(output),
         "output overlaps views compiler directory")
    output.mkdir(parents=True, exist_ok=False)
    report["output"] = str(output)
    sources, source = source_binding()
    report["source_inputs"] = sources
    report["source_input_paths"] = list(sources)
    report["compiler_profile"] = PROFILE
    report["readonly_helper_source"] = sources["tools/hia_linux_scalar_compile.py"]
    need(report["readonly_helper_source"]["sha256"] == SHARED_SHA, "loaded pure helper source")
    report["views_compile_core_source"] = sources[CORE]
    report["checker_source"] = sources[CHECKER]
    report["three_export_adapter_source"] = sources[CHECKER]
    report["unsplit_original_source_bytes"] = len(source)
    report["original_source_export_order"] = list(EXPORT_NAMES)
    report["producer_layout_basis"] = {
        "tools/hia_link_scalar_overlay.py": sources["tools/hia_link_scalar_overlay.py"],
        "tools/hia_link_views_overlay.py": sources["tools/hia_link_views_overlay.py"]}
    need(sources[CORE]["path"] == str(CORE_PATH.resolve()), "shared views core source path")
    compiler_inputs = inventory_tree(views_directory)
    need(compiler_inputs, "empty compiler inventory")
    report["compiler_inputs"] = compiler_inputs
    report["views_compiler_directory"] = str(views_directory)
    bootstrap_path = ROOT / "tools/bootstrap_hia_link_views.py"
    bootstrap_source = file_bytes(bootstrap_path)
    need(git_blob(bootstrap_source) == FROZEN["tools/bootstrap_hia_link_views.py"],
         "bootstrap Python source before loading")
    spec = importlib.util.spec_from_file_location(
        "linux_bounded_views_locked_bootstrap", bootstrap_path)
    need(spec is not None and spec.loader is not None, "bootstrap loader")
    bootstrap = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bootstrap
    exec(compile(bootstrap_source, str(bootstrap_path), "exec",
                 dont_inherit=True, optimize=0), bootstrap.__dict__)
    report["compiler_qualification"] = bootstrap.validate_compiler(views_directory)
    report["verified_project_python_module_sources"] = {
        relative: sources[relative] for relative in
        (CORE, "tools/hia_linux_scalar_compile.py", "tools/bootstrap_hia_link_views.py")}
    report["project_dependency_modules_loaded_from_verified_bytes"] = True
    compiler = views_directory / "compiler-rebuilt-2"
    need(identity(compiler)["sha256"] == COMPILER_SHA and identity(compiler)["bytes"] == COMPILER_BYTES,
         "qualified views compiler")
    need(report["compiler_qualification"]["compiler_sha256"] == COMPILER_SHA, "bootstrap compiler identity")
    linker_name = shutil.which("ld")
    need(linker_name is not None, "ld unavailable")
    linker = Path(linker_name).resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    tools = dict(views_compiler=identity(compiler), linker=identity(linker), python=identity(python))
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
        saved = copy_snapshot(row["path"], output / "inputs/views-compiler" / relative)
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
    report["text_binding"] = inspect_link(original, file_bytes(linked_path))
    report["analysis_elf"] = identity(linked_path)
    need(report["analysis_elf"]["mode"] & 0o111 == 0, "analysis artifact executable mode")
    need(file_bytes(object_path) == compiled[0], "original object changed during linking")
    need(source_binding()[0] == sources, "source inputs changed")
    need(inventory_tree(views_directory) == compiler_inputs, "compiler inventory changed")
    need(bootstrap.validate_compiler(views_directory) == report["compiler_qualification"],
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
    parser.add_argument("--views-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = dict(schema=SCHEMA, status="STARTED",
        scope="compile-only-one-original-three-export-borrowed-view-object-and-static-complete-byte-binding",
        native_compilations=0, **NO_EXECUTION)
    try:
        build(args.output, args.views_compiler_dir, report)
        receipt = Path(report["output"]) / "report.json"
        json_write(receipt, report)
        need(file_bytes(receipt) == (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"),
             "complete successful receipt byte readback")
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error) as exc:
        report["status"] = "FAILED"
        report["error_type"] = type(exc).__name__
        report["error"] = str(exc)
        if "output" in report:
            receipt = Path(report["output"]) / "report.json"
            try:
                # Never leave an unverified PASS after a late readback failure.
                receipt.unlink(missing_ok=True)
                report["artifact_inventory"] = inventory_tree(
                    Path(report["output"]), exclude=("report.json",))
                json_write(receipt, report)
                need(file_bytes(receipt) == (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"),
                     "complete failed receipt byte readback")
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


