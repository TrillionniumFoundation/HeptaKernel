#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the frozen three-export task-owner metadata source.
The unchanged views utility core supplies only pure parser/custody helpers.
This adapter binds exact effects10/14/14 and one complete closed object;
the separate owner-start coordinator and context-start provider are never
compiled, linked or entered. Only the original compiler twice and one
static linker invocation are implemented, with no subject/library/guest."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
if not sys.flags.isolated or not sys.flags.no_site:
    raise SystemExit("run this fixed tooling with Python -I -S -B")
if sys.flags.optimize or not __debug__:
    raise SystemExit("qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
CHECKER = "tools/check_disk_init_task_owner_compile.py"
SCHEMA = "heptakernel.disk-init-task-owner-compile.v1"
SOURCE = "src/disk_init_task_owner.hepta"
ABI = "compatibility/disk-init-task-owner-abi.json"
PROOF = "compatibility/disk-init-task-owner-static-proof.json"
PROFILE = "hepta.hia.program.link-views.v1"
SOURCE_BYTES = 29656
SOURCE_SHA = '3d3ed671fda131876993f23323fd3974901a471d6d07f4ef87236f383ed8aa5c'
EXPORTS = (
    ("native_disk_init_task_owner_preflight", (6, 6, 6), (80, 1280, 128), 10),
    ("native_disk_init_task_owner_publish", (6, 6, 7), (80, 1280, 128), 14),
    ("native_disk_init_task_owner_retire", (6, 6, 7), (128, 32, 128), 14),
)
EXPORT_NAMES = tuple(row[0] for row in EXPORTS)
FIXED_EXPORT_SIGNATURES = tuple(dict(name=name, parameters=list(params), result=3,
    effects=effects, machine_argument_words=6) for name, params, _, effects in EXPORTS)
LOCAL_SOURCE_CALL_SITES = 81
CORE = "tools/hia_linux_views_compile.py"
CORE_SHA = "bd4329d077b697c24a4575c74563e0458dbc79b73fedbfdad20b581101f367ad"
SHARED_SHA = "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
COMPILER_BYTES = 810457
LINKER = Path("/usr/bin/x86_64-linux-gnu-ld.bfd")
CORE_PATH = ROOT / CORE
if Path(__file__).is_symlink() or CORE_PATH.is_symlink():
    raise SystemExit("entry and fixed tooling must be regular files")
CHECKER_LOADED_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_CORE_BYTES = CORE_PATH.read_bytes()
if hashlib.sha256(_CORE_BYTES).hexdigest() != CORE_SHA:
    raise SystemExit("frozen views utility source changed")
_spec = importlib.util.spec_from_file_location("_task_owner_compile_readonly_utilities", CORE_PATH)
if _spec is None or _spec.loader is None:
    raise SystemExit("fixed tooling module unavailable")
_views = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _views
# Execute these already verified Python tooling bytes, never cached project code.
exec(compile(_CORE_BYTES, str(CORE_PATH), "exec",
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
parse_elf = _views.parse_elf
ELF_HEADER = _views.ELF_HEADER
SYMBOL = _views.SYMBOL
NAMES = _views.NAMES
command = _views.command
NO_EXECUTION = dict(_views.NO_EXECUTION,
    source_interpreter_entries=0, bootstrap_invocations=0,
    owner_start_coordinator_entries=0, context_start_provider_entries=0,
    owner_start_coordinator_compiled=False, context_start_provider_compiled=False,
    actual_owner_storage_bound=False, actual_callsite_integrated=False,
    current_task_authority_established=False, mm_authority_established=False,
    owner_publication_preconditions_qualified=False, architectural_return_qualified=False)

FROZEN = json.loads(r'''{
  "arch/x86_64/disk_init_boot.S": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5",
  "compatibility/disk-init-callback-observe-abi.json": "3bdfb0cced9e5ea0268ae9d312409208fda64da8",
  "compatibility/disk-init-context-start-abi.json": "2ab0485d96776538045a60bfb50c7d5ddfcc9502",
  "compatibility/disk-init-exit-publish-abi.json": "53846bd15d75648c3eaea9d0e3de4e8abd656353",
  "compatibility/disk-init-task-owner-abi.json": "f27505b15b3914081ab7afa8bf740e6e37a23b51",
  "compatibility/disk-init-task-owner-static-proof.json": "d15503ceadc35466f5ef442fb9dbcb6175018379",
  "compatibility/disk-init-user-context-abi.json": "2c000c03318e167ca5d43b0ce44298250f16b912",
  "compatibility/hia-link-disjoint-toolchain-lock.json": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "docs/disk-init-task-owner.md": "c9fac9d499cfae9e56d3876761e98fdceed3e9f5",
  "src/disk_init_callback_observe.hepta": "da12aaf08afc353e030d48fc2fdebb13d1dd4b9b",
  "src/disk_init_context_start.hepta": "8f7cba8d3a6d1f0301041acc056d7a5f0c64f0d7",
  "src/disk_init_exec_start.hepta": "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6",
  "src/disk_init_task_owner.hepta": "5594894c1e37ddae5c0b8bfe52c1730364e10817",
  "src/disk_init_task_owner_start.hepta": "b0731a039bda3c4bbcaae14934fcb1fccb514571",
  "src/disk_init_user_context.hepta": "7f0989ec96c25358a83a5104fb25cdef1fbd599f",
  "src/x86_vfs_frame_bridge.hepta": "708348358e4854bbc9d9db8bd04e4dc107337e72",
  "tools/author_disk_init_task_owner.py": "7d93de6884e25b7c4770a192772cfd1a9dcc2c59",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/build_disk_init_runtime.py": "24d28b92b8632e2453de290613e2b689262e2bad",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')

def source_paths():
    return tuple(ROOT / name for name in sorted({*FROZEN, CHECKER}))


def source_binding():
    """Bind the closed three-export metadata source; never run its author/provider."""
    rows = {}
    for path in source_paths():
        relative = path.relative_to(ROOT).as_posix()
        need(path.is_file() and not path.is_symlink()
             and path.resolve().is_relative_to(ROOT), "regular fixed source: " + relative)
        row = identity(path)
        if relative in FROZEN:
            need(row["git_blob"] == FROZEN[relative], "frozen source changed: " + relative)
        rows[relative] = row
    need(len(FROZEN) == 25 and len(rows) == 26, "complete fixed owner source inventory")
    need(rows[CHECKER]["path"] == str(Path(__file__).resolve())
         and rows[CHECKER]["sha256"] == CHECKER_LOADED_SHA, "entry source changed")
    need(rows[CORE]["sha256"] == CORE_SHA and file_bytes(CORE_PATH) == _CORE_BYTES,
         "same verified views utility bytes")
    need(rows["tools/hia_linux_scalar_compile.py"]["sha256"] == SHARED_SHA,
         "unchanged pure ELF/hash parser")
    source = file_bytes(ROOT / SOURCE)
    need(len(source) == SOURCE_BYTES and sha(source) == SOURCE_SHA, "whole original owner source")
    text = source.decode("ascii")
    header = "hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + ",".join(EXPORT_NAMES) + ")\n"
    need(text.startswith(header) and text.endswith("\n") and "\r" not in text
         and all(line.strip() for line in text.splitlines()), "canonical original owner source")
    need(not re.search(r"(?m)^(?:import|extern) ", text), "closed metadata source has imports")
    functions = {m[1]: m[0].encode("ascii") for m in
                 re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", text)}
    need(len(functions) == 13 and len(re.findall(r"(?m)^block ", text)) == 57
         and len(re.findall(r" = call\(", text)) == LOCAL_SOURCE_CALL_SITES
         and len(re.findall(r"(?m)^  (?:\w+:\w+|_) = ", text)) == 510
         and len(re.findall(r"(?m)^  (?:ret\(|jump |branch )", text)) == 57,
         "complete original owner source structure")
    calls = [json.loads(m[1])["function"] for m in
             re.finditer(r" = call\([^\n]*\) (\{[^\n]*\})$", text, re.M)]
    need(len(calls) == 81 and set(calls) <= set(functions), "all original owner calls local")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    need(abi["schema"] == "heptakernel.disk-init-task-owner-abi.v1"
         and abi["metadata_profile"] == PROFILE and abi["source"] == SOURCE
         and abi["source_sha256"] == SOURCE_SHA, "original owner ABI identity")
    need(proof["schema"] == "heptakernel.disk-init-task-owner-static-proof.v1"
         and proof["abi_sha256"] == rows[ABI]["sha256"], "owner source derivation identity")
    need(abi["source_identities"] == proof["source_identities"]
         and set(abi["source_identities"]) == {SOURCE, "src/disk_init_task_owner_start.hepta"},
         "distinct closed metadata and separate coordinator source identities")
    for name, pin in abi["source_identities"].items():
        need(pin == {key: rows[name][key] for key in ("bytes", "sha256", "git_blob")},
             "original source bytes: " + name)
    need(len(abi["exports"]) == 4
         and abi["exports"][3]["name"] == "native_disk_init_task_owner_start"
         and abi["coordinator_profile"] == "hepta.hia.program.disjoint.v1"
         and abi["coordinator_source"] == "src/disk_init_task_owner_start.hepta",
         "fourth ABI entry belongs only to the separate uncompiled coordinator")
    expected_metadata = []
    for declaration, (name, types, extents, effects) in zip(abi["exports"][:3], EXPORTS):
        expected_effects = ["read", "trap"] if effects == 10 else ["read", "write", "trap"]
        need(declaration["name"] == name
             and declaration["parameters"] == ["readbuf" if t == 6 else "mutbuf" for t in types]
             and declaration["root_bytes"] == list(extents)
             and declaration["machine_argument_words"] == 6
             and declaration["result"] == "u32" and declaration["effects"] == expected_effects,
             "exact closed export declaration: " + name)
        need(name in functions and functions[name].split(b"\n", 1)[0].endswith(
             (" -> (u32) effects(" + ",".join(expected_effects) + ") entry(start)").encode()),
             "original exported result/effects: " + name)
        expected_metadata.append(dict(name=name, parameters=list(types), result=3, effects=effects))
    meta = abi["expected_metadata"]
    need(meta["magic"] == "HIALVW01" and meta["version"] == 1 and meta["contract"] == 1
         and meta["metadata_component"] == dict(bytes=992, records=3, ordered_exports=expected_metadata),
         "exact three-record owner metadata expectation")
    need("conditional_entry" in abi["exports"][1]
         and abi["publication"]["conditional_publish_returns"] == 0
         and abi["publication"]["written_bytes"] == 128
         and abi["publication"]["all_six_dynamic_u64_values_captured_before_first_store"] is True
         and abi["publication"]["bytewise_nonatomic"] is True,
         "publication is conditional metadata, not independent authority")
    counts = dict(functions=13, blocks=57, call_sites=81, local_call_sites=81,
        external_call_sites=0, typed_instructions=510, indented_statement_lines=567,
        control_flow_edges=49)
    need(abi["source_graph_counts"][SOURCE] == counts, "owner source count receipt")
    graph = proof["source_graphs"][SOURCE]
    need(all(graph[key] == value for key, value in counts.items())
         and graph["all_calls_and_edges_type_checked"] is True
         and all(not call["external"] for call in graph["calls"]),
         "source-only call graph and declaration closure")
    need(abi["retained_helpers"] == proof["retained_helpers"], "retained owner helper identities")
    original = file_bytes(ROOT / "src/disk_init_user_context.hepta").decode("ascii")
    originals = {m[1]: m[0].encode("ascii") for m in
                 re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", original)}
    for name in ("context_read", "context_request_valid"):
        pin = abi["retained_helpers"][name]
        need(functions[name] == originals[name] and len(functions[name]) == pin["bytes"]
             and sha(functions[name]) == pin["sha256"] and pin["identical"] is True,
             "original helper bytes: " + name)
    need(sha(functions["owner_startup_valid"]) ==
         abi["retained_helpers"]["owner_startup_valid"]["adapted_sha256"],
         "exact frozen startup-reader adaptation")
    need(abi["source_inputs"] == proof["source_inputs"] and len(abi["source_inputs"]) == 13,
         "complete frozen authored input set")
    for name, pin in abi["source_inputs"].items():
        need(pin == {key: rows[name][key] for key in ("bytes", "sha256", "git_blob")},
             "author input identity: " + name)
    need(abi["scope"] == proof["scope"] and abi["scope"]["full_linux_acceptance"] == "HOLD",
         "original source-only scope")
    for name in ("runtime_activation", "actual_owner_allocation_bound",
                 "current_task_resolution_implemented", "default_runtime_integrated",
                 "task_authority_established", "mm_authority_established"):
        need(abi["scope"][name] is False, "no producer/runtime qualification: " + name)
    need(all(abi["scope"][name] == 0 for name in ("native_compiler_invocations",
        "linker_invocations", "native_subject_calls", "native_libraries_loaded",
        "prelink_entries_executed", "guest_executions", "source_model_calls")),
        "source-authorship counters remain distinct from this compile-only receipt")
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    need(lock["profile"] == PROFILE and lock["compiler_sha256"] == COMPILER_SHA
         and lock["compiler_bytes"] == COMPILER_BYTES and lock["metadata_contract"] == 1
         and lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
         and lock["public_view_runtime_alias_check"] is False
         and lock["ordinary_core_limits"] == dict(functions=128, blocks=1536, instructions=8192),
         "unchanged released producer and view contract")
    return rows, source

def qualified_compiler(directory):
    """Read the original qualification evidence; do not import/run bootstrap."""
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    raw_report = file_bytes(directory / "report.json")
    original = json.loads(raw_report)
    need(original["schema"] == "heptakernel.hia-link-views-bootstrap.v1"
         and original["status"] == "PASS"
         and original["native_successor_rebuilds"] == 3
         and original["all_four_native_executables_byte_identical"] is True
         and original["producer_sha256"] == lock["native_producer_sha256"]
         and original["source_and_producer_reread_unchanged"] is True,
         "retained compiler qualification report")
    binaries = []
    binary_rows = {}
    for name in ("compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2"):
        raw = file_bytes(directory / name)
        need(len(raw) == COMPILER_BYTES and sha(raw) == COMPILER_SHA,
             "original compiler bytes: " + name)
        binaries.append(raw)
        binary_rows[name] = identity(directory / name)
    need(all(raw == binaries[0] for raw in binaries), "complete four compiler byte equality")
    seed = file_bytes(directory / "candidate/candidate-seed.hepta")
    successor = file_bytes(directory / "candidate/candidate-self.hepta")
    need(sha(seed) == lock["seed_source_sha256"]
         and sha(successor) == lock["compiler_source_sha256"],
         "original compiler source identities")
    seed_parts = seed.split(b"\n", 1)
    successor_parts = successor.split(b"\n", 1)
    need(len(seed_parts) == len(successor_parts) == 2
         and seed_parts[1] == successor_parts[1]
         and seed_parts[0].decode() == lock["native_producer_input_header"]
         and successor_parts[0].decode() == lock["self_rebuild_input_header"],
         "original seed/self headers and complete shared body")
    return dict(directory=str(directory), compiler_sha256=COMPILER_SHA,
        compiler_bytes=COMPILER_BYTES, compiler_source_sha256=sha(successor),
        producer_sha256=lock["native_producer_sha256"],
        qualification_report=identity(directory / "report.json"),
        qualification_report_sha256=sha(raw_report), compiler_binaries=binary_rows,
        historical_native_successor_rebuilds=3,
        bootstrap_module_imported=False, bootstrap_invocations=0,
        method="read-only report/four-binary/two-source checks equivalent to pinned validate_compiler")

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
    for i, (name, params, extents, effects) in enumerate(EXPORTS):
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
        record = struct.pack("<5Q", 2, len(encoded), len(params), 3, effects)
        record += struct.pack("<16Q", *(list(params) + [0] * (16 - len(params))))
        record += encoded.ljust(128, b"\0") + struct.pack("<3Q", symbol_index, 0, 1)
        need(len(record) == 320, "complete fixed ABI record")
        expected_metadata += record
        records.append(dict(
            name=name, kind=2, parameters=list(params), result=3, effects=effects,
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
        local_source_call_sites=LOCAL_SOURCE_CALL_SITES, symbol_count=5,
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
    need(not output.exists(), "output must be fresh")
    need(not output.is_relative_to(views_directory) and not views_directory.is_relative_to(output)
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "output must be separate from fixed source and compiler inputs")
    output.mkdir(parents=True, exist_ok=False)
    report["output"] = str(output)
    sources, source = source_binding()
    report["source_inputs"] = sources
    report["source_input_paths"] = list(sources)
    report["compiler_profile"] = PROFILE
    report["readonly_helper_source"] = sources["tools/hia_linux_scalar_compile.py"]
    report["views_utility_core_source"] = sources[CORE]
    report["checker_source"] = sources[CHECKER]
    report["project_python_modules_loaded_from_verified_bytes"] = True
    report["unchanged_views_descriptor_constructed"] = False
    report["independent_fixed_export_signatures"] = list(FIXED_EXPORT_SIGNATURES)
    report["original_source_export_order"] = list(EXPORT_NAMES)
    report["unsplit_original_source_bytes"] = len(source)
    report["source_input_count"] = len(sources)
    report["verified_project_python_module_sources"] = {
        name: sources[name] for name in (CORE, "tools/hia_linux_scalar_compile.py")}
    report["producer_layout_basis"] = {name: sources[name] for name in
        ("tools/hia_link_views_overlay.py", "tools/hia_link_scalar_overlay.py") }
    report["compiler_inputs"] = compiler_inputs = inventory_tree(views_directory)
    need(len(compiler_inputs) == 43, "complete original 43-file compiler inventory")
    report["views_compiler_directory"] = str(views_directory)
    report["compiler_qualification"] = qualified_compiler(views_directory)
    compiler = views_directory / "compiler-rebuilt-2"
    need(identity(compiler)["sha256"] == COMPILER_SHA
         and identity(compiler)["bytes"] == COMPILER_BYTES
         and identity(compiler)["mode"] & 0o111, "fixed executable compiler")
    linker = LINKER.resolve(strict=True)
    need(linker == LINKER and linker.is_file(), "exact reviewed linker path")
    python = Path(sys.executable).resolve(strict=True)
    report["tools"] = tools = dict(views_compiler=identity(compiler),
                                   linker=identity(linker),python=identity(python))
    report["host_runtime"] = dict(python_version=sys.version,platform=sys.platform,
        compiler_environment=dict(PATH=""),tool_runtime_is_external_to_subject=True)
    report["source_snapshots"] = {}
    for name,row in sources.items():
        saved = copy_snapshot(row["path"],output/"inputs/source"/name)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"],
             "complete source snapshot")
        report["source_snapshots"][name] = saved
    report["compiler_snapshots"] = {}
    for name,row in compiler_inputs.items():
        saved = copy_snapshot(row["path"],output/"inputs/views-compiler"/name)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"],
             "complete compiler snapshot")
        report["compiler_snapshots"][name] = saved
    report["tool_snapshots"] = {}
    for name,row in tools.items():
        saved = copy_snapshot(row["path"],output/"inputs/tools"/name)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"],
             "complete tool snapshot")
        report["tool_snapshots"][name] = saved
    compiled = []
    report["compile_runs"] = []
    for index in (1,2):
        report["compiler_invocation_attempts"] += 1
        raw,row = command(output,"compile-"+str(index),[compiler],report,
                          stdin=source,env={"PATH":""})
        need(file_bytes(row["stdout"]["path"]) == raw, "compiler stdout exact readback")
        inspect_object(raw)
        compiled.append(raw)
        report["compile_runs"].append(row)
        report["native_compilations"] += 1
    need(compiled[0] == compiled[1], "two entire compiler outputs differ")
    object_path = output/"original.o"
    object_path.write_bytes(compiled[0])
    object_path.chmod(0o600)
    need(file_bytes(object_path) == compiled[0], "original object written bytes")
    original,metadata = inspect_object(compiled[0])
    need(metadata["records"] == 3
         and [row["register_words"] for row in metadata["exports"]] == [6, 6, 6]
         and [row["effects"] for row in metadata["exports"]] == [10, 14, 14],
         "three exact six-word owner signatures and independent effects")
    report["metadata"] = metadata
    report["identical_empty_PATH_compiles"] = 2
    report["original_object"] = identity(object_path)
    report["object_inventory"] = {"original.o":report["original_object"]}
    linked_path = output/"analysis.elf"
    report["linker_invocation_attempts"] += 1
    _,row = command(output,"link",[
        linker,"-shared","--no-undefined","-Bsymbolic","-z","noexecstack",
        "-e","0","-o",linked_path,object_path],report,env={"PATH":"","LC_ALL":"C"})
    linked_path.chmod(0o600)
    report["link_command"] = row
    report["text_binding"] = inspect_link(original,file_bytes(linked_path))
    report["analysis_elf"] = identity(linked_path)
    need(report["analysis_elf"]["mode"] & 0o111 == 0, "analysis ELF executable mode")

    need(file_bytes(object_path) == compiled[0], "original object changed during linking")
    need(source_binding()[0] == sources, "fixed source inventory changed")
    need(inventory_tree(views_directory) == compiler_inputs, "compiler inventory changed")
    need(qualified_compiler(views_directory) == report["compiler_qualification"],
         "retained compiler qualification changed")
    need({key:identity(row["path"]) for key,row in tools.items()} == tools,
         "executed tool bytes or modes changed")
    for group in ("source_snapshots","compiler_snapshots","tool_snapshots"):
        for row in report[group].values():
            need(identity(row["path"]) == row, "retained input snapshot changed")
    need(identity(object_path) == report["original_object"], "original object identity reread")
    need(identity(linked_path) == report["analysis_elf"], "static ELF identity reread")
    need(inspect_link(inspect_object(file_bytes(object_path))[0],file_bytes(linked_path))
         == report["text_binding"], "whole text/metadata static binding reread")
    need(len(report["commands"]) == 3
         and [row["label"] for row in report["commands"]] == ["compile-1","compile-2","link"],
         "exactly two original compiler calls and one static linker call")
    for row in report["commands"]:
        for stream in ("stdout","stderr"):
            need(identity(row[stream]["path"]) == row[stream],
                 "original command stream changed")
    report["command_streams_reread_unchanged"] = True
    report["complete_input_readback"] = True
    report["complete_source_inventory_rechecked"] = True
    report["complete_compiler_inventory_rechecked"] = True
    report["complete_artifact_inventory_rechecked"] = True
    report["artifact_inventory"] = inventory_tree(output,exclude=("report.json",))
    need(inventory_tree(output,exclude=("report.json",)) == report["artifact_inventory"],
         "complete artifact inventory changed")
    report["artifact_inventory_excludes"] = ["report.json"]
    report["status"] = "PASS"
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--views-compiler-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("output must be a fresh directory")
    report = dict(schema=SCHEMA, status="FAIL", source=SOURCE, source_sha256=SOURCE_SHA,
        native_compilations=0, compiler_invocation_attempts=0, linker_invocation_attempts=0,
        scope="Two original compiler invocations and one static closed-object link; no execution semantics.",
        utility_reuse="Unchanged42d654/038db verified-source-byte helpers; independently fixed export records.",
        workflow_qualification_performed=False, **NO_EXECUTION)
    receipt = output / "report.json"
    completed_receipt = False
    receipt_identity = None
    try:
        build(output, args.views_compiler_dir, report)
        commands = report.get("commands", [])
        report["actual_tool_process_starts"] = dict(
            original_compiler=sum(row.get("started") is True and row["label"].startswith("compile-")
                                  for row in commands),
            static_linker=sum(row.get("started") is True and row["label"] == "link"
                              for row in commands))
        need(report["actual_tool_process_starts"] == dict(original_compiler=2, static_linker=1),
             "exact compiler/static-linker process accounting")
        report["final_report_exact_byte_self_read_required"] = True
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with receipt.open("xb") as handle:
            handle.write(raw)
        need(file_bytes(receipt) == raw, "complete final PASS receipt byte readback")
        need(inventory_tree(output, exclude=("report.json",)) == report["artifact_inventory"],
             "complete artifact inventory after receipt write")
        receipt_identity = identity(receipt)
        need((receipt_identity["bytes"], receipt_identity["sha256"], receipt_identity["git_blob"])
             == (len(raw), sha(raw), git_blob(raw)), "final PASS receipt identity")
        completed_receipt = True
    except BaseException as error:
        # Remove an unverified PASS before any secondary stream/inventory I/O.
        # Only this invocation's new output directory may contain a receipt here.
        report["status"] = "FAIL"
        report["error"] = dict(type=type(error).__name__, message=str(error))
        commands = report.get("commands", [])
        report["actual_tool_process_starts"] = dict(
            original_compiler=sum(row.get("started") is True and row["label"].startswith("compile-")
                                  for row in commands),
            static_linker=sum(row.get("started") is True and row["label"] == "link"
                              for row in commands))
        secondary = []
        if "output" in report:
            try:
                receipt.unlink(missing_ok=True)
            except BaseException as cleanup_error:
                secondary.append("initial receipt cleanup: " + repr(cleanup_error))
            try:
                report["artifact_inventory"] = inventory_tree(output, exclude=("report.json",))
                report["artifact_inventory_excludes"] = ["report.json"]
            except BaseException as inventory_error:
                report["artifact_inventory"] = {}
                secondary.append("failure inventory: " + repr(inventory_error))
            report["secondary_failure_errors"] = secondary
            try:
                raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
                with receipt.open("xb") as handle:
                    handle.write(raw)
                need(file_bytes(receipt) == raw, "complete failed receipt byte readback")
                receipt_identity = identity(receipt)
                need((receipt_identity["bytes"], receipt_identity["sha256"], receipt_identity["git_blob"])
                     == (len(raw), sha(raw), git_blob(raw)), "final failed receipt identity")
                completed_receipt = True
            except BaseException as receipt_error:
                completed_receipt = False
                secondary.append("failed receipt write/readback: " + repr(receipt_error))
                try:
                    receipt.unlink(missing_ok=True)
                except BaseException as cleanup_error:
                    secondary.append("final receipt cleanup: " + repr(cleanup_error))
    summary = dict(status=report["status"], native_compilations=report["native_compilations"],
        actual_tool_process_starts=report.get("actual_tool_process_starts", {}),
        subject_entries_executed=0, native_libraries_loaded=0, guest_executions=0)
    if completed_receipt:
        summary["report"] = receipt_identity
    if report["status"] != "PASS":
        summary["error"] = report.get("error")
        summary["secondary_failure_errors"] = report.get("secondary_failure_errors", [])
    print(json.dumps(summary, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
