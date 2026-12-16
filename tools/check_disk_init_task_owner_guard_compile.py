#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the frozen readonly task-owner guard source.
The unchanged views utility core is not given a false all-view descriptor.
The exact signature is (readbuf,u64,u64,u64)->u32/effects10. Only the
original compiler twice and one static linker invocation are implemented.
No subject entry, source-model/provider call, library or guest is run."""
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
CHECKER = "tools/check_disk_init_task_owner_guard_compile.py"
SCHEMA = "heptakernel.disk-init-task-owner-guard-compile.v1"
SOURCE = "src/disk_init_task_owner_guard.hepta"
ABI = "compatibility/disk-init-task-owner-guard-abi.json"
PROOF = "compatibility/disk-init-task-owner-guard-static-proof.json"
PROFILE = "hepta.hia.program.link-views.v1"
SOURCE_BYTES = 8253
SOURCE_SHA = '7bd50db9c13ecc67104ee34a92babb7a8637242b92c80e65f2cd33eb2d5b46db'
EXPORT = "native_disk_init_task_owner_guard"
PARAMETERS = (6, 1, 1, 1)
EXPORT_NAMES = (EXPORT,)
FIXED_EXPORT_SIGNATURES = (dict(name=EXPORT, parameters=list(PARAMETERS),
    result=3, effects=10, machine_argument_words=5),)
LOCAL_SOURCE_CALL_SITES = 19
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
_spec = importlib.util.spec_from_file_location("_task_guard_compile_readonly_utilities", CORE_PATH)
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
  "compatibility/disk-init-task-owner-abi.json": "f27505b15b3914081ab7afa8bf740e6e37a23b51",
  "compatibility/disk-init-task-owner-guard-abi.json": "166a0584254927597f696c622dc25b87568b8559",
  "compatibility/disk-init-task-owner-guard-static-proof.json": "34ad6f9a18ff09f7d228600da4646cc4c8c13d37",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "docs/disk-init-task-owner-guard.md": "fd665c73134087db79af5bfa33ac025b5ce0b1a3",
  "src/disk_init_task_owner.hepta": "5594894c1e37ddae5c0b8bfe52c1730364e10817",
  "src/disk_init_task_owner_guard.hepta": "f2f90698ce13311347c4d02f1e67b9ffc486f8bf",
  "tools/author_disk_init_task_owner_guard.py": "80aacc7a1e5eec7c0f66dc0a67a3ae2dfa78be6e",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')

def source_paths():
    return tuple(ROOT / name for name in sorted({*FROZEN, CHECKER}))


def source_binding():
    """Bind one immutable mixed-argument readonly source; never invoke its author."""
    rows = {}
    for path in source_paths():
        relative = path.relative_to(ROOT).as_posix()
        need(path.is_file() and not path.is_symlink()
             and path.resolve().is_relative_to(ROOT), "regular fixed source: " + relative)
        row = identity(path)
        if relative in FROZEN:
            need(row["git_blob"] == FROZEN[relative], "frozen source changed: " + relative)
        rows[relative] = row
    need(len(FROZEN) == 16 and len(rows) == 17, "complete fixed guard source inventory")
    need(rows[CHECKER]["path"] == str(Path(__file__).resolve())
         and rows[CHECKER]["sha256"] == CHECKER_LOADED_SHA, "entry source changed")
    need(rows[CORE]["sha256"] == CORE_SHA and file_bytes(CORE_PATH) == _CORE_BYTES,
         "same verified views utility bytes")
    need(rows["tools/hia_linux_scalar_compile.py"]["sha256"] == SHARED_SHA,
         "unchanged pure ELF/hash parser")
    source = file_bytes(ROOT / SOURCE)
    need(len(source) == SOURCE_BYTES and sha(source) == SOURCE_SHA, "whole original guard source")
    text = source.decode("ascii")
    header = "hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"
    need(text.startswith(header) and text.endswith("\n") and "\r" not in text
         and all(line.strip() for line in text.splitlines()), "canonical original guard source")
    need(not re.search(r"(?m)^(?:import|extern) ", text) and "buffer.store(" not in text,
         "closed readonly guard source")
    functions = {m[1]: m[0].encode("ascii") for m in
                 re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", text)}
    need(list(functions) == [EXPORT, "owner_bound_record_valid", "context_read"]
         and len(re.findall(r"(?m)^block ", text)) == 19
         and len(re.findall(r" = call\(", text)) == LOCAL_SOURCE_CALL_SITES
         and len(re.findall(r"(?m)^  \w+:\w+ = ", text)) == 149
         and len(re.findall(r"(?m)^  (?:ret\(|jump |branch )", text)) == 19,
         "complete frozen guard structure")
    calls = [json.loads(m[1])["function"] for m in
             re.finditer(r" = call\([^\n]*\) (\{[^\n]*\})$", text, re.M)]
    need(len(calls) == 19 and set(calls) <= set(functions), "all guard calls local")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    source_id = {key: rows[SOURCE][key] for key in ("bytes", "sha256", "git_blob")}
    need(abi["schema"] == "heptakernel.disk-init-task-owner-guard-abi.v1"
         and abi["profile"] == PROFILE and abi["source"] == SOURCE
         and abi["source_identity"] == source_id, "fixed guard ABI/source identity")
    need(proof["schema"] == "heptakernel.disk-init-task-owner-guard-conditional-source-proof.v1"
         and proof["source"] == source_id
         and proof["abi"] == {key: rows[ABI][key] for key in ("bytes", "sha256", "git_blob")},
         "fixed conditional source proof")
    need(abi["export"] == EXPORT and abi["parameters"] == ["readbuf", "u64", "u64", "u64"]
         and abi["exact_root_bytes"] == [128] and abi["machine_argument_words"] == 5
         and abi["result"] == "u32" and abi["effects"] == ["read", "trap"],
         "exact mixed readonly exported signature")
    need(abi["expected_metadata"] == dict(bytes=352, contract=1, effect_mask=10,
        exports=1, imports=0, magic="HIALVW01", result_type=3, section=".hia.abi",
        types=[6, 1, 1, 1]), "complete fixed guard ABI expectation")
    counts = dict(functions=3, blocks=19, call_sites=19, external_call_sites=0,
                  store_instructions=0, typed_instructions=149)
    need(abi["source_graph"] == proof["source_graph"] == counts,
         "original source graph counts")
    original = file_bytes(ROOT / "src/disk_init_task_owner.hepta").decode("ascii")
    original_functions = {m[1]: m[0].encode("ascii") for m in
                 re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", original)}
    need(set(proof["exact_helper_lineage"]) == {"owner_bound_record_valid", "context_read"},
         "both original readonly helpers")
    for name, pin in proof["exact_helper_lineage"].items():
        raw = functions[name]
        need(raw == original_functions[name]
             and pin == dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw)),
             "unchanged original helper: " + name)
    need(len(abi["frozen_inputs"]) == 5, "complete guard author input closure")
    for name, pin in abi["frozen_inputs"].items():
        need(pin == {key: rows[name][key] for key in ("bytes", "sha256", "git_blob")},
             "author input identity: " + name)
    need(abi["expected_relations"] == dict(callback_equal_owner_field=True,
        incoming_frame_below_syscall_top=160, observation_rsp_below_syscall_top=224)
        and abi["owner_field_offsets"] == dict(callback=96, initial_frame=104, syscall_stack_top=80),
        "fixed scalar observation roles")
    need(abi["statuses"] == dict(callback=5, frame=3, record=2, shape=1, stack=4, success=0)
         and abi["all_results_preserve_owner"] is True
         and abi["scalar_addresses_dereferenced"] is False, "readonly component status scope")
    need(abi["full_linux_acceptance"] == "HOLD"
         and all(abi[name] is False for name in ("actual_callsite_integrated",
            "actual_owner_storage_bound", "compiler_qualified", "native_qualified"))
         and all(value == 0 for value in proof["executions"].values()),
         "original source authorship scope is not current compile/runtime evidence")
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
    need(set(obj["symbols"]) == {".symtab"} and len(obj["symbols"][".symtab"]) == 3,
         "one exact closed three-symbol object table")
    name, info, other, section, value, size = SYMBOL.unpack_from(symbols_raw, 48)
    need((name, info, other, section) == (1, 18, 0, 1), "single export symbol")
    need(size > 0 and value <= len(text) and size <= len(text) - value, "export text span")
    need(value + size == len(text), "single measured wrapper ends original text")
    metadata = sections[".hia.abi"]["data"]
    record = struct.pack("<5Q", 2, len(EXPORT), len(PARAMETERS), 3, 10)
    record += struct.pack("<16Q", *(list(PARAMETERS) + [0] * (16 - len(PARAMETERS))))
    record += EXPORT.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 1)
    expected_metadata = b"HIALVW01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete borrowed-view ABI metadata")
    return obj, dict(magic="HIALVW01", version=1, records=1, metadata_bytes=352,
        export=EXPORT, kind=2, parameters=list(PARAMETERS), result=3, effects=10,
        register_words=sum(2 if typ in (6, 7) else 1 for typ in PARAMETERS), contract=1,
        symbol_index=2, metadata_call_sites=0, local_source_call_sites=LOCAL_SOURCE_CALL_SITES,
        imports=0, external_relocations=0,
        complete_metadata_compared=True, complete_canonical_object_layout_checked=True,
        text_bytes=len(text), text_sha256=sha(text), metadata_sha256=sha(metadata),
        export_offset=value, export_bytes=size)

def inspect_link(original, raw):
    """Bind the one original complete text/ABI and each of its single symbols."""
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
    need(sections[".hia.abi"]["data"] == original_abi and len(original_abi) == 352,
         "whole linked single-record ABI differs")
    need(set(linked["symbols"]) == {".dynsym", ".symtab"}, "exact linked symbol tables")
    locations = {name: {} for name in EXPORT_NAMES}
    for table_name, symbols in linked["symbols"].items():
        if table_name == ".dynsym":
            need(len(symbols) == 2, "exactly single public dynamic symbols")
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
        exported_symbols=bindings, complete_single_export_binding=True,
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
    need(metadata["register_words"] == 5, "mixed ABI has exactly five machine words")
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
