#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the one frozen five-machine-word VM seed.
The unchanged views utility core is not given a fake all-view descriptor.
This adapter fixes (readbuf,mutbuf,u64)->u32/effects14 and only runs the
original compiler twice and the system static linker once. No bootstrap,
subject entry, library loading, native prelink entry or guest is executed.
"""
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
CHECKER = "tools/check_disk_init_shared_vm_seed_compile.py"
SCHEMA = "heptakernel.disk-init-shared-vm-seed-compile.v1"
SOURCE = "src/disk_init_shared_vm_seed.hepta"
ABI = "compatibility/disk-init-shared-vm-seed-abi.json"
PROOF = "compatibility/disk-init-shared-vm-seed-static-proof.json"
PROFILE = "hepta.hia.program.link-views.v1"
SOURCE_BYTES = 54706
SOURCE_SHA = "386827d27d1348e06662ff5b9ba66661fe0471d503868f9e34a78b8aaee56e8b"
EXPORT = "native_disk_init_shared_vm_seed"
PARAMETERS = (6, 7, 1)
LOCAL_SOURCE_CALL_SITES = 114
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
_spec = importlib.util.spec_from_file_location("_seed_compile_readonly_utilities", CORE_PATH)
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
    actual_seed_entry_executed=False, actual_owner_initialization_validated=False,
    image_to_live_MM_authority_established=False, process_policy_produced=False)

FROZEN = json.loads(r'''{
  "arch/x86_64/disk_init_boot.S": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5",
  "compatibility/disk-init-shared-vm-coordinator-contract.json": "80652761c06583c9b2c590777d1b789b06f7a1c4",
  "compatibility/disk-init-shared-vm-seed-abi.json": "5c0196869bb4c6440c5cbe38f9187684728dcc77",
  "compatibility/disk-init-shared-vm-seed-static-proof.json": "e184c5422f2469f1588e5b727daa3b301e625b7f",
  "compatibility/disk-init-shared-vm-v2.json": "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "docs/disk-init-shared-vm-seed.md": "dfb83ca0e85e27fc184bb3581b7c5e51e447aaef",
  "src/disk_init_anon_coordinator.hepta": "76a1f7b18442f0e85dc0532e9eaa0b3b91f0084d",
  "src/disk_init_elf_accounting.hepta": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752",
  "src/disk_init_exec_start.hepta": "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6",
  "src/disk_init_pages_start.hepta": "1d6e03448a029216574193e904b46768afa24413",
  "src/disk_init_shared_vm_coordinator.hepta": "6b55d9d7baa7cb4a9b60c09351446335a36e4700",
  "src/disk_init_shared_vm_seed.hepta": "55575752a972bad512dfb0aec52dc80260ca6d60",
  "tools/author_disk_init_shared_vm_seed.py": "67b004dd1b1f779663ead988133b0fc53b050927",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/build_disk_init_runtime.py": "24d28b92b8632e2453de290613e2b689262e2bad",
  "tools/check_mm_policy_source_model.py": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')

def source_paths():
    return tuple(ROOT / name for name in sorted({*FROZEN, CHECKER}))


def source_binding():
    rows = {}
    for path in source_paths():
        name = path.relative_to(ROOT).as_posix()
        row = identity(path)
        if name in FROZEN:
            need(row["git_blob"] == FROZEN[name], "fixed source changed: " + name)
        rows[name] = row
    need(rows[CHECKER]["sha256"] == CHECKER_LOADED_SHA,
         "entry changed after the initial byte snapshot")
    need(rows[CORE]["sha256"] == CORE_SHA == _views.CORE_LOADED_SHA256
         and rows[CORE]["path"] == str(CORE_PATH),
         "loaded views utility bytes changed")
    need(rows["tools/hia_linux_scalar_compile.py"]["sha256"] == SHARED_SHA,
         "loaded pure ELF/identity helper bytes changed")
    source = file_bytes(ROOT / SOURCE)
    need(len(source) == SOURCE_BYTES and sha(source) == SOURCE_SHA,
         "complete original seed source")
    header = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"
              "fn " + EXPORT
              + "(start_image:readbuf,start_owners:mutbuf,start_ceiling:u64) -> (u32)"
              " effects(read,write,trap) entry(start)\n").encode("ascii")
    need(source.startswith(header) and not re.search(rb"^import ", source, re.M),
         "one exact closed five-word export")
    need(source.endswith(b"\n") and b"\r" not in source
         and all(line.strip() for line in source.splitlines()), "canonical HIA text")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    need(abi["profile"] == PROFILE and abi["source"] == SOURCE
         and abi["source_bytes"] == SOURCE_BYTES and abi["source_sha256"] == SOURCE_SHA
         and proof["source"] == SOURCE and proof["source_sha256"] == SOURCE_SHA
         and proof["abi_sha256"] == rows[ABI]["sha256"], "source/ABI/proof identities")
    expected = dict(name=EXPORT, parameters=["readbuf","mutbuf","u64"],
        parameters_type_ids=[6,7,1], result="u32", result_type_id=3,
        effects=["read","write","trap"], effects_mask=14,
        machine_argument_words=5, view_contract=1)
    need(abi["exports"] == [expected] and abi["imports"] == []
         and abi["result"] == "u32" and abi["effects"] == ["read","write","trap"]
         and abi["machine_argument_words"] == 5, "fixed mixed-view/scalar ABI")
    parameters = abi["parameters"]
    need(len(parameters) == 3 and parameters[0]["type"] == "readbuf"
         and parameters[0]["minimum_bytes"] == 176 and parameters[0]["maximum_bytes"] == 65536
         and parameters[1]["type"] == "mutbuf" and parameters[1]["bytes"] == 65600
         and parameters[2]["type"] == "u64"
         and parameters[2]["minimum"] == 1073774592 and parameters[2]["maximum"] == 1074036736
         and parameters[2]["is_RLIMIT_DATA_byte_count"] is False
         and parameters[2]["has_RLIM_INFINITY_special_case"] is False,
         "original roots and absolute ceiling contract")
    counts = dict(functions=len(re.findall(rb"^fn ", source, re.M)),
        blocks=len(re.findall(rb"^block ", source, re.M)),
        internal_call_sites=len(re.findall(rb" = call\(", source)),
        value_instructions=len(re.findall(rb"^  (?:\w+:\w+|_) = ", source, re.M)),
        terminators=len(re.findall(rb"^  (?:branch |jump |ret\()", source, re.M)))
    need(counts == dict(functions=15,blocks=85,internal_call_sites=114,
                        value_instructions=848,terminators=85),
         "fixed source inventory")
    need(abi["source_structure"] == proof["source_structure"]
         and all(abi["source_structure"][key] == value for key,value in counts.items()),
         "authored source inventory agreement")
    need(len(abi["dependencies"]) == 11, "complete author dependency closure")
    for name, value in abi["dependencies"].items():
        need(value == {key:rows[name][key] for key in ("bytes","sha256","git_blob")},
             "authored dependency identity: " + name)
    need(abi["scope"] == proof["scope"] and abi["scope"]["status"] == "INACTIVE_SOURCE_ONLY"
         and abi["scope"]["runtime_route_installed"] is False
         and abi["scope"]["actual_owner_union_or_initialization_validated"] is False,
         "compile observation does not replace original source scope")
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    need(lock["profile"] == PROFILE and lock["compiler_sha256"] == COMPILER_SHA
         and lock["compiler_bytes"] == COMPILER_BYTES
         and lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
         and lock["metadata_contract"] == 1 and lock["public_view_runtime_alias_check"] is False,
         "unchanged released compiler and view contract")
    linux = json.loads(file_bytes(ROOT / "compatibility/linux-source-lock.json"))
    need(linux["linux"]["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
         "unchanged pinned Linux source basis")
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

# Complete canonical object/link checks from the frozen utility core, specialized
# to this exact mixed signature. No existing descriptor guard is bypassed.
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
    record = struct.pack("<5Q", 2, len(EXPORT), len(PARAMETERS), 3, 14)
    record += struct.pack("<16Q", *(list(PARAMETERS) + [0] * (16 - len(PARAMETERS))))
    record += EXPORT.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 1)
    expected_metadata = b"HIALVW01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete borrowed-view ABI metadata")
    return obj, dict(magic="HIALVW01", version=1, records=1, metadata_bytes=352,
        export=EXPORT, kind=2, parameters=list(PARAMETERS), result=3, effects=14,
        register_words=sum(2 if typ in (6, 7) else 1 for typ in PARAMETERS), contract=1,
        symbol_index=2, metadata_call_sites=0, local_source_call_sites=LOCAL_SOURCE_CALL_SITES,
        imports=0, external_relocations=0,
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
    report["independent_fixed_signature"] = dict(parameters=[6,7,1],result=3,effects=14,
                                                machine_argument_words=5)
    report["compiler_inputs"] = compiler_inputs = inventory_tree(views_directory)
    need(len(compiler_inputs) > 0, "empty compiler inventory")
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
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--views-compiler",type=Path,required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("output must be a fresh directory")
    report = dict(schema=SCHEMA,status="FAIL",source=SOURCE,source_sha256=SOURCE_SHA,
        native_compilations=0,compiler_invocation_attempts=0,linker_invocation_attempts=0,
        scope="Two original compiler invocations and one static closed-object link; no execution semantics.",
        utility_reuse="Unchanged42d654/038db byte-loaded helpers; independent fixed mixed ABI.",
        workflow_qualification_performed=False,**NO_EXECUTION)
    try:
        build(output,args.views_compiler,report)
    except Exception as error:
        report["status"] = "FAIL"
        report["error"] = dict(type=type(error).__name__,message=str(error))
    commands = report.get("commands",[])
    report["actual_tool_process_starts"] = dict(
        original_compiler=sum(row.get("started") is True and row["label"].startswith("compile-")
                              for row in commands),
        static_linker=sum(row.get("started") is True and row["label"] == "link"
                          for row in commands))
    if output.is_dir():
        if report["status"] != "PASS":
            report["artifact_inventory"] = inventory_tree(output,exclude=("report.json",))
            report["artifact_inventory_excludes"] = ["report.json"]
        report_path = output/"report.json"
        report["final_report_exact_byte_self_read_required"] = True
        raw = (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8")
        report_created = False
        try:
            with report_path.open("xb") as handle:
                report_created = True
                handle.write(raw)
            need(file_bytes(report_path) == raw, "final report exact byte readback")
        except Exception:
            if report_created and report_path.is_file():
                report_path.unlink()
            raise
        print(json.dumps(dict(status=report["status"],report=identity(report_path),
            native_compilations=report["native_compilations"],
            actual_tool_process_starts=report["actual_tool_process_starts"],
            subject_entries_executed=0,native_libraries_loaded=0,guest_executions=0),sort_keys=True))
    else:
        print(json.dumps(report,sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
