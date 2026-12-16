#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only complete-byte binding for the fixed ELF accounting view component.

Only the released views compiler and system linker may run. The original HIA
subject, native prelink gate and analysis ELF are never executed or loaded.
This checker is independent of the scalar FrozenComponent configuration.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-elf-accounting-compile.v1"
CHECKER = "tools/check_disk_init_elf_accounting_compile.py"
WORKFLOW = ".github/workflows/native-hia-elf-accounting.yml"
SOURCE = "src/disk_init_elf_accounting.hepta"
ABI = "compatibility/disk-init-elf-accounting-abi.json"
PROOF = "compatibility/disk-init-elf-accounting-static-proof.json"
EXPORT = "native_disk_init_elf_accounting"
SOURCE_BYTES = 32146
SOURCE_SHA = "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543"
PROFILE = "hepta.hia.program.link-views.v1"
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
COMPILER_BYTES = 810457
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
FROZEN = json.loads("{\"src/elf64_load_segments.hepta\":\"607b1f1af00a972c09d718a6f7873e44216274c9\",\"src/elf64_load_metadata.hepta\":\"edbd921a220ecae9ddf7effca59472ee37108b7b\",\"src/disk_init_elf_layout.hepta\":\"4a2b548c1ede31769f1f0da78a6e83add19e0766\",\"compatibility/disk-init-elf-layout-abi.json\":\"c48983168391ff8c44e13efb5b13bf6670e43fa5\",\"src/disk_init_brk_init.hepta\":\"3e09b82e35decf63b9c1f32eb66fb0635a2326c1\",\"compatibility/disk-init-brk-init-abi.json\":\"bf57b0b5cd2f10914dea51a78d6f9c5c4c8b79d1\",\"compatibility/elf64-load-metadata-abi.json\":\"506062a061799bc27d90acda2fdbdb7c5bc95f48\",\"compatibility/linux-source-lock.json\":\"dabc591ebc7ecb40cb4a6760d783b44412428b89\",\"compatibility/hia-link-views-toolchain-lock.json\":\"7e6827c207e0cb5755d9f49c5389c14a1163dc3e\",\"src/disk_init_elf_accounting.hepta\":\"23fe59204a9e81c0a0f4ba15a53c42299bfa0752\",\"compatibility/disk-init-elf-accounting-abi.json\":\"a99484286d24d7c8a8a65c470ea187e4677856f3\",\"compatibility/disk-init-elf-accounting-static-proof.json\":\"f93f0bae24ad2ea49b29968879f5d1a5e0f2c566\",\"docs/disk-init-elf-accounting.md\":\"4cb85e04f01a36ed05f18848f0e6db799b5e9bd5\",\"tools/author_disk_init_elf_accounting.py\":\"641352ec1593f20349f90435b3da1cc93c151ad8\",\"tools/bootstrap_hia_link_views.py\":\"d1ff192c44aea76f14f6cd563109c5f4d3919457\",\"tools/hia_link_views_overlay.py\":\"3b0ec64518bfa5b52eeb11fd8fafe14bad0728db\",\"tools/hia_link_scalar_overlay.py\":\"6fff5b8c428dc19e03d46b1f9bcfbc885e651275\",\"tools/hia_linux_scalar_compile.py\":\"038dbfc4f29edbac9016a25a4f3d798b3ed589d7\"}")
SOURCE_PATHS = tuple(sorted({*FROZEN, CHECKER, WORKFLOW}))
SHARED_PATH = ROOT / "tools/hia_linux_scalar_compile.py"
SHARED_SHA = "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
if SHARED_PATH.is_symlink() or not SHARED_PATH.is_file():
    raise SystemExit("regular read-only helper source required")
_shared_raw = SHARED_PATH.read_bytes()
if hashlib.sha256(_shared_raw).hexdigest() != SHARED_SHA:
    raise SystemExit("frozen read-only helper source changed")
_shared_spec = importlib.util.spec_from_file_location(
    "_elf_accounting_readonly_helpers", SHARED_PATH)
if _shared_spec is None:
    raise SystemExit("read-only helper loader unavailable")
_helpers = importlib.util.module_from_spec(_shared_spec)
sys.modules[_shared_spec.name] = _helpers
exec(compile(_shared_raw, str(SHARED_PATH), "exec", dont_inherit=True), _helpers.__dict__)
if _helpers.ROOT != ROOT:
    raise SystemExit("read-only helper root mismatch")
need = _helpers.need
sha = _helpers.sha
git_blob = _helpers.git_blob
file_bytes = _helpers.file_bytes
identity = _helpers.identity
inventory_tree = _helpers.inventory_tree
copy_snapshot = _helpers.copy_snapshot
json_write = _helpers.json_write
parse_elf = _helpers.parse_elf
ELF_HEADER = _helpers.ELF_HEADER
SECTION = _helpers.SECTION
SYMBOL = _helpers.SYMBOL
NAMES = _helpers.NAMES
NO_EXECUTION = dict(
    subject_entries_executed=0, native_prelink_entries_executed=0,
    native_libraries_loaded=0, guest_executions=0, privileged_executions=0,
    runtime_activation=False, shared_vm_integrated=False,
    physical_effects_qualified=False, native_prelink_admission_qualified=False,
    execution_semantics_qualified=False, full_runtime_stack_qualified=False,
    full_linux_acceptance="HOLD", full_hia_rewrite_complete=False,
)


def source_paths():
    return tuple(ROOT / relative for relative in SOURCE_PATHS)


def source_binding():
    rows = {}
    for relative in SOURCE_PATHS:
        row = identity(ROOT / relative)
        if relative in FROZEN:
            need(row["git_blob"] == FROZEN[relative], "reviewed input changed: " + relative)
        rows[relative] = row
    raw = file_bytes(ROOT / SOURCE)
    need(len(raw) == SOURCE_BYTES and sha(raw) == SOURCE_SHA, "whole original HIA source identity")
    need(raw.startswith(("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n").encode()),
         "original borrowed-view module header")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    linux = json.loads(file_bytes(ROOT / "compatibility/linux-source-lock.json"))
    need(abi["schema"] == "heptakernel.disk-init-elf-accounting-abi.v1", "ABI schema")
    need(abi["source"] == SOURCE and abi["source_sha256"] == SOURCE_SHA, "ABI source")
    need(abi["profile"] == lock["profile"] == PROFILE, "released borrowed-view profile")
    need(abi["export"] == EXPORT and abi["external_imports"] == [], "one closed view export")
    need(abi["parameters"] == ["readbuf", "mutbuf"] and abi["result"] == "u32", "view/result types")
    need(abi["effects"] == ["read", "write", "trap"] and abi["machine_argument_words"] == 4,
         "effects and two-view register contract")
    need(abi["input"]["image_bytes"] == [176, 65536] and abi["record"]["bytes"] == 48,
         "input/output extents")
    need(abi["record"]["failure_preserves_all_record_bytes"] is True
         and abi["record"]["includes_current_break"] is False, "record scope")
    need(lock["compiler_sha256"] == abi["compiler"]["compiler_sha256"] == COMPILER_SHA
         and lock["compiler_bytes"] == COMPILER_BYTES, "compiler lock")
    need(lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
         and lock["metadata_contract"] == 1, "borrowed-view metadata contract")
    need(abi["linux_basis"]["commit"] == linux["linux"]["commit"] == LINUX_COMMIT,
         "Linux baseline")
    need(proof["schema"] == "heptakernel.disk-init-elf-accounting-static-derivation.v1"
         and proof["status"] == "SOURCE_DERIVATION_ONLY", "source derivation identity")
    need(proof["source"] == dict(path=SOURCE, bytes=SOURCE_BYTES, sha256=SOURCE_SHA,
                                 git_blob=FROZEN[SOURCE]), "source derivation binding")
    counts = dict(functions=10, blocks=67, indented_statement_lines=563, local_call_sites=56)
    need(abi["compiler"]["source_counts"] == counts, "declared source graph")
    graph = proof["source_graph"]
    need({name: graph[name] for name in counts} == counts, "complete source graph inventory")
    need(graph["external_imports"] == 0 and graph["all_local_calls_resolved"] is True
         and graph["all_branch_and_jump_arities_match"] is True, "closed source graph")
    need(proof["compiled_qualification"] is False
         and proof["runtime_call_evidence"] is False, "source derivation is not runtime evidence")
    need(abi["source_inputs"] == proof["source_inputs"], "same retained source closure")
    for relative, expected in abi["source_inputs"].items():
        row = rows[relative]
        actual = dict(path=relative, bytes=row["bytes"], sha256=row["sha256"], git_blob=row["git_blob"])
        need(actual == expected, "retained component input identity: " + relative)
    return rows, raw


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
    record = struct.pack("<5Q", 2, len(EXPORT), 2, 3, 14)
    record += struct.pack("<16Q", *([6, 7] + [0] * 14))
    record += EXPORT.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 1)
    expected_metadata = b"HIALVW01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete borrowed-view ABI metadata")
    return obj, dict(magic="HIALVW01", version=1, records=1, metadata_bytes=352,
        export=EXPORT, kind=2, parameters=[6, 7], result=3, effects=14, register_words=4, contract=1,
        symbol_index=2, metadata_call_sites=0, local_source_call_sites=56,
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
    need(sources[CHECKER]["path"] == str(Path(__file__).resolve()), "checker source path")
    compiler_inputs = inventory_tree(views_directory)
    need(compiler_inputs, "empty compiler inventory")
    report["compiler_inputs"] = compiler_inputs
    report["views_compiler_directory"] = str(views_directory)
    bootstrap_path = ROOT / "tools/bootstrap_hia_link_views.py"
    bootstrap_raw = file_bytes(bootstrap_path)
    need(sha(bootstrap_raw) == sources["tools/bootstrap_hia_link_views.py"]["sha256"],
         "bootstrap execution bytes differ from frozen source")
    spec = importlib.util.spec_from_file_location(
        "elf_accounting_locked_views_bootstrap", bootstrap_path)
    need(spec is not None, "bootstrap module specification")
    bootstrap = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bootstrap
    exec(compile(bootstrap_raw, str(bootstrap_path), "exec", dont_inherit=True),
         bootstrap.__dict__)
    report["bootstrap_source_execution"] = dict(
        path=str(bootstrap_path), sha256=sha(bootstrap_raw),
        git_blob=git_blob(bootstrap_raw), mode="verified-python-source-bytes",
        bytecode_cache_used=False)
    report["compiler_qualification"] = bootstrap.validate_compiler(views_directory)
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
        scope="compile-only-original-borrowed-view-component-and-static-complete-byte-binding",
        native_compilations=0, **NO_EXECUTION)
    try:
        build(args.output, args.views_compiler_dir, report)
        receipt = Path(report["output"]) / "report.json"
        json_write(receipt, report)
        need(json.loads(file_bytes(receipt)) == report, "receipt readback")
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
                need(json.loads(file_bytes(receipt)) == report, "failed receipt readback")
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
