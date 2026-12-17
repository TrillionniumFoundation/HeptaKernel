#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently read the original two-profile accounting compilation.

Only stdlib file, JSON, AST and ELF byte inspection occurs here. The original
observer, original helper functions, compiler, subjects and model are never
imported or executed. No linked image or hardware effect is produced.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import struct
import sys

WORK = Path("/workspace/scratch/8180d1087e74/heptakernel-8180")
RUN = WORK / "vm-stat-account-compile-run-01"
BUILD = RUN / "original-run"
OUT = WORK / "vm-stat-account-compile-independent-review"
REPORT_BLOB = "2dd1d2a53b93b07ad933cfe7603fb403b3207b03"
OBSERVER_BLOB = "2cfb809c5aafbd2e38b91d5bf56a6edd89afe5d0"
CATALOG_BLOB = "5b85d7dda23e89525898e488c8d2b5d9963b353f"
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
PROFILES = {
    "disabled": ("native_linux_vm_stat_account_shadow_disabled",
                 "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
                 "e33fb50c8ddb60a22c1addafadc5fda410b2b55b",
                 "17fd98a13d3d8f032fc805628865ce0e6bf64daf", False),
    "enabled": ("native_linux_vm_stat_account_shadow_enabled",
                "f22a6887e224d9533dc6829eac1f2ec20e4dfbae",
                "3172be28bdb668884edf4176d6b2971aaca3bf3f",
                "79bcad075a754cc63177126fe401d8d1b78c10cc", True),
}
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
IDENTITY_KEYS = ("bytes", "sha256", "git_blob")
RAW_INPUTS = {}
MODES = {}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def projection(row):
    return {key: row[key] for key in IDENTITY_KEYS}

def take(path, expected=None, blob=None):
    path = Path(path)
    mode = path.lstat().st_mode
    need(stat.S_ISREG(mode) and not path.is_symlink(), "regular input required: " + str(path))
    raw = path.read_bytes()
    ident = identity(raw)
    if expected is not None:
        need(ident == projection(expected), "whole input identity differs: " + str(path))
    if blob is not None:
        need(ident["git_blob"] == blob, "fixed Git identity differs: " + str(path))
    if path in RAW_INPUTS:
        need(RAW_INPUTS[path] == raw and MODES[path] == stat.S_IMODE(mode),
             "input changed across reads: " + str(path))
    else:
        RAW_INPUTS[path], MODES[path] = raw, stat.S_IMODE(mode)
    return raw

def decode_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def relative(root, name):
    part = Path(name)
    need(not part.is_absolute() and part.parts and ".." not in part.parts
         and "\\" not in name and "\0" not in name, "bounded relative name")
    p = root
    for bit in part.parts:
        p = p / bit
        need(not p.is_symlink(), "symlink path")
    return p

def tree_state(root):
    rows = {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        need(not path.is_symlink() and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)),
             "only regular tree members")
        rows[path.relative_to(root).as_posix()] = {
            "kind": "directory" if stat.S_ISDIR(mode) else "file",
            "mode": stat.S_IMODE(mode)}
    return rows

def files_in(root):
    return {name for name, row in tree_state(root).items() if row["kind"] == "file"}

def original_definitions(raw, expected, functions, constants):
    """Compare complete selected Python source segments as data only."""
    text = raw.decode("utf-8")
    selected = {}
    found_f, found_c = set(), set()
    for node in ast.parse(text).body:
        name = None
        if isinstance(node, ast.FunctionDef) and node.name in functions:
            name = node.name
            found_f.add(name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
            name = node.targets[0].id
            found_c.add(name)
        if name is not None:
            need(name not in selected, "unique selected original definition")
            selected[name] = identity(ast.get_source_segment(text, node).encode())
    need(found_f == functions and found_c == constants, "exact original definition sets")
    need(expected == {"source": identity(raw), "functions": sorted(functions),
        "constants": sorted(constants), "complete_definition_identities": selected},
        "all complete original definition identities")
    return {"source": identity(raw), "functions": sorted(functions), "constants": sorted(constants),
            "definitions_compared": len(selected), "definitions_executed": False}

def inspect_object(raw, export):
    """Reconstruct every canonical ELF byte using independently defined fields."""
    need(len(raw) >= 576, "complete ELF")
    head = ELF_HEADER.unpack_from(raw)
    need(head[0] == b"\x7fELF\x02\x01\x01" + bytes(9) and head[1:6] == (1, 62, 1, 0, 0),
         "ELF64 little-endian x86_64 relocatable, no entry or program headers")
    need(head[7:] == (0, 64, 0, 0, 64, 8, 4), "fixed eight section layout")
    shoff = head[6]
    need(shoff + 8 * SECTION.size == len(raw), "section table reaches EOF")
    sections = [SECTION.unpack_from(raw, shoff + n * SECTION.size) for n in range(8)]
    text_len = sections[1][5]
    need(0 < text_len <= len(raw) - 64, "bounded text")
    text = raw[64:64 + text_len]
    symbols_at = (64 + text_len + 7) & ~7
    strings = b"\0" + export.encode("ascii") + b"\0"
    shstrings = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    strings_at = symbols_at + 3 * SYMBOL.size
    shstrings_at = strings_at + len(strings)
    abi_at = (shstrings_at + len(shstrings) + 7) & ~7
    expected_shoff = abi_at + 352
    exported = SYMBOL.unpack_from(raw, symbols_at + 48)
    need(exported[:4] == (1, 18, 0, 1), "single defined global function; no weak/import symbols")
    value, size = exported[4:]
    need(0 < size <= text_len and value + size == text_len, "final complete exported wrapper span")
    metadata = (b"HIALVW01" + struct.pack("<3Q", 1, 1, 320)
        + struct.pack("<5Q", 2, len(export), 2, 3, 14)
        + struct.pack("<16Q", 6, 7, *([0] * 14))
        + export.encode("ascii").ljust(128, b"\0")
        + struct.pack("<3Q", 2, 0, 1))
    need(len(metadata) == 352, "full one-record views ABI")
    header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_shoff, 0, 64, 0, 0, 64, 8, 4)
    symbol_bytes = bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0) + SYMBOL.pack(1, 18, 0, 1, value, size)
    expected_sections = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_len, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, shstrings_at, len(shstrings), 0, 0, 1, 0),
        (33, 1, 0, 0, shstrings_at + len(shstrings), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, abi_at, 0, 2, 1, 8, 24),
        (60, 1, 0, 0, abi_at, 352, 0, 0, 8, 0),
    ]
    expected = (header + text + bytes(symbols_at - 64 - text_len) + symbol_bytes
        + strings + shstrings + bytes(abi_at - shstrings_at - len(shstrings)) + metadata
        + b"".join(SECTION.pack(*row) for row in expected_sections))
    need(sections == expected_sections and raw == expected, "entire ELF including all padding and tables")
    need(raw[abi_at:abi_at + 352] == metadata, "entire original metadata")
    return {"object": identity(raw), "text": identity(text), "metadata": identity(metadata),
            "ELF_type": "ET_REL", "entry": 0, "section_count": 8, "symbol_count": 3,
            "exports": [export], "imports": [], "relocations": 0, "export_offset": value,
            "export_bytes": size, "parameter_type_codes": [6, 7], "result_type_code": 3,
            "effects_mask": 14, "contract": 1, "metadata_symbol_index": 2,
            "metadata_call_sites": 0, "machine_argument_words": 4,
            "complete_expected_metadata_bytes_compared": True,
            "complete_original_object_bytes_reconstructed_and_compared": True,
            "complete_original_text_bound_to_compiler_stdout": True,
            "subject_or_wrapper_executed": False}

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(path.read_bytes() == raw, "complete write readback")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise

def main():
    need(not (OUT / "independent-review.json").exists(), "new review receipt")
    own = take(Path(__file__))
    original_raw = take(BUILD / "report.json", blob=REPORT_BLOB)
    report = decode_json(original_raw)
    need(report["schema"] == "heptakernel.linux-vm-stat-account-original-objects.v1"
         and report["status"] == "PASS", "actual original report")
    need(report["actual_original_compiler_calls"] == report["successful_original_compiler_calls"] == 4
         and len(report["commands"]) == 4, "four original calls")
    need(report["source_input_count"] == 47 and report["source_dependency_count"] == 45
         and report["original_toolchain_files_reread"] == 43
         and len(report["inputs"]) == 47 and len(report["artifacts"]) == 101,
         "fixed actual input/output counts")
    for key in ("all_inputs_reread", "original_command_streams_reread_unchanged",
                "source_and_original_toolchain_permissions_unchanged",
                "original_Python_observation_definitions_loaded_from_verified_bytes"):
        need(report[key] is True, "original successful readback gate")
    no_execution = ("linker_calls", "native_prelink_entries", "source_model_entries",
        "source_author_invocations", "subject_entries", "provider_entries", "library_loads",
        "guest_executions", "bootstrap_invocations", "objdump_invocations")
    need(all(report["scope"][key] == 0 for key in no_execution), "original narrow compilation scope")
    need(all(report["scope"][key] is False for key in (
        "runtime_activation", "compiler_or_lock_modified", "source_or_ABI_modified",
        "machine_relation_qualified", "component_stack_qualified", "caller_disjointness_qualified",
        "live_MM_or_counter_authority_qualified")), "unqualified wider claims")
    need(report["scope"]["full_linux_acceptance"] == "HOLD", "full Linux boundary")
    parent_raw = take(RUN / "parent-observation.json", blob="fc0535601426936d1abe0f4e1ae89308ba1d42ef")
    parent = decode_json(parent_raw)
    parent_source = take(RUN / "parent.py", parent["parent"], "5969d9db46441e1fe2b9efc3f33f75f4f00d4a0d")
    need(parent["status"] == "PASS" and parent["exit_code"] == 0
         and parent["python_observer_processes_started"] == 1
         and parent["all_original_bytes_and_modes_preserved"] is True
         and parent["observed_original_status"] == "PASS"
         and parent["observed_original_compiler_calls"] == 4
         and parent["observed_original_artifact_count"] == 101
         and parent["original_report"] == identity(original_raw)
         and parent["retained_output_path"] == str(BUILD), "actual parent and complete retention")
    parent_stdout = take(RUN / "observer.stdout", parent["stdout"])
    need(take(RUN / "observer.stderr", parent["stderr"]) == b"", "original parent stderr")
    printed = decode_json(parent_stdout)
    need(printed["status"] == "PASS" and printed["actual_original_compiler_calls"] == 4
         and printed["profiles"] == {k: report["profiles"][k]["object"] for k in PROFILES},
         "actual concise observer stdout")
    need(all(printed[key] == 0 for key in ("linker_calls", "source_model_entries", "subject_entries")),
         "printed scope")
    before = tree_state(BUILD)
    need(files_in(BUILD) == set(report["artifacts"]) | {"report.json"}
         and len(parent["retained_original_files"]) == 102
         and set(parent["retained_original_files"]) == files_in(BUILD), "complete original 102-file copy")
    for name, row in parent["retained_original_files"].items():
        path = relative(BUILD, name)
        take(path, row)
        need(MODES[path] == row["mode"], "retained original modes")
        if name != "report.json":
            need(projection(row) == projection(report["artifacts"][name])
                 and row["mode"] == report["artifacts"][name]["mode"], "original 101-artifact agreement")
    source_root = Path(report["source_root"])
    compiler_root = Path(report["original_toolchain_root"])
    need(files_in(source_root) == set(report["inputs"]), "original source directory exact 47")
    catalog_raw = take(BUILD / "inputs/source/compatibility/linux-vm-stat-account-compile-inputs.json", blob=CATALOG_BLOB)
    catalog = decode_json(catalog_raw)
    need(catalog["input_count"] == len(catalog["files"]) == 45, "45 frozen dependencies")
    pinned = {row["path"]: projection(row) for row in catalog["files"]}
    own_name = "tools/check_linux_vm_stat_account_objects.py"
    cat_name = "compatibility/linux-vm-stat-account-compile-inputs.json"
    own_raw = take(BUILD / "inputs/source" / own_name, blob=OBSERVER_BLOB)
    pinned[own_name], pinned[cat_name] = identity(own_raw), identity(catalog_raw)
    need(len(pinned) == 47 and set(report["inputs"]) == set(pinned), "exact full source catalog")
    sources = {}
    for name, row in report["inputs"].items():
        need(projection(row) == pinned[name] and Path(row["path"]) == source_root / name,
             "exact original source path and identity")
        raw = take(row["path"], row)
        need(raw == take(relative(BUILD / "inputs/source", name), row), "complete source snapshot")
        sources[name] = raw
    need(parent["observer"] == identity(own_raw), "parent invoked exact reviewed source")
    need(parent["argv"] == [parent["argv"][0], "-I", "-S", "-B", str(source_root / own_name),
         "--source-root", str(source_root), "--views-compiler-dir", str(compiler_root),
         "--output", report["output"]] and parent["environment"] == {"PATH": "", "LC_ALL": "C"},
         "single exact parent command")
    need(parent["original_output_path"] == report["output"], "unchanged original output path")
    role_paths = {row["role"]: row["path"] for row in catalog["files"]
                  if row["role"] != "frozen_source_delivery"}
    prior = decode_json(sources[role_paths["original_views_toolchain_receipt"]])
    need(identity(sources[role_paths["original_views_toolchain_receipt"]])["git_blob"]
         == "d14416ff0c043df0a1601db5f5aefe31740ab074", "prior original views report")
    expected_compiler = {name: projection(row) for name, row in prior["compiler_inputs"].items()}
    need(len(expected_compiler) == 43 and expected_compiler == report["original_toolchain_files"]
         and files_in(compiler_root) == set(expected_compiler), "all 43 unchanged original compiler files")
    need(tree_state(compiler_root) == report["original_toolchain_directory_state"],
         "original compiler full directory and modes")
    for name, row in expected_compiler.items():
        raw = take(relative(compiler_root, name), row)
        need(raw == take(relative(BUILD / "inputs/toolchain", name), row), "complete original compiler snapshot")
    compiler = take(BUILD / "inputs/original-compiler", report["original_compiler"])
    need(len(compiler) == 810457 and identity(compiler)["sha256"] == COMPILER_SHA
         and MODES[BUILD / "inputs/original-compiler"] == 0o500, "only original executable copy")
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        need(take(compiler_root / name) == compiler and take(compiler_root / (name + ".stdout")) == compiler
             and take(compiler_root / (name + ".stderr")) == b"", "all four retained original rebuilds")
    definitions = {}
    definitions["shared-frame"] = original_definitions(
        sources[role_paths["original_object_observer"]],
        report["readonly_original_observation_definitions"]["shared-frame"],
        {"need", "identity", "source_signatures", "canonical_object", "compiler_call"},
        {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"})
    definitions["brk-data"] = original_definitions(
        sources[role_paths["original_inventory_observer"]],
        report["readonly_original_observation_definitions"]["brk-data"],
        {"read", "views_inventory"}, {"VIEWS_SHA", "VIEWS_BYTES"})
    need(set(report["readonly_original_observation_definitions"]) == set(definitions),
         "no additional original observation definitions")
    checked = {}
    for index, (key, (export, source_blob, object_blob, abi_blob, shadow)) in enumerate(PROFILES.items()):
        observed = report["profiles"][key]
        source_name = "src/linux_vm_stat_account_shadow_" + key + ".hepta"
        abi_name = "compatibility/linux-vm-stat-account-shadow-" + key + "-abi.json"
        source, abi_raw = sources[source_name], sources[abi_name]
        need(identity(source)["git_blob"] == source_blob and identity(abi_raw)["git_blob"] == abi_blob,
             "fixed exact subject source and ABI")
        abi = decode_json(abi_raw)
        need(abi["parameters"] == ["readbuf", "mutbuf"] and abi["root_bytes"] == [48, 32]
             and abi["result"] == "u32" and abi["effects"] == ["read", "write", "trap"]
             and abi["machine_argument_words"] == 4 and abi["imports"] == []
             and abi["exports"] == [export]
             and abi["architecture"]["CONFIG_X86_USER_SHADOW_STACK"] is shadow, "frozen views signature")
        need(observed["source"] == identity(source) and observed["source_abi"] == identity(abi_raw)
             and observed["source_argument_words"] == 4 and observed["source_local_call_sites"] == 12
             and observed["expected_signatures"] == {"exports": {export: [[6, 7], 3, 14, 0]}, "imports": {}}
             and observed["native_object_entries"] == 0, "actual exact source and expected signature")
        obj = take(BUILD / key / "original.o", observed["object"], object_blob)
        result = inspect_object(obj, export)
        expected_spans = [{"name": export, "offset": result["export_offset"], "bytes": result["export_bytes"]}]
        need(observed["canonical_layout"] == {
            "complete_canonical_layout_checked": True, "complete_metadata_checked": True,
            "export_spans": expected_spans, "metadata": result["metadata"], "text": result["text"]},
            "independent complete original ELF agrees with recorded observation")
        for n in (1, 2):
            cmd = report["commands"][2 * index + n - 1]
            need(cmd["label"] == "compile-" + str(n) and cmd["started"] is True
                 and cmd["exit_code"] == 0 and cmd["timeout_seconds"] == 120
                 and cmd["argv"] == [str(Path(report["output"]) / "inputs/original-compiler")]
                 and cmd["cwd"] == str(Path(report["output"]) / key)
                 and cmd["environment"] == {"PATH": "", "LC_ALL": "C"}
                 and cmd["stdin"] == identity(source), "all original command fields and source stdin")
            stdout = take(BUILD / key / ("compile-" + str(n) + ".stdout"), cmd["stdout"])
            need(stdout == obj and take(BUILD / key / ("compile-" + str(n) + ".stderr"), cmd["stderr"]) == b"",
                 "two whole original outputs and empty diagnostic streams")
        need(observed["complete_outputs_identical"] is True
             and observed["complete_canonical_object_and_metadata_checked"] is True
             and observed["source_abi_bytes_unchanged"] is True
             and observed["explicit_shadow_stack_configuration"] is shadow,
             "full original component observations")
        checked[key] = result
    need([name for name, row in report["artifacts"].items() if row["mode"] & 0o111]
         == ["inputs/original-compiler"], "no executable artifact other than original compiler")
    need(tree_state(BUILD) == before and tree_state(compiler_root) == report["original_toolchain_directory_state"],
         "complete final directory readback")
    for path, raw in RAW_INPUTS.items():
        need(path.read_bytes() == raw and stat.S_IMODE(path.lstat().st_mode) == MODES[path],
             "final complete input readback: " + str(path))
    result = {
        "schema": "heptakernel.linux-vm-stat-account-original-compile-independent-review.v1",
        "status": "PASS", "blocking_findings": [],
        "review_source": identity(own), "original_report": identity(original_raw),
        "actual_original_observer": identity(own_raw),
        "original_parent_source": identity(parent_source),
        "original_parent_observation": identity(parent_raw),
        "confirmed_original_compiler_invocations": 4,
        "independently_checked_objects": checked,
        "source_input_files": 47, "compiler_input_files": 43,
        "original_artifact_files": 101, "original_output_files_including_report": 102,
        "parent_retained_original_bytes_and_modes_rechecked": True,
        "entire_source_and_compiler_directories_rechecked": True,
        "all_original_source_and_compiler_snapshots_compared_complete_bytes": True,
        "all_four_original_command_stream_pairs_compared_complete_bytes": True,
        "selected_original_Python_definitions": definitions,
        "selected_original_Python_definitions_executed_in_this_review": False,
        "all_inputs_final_byte_and_mode_reread": True,
        "input_count": len(RAW_INPUTS),
        "inputs": {str(path): {**identity(raw), "mode": MODES[path]}
                   for path, raw in sorted(RAW_INPUTS.items())},
        "execution_in_this_review": {
            "original_observer_calls": 0, "original_compiler_calls": 0, "linker_calls": 0,
            "source_model_entries": 0, "subject_entries": 0, "provider_entries": 0,
            "native_prelink_entries": 0, "library_loads": 0, "guest_runs": 0,
            "project_module_imports_or_executions": 0},
        "original_scope": report["scope"],
        "machine_relation_qualified": False, "component_stack_qualified": False,
        "live_MM_or_counter_authority_qualified": False,
        "runtime_activation": False, "full_linux_acceptance": "HOLD",
    }
    encoded = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    save(OUT / "independent-review.json", encoded)
    print(json.dumps({"status": "PASS", "report": identity(encoded), "input_count": len(RAW_INPUTS),
        "confirmed_original_compiler_invocations": 4, "new_compiler_calls": 0,
        "new_subject_entries": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
