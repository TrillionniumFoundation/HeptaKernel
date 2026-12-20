#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the explicit runtime99 relative-layout bridge with two assemblies.

Historical v1 source binding is replayed without assembling it. The fresh v2
proof assembles the original legacy fixture and current runtime99 source.
No HIA bootstrap, image linking, HIA entry or guest execution is performed.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_workspace_mapping_boot_binding as binding
from hia_link_scalar_support import elf
import check_runtime99_main_integration as staging

SCHEMA = "heptakernel.runtime99-boot-layout-ci.v1"
PREVIOUS = "63a0859c37fa9f463363284a5dfbea86e35cdbe0"
PUBLICATION = "afbb52f930511e4610069fdd5de1beb42844a553"
QUALIFIED = "1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51"
BINDER = "tests/default_task_workspace_mapping_boot_binding.py"
BINDER_OLD = "fd4cb203faaed40dc4f90641434875f01e3d3927"
BINDER_NEW = "66c2508fc62dde48b9898a9de5d2b67fb88f1a51"
MANIFEST = "compatibility/runtime99-main-integration.json"
MANIFEST_BLOB = "30ca7fbc1f82cc5d2b3671366dd2528315e6a5ef"
STAGING_CHECKER = "tools/check_runtime99_main_integration.py"
STAGING_BLOB = "ef2c87c913e9d833a7b6ed57dac2d13a7013b15f"
ABI = "compatibility/default-task-workspace-mapping-abi.json"
ABI_SHA256 = "3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f"
RUNNER = "tools/check_runtime99_boot_layout.py"
WORKFLOW = ".github/workflows/runtime99-boot-layout.yml"
ORIGINAL_WORKFLOWS = (
    ".github/workflows/native-default-task-workspace-mapping-compile.yml",
    ".github/workflows/native-default-task-workspace-mapping-behavior.yml",
    ".github/workflows/native-task-memory-main.yml")
EXACT_HELPERS = (
    "bytes_identity", "file_identity", "substitute_once", "data_tail",
    "constants", "assertions", "storage_directives", "projection",
    "source_negative_controls", "object_view", "compare_views",
    "object_negative_controls", "comparison")


def git(*arguments):
    return subprocess.run(
        ["git", *arguments], cwd=ROOT, check=True, capture_output=True,
        timeout=60).stdout


def head():
    value = git("rev-parse", "HEAD").decode().strip()
    assert len(value) == 40
    if os.environ.get("GITHUB_SHA"):
        assert value == os.environ["GITHUB_SHA"]
    assert git("status", "--porcelain", "--untracked-files=all") == b""
    return value


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def source_preservation():
    """Retain the original source list and name the single binder successor."""
    assert staging.identity(STAGING_CHECKER)["git_blob_sha1"] == STAGING_BLOB
    assert staging.identity(MANIFEST)["git_blob_sha1"] == MANIFEST_BLOB
    manifest = json.loads((ROOT / MANIFEST).read_bytes())
    assert manifest["schema"] == "heptakernel.runtime99-main-integration.v1"
    assert manifest["original_qualified_source_commit"] == QUALIFIED
    review_name = manifest["original_review"]["path"]
    assert review_name == staging.REVIEW
    cache = {review_name: staging.identity(review_name)}
    assert cache[review_name]["git_blob_sha1"] == staging.REVIEW_BLOB
    review = json.loads((ROOT / review_name).read_bytes())
    assert review["status"] == "PASS" and review["source_commit"] == QUALIFIED
    fields = ("path", "bytes", "git_blob_sha1", "sha256")
    assert [{key: row[key] for key in fields}
            for row in manifest["qualified_sources"]] == review["source_checks"]
    staging.check_rows(manifest["qualified_sources"], 522, cache)
    staging.check_rows(manifest["imported_runtime99_paths"], 107, cache)
    old = manifest["preserved_main_only_paths"]
    assert len(old) == 282 and len({row["path"] for row in old}) == 282
    replaced = [row for row in old if row["path"] == BINDER]
    assert len(replaced) == 1 and replaced[0]["git_blob_sha1"] == BINDER_OLD
    assert BINDER not in {row["path"] for row in manifest["qualified_sources"]}
    staging.check_rows([row for row in old if row["path"] != BINDER], 281, cache)
    staging.check_rows([manifest["original_archive"]], 1, cache)
    cache[BINDER] = staging.identity(BINDER)
    assert cache[BINDER]["git_blob_sha1"] == BINDER_NEW
    assert cache[BINDER]["bytes"] == 19796 and cache[BINDER]["mode"] == "100644"
    for name in (MANIFEST, STAGING_CHECKER, RUNNER, WORKFLOW, ABI,
                 "tests/hia_link_scalar_support.py", binding.LEGACY_PATH,
                 *ORIGINAL_WORKFLOWS):
        cache[name] = staging.identity(name)
    assert cache[ABI]["sha256"] == ABI_SHA256
    assert cache["tests/hia_link_scalar_support.py"]["git_blob_sha1"] == (
        "def4050e08d9a2b64489d4c39e3739a8f0f7853e")
    tree = {}
    for entry in git("ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if entry:
            header, name = entry.split(b"\t", 1)
            mode, kind, oid = header.decode().split()
            tree[name.decode()] = (mode, kind, oid)
    for name, row in cache.items():
        assert tree[name] == (row["mode"], "blob", row["git_blob_sha1"]), name
    return dict(
        qualified_runtime99_inputs=522, exact_runtime99_imports=107,
        unchanged_main_only_inputs=281, explicit_main_only_successors=1,
        original_staging_manifest_reissued=False,
        historical_qualification_relabelled=False,
        binder_successor=dict(path=BINDER, previous_git_blob_sha1=BINDER_OLD,
                              current_git_blob_sha1=BINDER_NEW),
        inputs=cache)


def function_sources(raw):
    text = raw.decode()
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}


def historical_replay(output, contract, create):
    """Compare old and successor v1 outputs on the identical historical root."""
    old_raw = git("show", PREVIOUS + ":" + BINDER)
    old_boot = git("show", PREVIOUS + ":" + binding.CURRENT_PATH)
    assert binding.bytes_identity(old_raw)["git_blob_sha1"] == BINDER_OLD
    assert binding.bytes_identity(old_boot) == binding.CURRENT_IDENTITY
    current_raw = (ROOT / BINDER).read_bytes()
    before, after = function_sources(old_raw), function_sources(current_raw)
    assert len(EXACT_HELPERS) == 13
    assert all(before[name] == after[name] for name in EXACT_HELPERS)
    historical_root = output / "runtime97-source-replay"
    files = {
        BINDER: old_raw,
        binding.CURRENT_PATH: old_boot,
        binding.LEGACY_PATH: (ROOT / binding.LEGACY_PATH).read_bytes()}
    for name, raw in files.items():
        path = historical_root / name
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        assert path.read_bytes() == raw
    original = types.ModuleType("original_mapping_boot_binding")
    original.__file__ = str(historical_root / BINDER)
    exec(compile(old_raw, original.__file__, "exec"), original.__dict__)
    original_binding = original.source_binding(historical_root, contract)
    successor_binding = binding.source_binding(historical_root, contract)
    assert successor_binding == original_binding
    assert successor_binding["schema"] == original.SCHEMA == binding.SCHEMA
    assert binding.layout_schema_for_binding(successor_binding) == original.LAYOUT_SCHEMA
    assert binding.current_source_variant(binding.CURRENT_IDENTITY) == "runtime97"
    assert binding.current_source_variant(binding.RUNTIME99_IDENTITY) == "runtime99"
    identity_controls = []
    for key in ("bytes", "sha256", "git_blob_sha1"):
        altered = dict(binding.RUNTIME99_IDENTITY)
        altered[key] = altered[key] + 1 if key == "bytes" else "0" * len(altered[key])
        try:
            binding.current_source_variant(altered)
        except AssertionError:
            identity_controls.append(key)
        else:
            raise AssertionError(("unlisted full-source identity accepted", key))
    extra = dict(binding.RUNTIME99_IDENTITY, unreviewed=True)
    try:
        binding.current_source_variant(extra)
    except AssertionError:
        identity_controls.append("extra-field")
    else:
        raise AssertionError("unlisted full-source identity shape accepted")
    assert identity_controls == ["bytes", "sha256", "git_blob_sha1", "extra-field"]
    return dict(
        source_commit=PREVIOUS, original_binder_git_blob_sha1=BINDER_OLD,
        original_v1_binding=original_binding,
        complete_v1_binding_shape_and_values_equal=True,
        legacy_layout_schema_retained=True, exact_original_helpers=list(EXACT_HELPERS),
        additional_full_source_identity_rejections=identity_controls,
        historical_assembler_invocations=0, historical_receipts_relabelled=False)


def assert_runtime99_binding(value, contract):
    assert value["schema"] == binding.RUNTIME99_SCHEMA
    assert value["basis"] == "legacy-custody-plus-current-relative-layout"
    assert value["source_admission_basis"] == (
        "runtime99-full-source-plus-original-relative-layout")
    assert value["retained_original_contract"] == contract["boot_source_compatibility"]
    assert value["source_revision"] == dict(
        name="runtime99", source_reference_commit=PUBLICATION,
        qualified_original_source_commit=QUALIFIED,
        previous_source=dict(commit=PREVIOUS, path=binding.CURRENT_PATH,
                             **binding.CURRENT_IDENTITY),
        admitted_source=dict(commit=PUBLICATION, path=binding.CURRENT_PATH,
                             **binding.RUNTIME99_IDENTITY))
    assert value["original_projection_and_controls_preserved"] is True
    assert value["original_contract_reissued"] is False
    assert value["old_execution_receipts_relabelled"] is False
    assert value["negative_source_controls"] == list(binding.SOURCE_NEGATIVE_CASES)
    assert len(value["negative_source_controls"]) == 6
    assert value["projection"]["four_stack_bytes"] == {
        "boot": 65536, "fault": 16384, "syscall": 262144, "irq": 262144}
    assert value["subject_entry_calls"] == value["guest_executions"] == 0
    assert all(value[name] is False for name in (
        "runtime_qualified", "resident_fit_proved", "whole_image_stack_proved"))
    assert binding.layout_schema_for_binding(value) == binding.RUNTIME99_LAYOUT_SCHEMA


def replay_workflow_assertions(layout, contract):
    """Execute the original, pinned workflows' complete boot assertion blocks."""
    checked = []
    for name in ORIGINAL_WORKFLOWS:
        lines = (ROOT / name).read_text().splitlines()
        starts = [i for i, line in enumerate(lines)
                  if line.strip() == "boot=source_binding['boot_source_compatibility']"]
        assert len(starts) == 1
        start = starts[0]
        ends = [i for i in range(start + 1, len(lines))
                if lines[i].strip().startswith(
                    "assert source_binding['all_6144_output_table_words_bound']")]
        assert ends
        code = textwrap.dedent("\n".join(lines[start:ends[0]])) + "\n"
        assert "native.boot_binding.verify" in code
        scope = dict(
            source_binding={"boot_source_compatibility": layout["source_binding"]},
            contract=contract, built={"boot_layout": layout},
            native=types.SimpleNamespace(boot_binding=binding, ROOT=ROOT, elf=elf))
        exec(compile(code, name, "exec"), scope)
        checked.append(dict(path=name, assertion_block=binding.bytes_identity(code.encode())))
    return checked


def verify_layout(layout, contract):
    assert layout["schema"] == binding.RUNTIME99_LAYOUT_SCHEMA
    assert_runtime99_binding(layout["source_binding"], contract)
    assert binding.verify(layout, ROOT, contract, elf) == layout
    assert layout["host_assembler_invocations"] == 2
    assert layout["hia_subject_object_compiles"] == layout["subject_entry_calls"] == 0
    assert layout["guest_executions"] == 0 and layout["runtime_qualified"] is False
    comparison = layout["comparison"]
    assert comparison["negative_object_controls"] == list(binding.OBJECT_NEGATIVE_CASES)
    assert len(comparison["negative_object_controls"]) == 5
    for flag in ("complete_data_bytes_equal", "all_17_data_relocations_equal",
                 "all_absolute_symbols_equal", "four_stack_boundaries_equal",
                 "every_original_data_bss_symbol_preserved_after_explicit_mapping"):
        assert comparison[flag] is True
    assert len(comparison["legacy"]["data_relocations"]) == 17
    assert len(comparison["current"]["data_relocations"]) == 17
    assert comparison["relative_relocatable_layout_only"] is True
    assert comparison["resident_fit_proved"] is comparison["whole_image_stack_proved"] is False
    saved = json.loads((Path(layout["output"]) / "report.json").read_bytes())
    assert saved == layout
    return replay_workflow_assertions(layout, contract)


def run(output):
    report = dict(
        schema=SCHEMA, status="INCOMPLETE", output=str(output),
        fresh_hia_compiler_invocations=0, native_subject_entries=0,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        report["source_commit"] = head()
        report["source_preservation"] = source_preservation()
        contract = json.loads((ROOT / ABI).read_bytes())
        report["historical_v1_replay"] = historical_replay(output, contract, create=True)
        fresh_binding = binding.source_binding(ROOT, contract)
        assert_runtime99_binding(fresh_binding, contract)
        layout = binding.build(output / "layout", ROOT, contract, elf)
        report["layout"] = layout
        report["original_workflow_boot_assertions"] = verify_layout(layout, contract)
        assert source_preservation() == report["source_preservation"]
        assert head() == report["source_commit"]
        report.update(status="PASS_RELATIVE_LAYOUT", fresh_assembler_invocations=2,
                      saved_object_readback_verified=True, sources_clean_before_and_after=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "qualification.json", report)
    return report


def verify_saved(output):
    report = json.loads((output / "qualification.json").read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS_RELATIVE_LAYOUT"
    assert report["output"] == str(output) and report["source_commit"] == head()
    assert report["source_preservation"] == source_preservation()
    contract = json.loads((ROOT / ABI).read_bytes())
    assert report["historical_v1_replay"] == historical_replay(output, contract, create=False)
    assert report["original_workflow_boot_assertions"] == verify_layout(report["layout"], contract)
    assert report["fresh_assembler_invocations"] == 2
    assert report["fresh_hia_compiler_invocations"] == report["native_subject_entries"] == 0
    assert report["guest_executions"] == 0 and report["runtime_qualified"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    assert report["saved_object_readback_verified"] is True
    assert report["sources_clean_before_and_after"] is True
    assert head() == report["source_commit"]
    verification = dict(
        schema="heptakernel.runtime99-boot-layout-saved-verification.v1",
        status="PASS_SAVED_RELATIVE_LAYOUT", source_commit=report["source_commit"],
        qualification=binding.file_identity(output / "qualification.json"),
        saved_original_assembler_invocations=2, new_assembler_invocations=0,
        new_hia_compiler_invocations=0, native_subject_entries=0,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    write_json(output / "saved-verification.json", verification)
    return verification


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-saved", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    assert output.is_relative_to(ROOT / "build") and output != ROOT / "build"
    if args.verify_saved:
        result = verify_saved(output)
    else:
        output.mkdir(parents=True, exist_ok=False)
        result = run(output)
    print(json.dumps({key: result[key] for key in (
        "schema", "status", "source_commit", "runtime_qualified", "full_linux_acceptance")},
        sort_keys=True))


if __name__ == "__main__":
    main()
