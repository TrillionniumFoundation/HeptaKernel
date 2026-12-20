#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the unchanged workspace layout checks through the selected runtime102.

Four actual relocatable objects connect the legacy workspace layout to the
default runtime100, the runtime101 request-copy owner, and the selected
runtime102 timer owner. No linked image or native entry is executed.
"""
from __future__ import annotations

import argparse
import ast
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import types

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import default_task_workspace_mapping_boot_binding as binding
import disk_init_import_start_layout as import_layout
import disk_init_timer_activate_layout as timer_layout
import test_disk_init_import_start_layout as import_controls
from hia_link_scalar_support import elf

SCHEMA = "heptakernel.workspace-selected-runtime102-layout.v1"
REFERENCE = "4b0d21bc08573d33da49227ba59acefed6219027"
PREVIOUS = "63a0859c37fa9f463363284a5dfbea86e35cdbe0"
BINDER = "tests/default_task_workspace_mapping_boot_binding.py"
ABI = "compatibility/default-task-workspace-mapping-abi.json"
ABI_SHA256 = "3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f"
ORIGINAL_BINDER = "66c2508fc62dde48b9898a9de5d2b67fb88f1a51"
SOURCE_PINS = {
    "arch/x86_64/disk_init_boot.S": binding.RUNTIME100_IDENTITY,
    "arch/x86_64/disk_init_import_start_boot.S": dict(
        bytes=26492,
        sha256="01cd5f33da2e2be48256c14209d9a6e63e17babb39ec76375b967d1bac8c265a",
        git_blob_sha1="09b242b51a0ca7da8fd5c720a8ea868f09ef90aa"),
    "arch/x86_64/disk_init_timer_activate_boot.S": dict(
        bytes=25999,
        sha256="deab57a6c6035a0056a5cea0a90cdaf4e38ca692a628777243916dc43957c1d7",
        git_blob_sha1="d051032074e337cf544457ccf391c69775b159d5"),
}
HELPER_PINS = {
    "tools/disk_init_import_start_layout.py": "26c16f82b52dfa32b0e22cfde72ec7a59c072bb7",
    "tools/disk_init_timer_activate_layout.py": "0661362f1201218c694052dc91adac4cb605a993",
    "tests/test_disk_init_import_start_layout.py": "db02612f0823bc04b550e682593c16866157c685",
    "tests/hia_link_scalar_support.py": "def4050e08d9a2b64489d4c39e3739a8f0f7853e",
    "arch/x86_64/disk_init_boot.ld": "8a90a4e4c3e85fb276b1ceeadb2f83df8425ab60",
}
EXACT_HELPERS = (
    "bytes_identity", "file_identity", "substitute_once", "data_tail",
    "constants", "assertions", "storage_directives", "projection",
    "source_negative_controls", "object_view", "compare_views",
    "object_negative_controls", "comparison")


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True,
                          capture_output=True, timeout=60).stdout


def head():
    value = git("rev-parse", "HEAD").decode().strip()
    assert len(value) == 40
    assert git("status", "--porcelain", "--untracked-files=all") == b""
    return value


def identity(path):
    return binding.file_identity(path)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def function_sources(raw):
    text = raw.decode()
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}


def source_inputs():
    paths = {Path(__file__).resolve(), ROOT / ABI,
             ROOT / binding.LEGACY_PATH, *(ROOT / name for name in SOURCE_PINS),
             *(ROOT / name for name in HELPER_PINS)}
    for module in list(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and not path.is_relative_to(ROOT / "build"):
                assert path.is_file()
                paths.add(path)
    return {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}


def source_contract():
    for name, expected in SOURCE_PINS.items():
        assert binding.bytes_identity((ROOT / name).read_bytes()) == expected, name
    for name, expected in HELPER_PINS.items():
        assert binding.bytes_identity((ROOT / name).read_bytes())["git_blob_sha1"] == expected, name
    assert binding.bytes_identity((ROOT / ABI).read_bytes())["sha256"] == ABI_SHA256
    current, importer, selected = ((ROOT / name).read_bytes() for name in SOURCE_PINS)
    assert binding.current_source_variant(binding.bytes_identity(current)) == "runtime100"
    assert import_layout.derive(current) == importer
    assert import_layout.restore(importer) == current
    assert timer_layout.derive(importer) == selected
    assert timer_layout.restore(selected) == importer
    assert binding.data_tail(importer) == binding.data_tail(selected)
    rejected = []
    for key in ("bytes", "sha256", "git_blob_sha1", "extra-field"):
        changed = copy.deepcopy(binding.RUNTIME100_IDENTITY)
        if key == "extra-field":
            changed["unreviewed"] = True
        elif key == "bytes":
            changed[key] += 1
        else:
            changed[key] = "0" * len(changed[key])
        try:
            binding.current_source_variant(changed)
        except AssertionError:
            rejected.append(key)
        else:
            raise AssertionError(("unlisted complete source accepted", key))
    assert rejected == ["bytes", "sha256", "git_blob_sha1", "extra-field"]
    return dict(source_pins=SOURCE_PINS, unchanged_helper_git_blobs=HELPER_PINS,
        default_source="arch/x86_64/disk_init_boot.S",
        selected_source="arch/x86_64/disk_init_timer_activate_boot.S",
        request_copy_source_derivation_reversible=True,
        timer_source_derivation_reversible=True,
        complete_selected_storage_source_equals_runtime101=True,
        complete_source_identity_controls=rejected,
        original_mapping_contract_sha256=ABI_SHA256,
        original_mapping_contract_reissued=False,
        prior_gap_contracts=import_layout.prior_gap_contracts())


def historical_replay(output, contract, create):
    old_raw = git("show", REFERENCE + ":" + BINDER)
    assert binding.bytes_identity(old_raw)["git_blob_sha1"] == ORIGINAL_BINDER
    before = function_sources(old_raw)
    after = function_sources((ROOT / BINDER).read_bytes())
    assert len(EXACT_HELPERS) == 13
    assert all(before[name] == after[name] for name in EXACT_HELPERS)
    original = types.ModuleType("historical_workspace_boot_binding")
    original.__file__ = str(output / "historical-v2-binder.py")
    if create:
        Path(original.__file__).write_bytes(old_raw)
    assert Path(original.__file__).read_bytes() == old_raw
    exec(compile(old_raw, original.__file__, "exec"), original.__dict__)
    rows = []
    for name, commit, expected in (
            ("runtime97", PREVIOUS, binding.SCHEMA),
            ("runtime99", REFERENCE, binding.RUNTIME99_SCHEMA)):
        historical = output / (name + "-source-replay")
        sources = {binding.CURRENT_PATH: git("show", commit + ":" + binding.CURRENT_PATH),
                   binding.LEGACY_PATH: (ROOT / binding.LEGACY_PATH).read_bytes()}
        for relative, raw in sources.items():
            path = historical / relative
            if create:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            assert path.read_bytes() == raw
        prior = original.source_binding(historical, contract)
        successor = binding.source_binding(historical, contract)
        assert successor == prior and successor["schema"] == expected
        assert binding.layout_schema_for_binding(successor) == original.layout_schema_for_binding(prior)
        rows.append(dict(name=name, source_commit=commit,
            original_binding=prior, complete_binding_shape_and_values_equal=True))
    return dict(original_binder_git_blob_sha1=ORIGINAL_BINDER,
        exact_original_helpers=list(EXACT_HELPERS), versions=rows,
        historical_assembler_invocations=0, historical_execution_relabelled=False)


def assemble(output, name, relative, assembler):
    target = output / (name + ".o")
    argv = [assembler["path"], "--64", "--fatal-warnings", "-o",
            str(target), str(ROOT / relative)]
    started = time.monotonic()
    run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=30)
    for suffix, raw in (("stdout", run.stdout), ("stderr", run.stderr)):
        (output / (name + "." + suffix)).write_bytes(raw)
    receipt = dict(name=name, argv=argv, cwd=str(ROOT),
        elapsed_seconds=time.monotonic() - started, returncode=run.returncode,
        source=identity(ROOT / relative),
        stdout=identity(output / (name + ".stdout")),
        stderr=identity(output / (name + ".stderr")))
    write_json(output / (name + "-command.json"), receipt)
    assert run.returncode == 0 and run.stdout == run.stderr == b""
    return dict(object=identity(target), command=receipt)


def selected_object_controls(original, proposed):
    parsed = elf(proposed)
    controls = []
    for label, section, offset in (("copied-request", ".data", 624),
            ("outside-copy", ".data", 731),
            ("canonical-request", ".rodata", parsed["symbols"]["import_request"]["value"])):
        raw = bytearray(proposed)
        at = parsed["sections"][section]["offset"] + offset
        raw[at] ^= 1
        try:
            timer_layout.bind_storage_objects(original, bytes(raw))
        except (AssertionError, KeyError, ValueError, struct.error):
            controls.append(dict(name=label, rejected=True, executed=False))
        else:
            raise AssertionError(("selected storage corruption admitted", label))
    assert len(controls) == 3
    return controls


def verify_objects(report, contract):
    default = report["default_layout"]
    binding.verify(default, ROOT, contract, elf)
    assert default["schema"] == binding.RUNTIME100_LAYOUT_SCHEMA
    assert default["source_binding"]["schema"] == binding.RUNTIME100_SCHEMA
    assert default["source_binding"]["retained_original_contract"] == contract["boot_source_compatibility"]
    assert default["host_assembler_invocations"] == 2
    assembler = default["assembler"]
    for name, relative in (("runtime101", "arch/x86_64/disk_init_import_start_boot.S"),
                           ("runtime102", "arch/x86_64/disk_init_timer_activate_boot.S")):
        row = report[name]
        command = row["command"]
        assert command["name"] == name and command["cwd"] == str(ROOT)
        assert command["argv"] == [assembler["path"], "--64", "--fatal-warnings",
            "-o", row["object"]["path"], str(ROOT / relative)]
        assert command["source"] == identity(ROOT / relative)
        assert command["returncode"] == 0 and command["elapsed_seconds"] >= 0
        for suffix in ("stdout", "stderr"):
            assert command[suffix] == identity(command[suffix]["path"])
            assert Path(command[suffix]["path"]).read_bytes() == b""
        assert row["object"] == identity(row["object"]["path"])
    current = Path(default["current_object"]["path"]).read_bytes()
    importer = Path(report["runtime101"]["object"]["path"]).read_bytes()
    selected = Path(report["runtime102"]["object"]["path"]).read_bytes()
    assert report["request_copy_transition"] == import_layout.bind_storage_objects(current, importer)
    assert report["request_copy_controls"] == import_controls.controls(current, importer)
    assert len(report["request_copy_controls"]) == 39
    assert report["selected_timer_transition"] == timer_layout.bind_storage_objects(importer, selected)
    assert report["selected_timer_controls"] == selected_object_controls(importer, selected)
    assert identity(assembler["path"]) == assembler
    return dict(distinct_relocatable_objects=4, original_default_source_controls=6,
        original_default_object_controls=5, request_copy_object_controls=39,
        selected_timer_storage_controls=3, all_original_stack_boundaries_preserved=True,
        permitted_new_data_region=[624, 731], complete_data_bytes_equal_across_chain=False,
        selected_storage_identical_to_runtime101=True, linked_runtime_physical_proof=False,
        full_runtime_stack_proof=False, native_entries=0, guest_executions=0)


def run(output):
    report = dict(schema=SCHEMA, status="INCOMPLETE", output=str(output),
        host_assembler_invocations=0, hia_compiler_invocations=0,
        native_subject_entries=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance="HOLD")
    try:
        report["source_commit"] = head()
        report["source_inputs"] = source_inputs()
        report["source_contract"] = source_contract()
        contract = json.loads((ROOT / ABI).read_bytes())
        report["historical_bindings"] = historical_replay(output, contract, create=True)
        report["default_layout"] = binding.build(output / "default-layout", ROOT, contract, elf)
        report["host_assembler_invocations"] = 2
        assembler = report["default_layout"]["assembler"]
        for name, relative in (("runtime101", "arch/x86_64/disk_init_import_start_boot.S"),
                               ("runtime102", "arch/x86_64/disk_init_timer_activate_boot.S")):
            report[name] = assemble(output, name, relative, assembler)
            report["host_assembler_invocations"] += 1
        current = Path(report["default_layout"]["current_object"]["path"]).read_bytes()
        importer = Path(report["runtime101"]["object"]["path"]).read_bytes()
        selected = Path(report["runtime102"]["object"]["path"]).read_bytes()
        report["request_copy_transition"] = import_layout.bind_storage_objects(current, importer)
        report["request_copy_controls"] = import_controls.controls(current, importer)
        report["selected_timer_transition"] = timer_layout.bind_storage_objects(importer, selected)
        report["selected_timer_controls"] = selected_object_controls(importer, selected)
        report["chain_readback"] = verify_objects(report, contract)
        assert source_contract() == report["source_contract"]
        assert source_inputs() == report["source_inputs"] and head() == report["source_commit"]
        assert report["host_assembler_invocations"] == 4
        report.update(status="PASS_SELECTED_RELATIVE_LAYOUT", sources_clean_before_and_after=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "qualification.json", report)
    return report


def verify_saved(output):
    report = json.loads((output / "qualification.json").read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS_SELECTED_RELATIVE_LAYOUT"
    assert report["output"] == str(output) and report["source_commit"] == head()
    assert report["source_inputs"] == source_inputs()
    assert report["source_contract"] == source_contract()
    contract = json.loads((ROOT / ABI).read_bytes())
    assert report["historical_bindings"] == historical_replay(output, contract, create=False)
    assert report["chain_readback"] == verify_objects(report, contract)
    assert report["host_assembler_invocations"] == 4
    assert report["hia_compiler_invocations"] == report["native_subject_entries"] == report["guest_executions"] == 0
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["sources_clean_before_and_after"] is True
    assert source_inputs() == report["source_inputs"] and head() == report["source_commit"]
    result = dict(schema="heptakernel.workspace-selected-runtime102-saved-layout.v1",
        status="PASS_SAVED_SELECTED_RELATIVE_LAYOUT", source_commit=report["source_commit"],
        qualification=identity(output / "qualification.json"),
        original_host_assembler_invocations=4, new_host_assembler_invocations=0,
        hia_compiler_invocations=0, native_subject_entries=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    write_json(output / "saved-verification.json", result)
    return result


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
    print(json.dumps({key: result[key] for key in
        ("schema", "status", "source_commit", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
