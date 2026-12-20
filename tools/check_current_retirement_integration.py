#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check current retirement inputs while retaining the historical runtime99 gate.

All 175 imported blobs and the complete 250-input historical union are checked.
Only the named boot and versioned binder have explicit successors. Their old
bytes are recovered from the fixed original main commit, never overwritten.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "compatibility/current-retirement-source-transition.json"
HISTORICAL = "compatibility/retirement-owner-v2-main-integration-20261220.json"
ORIGINAL = "57c37b9d38edb8dc0ff7a35ecb11ddc1320dc055"
RUNTIME99 = "4b0d21bc08573d33da49227ba59acefed6219027"
BOOT = "arch/x86_64/disk_init_boot.S"
BINDER = "tests/default_task_workspace_mapping_boot_binding.py"
SCHEMA = "heptakernel.current-retirement-source-readback.v1"
PRESERVED = {
    HISTORICAL: "feb5001b409bae45cebdf24ff7806147b38d2760",
    "compatibility/runtime99-main-integration.json": "30ca7fbc1f82cc5d2b3671366dd2528315e6a5ef",
    "compatibility/runtime99-retirement-source-transition.json": "dfbc884bc8003ea3f0622b519cf8d98bd3b0f332",
    "tools/check_runtime99_retirement_integration.py": "d51483b768a1cb417a6a7dfa1d485df0f70b31f6",
    "tools/check_runtime99_boot_layout.py": "a85f40d898f758ac87a2c0a1d26c433dc21ffb22",
}
SUCCESSORS = {
    BOOT: "c16fba544f96e3ebaa54f2790c208cb6b5ab2669",
    BINDER: "b71057fef7bb27117d0fa6188c6315a1652fc5b6",
}
RESTORED = {
    "tests/default_task_workspace_mapping_build_support.py",
    "tests/default_task_workspace_mapping_cases.py",
    "tests/default_task_workspace_mapping_oracle.py",
    "tests/test_default_task_workspace_mapping.py",
    ".github/workflows/native-default-task-workspace-mapping-behavior.yml",
    ".github/workflows/native-default-task-workspace-mapping-compile.yml",
    ".github/workflows/native-task-memory-main.yml",
}
LAYOUT_INPUTS = {
    "tools/check_workspace_runtime102_layout.py": "ec6322f13bc3f74136efddf46ca63143978ebc65",
    "arch/x86_64/disk_init_import_start_boot.S": "09b242b51a0ca7da8fd5c720a8ea868f09ef90aa",
    "arch/x86_64/disk_init_timer_activate_boot.S": "d051032074e337cf544457ccf391c69775b159d5",
}
COUNTS = dict(historical_qualified_source_union=250,
    unchanged_qualified_source_inputs=248, declared_qualified_source_successors=2,
    preserved_imported_blobs=175, distinct_source_and_import_paths=398,
    restored_mapping_dependency_files=7)


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True,
                          capture_output=True, timeout=60).stdout


def head():
    value = git("rev-parse", "HEAD").decode().strip()
    assert len(value) == 40
    assert git("status", "--porcelain", "--untracked-files=all") == b""
    return value


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def read(name):
    relative = Path(name)
    assert not relative.is_absolute() and ".." not in relative.parts
    path = ROOT / relative
    assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT), name
    return path.read_bytes()


def check(name, expected):
    actual = identity(read(name))
    assert actual == {key: expected[key] for key in actual}, name
    return actual


def check_import(name, expected):
    # The original import manifest records Git blob identity and size, not
    # SHA-256. Preserve that manifest and add a current SHA-256 readback only.
    actual = identity(read(name))
    assert expected["mode"] == "100644", name
    assert actual["bytes"] == expected["bytes"], name
    assert actual["git_blob_sha1"] == expected["git_blob_sha1"], name
    return actual


def original_tree():
    result = {}
    for record in git("ls-tree", "-r", "-z", ORIGINAL).split(b"\0"):
        if record:
            header, name = record.split(b"\t", 1)
            mode, kind, blob = header.decode().split()
            assert kind == "blob" and name.decode() not in result
            result[name.decode()] = dict(mode=mode, git_blob_sha1=blob)
    return result


def inspect(output, create):
    source = head()
    profile_raw = read(PROFILE)
    profile = json.loads(profile_raw)
    assert profile["schema"] == "heptakernel.current-retirement-source-transition.v1"
    assert profile["original_retirement_main_commit"] == ORIGINAL
    assert profile["historical_runtime99_integration_commit"] == RUNTIME99
    assert profile["source_variant"] == "default-runtime100-selected-runtime102"
    assert profile["counts"] == COUNTS
    assert set(profile["preserved_historical_resources"]) == set(PRESERVED)
    preserved = {}
    for name, blob in PRESERVED.items():
        actual = check(name, profile["preserved_historical_resources"][name])
        assert actual["git_blob_sha1"] == blob, name
        preserved[name] = actual
    historical = json.loads(read(HISTORICAL))
    old_inputs, imports = historical["qualified_sources"], historical["imported_files"]
    assert len(old_inputs) == 250 and len(imports) == 175
    assert len(set(old_inputs) | set(imports)) == 398
    tree = original_tree()
    for name, expected in {**old_inputs, **imports}.items():
        assert tree[name]["git_blob_sha1"] == expected["git_blob_sha1"], name
        assert tree[name]["mode"] == "100644", name
    overrides = profile["source_overrides"]
    assert set(overrides) == set(SUCCESSORS)
    recovered = {}
    for name, blob in SUCCESSORS.items():
        original = {key: old_inputs[name][key] for key in ("bytes", "sha256", "git_blob_sha1")}
        assert overrides[name]["previous"] == original
        actual = check(name, overrides[name]["successor"])
        assert actual["git_blob_sha1"] == blob
        raw = git("show", ORIGINAL + ":" + name)
        assert identity(raw) == original
        path = output / "original-inputs" / name
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        assert path.read_bytes() == raw
        recovered[name] = dict(original_commit=ORIGINAL,
            original=original, successor=actual, recovered_path=str(path))
    current = {}
    changed = []
    for name, old in old_inputs.items():
        expected = overrides[name]["successor"] if name in overrides else old
        current[name] = check(name, expected)
        if current[name]["git_blob_sha1"] != old["git_blob_sha1"]:
            changed.append(name)
    assert sorted(changed) == sorted(SUCCESSORS)
    retained = {name: check_import(name, expected) for name, expected in imports.items()}
    assert set(profile["restored_mapping_dependencies"]) == RESTORED
    restored = {}
    for name, expected in profile["restored_mapping_dependencies"].items():
        restored[name] = check(name, expected)
        assert tree[name]["git_blob_sha1"] == restored[name]["git_blob_sha1"], name
    assert set(profile["selected_layout_inputs"]) == set(LAYOUT_INPUTS)
    layout_inputs = {}
    for name, blob in LAYOUT_INPUTS.items():
        layout_inputs[name] = check(name, profile["selected_layout_inputs"][name])
        assert layout_inputs[name]["git_blob_sha1"] == blob, name
    abi = "compatibility/default-task-workspace-mapping-abi.json"
    assert current[abi]["sha256"] == "3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f"
    assert profile["required_execution"] == dict(
        selected_layout_command="python3 -I -S -B tools/check_workspace_runtime102_layout.py",
        fresh_owner_v2_native_graph_and_host_required=True,
        full_runtime_build_and_guests_required=True)
    assert profile["scope"] == dict(historical_manifests_reissued=False,
        historical_execution_credit_reassigned=False, source_bytes_only=True,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    assert read(PROFILE) == profile_raw and head() == source
    return dict(schema=SCHEMA, status="PASS_CURRENT_RETIREMENT_SOURCE",
        source_commit=source, original_retirement_main_commit=ORIGINAL,
        profile=identity(profile_raw), counts=COUNTS,
        preserved_historical_resources=preserved,
        current_qualified_source_union=current, preserved_imports=retained,
        changed_qualified_paths=sorted(changed), recovered_original_inputs=recovered,
        restored_mapping_dependencies=restored, selected_layout_inputs=layout_inputs,
        recovery_basis="248 unchanged current sources plus two recovered original Git blobs",
        original_runtime99_checker_preserved=True, historical_manifests_reissued=False,
        historical_execution_credit_reassigned=False,
        source_bytes_only=True, assembler_invocations=0, hia_compiler_invocations=0,
        native_subject_entries=0, guest_executions=0, combined_graph_qualified=False,
        runtime_qualified=False, full_linux_acceptance="HOLD")


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-saved", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    assert output.is_relative_to(ROOT / "build") and output != ROOT / "build"
    if args.verify_saved:
        previous = json.loads((output / "source-readback.json").read_bytes())
        result = inspect(output, create=False)
        assert previous == result
        result = dict(schema="heptakernel.current-retirement-saved-source-readback.v1",
            status="PASS_SAVED_CURRENT_RETIREMENT_SOURCE", source_commit=result["source_commit"],
            original_readback=identity((output / "source-readback.json").read_bytes()),
            checked_qualified_sources=250, checked_original_imports=175,
            recovered_original_sources=2, assembler_invocations=0,
            hia_compiler_invocations=0, native_subject_entries=0, guest_executions=0,
            runtime_qualified=False, full_linux_acceptance="HOLD")
        write_json(output / "saved-verification.json", result)
    else:
        output.mkdir(parents=True, exist_ok=False)
        try:
            result = inspect(output, create=True)
        except BaseException as error:
            write_json(output / "failure.json", dict(status="FAIL", error=repr(error)))
            raise
        write_json(output / "source-readback.json", result)
    print(json.dumps({key: result[key] for key in
        ("schema", "status", "source_commit", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
