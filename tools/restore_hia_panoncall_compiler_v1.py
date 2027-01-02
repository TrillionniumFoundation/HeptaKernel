#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the complete released PanonCall tree through its original validator."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("PanonCall restoration requires assertions")

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "tools/restore_hia_production_runtime_toolchains_v1.py"
BASE_SHA256 = "1ad6045f1133c8b0d8a9cef23661061394817d886192f5414cf26d1017238361"
if hashlib.sha256(BASE.read_bytes()).hexdigest() != BASE_SHA256:
    raise SystemExit("Original restoration implementation changed")
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import restore_hia_production_runtime_toolchains_v1 as base
if Path(base.__file__).resolve() != BASE:
    raise SystemExit("Original restoration module path changed")

require = base.require
SCHEMA = "heptakernel.panoncall-compiler-restoration.v1"
CAPSULE = ROOT / "validation/native-hia-panoncall-20270101"
MANIFEST_ID = dict(bytes=1514278, sha256="041c2f86f862aabc1e06dfeb7c17290e2b98ca8a8b76cf597aba845bae598219")
ARCHIVE_ID = dict(bytes=6215696, sha256="04c7631bbcf4fe156a65a14b6ea2c352f5c45909ece4bd1ea192ce3733046c33")
LOCK = ROOT / "compatibility/hia-panoncall/toolchain-lock.json"
LOCK_ID = dict(bytes=105530, sha256="48316104e94fb4882df53aba701d6afcf580c26b0e0addcd02d4454a0ea32144")
ORIGINAL_REPORT_ID = dict(bytes=379261, sha256="252ef25265c365247b3c8de73af455fdc69faec5f0f25fe5289f3f4e2c8b52c1")
COMPILER_SHA256 = "c683f77a9dcdecbb51f8c69308e134a48366ab660fdafb78600660bff7208f2f"
SOURCE_CLOSURE_SHA256 = "59df6fca36382f8fce4a69e24270ecdff5b11d299492224f088df7a81248c8a9"
QUALIFICATION_SHA256 = "144c978cc763697b192f35d433d3418be146bb6eab0b00bf0188f84b4df4f416"
MEMBERS, PAYLOAD_BYTES = 4263, 167849961
RELEASED_MEMBERS, RELEASED_BYTES = 677, 23650073
ORIGINAL_BASE_COMMIT = "2488b1203cb254445793085916f4bc883a60d8df"


def checked_json(raw):
    def invalid_constant(value):
        raise AssertionError("Nonfinite JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=base.pairs, parse_constant=invalid_constant)


def digest(value):
    return base.sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def manifest_inventory(manifest):
    """Validate the complete original manifest before selecting the released tree."""
    require(type(manifest) is dict and set(manifest) == {
        "archive", "base_commit", "members", "original_absolute_paths_retained", "schema", "status", "verified_members"
    }, "Exact original manifest fields")
    require(manifest["schema"] == "heptakernel.panoncall-complete-evidence.v1" and
            manifest["status"] == "BYTE_AND_MODE_VERIFIED", "Original complete evidence status")
    require(manifest["base_commit"] == ORIGINAL_BASE_COMMIT and
            manifest["original_absolute_paths_retained"] is True, "Original provenance")
    require(manifest["archive"] == dict(ARCHIVE_ID, path="evidence.tar.xz"), "Original archive identity")
    require(type(manifest["verified_members"]) is int and manifest["verified_members"] == MEMBERS and
            type(manifest["members"]) is list and len(manifest["members"]) == MEMBERS,
            "Complete original member count")
    inventory = {}
    for row in manifest["members"]:
        require(type(row) is dict and set(row) == {"path", "bytes", "mode", "sha256", "original_path"},
                "Exact original member fields")
        name = row["path"]
        base.safe_name(name)
        require(name not in inventory, ("Duplicate member", name))
        require(type(row["bytes"]) is int and 0 <= row["bytes"] <= PAYLOAD_BYTES,
                ("Member byte length", name))
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                ("Member mode", name))
        require(type(row["sha256"]) is str and len(row["sha256"]) == 64 and
                all(c in "0123456789abcdef" for c in row["sha256"]), ("Member digest", name))
        require(type(row["original_path"]) is str and row["original_path"].startswith("/") and
                "\0" not in row["original_path"], ("Historical path", name))
        inventory[name] = {key: row[key] for key in ("bytes", "mode", "sha256")}
    require(sum(row["bytes"] for row in inventory.values()) == PAYLOAD_BYTES, "Complete original payload")
    selected = {name: row for name, row in inventory.items() if name.startswith("released/")}
    require(len(selected) == RELEASED_MEMBERS and
            sum(row["bytes"] for row in selected.values()) == RELEASED_BYTES, "Complete released tree")
    for name, expected in (("released/report.json", ORIGINAL_REPORT_ID),
                           ("released/candidate-lock.json", LOCK_ID)):
        require(selected.get(name) == dict(expected, mode=0o644), ("Original release record", name))
    return inventory, selected


def checked_source_inputs(report, selected):
    """Bind current verifier code to all 70 archived source snapshots."""
    require(report["schema"] == "heptakernel.hia-panoncall-bootstrap.v1" and
            report["status"] == "PASS" and report["released"] is True,
            "Complete original released bootstrap report")
    sources = report["source_inputs"]
    require(type(sources) is dict and len(sources) == 70 and
            digest(sources) == report["source_inputs_sha256"] == SOURCE_CLOSURE_SHA256,
            "Exact original 70-source closure")
    require(report["qualification_sha256"] == QUALIFICATION_SHA256 and
            report["compiler_sha256"] == COMPILER_SHA256, "Released compiler qualification identity")
    snapshots = {name[len("released/inputs/"):]: row for name, row in selected.items()
                 if name.startswith("released/inputs/")}
    require(set(snapshots) == set(sources), "Complete archived source snapshots")
    identities = {}
    for name, expected in sorted(sources.items()):
        base.safe_name(name)
        require(snapshots[name]["sha256"] == expected, ("Original source snapshot digest", name))
        base.read_regular(ROOT / name, snapshots[name])
        identities[name] = base.identity(ROOT / name)
    for path, expected in ((BASE, dict(bytes=24741, sha256=BASE_SHA256)), (LOCK, LOCK_ID)):
        base.read_regular(path, expected)
        identities[path.relative_to(ROOT).as_posix()] = base.identity(path)
    current = Path(__file__).resolve()
    identities[current.relative_to(ROOT).as_posix()] = base.identity(current)
    return identities


def recheck_sources(identities):
    for name, expected in identities.items():
        require(base.identity(ROOT / name) == expected, ("Unchanged consumer source", name))


def preflight():
    manifest_path, archive_path = CAPSULE / "manifest.json", CAPSULE / "evidence.tar.xz"
    manifest_raw = base.read_regular(manifest_path, MANIFEST_ID)
    inventory, selected = manifest_inventory(checked_json(manifest_raw))
    archive_raw = base.read_regular(archive_path, ARCHIVE_ID)
    data = {}
    for name, raw, row in base.checked_members(archive_raw, inventory, PAYLOAD_BYTES):
        if name in selected:
            require(row == selected[name], ("Selected original member", name))
            data[name] = raw
    require(set(data) == set(selected), "Complete released payload readback")
    report = checked_json(data["released/report.json"])
    sources = checked_source_inputs(report, selected)
    require(data["released/candidate-lock.json"] == base.read_regular(LOCK, LOCK_ID),
            "Original generated release lock bytes")
    capsule = dict(manifest=base.identity(manifest_path), archive=base.identity(archive_path))
    return dict(inventory=inventory, selected=selected, data=data, sources=sources, capsule=capsule,
                original_report=ORIGINAL_REPORT_ID, original_lock=LOCK_ID)


def recheck_inputs(inputs):
    recheck_sources(inputs["sources"])
    for name, expected in inputs["capsule"].items():
        path = CAPSULE / ("manifest.json" if name == "manifest" else "evidence.tar.xz")
        require(base.identity(path) == expected, ("Unchanged capsule input", name))


def qualify(output, inputs):
    """Run the unchanged complete validator with execution and writes prohibited."""
    with base.qualification_guard(output) as (events, outside_reads):
        module = importlib.import_module("bootstrap_hia_panoncall")
        require(Path(module.__file__).resolve() == ROOT / "tools/bootstrap_hia_panoncall.py",
                "Original validator module path")
        result = module.validate_compiler(output / "released")
        require(result["compiler_sha256"] == COMPILER_SHA256 and
                result["source_inputs_sha256"] == SOURCE_CLOSURE_SHA256 and
                result["lock_sha256"] == LOCK_ID["sha256"] and
                result["report_sha256"] == ORIGINAL_REPORT_ID["sha256"],
                "Complete original validator result")
        imported = {}
        for module in list(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if not isinstance(filename, str):
                continue
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.suffix == ".py":
                name = path.relative_to(ROOT).as_posix()
                require(name in inputs["sources"], ("Unbound repository module", name))
                imported[name] = base.identity(path)
                require(imported[name] == inputs["sources"][name], ("Imported source identity", name))
    require(not events and not outside_reads, "Read-only data-only original validation")
    recheck_inputs(inputs)
    return dict(function="bootstrap_hia_panoncall.validate_compiler", result=result,
                repository_modules=imported,
                prohibited_execution_events=events, unexpected_file_reads=outside_reads)


def report_fields(output, inputs, qualification):
    return dict(schema=SCHEMA, status="RELEASED_COMPILER_ADMITTED", output=str(output),
        profile_directory=str(output / "released"),
        compiler=base.identity(output / "released/compiler-rebuilt-2"),
        original_manifest_members=MEMBERS, original_manifest_payload_bytes=PAYLOAD_BYTES,
        restored_payload_files=RELEASED_MEMBERS, restored_payload_bytes=RELEASED_BYTES,
        capsule=inputs["capsule"], consumer_sources=inputs["sources"],
        original_report=inputs["original_report"], original_lock=inputs["original_lock"],
        qualification=qualification, original_reports_unchanged=True, original_locks_unchanged=True,
        complete_released_tree_restored=True, complete_capsule_readback=True,
        compiler_invocations=0, native_subject_calls=0, guest_executions=0,
        new_privileged_terminal_qualification=False, runtime_qualified=False, full_linux_acceptance="HOLD")


def restore(output):
    output = base.fresh_output(output)
    inputs = preflight()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output))
    try:
        for name, row in inputs["selected"].items():
            base.write_member(fd, name, inputs["data"][name], row["mode"])
        base.verify_tree(output, inputs["selected"])
        qualification = qualify(output, inputs)
        base.verify_tree(output, inputs["selected"])
        recheck_inputs(inputs)
        report = report_fields(output, inputs, qualification)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        try:
            raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
            base.write_member(fd, "report.json", raw, 0o644)
        finally:
            os.close(fd)
    base.verify_tree(output, inputs["selected"], report_allowed=True)
    return report


def verify(output):
    output = Path(output)
    require(output.is_absolute() and output == output.resolve(strict=True) and output.is_dir(),
            "Canonical restored directory")
    require(output != ROOT and ROOT not in output.parents, "Restored tree outside checkout")
    inputs = preflight()
    receipt = output / "report.json"
    raw = base.read_regular(receipt)
    require(stat.S_IMODE(receipt.stat().st_mode) == 0o644, "Restoration receipt mode")
    saved = checked_json(raw)
    base.verify_tree(output, inputs["selected"], report_allowed=True)
    qualification = qualify(output, inputs)
    require(saved == report_fields(output, inputs, qualification), "Complete unchanged restoration receipt")
    base.verify_tree(output, inputs["selected"], report_allowed=True)
    recheck_inputs(inputs)
    require(base.read_regular(receipt) == raw, "Saved receipt unchanged")
    return dict(schema=SCHEMA, status="RESTORED_READBACK_PASS", output=str(output),
                profile_directory=str(output / "released"), compiler=saved["compiler"],
                original_manifest_members=MEMBERS, restored_payload_files=RELEASED_MEMBERS,
                compiler_invocations=0, native_subject_calls=0, guest_executions=0,
                runtime_qualified=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="Fresh absolute directory outside the checkout")
    mode.add_argument("--verify-only", type=Path, help="Read-only verification of a restored released tree")
    mode.add_argument("--check-capsule", action="store_true", help="Check the complete capsule and source bindings")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Run with python3 -I -S -B")
    if args.output is not None:
        report = restore(args.output)
        result = {key: report[key] for key in ("schema", "status", "output", "profile_directory", "compiler",
            "original_manifest_members", "restored_payload_files", "compiler_invocations", "native_subject_calls",
            "guest_executions", "runtime_qualified", "full_linux_acceptance")}
    elif args.verify_only is not None:
        result = verify(args.verify_only)
    else:
        inputs = preflight()
        recheck_inputs(inputs)
        result = dict(schema=SCHEMA, status="CAPSULE_AND_SOURCES_PASS", original_manifest_members=MEMBERS,
            original_manifest_payload_bytes=PAYLOAD_BYTES, released_files=RELEASED_MEMBERS,
            compiler_invocations=0, native_subject_calls=0, guest_executions=0,
            original_validator_called=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
