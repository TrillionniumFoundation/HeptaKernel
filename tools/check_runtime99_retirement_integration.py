#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify explicit source successors without reassigning historical execution."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/runtime99-retirement-source-transition.json"
BOOT = "arch/x86_64/disk_init_boot.S"
BINDER = "tests/default_task_workspace_mapping_boot_binding.py"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def read(name):
    path = Path(name)
    require(not path.is_absolute() and ".." not in path.parts, "relative source path")
    full = ROOT / path
    require(full.is_file() and not full.is_symlink(), f"regular source required: {name}")
    require(full.resolve().is_relative_to(ROOT), f"source outside repository: {name}")
    return full.read_bytes()


def check(name, expected):
    raw = read(name)
    require(len(raw) == expected["bytes"], f"source size: {name}")
    git = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    require(git == expected["git_blob_sha1"], f"source Git object: {name}")
    digest = hashlib.sha256(raw).hexdigest()
    if "sha256" in expected:
        require(digest == expected["sha256"], f"source digest: {name}")
    return {"bytes": len(raw), "git_blob_sha1": git, "sha256": digest}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    require(__debug__ and not sys.flags.optimize, "Run without -O or -OO")
    profile = json.loads(MANIFEST.read_bytes())
    require(profile["schema"] == "heptakernel.runtime99-retirement-source-transition.v1", "schema")
    references = profile["reference_manifests"]
    require(len(references) == 2, "two preserved source manifests")
    documents = {}
    for reference in references:
        check(reference["path"], reference)
        documents[reference["path"]] = json.loads(read(reference["path"]))
    retirement = documents["compatibility/retirement-owner-v2-main-integration-20261220.json"]
    runtime = documents["compatibility/runtime99-main-integration.json"]
    require(runtime["original_qualified_source_commit"] ==
            profile["original_runtime99_qualified_source"] ==
            "1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51", "original runtime99 source")
    require(retirement["imported_branch_commit"] ==
            "035059512a46571589d516beb30febb38feb43af", "original retirement publication")
    overrides = profile["source_overrides"]
    require(set(overrides) == {BOOT, BINDER}, "only the two declared source successors")
    historical = retirement["qualified_sources"]
    for name, successor in overrides.items():
        require(successor["previous"] == {
            key: historical[name][key] for key in ("bytes", "git_blob_sha1", "sha256")
        }, f"exact predecessor: {name}")
    require(overrides[BOOT]["successor"]["git_blob_sha1"] ==
            "7f2cbc26af44e33a7a0e8a3ed314e70b47ce3755", "runtime99 boot")
    require(overrides[BINDER]["successor"]["git_blob_sha1"] ==
            "66c2508fc62dde48b9898a9de5d2b67fb88f1a51", "versioned binder")
    require(len(retirement["imported_files"]) == 175, "complete original import")
    for name, expected in retirement["imported_files"].items():
        check(name, expected)
    combined = {}
    require(len(runtime["qualified_sources"]) == 522, "complete runtime99 input count")
    for row in runtime["qualified_sources"]:
        combined[row["path"]] = check(row["path"], row)
    require(len(combined) == 522, "distinct runtime99 input count")
    require(len(historical) == 250, "complete historical retirement/owner union")
    unchanged = 0
    for name, old in historical.items():
        expected = overrides[name]["successor"] if name in overrides else old
        actual = check(name, expected)
        require(name not in combined or combined[name] == actual, f"combined source conflict: {name}")
        combined[name] = actual
        unchanged += name not in overrides
    require(len(combined) == 595 and unchanged == 248, "complete combined source census")
    preserved = runtime["preserved_main_only_paths"]
    require(len(preserved) == 282, "original main-only path count")
    changed = []
    for row in preserved:
        if row["path"] == BINDER:
            check(BINDER, overrides[BINDER]["successor"])
            changed.append(BINDER)
        else:
            check(row["path"], row)
    require(changed == [BINDER], "only the explicit main-only binder successor")
    require(profile["counts"] == {
        "runtime99_qualified_inputs_preserved": 522,
        "retirement_owner_historical_inputs": 250,
        "retirement_owner_historical_inputs_unchanged": 248,
        "declared_retirement_source_successors": 2,
        "combined_source_union": 595,
        "retirement_imported_blobs_preserved": 175,
        "runtime99_main_only_inputs": 282,
        "runtime99_main_only_inputs_unchanged": 281,
        "declared_main_only_successors": 1,
    }, "explicit source-transition counts")
    print(json.dumps({
        "schema": "heptakernel.runtime99-retirement-source-transition-readback.v1",
        "status": "PASS_SUCCESSOR_SOURCE_IDENTITY",
        "counts": profile["counts"],
        "historical_execution_credit_reassigned": False,
        "host_assembler_invocations": 0,
        "compiler_executions": 0,
        "native_subject_calls": 0,
        "guest_executions": 0,
        "combined_graph_qualified": False,
        "combined_runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
