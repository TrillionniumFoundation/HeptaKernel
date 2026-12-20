#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure complete-file custody checks for the versioned retirement host."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Retirement host source custody requires assertions")
ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "compatibility/default-task-workspace-retirement-owner-v2-host-contract.json"
CONTRACT_SHA256 = "2b93e394e5b02b3d40ccecd4a0b3ac3154f5091f436cd8eff7a687f6e4108a4b"

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def definitions(raw):
    lines = raw.splitlines(keepends=True)
    return {node.name: b"".join(lines[node.lineno-1:node.end_lineno])
            for node in ast.parse(raw).body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}

def read_contract():
    raw = CONTRACT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CONTRACT_SHA256
    value = json.loads(raw)
    assert value["schema"] == "heptakernel.retirement-owner-v2-host-source-custody.v1"
    return value

def source_paths():
    return sorted({CONTRACT, Path(__file__).resolve(),
                   *(ROOT / name for name in read_contract()["files"])})

def project(lines, edits, *, inverse=False):
    source, target = ("new", "old") if inverse else ("old", "new")
    result, previous = [], 0
    for item in edits:
        start, end = item[source + "_start"], item[source + "_end"]
        assert previous <= start <= end <= len(lines)
        assert "".join(lines[start:end]) == item[source + "_text"]
        result.extend(lines[previous:start])
        result.append(item[target + "_text"])
        previous = end
    result.extend(lines[previous:])
    return "".join(result).encode()

def verify_variant_derivation():
    contract = read_contract()
    raw_files = {}
    for name, expected in contract["files"].items():
        raw = (ROOT / name).read_bytes()
        assert identity(raw) == expected, name
        raw_files[name] = raw
    for item in contract["derivations"]:
        before, after = raw_files[item["original"]], raw_files[item["variant"]]
        assert identity(before) == item["original_identity"]
        assert identity(after) == item["variant_identity"]
        edits = item["complete_line_projection"]
        assert project(before.decode().splitlines(keepends=True), edits) == after
        assert project(after.decode().splitlines(keepends=True), edits, inverse=True) == before
    for item in contract["complete_original_model_definitions"]:
        a, b = definitions(raw_files[item["original"]]), definitions(raw_files[item["variant"]])
        assert a == b and item["all_definitions_unchanged"] is True
        assert {name: identity(raw) for name, raw in a.items()} == item["definitions"]
    before = definitions(raw_files["tests/test_default_task_workspace_mapping.py"])
    after = definitions(raw_files["tests/test_default_task_workspace_retirement_owner_v2.py"])
    assert set(before) == set(after)
    changed = sorted(name for name in before if before[name] != after[name])
    assert changed == contract["host_changed_definitions"]
    assert changed == sorted(["object_pins", "source_paths", "verify_model_inputs",
        "nested_trace_keys", "LifetimeLedger", "Loaded", "verify_native",
        "validate_output", "replay", "verify_saved", "run"])
    unchanged = {name: identity(before[name]) for name in before if name not in changed}
    assert unchanged == contract["host_unchanged_definitions"]
    assert before["execute"] == after["execute"] and before["Root"] == after["Root"]
    assert contract["original_guard_bytes"] == 64
    assert (contract["fixed_stack_bytes"], contract["minimum_capacity_multiple"],
            contract["additional_reserve_bytes"], contract["external_call_return_bytes"]) == (65536, 3, 4096, 8)
    assert (contract["native_compiles"], contract["native_gates"], contract["native_objects"],
            contract["native_exports"], contract["native_abi_records"], contract["native_relocations"]) == (44, 8, 7, 14, 20, 7)
    return dict(schema=contract["schema"], status="PASS", source_files=len(raw_files),
        bidirectional_complete_file_projections=len(contract["derivations"]),
        complete_original_model_definition_sets=len(contract["complete_original_model_definitions"]),
        unchanged_host_definitions=len(unchanged), changed_host_definitions=changed,
        native_compiler_executions=0, subject_entry_calls=0, guest_executions=0)
