#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only source integration check; no compiler, native library or guest runs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/retirement-owner-v2-main-integration-20261220.json"


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def read_relative(name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "invalid source path")
    target = ROOT / relative
    require(target.is_file() and not target.is_symlink(), f"missing regular source: {name}")
    require(target.resolve().is_relative_to(ROOT), f"source outside repository: {name}")
    return target.read_bytes()


def git_blob(raw):
    prefix = b"blob " + str(len(raw)).encode("ascii") + b"\0"
    return hashlib.sha1(prefix + raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    require(__debug__ and not sys.flags.optimize, "Run without -O or -OO")
    manifest = json.loads(MANIFEST.read_bytes())
    require(manifest["schema"] == "heptakernel.retirement-owner-v2-source-integration.v1", "schema")
    require(manifest["base_commit"] == "63a0859c37fa9f463363284a5dfbea86e35cdbe0", "base")
    require(manifest["imported_branch_commit"] == "035059512a46571589d516beb30febb38feb43af", "import")
    imported = manifest["imported_files"]
    require(len(imported) == manifest["imported_file_count"] == 175, "import count")
    total_bytes = 0
    for name, expected in imported.items():
        raw = read_relative(name)
        require((len(raw), git_blob(raw)) == (expected["bytes"], expected["git_blob_sha1"]),
                f"imported file changed: {name}")
        total_bytes += len(raw)
    require(total_bytes == manifest["imported_bytes"] == 10598908, "imported size")
    union = {}
    counts = {}
    for qualification in manifest["qualification_sources"]:
        closure = json.loads(read_relative(qualification["closure"]))
        candidate = closure.get("candidate", closure.get("host_candidate"))
        require(candidate == qualification["commit"], "historical candidate")
        paths = closure["source_paths"]
        require(len(paths) == qualification["source_count"], "historical source count")
        counts[qualification["role"]] = len(paths)
        for name, pin in paths.items():
            expected = {key: pin[key] for key in ("bytes", "sha256")}
            require(name not in union or union[name] == expected, f"source conflict: {name}")
            union[name] = expected
    require(counts == {"retirement": 246, "standalone_owner": 225}, "campaign census")
    expected_sources = manifest["qualified_sources"]
    require(set(union) == set(expected_sources) and len(union) == 250, "qualified union")
    existing = 0
    for name, expected in expected_sources.items():
        require({key: expected[key] for key in ("bytes", "sha256")} == union[name], name)
        raw = read_relative(name)
        require(len(raw) == expected["bytes"], f"source size: {name}")
        require(hashlib.sha256(raw).hexdigest() == expected["sha256"], f"source digest: {name}")
        require(git_blob(raw) == expected["git_blob_sha1"], f"source Git object: {name}")
        require(type(expected["already_in_base"]) is bool, "base membership")
        existing += expected["already_in_base"]
    require(existing == manifest["existing_base_source_count"] == 223, "existing source count")
    require(len(union) - existing == manifest["added_qualified_source_count"] == 27,
            "added source count")
    print(json.dumps({
        "schema": "heptakernel.retirement-owner-v2-source-integration-readback.v1",
        "status": "PASS_SOURCE_IDENTITY",
        "imported_files_checked": len(imported),
        "imported_bytes_checked": total_bytes,
        "qualified_source_union_checked": len(union),
        "historical_source_counts": counts,
        "compiler_executions": 0,
        "native_subject_calls": 0,
        "guest_executions": 0,
        "current_workflow_execution_qualified": False,
        "runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
