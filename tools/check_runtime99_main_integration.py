#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check byte preservation for the isolated runtime99/main candidate.

No project modules, native objects, archived programs or guests are executed.
A source-preservation PASS is not a combined build or runtime qualification.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/runtime99-main-integration.json"
SOURCE = "1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51"
REVIEW = "validation/native-disk-init-boot-progress-full32-20261219/root-independent-review.json"
REVIEW_BLOB = "384bcfebf978428dd833f632c9d4de00cf725df7"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(name):
    relative = Path(name)
    need(not relative.is_absolute() and ".." not in relative.parts, "invalid path")
    path = ROOT
    for part in relative.parts:
        path = path / part
        need(not path.is_symlink(), "symbolic link: " + name)
    before = path.stat()
    need(stat.S_ISREG(before.st_mode), "not a regular file: " + name)
    blob = hashlib.sha1(("blob " + str(before.st_size) + "\0").encode(),
                        usedforsecurity=False)
    sha = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1048576):
            blob.update(chunk)
            sha.update(chunk)
            count += len(chunk)
    after = path.stat()
    keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(all(getattr(before, key) == getattr(after, key) for key in keys)
         and count == before.st_size, "changed while reading: " + name)
    return dict(bytes=count, git_blob_sha1=blob.hexdigest(), sha256=sha.hexdigest(),
                mode="100755" if before.st_mode & 0o111 else "100644")


def check_rows(rows, count, cache):
    need(len(rows) == count and len({r["path"] for r in rows}) == count,
         "source row count or uniqueness differs")
    for row in rows:
        name = row["path"]
        if name not in cache:
            cache[name] = identity(name)
        for key in ("bytes", "git_blob_sha1", "sha256", "mode"):
            if key in row:
                need(cache[name][key] == row[key], name + ": " + key + " differs")


def inspect():
    data = json.loads(MANIFEST.read_bytes())
    need(data["schema"] == "heptakernel.runtime99-main-integration.v1", "schema")
    need(data["original_qualified_source_commit"] == SOURCE, "source provenance")
    need(data["original_review"]["path"] == REVIEW
         and data["original_review"]["git_blob_sha1"] == REVIEW_BLOB, "review pin")
    cache = {REVIEW: identity(REVIEW)}
    need(cache[REVIEW]["git_blob_sha1"] == REVIEW_BLOB, "original review bytes")
    review = json.loads((ROOT / REVIEW).read_bytes())
    need(review["status"] == "PASS" and review["source_commit"] == SOURCE, "review")
    fields = ("path", "bytes", "git_blob_sha1", "sha256")
    need([{k: r[k] for k in fields} for r in data["qualified_sources"]] ==
         review["source_checks"], "qualified rows differ from original review")
    check_rows(data["qualified_sources"], 522, cache)
    check_rows(data["imported_runtime99_paths"], 107, cache)
    check_rows(data["preserved_main_only_paths"], 282, cache)
    check_rows([data["original_archive"]], 1, cache)
    need(data["original_campaigns"] == review["campaigns"]
         and len(review["campaigns"]) == 32
         and set(review["campaigns"].values()) == {"PASS"}, "original campaigns")
    need(data["original_stack_proofs"] == review["original_stack_proofs"],
         "original stack proofs")
    need(set(review["original_stack_proofs"]) ==
         {"boot", "callback_finish", "fault", "syscall_exit"}, "four stacks")
    for name, proof in review["original_stack_proofs"].items():
        need(proof["minimum_capacity_multiple"] == 3
             and proof["additional_reserve_bytes"] == 4096
             and proof["required_stack_bytes"] ==
                 3 * proof["maximum_stack_bytes"] + 4096
             and proof["required_stack_bytes"] <= proof["configured_stack_bytes"],
             "original stack policy: " + name)
    need(data["original_actual_guest_boots"] ==
         review["actual_guest_boots_in_original_run"] == 42
         and sum(review["original_guest_boots_by_campaign"].values()) == 42
         and data["original_native_objects"] == review["original_native_objects"] == 99
         and data["original_assembly_call_sites"] ==
             review["original_assembly_call_sites"] == 29, "original totals")
    need([s["exit_code"] for s in review["original_stages"]] == [0, 0, 0, 0],
         "original workflow steps")
    credit = data["execution_credit"]
    need(credit["new_compiler_invocations"] == credit["new_native_entries"] ==
         credit["new_guest_boots"] == 0 and
         credit["new_runtime_qualification"] is False and
         credit["full_linux_acceptance"] == "HOLD", "execution credit")
    return dict(schema="heptakernel.runtime99-main-source-preservation.v1",
                status="PASS_SOURCE_PRESERVATION", source_commit=SOURCE,
                qualified_source_files=522, exact_runtime99_imports=107,
                preserved_main_only_paths=282, original_campaigns=32,
                original_guest_boots=42, new_compiler_invocations=0,
                new_native_entries=0, new_guest_boots=0,
                combined_mapping_binding_qualified=False,
                new_runtime_qualification=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    try:
        print(json.dumps(inspect(), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="FAIL", error=str(error)), sort_keys=True),
              file=sys.stderr)
        raise SystemExit(1)
