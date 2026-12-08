#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rehash retained evidence and replay exact old/new lexical owner annotations."""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent


def module(name: str, source: Path):
    spec = importlib.util.spec_from_file_location(name, source)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", type=Path, default=Path("build/kconfig-oracle-replay"))
    args = parser.parse_args()
    args.work_root.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((HERE / "member-sha256.json").read_bytes())
    receipt = json.loads((HERE / "receipt.json").read_bytes())
    archive = HERE / "evidence.tar.xz"
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == receipt["archive_sha256"]
    payload = {}
    with tarfile.open(archive, "r:xz") as tar:
        for item in tar:
            assert item.isfile() and item.name not in payload
            assert not item.name.startswith("/") and ".." not in item.name.split("/")
            data = tar.extractfile(item).read()
            assert manifest[item.name] == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            payload[item.name] = data
    assert set(payload) == set(manifest)
    packed = payload["run/kconfig-git-batch.bin"]
    blobs = {}
    offset = 0
    while offset < len(packed):
        newline = packed.index(b"\n", offset)
        oid, kind, size = packed[offset:newline].split()
        assert kind == b"blob" and oid.decode() not in blobs
        offset = newline + 1
        value = packed[offset:offset + int(size)]
        offset += int(size)
        assert packed[offset:offset + 1] == b"\n"
        offset += 1
        assert hashlib.sha1(b"blob " + str(len(value)).encode() + b"\0" + value).hexdigest() == oid.decode()
        blobs[oid.decode()] = value
    assert len(blobs) == 1938
    commit = payload["linux/pinned.commit"]
    assert hashlib.sha1(b"commit " + str(len(commit)).encode() + b"\0" + commit).hexdigest() == receipt["linux_commit"]
    assert commit.split(b"\n", 1)[0] == b"tree " + receipt["linux_root_tree"].encode()

    def rows(name: str) -> list[dict]:
        return [json.loads(line) for line in payload[name].splitlines()]

    paths = rows("shared/source-paths.jsonl")
    directories = rows("shared/directory-objects.jsonl")
    old = rows("before/kconfig-property-scopes.jsonl")
    new = rows("after/kconfig-property-scopes.jsonl")
    relations = rows("shared/kconfig-relation-lines.jsonl")
    declarations = rows("shared/kconfig-declarations.jsonl")
    assert len(old) == len(new) == len(relations) == 51158
    selected = []
    for row in paths:
        path = base64.b64decode(row["path_b64"], validate=True)
        leaf = path.rsplit(b"/", 1)[-1]
        if (leaf == b"Kconfig" or leaf.startswith(b"Kconfig.")) and row["mode"] in ("100644", "100755"):
            assert len(blobs[row["oid"]]) == row["size"]
            selected.append(row)
    assert len(selected) == 1942
    with tempfile.TemporaryDirectory(prefix="frozen-kconfig-", dir=args.work_root) as work:
        work = Path(work)
        for name, data in payload.items():
            if name.startswith(("source/", "source-before/")):
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        sys.path.insert(0, str(work / "source/tools"))
        canonical = module("replay_canonical", work / "source/tools/linux_inventory.py")
        reference = module("replay_oracle", work / "source/tools/linux_kconfig_scope_oracle.py")
        producer_old = module("replay_scoped_before", work / "source-before/tools/linux_kconfig_scoped.py")
        producer_new = module("replay_scoped_after", work / "source/tools/linux_kconfig_scoped.py")
        tree_count = canonical.verify_tree_rows(
            [(base64.b64decode(row["path_b64"]), row) for row in paths],
            [(base64.b64decode(row["path_b64"]), row) for row in directories], receipt["linux_root_tree"])
        assert tree_count == 6285
        expected_declarations = []
        generated_old, generated_new = bytearray(), bytearray()
        expectations = {}
        for item in selected:
            data = blobs[item["oid"]]
            for number, raw in enumerate(data.splitlines(), 1):
                declaration = reference.simple_declaration(raw)
                if declaration:
                    expected_declarations.append({"path": item["path"], "path_b64": item["path_b64"],
                        "blob_oid": item["oid"], "line": number, "kind": declaration[0], "symbol": declaration[1]})
            original = producer_old.classify_blob(data)
            corrected = producer_new.classify_blob(data)
            binding = {"path_b64": item["path_b64"], "blob_oid": item["oid"]}
            generated_old.extend(b"".join(canonical.json_line({**binding, **row}) for row in original))
            generated_new.extend(b"".join(canonical.json_line({**binding, **row}) for row in corrected))
            expectations[item["path_b64"]] = reference.owner_windows(data, corrected)
        assert generated_old == payload["before/kconfig-property-scopes.jsonl"]
        assert generated_new == payload["after/kconfig-property-scopes.jsonl"]
        assert expected_declarations == declarations and len(declarations) == 22673
        mismatches_before = mismatches_after = changed = stale = newly_bound = 0
        for before, after, raw in zip(old, new, relations):
            assert all(before[key] == value and after[key] == value for key, value in raw.items())
            expected = expectations[raw["path_b64"]][raw["line"]]
            mismatches_before += any(before[key] != value for key, value in expected.items())
            mismatches_after += any(after[key] != value for key, value in expected.items())
            if before != after:
                changed += 1
                stale += before["owner"] is not None
                newly_bound += before["owner"] is None
        assert (mismatches_before, mismatches_after, changed, stale, newly_bound) == (132, 0, 132, 89, 43)
    print(json.dumps({"status": "PASS", "archive_members": len(payload), "distinct_kconfig_blobs_rehashed": len(blobs),
                      "tree_objects_reconstructed": tree_count, "kconfig_paths": len(selected),
                      "canonical_declarations": len(declarations), "scope_rows": len(old),
                      "old_and_new_scope_ledgers_byte_identical_to_frozen_replay": True,
                      "independent_mismatches_before": mismatches_before, "independent_mismatches_after": mismatches_after,
                      "corrected_stale_owners": stale, "newly_bound_numeric_owners": newly_bound,
                      "guest_executions": 0, "kconfig_semantic_evaluation": False}, sort_keys=True))


if __name__ == "__main__":
    main()
