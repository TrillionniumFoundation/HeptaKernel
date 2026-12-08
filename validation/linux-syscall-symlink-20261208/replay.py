#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline readback of the retained, pinned Git-object syscall provenance."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
PIN = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINK = "tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl"


def main() -> None:
    manifest = json.loads((HERE / "member-sha256.json").read_bytes())
    receipt = json.loads((HERE / "receipt.json").read_bytes())
    archive = HERE / "evidence.tar.xz"
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == receipt["archive_sha256"]
    payload = {}
    with tarfile.open(archive, "r:xz") as stream:
        for member in stream:
            assert member.isfile() and member.name not in payload
            assert not member.name.startswith("/") and ".." not in member.name.split("/")
            value = stream.extractfile(member).read()
            assert {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()} == manifest[member.name]
            payload[member.name] = value
    assert set(payload) == set(manifest)
    report = json.loads(payload["run/full-inventory/report.json"])
    before = json.loads(payload["before/report.json"])
    assert report["linux_commit"] == PIN
    assert report["inventory_complete"] is False and report["linux_full_rewrite_complete"] is False
    raw_commit = payload[f"linux-objects/{PIN}.commit"]
    assert hashlib.sha1(b"commit " + str(len(raw_commit)).encode("ascii") + b"\0" + raw_commit).hexdigest() == PIN
    assert raw_commit.split(b"\n", 1)[0] == b"tree " + report["linux_root_tree"].encode("ascii")

    def rows(name: str) -> list[dict]:
        return [json.loads(line) for line in payload["run/full-inventory/" + name].splitlines()]

    def blob(oid: str) -> bytes:
        data = payload[f"linux-objects/{oid}.blob"]
        assert hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest() == oid
        return data

    leaves = rows("source-paths.jsonl")
    directories = rows("directory-objects.jsonl")
    by_path = {base64.b64decode(row["path_b64"], validate=True): row for row in leaves}
    by_directory = {base64.b64decode(row["path_b64"], validate=True): row for row in directories}
    assert len(by_path) == len(leaves) and len(by_directory) == len(directories)
    for entry in [*leaves, *directories]:
        path = base64.b64decode(entry["path_b64"], validate=True)
        try:
            readable = path.decode("utf-8")
        except UnicodeDecodeError:
            readable = None
        assert entry["path"] == readable
    for field, filename in report.items():
        if field.endswith("_file") and field[:-5] + "_sha256" in report:
            assert hashlib.sha256(payload["run/full-inventory/" + filename]).hexdigest() == report[field[:-5] + "_sha256"]

    # A temporary source snapshot avoids depending on subsequently edited tools.
    with tempfile.TemporaryDirectory(prefix="heptakernel-symlink-replay-") as temp:
        root = Path(temp)
        for name, data in payload.items():
            if name.startswith("source/"):
                path = root / name.removeprefix("source/")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        spec = importlib.util.spec_from_file_location("inventory_replay", root / "tools/linux_inventory.py")
        inventory = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inventory)
        count = inventory.verify_tree_rows(list(by_path.items()), list(by_directory.items()),
                                           report["linux_root_tree"])
        assert count == report["git_tree_objects_verified"] == 6285
        resolver = inventory.GitBlobResolver(by_path, by_directory, blob)
        resolved = [resolver.resolve(path) for path in by_path if inventory.is_syscall_table(path)]
        assert b"".join(inventory.json_line(value) for value in resolved) == payload[
            "run/full-inventory/syscall-table-resolutions.jsonl"]
        fixtures = {}
        for name in ("test_linux_inventory.py", "test_linux_inventory_symlinks.py"):
            output = subprocess.check_output(["python3", "-I", "-B", str(root / "tests" / name)])
            result = json.loads(output)
            assert result["status"] == "PASS"
            fixtures[name] = result

    # Replay the exact independent CI syscall oracle against retained blobs.
    # This facade supplies already rehashed immutable objects; it is not a
    # claim that a fresh GitHub job or a full Linux checkout was executed.
    def cat_file(arguments: list[str]) -> bytes:
        assert arguments[:6] == ["git", "--no-replace-objects", "-C", ".upstream/linux", "cat-file", "blob"]
        assert len(arguments) == 7
        return blob(arguments[-1])

    syscall = payload["run/full-inventory/syscall-table-rows.jsonl"]
    resolutions = payload["run/full-inventory/syscall-table-resolutions.jsonl"]
    oracle = payload["run/workflow-syscall-oracle.py"].decode("utf-8")
    namespace = {"base64": base64, "hashlib": hashlib, "json": json,
                 "subprocess": SimpleNamespace(check_output=cat_file), "report": report,
                 "rows": leaves, "by_path": by_path, "syscall": syscall,
                 "table_resolutions": resolutions}
    exec(compile(oracle, "retained-workflow-syscall-oracle", "exec"), namespace)
    assert namespace["resolved_symlinks"] == 1
    assert len(namespace["actual_syscalls"]) == 12399
    control_results = []
    for name in ("alias_uses_wrong_root_path", "alias_erases_link_oid", "resolution_uses_wrong_root_path"):
        subject = dict(namespace)
        if name.startswith("alias_"):
            changed = [json.loads(line) for line in syscall.splitlines()]
            row = next(value for value in changed if value["path"] == LINK)
            if name == "alias_uses_wrong_root_path":
                row["resolved_path"] = "scripts/syscall.tbl"
                row["resolved_path_b64"] = base64.b64encode(b"scripts/syscall.tbl").decode("ascii")
            else:
                row["source_blob_oid"] = row["blob_oid"]
            subject["syscall"] = b"".join(inventory.json_line(value) for value in changed)
        else:
            changed = [json.loads(line) for line in resolutions.splitlines()]
            row = next(value for value in changed if value["source"]["path"] == LINK)
            row["target"] = by_path[b"scripts/syscall.tbl"]
            subject["table_resolutions"] = b"".join(inventory.json_line(value) for value in changed)
        try:
            exec(compile(oracle, "retained-workflow-syscall-oracle", "exec"), subject)
        except AssertionError:
            control_results.append({"name": name, "status": "REJECTED"})
        else:
            raise AssertionError("forged provenance accepted: " + name)

    lines = syscall.splitlines(keepends=True)
    alias = [line for line in lines if json.loads(line)["path"] == LINK]
    assert len(alias) == 396
    assert b"".join(alias) == payload["run/resolved-alias-rows.jsonl"]
    assert b"".join(line for line in lines if json.loads(line)["path"] != LINK) == payload["before/syscall-table-rows.jsonl"]
    for field in ("source_paths", "kconfig_declarations", "kconfig_source_edges", "directory_objects",
                  "uapi_entries", "uapi_macro_rows", "module_device_table_mentions", "module_device_table_invocations"):
        assert report[field + "_sha256"] == before[field + "_sha256"]
    print(json.dumps({"status": "PASS", "archive_members": len(payload),
                      "member_bytes_rehashed": sum(len(data) for data in payload.values()),
                      "tracked_paths": len(leaves), "reconstructed_tree_objects": count,
                      "selected_tables": len(resolved), "alias_rows": len(alias), "total_rows": 12399,
                      "unresolved_tables": 0, "oracle_negative_controls": control_results,
                      "fixtures": fixtures, "guest_executions": 0,
                      "syscall_implementation_claim": False}, sort_keys=True))


if __name__ == "__main__":
    main()
