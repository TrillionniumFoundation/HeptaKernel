#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Adversarial immutable-Git symlink and canonical syscall-ledger fixtures."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("linux_inventory", ROOT / "tools/linux_inventory.py")
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)
Resolver = inventory.GitBlobResolver


def git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "--no-replace-objects", "-C", str(repo), *args],
                          input=data, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def expect_failure(operation, message: str) -> None:
    try:
        operation()
    except ValueError as error:
        assert message in str(error), error
    else:
        raise AssertionError(f"invalid provenance accepted: {message}")


def fixture(repo: Path) -> tuple[str, Path, dict[bytes, bytes]]:
    repo.mkdir()
    git(repo, "init", "-q")
    author = ("-c", "user.name=Git Inventory Fixture", "-c", "user.email=fixture@example.invalid")
    git(repo, *author, "commit", "--allow-empty", "-qm", "gitlink seed")
    seed = git(repo, "rev-parse", "HEAD").strip()
    index = bytearray()
    contents = {}

    def add(path: bytes, data: bytes, mode: bytes = b"100644") -> None:
        oid = git(repo, "hash-object", "-w", "--stdin", data=data).strip()
        index.extend(mode + b" " + oid + b"\t" + path + b"\0")
        contents[path] = data

    add(b"tables/main.tbl", b"9 common ninth sys_ninth\n10 common tenth sys_tenth\n")
    add(b"tables/executable.tbl", b"11 common eleventh sys_eleventh\n", b"100755")
    add(b"tables/byte_\xff\n\\name.tbl", b"12 common opaque sys_opaque\n")
    add(b"deep/nest/keep", b"directory leaf\n")
    add(b"deep/target.tbl", b"13 common correct_parent sys_correct_parent\n")
    add(b"links/target.tbl", b"14 common wrong_lexical_parent sys_wrong\n")
    links = {
        b"direct": b"../tables/main.tbl",
        b"chain": b"direct",
        b"chain3": b"chain",
        b"self": b"self",
        b"mutual_a": b"mutual_b",
        b"mutual_b": b"mutual_a",
        b"recursive_suffix": b"recursive_suffix/../tables/main.tbl",
        b"missing": b"../tables/missing.tbl",
        b"escape": b"../../outside.tbl",
        b"absolute": b"/etc/passwd",
        b"empty": b"",
        b"nul": b"../tables/main.tbl\0ignored",
        b"directory": b"../tables",
        b"gitlink": b"../submodule",
        b"file_child": b"../tables/main.tbl/child",
        b"file_parent": b"../tables/main.tbl/../main.tbl",
        b"file_slash": b"../tables/main.tbl/",
        b"file_dot": b"../tables/main.tbl/.",
        b"root": b"..",
        b"opaque": b"../tables/byte_\xff\n\\name.tbl",
        b"diralias": b"../deep/nest",
        b"dotdot": b"diralias/../target.tbl",
        b"repeat": b"diralias/../../links/diralias/../../tables/main.tbl",
        b"redundant": b"../tables//./main.tbl",
        b"executable": b"../tables/executable.tbl",
    }
    for name, target in links.items():
        # Use index blobs rather than host symlinks, including empty/NUL blobs.
        add(b"links/" + name, target, b"120000")
    index.extend(b"160000 " + seed + b"\tsubmodule\0")

    # The real Linux shape has five parents, landing in tools/scripts.
    # A distinct root/scripts payload catches the plausible wrong resolution.
    add(b"scripts/syscall.tbl", b"99 common wrong_root sys_wrong_root\n")
    add(b"tools/scripts/syscall.tbl",
        b"0 common right_tool sys_right_tool\n# ignored\n1 compat another sys_another\nbroken\n")
    add(b"tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl",
        b"../../../../../scripts/syscall.tbl", b"120000")
    selected = {
        b"relative.tbl": b"../../../../tables/main.tbl",
        b"cycle.tbl": b"cycle.tbl",
        b"missing.tbl": b"../../../../tables/missing.tbl",
        b"escape.tbl": b"../../../../../outside.tbl",
        b"absolute.tbl": b"/etc/passwd",
        b"directory.tbl": b"../../../../tables",
        b"empty.tbl": b"",
    }
    for name, target in selected.items():
        add(b"arch/test/entry/syscalls/" + name, target, b"120000")
    git(repo, "update-index", "-z", "--index-info", data=bytes(index))
    git(repo, *author, "commit", "-qm", "immutable symlink fixture")
    commit = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    lock = repo.parent / "fixture-lock.json"
    lock.write_text(json.dumps({"linux": {"commit": commit}}))
    return commit, lock, contents


def check_resolution(repo: Path, commit: str, contents: dict[bytes, bytes]) -> int:
    entries = dict(inventory.enumerate_entries(repo, commit))
    directories = dict(inventory.enumerate_directory_objects(repo, commit))
    tree = git(repo, "rev-parse", commit + "^{tree}").decode("ascii").strip()
    inventory.verify_tree_rows(list(entries.items()), list(directories.items()), tree)
    requested_oids = []

    def reader(oid: str) -> bytes:
        assert len(oid) == 40 and all(c in "0123456789abcdef" for c in oid)
        requested_oids.append(oid)
        return git(repo, "cat-file", "blob", oid)

    resolver = Resolver(entries, directories, reader)
    expected = {
        b"direct": ("RESOLVED", b"tables/main.tbl", 1),
        b"chain": ("RESOLVED", b"tables/main.tbl", 2),
        b"chain3": ("RESOLVED", b"tables/main.tbl", 3),
        b"self": ("CYCLE", None, 1),
        b"mutual_a": ("CYCLE", None, 2),
        b"mutual_b": ("CYCLE", None, 2),
        b"recursive_suffix": ("CYCLE", None, 1),
        b"missing": ("MISSING_TARGET", None, 1),
        b"escape": ("REPOSITORY_ESCAPE", None, 1),
        b"absolute": ("REPOSITORY_ESCAPE", None, 1),
        b"empty": ("INVALID_TARGET", None, 1),
        b"nul": ("INVALID_TARGET", None, 1),
        b"directory": ("NOT_REGULAR_TARGET", None, 1),
        b"gitlink": ("NOT_REGULAR_TARGET", None, 1),
        b"file_child": ("NOT_DIRECTORY", None, 1),
        b"file_parent": ("NOT_DIRECTORY", None, 1),
        b"file_slash": ("NOT_DIRECTORY", None, 1),
        b"file_dot": ("NOT_DIRECTORY", None, 1),
        b"root": ("NOT_REGULAR_TARGET", None, 1),
        b"opaque": ("RESOLVED", b"tables/byte_\xff\n\\name.tbl", 1),
        b"diralias": ("NOT_REGULAR_TARGET", None, 1),
        b"dotdot": ("RESOLVED", b"deep/target.tbl", 2),
        b"repeat": ("RESOLVED", b"tables/main.tbl", 3),
        b"redundant": ("RESOLVED", b"tables/main.tbl", 1),
        b"executable": ("RESOLVED", b"tables/executable.tbl", 1),
    }
    for name, (status, target, hops) in expected.items():
        source_path = b"links/" + name
        result = resolver.resolve(source_path)
        assert result["status"] == status, (source_path, result)
        assert result["source"] == entries[source_path]
        assert len(result["hops"]) == hops
        for hop in result["hops"]:
            link_path = base64.b64decode(hop["link"]["path_b64"], validate=True)
            assert hop["link"] == entries[link_path]
            assert base64.b64decode(hop["target_b64"], validate=True) == contents[link_path]
        if target is not None:
            assert result["target"] == entries[target]
            assert resolver.resolved_blob(result) == contents[target]
        else:
            expect_failure(lambda: resolver.resolved_blob(result), "unresolved Git path")

    original = b"tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl"
    resolved = resolver.resolve(original)
    assert resolved["source"] == entries[original]
    assert resolved["target"] == entries[b"tools/scripts/syscall.tbl"]
    assert resolved["target"]["oid"] != entries[b"scripts/syscall.tbl"]["oid"]
    assert resolver.resolve(b"tables/main.tbl") == {
        "source": entries[b"tables/main.tbl"], "hops": [], "status": "RESOLVED",
        "target": entries[b"tables/main.tbl"],
    }
    assert resolver.resolve(b"links/opaque")["target"]["path"] is None
    assert len(requested_oids) == len(set(requested_oids)), "verified blob cache should deduplicate by OID"
    limited = Resolver(entries, directories, reader, max_symlinks=2)
    assert limited.resolve(b"links/chain3")["status"] == "RESOLUTION_LIMIT"
    assert len(limited.resolve(b"links/chain3")["hops"]) == 2
    assert limited.resolve(b"links/chain")["status"] == "RESOLVED"
    assert limited.resolve(b"links/self")["status"] == "CYCLE"
    expect_failure(lambda: resolver.resolve(b"not_in_tree"), "absent from immutable Git tree")
    expect_failure(lambda: Resolver(entries, directories, reader, max_symlinks=0), "bound must be positive")

    # The hash guard catches same-size substitutions, including a symlink blob.
    for path in (b"links/direct", b"tables/main.tbl"):
        oid = entries[path]["oid"]

        def wrong_blob(got: str) -> bytes:
            value = reader(got)
            return b"X" * len(value) if got == oid else value

        corrupt = Resolver(entries, directories, wrong_blob)
        expect_failure(lambda: corrupt.resolve(b"links/direct"), "blob hash mismatch")
    incorrect = {path: dict(value) for path, value in entries.items()}
    incorrect[b"tables/main.tbl"]["size"] += 1
    expect_failure(lambda: Resolver(incorrect, directories, reader).resolve(b"links/direct"),
                   "blob size mismatch")
    # Once the OID data is cached, a contradictory record size still fails.
    expect_failure(lambda: resolver.blob(incorrect[b"tables/main.tbl"]), "blob size mismatch")
    expect_failure(lambda: Resolver(entries, {b"tables/main.tbl": entries[b"tables/main.tbl"]}, reader),
                   "duplicate tree directory/leaf identity")
    expect_failure(lambda: Resolver({b"../escape": entries[b"tables/main.tbl"]}, {}, reader),
                   "noncanonical immutable Git path")

    # All data needed below is cached. Host path APIs must never participate.
    with mock.patch("builtins.open", side_effect=AssertionError("host file read")), \
            mock.patch.object(Path, "resolve", side_effect=AssertionError("host path resolution")):
        assert resolver.resolve(original)["target"]["path"] == "tools/scripts/syscall.tbl"
        assert resolver.resolve(b"links/escape")["status"] == "REPOSITORY_ESCAPE"
        assert resolver.resolve(b"links/absolute")["status"] == "REPOSITORY_ESCAPE"
    return len(expected)


def read_rows(directory: Path, name: str) -> list[dict]:
    return [json.loads(line) for line in (directory / name).read_bytes().splitlines()]


def check_canonical(repo: Path, commit: str, lock: Path, parent: Path) -> dict:
    first = parent / "first"
    report = inventory.build(repo, lock, first)
    assert report["schema"] == "heptakernel.pinned-linux-tree-inventory.v1"
    assert report["status"] == "PARTIAL_SOURCE_INVENTORY_NOT_LINUX_IMPLEMENTATION"
    assert not report["inventory_complete"] and not report["linux_full_rewrite_complete"]
    assert report["counts"]["syscall_table_files"] == 9
    assert report["counts"]["syscall_table_rows"] == 6
    assert report["counts"]["syscall_table_unparsed_rows"] == 1
    assert report["counts"]["resolved_syscall_table_symlinks"] == 2
    assert report["counts"]["unreadable_syscall_table_files"] == 6
    assert report["syscall_table_resolution_status_counts"] == {
        "RESOLVED": 3, "CYCLE": 1, "MISSING_TARGET": 1,
        "REPOSITORY_ESCAPE": 2, "NOT_REGULAR_TARGET": 1, "INVALID_TARGET": 1,
    }
    selected = read_rows(first, "syscall-table-resolutions.jsonl")
    paths = {x["path"]: x for x in read_rows(first, "source-paths.jsonl")}
    assert len(selected) == 9
    assert all(result["source"] == paths[result["source"]["path"]] for result in selected)
    unreadable = {r["path"]: r["resolution_status"] for r in report["unreadable_syscall_tables"]}
    assert unreadable == {r["source"]["path"]: r["status"] for r in selected
                          if r["status"] != "RESOLVED"}
    rows = read_rows(first, "syscall-table-rows.jsonl")
    original = "tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl"
    table_rows = [row for row in rows if row["path"] == original]
    assert len(table_rows) == 3
    assert [row["line"] for row in table_rows] == [1, 3, 4]
    assert [base64.b64decode(row["raw_b64"]) for row in table_rows] == [
        b"0 common right_tool sys_right_tool", b"1 compat another sys_another", b"broken"]
    assert [row["status"] for row in table_rows] == ["LEXICAL_ROW", "LEXICAL_ROW", "UNPARSED"]
    for row in table_rows:
        assert row["source_blob_oid"] == paths[original]["oid"]
        assert row["source_mode"] == paths[original]["mode"] == "120000"
        assert row["blob_oid"] == paths["tools/scripts/syscall.tbl"]["oid"]
        assert row["resolved_path"] == "tools/scripts/syscall.tbl"
        assert row["resolved_path_b64"] == paths["tools/scripts/syscall.tbl"]["path_b64"]
    assert paths[original]["size"] == 34
    assert all(not any(row["path"] == bad for row in rows) for bad in unreadable)
    regular = next(row for row in rows if row["path"] == "scripts/syscall.tbl")
    assert regular["blob_oid"] == paths["scripts/syscall.tbl"]["oid"]
    assert "source_blob_oid" not in regular and "resolved_path" not in regular
    ledger = (first / "syscall-table-resolutions.jsonl").read_bytes()
    assert hashlib.sha256(ledger).hexdigest() == report["syscall_table_resolutions_sha256"]
    assert inventory.verify_emitted_tree(repo, lock, first)["linux_commit"] == commit

    # Corrupt the mutable checkout, including a hostile host symlink. A second
    # complete canonical build must reproduce every byte from the pinned tree.
    target = repo / "tools/scripts/syscall.tbl"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("777 common uncommitted_poison sys_poison\n")
    source = repo / original
    source.parent.mkdir(parents=True, exist_ok=True)
    source.symlink_to("/etc/passwd")
    second = parent / "second"
    inventory.build(repo, lock, second)
    names = {file.name for file in first.iterdir()}
    assert names == {file.name for file in second.iterdir()}
    for name in sorted(names):
        assert (first / name).read_bytes() == (second / name).read_bytes(), name
    return {"selected_table_paths": 9, "resolved_table_paths": 3, "unresolved_table_paths": 6,
            "lexical_rows": 6, "immutable_artifact_comparisons": len(names)}


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="heptakernel-inventory-symlinks-") as temp:
        parent = Path(temp)
        repo = parent / "repo"
        commit, lock, contents = fixture(repo)
        cases = check_resolution(repo, commit, contents)
        integrated = check_canonical(repo, commit, lock, parent)
    print(json.dumps({"status": "PASS", "resolver_cases": cases, **integrated,
                      "syscall_implementation_claim": False,
                      "guest_executions": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
