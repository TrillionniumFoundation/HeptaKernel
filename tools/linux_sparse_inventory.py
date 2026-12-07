#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Export pinned Linux tree identities without hydrating unrelated blobs.

The complete tracked-path ledger is distinct from the bounded lexical
Kconfig and path-candidate ledgers. No configuration, ABI or driver-ID
completeness is inferred. Git never requests blob sizes for the full tree.
Only regular Kconfig/Kconfig.* blobs are read, with lazy fetching disabled.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("tree_inventory", HERE / "linux_inventory.py")
TREE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TREE)

SCHEMA = "heptakernel.sparse-linux-source-inventory.v1"
REGULAR = {"100644", "100755"}
MODES = {"040000": "tree", "100644": "blob", "100755": "blob",
         "120000": "blob", "160000": "commit"}
DECLARATION_LINE = re.compile(rb"^[ \t]*(config|menuconfig)(?:[ \t]+(.*))?$")
# Kconfig identifiers can begin with a digit, e.g. the actual 64BIT symbol.
SYMBOL = re.compile(rb"([A-Za-z0-9_]+)[ \t]*(?:#.*)?$")


def git(repo: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    env = os.environ.copy()
    env["GIT_NO_LAZY_FETCH"] = "1"
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, check=False,
    )
    if result.returncode:
        raise RuntimeError("Git source read failed: " +
                           result.stderr.decode("utf-8", "replace"))
    return result.stdout


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii") + b"\n"


def jsonl(rows: list[dict]) -> bytes:
    return b"".join(canonical_json(row) for row in rows)


def pinned(repo: Path, lock: Path) -> tuple[str, str, bytes]:
    commit = json.loads(lock.read_bytes())["linux"]["commit"]
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("lock must contain a full lowercase SHA-1 commit")
    actual = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    if actual != commit:
        raise ValueError(f"HEAD mismatch: pinned={commit} actual={actual}")
    if git(repo, "cat-file", "-t", commit) != b"commit\n":
        raise ValueError("pinned object is not a commit")
    raw = git(repo, "cat-file", "commit", commit)
    if TREE.git_object_oid(b"commit", raw) != commit:
        raise ValueError("raw commit does not match pinned object ID")
    match = re.fullmatch(rb"tree ([0-9a-f]{40})", raw.partition(b"\n")[0])
    if match is None:
        raise ValueError("pinned commit lacks a canonical root tree")
    root = match.group(1).decode("ascii")
    if git(repo, "rev-parse", commit + "^{tree}").strip() != root.encode("ascii"):
        raise ValueError("revision root disagrees with raw commit")
    return commit, root, raw


def parse_listing(raw: bytes) -> tuple[list[tuple[bytes, dict]], list[tuple[bytes, dict]]]:
    """Consume the NUL-delimited, size-free recursive Git tree format."""
    leaves, directories, seen = [], [], set()
    for line in TREE.tree_listing_rows(raw):
        metadata, separator, path = line.partition(b"\t")
        parts = metadata.split(b" ")
        if separator != b"\t" or len(parts) != 3 or not path:
            raise ValueError("malformed size-free Git listing")
        if path in seen:
            raise ValueError("duplicate Git tree path")
        seen.add(path)
        mode, kind, oid = (item.decode("ascii") for item in parts)
        if MODES.get(mode) != kind or not re.fullmatch(r"[0-9a-f]{40}", oid):
            raise ValueError("invalid Git mode/type/OID")
        if b"\0" in path or any(p in (b"", b".", b"..") for p in path.split(b"/")):
            raise ValueError("invalid Git path component")
        record = {**TREE.encode_path(path), "mode": mode, "type": kind, "oid": oid}
        (directories if kind == "tree" else leaves).append((path, record))
    leaves.sort(key=lambda item: item[0])
    directories.sort(key=lambda item: item[0])
    if not leaves:
        raise ValueError("empty tracked tree")
    return leaves, directories


def read_kconfig_blobs(repo: Path, entries: list[tuple[bytes, dict]]) -> dict[str, bytes]:
    """Batch-read only this explicit regular-file candidate set by OID."""
    if any(not TREE.is_kconfig(path) or record["mode"] not in REGULAR
           for path, record in entries):
        raise ValueError("blob reader accepts regular Kconfig candidates only")
    oids = sorted({record["oid"] for _, record in entries})
    if not oids:
        return {}
    raw = git(repo, "cat-file", "--batch",
              input_bytes=b"".join(oid.encode("ascii") + b"\n" for oid in oids))
    cursor, blobs = 0, {}
    for expected in oids:
        end = raw.find(b"\n", cursor)
        if end < 0:
            raise ValueError("truncated Git batch header")
        header = raw[cursor:end].split(b" ")
        if header == [expected.encode("ascii"), b"missing"]:
            raise ValueError("missing Kconfig blob (lazy fetching disabled): " + expected)
        if (len(header) != 3 or header[0] != expected.encode("ascii")
                or header[1] != b"blob" or not header[2].isdigit()):
            raise ValueError("unexpected Git batch object header")
        size = int(header[2])
        start, stop = end + 1, end + 1 + size
        if stop >= len(raw) or raw[stop:stop + 1] != b"\n":
            raise ValueError("truncated Git batch blob")
        blob = raw[start:stop]
        if TREE.git_object_oid(b"blob", blob) != expected:
            raise ValueError("Kconfig blob content hash mismatch")
        blobs[expected] = blob
        cursor = stop + 1
    if cursor != len(raw):
        raise ValueError("unexpected trailing Git batch bytes")
    return blobs


def declarations(path: bytes, record: dict, blob: bytes) -> list[dict]:
    """Retain every physical config/menuconfig-looking line, including help.

    Only LF terminates physical lines. CRLF is accepted without treating
    formfeeds, vertical tabs or embedded CR as extra source lines.
    Unsupported operands remain explicit unparsed candidates.
    """
    result, offset = [], 0
    for number, raw in enumerate(blob.split(b"\n"), 1):
        physical = raw[:-1] if raw.endswith(b"\r") else raw
        match = DECLARATION_LINE.fullmatch(physical)
        if match:
            token = SYMBOL.fullmatch(match.group(2) or b"")
            result.append({
                **TREE.encode_path(path), "blob_oid": record["oid"],
                "line": number, "start_byte": offset, "end_byte": offset + len(raw),
                "raw_b64": base64.b64encode(raw).decode("ascii"),
                "kind": match.group(1).decode("ascii"),
                "symbol": token.group(1).decode("ascii") if token else None,
                "status": ("DECLARATION_TOKEN_CANDIDATE" if token
                           else "UNPARSED_DECLARATION_CANDIDATE"),
            })
        offset += len(raw) + 1
    return result


def path_candidates(leaves: list[tuple[bytes, dict]]) -> dict[str, list[dict]]:
    return {
        "arch-syscall-table-paths.jsonl.xz": [record for path, record in leaves
            if path.startswith(b"arch/") and b"/syscalls/" in path
            and path.endswith(b".tbl")],
        "generic-syscall-table-paths.jsonl.xz": [record for path, record in leaves
            if path == b"scripts/syscall.tbl"],
        "uapi-header-paths.jsonl.xz": [record for path, record in leaves
            if TREE.is_uapi(path) and path.endswith(b".h")],
    }


def kconfig_candidates(repo: Path, leaves: list[tuple[bytes, dict]]) -> tuple[list[dict], list[dict]]:
    selected = [(p, r) for p, r in leaves if TREE.is_kconfig(p)]
    regular = [(p, r) for p, r in selected if r["mode"] in REGULAR]
    blobs = read_kconfig_blobs(repo, regular)
    files, rows = [], []
    for path, record in selected:
        if record["mode"] in REGULAR:
            blob = blobs[record["oid"]]
            candidates = declarations(path, record, blob)
            files.append({**record, "status": "IMMUTABLE_BLOB_REHASHED",
                          "size": len(blob), "sha256": digest(blob),
                          "declaration_candidates": len(candidates)})
            rows.extend(candidates)
        else:
            files.append({**record, "status": "NONREGULAR_NOT_FOLLOWED",
                          "size": None, "sha256": None,
                          "declaration_candidates": 0})
    return files, rows


def counts(leaves: list[tuple[bytes, dict]], directories: list[tuple[bytes, dict]],
           files: list[dict], decls: list[dict], candidates: dict[str, list[dict]]) -> dict:
    return {
        "tracked_leaves": len(leaves), "directory_positions": len(directories),
        "tree_objects_including_root": len(directories) + 1,
        "leaf_modes": dict(sorted(Counter(r["mode"] for _, r in leaves).items())),
        "kconfig_paths": len(files),
        "kconfig_regular_paths_read": sum(r["mode"] in REGULAR for r in files),
        "kconfig_distinct_regular_blobs_read": len({r["oid"] for r in files
                                                    if r["mode"] in REGULAR}),
        "kconfig_nonregular_not_followed": sum(r["mode"] not in REGULAR for r in files),
        "kconfig_declaration_candidates": len(decls),
        "kconfig_unparsed_declaration_candidates": sum(r["symbol"] is None for r in decls),
        "kconfig_distinct_literal_symbol_tokens": len({r["symbol"] for r in decls
                                                        if r["symbol"] is not None}),
        "arch_syscall_table_path_candidates": len(candidates["arch-syscall-table-paths.jsonl.xz"]),
        "generic_syscall_table_path_candidates": len(candidates["generic-syscall-table-paths.jsonl.xz"]),
        "uapi_header_path_candidates": len(candidates["uapi-header-paths.jsonl.xz"]),
    }


def build(repo: Path, lock: Path, out: Path) -> dict:
    commit, root, raw_commit = pinned(repo, lock)
    # Omitting -l is essential: sizes require every blob in a partial clone.
    raw = git(repo, "ls-tree", "--full-tree", "-r", "-t", "-z", commit)
    leaves, directories = parse_listing(raw)
    verified = TREE.verify_tree_rows(leaves, directories, root)
    files, decls = kconfig_candidates(repo, leaves)
    candidates = path_candidates(leaves)
    payloads = {"tracked-tree.ls-tree.z.xz": raw,
                "kconfig-files.jsonl.xz": jsonl(files),
                "kconfig-declarations.jsonl.xz": jsonl(decls),
                **{name: jsonl(rows) for name, rows in candidates.items()},
                "pinned-commit.raw": raw_commit}
    out.mkdir(parents=True, exist_ok=True)
    artifacts = {}
    for name, payload in payloads.items():
        encoded = lzma.compress(payload, preset=6) if name.endswith(".xz") else payload
        (out / name).write_bytes(encoded)
        artifacts[name] = {"file_bytes": len(encoded), "file_sha256": digest(encoded),
                           "uncompressed_bytes": len(payload),
                           "uncompressed_sha256": digest(payload)}
    report = {
        "schema": SCHEMA,
        "status": "COMPLETE_TRACKED_TREE_WITH_BOUNDED_SOURCE_CANDIDATES",
        "linux_commit": commit, "linux_root_tree": root,
        "source_lock_sha256": digest(lock.read_bytes()),
        "producer_sources_sha256": {p.name: digest(p.read_bytes()) for p in
                                    (Path(__file__), HERE / "linux_inventory.py")},
        "counts": counts(leaves, directories, files, decls, candidates),
        "tree_objects_reconstructed": verified, "artifacts": artifacts,
        "selectors": {
            "tracked_tree": "Every recursive Git leaf and directory; root in raw commit and report.",
            "kconfig": "Every tracked basename equal to Kconfig or beginning Kconfig.; regular blobs only.",
            "arch_syscall_tables": "Tracked arch/ paths containing /syscalls/ and ending .tbl; no file content read.",
            "generic_syscall_table": "Exact tracked path scripts/syscall.tbl; no file content read.",
            "uapi_headers": "Tracked .h paths below include/uapi/ or arch/<name>/include/uapi/; no file content read.",
        },
        "boundaries": {
            "tracked_path_mode_oid_tree_complete": True,
            "all_blob_contents_read_or_rehashed": False,
            "blob_sizes_in_full_tree_ledger": False,
            "kconfig_physical_line_candidates_only": True,
            "kconfig_semantics_or_configuration_resolution": False,
            "all_architecture_abi_completeness": False,
            "exported_uapi_or_generated_headers_complete": False,
            "driver_ids_complete": False,
            "kernel_behavior_qualified": False,
        },
        "limitations": [
            "Kconfig candidates can include help text, inactive branches and test fixtures; literal tokens do not prove active symbols.",
            "Names outside Kconfig/Kconfig.* and generated include files are not scanned. Includes, variables, continuation grammar and dependency satisfiability are not resolved.",
            "Syscall tables and UAPI headers are selected by explicit path rules only; no dispatch, compat layouts, ioctl definitions, C preprocessing, export rules or generated ABI is resolved.",
            "No driver-ID extraction or driver-activation analysis is performed.",
            "Symlinks and gitlinks are preserved as opaque tracked leaves, never traversed. Generated files and external submodule contents are outside the Git tree.",
            "The source-family and x86 syscall obligations, full-acceptance gates, pinned scope and false completion flags are unchanged.",
        ],
        "inventory_complete": False, "full_rewrite_complete": False,
    }
    (out / "inventory-report.json").write_bytes(
        json.dumps(report, sort_keys=True, indent=2).encode("ascii") + b"\n")
    return report


def load_payloads(out: Path, report: dict) -> dict[str, bytes]:
    expected = {"tracked-tree.ls-tree.z.xz", "kconfig-files.jsonl.xz",
                "kconfig-declarations.jsonl.xz", "arch-syscall-table-paths.jsonl.xz",
                "generic-syscall-table-paths.jsonl.xz", "uapi-header-paths.jsonl.xz",
                "pinned-commit.raw"}
    if set(report["artifacts"]) != expected:
        raise ValueError("unexpected inventory artifact set")
    payloads = {}
    for name, identity in report["artifacts"].items():
        encoded = (out / name).read_bytes()
        if len(encoded) != identity["file_bytes"] or digest(encoded) != identity["file_sha256"]:
            raise ValueError("compressed artifact identity mismatch: " + name)
        payload = lzma.decompress(encoded) if name.endswith(".xz") else encoded
        if (len(payload) != identity["uncompressed_bytes"]
                or digest(payload) != identity["uncompressed_sha256"]):
            raise ValueError("uncompressed artifact identity mismatch: " + name)
        payloads[name] = payload
    return payloads


def verify(repo: Path, lock: Path, out: Path) -> dict:
    """Read back compressed originals, rebuild trees, re-enumerate and replay."""
    commit, root, raw_commit = pinned(repo, lock)
    report = json.loads((out / "inventory-report.json").read_bytes())
    if (report["schema"] != SCHEMA or report["linux_commit"] != commit
            or report["linux_root_tree"] != root
            or report["source_lock_sha256"] != digest(lock.read_bytes())
            or report["inventory_complete"] is not False
            or report["full_rewrite_complete"] is not False):
        raise ValueError("report identity or completion boundary mismatch")
    payloads = load_payloads(out, report)
    if payloads["pinned-commit.raw"] != raw_commit:
        raise ValueError("stored pinned commit differs from original")
    leaves, directories = parse_listing(payloads["tracked-tree.ls-tree.z.xz"])
    verified = TREE.verify_tree_rows(leaves, directories, root)
    # Independent Git re-enumeration without the producer's -t directory option.
    raw_again = git(repo, "ls-tree", "--full-tree", "-r", "-z", commit)
    repeated, unexpected_directories = parse_listing(raw_again)
    if repeated != leaves or unexpected_directories:
        raise ValueError("independent tracked-leaf re-enumeration differs")
    files, decls = kconfig_candidates(repo, leaves)
    candidates = path_candidates(leaves)
    expected = {"kconfig-files.jsonl.xz": files,
                "kconfig-declarations.jsonl.xz": decls, **candidates}
    for name, rows in expected.items():
        if payloads[name] != jsonl(rows):
            raise ValueError("immutable source candidate replay differs: " + name)
        keys = [(r["path_b64"], r.get("start_byte")) for r in rows]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate source candidate location: " + name)
    observed_counts = counts(leaves, directories, files, decls, candidates)
    if report["counts"] != observed_counts or report["tree_objects_reconstructed"] != verified:
        raise ValueError("inventory report count mismatch")
    return {
        "schema": "heptakernel.sparse-linux-source-inventory-verification.v1",
        "status": "PASS_TRACKED_TREE_AND_BOUNDED_SOURCE_REPLAY",
        "linux_commit": commit, "linux_root_tree": root,
        "inventory_report_sha256": digest((out / "inventory-report.json").read_bytes()),
        "checks": {
            "compressed_and_uncompressed_sha256": True,
            "pinned_commit_object_rehashed": True,
            "every_tree_position_reconstructed_to_pinned_root": True,
            "independent_size_free_leaf_reenumeration_equal": True,
            "unique_paths_and_source_locations": True,
            "all_selected_regular_kconfig_blob_contents_rehashed": True,
            "bounded_candidate_ledgers_replayed_from_immutable_sources": True,
            "all_report_counts_recomputed": True,
        },
        "counts": observed_counts,
        "inventory_complete": False, "full_rewrite_complete": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock", type=Path, default=Path("compatibility/linux-source-lock.json"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    operation = verify if args.verify else build
    result = operation(args.repo.resolve(), args.lock.resolve(), args.out.resolve())
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
