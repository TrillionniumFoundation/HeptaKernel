#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive source-family leaf accounting from the fixed complete Linux Git tree.

This reads the published immutable sparse inventory, never a live Linux checkout.
Every tracked leaf belongs to one depth-two subtree or one direct-leaf bucket.
It does not resolve Kconfig, generated inputs, ABIs, driver activation or behavior.
The original 347 obligations and every existing status/evidence field are retained.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "heptakernel_family_sparse_inventory", HERE / "linux_sparse_inventory.py")
SPARSE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPARSE)
TREE = SPARSE.TREE

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_ROOT = "d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"
REPORT_SHA256 = "7a756e92e647366823a1c5e6fab1cd712e76cd8d3eac7d273e3a34448a91c015"
RAW_COMMIT_SHA256 = "9ff201c5cf06668c61f1ded9f72fb2f8797978278f2da592404ee4016b1e9864"
COMPRESSED_BYTES = 2746644
COMPRESSED_SHA256 = "0d99506cfe8df0535122e67b61ea0df7f775c2167c01d367e839da189c6b6e2c"
LISTING_BYTES = 9476661
LISTING_SHA256 = "b9671ea2819c78d69937c28e8847cd36a54383bd610dc2a9054148bd3f2ced35"
SELECTION_FIELDS = (
    "selection_kind", "tracked_leaf_count", "tree_position_count",
    "leaf_identity_sha256",
)
LEGACY_FAMILY_IDENTITIES = {
    "arch": (21, "e99dd00d651c8baa6648d1a3fabdeb81b07ce188c11888e8e7d164f0b9019894"),
    "drivers": (144, "ff21a879633cf954def309a9059e90b385e5cf3026568bd5432d60e7dd80ca45"),
    "fs": (76, "f37815fcdaf37f9a7ba0d926b8e123719e6a9129e6e6b5e769067a7cfe1c4547"),
    "net": (66, "ee0c6b644ce38e889565d410f7cb4c36a7021f9d5cfbf47f3a17bc6c3bebad20"),
    "security": (13, "67019070e63506400338339aaaf48e5fd1d1b9f41f9ef4f62a1cc3a25d1babd5"),
    "kernel": (22, "7f539d5d5d2e5ed8b08b25a8c705ad72a178c5674b09baa9edb69271cd36a55d"),
    "mm": (5, "e9a07404f2012dc77b08b1249f4627ff7ceeb60a7c3ead1fbe092d83232405ee"),
}


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_bounded(path: Path, maximum: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("inventory input exceeds its explicit bound: " + str(path))
    return data


def decode_original(report_raw: bytes, raw_commit: bytes,
                    compressed: bytes) -> tuple[list, list]:
    """Check exact archived bytes, then re-establish the original Git root."""
    if digest(report_raw) != REPORT_SHA256:
        raise ValueError("original inventory report identity changed")
    if digest(raw_commit) != RAW_COMMIT_SHA256:
        raise ValueError("original commit bytes changed")
    report = json.loads(report_raw)
    if (report["linux_commit"] != LINUX_COMMIT
            or report["linux_root_tree"] != LINUX_ROOT
            or report["inventory_complete"] is not False
            or report["full_rewrite_complete"] is not False):
        raise ValueError("original inventory scope changed")
    if TREE.git_object_oid(b"commit", raw_commit) != LINUX_COMMIT:
        raise ValueError("pinned commit object identity changed")
    if raw_commit.partition(b"\n")[0] != b"tree " + LINUX_ROOT.encode("ascii"):
        raise ValueError("pinned commit root changed")
    if (len(compressed) != COMPRESSED_BYTES
            or digest(compressed) != COMPRESSED_SHA256):
        raise ValueError("compressed tracked-tree identity changed")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,
                                  memlimit=64 * 1024 * 1024)
    listing = decoder.decompress(compressed, max_length=LISTING_BYTES + 1)
    if (not decoder.eof or decoder.unused_data or len(listing) != LISTING_BYTES
            or digest(listing) != LISTING_SHA256):
        raise ValueError("complete original tracked-tree bytes changed")
    leaves, directories = SPARSE.parse_listing(listing)
    reconstructed = TREE.verify_tree_rows(leaves, directories, LINUX_ROOT)
    if (len(leaves) != 96081 or len(directories) != 6284
            or reconstructed != 6285):
        raise ValueError("complete original tree counts changed")
    return leaves, directories


def load_original(directory: Path) -> tuple[list, list]:
    return decode_original(
        read_bounded(directory / "inventory-report.json", 65536),
        read_bounded(directory / "pinned-commit.raw", 4096),
        read_bounded(directory / "tracked-tree.ls-tree.z.xz", COMPRESSED_BYTES),
    )


def path_text(path: bytes) -> str:
    """Do not silently replace a non-UTF-8 family directory name."""
    return path.decode("utf-8")


def selected_identity(leaves: list[tuple[bytes, dict]]) -> str:
    rows = [[base64.b64encode(path).decode("ascii"), row["mode"],
             row["type"], row["oid"]] for path, row in sorted(leaves)]
    return digest(canonical(rows))


def descriptor(path: bytes, oid: str, kind: str,
               leaves: list[tuple[bytes, dict]], tree_count: int) -> dict:
    return {
        "path": path_text(path) if path else ".",
        "upstream_tree_sha": oid,
        "selection_kind": kind,
        "tracked_leaf_count": len(leaves),
        "tree_position_count": tree_count,
        "leaf_identity_sha256": selected_identity(leaves),
    }


def derive(leaves: list[tuple[bytes, dict]],
           directories: list[tuple[bytes, dict]], root: str) -> dict:
    """Partition leaves, including opaque symlinks/gitlinks, without blob reads."""
    verified = TREE.verify_tree_rows(leaves, directories, root)
    directory_map = dict(directories)
    top = sorted(path for path in directory_map if b"/" not in path)
    selected, subtree_counts = {}, Counter()
    for path, record in leaves:
        parts = path.split(b"/")
        key = b"" if len(parts) == 1 else (
            parts[0] if len(parts) == 2 else b"/".join(parts[:2]))
        selected.setdefault(key, []).append((path, record))
    for path, _ in directories:
        parts = path.split(b"/")
        if len(parts) >= 2:
            subtree_counts[b"/".join(parts[:2])] += 1
    groups, root_rows = {}, []
    if b"" in selected:
        groups["@root"] = [descriptor(b"", root, "DIRECT_CHILD_LEAVES",
                                      selected[b""], 0)]
    for path in top:
        name = path_text(path)
        children = sorted(child for child in directory_map
                          if child.startswith(path + b"/")
                          and b"/" not in child[len(path) + 1:])
        rows = [descriptor(child, directory_map[child]["oid"], "SUBTREE",
                           selected.get(child, []), subtree_counts[child])
                for child in children]
        if path in selected:
            rows.append(descriptor(path, directory_map[path]["oid"],
                                   "DIRECT_CHILD_LEAVES", selected[path], 0))
        groups[name] = rows
        root_rows.append({
            "path": name,
            "upstream_tree_sha": directory_map[path]["oid"],
            "tracked_leaves": sum(row["tracked_leaf_count"] for row in rows),
            "tree_positions": 1 + sum(row["tree_position_count"] for row in rows),
            "direct_leaves": len(selected.get(path, [])),
            "child_trees": len(children),
            "legacy_root": name in LEGACY_FAMILY_IDENTITIES,
        })
    all_rows = [row for rows in groups.values() for row in rows]
    if sum(row["tracked_leaf_count"] for row in all_rows) != len(leaves):
        raise ValueError("leaf partition lost or duplicated a tracked path")
    if sum(row["tree_position_count"] for row in all_rows) + len(top) + 1 != verified:
        raise ValueError("subtree and root-anchor positions do not cover all trees")
    return {
        "schema": "heptakernel.linux-source-family-inventory.v1",
        "linux_commit": LINUX_COMMIT,
        "linux_root_tree": root,
        "partition_rule": (
            "All direct child directories of each top-level directory are "
            "recursive subtree obligations. Direct tracked leaves of each "
            "top-level directory and of the Git root form separate buckets. "
            "The @root group and '.' path denote only root-level tracked leaves."
        ),
        "leaf_identity_rule": (
            "SHA-256 of compact ASCII JSON arrays "
            "[path_b64,mode,type,oid], sorted by complete raw path bytes."
        ),
        "counts": {
            "tracked_leaves": len(leaves),
            "directory_positions": len(directories),
            "tree_positions_including_root": verified,
            "top_level_directories": len(top),
            "root_level_leaves": len(selected.get(b"", [])),
            "subtree_families": sum(row["selection_kind"] == "SUBTREE" for row in all_rows),
            "direct_leaf_buckets": sum(row["selection_kind"] == "DIRECT_CHILD_LEAVES" for row in all_rows),
            "obligations": len(all_rows),
            "legacy_obligations": sum(n for n, _ in LEGACY_FAMILY_IDENTITIES.values()),
            "leaf_modes": dict(sorted(Counter(row["mode"] for _, row in leaves).items())),
        },
        "roots": root_rows,
        "families": groups,
        "semantic_kconfig_closure": False,
        "all_architecture_abi_complete": False,
        "all_blob_contents_read": False,
        "inventory_complete": False,
        "full_rewrite_complete": False,
    }


def additional_rows(coverage: dict, inventory: dict) -> dict[str, list[dict]]:
    """Retain every existing row; new paths receive no implementation credit."""
    if coverage["baseline"]["linux_commit"] != LINUX_COMMIT:
        raise ValueError("coverage Linux baseline changed")
    existing = coverage["source_family_obligations"]
    planned = inventory["families"]
    if not isinstance(existing, dict) or not set(existing) <= set(planned):
        raise ValueError("unknown source-family group")
    additions = {}
    for family, (count, expected) in LEGACY_FAMILY_IDENTITIES.items():
        old = existing.get(family, [])
        retained = [row for row in old if row["path"].startswith(family + "/")]
        if (len(retained) != count or digest(canonical(sorted(
                (row["path"], row["upstream_tree_sha"]) for row in retained))) != expected):
            raise ValueError("original 347 source-family identities changed: " + family)
        if any(any(field in row for field in SELECTION_FIELDS) for row in retained):
            raise ValueError("legacy subtree cannot be re-scoped: " + family)
    for family, descriptors in planned.items():
        known = {}
        for row in existing.get(family, []):
            if row["path"] in known:
                raise ValueError("duplicate existing source-family path")
            known[row["path"]] = row
        additions[family] = []
        for row in descriptors:
            previous = known.pop(row["path"], None)
            if previous is None:
                additions[family].append({
                    **row, "status": "NOT_IMPLEMENTED",
                    "implementation_paths": [], "evidence": [],
                })
                continue
            if previous["upstream_tree_sha"] != row["upstream_tree_sha"]:
                raise ValueError("source-family tree identity changed")
            legacy = family in LEGACY_FAMILY_IDENTITIES and row["path"].startswith(family + "/")
            if not legacy and canonical([previous.get(field) for field in SELECTION_FIELDS]) != canonical([row[field] for field in SELECTION_FIELDS]):
                raise ValueError("existing added selection changed")
        if known:
            raise ValueError("unknown existing source-family path")
    return additions


def skip_space(text: str, position: int) -> int:
    while position < len(text) and text[position] in " \t\r\n":
        position += 1
    return position


def object_spans(text: str, start: int) -> tuple[dict, int]:
    """Locate JSON members without reserializing any existing integer or text."""
    decoder = json.JSONDecoder()
    if text[start] != "{":
        raise ValueError("expected JSON object")
    position, spans = skip_space(text, start + 1), {}
    while text[position] != "}":
        key, position = decoder.raw_decode(text, position)
        if type(key) is not str or key in spans:
            raise ValueError("duplicate or non-string JSON object key")
        position = skip_space(text, position)
        if text[position] != ":":
            raise ValueError("missing JSON member colon")
        begin = skip_space(text, position + 1)
        _, end = decoder.raw_decode(text, begin)
        spans[key] = (begin, end)
        position = skip_space(text, end)
        if text[position] == "}":
            break
        if text[position] != ",":
            raise ValueError("missing JSON member comma")
        position = skip_space(text, position + 1)
    return spans, position + 1


def render_rows(rows: list[dict]) -> str:
    return ",\n".join(
        "\n".join("      " + line for line in json.dumps(
            row, ensure_ascii=True, indent=2).splitlines()) for row in rows)


def extend_coverage(original: bytes, inventory: dict) -> tuple[bytes, list[dict]]:
    """Append only missing rows/groups; every original byte is retained."""
    text = original.decode("utf-8")
    parsed = json.loads(text)
    additions = additional_rows(parsed, inventory)
    top, _ = object_spans(text, skip_space(text, 0))
    family_start, _ = top["source_family_obligations"]
    groups, family_end = object_spans(text, family_start)
    edits, missing = [], []
    for family, rows in additions.items():
        if not rows:
            continue
        if family in groups:
            begin, end = groups[family]
            if text[begin] != "[" or text[end - 1] != "]":
                raise ValueError("source-family group is not an array")
            position = end - 1
            while text[position - 1] in " \t\r\n":
                position -= 1
            prefix = "," if parsed["source_family_obligations"][family] else ""
            edits.append({"position": position, "old": "",
                          "new": prefix + "\n" + render_rows(rows)})
        else:
            missing.append("    " + json.dumps(family, ensure_ascii=True)
                           + ": [\n" + render_rows(rows) + "\n    ]")
    if missing:
        position = family_end - 1
        while text[position - 1] in " \t\r\n":
            position -= 1
        prefix = "," if groups else ""
        edits.append({"position": position, "old": "",
                      "new": prefix + "\n" + ",\n".join(missing)})
    for edit in sorted(edits, key=lambda row: row["position"], reverse=True):
        position = edit["position"]
        text = text[:position] + edit["new"] + text[position:]
    after = json.loads(text)
    for key in parsed:
        if key != "source_family_obligations" and after[key] != parsed[key]:
            raise ValueError("unrelated coverage field changed")
    for family, rows in parsed["source_family_obligations"].items():
        if after["source_family_obligations"][family][:len(rows)] != rows:
            raise ValueError("existing source-family row changed")
    return text.encode("utf-8"), sorted(edits, key=lambda row: row["position"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--coverage", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True,
                        help="fresh output directory; existing coverage is never written")
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("output directory must be fresh")
    leaves, directories = load_original(args.inventory)
    inventory = derive(leaves, directories, LINUX_ROOT)
    original = read_bounded(args.coverage, 8 * 1024 * 1024)
    candidate, edits = extend_coverage(original, inventory)
    args.output.mkdir(parents=True, exist_ok=False)
    files = {
        "linux-source-families.json": json.dumps(inventory, ensure_ascii=True, indent=2).encode("ascii") + b"\n",
        "coverage.json": candidate,
        "coverage-insertions.json": json.dumps(edits, ensure_ascii=True, indent=2).encode("ascii") + b"\n",
    }
    for name, data in files.items():
        (args.output / name).write_bytes(data)
    print(json.dumps({
        "status": "SOURCE_INVENTORY_ACCOUNTING_ONLY",
        "files": {name: {"bytes": len(data), "sha256": digest(data)}
                  for name, data in files.items()},
        "counts": inventory["counts"],
        "new_rows": sum(len(rows) for rows in additional_rows(json.loads(original), inventory).values()),
        "existing_obligations_and_statuses_preserved": True,
        "no_implementation_status_promoted": True,
        "inventory_complete": False,
        "full_rewrite_complete": False,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
