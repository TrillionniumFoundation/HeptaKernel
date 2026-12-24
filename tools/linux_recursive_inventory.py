#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inventory the exact Git tree of the repository's pinned Linux source."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


MODES = {
    b"040000": b"tree",
    b"100644": b"blob",
    b"100755": b"blob",
    b"120000": b"blob",
    b"160000": b"commit",
}
OID = re.compile(rb"[0-9a-f]{40}")
DEFAULT_LOCK = Path(__file__).resolve().parents[1] / "compatibility/linux-source-lock.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def oid(value):
    require(isinstance(value, bytes) and OID.fullmatch(value), "invalid SHA-1 object ID")
    return value


def git(repo, *args):
    # Use the named local object database, not ambient Git state or promisor downloads.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    return subprocess.run(["git", "--no-replace-objects", "-C", str(repo), *args],
                          env=env, check=True, capture_output=True).stdout


def identity(kind, payload):
    return hashlib.sha1(kind + b" " + str(len(payload)).encode() + b"\0" + payload).hexdigest().encode()


def read_rows(flat, root):
    require(not flat or flat.endswith(b"\0"), "unterminated ls-tree output")
    rows = {}
    children = defaultdict(list)
    for row in flat.split(b"\0")[:-1]:
        header, sep, path = row.partition(b"\t")
        require(sep and path and b"\x00" not in path, "invalid ls-tree row")
        mode, kind, digest = header.split(b" ")
        oid(digest)
        require(MODES.get(mode) == kind, "unexpected Git mode/type pair")
        require(all(p not in (b"", b".", b"..") for p in path.split(b"/")), "invalid path component")
        require(path not in rows, "duplicate path")
        rows[path] = (mode, kind, digest)
        parent, _, name = path.rpartition(b"/")
        children[parent].append((name, mode, kind, digest))

    # Reconstruct each Git tree object from its immediate children. Git sorts
    # directory names as if suffixed by '/', and non-directory names by NUL.
    for parent, listing in children.items():
        require(not parent or (parent in rows and rows[parent][1] == b"tree"),
           "path is missing its parent tree")
    trees = {p: r[2] for p, r in rows.items() if r[1] == b"tree"}
    trees[b""] = root
    for parent, digest in trees.items():
        entries = sorted(children[parent], key=lambda e: e[0] + (b"/" if e[2] == b"tree" else b"\0"))
        body = b"".join(mode.lstrip(b"0") + b" " + name + b"\0" + bytes.fromhex(child.decode())
                        for name, mode, _, child in entries)
        require(identity(b"tree", body) == digest, "recursive tree hash mismatch: " + parent.hex())
    return rows


def inventory(repo, source_lock):
    require(source_lock["schema"] == 1, "unsupported Linux lock schema")
    linux = source_lock["linux"]
    commit = oid(linux["commit"].encode("ascii"))
    tag_oid = oid(linux["tag_object"].encode("ascii"))
    require(git(repo, "rev-parse", "--show-object-format").strip() == b"sha1", "baseline requires SHA-1 Git storage")
    tagged_commit = git(repo, "cat-file", "tag", tag_oid.decode())
    require(identity(b"tag", tagged_commit) == tag_oid, "tag object hash mismatch")
    tag_header = tagged_commit.split(b"\n\n", 1)[0].splitlines()
    require(tag_header[:3] == [b"object " + commit, b"type commit", b"tag " + linux["tag"].encode("ascii")],
       "annotated tag does not bind the locked commit and tag name")

    body = git(repo, "cat-file", "commit", commit.decode())
    require(identity(b"commit", body) == commit, "commit object hash mismatch")
    first = body.split(b"\n", 1)[0]
    require(first.startswith(b"tree "), "commit has no tree header")
    root = oid(first[5:])
    rows = read_rows(git(repo, "ls-tree", "-r", "-t", "-z", "--full-tree", root.decode()), root)
    require(rows, "empty Linux inventory")
    for item in source_lock["inventories"]["directory_counts"]:
        path = item["path"].encode("ascii")
        require(rows.get(path) == (b"040000", b"tree", oid(item["tree"].encode("ascii"))),
           "locked family tree mismatch: " + item["path"])
        actual = sum(kind == b"tree" and name.rpartition(b"/")[0] == path
                     for name, (_, kind, _) in rows.items())
        require(actual == item["subdirs"], "locked family directory count mismatch: " + item["path"])

    counts = Counter(mode.decode() for mode, _, _ in rows.values())
    summary = {
        "schema": "heptakernel.linux-git-tree.v1",
        "linux_version": linux["version"],
        "tag_object": tag_oid.decode(),
        "commit": commit.decode(),
        "root_tree": root.decode(),
        "entry_count": len(rows),
        "mode_counts": dict(counts),
        "recursive_tree_verified": True,
        "tag_signature_verified": False,
        "blob_contents_verified": False,
        "submodule_tree_contents_verified": False,
        "semantic_inventory_complete": False,
        "rewrite_acceptance": "HOLD",
    }
    # The hex path is lossless even for tabs, newlines and undecodable names.
    manifest = (
        {"path_hex": path.hex(), "mode": mode.decode(), "kind": kind.decode(), "oid": digest.decode()}
        for path, (mode, kind, digest) in sorted(rows.items())
    )
    digest = hashlib.sha256()
    records = []
    for row in manifest:
        line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        records.append(line)
        digest.update(line)
    summary["rows_sha256"] = digest.hexdigest()
    return summary, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="local Git object database or checkout")
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--summary-only", action="store_true")
    args = parser.parse_args()
    try:
        summary, rows = inventory(args.repo, json.loads(args.lock.read_bytes()))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", b"")
        print(f"inventory refused: {exc}", file=sys.stderr)
        if detail:
            print(detail.decode(errors="replace").strip(), file=sys.stderr)
        return 2
    sys.stdout.buffer.write((json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))
    if not args.summary_only:
        sys.stdout.buffer.writelines(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
