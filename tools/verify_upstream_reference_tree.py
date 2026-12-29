#!/usr/bin/env python3
"""Read-only Git-tree provenance; exact whole-blob identity, not source parity."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


HEX40 = re.compile(r"[0-9a-f]{40}\Z")
REFERENCE_PREFIX = "tests/linux_reference/"


def stable_json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode()


def sha(value):
    if not isinstance(value, str) or not HEX40.fullmatch(value):
        raise ValueError("expected exact 40-hex Git object ID")
    return value


def git(repo, *args):
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "protocol.allow=never", *args],
        env=env, check=True, capture_output=True,
    ).stdout


def git_tree(repo, revision):
    raw = git(repo, "ls-tree", "-r", "-z", sha(revision))
    rows = {}
    for row in raw.split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        path = path.decode("utf-8", "surrogateescape")
        if path in rows:
            raise ValueError("duplicate Git tree path")
        rows[path] = (mode, kind, sha(oid))
    return rows


def delta(repo, merge_base, head):
    raw = git(repo, "diff-tree", "-r", "--raw", "--no-renames", "--no-commit-id", "-z",
              sha(merge_base), sha(head))
    fields = raw.rstrip(b"\0").split(b"\0") if raw else []
    if len(fields) % 2:
        raise ValueError("malformed Git diff-tree records")
    seen = set()
    for i in range(0, len(fields), 2):
        oldmode, newmode, old, new, status = fields[i].decode("ascii").split()
        path = fields[i + 1].decode("utf-8", "surrogateescape")
        if path in seen:
            raise ValueError("duplicate Git diff-tree path")
        seen.add(path)
        if path.startswith(REFERENCE_PREFIX) and status in ("A", "M"):
            yield path, newmode, sha(new)


def audit(linux, candidate, manifest):
    if manifest.get("schema") != "hepta-reference-tree-provenance-input-v1":
        raise ValueError("unsupported input manifest")
    revision = sha(manifest["linux_commit"])
    tree_id = sha(manifest["linux_tree"])
    actual_tree = git(linux, "rev-parse", revision + "^{tree}").decode("ascii").strip()
    if actual_tree != tree_id:
        raise ValueError("Linux tree identity differs")
    source = git_tree(linux, revision)
    if len(source) != manifest["linux_leaf_count"]:
        raise ValueError("Linux leaf denominator differs")
    upstream = collections.defaultdict(list)
    for name, (mode, kind, blob) in source.items():
        if kind == "blob" and mode.startswith("100"):
            upstream[blob].append(name)
    rows, counts, seen = [], {}, set()
    for ref in manifest["references"]:
        pr = ref["pr"]
        if type(pr) is not int or pr <= 0 or pr in seen:
            raise ValueError("duplicate or invalid PR identity")
        seen.add(pr)
        before, after = sha(ref["merge_base"]), sha(ref["head"])
        # Check both exact commit/tree identities before interpreting changes.
        for commit, expected in ((before, ref["merge_tree"]), (after, ref["head_tree"])):
            actual = git(candidate, "rev-parse", commit + "^{tree}").decode("ascii").strip()
            if actual != sha(expected):
                raise ValueError("candidate tree identity differs")
        n = collections.Counter({"reference_rows": 0, "whole_blob": 0,
                                 "non_whole_blob": 0, "path_suffix_matches": 0})
        for path, mode, blob in delta(candidate, before, after):
            matches = sorted(upstream.get(blob, [])) if mode.startswith("100") else []
            suffix = any(path.endswith("/" + name) for name in matches)
            n["reference_rows"] += 1
            n["whole_blob" if matches else "non_whole_blob"] += 1
            n["path_suffix_matches"] += suffix
            rows.append({"pr": pr, "path": path, "git_blob": blob, "mode": mode,
                         "status": "WHOLE_BLOB_IDENTITY" if matches else "NON_WHOLE_BLOB_UNCLASSIFIED",
                         "upstream_whole_paths": matches, "path_suffix_match": suffix})
        counts[str(pr)] = dict(n)
    rows.sort(key=lambda item: (item["pr"], item["path"]))
    total = sum(x["reference_rows"] for x in counts.values())
    whole = sum(x["whole_blob"] for x in counts.values())
    return {
        "schema": "hepta-reference-tree-provenance-receipt-v1",
        "manifest_sha256": hashlib.sha256(stable_json(manifest)).hexdigest(),
        "linux_commit": revision, "linux_tree": tree_id, "linux_leaf_count": len(source),
        "counts": counts, "total_reference_rows": total, "whole_blob_rows": whole,
        "non_whole_blob_rows": total - whole, "rows": rows,
        "scope": "Git metadata only. Non-whole rows may be extracted, modified, or generated; provenance requires additional evidence. No native, KUnit, workload, or kernel qualification.",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--linux-repo", required=True, type=Path)
    p.add_argument("--candidate-repo", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--expected", type=Path, help="compare canonical receipt byte-for-byte before printing")
    args = p.parse_args()
    try:
        manifest = json.loads(args.manifest.read_bytes())
        receipt = stable_json(audit(args.linux_repo, args.candidate_repo, manifest))
        if args.expected is not None and args.expected.read_bytes() != receipt:
            raise ValueError("exact provenance receipt differs")
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as exc:
        print("provenance check failed: " + str(exc), file=sys.stderr)
        return 1
    sys.stdout.buffer.write(receipt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
