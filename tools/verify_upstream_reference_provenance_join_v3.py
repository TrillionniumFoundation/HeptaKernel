#!/usr/bin/env python3
"""Fixed seven-draft Git metadata join. No original source reads or runtime acceptance."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

OLD = "0be6bbd374b694e66e7abfe44805d8a18b3fb5a37d436741ce389573c1fc9a23"
TREE_RECEIPT = "f21a331e77a6411fe69ab5cd2bfa72e11951f77fef003d1942bacc92bade3d1f"
LIB_SHA = "8535d0bbb403f70ed4276894107a7e139afbe1dc096962097077a1042237a287"
LIB_BLOB = "7dbb53d4d79485d82914221e83941ae429046008"
LIB_HEAD = "9ab9c35caf0dd07a1ec5a564f544c8af983d4f40"
LIB_PATH = "compatibility/native-linux-reference-provenance-v14.json"
LINUX = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
TREE = "d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, pin):
    data = path.read_bytes()
    require(sha(data) == pin, "fixed evidence hash differs")
    return json.loads(data)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "protocol.allow=never", *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"),
        capture_output=True, check=True,
    ).stdout


def unique(rows, key):
    result = {}
    for row in rows:
        k = key(row)
        require(k not in result, "duplicate row identity")
        result[k] = row
    return result


def audit(a):
    old = checked(a.previous_join, OLD)
    new = checked(a.new_tree, TREE_RECEIPT)
    lib = checked(a.lib_provenance, LIB_SHA)
    require(old["linux_commit"] == new["linux_commit"] == lib["linux_revision"] == LINUX,
            "Linux commit differs")
    require(old["linux_tree"] == new["linux_tree"] == TREE, "Linux tree differs")
    require(git(a.linux_repo, "rev-parse", LINUX+"^{tree}").decode().strip() == TREE,
            "actual Linux tree differs")
    raw = git(a.linux_repo, "ls-tree", "-r", "-z", LINUX)
    upstream = {}
    for entry in raw.split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            p = path.decode("utf8", "surrogateescape")
            require(p not in upstream, "duplicate upstream path")
            upstream[p] = meta.decode().split()[-1]
    require(len(upstream) == lib["upstream_tree_blob_leaves"] == 96081,
            "source roster denominator differs")
    metadata = git(a.candidate_repo, "ls-tree", LIB_HEAD, LIB_PATH)
    require(metadata.decode().strip() == f"100644 blob {LIB_BLOB}\t{LIB_PATH}",
            "fixed remote library receipt blob differs")
    prior = unique(old["rows"], lambda r: (r["pr"], r["path"]))
    latest = unique(new["rows"], lambda r: (r["pr"], r["path"]))
    library = unique(lib["records"], lambda r: r["path"])
    require(len(prior) == 415 and len(latest) == 424 and len(library) == 209,
            "reference denominator differs")
    require(set(prior) <= set(latest), "previous reference missing")
    require(set(library) == {p for pr, p in latest if pr == 438},
            "independent library roster differs from fixed head")
    counts = collections.Counter()
    added = collections.Counter()
    rows = []
    for key, row in sorted(latest.items()):
        pr, path = key
        blob = row["git_blob"]
        require(re.fullmatch("[0-9a-f]{40}", blob), "invalid retained Git blob")
        previous = prior.get(key)
        lab = library.get(path) if pr == 438 else None
        if lab:
            require(lab["retained_git_blob"] == blob, "library retained blob differs")
            if "upstream_path" in lab or "upstream_git_blob" in lab:
                require(upstream.get(lab["upstream_path"]) == lab["upstream_git_blob"],
                        "library independent upstream path/blob differs")
        if row["status"] == "WHOLE_BLOB_IDENTITY":
            matches = row["upstream_whole_paths"]
            require(matches and all(upstream.get(p) == blob for p in matches),
                    "whole original identity differs")
            if lab:
                require(lab["classification"] == "exact_whole_blob"
                        and lab["upstream_git_blob"] == blob, "whole classification differs")
            kind = "whole_blob_identity"
        else:
            require(row["status"] == "NON_WHOLE_BLOB_UNCLASSIFIED"
                    and not row["upstream_whole_paths"], "unknown metadata status")
            if lab:
                require(lab["classification"] != "exact_whole_blob",
                        "nonwhole promoted to whole")
                kind = lab["classification"]
            elif previous:
                kind = previous["classification"]
                require(kind != "whole_blob_identity", "old whole row lost identity")
            else:
                kind = "HOLD_UNCLASSIFIED_NONWHOLE"
        if previous:
            require(previous["retained_git_blob"] == blob
                    and previous["classification"] == kind, "previous frozen evidence differs")
        else:
            added[kind] += 1
        counts[kind] += 1
        rows.append({"pr": pr, "path": path, "retained_git_blob": blob,
                     "classification": kind,
                     "present_in_previous_frozen_census": previous is not None})
    require(sum(added.values()) == 9 and added["whole_blob_identity"] == 8,
            "new reference denominator differs")
    hold = counts["HOLD_UNCLASSIFIED_NONWHOLE"]
    require(counts["whole_blob_identity"] == 195, "whole reference denominator differs")
    return {
        "schema": "hepta-seven-draft-reference-provenance-successor-v3",
        "linux_commit": LINUX, "linux_tree": TREE, "upstream_leaf_count": len(upstream),
        "previous_join_sha256": OLD, "new_tree_receipt_sha256": TREE_RECEIPT,
        "latest_438_provenance_sha256": LIB_SHA, "latest_438_provenance_git_blob": LIB_BLOB,
        "latest_438_provenance_fixed_commit": LIB_HEAD,
        "latest_438_provenance_inner_fixed_commit": lib["fixed_remote_commit"],
        "previous_rows_unchanged": len(prior), "new_reference_rows": sum(added.values()),
        "total_reference_rows": len(rows), "whole_blob_rows": counts["whole_blob_identity"],
        "classified_nonwhole_rows": len(rows)-counts["whole_blob_identity"]-hold,
        "unclassified_rows": hold, "retained_blob_mismatches": 0,
        "classification_counts": dict(sorted((k,v) for k,v in counts.items() if v)),
        "new_classification_counts": dict(sorted((k,v) for k,v in added.items() if v)),
        "rows": rows,
        "scope": "Only Git metadata for tests/linux_reference/ changed against frozen baseline trees, joined to prior v2 and exact remote v14 independent classification receipts. No source reads, source family coverage, execution or kernel acceptance. Nonwhole is not whole-source proof."
    }


def main():
    p = argparse.ArgumentParser()
    for name in ("linux-repo", "candidate-repo", "previous-join", "new-tree", "lib-provenance"):
        p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--expected", type=Path)
    a = p.parse_args()
    try:
        raw = (json.dumps(audit(a), sort_keys=True, ensure_ascii=True, indent=2)+"\n").encode()
        if a.expected:
            require(a.expected.read_bytes() == raw, "exact receipt differs")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        print("provenance join failed: "+str(e), file=sys.stderr)
        return 1
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
