#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read and hash retained callback artifacts without extracting or executing them."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile


if sys.flags.optimize or not __debug__:
    raise SystemExit('Archive verification requires assertions')


HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    report = json.loads((HERE / "report.json").read_bytes())
    assert report["schema"] == "heptakernel.callback-dispatch-merge-evidence.v1"
    assert report["status"] == "PASS"
    for key in ("archive", "artifact_manifest", "source_equivalence"):
        row = report[key]
        raw = (HERE / Path(row["path"]).name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], key
    manifest = json.loads((HERE / "artifact-manifest.json").read_bytes())
    expected = manifest["files"]
    assert len(expected) == manifest["file_count"] == report["archive_readback_verified_files"] == 840
    raw_files = {}
    with tarfile.open(HERE / "artifacts.tar.gz", "r:gz") as archive:
        members = archive.getmembers()
        assert len(members) == len(expected)
        assert {member.name for member in members} == set(expected)
        for member in members:
            assert member.isfile() and not member.name.startswith("/")
            assert ".." not in Path(member.name).parts
            raw = archive.extractfile(member).read()
            row = expected[member.name]
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], member.name
            raw_files[member.name] = raw
    equivalence = json.loads((HERE / "source-equivalence.json").read_bytes())
    assert equivalence["status"] == "PASS" and equivalence["all_bound_sources_equal"] is True
    assert equivalence["union_source_count"] == len(equivalence["sources"]) == 550
    source_counts = {}
    for label in ("native", "host", "bridge-words"):
        prefix = "build/a94-callback-merge-" + label + "-r1/"
        campaign = json.loads(raw_files[prefix + "report.json"])
        source_counts[label] = len(campaign["source_inputs"])
        for name, row in campaign["source_inputs"].items():
            raw = raw_files[prefix + "inputs/" + name]
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], (label, name)
            assert equivalence["sources"][name]["sha256"] == row["sha256"]
    assert source_counts == report["source_counts"] == {"native": 170, "host": 172, "bridge-words": 176}
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    print(json.dumps(dict(status="PASS", verified_archive_files=len(expected),
                         source_counts=source_counts, artifact_execution_count=0), sort_keys=True))


if __name__ == "__main__":
    main()
