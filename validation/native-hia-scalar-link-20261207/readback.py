#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read every archived payload; execute no compiler, gate, or subject."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import tarfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    directory = args.directory.resolve()
    summary = json.loads((directory / "summary.json").read_bytes())
    manifest = json.loads(gzip.decompress((directory / "manifest.json.gz").read_bytes()))
    archive = directory / "originals.tar.xz"
    assert sha(archive.read_bytes()) == summary["archive_sha256"]
    assert archive.stat().st_size == summary["archive_bytes"]
    assert len(manifest) == summary["archive_files"]
    assert sum(row["bytes"] for row in manifest) == summary["payload_bytes"]
    with tarfile.open(archive, "r:xz") as retained:
        assert retained.getnames() == [row["path"] for row in manifest]
        for row in manifest:
            member = retained.getmember(row["path"])
            assert member.isfile() and member.size == row["bytes"] and member.mode == row["mode"]
            raw = retained.extractfile(member).read()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], row["path"]
            if args.live:
                assert Path(row["origin"]).read_bytes() == raw, row["path"]
        for output, member in (("report.json.gz", "final-qualification/report.json"),
                               ("bootstrap-report.json.gz", "final-bootstrap/report.json"),
                               ("legacy-report.json.gz", "final-qualification/legacy/report.json"),
                               ("make-report.json.gz", "main-make-execution/report.json")):
            assert gzip.decompress((directory / output).read_bytes()) == retained.extractfile(member).read()
    receipt = dict(status="PASS", files=len(manifest), payload_bytes=summary["payload_bytes"],
                   archive_sha256=summary["archive_sha256"], all_payloads_reread=True,
                   compared_with_live_originals=args.live, compiler_or_subject_executions=0)
    (directory / "readback.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()
