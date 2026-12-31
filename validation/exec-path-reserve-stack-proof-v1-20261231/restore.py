#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the complete 21-object static stack evidence as inert files."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import os
import tarfile

BASE = Path(__file__).resolve().parent
SUMMARY_SHA256 = "ce345683bca514d7b1053865945a868ab87766639f05ab415618a84b230a5f5b"
INDEX_SHA256 = "fd4d2ff2367a103c2f064944a4be4dca4c92edcc2c9e6b586590d145210bb170"
ARCHIVE_SHA256 = "a3b48bd3b68291e893a80c42b9bff88432f072bc1ad1c3d1aebdfc0eec8f959b"

def require(value, message):
    if not value:
        raise ValueError(message)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(BASE),
            "Fresh canonical output outside the capsule required")
    summary_raw = (BASE / "archive-summary.json").read_bytes()
    require(hashlib.sha256(summary_raw).hexdigest() == SUMMARY_SHA256, "Complete summary differs")
    summary = json.loads(summary_raw)
    packed = (BASE / "archive-index.json.xz").read_bytes()
    require(len(packed) == summary["index"]["bytes"] and
            hashlib.sha256(packed).hexdigest() == summary["index"]["sha256"], "Compressed index differs")
    raw = lzma.decompress(packed)
    require(len(raw) == summary["index"]["decompressed_bytes"] and
            hashlib.sha256(raw).hexdigest() == summary["index"]["decompressed_sha256"] == INDEX_SHA256,
            "Complete member index differs")
    index = json.loads(raw)
    require(index["archive"] == summary["archive"], "Archive inventories differ")
    blocks = []
    for row in index["archive"]["parts"]:
        data = (BASE / row["path"]).read_bytes()
        require(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"],
                "Complete archive part differs")
        blocks.append(data)
    archive = b"".join(blocks)
    require(len(archive) == index["archive"]["bytes"] and
            hashlib.sha256(archive).hexdigest() == index["archive"]["sha256"] == ARCHIVE_SHA256,
            "Complete archive differs")
    rows = index["members"]
    require(len(rows) == summary["member_count"] and sum(row["bytes"] for row in rows) == summary["total_member_bytes"],
            "Complete member inventory differs")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as source:
        members = source.getmembers()
        require(len(members) == len(rows), "Member count differs")
        names = set()
        for member, row in zip(members, rows):
            name = PurePosixPath(row["path"])
            require(str(name) == row["path"] and not name.is_absolute() and
                    not any(part in (".", "..") for part in name.parts) and
                    row["path"] not in names, "Invalid or repeated member path")
            names.add(row["path"])
            require(member.isreg() and member.name == row["path"] and
                    member.size == row["bytes"] and member.mode == row["mode"] and
                    not row["mode"] & ~0o777, "Member type, size or mode differs")
        output.mkdir(parents=True)
        for member, row in zip(members, rows):
            data = source.extractfile(member).read()
            require(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"],
                    "Complete member bytes differ")
            path = output.joinpath(*PurePosixPath(row["path"]).parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as sink:
                sink.write(data)
            path.chmod(row["mode"])
        for row in rows:
            path = output / row["path"]
            data = path.read_bytes()
            require(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"] and
                    path.stat().st_mode & 0o777 == row["mode"], "Restored complete member differs")
    print(json.dumps(dict(status="PASS", members=len(rows), bytes=summary["total_member_bytes"],
        whole_member_byte_and_mode_readback=True, subject_executions=0,
        original_static_build_status="STATIC_LINKED", archived_controls=17,
        archived_maximum_invocation_bytes=34384, archived_required_stack_bytes=107248,
        restored_subject_executions=0, runtime_qualified=False, default_runtime_adopted=False,
        numerical_analysis_repeated=False, output=str(output)), sort_keys=True))

if __name__ == "__main__":
    main()
