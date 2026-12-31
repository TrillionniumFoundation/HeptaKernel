#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the complete original six-frame compiler refusal as inert files."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import os
import tarfile

BASE = Path(__file__).resolve().parent
INDEX_SHA256 = "5fb920ee2ae7752b32a55db1bd4f8fa4ab894c643d693622994a57fbd8d11a27"
ARCHIVE_SHA256 = "8cd1ea23740efc0ca0ad2858db73aff5dbcf3fd4d018e868cefad48f80789950"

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
    raw = (BASE / "archive-index.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == INDEX_SHA256, "Complete index differs")
    index = json.loads(raw)
    blocks = []
    for row in index["archive"]["parts"]:
        data = (BASE / row["path"]).read_bytes()
        require(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"],
                "Complete archive part differs")
        blocks.append(data)
    archive = b"".join(blocks)
    require(len(archive) == index["archive"]["bytes"] == 639092 and
            hashlib.sha256(archive).hexdigest() == index["archive"]["sha256"] == ARCHIVE_SHA256,
            "Complete archive differs")
    rows = index["members"]
    require(len(rows) == 289 and sum(row["bytes"] for row in rows) == 6061840,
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
    print(json.dumps(dict(status="PASS", members=len(rows), bytes=6061840,
        whole_member_byte_and_mode_readback=True, subject_executions=0,
        original_compile_status="FAIL", stack_analysis_executed=False, output=str(output)), sort_keys=True))

if __name__ == "__main__":
    main()
