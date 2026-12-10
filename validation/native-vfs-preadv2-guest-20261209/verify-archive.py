#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reopen every retained guest artifact and verify bytes, size and permissions."""
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent
sha = lambda value: hashlib.sha256(value).hexdigest()
summary = json.loads((ROOT / "summary.json").read_bytes())
index = json.loads((ROOT / "artifact-index.json").read_bytes())
checked = 0
for archive in summary["archives"]:
    path = ROOT / archive["name"]
    payload = path.read_bytes()
    assert len(payload) == archive["bytes"] <= 5 * 1024 * 1024
    assert sha(payload) == archive["sha256"]
    expected = [entry for entry in index if entry["archive"] == archive["name"]]
    assert len(expected) == archive["members"]
    with tarfile.open(path, "r:xz") as stream:
        members = stream.getmembers()
        assert len(members) == len(expected)
        for member, entry in zip(members, expected):
            assert member.isfile(), member.name
            data = stream.extractfile(member).read()
            assert (member.name, member.size, member.mode, sha(data)) == (
                entry["path"], entry["bytes"], entry["mode"], entry["sha256"]), member.name
            checked += 1
assert checked == summary["total_members"] == len(index)
print(json.dumps({"status": "PASS", "archives": len(summary["archives"]),
                  "original_files_readback": checked,
                  "all_bytes_sizes_and_permission_modes_match": True}, sort_keys=True))
