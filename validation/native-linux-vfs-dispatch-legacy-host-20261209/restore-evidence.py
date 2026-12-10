#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate retained containers and independently restore all original files."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile

HERE = Path(__file__).resolve().parent
BLOCK = 1 << 20


def identity(path):
    digest, size = hashlib.sha256(), 0
    with Path(path).open("rb") as stream:
        while block := stream.read(BLOCK):
            digest.update(block)
            size += len(block)
    return dict(bytes=size, sha256=digest.hexdigest(), mode=oct(stat.S_IMODE(path.stat().st_mode)))


def safe_destination(output, name):
    parts = PurePosixPath(name)
    assert not parts.is_absolute() and parts.parts
    assert all(part not in ("", ".", "..") for part in parts.parts)
    return output.joinpath(*parts.parts)


def container_bytes(info):
    chunks = []
    for part in info["parts"]:
        path = HERE / part["path"]
        assert path.parent == HERE and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == (part["bytes"], part["sha256"])
        chunks.append(raw)
    raw = b"".join(chunks)
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == (info["bytes"], info["sha256"])
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    summary = json.loads((HERE / "summary.json").read_bytes())
    assert identity(HERE / "artifact-index.json")["sha256"] == summary["artifact_index_sha256"]
    manifest = json.loads((HERE / "artifact-index.json").read_bytes())["original_files"]
    seen = set()
    for info in summary["archives"]:
        raw = container_bytes(info)
        expected = {name for name, row in manifest.items() if row["retained_in"] == info["path"]}
        members = set()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
            for item in archive:
                assert item.isfile() and item.name in expected
                assert item.name not in members and item.name not in seen
                row = manifest[item.name]
                assert item.size == row["bytes"] and item.mode == int(row["mode"], 8)
                assert item.mode & ~0o777 == 0
                destination = safe_destination(output, item.name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as source, destination.open("xb") as target:
                    while block := source.read(BLOCK):
                        target.write(block)
                destination.chmod(item.mode)
                assert identity(destination) == {key: row[key] for key in ("bytes", "sha256", "mode")}, item.name
                members.add(item.name)
                seen.add(item.name)
        assert members == expected and len(members) == info["files"]
    assert seen == set(manifest)
    for name, row in manifest.items():
        assert identity(safe_destination(output, name)) == {key: row[key] for key in ("bytes", "sha256", "mode")}
    print(json.dumps(dict(status="PASS", restored_original_files=len(seen),
        restored_original_bytes=sum(row["bytes"] for row in manifest.values()),
        all_file_bytes_and_modes_match=True, every_container_and_member_hash_checked=True), sort_keys=True))


if __name__ == "__main__":
    main()
