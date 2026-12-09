#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check every archived byte, file mode and original-file receipt."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--originals", action="store_true", help="Also reread the recorded original paths.")
    parser.add_argument("--extract", type=Path, help="Extract into a new directory and verify the resulting files.")
    args = parser.parse_args()
    directory = args.directory.resolve()
    manifest = json.loads(gzip.decompress((directory / "complete-evidence-manifest.json.gz").read_bytes()))
    expected = {row["path"]: row for row in manifest["files"]}
    assert len(expected) == len(manifest["files"]) == manifest["archive"]["members"]
    archive = directory / manifest["archive"]["path"]
    archived_bytes = archive.read_bytes()
    assert len(archived_bytes) == manifest["archive"]["bytes"]
    assert digest(archived_bytes) == manifest["archive"]["sha256"]
    if args.extract:
        extraction = args.extract.resolve()
        extraction.mkdir(parents=True, exist_ok=False)
    seen, total = set(), 0
    with tarfile.open(archive, "r:xz") as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            assert member.isfile() and not path.is_absolute() and ".." not in path.parts
            assert member.name in expected and member.name not in seen
            seen.add(member.name)
            row = expected[member.name]
            payload = stream.extractfile(member).read()
            assert member.size == len(payload) == row["bytes"], member.name
            assert member.mode == row["mode"], member.name
            assert digest(payload) == row["sha256"], member.name
            total += len(payload)
            if args.originals:
                original = Path(row["original"])
                info = original.lstat()
                assert stat.S_ISREG(info.st_mode), str(original)
                assert info.st_size == row["bytes"] and stat.S_IMODE(info.st_mode) == row["mode"], str(original)
                assert original.read_bytes() == payload, str(original)
            if args.extract:
                target = extraction.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                target.chmod(row["mode"])
                assert target.read_bytes() == payload and stat.S_IMODE(target.stat().st_mode) == row["mode"]
    assert seen == set(expected) and total == manifest["archive"]["uncompressed_bytes"]
    if args.extract:
        actual = {p.relative_to(extraction).as_posix() for p in extraction.rglob("*") if p.is_file()}
        assert actual == seen
    print(json.dumps(dict(status="PASS", members=len(seen), uncompressed_bytes=total,
                          archive_sha256=manifest["archive"]["sha256"],
                          all_member_bytes_hashes_modes_verified=True,
                          originals_reread=args.originals, extracted_files_verified=bool(args.extract)), sort_keys=True))


if __name__ == "__main__":
    main()
