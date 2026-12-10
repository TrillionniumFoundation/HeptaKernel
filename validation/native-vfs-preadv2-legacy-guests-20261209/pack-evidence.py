#!/usr/bin/env python3
"""Pack exact legacy-vector campaign files and verify every archived member."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", required=True, help="label=directory")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    index, archives = {}, []
    for item in args.source:
        label, source = item.split("=", 1)
        assert label and all(c.isalnum() or c in "-_" for c in label)
        source = Path(source).resolve(strict=True)
        entries = []
        for path in sorted(source.rglob("*")):
            assert not path.is_symlink(), path
            if path.is_file():
                name = label + "/" + str(path.relative_to(source))
                row = dict(bytes=path.stat().st_size, mode=path.stat().st_mode & 0o777,
                           sha256=digest(path))
                assert name not in index
                index[name] = row
                entries.append((name, path))
        assert entries
        with tempfile.TemporaryDirectory(prefix="heptakernel-legacy-pack-") as temp:
            archive = Path(temp) / (label + ".tar.xz")
            with tarfile.open(archive, "w:xz", preset=6) as tar:
                for name, path in entries:
                    info = tar.gettarinfo(str(path), arcname=name)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    with path.open("rb") as stream:
                        tar.addfile(info, stream)
            seen = set()
            with tarfile.open(archive, "r:xz") as tar:
                for member in tar:
                    assert member.isfile() and member.name in index
                    raw = tar.extractfile(member).read()
                    expected = index[member.name]
                    assert len(raw) == expected["bytes"] and member.mode == expected["mode"]
                    assert hashlib.sha256(raw).hexdigest() == expected["sha256"]
                    assert member.name not in seen
                    seen.add(member.name)
            assert seen == {name for name, _ in entries}
            for name, path in entries:
                assert digest(path) == index[name]["sha256"]
            parts = []
            with archive.open("rb") as stream:
                number = 0
                while raw := stream.read(4 * 1024 * 1024):
                    name = archive.name + f".part{number:03d}"
                    target = output / name
                    with target.open("xb") as destination:
                        destination.write(raw)
                    parts.append(dict(path=name, bytes=len(raw), sha256=digest(target)))
                    number += 1
            joined = hashlib.sha256()
            for part in parts:
                joined.update((output / part["path"]).read_bytes())
            assert joined.hexdigest() == digest(archive)
            archives.append(dict(label=label, format="tar.xz", files=len(entries),
                                 bytes=archive.stat().st_size, sha256=digest(archive),
                                 parts=parts, all_members_read_back=True,
                                 all_originals_reread=True))
    (output / "artifact-index.json").write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    (output / "archives.json").write_text(json.dumps(archives, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(files=len(index), archives=archives), sort_keys=True))


if __name__ == "__main__":
    main()
