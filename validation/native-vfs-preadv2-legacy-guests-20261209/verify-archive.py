#!/usr/bin/env python3
"""Independently verify every retained legacy guest archive member."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tarfile
import tempfile


def main():
    root = Path(__file__).resolve().parent
    index = json.loads((root / "artifact-index.json").read_text())
    archives = json.loads((root / "archives.json").read_text())
    seen = set()
    for archive in archives:
        with tempfile.TemporaryFile() as stream:
            digest = hashlib.sha256()
            count = 0
            for part in archive["parts"]:
                raw = (root / part["path"]).read_bytes()
                assert len(raw) == part["bytes"]
                assert hashlib.sha256(raw).hexdigest() == part["sha256"]
                digest.update(raw)
                stream.write(raw)
                count += len(raw)
            assert count == archive["bytes"]
            assert digest.hexdigest() == archive["sha256"]
            stream.seek(0)
            members = 0
            with tarfile.open(fileobj=stream, mode="r:xz") as tar:
                for member in tar:
                    assert member.isfile() and member.name in index
                    assert member.name not in seen
                    expected = index[member.name]
                    assert member.size == expected["bytes"]
                    assert member.mode == expected["mode"]
                    digest = hashlib.sha256()
                    with tar.extractfile(member) as payload:
                        for raw in iter(lambda: payload.read(1024 * 1024), b""):
                            digest.update(raw)
                    assert digest.hexdigest() == expected["sha256"]
                    seen.add(member.name)
                    members += 1
            assert members == archive["files"]
    assert seen == set(index)
    print(json.dumps({"status": "PASS", "archives": len(archives),
                      "files": len(index),
                      "original_bytes": sum(row["bytes"] for row in index.values()),
                      "every_path_size_mode_sha256_verified": True}, sort_keys=True))


if __name__ == "__main__":
    main()
