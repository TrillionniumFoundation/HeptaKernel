#!/usr/bin/env python3
"""Read and verify retained evidence without extracting or executing it."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    root = Path(__file__).resolve().parent
    receipt = json.loads((root / "receipt.json").read_bytes())
    manifest_gz = (root / "complete-evidence-manifest.json.gz").read_bytes()
    assert digest(manifest_gz) == receipt["manifest_gzip_sha256"]
    manifest_bytes = gzip.decompress(manifest_gz)
    assert digest(manifest_bytes) == receipt["manifest_json_sha256"]
    rows = json.loads(manifest_bytes)
    wanted = {row["path"]: row for row in rows}
    assert len(wanted) == len(rows) == receipt["archive"]["members"]
    archive = root / receipt["archive"]["path"]
    archive_bytes = archive.read_bytes()
    assert len(archive_bytes) == receipt["archive"]["bytes"]
    assert digest(archive_bytes) == receipt["archive"]["sha256"]
    total = 0
    with tarfile.open(archive, "r:xz") as retained:
        members = retained.getmembers()
        assert len(members) == len(wanted)
        assert {member.name for member in members} == set(wanted)
        for member in members:
            path = Path(member.name)
            assert member.isfile() and not path.is_absolute() and ".." not in path.parts
            expected = wanted[member.name]
            contents = retained.extractfile(member).read()
            assert len(contents) == expected["bytes"]
            assert digest(contents) == expected["sha256"]
            assert stat.S_IMODE(member.mode) == expected["mode"]
            total += len(contents)
    assert total == receipt["archive"]["uncompressed_bytes"]
    report_gz = (root / "report.json.gz").read_bytes()
    assert digest(report_gz) == receipt["report_gzip_sha256"]
    assert digest(gzip.decompress(report_gz)) == wanted["execution/report.json"]["sha256"]
    print(json.dumps({"status": "PASS", "members": len(wanted),
                      "uncompressed_bytes": total,
                      "archive_sha256": digest(archive_bytes),
                      "executed_archived_code": False}, sort_keys=True))


if __name__ == "__main__":
    main()
