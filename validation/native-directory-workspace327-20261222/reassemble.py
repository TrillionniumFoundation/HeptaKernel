#!/usr/bin/env python3
"""Reassemble the two byte-exact evidence archive parts without extracting them."""
import argparse
import hashlib
import json
from pathlib import Path
import stat

EXPECTED_BYTES = 20890508
EXPECTED_SHA256 = "f3b8d68bb4d81531355dd26f9d64c72f4562ec441d4d5548e320dceb9b49a4cf"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / "archive-parts.json").read_text())
    if manifest.get("schema") != "heptakernel.directory-workspace327-archive-parts.v1":
        raise ValueError("archive parts schema")
    archive = manifest["archive"]
    if archive["bytes"] != EXPECTED_BYTES or archive["sha256"] != EXPECTED_SHA256:
        raise ValueError("full archive identity")
    rows = manifest["parts"]
    if len(rows) != 2:
        raise ValueError("exactly two parts are required")
    buffers = []
    offset = 0
    for ordinal, row in enumerate(rows):
        name = "raw-evidence.tar.xz." + str(ordinal).zfill(3)
        if row["name"] != name or row["offset"] != offset:
            raise ValueError("part order or path")
        path = root / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or not 0 < row["bytes"] <= 11 * 1024 * 1024:
            raise ValueError("part type or size")
        data = path.read_bytes()
        if len(data) != row["bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError("part identity: " + name)
        buffers.append(data)
        offset += len(data)
    raw = b"".join(buffers)
    if len(raw) != EXPECTED_BYTES or hashlib.sha256(raw).hexdigest() != EXPECTED_SHA256:
        raise ValueError("complete reassembly identity")
    output = args.output or root / "raw-evidence.tar.xz"
    if output.exists() or output.is_symlink():
        info = output.lstat()
        if not stat.S_ISREG(info.st_mode) or output.read_bytes() != raw:
            raise ValueError("existing output differs or is not an ordinary file")
    else:
        with output.open("xb") as stream:
            stream.write(raw)
    if output.read_bytes() != raw:
        raise ValueError("complete output readback")
    print(json.dumps({"status": "PASS", "path": str(output), "bytes": len(raw),
                      "sha256": EXPECTED_SHA256, "archive_extracted": False,
                      "new_native_calls": 0, "new_guest_executions": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
