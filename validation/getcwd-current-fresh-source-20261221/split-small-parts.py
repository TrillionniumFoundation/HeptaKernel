#!/usr/bin/env python3
"""Make extra one-MiB publication parts from the independently verified XZ."""
import hashlib
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent
NAME = "fresh-current102-source-transport-evidence.tar.xz"
EXPECTED_BYTES = 18590916
EXPECTED_SHA256 = "c3c87afe2dde9638f4d7ed74dcb62c50b314b77934fc4ffd56375c25080ce71a"
PART_BYTES = 1048576


def write_once(path, data):
    if path.exists():
        if path.read_bytes() != data:
            raise RuntimeError(f"refuse different existing output: {path}")
        return
    with path.open("xb") as stream:
        stream.write(data)


raw = (ROOT / NAME).read_bytes()
assert len(raw) == EXPECTED_BYTES
assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA256
parts_dir = ROOT / "parts-1m"
parts_dir.mkdir(exist_ok=True)
rows = []
joined = hashlib.sha256()
for index, offset in enumerate(range(0, len(raw), PART_BYTES)):
    payload = raw[offset:offset + PART_BYTES]
    path = parts_dir / f"{NAME}.part{index:03d}"
    write_once(path, payload)
    readback = path.read_bytes()
    assert readback == payload
    joined.update(readback)
    git_sha = subprocess.check_output(
        ["git", "hash-object", "--", str(path)], text=True
    ).strip()
    expected_git = hashlib.sha1(
        f"blob {len(payload)}\0".encode() + payload
    ).hexdigest()
    assert git_sha == expected_git
    rows.append({
        "index": index,
        "offset": offset,
        "path": str(path),
        "relative_path": path.relative_to(ROOT).as_posix(),
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "git_blob_sha": git_sha,
    })
assert joined.hexdigest() == EXPECTED_SHA256
assert sum(row["bytes"] for row in rows) == EXPECTED_BYTES
assert len(rows) == 18
assert {path.name for path in parts_dir.iterdir()} == {
    pathlib.Path(row["path"]).name for row in rows
}
manifest = {
    "schema": "heptakernel-fresh102-small-publication-parts-v1",
    "status": "LOCAL_IDENTITIES_VERIFIED",
    "archive": {"filename": NAME, "bytes": EXPECTED_BYTES,
                "sha256": EXPECTED_SHA256},
    "part_bytes": PART_BYTES,
    "part_count": len(rows),
    "parts": rows,
    "reconstruction": "Concatenate parts in ascending numeric index, then verify the complete XZ bytes and SHA256 before using the embedded manifest and saved verifier.",
    "scope": "Packaging byte readback only; no compiler, native oracle, or guest execution. Original XZ, three original parts, and all failed attempts remain unchanged. GitHub returns are recorded separately; this manifest does not claim publication.",
}
write_once(ROOT / "archive-small-parts.json",
           (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
print(json.dumps(manifest, sort_keys=True))
