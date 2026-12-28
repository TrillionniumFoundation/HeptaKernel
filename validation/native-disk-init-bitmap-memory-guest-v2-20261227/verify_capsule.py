#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the complete evidence capsule without extraction or subject execution."""
import hashlib, json, sys, tarfile
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Capsule verification requires assertions")
root=Path(__file__).resolve().parent
manifest=json.loads((root/"manifest.json").read_text())
assert manifest["schema"]=="heptakernel.disk-init-bitmap-memory-guest.v2-capsule"
assert manifest["scope"]==dict(default_runtime_installed=False,full_linux_acceptance="HOLD")
assert manifest["integrity_only"] is True
archive=manifest["archive"]
assert archive["file"]=="raw-evidence.tar.gz"
path=root/archive["file"]
assert path.is_file() and not path.is_symlink()
assert path.stat().st_size==archive["bytes"]
assert hashlib.sha256(path.read_bytes()).hexdigest()==archive["sha256"]
expected=manifest["files"]
assert manifest["total_files"]==len(expected)==705
assert manifest["uncompressed_bytes"]==sum(row["bytes"] for row in expected.values())
assert {prefix:sum(name.startswith(prefix+"/") for name in expected)
        for prefix in ("build","execution","qualified-tools","replay")}=={
            "build":552,"execution":109,"qualified-tools":43,"replay":1}
seen=set()
with tarfile.open(path,"r:gz") as tar:
    for member in tar:
        name=member.name; relative=PurePosixPath(name)
        assert member.isfile() and not relative.is_absolute() and ".." not in relative.parts
        assert name in expected and name not in seen
        row=expected[name]
        assert member.size==row["bytes"] and member.mode==row["mode"]
        stream=tar.extractfile(member); assert stream is not None
        body=stream.read(); assert len(body)==row["bytes"]
        assert hashlib.sha256(body).hexdigest()==row["sha256"]
        seen.add(name)
assert seen==set(expected)
print(json.dumps(dict(status="INTEGRITY_PASS",files=len(seen),
    uncompressed_bytes=manifest["uncompressed_bytes"],archive_sha256=archive["sha256"],
    semantic_replay_executed=False,new_guest_boots=0,new_subject_compiles=0,new_subject_calls=0)))
