#!/usr/bin/env python3
"""Independent complete archive/original readback; no native execution."""
from decimal import Decimal
from pathlib import Path
import hashlib
import json
import stat
import tarfile

HERE = Path(__file__).resolve().parent
CAPSULE = HERE.parent
manifest = json.loads((CAPSULE / 'manifest.json').read_bytes())
archive = CAPSULE / 'raw-evidence.tar.xz'
raw = archive.read_bytes()
assert len(raw) == manifest['archive']['bytes']
assert hashlib.sha256(raw).hexdigest() == manifest['archive']['sha256']
rows = {row['member']: row for row in manifest['members']}
assert len(rows) == len(manifest['members'])
files = 0
total = 0
with tarfile.open(archive, 'r:xz') as opened:
    members = opened.getmembers()
    assert len(members) == len(rows)
    assert {item.name for item in members} == set(rows)
    for item in members:
        row = rows[item.name]
        assert item.mode == row['mode'] and item.uid == row['uid'] and item.gid == row['gid']
        stamp = Decimal(item.pax_headers.get('mtime', str(item.mtime)))
        assert int(stamp * 1000000000) == row['mtime_ns']
        if row['type'] == 'directory':
            assert item.isdir() and item.size == 0
            continue
        assert row['type'] == 'file' and item.isfile()
        payload = opened.extractfile(item).read()
        assert len(payload) == item.size == row['bytes']
        assert hashlib.sha256(payload).hexdigest() == row['sha256']
        original = Path(row['original_path'])
        status = original.stat()
        assert original.read_bytes() == payload
        assert (stat.S_IMODE(status.st_mode), status.st_uid, status.st_gid, status.st_mtime_ns) == (
            row['mode'], row['uid'], row['gid'], row['mtime_ns'])
        files += 1
        total += len(payload)
assert (files, total) == (manifest['regular_files'], manifest['regular_bytes'])
originals = {Path(row['original_path']) for row in rows.values()
             if row['type'] == 'file'}
for root in map(Path, manifest['roots']):
    actual = {path for path in root.rglob('*') if path.is_file()}
    wanted = {path for path in originals if path.is_relative_to(root)}
    assert actual == wanted
result = dict(status='PASS', archive=manifest['archive'], files=files,
              original_bytes=total, complete_roots=len(manifest['roots']),
              bytes_modes_ownership_nanosecond_times_verified=True,
              compiler_invocations=0, native_entries=0, guest_executions=0)
(HERE / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
print(json.dumps(result, sort_keys=True))
