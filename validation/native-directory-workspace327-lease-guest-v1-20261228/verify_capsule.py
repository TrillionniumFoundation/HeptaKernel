#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every retained evidence member without executing compiler or guest."""
import hashlib,io,json,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parent
manifest=json.loads((ROOT/'manifest.json').read_bytes())
assert manifest['schema']=='heptakernel.directory327-lease-guest-evidence.v1'
data=bytearray()
for row in manifest['parts']:
    assert Path(row['name']).name==row['name']
    raw=(ROOT/row['name']).read_bytes()
    assert type(row['bytes']) is int and len(raw)==row['bytes']
    assert hashlib.sha256(raw).hexdigest()==row['sha256']
    data.extend(raw)
raw=bytes(data)
assert len(raw)==manifest['archive']['bytes'] and hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']
rows={r['member']:r for r in manifest['files']};assert len(rows)==len(manifest['files'])
seen=set();size=0
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
    for member in archive:
        assert member.isfile() and member.name not in seen and member.name in rows
        row=rows[member.name];data=archive.extractfile(member).read()
        assert type(row['bytes']) is int and member.size==row['bytes']==len(data)
        assert member.mode==row['mode'] and hashlib.sha256(data).hexdigest()==row['sha256']
        seen.add(member.name);size+=len(data)
assert seen==set(rows)
print(json.dumps(dict(status='PASS',files=len(seen),uncompressed_bytes=size,
    archive_bytes=len(raw),subject_calls=0,subject_compiles=0,guest_executions=0)))
