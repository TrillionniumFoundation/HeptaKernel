#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the complete retained string-search evidence without executing it."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
ROOT=Path(__file__).resolve().parent
manifest=json.loads((ROOT/'manifest.json').read_bytes())
if 'parts' in manifest:
    data=bytearray()
    for row in manifest['parts']:
        raw=(ROOT/row['name']).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        data.extend(raw)
    raw=bytes(data)
else:
    raw=(ROOT/'evidence.tar.xz').read_bytes()
assert len(raw)==manifest['archive']['bytes'] and hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']
rows={r['member']:r for r in manifest['files']}
assert len(rows)==len(manifest['files'])
count=0;size=0;seen=set()
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
    for member in archive:
        assert member.isfile() and member.name not in seen and member.name in rows
        row=rows[member.name];data=archive.extractfile(member).read()
        assert member.size==row['bytes']==len(data)
        assert member.mode==row['mode']
        assert hashlib.sha256(data).hexdigest()==row['sha256'],member.name
        seen.add(member.name);count+=1;size+=len(data)
assert seen==set(rows)
print(json.dumps(dict(status='PASS',files=count,uncompressed_bytes=size,
    archive_bytes=len(raw),subject_calls=0,subject_compiles=0,guest_executions=0)))
