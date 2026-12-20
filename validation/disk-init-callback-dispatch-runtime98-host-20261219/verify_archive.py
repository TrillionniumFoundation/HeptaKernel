#!/usr/bin/env python3
"""Read and authenticate the captured archive without extracting or executing it."""
import hashlib
import io
import json
from pathlib import Path
import tarfile

root=Path(__file__).resolve().parent
manifest=json.loads((root/'archive-manifest.json').read_bytes())
chunks=[];offset=0;names=set()
for index,row in enumerate(manifest['archive_parts'],1):
    name=row['path']
    assert Path(name).name==name and name not in names and row['index']==index and row['offset']==offset
    names.add(name);chunk=(root/name).read_bytes()
    assert len(chunk)==row['bytes']<=manifest['maximum_part_bytes']
    assert hashlib.sha256(chunk).hexdigest()==row['sha256']
    chunks.append(chunk);offset+=len(chunk)
raw=b''.join(chunks)
assert len(raw)==manifest['archive']['bytes']
assert hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']
expected={row['path']:row for row in manifest['members']}
assert len(expected)==manifest['member_count']
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as saved:
    members=saved.getmembers()
    assert len(members)==len(expected) and {row.name for row in members}==set(expected)
    for member in members:
        assert member.isfile()
        raw=saved.extractfile(member).read();row=expected[member.name]
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        assert member.mode==row['mode']
print(json.dumps(dict(status='PASS',members=len(expected),native_executions=0,guest_executions=0),sort_keys=True))
