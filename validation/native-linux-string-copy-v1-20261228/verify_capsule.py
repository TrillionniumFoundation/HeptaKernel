#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every original member without extraction or subject execution."""
import hashlib,json,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
root=Path(__file__).resolve().parent;manifest=json.loads((root/'manifest.json').read_bytes())
assert manifest['schema']=='heptakernel.linux-string-copy-evidence.v1'
archive=root/'evidence.tar.xz';raw=archive.read_bytes()
assert len(raw)==manifest['archive']['bytes'] and hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']
rows=manifest['files'];seen=set();total=0
with tarfile.open(archive,'r:xz') as stream:
 for member in stream:
  assert member.type==tarfile.REGTYPE and not member.issparse() and member.name.startswith('fs/')
  assert '..' not in Path(member.name).parts and member.name in rows and member.name not in seen
  row=rows[member.name];payload=stream.extractfile(member).read(member.size+1)
  assert member.size==row['bytes']==len(payload) and member.mode==row['mode']
  assert hashlib.sha256(payload).hexdigest()==row['sha256'];seen.add(member.name);total+=len(payload)
assert seen==set(rows) and total==manifest['payload_bytes']
print(json.dumps(dict(status='PASS',members=len(seen),bytes=total,archive_bytes=len(raw),new_subject_calls=0,new_subject_compiles=0)))
