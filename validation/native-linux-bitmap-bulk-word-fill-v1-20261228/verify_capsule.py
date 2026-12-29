#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify retained original bytes without extraction, compilation or execution."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
root=Path(__file__).resolve().parent
manifest=json.loads((root/'manifest.json').read_bytes())
assert manifest['schema']=='heptakernel.linux-bitmap-word-fill-evidence.v1'
archive=root/'evidence.tar.xz';raw=archive.read_bytes()
assert len(raw)==manifest['archive']['bytes']
assert hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']
seen=set();total=0
with tarfile.open(archive,'r:xz') as stream:
    for member in stream:
        assert member.type==tarfile.REGTYPE and not member.issparse()
        assert member.name.startswith('fs/') and '..' not in Path(member.name).parts
        assert member.name not in seen and member.name in manifest['files']
        expected=manifest['files'][member.name];payload=stream.extractfile(member).read(member.size+1)
        assert member.size==expected['bytes']==len(payload) and member.mode==expected['mode']
        assert hashlib.sha256(payload).hexdigest()==expected['sha256']
        seen.add(member.name);total+=len(payload)
assert seen==set(manifest['files']) and total==manifest['payload_bytes']
print(json.dumps(dict(status='PASS',members=len(seen),payload_bytes=total,archive_bytes=len(raw),
                     new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)))
