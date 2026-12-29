#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every archived member without extracting or executing it."""
import hashlib,json,tarfile
from pathlib import Path
root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_bytes());a=m['archive']
if m['schema']!='heptakernel.linux-memset-words-v1-evidence.v1' or Path(a['name']).name!=a['name']:raise ValueError('Schema/name')
raw=(root/a['name']).read_bytes()
if len(raw)!=a['bytes'] or hashlib.sha256(raw).hexdigest()!=a['sha256']:raise ValueError('Archive identity')
seen=set();total=0
with tarfile.open(root/a['name'],'r:xz') as t:
    for p in t:
        if not p.isfile() or p.issparse() or p.name in seen or p.name not in m['files']:raise ValueError('Unexpected member')
        row=m['files'][p.name];data=t.extractfile(p).read()
        if len(data)!=row['bytes'] or p.size!=row['bytes'] or p.mode!=row['mode'] or hashlib.sha256(data).hexdigest()!=row['sha256']:raise ValueError(p.name)
        seen.add(p.name);total+=len(data)
if seen!=set(m['files']):raise ValueError('Incomplete inventory')
print(json.dumps(dict(status='PASS',members=len(seen),payload_bytes=total,subject_executions=0)))
