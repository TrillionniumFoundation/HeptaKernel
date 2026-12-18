#!/usr/bin/env python3
"""Join the two unchanged sequential pieces of the original artifact archive."""
import argparse,hashlib,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('index',type=Path);p.add_argument('output',type=Path)
a=p.parse_args();index=json.loads(a.index.read_bytes())
assert index['schema']=='heptakernel.split-original-artifact-archive.v1'
parts=[];offset=0
for row in index['parts']:
    path=a.index.resolve().parent/row['name'];raw=path.read_bytes()
    assert row['offset']==offset and len(raw)==row['bytes']
    assert hashlib.sha256(raw).hexdigest()==row['sha256']
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_sha1']
    offset+=len(raw);parts.append(raw)
raw=b''.join(parts);expected=index['original_archive']
assert len(raw)==expected['bytes'] and hashlib.sha256(raw).hexdigest()==expected['sha256']
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==expected['computed_git_blob_sha1']
with a.output.open('xb') as f:f.write(raw)
print(json.dumps(dict(status='RECONSTRUCTED',bytes=len(raw),sha256=expected['sha256'],
    kernel_executions=0,guest_executions=0)))
