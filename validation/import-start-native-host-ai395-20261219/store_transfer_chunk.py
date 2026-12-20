#!/usr/bin/env python3
"""Persist one authenticated tool-returned file chunk with contiguous offsets."""
from pathlib import Path
import base64
import hashlib
import json
import sys

assert __debug__
request=json.loads(sys.argv[1])
directory=Path(__file__).resolve().parent
name=request['name']
assert Path(name).name==name and name not in ('','.','..')
row=request['chunk']; expected=request['expected']
raw=base64.b64decode(row['data_base64'],validate=True)
assert hashlib.sha256(raw).hexdigest()==row['chunk_sha256']
assert row['next_offset']==row['offset']+len(raw)
assert row['size']==expected['bytes'] and row['path']==expected['path']
receipt_path=directory/'binary-downloads.json'
all_receipts=json.loads(receipt_path.read_bytes()) if receipt_path.exists() else {}
receipt=all_receipts.setdefault(name,dict(source=expected,version=row['version'],chunks={},complete=False))
assert receipt['source']==expected and receipt['version']==row['version']
destination=directory/name
partial=directory/(name+'.partial')
path=destination if destination.exists() else partial
if not path.exists():
    assert row['offset']==0
    path.open('xb').close()
size=path.stat().st_size
if size==row['offset']:
    with path.open('ab') as stream:
        stream.write(raw)
elif size>=row['next_offset']:
    with path.open('rb') as stream:
        stream.seek(row['offset']);assert stream.read(len(raw))==raw
else:
    raise AssertionError(('noncontiguous-or-partial-write',size,row['offset']))
saved=dict(offset=row['offset'],bytes=len(raw),sha256=row['chunk_sha256'])
old=receipt['chunks'].setdefault(str(row['offset']),saved)
assert old==saved
if row['eof']:
    assert row['next_offset']==row['size']==path.stat().st_size
    assert hashlib.sha256(path.read_bytes()).hexdigest()==expected['sha256']
    if path==partial:
        assert not destination.exists()
        path.rename(destination)
    receipt['complete']=True
all_receipts[name]=receipt
receipt_path.write_text(json.dumps(all_receipts,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(name=name,offset=row['offset'],next_offset=row['next_offset'],chunk_sha256=row['chunk_sha256'],complete=receipt['complete']),sort_keys=True))
