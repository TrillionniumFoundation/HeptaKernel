#!/usr/bin/env python3
"""Reconstruct the exact compact metadata-only receipt from source-controlled shards."""
import pathlib,hashlib,json,sys
root=pathlib.Path(__file__).resolve().parent
idx=json.loads((root/'receipt-index.json').read_bytes())
def read(row):
    b=(root/row['path']).read_bytes()
    assert len(b)==row['bytes'] and hashlib.sha256(b).hexdigest()==row['sha256']
    return json.loads(b)
r=read(idx['header'])
r['observations']=sum((read(x) for x in idx['observations']),[])
assert len(r['observations'])==57
b=(json.dumps(r,indent=2,sort_keys=True)+'\n').encode()
assert len(b)==idx['receipt_bytes'] and hashlib.sha256(b).hexdigest()==idx['receipt_sha256']
sys.stdout.buffer.write(b)
