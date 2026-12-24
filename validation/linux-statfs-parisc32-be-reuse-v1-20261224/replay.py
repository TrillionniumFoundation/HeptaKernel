#!/usr/bin/env python3
"""Verify exact final and preserved rejected PA-RISC artifact evidence."""
import hashlib,io,json,tarfile,re,struct
from pathlib import Path
root=Path(__file__).resolve().parent
def h(b):return hashlib.sha256(b).hexdigest()
def read(raw):
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:
        names=t.getnames();assert len(names)==len(set(names))
        return {n:t.extractfile(n).read() for n in names}
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes())
raw=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert len(raw)==m['archive_bytes'] and h(raw)==m['archive_sha256'];rows=read(raw)
assert set(rows)==set(m['members']) and all(len(v)==m['members'][n]['bytes'] and h(v)==m['members'][n]['sha256'] for n,v in rows.items())
for label,x in r['originals'].items():
 src='negative.c' if label.endswith('_negative') else 'original.c'
 assert h(rows[src])==x['source']['sha256'] and h(rows[label])==x['elf']['sha256'] and h(rows[label+'.o'])==x['object']['sha256']
 assert rows[label][:7]==b'\x7fELF\x01\x02\x01' and struct.unpack_from('>H',rows[label],18)[0]==15
assert h((root/'receipt.json').read_bytes())==m['two_actual_receipts_sha256']
first=(root/'random-link-r1-evidence.tar.xz').read_bytes();fm=json.loads((root/'random-link-r1-manifest.json').read_bytes());assert h(first)==fm['archive_sha256'];a=read(first)
assert set(a)==set(fm['members']) and all(h(v)==fm['members'][n]['sha256'] for n,v in a.items())
second=(root/'random-link-r2-evidence.tar.xz').read_bytes();diff=json.loads((root/'random-link-difference.json').read_bytes());assert h(second)==diff['second_archive_sha256'];b=read(second)
assert set(b)==set(diff['second_archive_members']) and all(h(v)==diff['second_archive_members'][n] for n,v in b.items())
for n,x in diff['differences'].items():
    offsets=[i for i,(i0,i1) in enumerate(zip(a[n],b[n])) if i0!=i1]
    assert len(a[n])==len(b[n]) and offsets==x['different_offsets'] and max(offsets)-min(offsets)<6
    assert h(a[n])==x['first_sha256'] and h(b[n])==x['second_sha256']
budget=json.loads((root/'stable-first-budget-HOLD.json').read_bytes());z=(root/'stable-first-budget-HOLD-evidence.tar.xz').read_bytes();assert h(z)==budget['archive_sha256']
assert budget['observed_build_apparent_bytes']+budget['observed_qemu_bytes']>budget['budget_bytes']
assert {n:h(v) for n,v in read(z).items()}==budget['members']
print('PASS',len(rows),'final archived members, exact cold receipts, original random-link and artifact-budget HOLD evidence, zero new exports')
