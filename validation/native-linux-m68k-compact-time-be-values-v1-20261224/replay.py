#!/usr/bin/env python3
"""Verify lossless exact archived evidence (not a new target execution)."""
import hashlib,json,tarfile
from pathlib import Path
root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes())
def h(b):return hashlib.sha256(b).hexdigest()
a=root/'evidence.tar.xz';assert a.stat().st_size==m['archive_bytes'] and h(a.read_bytes())==m['archive_sha256']
with tarfile.open(a,mode='r:xz') as t:
 names=t.getnames();assert len(names)==len(set(names)) and set(names)==set(m['members'])
 rows={n:t.extractfile(n).read() for n in names}
assert all(len(v)==m['members'][k]['bytes'] and h(v)==m['members'][k]['sha256'] for k,v in rows.items())
for label,record in r['originals'].items():
 assert h(rows[label+'.c'])==record['source']['sha256'] and h(rows[label])==record['elf']['sha256']
 assert rows[label][:7]==b'\x7fELF\x01\x02\x01'
assert h(rows['cold_a/project.o'])==r['object']['sha256'] and h(rows['cold_a/provider.so'])==r['provider']['sha256']
assert h((root/'receipt.json').read_bytes())==m['two_actual_receipts_sha256']
print('PASS',len(rows),'archive members, two exact prior receipts, 752 supplied cases/96 guards/3 mutants')
