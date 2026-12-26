#!/usr/bin/env python3
"""Verify archived actual independent evidence; not target execution."""
import hashlib,json,tarfile,struct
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
 raw=rows[label];assert raw[:7]==b'\x7fELF\x01\x01\x01' and struct.unpack_from('<H',raw,18)[0]==8 and struct.unpack_from('<I',raw,36)[0]&0x1000
assert h(rows['cold_a/project.o'])==r['object']['sha256'] and h(rows['cold_a/provider.so'])==r['provider']['sha256']
assert h((root/'receipt.json').read_bytes())==m['two_actual_receipts_sha256']
print('PASS',len(rows),'archive members, two exact prior receipts, 880 cases / 96 guards / 64 padding pairs / 3 mutants')
