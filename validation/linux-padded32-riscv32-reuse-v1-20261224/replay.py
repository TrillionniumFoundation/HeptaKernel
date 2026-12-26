#!/usr/bin/env python3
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
for label,record in r['actual_riscv32_originals'].items():
 src='negative.c' if label.endswith('_negative') else 'original.c'
 assert h(rows[src])==record['source']['sha256'] and h(rows[label])==record['elf']['sha256']
 raw=rows[label];assert raw[:7]==b'\x7fELF\x01\x01\x01' and struct.unpack_from('<H',raw,18)[0]==243 and not(struct.unpack_from('<I',raw,36)[0]&6)
assert h((root/'receipt.json').read_bytes())==m['first_actual_receipt_sha256']==m['second_actual_receipt_sha256']
assert r['new_hia_exports']==0 and r['reused_existing_padded32_exports']==8
print('PASS',len(rows),'original RV32 target archive members, exact two receipts, zero new HIA exports')
