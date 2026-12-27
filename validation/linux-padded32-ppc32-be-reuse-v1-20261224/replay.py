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
for label,record in r['actual_ppc32_be_originals'].items():
 src='negative.c' if label.endswith('_negative') else 'original.c'
 assert h(rows[src])==record['source']['sha256'] and h(rows[label])==record['elf']['sha256']
 raw=rows[label];assert raw[:7]==b'\x7fELF\x01\x02\x01' and struct.unpack_from('>H',raw,18)[0]==20
assert h((root/'receipt.json').read_bytes())==m['first_actual_receipt_sha256']==m['second_actual_receipt_sha256']
assert r['new_hia_exports']==0 and r['reused_existing_padded32_exports']==8
f=json.loads((root/'default_cpu_failed-manifest.json').read_bytes())
assert h((root/'default_cpu_failed-evidence.tar.xz').read_bytes())==f['archive_sha256']
with tarfile.open(root/'default_cpu_failed-evidence.tar.xz',mode='r:xz') as t:
    failed={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert set(failed)==set(f['members']) and all(h(v)==f['members'][k]['sha256'] for k,v in failed.items())
assert f['first_default_cpu_actual_O2_exit']==-4 and b'lxvw4x' in failed['observed-vsx-disassembly.txt']
print('PASS',len(rows),'original PPC440 target archive members, exact two receipts, zero new HIA exports')
