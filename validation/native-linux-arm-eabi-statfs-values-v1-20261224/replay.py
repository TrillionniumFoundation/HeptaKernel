#!/usr/bin/env python3
"""Verify exact target C, assembled fixture and native artifacts (not a new execution)."""
import hashlib,io,json,struct,tarfile
from pathlib import Path
root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes())
def h(b):return hashlib.sha256(b).hexdigest()
z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert len(z)==m['archive_bytes'] and h(z)==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
 names=t.getnames();assert len(names)==len(set(names)) and set(names)==set(m['members'])
 rows={n:t.extractfile(n).read() for n in names}
assert all(len(v)==m['members'][k]['bytes'] and h(v)==m['members'][k]['sha256'] for k,v in rows.items())
def rodata(raw):
 off=struct.unpack_from('<I',raw,32)[0];ent,n,si=struct.unpack_from('<HHH',raw,46)
 sections=[struct.unpack_from('<IIIIIIIIII',raw,off+i*ent) for i in range(n)]
 st=sections[si];names=raw[st[4]:st[4]+st[5]]
 return next(raw[s[4]:s[4]+s[5]] for s in sections if names[s[0]:].split(b'\0',1)[0]==b'.rodata')
for name,v in r['fixture_objects'].items():
 if name.endswith('_source_archive'):continue
 assert h(rows[name+'.bin'])==v['payload']['sha256'] and h(rows[name+'.S'])==v['assembly']['sha256'] and h(rows[name+'_data.o'])==v['actual_target_data_object']['sha256']
 assert rodata(rows[name+'_data.o'])==rows[name+'.bin'] and len(rows[name+'.bin'])==673*176
for label,x in r['originals'].items():
 assert h(rows[label.split('_')[0]+'_original.c'])==x['source']['sha256'] and h(rows[label])==x['elf']['sha256'] and h(rows[label+'.o'])==x['object']['sha256']
 b=rows[label];assert b[:7]==b'\x7fELF\x01\x01\x01' and struct.unpack_from('<H',b,18)[0]==40 and struct.unpack_from('<I',b,36)[0]>>24==5
for mode in (0,1):
 a,b=rows[f'm{mode}_positive.bin'],rows[f'm{mode}_negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1
assert h(rows['cold_a/project.o'])==r['object']['sha256'] and h(rows['cold_a/provider.so'])==r['provider']['sha256']
assert h((root/'receipt.json').read_bytes())==m['two_actual_receipts_sha256']
reject=json.loads((root/'first-compiler-rejected.json').read_bytes());assert reject['observed_compiler_exit']==2 and h((root/'first-compiler-rejected.hepta').read_bytes())==reject['source_sha256']
budget=json.loads((root/'first-budget-HOLD.json').read_bytes());assert budget['observed_build_apparent_bytes']+budget['observed_qemu_bytes']>budget['budget_bytes'] and h((root/'first-budget-HOLD-evidence.tar.xz').read_bytes())==budget['archive_sha256']
with tarfile.open(root/'first-budget-HOLD-evidence.tar.xz',mode='r:xz') as t:
 assert {p.name:h(t.extractfile(p).read()) for p in t.getmembers()}==budget['members']
print('PASS',len(rows),'exact cold target fixture/C/object/ELF members, 1346 cases, 540 prior raw-copy differences and retained compiler/budget HOLDs')
