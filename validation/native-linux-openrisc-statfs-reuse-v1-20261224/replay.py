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
 off=struct.unpack_from('>I',raw,32)[0];ent,n,si=struct.unpack_from('>HHH',raw,46)
 sections=[struct.unpack_from('>IIIIIIIIII',raw,off+i*ent) for i in range(n)]
 st=sections[si];names=raw[st[4]:st[4]+st[5]]
 return next(raw[s[4]:s[4]+s[5]] for s in sections if names[s[0]:].split(b'\0',1)[0]==b'.rodata')
for name,v in r['fixture_objects'].items():
 if name.endswith('_source_archive'):continue
 assert h(rows[name+'.bin'])==v['payload']['sha256'] and h(rows[name+'.S'])==v['assembly']['sha256'] and h(rows[name+'_data.o'])==v['actual_target_data_object']['sha256']
 assert rodata(rows[name+'_data.o'])==rows[name+'.bin'] and len(rows[name+'.bin'])==673*172
for label,x in r['originals'].items():
 assert h(rows[label.split('_')[0]+'_original.c'])==x['source']['sha256'] and h(rows[label])==x['elf']['sha256'] and h(rows[label+'.o'])==x['object']['sha256']
 b=rows[label];assert b[:7]==b'\x7fELF\x01\x02\x01' and struct.unpack_from('>H',b,18)[0]==92
for mode in (0,1):
 a,b=rows[f'm{mode}_positive.bin'],rows[f'm{mode}_negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1
assert h((root/'receipt.json').read_bytes())==m['two_actual_receipts_sha256'] and r['new_hia_exports']==0 and r['raw_spare_or_padding_nonzero']==540
print('PASS',len(rows),'actual cold target fixture/C/object/ELF and exported headers; 1346 OpenRISC BE32 cases, no new exports')

assert struct.unpack_from('>I',rows['probe/exit-only'],24)[0]==0 and struct.unpack_from('>I',rows['probe/exit-only-user-address'],24)[0]==65536
print('PASS original rejected bare zero and separate ordinary user-address target probe both retained')
