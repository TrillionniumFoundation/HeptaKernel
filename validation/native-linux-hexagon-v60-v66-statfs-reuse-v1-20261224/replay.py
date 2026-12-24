#!/usr/bin/env python3
import hashlib as H,io,json,struct,tarfile
from pathlib import Path as P
root=P(__file__).resolve().parent;h=lambda b:H.sha256(b).hexdigest()
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert len(z)==m['archive_bytes'] and h(z)==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
 n=t.getmembers();assert all(x.isfile() for x in n) and len({x.name for x in n})==len(n);rows={x.name:t.extractfile(x).read() for x in n}
assert {n:{'bytes':len(b),'sha256':h(b)} for n,b in rows.items()}==m['members']
def rodata(b):
 o=struct.unpack_from('<I',b,32)[0];ent,n,s=struct.unpack_from('<HHH',b,46);ss=[struct.unpack_from('<IIIIIIIIII',b,o+i*ent) for i in range(n)];st=ss[s];names=b[st[4]:st[4]+st[5]]
 return next(b[x[4]:x[4]+x[5]] for x in ss if names[x[0]:].split(b'\0',1)[0]==b'.rodata')
for mode in (0,1):
 name=f'mode{mode}-receipt.json';s=json.loads((root/name).read_bytes());assert h((root/name).read_bytes())==m['mode_receipts'][str(mode)]['receipt_sha256'] and s['cases_per_provider']==225 and s['guards']==12 and s['actual_emulated_cpu']=='v66' and s['exact_v60_cpu_execution']=='HOLD'
 for n,v in s['fixture_objects'].items():
  if n.endswith('_source_archive'):continue
  assert h(rows[n+'.bin'])==v['payload']['sha256'] and h(rows[n+'.S'])==v['assembly']['sha256'] and h(rows[n+'_data.o'])==v['actual_target_data_object']['sha256']
  assert rodata(rows[n+'_data.o'])==rows[n+'.bin'] and len(rows[n+'.bin'])==225*180
 for n,x in s['originals'].items():
  b=rows[n];assert h(b)==x['elf']['sha256'] and h(rows[n+'.o'])==x['object']['sha256'] and h(rows[n.split('_')[0]+'_original.c'])==x['source']['sha256']
  assert b[:7]==b'\x7fELF\x01\x01\x01' and struct.unpack_from('<H',b,18)[0]==164 and struct.unpack_from('<I',b,36)[0]==0x60 and x['rc']==(2 if n.endswith('negative') else 0)
 a,b=rows[f'm{mode}_positive.bin'],rows[f'm{mode}_negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1
assert rows['probe/exact-v60.exit'].strip()==b'1' and b"unable to find CPU model 'v60'" in rows['probe/exact-v60.stderr'] and rows['probe/compat-v66.exit'].strip()==b'7'
assert rows['rejected/rejected.exit'].strip()==b'1' and b'unknown relocation (12)' in rows['rejected/rejected.stderr'] and b'KBUILD_CFLAGS += -G0' in rows['upstream/arch-hexagon-Makefile']
assert r['original_v2_scope']=='HOLD' and r['exact_v60_cpu_execution']=='HOLD' and r['cases_per_provider_across_modes']==450
print('PASS',len(rows),'exact compatible target C artifacts; v60 exact CPU and original v2 HOLD')
