#!/usr/bin/env python3
"""Verify both successful C mode archives and actual two budget failure artifacts."""
import gzip,tarfile,io,lzma,json,struct,hashlib
from pathlib import Path as P
ROOT=P(__file__).resolve().parent;H=lambda b:hashlib.sha256(b).hexdigest()
def read(n):return json.loads((ROOT/n).read_bytes())
def unpack(z):
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
  ns=t.getmembers();assert all(n.isfile() for n in ns) and len({n.name for n in ns})==len(ns)
  return {n.name:t.extractfile(n).read() for n in ns}
def tar(rows):
 m=io.BytesIO()
 with tarfile.open(fileobj=m,mode='w') as t:
  for n,b in sorted(rows.items()):
   a=tarfile.TarInfo(n);a.size=len(b);t.addfile(a,io.BytesIO(b))
 return m.getvalue()
def rodata(raw):
 assert raw[:7]==b'\x7fELF\x02\x01\x01'
 off=struct.unpack_from('<Q',raw,40)[0];ent,n,si=struct.unpack_from('<HHH',raw,58)
 rows=[struct.unpack_from('<IIQQQQIIQQ',raw,off+i*ent) for i in range(n)];st=rows[si];names=raw[st[4]:st[4]+st[5]]
 return next(raw[row[4]:row[4]+row[5]] for row in rows if names[row[0]:].split(b'\0',1)[0]==b'.rodata')
m=read('manifest.json');r=read('receipt.json');z=b''.join(p.read_bytes() for p in sorted(ROOT.glob('evidence.tar.xz.part-*')));assert H(z)==m['archive_sha256'] and len(z)==m['archive_bytes'];rows=unpack(z)
assert {k:{'bytes':len(b),'sha256':H(b)} for k,b in rows.items()}==m['members']
for mode in (0,1):
 key=f'mode{mode}-receipt.json';s=read(key);assert H((ROOT/key).read_bytes())==m['mode_receipts'][str(mode)]['receipt_sha256'] and s['cases_per_provider']==673 and s['guards']==12
 for n,v in s['fixture_objects'].items():
  if n.endswith('_source_archive'):continue
  assert H(rows[n+'.bin'])==v['payload']['sha256'] and H(rows[n+'.S'])==v['assembly']['sha256'] and H(rows[n+'_data.o'])==v['actual_target_data_object']['sha256']
  assert rodata(rows[n+'_data.o'])==rows[n+'.bin'] and len(rows[n+'.bin'])==673*244
 for n,v in s['originals'].items():
  b=rows[n];assert H(b)==v['elf']['sha256'] and H(rows[n+'.o'])==v['object']['sha256'] and H(rows[n.split('_')[0]+'_original.c'])==v['source']['sha256']
  assert b[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<H',b,18)[0]==243 and v['rc']==(2 if n.endswith('negative') else 0)
 a,b=rows[f'm{mode}_positive.bin'],rows[f'm{mode}_negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1
for label in ('first','second'):
 q=read(label+'-budget-HOLD.json');c=read(label+'-budget-HOLD-compact.json');assert q['observed_build_apparent_bytes']+q['observed_qemu_bytes']>q['budget_bytes']
 z=b''.join(p.read_bytes() for p in sorted(ROOT.glob(label+'-budget-HOLD-compact.part-*')));assert H(z)==c['compact_sha256'] and len(z)==c['compact_bytes'];raw=unpack(z)
 old={n:(gzip.compress(b,compresslevel=6,mtime=0) if n.endswith('.gz') else b) for n,b in raw.items()}
 assert {n:H(b) for n,b in old.items()}==q['members']==c['original_members']
 recovered=lzma.compress(tar(old),preset=6);assert len(recovered)==c['original_archive_bytes'] and H(recovered)==q['archive_sha256']==c['original_archive_sha256']
assert r['both_modes_one_stage_budget']=='HOLD' and r['cases_per_provider_across_modes']==1346
print('PASS 38 exact successful artifacts; 2 original combined-budget failure archives exactly recovered; independent stages only')
