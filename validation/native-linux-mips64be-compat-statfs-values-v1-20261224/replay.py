#!/usr/bin/env python3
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
   a=tarfile.TarInfo(n);a.size=len(b);a.mode=0o644;t.addfile(a,io.BytesIO(b))
 return m.getvalue()
def rodata(raw):
 assert raw[:7]==b'\x7fELF\x02\x02\x01'
 off=struct.unpack_from('>Q',raw,40)[0];ent,n,si=struct.unpack_from('>HHH',raw,58)
 rows=[struct.unpack_from('>IIQQQQIIQQ',raw,off+i*ent) for i in range(n)];st=rows[si];names=raw[st[4]:st[4]+st[5]]
 return next(raw[row[4]:row[4]+row[5]] for row in rows if names[row[0]:].split(b'\0',1)[0]==b'.rodata')
m=read('manifest.json');r=read('receipt.json');z=b''.join(p.read_bytes() for p in sorted(ROOT.glob('evidence.tar.xz.part-*')));assert H(z)==m['archive_sha256'] and len(z)==m['archive_bytes'];rows=unpack(z);assert {k:{'bytes':len(b),'sha256':H(b)} for k,b in rows.items()}==m['members']
for mode in (0,1):
 key=f'mode{mode}-receipt.json';s=read(key);assert H((ROOT/key).read_bytes())==m['mode_receipts'][str(mode)]['receipt_sha256'] and s['cases_per_provider']==673 and s['guards']==12
 assert H(rows['cold_a/project.o'])==s['object']['sha256'] and H(rows['cold_a/provider.so'])==s['provider']['sha256']
 for n,v in s['mutants'].items():assert H(rows[n+'/project.o'])==v['sha256']
 for n,v in s['fixture_objects'].items():
  if n.endswith('_source_archive'):continue
  assert H(rows[n+'.bin'])==v['payload']['sha256'] and H(rows[n+'.S'])==v['assembly']['sha256'] and H(rows[n+'_data.o'])==v['actual_target_data_object']['sha256']
  assert rodata(rows[n+'_data.o'])==rows[n+'.bin'] and len(rows[n+'.bin'])==673*220
 for n,v in s['originals'].items():
  b=rows[n];assert H(b)==v['elf']['sha256'] and H(rows[n+'.o'])==v['object']['sha256'] and H(rows[n.split('_')[0]+'_original.c'])==v['source']['sha256']
  assert b[:7]==b'\x7fELF\x02\x02\x01' and struct.unpack_from('>H',b,18)[0]==8 and v['rc']==(2 if n.endswith('negative') else 0)
 a,b=rows[f'm{mode}_positive.bin'],rows[f'm{mode}_negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1
q=read('combined-budget-HOLD.json');assert q['observed_build_apparent_bytes']+q['observed_qemu_bytes']>q['budget_bytes']
z=b''.join(p.read_bytes() for p in sorted(ROOT.glob('combined-budget-HOLD-compact.part-*')));assert H(z)==q['compact_sha256'] and len(z)==q['compact_bytes'];raw=unpack(z);old={n:(gzip.compress(b,compresslevel=6,mtime=0) if n.endswith('.gz') else b) for n,b in raw.items()}
assert {n:H(b) for n,b in old.items()}==q['members'];recovered=lzma.compress(tar(old),preset=6);assert len(recovered)==q['archive_bytes'] and H(recovered)==q['archive_sha256']
f=read('first-compile-rejected.json');assert f['actual_rc']==1 and H((ROOT/'first-compile-rejected.c').read_bytes())==f['source_sha256'] and H((ROOT/'first-compile-rejected.stderr').read_bytes())==f['stderr_sha256']
assert r['combined_budget']=='HOLD' and r['actual_compiled_mutants']==4
print('PASS complete MIPS N64BE compat staged artifacts, 4 object mutants, original combined budget failure exactly recovered')
