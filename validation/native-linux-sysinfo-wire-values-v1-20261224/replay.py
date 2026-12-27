#!/usr/bin/env python3
import hashlib as H,io,json,struct,tarfile
from pathlib import Path as P
root=P(__file__).resolve().parent;h=lambda b:H.sha256(b).hexdigest();m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert len(z)==m['archive_bytes'] and h(z)==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
 ns=t.getmembers();assert all(n.isfile() for n in ns) and len({n.name for n in ns})==len(ns);rows={n.name:t.extractfile(n).read() for n in ns}
assert {n:{'bytes':len(b),'sha256':h(b)} for n,b in rows.items()}==m['members']
def rodata(b):
 assert b[:4]==b'\x7fELF' and b[5]==2
 if b[4]==2:o=struct.unpack_from('>Q',b,40)[0];ent,n,si=struct.unpack_from('>HHH',b,58);fmt='>IIQQQQIIQQ'
 else:o=struct.unpack_from('>I',b,32)[0];ent,n,si=struct.unpack_from('>HHH',b,46);fmt='>IIIIIIIIII'
 ss=[struct.unpack_from(fmt,b,o+i*ent) for i in range(n)];st=ss[si];names=b[st[4]:st[4]+st[5]]
 return next(b[x[4]:x[4]+x[5]] for x in ss if names[x[0]:].split(b'\0',1)[0]==b'.rodata')
for arch,count,size,mach,cls in (('s390x',354,112,22,2),('m68k',258,64,4,1)):
 p=arch+'/';name=arch+'-receipt.json';s=json.loads((root/name).read_bytes());assert h((root/name).read_bytes())==m['mode_receipts'][arch]['receipt_sha256'] and s['cases_per_provider']==count and s['both_directions_per_case'] and s['guards']==12 and not s['actual_sysinfo_or_kernel_api_called']
 assert h(rows[p+'cold_a/project.o'])==s['object']['sha256'] and h(rows[p+'cold_a/provider.so'])==s['provider']['sha256']
 for n,v in s['mutants'].items():assert h(rows[p+n+'/project.o'])==v['sha256']
 for n,v in s['fixture_objects'].items():
  b=rows[p+n+'.bin'];assert h(b)==v['payload']['sha256'] and h(rows[p+n+'_data.o'])==v['data_object']['sha256'] and rodata(rows[p+n+'_data.o'])==b and len(b)==count*2*size
 a,b=rows[p+'positive.bin'],rows[p+'negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1 and a[size]!=b[size]
 for n,v in s['originals'].items():
  b=rows[p+n];assert h(b)==v['elf']['sha256'] and h(rows[p+n+'.o'])==v['object']['sha256'] and b[:4]==b'\x7fELF' and [b[4],b[5],struct.unpack_from('>H',b,18)[0]]==[cls,2,mach] and v['rc']==(2 if n.endswith('negative') else 0)
assert r['new_hia_exports']==2 and r['cases_per_provider_across_profiles']==612 and r['actual_compiled_mutants']==4 and not r['actual_sysinfo_or_kernel_api_called']
assert b'uncaught target signal 4' in rows['m68k-first-rejected/observed-diagnostic.txt']
print('PASS',len(rows),'pure public header C layout and byte permutations, no real sysinfo or kernel API')
