#!/usr/bin/env python3
import hashlib,io,json,struct,tarfile
from pathlib import Path as P
root=P(__file__).resolve().parent;h=lambda b:hashlib.sha256(b).hexdigest();m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert h(z)==m['archive_sha256'] and len(z)==m['archive_bytes']
with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
 n=t.getmembers();assert all(x.isfile() for x in n) and len({x.name for x in n})==len(n);rows={x.name:t.extractfile(x).read() for x in n}
assert {k:{'bytes':len(v),'sha256':h(v)} for k,v in rows.items()}==m['members']
def rodata(b):
 assert b[:7]==b'\x7fELF\x01\x02\x01';o=struct.unpack_from('>I',b,32)[0];ent,n,si=struct.unpack_from('>HHH',b,46);ss=[struct.unpack_from('>IIIIIIIIII',b,o+i*ent) for i in range(n)];st=ss[si];names=b[st[4]:st[4]+st[5]]
 return next(b[x[4]:x[4]+x[5]] for x in ss if names[x[0]:].split(b'\0',1)[0]==b'.rodata')
for mode,count in ((0,384),(1,407)):
 name=f'mode{mode}-receipt.json';s=json.loads((root/name).read_bytes());p=f'mode{mode}/';assert h((root/name).read_bytes())==m['mode_receipts'][str(mode)]['receipt_sha256'] and s['actual_target_wire_success_rows']==count and s['physical_n32_be_hia']=='HOLD'
 for n,v in s['fixtures'].items():
  assert h(rows[p+n+'.bin'])==v['payload']['sha256'] and h(rows[p+n+'_data.o'])==v['data_object']['sha256'];assert rodata(rows[p+n+'_data.o'])==rows[p+n+'.bin'] and len(rows[p+n+'.bin'])==count*232
 a,b=rows[p+'positive.bin'],rows[p+'negative.bin'];assert sum(x!=y for x,y in zip(a,b))==1 and a[136]!=b[136]
 for n,v in s['originals'].items():
  b=rows[p+n];assert h(b)==v['elf']['sha256'] and h(rows[p+n+'.o'])==v['object']['sha256'];assert b[:7]==b'\x7fELF\x01\x02\x01' and struct.unpack_from('>H',b,18)[0]==8 and struct.unpack_from('>I',b,36)[0]&0x20 and v['rc']==(2 if n.endswith('negative') else 0)
assert r['actual_n32_user_wire_rows']==791 and r['previous_n64be_overflow_excluded']==555 and r['not_actual_n32_kernel_or_syscall']
print('PASS',len(rows),'actual N32 BE target wire artifacts, 791 wire rows; not kernel qualification')
