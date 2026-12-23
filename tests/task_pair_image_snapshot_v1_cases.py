# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte specification for the five-page snapshot."""
import random,struct
SIZES=(4096,16384,24576)
def reference(code,data,work,lengths=SIZES):
 if tuple(lengths)!=SIZES:return -22,work
 if any(work):return -16,work
 result=bytearray(24576)
 result[:128]=struct.pack('<16Q',int.from_bytes(b'HPSNAP01','little'),1,24576,20480,4096,8192,4096,16384,5,0,0,0,0,0,0,0)
 result[4096:8192]=code;result[8192:]=data
 return 0,bytes(result)
def cases():
 for i in range(16):
  r=random.Random(7000+i);yield 'random-'+str(i),r.randbytes(4096),r.randbytes(16384),bytes(24576),SIZES
 code=bytes((i*17+23)%256 for i in range(4096));data=bytes((i*31+97)%256 for i in range(16384));base=(code,data,bytes(24576))
 yield 'pattern',*base,SIZES
 for root,size in enumerate(SIZES):
  for length in (0,1,size-1,size+1,(1<<64)-1):
   lengths=list(SIZES);lengths[root]=length;yield f'shape-{root}-{length}',*base,tuple(lengths)
 dirty=sorted({0,1,7,8,127,128,255,4095,4096,8191,8192,24575}|{4096*i+j for i in range(6) for j in (0,1,2048,4095)})
 for at in dirty:
  work=bytearray(24576);work[at]=0xff;yield 'dirty-'+str(at),code,data,bytes(work),SIZES
 work=bytearray(24576);work[-1]=1;yield 'shape-before-freshness',code,data,bytes(work),(4095,16384,24576)
 yield 'zero-image-first',bytes(4096),bytes(16384),bytes(24576),SIZES
 _,completed=reference(bytes(4096),bytes(16384),bytes(24576));yield 'zero-image-repeat',bytes(4096),bytes(16384),completed,SIZES


def execute_model(code,data,work):
 assert work[4096:8192]==code and work[8192:24576]==data
 assert work[:8]==b'HPSNAP01' and work[128:4096]==bytes(3968)
 return dict(modeled_snapshot_bytes=20480,physical_addresses_dereferenced=0)

def selftest():
 totals={};positive=0
 for label,code,data,work,lengths in cases():
  status,after=reference(code,data,work,lengths);totals[str(status)]=totals.get(str(status),0)+1
  if status==0:execute_model(code,data,after);positive+=1
 return dict(status='PASS',cases=sum(totals.values()),results=totals,successful_snapshots=positive,native_calls=0,physical_page_accesses=0)
