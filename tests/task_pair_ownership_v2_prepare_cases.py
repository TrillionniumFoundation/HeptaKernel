#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-root candidate model over the existing PMM set model."""
from __future__ import annotations
import hashlib,struct
import default_task_pool_pair_oracle as pair
MASK=(1<<64)-1
LENGTHS=(16384,102912,49664)
HEADER=(int.from_bytes(b'HKOWN002','little'),2,49664,1,1,2,256,49408,
 0xc01000,0x2000000,0x4000000,4096,6,12,0,0,0,0,0,0)+12*(0,)

def pattern(label,size):
 block=hashlib.shake_256(('ownership-v2-prepare/'+label).encode()).digest(257)
 return (block*((size+256)//257))[:size]

def reference(boot,work,owner,lengths=None):
 before=tuple(map(bytes,(boot,work,owner)))
 assert tuple(map(len,before))==LENGTHS
 if tuple(LENGTHS if lengths is None else lengths)!=LENGTHS:return -22,before
 if any(owner):return -16,before
 status,initial,_=pair.predict('init',(boot,work[:53504],bytes(49408)))
 private=initial[2];scratch=initial[1]
 if status:return status-(1<<64),(boot,scratch+private,owner)
 status,validated,_=pair.predict('validate',(boot,private,scratch))
 scratch=validated[2];private=validated[1]
 if status:return status-(1<<64),(boot,scratch+private,owner)
 result=struct.pack('<32Q',*HEADER)+private
 check_candidate(boot,result)
 return 0,(boot,scratch+private,result)

def check_candidate(boot,owner):
 assert len(owner)==49664 and struct.unpack_from('<32Q',owner)==HEADER
 public=owner[256:];assert public[256:16640]==boot
 decoded=pair.admitted_boot(boot);assert decoded is not None
 all_claimed=[]
 for slot,(at,(low,high)) in enumerate(zip(pair.DOMAIN_OFFSETS,pair.WINDOWS,strict=True)):
  domain=public[at:at+16384];used=pair.u64(domain,40)
  assert struct.unpack_from('<5Q',domain)==(pair.DOMAIN_MAGIC,1,slot,low,high)
  assert pair.u64(domain,112)==6 and pair.u64(domain,120)==0
  pristine=pair.decode_allocator(domain[4992:4992+used])
  allocated=pair.decode_allocator(domain[9088:9088+used])
  assert pristine is not None and allocated is not None
  assert len(pristine)==len(allocated)==pair.u64(domain,48)
  claimed=struct.unpack_from('<6Q',domain,128)
  assert len(set(claimed))==6 and all(low<=p<high and p%4096==0 for p in claimed)
  occupied=set()
  for old,new in zip(pristine,allocated,strict=True):
   assert old[:5]==new[:5] and not old[5]
   occupied.update(new[2]+index*4096 for index in new[5])
  assert occupied==set(claimed)
  status,runs=pair.eligible_runs(decoded['rows'],((0,0xc01000),*decoded['reservations']),low,high)
  assert status==0
  eligible={base+i*4096 for base,count in runs for i in range(count)}
  assert occupied<=eligible and len(eligible)-6==pair.u64(domain,64)
  all_claimed.extend(claimed)
 assert len(set(all_claimed))==12
 return dict(candidate_frames=12,metadata_allocated_pages=12,physical_grants=0)

def boot_cases():
 yield 'default',pair.boot_fixture()
 for slot in range(2):
  for count in range(8):
   counts=[8,8];counts[slot]=count
   rows=[(low,n*4096,1,1) for (low,_),n in zip(pair.WINDOWS,counts,strict=True) if n]
   yield f'capacity-{slot}-{count}',pair.boot_fixture(rows)
  for count in (1,6,31,32,33):
   rows=[]
   for side,(low,_) in enumerate(pair.WINDOWS):
    n=count if side==slot else 1;width=max(1,(6+n-1)//n)
    rows.extend((low+i*(width+1)*4096,width*4096,1,1) for i in range(n))
   yield f'arenas-{slot}-{count}',pair.boot_fixture(rows)
 for kind in (0,1,2,3,0xffffffff):
  for attributes in (0,1,2,3,5,0x80000001,0xffffffff):
   rows=((0,0x4000000,1,1),(0xc01000,4096,kind,attributes))
   yield f'kind-{kind}-attributes-{attributes}',pair.boot_fixture(rows)
 for at,length in ((0xc01000,1),(0xc01fff,2),(0x1ffffff,2),(0x2000000,4096),(0x3ffffff,1)):
  yield f'reservation-{at}-{length}',pair.boot_fixture(reservations=((at,length),))
 for base,length in ((0,0),(MASK,1),(MASK-4095,4096),(1<<52,4096),(1<<63,4096)):
  rows=((0,0x4000000,1,1),(base,length,1,1))
  yield f'far-{base}-{length}',pair.boot_fixture(rows)
 for end in (0x100000,0x100001,0x101000,0x58a000,0x5df000,0x5e0000,(1<<63)+0x58a000):
  yield 'image-end-'+str(end),pair.boot_fixture(image_end=end)
 base=pair.boot_fixture()
 positions=set(pair.BOOT_FIXED_WORDS)|{p for row in pair.BOOT_EQUAL_WORDS for p in row}|{48,56,10008,11168}
 for at in sorted(positions):
  for mask in (1,1<<32,1<<63):
   yield f'boot-word-{at}-{mask}',pair.changed(base,at,pair.u64(base,at)^mask)

def cases():
 work=pattern('scratch',102912);empty=bytes(49664)
 for label,boot in boot_cases():yield label,boot,work,empty,LENGTHS
 boot=pair.boot_fixture(initial=pattern('opaque-boot',16384))
 yield 'opaque-boot-bytes',boot,work,empty,LENGTHS
 points=set(range(256))|{256,257,16639,16640,16895,16896,33023,33279,33280,49662,49663}
 for page in range(0,49664,4096):points.update((page,min(page+4095,49663)))
 for at in sorted(points):
  owner=bytearray(empty);owner[at]=0x81
  yield 'dirty-owner-'+str(at),boot,work,bytes(owner),LENGTHS
 for root,size in enumerate(LENGTHS):
  for length in (0,1,size-1,size+1,1<<32,(1<<32)+size,1<<63,MASK):
   lengths=list(LENGTHS);lengths[root]=length
   yield f'shape-{root}-{length}',boot,work,empty,tuple(lengths)
 invalid=pair.changed(boot,0,0);dirty=bytes([1])+empty[1:]
 yield 'freshness-before-boot',invalid,work,dirty,LENGTHS
 yield 'shape-before-freshness',invalid,work,dirty,(16383,102912,49664)
 for at in (0,53503,53504,53505,102910,102911):
  scratch=bytearray(102912);scratch[at]=0xff
  yield 'dirty-scratch-'+str(at),boot,bytes(scratch),empty,LENGTHS

def selftest():
 names=set();totals={};positive=0
 for label,boot,work,owner,lengths in cases():
  assert label not in names;names.add(label)
  status,after=reference(boot,work,owner,lengths)
  assert after[0]==boot
  if status:assert after[2]==owner
  else:
   check_candidate(boot,after[2]);positive+=1
   assert after[1][53504:]==after[2][256:]
   refused,unchanged=reference(*after)
   assert refused==-16 and unchanged==after
  totals[str(status)]=totals.get(str(status),0)+1
 return dict(status='PASS',model_cases=len(names),positive_cases=positive,results=totals,
  native_calls=0,physical_grants=0,independent_allocated_bitmap_checks=True)

if __name__=='__main__':
 import json
 print(json.dumps(selftest(),sort_keys=True))
