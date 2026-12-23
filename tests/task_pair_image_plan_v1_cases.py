# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte specification and adversarial geometry cases.

Fixtures describe header geometry. They are not forged physical grants and are
never used to access a host physical address. Complete producer validation is
an explicit caller prerequisite outside this planner's contract.
"""
from __future__ import annotations
import itertools, random, struct
MASK=(1<<64)-1
LOW,CUT,HIGH=0xc01000,0x2000000,0x4000000
DOMAIN=(16640,33024)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def words(raw,at,count):return list(struct.unpack_from('<'+'Q'*count,raw,at))

def fixture(permutation=(0,1,2,3,4,5),seed=0):
 rng=random.Random(seed)
 old=bytearray(256);pair=bytearray(rng.randbytes(49408))
 pair[:256]=bytes(256)
 pages=[LOW+4096*(7*i+seed%7) for i in range(6)]
 right=[CUT+4096*(9*i+seed%9) for i in range(6)]
 old_header=[int.from_bytes(b'HKUSR001','little'),1,6,4096,123,1,512,506,1,2,LOW,HIGH,
  0x40002000,0x40000000,0x40004000,0x610000,*pages,*([0]*6),*([0]*4)]
 old[:]=struct.pack('<32Q',*old_header)
 pair_header=[int.from_bytes(b'HKDPAIR1','little'),1,49408,2,16384,16384,LOW,CUT,HIGH,6,4096,2,3,1]
 pair[:112]=struct.pack('<14Q',*pair_header)
 for slot,frames in enumerate(([pages[i] for i in permutation],right)):
  at=DOMAIN[slot];pair[at:at+256]=bytes(256)
  header=[int.from_bytes(b'HKDDOM01','little'),1,slot,(LOW,CUT)[slot],(CUT,HIGH)[slot],123,1,256,250,3,2,6,4096,2,6,0,*frames,*([0]*6),*([0]*4)]
  pair[at:at+256]=struct.pack('<32Q',*header)
 return bytes(old),bytes(pair),bytes(1024)

def reference(old,pair,plan,lengths=None):
 lengths=lengths or (len(old),len(pair),len(plan))
 if tuple(lengths)!=(256,49408,1024):return -22,plan
 if any(plan):return -16,plan
 ow=words(old,0,32);pw=words(pair,0,32)
 fixed_old={0:int.from_bytes(b'HKUSR001','little'),1:1,2:6,3:4096,8:1,9:2,10:LOW,11:HIGH,
  12:0x40002000,13:0x40000000,14:0x40004000,15:0x610000}
 fixed_pair={0:int.from_bytes(b'HKDPAIR1','little'),1:1,2:49408,3:2,4:16384,5:16384,6:LOW,7:CUT,8:HIGH,9:6,10:4096,11:2}
 if any(ow[k]!=v for k,v in fixed_old.items()):return -5,plan
 if not(64<=ow[4]<=4096 and 1<=ow[5]<=32 and 6<=ow[6]<=(HIGH-LOW)//4096 and ow[7]==ow[6]-6):return -5,plan
 if any(index>=ow[5] for index in ow[22:28]) or any(ow[28:]):return -5,plan
 if any(pw[k]!=v for k,v in fixed_pair.items()) or not(1<=pw[12]<=128 and pw[13]<=64) or any(pw[14:]):return -5,plan
 dw=[words(pair,at,32) for at in DOMAIN]
 for slot,w in enumerate(dw):
  fixed={0:int.from_bytes(b'HKDDOM01','little'),1:1,2:slot,3:(LOW,CUT)[slot],4:(CUT,HIGH)[slot],11:6,12:4096,13:2,14:6,15:0}
  if any(w[k]!=v for k,v in fixed.items()):return -5,plan
  if not(64<=w[5]<=(3003,3388)[slot] and 1<=w[6]<=32 and 6<=w[7]<=(5119,8192)[slot] and w[8]==w[7]-6 and w[9]==pw[12] and w[10]==pw[13]+1):return -5,plan
  if any(index>=w[6] for index in w[22:28]) or any(w[28:]):return -5,plan
 frames=[ow[16:22],dw[0][16:22],dw[1][16:22]]
 for items,(low,high) in zip(frames,((LOW,HIGH),(LOW,CUT),(CUT,HIGH)),strict=True):
  if len(set(items))!=6 or any(p%4096 or not low<=p<=high-4096 for p in items):return -5,plan
 old_pages,left,right=frames
 if set(old_pages)!=set(left):return -18,plan
 out=bytearray(1024)
 header=[int.from_bytes(b'HPIMAGE1','little'),1,1024,17,4096,20480,1,0,old_pages[1],old_pages[0],left[0],left[1],right[0],right[1],15,0]
 out[:128]=struct.pack('<16Q',*header)
 operations=[(1,p,4096*i,4096) for i,p in enumerate(old_pages[1:])]
 for target in (left,right):
  operations.extend((2,4096*i,p,4096) for i,p in enumerate([target[0],*target[2:]]))
 operations.extend((3,0,p[1],4096) for p in (left,right))
 assert len(operations)==17
 out[128:672]=b''.join(struct.pack('<4Q',*row) for row in operations)
 return 0,bytes(out)

def execute_model(old,pair,plan,*,skip_snapshot=None,early_write=False):
 """Model actual aliasing by PFN; source role bytes are independent expectations."""
 old_pages=words(old,128,6);targets=[words(pair,at+128,6) for at in DOMAIN]
 before={p:bytes(((i+1)*37+j*19)%256 for j in range(4096)) for i,p in enumerate(old_pages)}
 before.update({p:bytes([0xa5])*4096 for p in targets[1]})
 memory=dict(before);scratch=bytearray([0xcd]*20480)
 ops=[struct.unpack_from('<4Q',plan,128+32*i) for i in range(17)]
 if early_write:ops=ops[5:6]+ops[:5]+ops[6:]
 snapshots=0
 for kind,source,target,size in ops:
  assert size==4096
  if kind==1:
   if snapshots!=skip_snapshot:scratch[target:target+size]=memory[source]
   snapshots+=1
  elif kind==2:memory[target]=bytes(scratch[source:source+size])
  elif kind==3:memory[target]=bytes(size)
  else:raise AssertionError(kind)
 for target in targets:
  assert memory[target[0]]==before[old_pages[1]],'code role changed'
  assert memory[target[1]]==bytes(4096),'stack not cleared'
  for role in range(2,6):assert memory[target[role]]==before[old_pages[role]],'data role changed'
 assert len(memory)==12 and set(memory)==set(before)
 return dict(physical_addresses_dereferenced=0,modeled_pages=12,operations=17,snapshot_bytes=20480)

def cases():
 base=fixture();old,pair,out=base
 # All 720 six-page permutations exercise complete destructive-overlap cycles.
 for i,order in enumerate(itertools.permutations(range(6))):yield 'perm-'+str(i),*fixture(order,seed=i),(256,49408,1024)
 for role,size in enumerate((256,49408,1024)):
  for length in (0,1,size-1,size+1,MASK):
   lengths=[256,49408,1024];lengths[role]=length;yield 'shape-'+str(role)+'-'+str(length),*base,tuple(lengths)
 for at in range(1024):
  changed=bytearray(out);changed[at]=0x80;yield 'dirty-'+str(at),old,pair,bytes(changed),(256,49408,1024)
 # Every checked header/role word, including all upper-half bits.
 for region,at in [('old',0),('pair',0),('pair',DOMAIN[0]),('pair',DOMAIN[1])]:
  for offset in range(0,256,8):
   for value in (0,1,4095,4096,MASK,1<<63):
    changed=bytearray(old if region=='old' else pair);put(changed,at+offset,value)
    yield 'word-'+region+'-'+str(at+offset)+'-'+str(value),bytes(changed) if region=='old' else old,bytes(changed) if region=='pair' else pair,out,(256,49408,1024)
 for region,at in [('old',0),('pair',DOMAIN[0]),('pair',DOMAIN[1])]:
  original=old if region=='old' else pair
  for first in range(6):
   for second in range(first):
    changed=bytearray(original);put(changed,at+128+8*first,word(original,at+128+8*second))
    yield 'duplicate-'+region+'-'+str(at)+'-'+str(first)+'-'+str(second),bytes(changed) if region=='old' else old,bytes(changed) if region=='pair' else pair,out,(256,49408,1024)
 for role in range(6):
  changed=bytearray(pair);put(changed,DOMAIN[0]+128+8*role,CUT-4096*(role+1))
  yield 'different-set-'+str(role),old,bytes(changed),out,(256,49408,1024)
 for region,at,offset,maximum in [('old',0,48,(HIGH-LOW)//4096),('pair',DOMAIN[0],56,5119),('pair',DOMAIN[1],56,8192)]:
  for count in (maximum+1,MASK):
   changed=bytearray(old if region=='old' else pair);put(changed,at+offset,count);put(changed,at+offset+8,count-6)
   yield 'oversized-free-'+region+'-'+str(at)+'-'+str(count),bytes(changed) if region=='old' else old,bytes(changed) if region=='pair' else pair,out,(256,49408,1024)
 for slot in range(2):
  changed=bytearray(pair);put(changed,DOMAIN[slot]+112,5)
  yield 'incomplete-domain-'+str(slot),old,bytes(changed),out,(256,49408,1024)
 changed=bytearray(old);put(changed,96,0x40000000);put(changed,104,0x40002000)
 yield 'wrong-legacy-roles',bytes(changed),pair,out,(256,49408,1024)
 # Freshness has priority over invalid headers; shape has priority over both.
 invalid=bytearray(old);invalid[0]^=1;dirty=bytes([1])+bytes(1023)
 yield 'freshness-precedence',bytes(invalid),pair,dirty,(256,49408,1024)
 yield 'shape-precedence',bytes(invalid),pair,dirty,(255,49408,1024)

def selftest():
 totals={};positives=0
 for label,old,pair,out,lengths in cases():
  status,result=reference(old,pair,out,lengths);totals[str(status)]=totals.get(str(status),0)+1
  if status==0:execute_model(old,pair,result);positives+=1
  else:assert result==out,label
 # Actual same-address role swap makes missing staging an observable defect.
 old,pair,out=fixture();_,plan=reference(old,pair,out)
 for skipped in range(5):
  try:execute_model(old,pair,plan,skip_snapshot=skipped)
  except AssertionError:pass
  else:raise AssertionError('omitted source snapshot was not detected')
 try:execute_model(old,pair,plan,early_write=True)
 except AssertionError:pass
 else:raise AssertionError('write-before-snapshot was not detected')
 return dict(status='PASS',cases=sum(totals.values()),results=totals,alias_models=positives,controls=6,native_calls=0,physical_page_accesses=0)
if __name__=='__main__':
 import json
 print(json.dumps(selftest(),sort_keys=True))
