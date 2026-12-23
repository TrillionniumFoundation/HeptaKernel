# SPDX-License-Identifier: GPL-2.0-only
"""Independent final-state specification; no descriptor replay for expectations."""
from __future__ import annotations
import itertools, struct, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import task_pair_image_plan_v1_cases as planner
MASK=(1<<64)-1
LOW,CUT,HIGH=0xc01000,0x2000000,0x4000000
MAGIC=int.from_bytes(b'HPAPPLY1','little')
LENGTHS=(1024,49152,24576)
word=lambda raw,at:struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def decode(plan):
 header=struct.unpack_from('<16Q',plan)
 ops=[struct.unpack_from('<4Q',plan,128+32*i) for i in range(17)]
 left=[ops[5][2],ops[15][2],*[ops[i][2] for i in range(6,10)]]
 right=[ops[10][2],ops[16][2],*[ops[i][2] for i in range(11,15)]]
 sources=[row[1] for row in ops[:5]]
 return header,ops,left,right,sources

def valid_plan(plan):
 if len(plan)!=1024:return False
 h,ops,left,right,sources=decode(plan)
 fixed={0:int.from_bytes(b'HPIMAGE1','little'),1:1,2:1024,3:17,4:4096,5:20480,6:1,7:0,14:15,15:0}
 if any(h[i]!=value for i,value in fixed.items()) or any(plan[672:]):return False
 for frames,(lo,hi) in ((left,(LOW,CUT)),(right,(CUT,HIGH))):
  if len(set(frames))!=6 or any(p%4096 or not lo<=p<=hi-4096 for p in frames):return False
 if len(set(sources+[h[9]]))!=6 or set(sources+[h[9]])!=set(left):return False
 if (h[8],h[10],h[11],h[12],h[13])!=(sources[0],left[0],left[1],right[0],right[1]):return False
 expected=[(1,source,i*4096,4096) for i,source in enumerate(sources)]
 for target in (left,right):
  expected.extend((2,i*4096,p,4096) for i,p in enumerate([target[0],*target[2:]]))
 expected.extend((3,0,target[1],4096) for target in (left,right))
 return ops==expected

def reference(plan,arena,work,lengths=None):
 """Compute each final role directly from immutable starting pages."""
 if tuple(lengths if lengths is not None else map(len,(plan,arena,work)))!=LENGTHS:return -22,(plan,arena,work)
 if any(work):return -16,(plan,arena,work)
 if not valid_plan(plan):return -5,(plan,arena,work)
 _,_,left,right,sources=decode(plan)
 starting={physical:arena[index*4096:(index+1)*4096] for index,physical in enumerate(left+right)}
 code=starting[sources[0]];data=[starting[physical] for physical in sources[1:]]
 final_arena=b''.join([code,bytes(4096),*data]*2)
 final_work=bytearray(24576)
 header=[MAGIC,1,2,17,20480,40960,8192,1024,49152,20480,15,0,0,0,0,0]
 final_work[:128]=struct.pack('<16Q',*header)
 final_work[128:1152]=plan;final_work[4096:]=code+b''.join(data)
 return 0,(plan,final_arena,bytes(final_work))

def fixture(order=(0,1,2,3,4,5),seed=0):
 old,pair,empty=planner.fixture(order,seed)
 status,plan=planner.reference(old,pair,empty);assert status==0
 old_frames=planner.words(old,128,6)
 left=planner.words(pair,planner.DOMAIN[0]+128,6)
 right=planner.words(pair,planner.DOMAIN[1]+128,6)
 content={physical:bytes(((role+1)*37+index*19+seed*13)%256 for index in range(4096)) for role,physical in enumerate(old_frames)}
 content.update({physical:bytes([(0xa5+index+seed)%256])*4096 for index,physical in enumerate(right)})
 arena=b''.join(content[p] for p in left+right)
 return plan,arena,bytes(24576),[content[p] for p in old_frames]

def cases():
 base=fixture()[:3];plan,arena,work=base
 for i,order in enumerate(itertools.permutations(range(6))):yield 'perm-'+str(i),*fixture(order,seed=i)[:3],LENGTHS
 for root,size in enumerate(LENGTHS):
  for length in (0,1,size-1,size+1,MASK):
   lengths=list(LENGTHS);lengths[root]=length
   yield 'shape-'+str(root)+'-'+str(length),*base,tuple(lengths)
 dirty_points=sorted(set(range(128))|{1151,1152,4095,4096,24575}|{4096*i+j for i in range(6) for j in (0,1,4095)})
 for at in dirty_points:
  changed=bytearray(work);changed[at]=0x80
  yield 'dirty-work-'+str(at),plan,arena,bytes(changed),LENGTHS
 for at in range(0,672,8):
  for value in (0,1,4095,4096,MASK,1<<63):
   changed=bytearray(plan);put(changed,at,value)
   yield 'plan-word-'+str(at)+'-'+str(value),bytes(changed),arena,work,LENGTHS
 for at in range(672,1024):
  changed=bytearray(plan);changed[at]=1
  yield 'plan-tail-'+str(at),bytes(changed),arena,work,LENGTHS
 targets=(304,624,336,368,400,432,464,656,496,528,560,592)
 for start in (0,6):
  for i in range(6):
   for j in range(i):
    changed=bytearray(plan);put(changed,targets[start+i],word(plan,targets[start+j]))
    yield 'duplicate-frame-'+str(start+i)+'-'+str(start+j),bytes(changed),arena,work,LENGTHS
 for index in range(6):
  for value in (LOW,CUT-4096,HIGH,MASK&~4095):
   changed=bytearray(plan);put(changed,targets[6+index],value)
   yield 'bad-right-'+str(index)+'-'+str(value),bytes(changed),arena,work,LENGTHS
 status,completed=reference(*base);assert status==0
 yield 'reuse-completed-work',*completed,LENGTHS
 invalid=bytearray(plan);invalid[0]^=1;dirty=bytes([1])+work[1:]
 yield 'work-before-plan',bytes(invalid),arena,dirty,LENGTHS
 yield 'shape-before-work',bytes(invalid),arena,dirty,(1023,49152,24576)

def selftest():
 totals={}
 for label,plan,arena,work,lengths in cases():
  status,after=reference(plan,arena,work,lengths);totals[str(status)]=totals.get(str(status),0)+1
  assert after[0]==plan
  if status:assert after==(plan,arena,work),label
  else:
   assert after[1][:24576]==after[1][24576:]
   assert after[1][4096:8192]==after[1][28672:32768]==bytes(4096)
   assert after[2][128:1152]==plan and not any(after[2][1152:4096])
 for i,order in enumerate(itertools.permutations(range(6))):
  plan,arena,work,old_roles=fixture(order,seed=i)
  status,after=reference(plan,arena,work);assert status==0
  wanted=b''.join([old_roles[1],bytes(4096),*old_roles[2:]])
  assert after[1]==wanted*2
  assert after[2][4096:]==b''.join(old_roles[1:])
 return dict(status='PASS',cases=sum(totals.values()),results=totals,independent_role_expectations=720,native_calls=0,physical_grants=0)
if __name__=='__main__':
 import json
 print(json.dumps(selftest(),sort_keys=True))
