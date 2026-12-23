#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author image copies over a caller-owned, already mapped alias arena."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize: raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_task_pair_image_plan_v1 as planner
SOURCE=ROOT/'src/task_pair_image_apply_v1.hepta'
ABI=ROOT/'compatibility/task-pair-image-apply-v1-abi.json'
EXPORT='native_task_pair_image_apply_v1'
MAGIC=int.from_bytes(b'HPAPPLY1','little')
PLAN_MAGIC=int.from_bytes(b'HPIMAGE1','little')
LOW,CUT,HIGH=0xc01000,0x2000000,0x4000000
FRAME_AT=(304,624,336,368,400,432,464,656,496,528,560,592)
PINS={'src/task_pair_image_plan_v1.hepta':'ff5a87bb9e68277e2d7ab601387c4fdf83ec495b8829031b40ec252d3b649ade'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
encoded=lambda obj:(json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
Text=planner.Text

def helpers():
 raw=planner.scalar_helpers()
 raw=raw[:raw.index(b'fn ip_empty(')]
 fresh=planner.scalar_helpers().split(b'fn ip_empty(',1)[1]
 fresh=b'fn ap_fresh('+fresh.replace(b'"value":1024',b'"value":24576')
 return raw+fresh

def frame_helpers():
 t=Text('frame');t.line('fn ap_frame(plan:readbuf,index:u64) -> (u64) effects(read,trap) entry(start)');t.line('block start(plan:readbuf,index:u64)')
 value=t.const(FRAME_AT[-1],'usize')
 for index,at in reversed(tuple(enumerate(FRAME_AT[:-1]))):
  value=t.op('usize','select',t.op('bool','compare.eq','index',t.const(index)),t.const(at,'usize'),value)
 return t.finish(t.call('u64','ip_word','plan',value))+b'''fn ap_find(plan:readbuf,physical:u64) -> (u64) effects(read,trap) entry(start)
block start(plan:readbuf,physical:u64)
  first:u64 = const() {"value":0}
  jump scan(plan,physical,first)
block scan(scan_plan:readbuf,scan_physical:u64,scan_index:u64)
  six:u64 = const() {"value":6}
  more:bool = compare.lt(scan_index,six)
  branch more candidate(scan_plan,scan_physical,scan_index) missing()
block candidate(candidate_plan:readbuf,candidate_physical:u64,candidate_index:u64)
  current:u64 = call(candidate_plan,candidate_index) {"function":"ap_frame"}
  equal:bool = compare.eq(current,candidate_physical)
  branch equal found(candidate_index) advance(candidate_plan,candidate_physical,candidate_index)
block advance(advance_plan:readbuf,advance_physical:u64,advance_index:u64)
  one:u64 = const() {"value":1}
  next_index:u64 = int.add.wrap(advance_index,one)
  jump scan(advance_plan,advance_physical,next_index)
block found(found_index:u64)
  ret(found_index)
block missing()
  absent:u64 = const() {"value":18446744073709551615}
  ret(absent)
end
'''

def validate():
 t=Text('valid');t.line('fn ap_valid(plan:readbuf) -> (bool) effects(read,trap) entry(start)');t.line('block start(plan:readbuf)')
 fixed={0:PLAN_MAGIC,8:1,16:1024,24:17,32:4096,40:20480,48:1,56:0,112:15,120:0}
 checks=[t.eq('plan',at,value) for at,value in fixed.items()]
 frames=[t.word('plan',at) for at in FRAME_AT]
 for i,p in enumerate(frames):
  lo,hi=(LOW,CUT) if i<6 else (CUT,HIGH)
  checks.extend((t.op('bool','compare.ge',p,t.const(lo)),t.op('bool','compare.le',p,t.const(hi-4096)),
   t.op('bool','compare.eq',t.op('u64','bit.and',p,t.const(4095)),t.const(0))))
 for start in (0,6):
  checks.extend(t.op('bool','compare.ne',frames[start+i],frames[start+j]) for i in range(6) for j in range(i))
 sources=[t.word('plan',136+32*i) for i in range(5)]
 old=sources+[t.word('plan',72)]
 checks.extend(t.op('bool','compare.ne',old[i],old[j]) for i in range(6) for j in range(i))
 checks.extend(t.op('bool','compare.lt',t.call('u64','ap_find','plan',p),t.const(6)) for p in old)
 for at,value in ((64,sources[0]),(80,frames[0]),(88,frames[1]),(96,frames[6]),(104,frames[7])):
  checks.append(t.op('bool','compare.eq',t.word('plan',at),value))
 for i in range(17):
  kind=1 if i<5 else 2 if i<15 else 3
  checks.extend((t.eq('plan',128+32*i,kind),t.eq('plan',152+32*i,4096)))
  if i<5:checks.append(t.eq('plan',144+32*i,i*4096))
  elif i<15:checks.append(t.eq('plan',136+32*i,((i-5)%5)*4096))
  else:checks.append(t.eq('plan',136+32*i,0))
 checks.append(t.call('bool','ip_zeros','plan',t.const(672,'usize'),t.const(352,'usize')))
 return t.finish(t.combine(checks))

def byte_helpers():
 return b'''fn ap_copy(source:readbuf,target:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,target:mutbuf)
  first:usize = const() {"value":0}
  jump scan(source,target,first)
block scan(scan_source:readbuf,scan_target:mutbuf,scan_index:usize)
  count:usize = buffer.len(scan_source)
  more:bool = compare.lt(scan_index,count)
  branch more byte(scan_source,scan_target,scan_index) done()
block byte(byte_source:readbuf,byte_target:mutbuf,byte_index:usize)
  value:u8 = buffer.load(byte_source,byte_index)
  _ = buffer.store(byte_target,byte_index,value)
  one:usize = const() {"value":1}
  next_index:usize = int.add.wrap(byte_index,one)
  jump scan(byte_source,byte_target,next_index)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
fn ap_zero(target:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(target:mutbuf)
  first:usize = const() {"value":0}
  jump scan(target,first)
block scan(scan_target:mutbuf,scan_index:usize)
  count:usize = buffer.len(scan_target)
  more:bool = compare.lt(scan_index,count)
  branch more byte(scan_target,scan_index) done()
block byte(byte_target:mutbuf,byte_index:usize)
  zero:u8 = const() {"value":0}
  _ = buffer.store(byte_target,byte_index,zero)
  one:usize = const() {"value":1}
  next_index:usize = int.add.wrap(byte_index,one)
  jump scan(byte_target,next_index)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
'''

def operations():
 result=[]
 for name,count in (('ap_snapshots',5),('ap_images',10),('ap_stacks',2)):
  t=Text(name);t.line('fn '+name+'(plan:readbuf,arena:mutbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
  t.line('block start(plan:readbuf,arena:mutbuf,work:mutbuf)')
  for i in range(count):
   size=t.const(4096,'usize')
   if name=='ap_snapshots':
    slot=t.call('u64','ap_find','plan',t.word('plan',136+32*i))
    source_at=t.op('usize','int.cast',slot);t.lines[-1]+=' {"mode":"wrap"}'
    source_at=t.op('usize','int.mul.wrap',source_at,t.const(4096,'usize'))
    source=t.op('readbuf','borrow.read_range','arena',source_at,size)
    target=t.op('mutbuf','borrow.mut_range','work',t.const(4096+i*4096,'usize'),size)
    t.call('u64','ap_copy',source,target);t.line('  _ = loan.end('+source+')');t.line('  _ = loan.end('+target+')')
    t.put('work',24,t.const(i+1));t.put('work',32,t.const((i+1)*4096))
   elif name=='ap_images':
    role=(0,2,3,4,5)[i%5]+(6 if i>=5 else 0)
    source=t.op('readbuf','borrow.read_range','work',t.const(4096+(i%5)*4096,'usize'),size)
    target=t.op('mutbuf','borrow.mut_range','arena',t.const(role*4096,'usize'),size)
    t.call('u64','ap_copy',source,target);t.line('  _ = loan.end('+source+')');t.line('  _ = loan.end('+target+')')
    t.put('work',24,t.const(i+6));t.put('work',40,t.const((i+1)*4096))
   else:
    target=t.op('mutbuf','borrow.mut_range','arena',t.const((1+6*i)*4096,'usize'),size)
    t.call('u64','ap_zero',target);t.line('  _ = loan.end('+target+')')
    t.put('work',24,t.const(i+16));t.put('work',48,t.const((i+1)*4096))
  result.append(t.finish(t.const(0)))
 return b''.join(result)

def entry():
 t=Text('apply');t.line('fn '+EXPORT+'(plan:readbuf,arena:mutbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
 t.line('block start(plan:readbuf,arena:mutbuf,work:mutbuf)')
 checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.const(size,'usize')) for root,size in (('plan',1024),('arena',49152),('work',24576))]
 t.line('  branch '+t.combine(checks)+' fresh(plan,arena,work) shape()')
 t.line('block fresh(fresh_plan:readbuf,fresh_arena:mutbuf,fresh_work:mutbuf)')
 t.line('  branch '+t.call('bool','ap_fresh','fresh_work')+' validate(fresh_plan,fresh_arena,fresh_work) busy()')
 t.line('block validate(valid_plan:readbuf,valid_arena:mutbuf,valid_work:mutbuf)')
 t.line('  branch '+t.call('bool','ap_valid','valid_plan')+' execute(valid_plan,valid_arena,valid_work) invalid()')
 t.line('block execute(run_plan:readbuf,run_arena:mutbuf,run_work:mutbuf)')
 for at,value in ((8,1),(16,1),(56,1024),(64,49152),(72,20480),(80,15)):
  t.put('run_work',at,t.const(value))
 snapshot=t.op('mutbuf','borrow.mut_range','run_work',t.const(128,'usize'),t.const(1024,'usize'))
 t.call('u64','ap_copy','run_plan',snapshot);t.line('  _ = loan.end('+snapshot+')')
 for fn in ('ap_snapshots','ap_images','ap_stacks'):t.call('u64',fn,'run_plan','run_arena','run_work')
 t.put('run_work',16,t.const(2));t.put('run_work',0,t.const(MAGIC));t.line('  ret('+t.const(0)+')')
 for label,status in (('shape',-22),('busy',-16),('invalid',-5)):
  t.line('block '+label+'()');t.line('  ret('+t.const(status&((1<<64)-1))+')')
 t.line('end');return t.bytes()

def compose():
 return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n').encode()+entry()+validate()+frame_helpers()+operations()+byte_helpers()+helpers()

def contract():
 return dict(schema='heptakernel.task-pair-image-apply-v1-abi.v1',source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(compose()),
  export=EXPORT,profile='hepta.hia.program.disjoint.v1',roots=[dict(name='plan',access='read',bytes=1024),dict(name='arena',access='mut',bytes=49152),dict(name='work',access='mut',bytes=24576)],register_words=6,effects=14,result='full_u64',imports=[],
  arena_roles=['left_code','left_stack','left_data0','left_data1','left_data2','left_data3','right_code','right_stack','right_data0','right_data1','right_data2','right_data3'],
  work=dict(control=[0,128],plan_snapshot=[128,1024],preserved_zero_gap=[1152,2944],scratch=[4096,20480],magic=MAGIC,magic_ascii='HPAPPLY1',version=1,phase_offset=16,phases={'ACTIVE':1,'DONE':2},completed_operations_offset=24,snapshot_bytes_offset=32,copied_bytes_offset=40,zeroed_bytes_offset=48,magic_published_last=True),
  operations=dict(snapshots=5,copies=10,clears=2,total=17),all_snapshots_before_destination_writes=True,
  admission_order=['exact_shapes','complete_work_zero','complete_plan_and_frame_geometry'],statuses={'success':0,'shape':-22,'nonfresh_work':-16,'invalid_plan':-5},refusals_preserve_complete_roots=True,
  caller_requirements=['All three complete views are backed, mutually disjoint and exclusively owned for the whole entry.',
   'Arena virtual slots are bound to the exact admitted plan physical frames by a separately qualified privileged mapping owner.',
   'Work physical backing is disjoint from every arena frame, original plan, protected metadata, text and active stacks.',
   'Genuine original producers and the complete legacy-to-paired ownership transition are independently admitted.',
   'No concurrent actor, DMA, interrupt, NMI, task or mapping change may alter these roots during execution.',
   'A trap after progress begins requires fail-stop; no retry, rollback or old-task resumption is authorized.'],
  planner_source_pins=PINS,physical_grants=0,legacy_claim_revoked=False,cr3_binding_supplied=False,default_runtime_changed=False,full_linux_acceptance='HOLD')

def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
 for name,digest in PINS.items():assert sha((ROOT/name).read_bytes())==digest,name
 outputs={SOURCE:compose(),ABI:encoded(contract())}
 for path,raw in outputs.items():
  if a.check:assert path.read_bytes()==raw,path
  else:
   assert not path.exists(),path
   path.write_bytes(raw)
 print(json.dumps(dict(status='PASS',source_bytes=len(compose()),source_sha256=sha(compose()),native_calls=0,physical_grants=0),sort_keys=True))
if __name__=='__main__':main()
