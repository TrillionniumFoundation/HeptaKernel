#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an alias-safe image schedule; physical ownership is a caller duty."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'src/task_pair_image_plan_v1.hepta'
ABI = ROOT/'compatibility/task-pair-image-plan-v1-abi.json'
EXPORT = 'native_task_pair_image_plan_v1'
PROFILE = 'hepta.hia.program.disjoint.v1'
MASK = (1 << 64)-1
LOW, CUT, HIGH = 0xc01000, 0x2000000, 0x4000000
DOMAIN_AT = (16640, 33024)
MAGIC = int.from_bytes(b'HPIMAGE1', 'little')
PINS = {
 'src/disk_init_user_memory_claim.hepta':'5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7',
 'src/default_task_pool_pair.hepta':'b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2',
}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def encoded(value): return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

class Text:
 def __init__(self,name): self.name,self.serial,self.lines=name,0,[]
 def line(self,s): self.lines.append(s)
 def value(self,kind,expr):
  self.serial+=1;name=self.name+'_v'+str(self.serial);self.line('  '+name+':'+kind+' = '+expr);return name
 def const(self,v,kind='u64'):return self.value(kind,'const() '+json.dumps({'value':v},separators=(',',':')))
 def op(self,kind,op,*args):return self.value(kind,op+'('+','.join(args)+')')
 def call(self,kind,fn,*args):return self.value(kind,'call('+','.join(args)+') {"function":"'+fn+'"}')
 def word(self,root,at):return self.call('u64','ip_word',root,self.const(at,'usize'))
 def put(self,root,at,value):return self.call('u64','ip_put',root,self.const(at,'usize'),value)
 def eq(self,root,at,value):return self.op('bool','compare.eq',self.word(root,at),self.const(value))
 def combine(self,checks,op='bool.and'):
  result=checks[0]
  for item in checks[1:]:result=self.op('bool',op,result,item)
  return result
 def finish(self,result):self.line('  ret('+result+')');self.line('end');return self.bytes()
 def bytes(self):return ('\n'.join(self.lines)+'\n').encode()

def scalar_helpers():
 return b'''fn ip_word(root:readbuf,at:usize) -> (u64) effects(read,trap) entry(start)
block start(root:readbuf,at:usize)
  wi:usize = const() {"value":0}
  wv:u64 = const() {"value":0}
  jump scan(root,at,wi,wv)
block scan(wr:readbuf,wa:usize,wi2:usize,wv2:u64)
  wn:usize = const() {"value":8}
  wm:bool = compare.lt(wi2,wn)
  branch wm byte(wr,wa,wi2,wv2) done(wv2)
block byte(br:readbuf,ba:usize,bi:usize,bv:u64)
  bp:usize = int.add.wrap(ba,bi)
  bb:u8 = buffer.load(br,bp)
  bw:u64 = int.cast(bb) {"mode":"wrap"}
  bs8:usize = const() {"value":8}
  bs:usize = int.mul.wrap(bi,bs8)
  bsu:u64 = int.cast(bs) {"mode":"wrap"}
  shifted:u64 = int.shl.checked(bw,bsu)
  next_word:u64 = bit.or(bv,shifted)
  one:usize = const() {"value":1}
  next_i:usize = int.add.wrap(bi,one)
  jump scan(br,ba,next_i,next_word)
block done(word:u64)
  ret(word)
end
fn ip_put(root:mutbuf,at:usize,value:u64) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf,at:usize,value:u64)
  pi:usize = const() {"value":0}
  jump scan(root,at,value,pi)
block scan(pr:mutbuf,pa:usize,pv:u64,pi2:usize)
  pn:usize = const() {"value":8}
  pm:bool = compare.lt(pi2,pn)
  branch pm byte(pr,pa,pv,pi2) done()
block byte(br:mutbuf,ba:usize,bv:u64,bi:usize)
  bs8:usize = const() {"value":8}
  bs:usize = int.mul.wrap(bi,bs8)
  bsu:u64 = int.cast(bs) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(bv,bsu)
  bb:u8 = int.cast(shifted) {"mode":"wrap"}
  bp:usize = int.add.wrap(ba,bi)
  _ = buffer.store(br,bp,bb)
  one:usize = const() {"value":1}
  next_i:usize = int.add.wrap(bi,one)
  jump scan(br,ba,bv,next_i)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
fn ip_zeros(root:readbuf,at:usize,count:usize) -> (bool) effects(read,trap) entry(start)
block start(root:readbuf,at:usize,count:usize)
  first:usize = const() {"value":0}
  jump scan(root,at,count,first)
block scan(zr:readbuf,za:usize,zn:usize,zi:usize)
  more:bool = compare.lt(zi,zn)
  branch more byte(zr,za,zn,zi) yes()
block byte(br:readbuf,ba:usize,bn:usize,bi:usize)
  address:usize = int.add.wrap(ba,bi)
  value:u8 = buffer.load(br,address)
  zero:u8 = const() {"value":0}
  clear:bool = compare.eq(value,zero)
  branch clear advance(br,ba,bn,bi) no()
block advance(ar:readbuf,aa:usize,an:usize,ai:usize)
  one:usize = const() {"value":1}
  next_i:usize = int.add.wrap(ai,one)
  jump scan(ar,aa,an,next_i)
block yes()
  yes_value:bool = const() {"value":true}
  ret(yes_value)
block no()
  no_value:bool = const() {"value":false}
  ret(no_value)
end
fn ip_empty(root:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(root:mutbuf)
  first:usize = const() {"value":0}
  jump scan(root,first)
block scan(er:mutbuf,ei:usize)
  limit:usize = const() {"value":1024}
  more:bool = compare.lt(ei,limit)
  branch more byte(er,ei) yes()
block byte(br:mutbuf,bi:usize)
  value:u8 = buffer.load(br,bi)
  zero:u8 = const() {"value":0}
  clear:bool = compare.eq(value,zero)
  branch clear advance(br,bi) no()
block advance(ar:mutbuf,ai:usize)
  one:usize = const() {"value":1}
  next_i:usize = int.add.wrap(ai,one)
  jump scan(ar,next_i)
block yes()
  yes_value:bool = const() {"value":true}
  ret(yes_value)
block no()
  no_value:bool = const() {"value":false}
  ret(no_value)
end
'''

def receipt_header(slot):
 legacy=slot is None;base=0 if legacy else DOMAIN_AT[slot];root='old' if legacy else 'pair'
 name='ip_legacy_header' if legacy else 'ip_domain'+str(slot);t=Text(name)
 t.line('fn '+name+'('+root+':readbuf) -> (bool) effects(read,trap) entry(start)');t.line('block start('+root+':readbuf)')
 if legacy:
  fixed={0:int.from_bytes(b'HKUSR001','little'),8:1,16:6,24:4096,64:1,72:2,80:LOW,88:HIGH,96:0x40002000,104:0x40000000,112:0x40004000,120:0x610000}
  offsets=(32,40,48,56);maximum=4096
 else:
  fixed={0:int.from_bytes(b'HKDDOM01','little'),8:1,16:slot,24:(LOW,CUT)[slot],32:(CUT,HIGH)[slot],88:6,96:4096,104:2,112:6,120:0}
  offsets=(40,48,56,64);maximum=(3003,3388)[slot]
 checks=[t.eq(root,base+at,value) for at,value in fixed.items()]
 used,arenas,free,after=[t.word(root,base+at) for at in offsets]
 checks += [t.op('bool','compare.ge',used,t.const(64)),t.op('bool','compare.le',used,t.const(maximum)),
  t.op('bool','compare.ge',arenas,t.const(1)),t.op('bool','compare.le',arenas,t.const(32)),
  t.op('bool','compare.ge',free,t.const(6)),t.op('bool','compare.le',free,t.const((HIGH-LOW)//4096 if legacy else (5119,8192)[slot])),
  t.op('bool','compare.eq',after,t.op('u64','int.sub.wrap',free,t.const(6)))]
 if not legacy:
  checks += [t.op('bool','compare.eq',t.word(root,base+72),t.word(root,96)),
   t.op('bool','compare.eq',t.word(root,base+80),t.op('u64','int.add.wrap',t.word(root,104),t.const(1)))]
 checks += [t.op('bool','compare.lt',t.word(root,base+176+8*i),arenas) for i in range(6)]
 checks.append(t.call('bool','ip_zeros',root,t.const(base+224,'usize'),t.const(32,'usize')))
 return t.finish(t.combine(checks))

def pair_header():
 t=Text('pair_header');t.line('fn ip_pair_header(pair:readbuf) -> (bool) effects(read,trap) entry(start)');t.line('block start(pair:readbuf)')
 fixed={0:int.from_bytes(b'HKDPAIR1','little'),8:1,16:49408,24:2,32:16384,40:16384,48:LOW,56:CUT,64:HIGH,72:6,80:4096,88:2}
 checks=[t.eq('pair',at,value) for at,value in fixed.items()];maps,modules=t.word('pair',96),t.word('pair',104)
 checks += [t.op('bool','compare.ge',maps,t.const(1)),t.op('bool','compare.le',maps,t.const(128)),t.op('bool','compare.le',modules,t.const(64)),
  t.call('bool','ip_zeros','pair',t.const(112,'usize'),t.const(144,'usize'))]
 return t.finish(t.combine(checks))

def frames(name,root,base,low,high):
 t=Text(name);t.line('fn '+name+'('+root+':readbuf) -> (bool) effects(read,trap) entry(start)');t.line('block start('+root+':readbuf)')
 pages=[t.word(root,base+128+8*i) for i in range(6)];checks=[]
 for p in pages:
  checks += [t.op('bool','compare.ge',p,t.const(low)),t.op('bool','compare.le',p,t.const(high-4096)),
   t.op('bool','compare.eq',t.op('u64','bit.and',p,t.const(4095)),t.const(0))]
 checks += [t.op('bool','compare.ne',pages[i],pages[j]) for i in range(6) for j in range(i)]
 return t.finish(t.combine(checks))

def same_set():
 t=Text('member');t.line('fn ip_member(pair:readbuf,page:u64) -> (bool) effects(read,trap) entry(start)');t.line('block start(pair:readbuf,page:u64)')
 checks=[t.op('bool','compare.eq','page',t.word('pair',DOMAIN_AT[0]+128+8*i)) for i in range(6)]
 t.finish(t.combine(checks,'bool.or'))
 t.line('fn ip_same_set(old:readbuf,pair:readbuf) -> (bool) effects(read,trap) entry(start)');t.line('block start(old:readbuf,pair:readbuf)')
 checks=[t.call('bool','ip_member','pair',t.word('old',128+8*i)) for i in range(6)]
 return t.finish(t.combine(checks))

def emit():
 t=Text('emit');t.line('fn ip_operation(plan:mutbuf,index:usize,kind:u64,source:u64,target:u64) -> (u64) effects(write,trap) entry(start)')
 t.line('block start(plan:mutbuf,index:usize,kind:u64,source:u64,target:u64)')
 at=t.op('usize','int.add.wrap',t.const(128,'usize'),t.op('usize','int.mul.wrap','index',t.const(32,'usize')))
 for delta,value in ((0,'kind'),(8,'source'),(16,'target'),(24,t.const(4096))):
  t.call('u64','ip_put','plan',t.op('usize','int.add.wrap',at,t.const(delta,'usize')),value)
 t.finish(t.const(0))
 t.line('fn ip_emit(old:readbuf,pair:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)');t.line('block start(old:readbuf,pair:readbuf,plan:mutbuf)')
 op=0
 for i,role in enumerate((1,2,3,4,5)):
  t.call('u64','ip_operation','plan',t.const(op,'usize'),t.const(1),t.word('old',128+8*role),t.const(i*4096));op+=1
 for slot in range(2):
  for i,role in enumerate((0,2,3,4,5)):
   t.call('u64','ip_operation','plan',t.const(op,'usize'),t.const(2),t.const(i*4096),t.word('pair',DOMAIN_AT[slot]+128+8*role));op+=1
 for slot in range(2):
  t.call('u64','ip_operation','plan',t.const(op,'usize'),t.const(3),t.const(0),t.word('pair',DOMAIN_AT[slot]+136));op+=1
 assert op==17
 fields=[t.const(MAGIC),t.const(1),t.const(1024),t.const(17),t.const(4096),t.const(20480),t.const(1),t.const(0),
  t.word('old',136),t.word('old',128),t.word('pair',DOMAIN_AT[0]+128),t.word('pair',DOMAIN_AT[0]+136),
  t.word('pair',DOMAIN_AT[1]+128),t.word('pair',DOMAIN_AT[1]+136),t.const(15),t.const(0)]
 for i in range(1,16):t.put('plan',i*8,fields[i])
 t.put('plan',0,fields[0]);return t.finish(t.const(0))

def entry():
 t=Text('entry');t.line('fn '+EXPORT+'(old:readbuf,pair:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)');t.line('block start(old:readbuf,pair:readbuf,plan:mutbuf)')
 checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.const(size,'usize')) for root,size in (('old',256),('pair',49408),('plan',1024))]
 t.line('  branch '+t.combine(checks)+' fresh(old,pair,plan) shape()')
 stages=[('fresh',[('ip_empty','plan')],'busy'),
  ('headers',[('ip_legacy_header','old'),('ip_pair_header','pair'),('ip_domain0','pair'),('ip_domain1','pair')],'invalid'),
  ('frames',[('ip_old_frames','old'),('ip_left_frames','pair'),('ip_right_frames','pair')],'invalid'),
  ('membership',[('ip_same_set','old','pair')],'different')]
 for i,(stage,checks,error) in enumerate(stages):
  names=[stage+'_old',stage+'_pair',stage+'_plan'];mapping=dict(zip(('old','pair','plan'),names))
  t.line('block '+stage+'('+names[0]+':readbuf,'+names[1]+':readbuf,'+names[2]+':mutbuf)')
  values=[t.call('bool',c[0],*(mapping[x] for x in c[1:])) for c in checks]
  nxt=stages[i+1][0] if i+1<len(stages) else 'publish'
  t.line('  branch '+t.combine(values)+' '+nxt+'('+','.join(names)+') '+error+'()')
 t.line('block publish(emit_old:readbuf,emit_pair:readbuf,emit_plan:mutbuf)')
 t.line('  ret('+t.call('u64','ip_emit','emit_old','emit_pair','emit_plan')+')')
 for label,status in (('shape',-22),('busy',-16),('invalid',-5),('different',-18)):
  t.line('block '+label+'()');t.line('  ret('+t.const(status&MASK)+')')
 t.line('end');return t.bytes()

def compose():
 return (('hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+EXPORT+')\n').encode()+entry()+receipt_header(None)+pair_header()
  +receipt_header(0)+receipt_header(1)+frames('ip_old_frames','old',0,LOW,HIGH)
  +frames('ip_left_frames','pair',DOMAIN_AT[0],LOW,CUT)+frames('ip_right_frames','pair',DOMAIN_AT[1],CUT,HIGH)
  +same_set()+emit()+scalar_helpers())

def contract():
 return dict(schema='heptakernel.task-pair-image-plan-abi.v1',source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(compose()),
  export=EXPORT,profile=PROFILE,parameters=['readbuf legacy_claim256','readbuf original_pair49408','mutbuf fresh_plan1024'],
  result='full_u64',input_source_pins=PINS,legacy_roles=['stack','code','data0','data1','data2','data3'],
  domain_roles=['code','stack','data0','data1','data2','data3'],
  output=dict(bytes=1024,magic_ascii='HPIMAGE1',magic=MAGIC,version=1,header_bytes=128,operation_bytes=32,operations=17,
   header_words=['magic','version','plan_bytes','operation_count','page_bytes','scratch_bytes','same_left_set','reserved0',
    'old_code','old_stack','left_code','left_stack','right_code','right_stack','required_consumer_conditions','reserved1'],
   operation_words=['kind','source','target','bytes'],kinds={'1':'physical source to scratch offset','2':'scratch offset to physical target','3':'zero physical target'},
   scratch_bytes=20480,all_source_snapshots_before_destination_writes=True,magic_published_last=True,zero_tail=[672,352]),
  admission_order=['exact_shapes','complete_output_zero','receipt_header_contracts','frame_bounds_and_uniqueness','old_set_equals_left_set'],
  statuses={'success':0,'shape':-22,'nonfresh_output':-16,'header_or_frame':-5,'different_left_set':-18},
  refusals_preserve_all_bytes=True,input_views_readonly=True,
  required_consumer_conditions={'1':'qualified producer/immutable identity bindings','2':'exclusive old-to-new physical ownership transition',
   '4':'retired loader aliases and stable source bytes','8':'complete backed scratch disjoint from every frame and owned root'},
  caller_requirements=['validate complete original legacy and pair metadata with their original gates before trusting their header projections',
   'consume the exact bound producer roots; numeric equality alone provides no firmware or allocation provenance',
   'bind exclusive scratch and ownership; revoke legacy authority before publishing live paired grants',
   'complete all five snapshots before destination writes; construct both initial user stacks after these clears'],
  supplied_header_geometry_is_not_full_metadata_validation=True,physical_page_reads=0,physical_page_writes=0,live_grants=0,
  old_claim_revoked=False,page_tables_activated=False,default_runtime_changed=False,full_linux_acceptance='HOLD')

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
 for name,digest in PINS.items():assert sha((ROOT/name).read_bytes())==digest,name
 source,abi=compose(),encoded(contract())
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_sha256=sha(source),source_bytes=len(source),native_calls=0,physical_page_writes=0),sort_keys=True))
if __name__=='__main__':main()
