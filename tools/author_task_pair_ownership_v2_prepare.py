#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare private PMM candidates without granting physical authority."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/task_pair_ownership_v2_prepare.hepta'
ABI=ROOT/'compatibility/task-pair-ownership-v2-prepare-abi.json'
EXPORT='native_task_pair_ownership_v2_prepare'
PROFILE='hepta.hia.program.compact.v1'
IMPORTS=('native_default_task_pool_pair_init','native_default_task_pool_pair_validate')
PAIR_SOURCE=ROOT/'src/default_task_pool_pair.hepta'
PAIR_SHA='b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2'
MAGIC=int.from_bytes(b'HKOWN002','little')
HEADER=(MAGIC,2,49664,1,1,2,256,49408,0xc01000,0x2000000,0x4000000,4096,6,12,0,0,0,0,0,0)+12*(0,)
LENGTHS=(16384,102912,49664)
def sha(data):return hashlib.sha256(data).hexdigest()
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

ENTRY=b'''fn native_task_pair_ownership_v2_prepare(boot:readbuf,work:mutbuf,owner:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(boot:readbuf,work:mutbuf,owner:mutbuf)
  bl:usize = buffer.len(boot)
  wl:usize = buffer.len(work)
  ol:usize = buffer.len(owner)
  bs:usize = const() {"value":16384}
  ws:usize = const() {"value":102912}
  os:usize = const() {"value":49664}
  bc:bool = compare.eq(bl,bs)
  wc:bool = compare.eq(wl,ws)
  oc:bool = compare.eq(ol,os)
  a:bool = bool.and(bc,wc)
  b:bool = bool.and(a,oc)
  branch b fresh(boot,work,owner) invalid()
block fresh(b0:readbuf,w0:mutbuf,o0:mutbuf)
  empty:bool = call(o0) {"function":"ov2_empty"}
  branch empty initialize(b0,w0,o0) busy()
block initialize(b1:readbuf,w1:mutbuf,o1:mutbuf)
  r1:u64 = call(b1,w1) {"function":"ov2_initialize"}
  z1:u64 = const() {"value":0}
  c1:bool = compare.eq(r1,z1)
  branch c1 validate(b1,w1,o1) refused(r1)
block validate(b2:readbuf,w2:mutbuf,o2:mutbuf)
  r2:u64 = call(b2,w2) {"function":"ov2_validate"}
  z2:u64 = const() {"value":0}
  c2:bool = compare.eq(r2,z2)
  branch c2 publish(w2,o2) refused(r2)
block publish(w3:mutbuf,o3:mutbuf)
  r3:u64 = call(w3,o3) {"function":"ov2_publish"}
  ret(r3)
block refused(r4:u64)
  ret(r4)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block busy()
  busy_status:u64 = const() {"value":18446744073709551600}
  ret(busy_status)
end
'''

WRAPPERS=b'''fn ov2_initialize(boot:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(boot:readbuf,work:mutbuf)
  first:usize = const() {"value":0}
  ws:usize = const() {"value":53504}
  ps:usize = const() {"value":49408}
  pair:mutbuf = borrow.mut_range(work,ws,ps)
  cleared:u64 = call(pair) {"function":"ov2_clear"}
  scratch:mutbuf = borrow.mut_range(work,first,ws)
  status:u64 = call(boot,scratch,pair) {"function":"native_default_task_pool_pair_init"}
  _ = loan.end(scratch)
  _ = loan.end(pair)
  ret(status)
end
fn ov2_validate(boot:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(boot:readbuf,work:mutbuf)
  first:usize = const() {"value":0}
  ws:usize = const() {"value":53504}
  ps:usize = const() {"value":49408}
  pair:readbuf = borrow.read_range(work,ws,ps)
  scratch:mutbuf = borrow.mut_range(work,first,ws)
  status:u64 = call(boot,pair,scratch) {"function":"native_default_task_pool_pair_validate"}
  _ = loan.end(scratch)
  _ = loan.end(pair)
  ret(status)
end
fn ov2_empty(owner:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(owner:mutbuf)
  first:usize = const() {"value":0}
  jump scan(owner,first)
block scan(root:mutbuf,index:usize)
  size:usize = const() {"value":49664}
  more:bool = compare.lt(index,size)
  branch more byte(root,index) yes()
block byte(root2:mutbuf,index2:usize)
  value:u8 = buffer.load(root2,index2)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  branch empty advance(root2,index2) no()
block advance(root3:mutbuf,index3:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(index3,one)
  jump scan(root3,next)
block yes()
  true_value:bool = const() {"value":true}
  ret(true_value)
block no()
  false_value:bool = const() {"value":false}
  ret(false_value)
end
fn ov2_clear(root:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf)
  first:usize = const() {"value":0}
  jump scan(root,first)
block scan(target:mutbuf,index:usize)
  limit:usize = const() {"value":49408}
  more:bool = compare.lt(index,limit)
  branch more byte(target,index) done()
block byte(target2:mutbuf,index2:usize)
  zero:u8 = const() {"value":0}
  _ = buffer.store(target2,index2,zero)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(index2,one)
  jump scan(target2,next)
block done()
  status:u64 = const() {"value":0}
  ret(status)
end
'''

STORES=b'''fn ov2_copy(source:readbuf,target:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,target:mutbuf)
  first:usize = const() {"value":0}
  jump scan(source,target,first)
block scan(input:readbuf,output:mutbuf,index:usize)
  limit:usize = const() {"value":49408}
  more:bool = compare.lt(index,limit)
  branch more byte(input,output,index) done()
block byte(input2:readbuf,output2:mutbuf,index2:usize)
  value:u8 = buffer.load(input2,index2)
  _ = buffer.store(output2,index2,value)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(index2,one)
  jump scan(input2,output2,next)
block done()
  status:u64 = const() {"value":0}
  ret(status)
end
fn ov2_put(root:mutbuf,at:usize,value:u64) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf,at:usize,value:u64)
  first:usize = const() {"value":0}
  jump scan(root,at,value,first)
block scan(output:mutbuf,offset:usize,word:u64,index:usize)
  limit:usize = const() {"value":8}
  more:bool = compare.lt(index,limit)
  branch more byte(output,offset,word,index) done()
block byte(output2:mutbuf,offset2:usize,word2:u64,index2:usize)
  eight:usize = const() {"value":8}
  shift0:usize = int.mul.wrap(index2,eight)
  shift:u64 = int.cast(shift0) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(word2,shift)
  byte_value:u8 = int.cast(shifted) {"mode":"wrap"}
  address:usize = int.add.wrap(offset2,index2)
  _ = buffer.store(output2,address,byte_value)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(index2,one)
  jump scan(output2,offset2,word2,next)
block done()
  status:u64 = const() {"value":0}
  ret(status)
end
'''

def publication():
 text='''fn ov2_publish(work:mutbuf,owner:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(work:mutbuf,owner:mutbuf)
  wa:usize = const() {"value":53504}
  pa:usize = const() {"value":256}
  ps:usize = const() {"value":49408}
  pair:readbuf = borrow.read_range(work,wa,ps)
  body:mutbuf = borrow.mut_range(owner,pa,ps)
  copied:u64 = call(pair,body) {"function":"ov2_copy"}
  _ = loan.end(body)
  _ = loan.end(pair)
'''
 for i in (*range(1,32),0):
  text+=f'  at{i}:usize = const() {{"value":{i*8}}}\n'
  text+=f'  word{i}:u64 = const() {{"value":{HEADER[i]}}}\n'
  text+=f'  stored{i}:u64 = call(owner,at{i},word{i}) {{"function":"ov2_put"}}\n'
 return (text+'  ret(stored0)\nend\n').encode()

def compose():
 assert sha(PAIR_SOURCE.read_bytes())==PAIR_SHA
 prefix='hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+EXPORT+')\n'
 prefix+='import '+IMPORTS[0]+'(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
 prefix+='import '+IMPORTS[1]+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
 return prefix.encode()+ENTRY+WRAPPERS+STORES+publication()

def contract():
 source=compose()
 return dict(schema='heptakernel.task-pair-ownership-v2-prepare-abi.v1',source=str(SOURCE.relative_to(ROOT)),
  source_bytes=len(source),source_sha256=sha(source),profile=PROFILE,export=EXPORT,
  roots=[dict(name=n,access=a,bytes=s) for n,a,s in zip(('boot','work','owner'),('read','mutable','mutable'),LENGTHS,strict=True)],
  scalar_words=6,result='u64',effects=14,imports=list(IMPORTS),
  pair_source=dict(path=str(PAIR_SOURCE.relative_to(ROOT)),sha256=PAIR_SHA),
  work=dict(scratch=[0,53504],private_pair=[53504,49408],arbitrary_initial_bytes=True),
  owner=dict(header=[0,256],pair=[256,49408],header_words=list(HEADER),magic_published_last=True),
  statuses={'0':'complete private CANDIDATE only','-22':'shape or admitted boot format','-16':'nonfresh complete owner','other':'unchanged original pair status'},
  refusal_order=['exact shape','whole owner freshness','clear private pair','original init','original validate'],
  refusals_preserve_entire_owner_and_boot=True,work_may_hold_diagnostics=True,
  runtime_owner_state='CANDIDATE',actual_boot_authority_bound=False,physical_grants=0,default_runtime_connected=False,
  caller_requirements=['Three live pairwise-disjoint mapped root allocations with exclusive mutable access.',
   'No concurrent mutation, reentry or remapping during preparation.',
   'A separate privileged adapter must establish boot-map provenance, exclude reservations and prove the legacy global issuer unreachable before any BOOT_OWNED binding.',
   'Prepared metadata and bitmap allocations do not themselves confer authority over physical frames.'])

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
 source=compose();abi=encoded(contract())
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_sha256=sha(source),source_bytes=len(source),physical_grants=0),sort_keys=True))
if __name__=='__main__':main()
