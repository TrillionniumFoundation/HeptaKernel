#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary snapshot into a separately leased bootstrap workspace."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/task_pair_image_snapshot_v1.hepta'
ABI=ROOT/'compatibility/task-pair-image-snapshot-v1-abi.json'
EXPORT='native_task_pair_image_snapshot_v1'
PINS={}
MAGIC=int.from_bytes(b'HPSNAP01','little')
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(v):return (json.dumps(v,indent=2,sort_keys=True)+'\n').encode()
def compose():
 text='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_pair_image_snapshot_v1)
fn native_task_pair_image_snapshot_v1(code:readbuf,data:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(code:readbuf,data:readbuf,work:mutbuf)
  code_length:usize = buffer.len(code)
  data_length:usize = buffer.len(data)
  work_length:usize = buffer.len(work)
  code_size:usize = const() {"value":4096}
  data_size:usize = const() {"value":16384}
  work_size:usize = const() {"value":24576}
  code_ok:bool = compare.eq(code_length,code_size)
  data_ok:bool = compare.eq(data_length,data_size)
  work_ok:bool = compare.eq(work_length,work_size)
  first_ok:bool = bool.and(code_ok,data_ok)
  shape_ok:bool = bool.and(first_ok,work_ok)
  branch shape_ok fresh(code,data,work) invalid()
block fresh(fc:readbuf,fd:readbuf,fw:mutbuf)
  empty:bool = call(fw) {"function":"snapshot_empty"}
  branch empty copy(fc,fd,fw) busy()
block copy(cc:readbuf,cd:readbuf,cw:mutbuf)
  code_offset:usize = const() {"value":4096}
  code_done:u64 = call(cc,cw,code_offset) {"function":"snapshot_copy"}
  data_offset:usize = const() {"value":8192}
  data_done:u64 = call(cd,cw,data_offset) {"function":"snapshot_copy"}
'''
 header=[MAGIC,1,24576,20480,4096,8192,4096,16384,5,0,0,0,0,0,0,0]
 for i in [*range(1,16),0]:
  text+=f'  at_{i}:usize = const() {{"value":{i*8}}}\n  value_{i}:u64 = const() {{"value":{header[i]}}}\n  stored_{i}:u64 = call(cw,at_{i},value_{i}) {{"function":"snapshot_put"}}\n'
 text+='''  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  bad_shape:u64 = const() {"value":18446744073709551594}
  ret(bad_shape)
block busy()
  not_fresh:u64 = const() {"value":18446744073709551600}
  ret(not_fresh)
end
fn snapshot_empty(work:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(work:mutbuf)
  first:usize = const() {"value":0}
  jump scan(work,first)
block scan(w:mutbuf,i:usize)
  size:usize = const() {"value":24576}
  more:bool = compare.lt(i,size)
  branch more byte(w,i) yes()
block byte(wb:mutbuf,ib:usize)
  value:u8 = buffer.load(wb,ib)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  branch empty next(wb,ib) no()
block next(wn:mutbuf,inext:usize)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(inext,one)
  jump scan(wn,following)
block yes()
  yes_value:bool = const() {"value":true}
  ret(yes_value)
block no()
  no_value:bool = const() {"value":false}
  ret(no_value)
end
fn snapshot_copy(source:readbuf,destination:mutbuf,offset:usize) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,destination:mutbuf,offset:usize)
  first:usize = const() {"value":0}
  size:usize = buffer.len(source)
  jump scan(source,destination,offset,first,size)
block scan(s:readbuf,d:mutbuf,o:usize,i:usize,n:usize)
  more:bool = compare.lt(i,n)
  branch more byte(s,d,o,i,n) done()
block byte(sb:readbuf,db:mutbuf,ob:usize,ib:usize,nb:usize)
  value:u8 = buffer.load(sb,ib)
  target:usize = int.add.wrap(ob,ib)
  _ = buffer.store(db,target,value)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(ib,one)
  jump scan(sb,db,ob,following,nb)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
fn snapshot_put(root:mutbuf,at:usize,value:u64) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf,at:usize,value:u64)
  first:usize = const() {"value":0}
  jump scan(root,at,value,first)
block scan(r:mutbuf,a:usize,v:u64,i:usize)
  eight:usize = const() {"value":8}
  more:bool = compare.lt(i,eight)
  branch more byte(r,a,v,i) done()
block byte(rb:mutbuf,ab:usize,vb:u64,ib:usize)
  eight_bits:usize = const() {"value":8}
  shift_size:usize = int.mul.wrap(ib,eight_bits)
  shift:u64 = int.cast(shift_size) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(vb,shift)
  value_byte:u8 = int.cast(shifted) {"mode":"wrap"}
  target:usize = int.add.wrap(ab,ib)
  _ = buffer.store(rb,target,value_byte)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(ib,one)
  jump scan(rb,ab,vb,following)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
'''
 return text.encode()
def contract():
 return dict(schema='heptakernel.task-pair-image-snapshot-abi.v1',export=EXPORT,profile='hepta.hia.program.disjoint.v1',source_sha256=sha(compose()),
  roots=[dict(name='code',access='read',bytes=4096),dict(name='data',access='read',bytes=16384),dict(name='work',access='mutable',bytes=24576)],
  scalar_words=6,statuses={'0':'complete immutable-source snapshot','-22':'exact shape mismatch','-16':'nonfresh full work'},
  publication_magic='HPSNAP01',publication_magic_last=True,header_bytes=128,reserved_zero_region=[128,4096],code_snapshot=[4096,8192],data_snapshot=[8192,24576],
  complete_root_preservation_on_refusal=True,complete_input_preservation_on_success=True,reuse_of_zero_image_refused=True,
  caller_requirements=['Exact mapped live pairwise-disjoint views with one exclusive owner.','Caller binds both sources to the still-live original six-page claim and stable current mappings.','Complete24KiB work extent belongs to the active bootstrap workspace lease and excludes original frames and protected roots.','No concurrent mutation, reentry or remapping while the snapshot executes.'],
  physical_ownership_grants=0,claim_revocation=False,page_table_changes=False,old_page_writes=False,full_linux_acceptance='HOLD')
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();source,abi=compose(),encoded(contract())
 if a.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source)),sort_keys=True))
if __name__=='__main__':main()
