#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author complete private shadow PD/PT bytes for one current joint exec lease."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_shadow_tables_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-shadow-tables-v1-abi.json'
EXPORT='native_disk_init_exec_shadow_tables_v1'
PINS={
 'src/disk_init_exec_joint_frames_v1.hepta':'eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5',
 'compatibility/disk-init-exec-joint-frames-v1-abi.json':'fbb9c1a8cbc569c661c7e4eab17519d499b23871ba4d0354ae9f5fee587abb7b',
 'src/disk_init_exec_frame_bind_v1.hepta':'2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549',
 'src/disk_init_user_paging.hepta':'22efab6661f476b02b8b217e8c2de32f528c8ad42cf5844b7531b8d5b8097a9a'}
LEASE_BYTES=20480
TABLE_BYTES=8192
PAGE=4096
NX=1<<63
MAGIC=int.from_bytes(b'HKXJS001','little')
LOW=12587008
HIGH=67108864
PT_ENTRIES=[(0,1,5),(2,0,NX|7),(4,2,NX|7),(5,3,NX|7),(6,4,NX|7),(7,5,NX|7)]
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def function(raw,name):
 found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M)
 assert len(found)==1,name
 return found[0]
class Function:
 def __init__(self,name,args,result,effects='read,write,trap'):
  self.lines=[f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)',f'block start({args})'];self.counter=0
 def emit(self,line):self.lines.append(line)
 def v(self,kind,expression):
  self.counter+=1;name=f'xt_v{self.counter}';self.emit(f'  {name}:{kind} = {expression}');return name
 def c(self,value,kind='u64'):return self.v(kind,'const() '+json.dumps(dict(value=value),separators=(',',':')))
 def op(self,kind,name,*args):return self.v(kind,name+'('+','.join(args)+')')
 def call(self,kind,name,*args):return self.v(kind,'call('+','.join(args)+') '+json.dumps(dict(function=name),separators=(',',':')))
 def r(self,root,offset):return self.call('u64','xt_read',root,self.c(offset))
 def eq(self,left,right):return self.op('bool','compare.eq',left,right)
 def all(self,tests):
  result=self.c(True,'bool')
  for value in tests:result=self.op('bool','bool.and',result,value)
  return result
 def write(self,root,offset,value):return self.call('u32','xt_write',root,self.c(offset),value)
 def block(self,name,args=''):self.emit(f'block {name}({args})')
 def ret(self,value):self.emit(f'  ret({value})')
 def end(self):return '\n'.join(self.lines+['end'])+'\n'
def compose():
 for path,expected in PINS.items():assert sha((ROOT/path).read_bytes())==expected,path
 joint=json.loads((ROOT/'compatibility/disk-init-exec-joint-frames-v1-abi.json').read_text())
 assert joint['receipt']['page_count']==8 and joint['receipt']['purpose']==4
 assert joint['receipt']['physical_pages_offset']==128 and joint['receipt']['arena_indices_offset']==192
 geometry=joint['planned_paging_geometry']
 assert geometry['shadow_user_pd']['lease_page_index']==6 and geometry['shadow_user_pt']['lease_page_index']==7
 assert geometry['shadow_user_pt']['nonzero_slots']==[0,2,4,5,6,7]
 assert geometry['shadow_user_pt']['code']['flags']==5 and geometry['shadow_user_pt']['stack']['flags']==NX|7
 parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+EXPORT+')\n']
 f=Function(EXPORT,'current_status:u64,lease:readbuf,tables:mutbuf','u64')
 good=f.all([f.eq(f.op('usize','buffer.len','lease'),f.c(LEASE_BYTES,'usize')),
             f.eq(f.op('usize','buffer.len','tables'),f.c(TABLE_BYTES,'usize'))])
 f.emit(f'  branch {good} retire(current_status,lease,tables) invalid()')
 f.block('retire','rs:u64,rl:readbuf,rt:mutbuf')
 start=f.c(0,'usize');count=f.c(TABLE_BYTES,'usize');zero=f.c(0,'u8')
 f.emit(f'  _ = buffer.fill_range(rt,{start},{count},{zero})')
 okay=f.eq('rs',f.c(0));f.emit(f'  branch {okay} phase(rl,rt) nonzero(rs)')
 f.block('nonzero','ns:u64')
 negative=f.op('bool','compare.ge','ns',f.c(NX));f.emit(f'  branch {negative} forward(ns) protocol()')
 f.block('phase','pl:readbuf,pt:mutbuf')
 private=f.eq(f.r('pl',96),f.c(1));f.emit(f'  branch {private} geometry(pl,pt) busy()')
 f.block('geometry','gl:readbuf,gt:mutbuf')
 checked=f.call('bool','xt_lease','gl');f.emit(f'  branch {checked} build(gl,gt) invalid()')
 f.block('build','bl:readbuf,bt:mutbuf')
 value=f.op('u64','bit.or',f.r('bl',128+8*7),f.c(7));f.write('bt',0,value)
 for slot,page,flags in PT_ENTRIES:
  value=f.op('u64','bit.or',f.r('bl',128+8*page),f.c(flags));f.write('bt',PAGE+8*slot,value)
 f.ret(f.c(0));f.block('forward','status:u64');f.ret('status')
 for name,errno in [('invalid',22),('protocol',71),('busy',16)]:
  f.block(name);f.ret(f.c((-errno)%(1<<64)))
 parts.append(f.end())
 f=Function('xt_lease','lease:readbuf','bool','read,trap')
 fixed={0:MAGIC,8:1,16:8,24:PAGE,64:1,72:4,80:LOW,88:HIGH,96:1,104:0,112:0,120:0}
 tests=[f.eq(f.r('lease',at),f.c(value)) for at,value in fixed.items()]
 used=f.r('lease',32);arenas=f.r('lease',40);before=f.r('lease',48);after=f.r('lease',56)
 tests.extend([f.op('bool','compare.ge',used,f.c(32)),f.op('bool','compare.le',used,f.c(PAGE)),
               f.op('bool','compare.gt',arenas,f.c(0)),f.op('bool','compare.le',arenas,f.c(512)),
               f.op('bool','compare.ge',before,f.c(8)),f.eq(after,f.op('u64','int.sub.wrap',before,f.c(8)))])
 pages=[]
 for index in range(8):
  pa=f.r('lease',128+8*index)
  tests.extend([f.op('bool','compare.ge',pa,f.c(LOW)),f.op('bool','compare.le',pa,f.c(HIGH-PAGE)),
    f.eq(f.op('u64','bit.and',pa,f.c(PAGE-1)),f.c(0)),
    f.op('bool','compare.lt',f.r('lease',192+8*index),arenas)])
  tests.extend(f.op('bool','compare.ne',pa,earlier) for earlier in pages);pages.append(pa)
 f.ret(f.all(tests));parts.append(f.end())
 original=(ROOT/'src/disk_init_exec_frame_bind_v1.hepta').read_bytes();inverse={}
 for name in ('kb_read','kb_write'):
  raw=function(original,name);transformed=raw.replace(b'kb_',b'xt_')
  assert transformed.replace(b'xt_',b'kb_')==raw
  parts.append(transformed.decode());inverse[name]=sha(raw)
 source=''.join(parts).encode();names=set(re.findall(rb'^fn (\w+)\(',source,re.M))
 calls=set(re.findall(rb'"function":"(\w+)"',source))
 assert len(names)==4 and calls<=names and b'\nimport ' not in source and b'x86.' not in source
 for name in names:
  body=function(source,name.decode()).decode();blocks=re.findall(r'^block (\w+)\(',body,re.M);edges={}
  for block in blocks:
   section=re.search(r'^block '+block+r'\([^\n]*\)\n([\s\S]*?)(?=^block |^end\n)',body,re.M).group(1)
   edges[block]=re.findall(r'^\s*(?:jump|branch \w+) (\w+)\(',section,re.M)
   edges[block]+=re.findall(r'^\s*branch \w+ \w+\([^)]*\) (\w+)\(',section,re.M)
  seen=set();pending=['start']
  while pending:
   block=pending.pop()
   if block in seen:continue
   assert block in edges;seen.add(block);pending.extend(edges[block])
  assert seen==set(blocks),(name,set(blocks)-seen)
 contract=dict(schema='heptakernel.disk-init-exec-shadow-tables-abi.v1',
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),profile='hepta.hia.program.disjoint.v1',
  export=EXPORT,parameters=['u64','readbuf','mutbuf'],result='u64',machine_argument_words=5,
  effects=['read','write','trap'],exact_root_bytes=[LEASE_BYTES,TABLE_BYTES],original_sources=PINS,
  exact_inverse_helpers=inverse,ordinary_imports=[],current_status_width=64,
  current_status='complete actual return from native_disk_init_exec_joint_reserve_v1',
  output_regions=dict(shadow_pd=[0,PAGE],shadow_pt=[PAGE,PAGE]),
  required_lease=dict(magic='HKXJS001',version=1,page_count=8,purpose=4,phase=1,
    physical_pages_offset=128,arena_indices_offset=192,all_pages_aligned_distinct=True),
  entries=[dict(table='pd',slot=0,lease_page_index=7,flags=7)]+[
    dict(table='pt',slot=slot,lease_page_index=page,flags=flags) for slot,page,flags in PT_ENTRIES],
  all_other_entries_zero=True,guard_pt_slots=[1,3],old_anonymous_pd_slot1_zero=True,
  candidate_parent=dict(name='PDPT[1]',new_lease_page_index=6,flags=7,
    virtual_span=[1073741824,2147483648],shared_high_alias_span=[18446603337294938112,18446603338368679936],
    parent_modified_by_this_function=False),
  preconditions=[
   'The scalar is the complete actual current joint reserve return, never a saved status or a receipt-derived result.',
   'Lease is the unique authoritative joint owner allocation, stable and resident with no interfering writer.',
   'Lease and private table output are disjoint; caller keeps continuous exclusive ownership through later checks and terminal use.',
   'A byte-valid receipt or copied receipt is not allocator provenance or a second ownership capability.',
   'The future caller must replay the original allocator and perform the joint handoff against current official metadata.',
   'The future terminal must validate physical roots and current topology, materialize the bytes, reconcile old ownership and context, and provide CPU/DMA exclusion and TLB sequencing.'],
  guarantees=dict(invalid_extent_zero_payload_access_and_writes=True,valid_extent_output_cleared_before_status=True,
   nonzero_status_zero_lease_payload_reads=True,negative_current_return_forwarded_unchanged=True,
   unexpected_positive_current_return_rejected=True,all_lease_bytes_unchanged=True,
   additional_ready_authority=False,exact_complete_two_page_output=True),
  failures=dict(invalid_extent_or_lease_geometry=-22,unexpected_positive_current_status=-71,non_private_phase=-16),
  original_pmm_replay_required=True,physical_frame_access=False,hardware_publications=0,
  native_subject_executions=0,guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,
  full_linux_acceptance='HOLD')
 return source,(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
 source,abi=compose()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),functions=4,
  external_imports=0,exact_inverse_helpers=2,native_subject_executions=0,guest_executions=0),sort_keys=True))
if __name__=='__main__':main()
