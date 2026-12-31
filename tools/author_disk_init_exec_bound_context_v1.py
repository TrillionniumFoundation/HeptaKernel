#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the canonical live-context boundary with complete private exec binding checks."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_bound_context_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-bound-context-v1-abi.json'
BINDER=ROOT/'src/disk_init_exec_frame_bind_v1.hepta'
PINS={
 'src/disk_init_exec_frame_bind_v1.hepta':'2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549',
 'src/disk_init_exec_path_reserve_v1.hepta':'38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292',
 'compatibility/disk-init-exec-path-reserve-v1-abi.json':'f56ed4215e8c74e64666cb39f75283019501d7e0bc3102da9f2cca3e3ffb1778',
 'src/disk_init_exec_live_context_v1.hepta':'a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e',
 'compatibility/disk-init-exec-live-context-v1-abi.json':'40b2ab19ad5349bac6376b314c00cec0cb4d2e91ce69860b8ef84fffdcd66721'}
EXPORT='native_disk_init_exec_bound_context_v1'
LIVE_EXPORT='native_disk_init_exec_live_context_v1'
LIVE_SOURCE=ROOT/'src/disk_init_exec_live_context_v1.hepta'
IMPORT='import '+LIVE_EXPORT+'(u64,readbuf,readbuf) -> (u64) effects(read,trap)\n'
CONTEXT_BYTES=122880
WORK_BYTES=522800
PACKET_AT=132096
PACKET_BYTES=390704
BEFORE_CONTEXT=144320
AFTER_CONTEXT=267200
LEASE_BYTES=20480
BIND_AT=20480
RECORDS=20736
PAGES=24576
BEFORE_META=12288
AFTER_META=16384
BOUND_BEFORE=49152
BOUND_AFTER=53248
REPORT_AT=57344
HELPERS=('xb_packet','xb_lease','kb_bindings','kb_context_preserved','kb_canonical',
         'kb_frame_valid','kb_nonblock','kb_match','kb_zero','kb_read')
PAGE_SOURCES=(74784,49536,53632,57728,61824,65920)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def function(raw,name):
 result=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M)
 assert len(result)==1,name
 return result[0]
class Function:
 def __init__(self,name,args,result):
  self.lines=[f'fn {name}({args}) -> ({result}) effects(read,trap) entry(start)',
              f'block start({args})'];self.counter=0
 def emit(self,line):self.lines.append(line)
 def v(self,kind,expression):
  self.counter+=1;name=f'ec_v{self.counter}';self.emit(f'  {name}:{kind} = {expression}');return name
 def c(self,value,kind='u64'):
  return self.v(kind,'const() '+json.dumps(dict(value=value),separators=(',',':')))
 def op(self,kind,name,*args):return self.v(kind,name+'('+','.join(args)+')')
 def call(self,kind,name,*args):
  return self.v(kind,'call('+','.join(args)+') '+json.dumps(dict(function=name),separators=(',',':')))
 def r(self,root,offset):return self.call('u64','eck_read',root,self.c(offset))
 def eq(self,left,right):return self.op('bool','compare.eq',left,right)
 def all(self,tests):
  result=self.c(True,'bool')
  for value in tests:result=self.op('bool','bool.and',result,value)
  return result
 def view(self,root,offset,count):
  return self.op('readbuf','borrow.read_range',root,self.c(offset,'usize'),self.c(count,'usize'))
 def end_view(self,view):self.emit(f'  _ = loan.end({view})')
 def match(self,root,left,right,count):
  return self.call('bool','eck_match',root,self.c(left),self.c(right),self.c(count))
 def cross(self,left,offset_left,right,offset_right,count):
  a=self.view(left,offset_left,count);b=self.view(right,offset_right,count)
  result=self.call('bool','ect_equal',a,b)
  self.end_view(b);self.end_view(a)
  return result
 def block(self,name,args=''):self.emit(f'block {name}({args})')
 def ret(self,value):self.emit(f'  ret({value})')
 def end(self):return '\n'.join(self.lines+['end'])+'\n'
def compose():
 for path,expected in PINS.items():assert sha((ROOT/path).read_bytes())==expected,path
 original=BINDER.read_bytes()
 parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+EXPORT+')\n',IMPORT]
 def add(fn):parts.append(fn.end())
 f=Function(EXPORT,'caller_status:u64,context:readbuf,workspace:readbuf','u64')
 current=f.call('u64',LIVE_EXPORT,'caller_status','context','workspace')
 valid=f.eq(current,f.c(0))
 f.emit(f'  branch {valid} lease(context,workspace) forward({current})')
 f.block('lease','lc:readbuf,lw:readbuf')
 lease=f.view('lw',0,LEASE_BYTES);valid=f.call('bool','ecb_lease',lease);f.end_view(lease)
 f.emit(f'  branch {valid} packet(lc,lw) invalid()')
 f.block('packet','xc:readbuf,xw:readbuf')
 packet=f.view('xw',PACKET_AT,PACKET_BYTES);valid=f.call('bool','ecb_packet',packet);f.end_view(packet)
 f.emit(f'  branch {valid} binding(xc,xw) malformed()')
 f.block('binding','bc:readbuf,bw:readbuf')
 valid=f.all([f.call('bool','ect_binding','bw'),f.call('bool','ect_observation','bw')])
 f.emit(f'  branch {valid} yes() malformed()')
 f.block('yes');f.ret(f.c(0))
 f.block('forward','code:u64');f.ret('code')
 for name,errno in [('invalid',22),('malformed',5)]:
  f.block(name);f.ret(f.c((-errno)%(1<<64)))
 add(f)
 f=Function('ect_observation','w:readbuf','bool')
 fixed={0:int.from_bytes(b'HKXTC001','little'),8:1,16:7,24:0,32:0,40:0,48:(1<<64)-1,56:0}
 tests=[f.eq(f.r('w',REPORT_AT+at),f.c(value)) for at,value in fixed.items()]
 for at in [123040,131912]:tests.append(f.eq(f.r('w',at),f.c(0)))
 f.ret(f.all(tests));add(f)
 f=Function('ect_binding','w:readbuf','bool')
 fixed={0:int.from_bytes(b'HKXFB001','little'),8:1,16:57344,24:PACKET_BYTES,32:LEASE_BYTES,
        40:36864,48:6,56:4096,64:1,72:0,80:0,168:RECORDS,176:PAGES,
        184:BOUND_BEFORE,192:BOUND_AFTER,200:BEFORE_META,208:AFTER_META,
        216:0,224:1,232:0,240:0,248:0}
 tests=[f.eq(f.r('w',BIND_AT+at),f.c(value)) for at,value in fixed.items()]
 for target,source in [(88,32),(96,40),(104,48),(112,56)]:
  tests.append(f.eq(f.r('w',BIND_AT+target),f.r('w',source)))
 for target,source in [(120,48),(128,56),(136,64),(144,72),(152,80),(160,88)]:
  tests.append(f.eq(f.r('w',BIND_AT+target),f.r('w',PACKET_AT+source)))
 for index,source in enumerate(PAGE_SOURCES):
  for field,value in [(0,f.c(index)),(8,f.r('w',128+8*index)),
                      (16,f.c(source)),(24,f.c(PAGES+4096*index))]:
   tests.append(f.eq(f.r('w',RECORDS+32*index+field),value))
  tests.append(f.match('w',PAGES+4096*index,PACKET_AT+source,4096))
 tests.append(f.call('bool','eck_zero','w',f.c(RECORDS+192),f.c(PAGES-RECORDS-192)))
 for left,right in [(BOUND_BEFORE,BEFORE_META),(BOUND_AFTER,AFTER_META),
                    (PACKET_AT+BEFORE_CONTEXT+4096,BEFORE_META)]:
  tests.append(f.match('w',left,right,4096))
 f.ret(f.all(tests));add(f)
 inverse={}
 for name in HELPERS:
  raw=function(original,name)
  transformed=raw.replace(b'xb_',b'ecb_').replace(b'kb_',b'eck_')
  assert transformed.replace(b'ecb_',b'xb_').replace(b'eck_',b'kb_')==raw
  assert b'mutbuf' not in transformed and b'effects(read,trap)' in transformed
  parts.append(transformed.decode());inverse[name]=sha(raw)
 source=''.join(parts).encode()
 assert all(value not in source for value in [b'mutbuf',b'buffer.store',b'buffer.fill',b'x86.'])
 assert source.count(b'\nimport ')==1 and IMPORT.encode() in source
 names=set(re.findall(rb'^fn (\w+)\(',source,re.M))
 calls=set(re.findall(rb'"function":"(\w+)"',source))
 assert calls<=names|{LIVE_EXPORT.encode()} and len(names)==13
 for name in names:
  body=function(source,name.decode()).decode()
  blocks=re.findall(r'^block (\w+)\(',body,re.M);edges={}
  for block in blocks:
   section=re.search(r'^block '+block+r'\([^\n]*\)\n([\s\S]*?)(?=^block |^end\n)',body,re.M).group(1)
   edges[block]=re.findall(r'^\s*(?:jump|branch \w+) (\w+)\(',section,re.M)
   edges[block]+=re.findall(r'^\s*branch \w+ \w+\([^)]*\) (\w+)\(',section,re.M)
  seen=set();queue=['start']
  while queue:
   block=queue.pop()
   if block in seen:continue
   assert block in edges
   seen.add(block);queue.extend(edges[block])
  assert seen==set(blocks),(name,set(blocks)-seen)
 contract=dict(schema='heptakernel.disk-init-exec-bound-context-abi.v1',source=str(SOURCE.relative_to(ROOT)),
  source_sha256=sha(source),profile='hepta.hia.program.disjoint.v1',export=EXPORT,
  parameters=['u64','readbuf','readbuf'],result='u64',machine_argument_words=5,effects=['read','trap'],
  exact_root_bytes=[CONTEXT_BYTES,WORK_BYTES],current_status_argument='complete actual caller return consumed by canonical live-context provider',
  ordinary_import=dict(export=LIVE_EXPORT,source='src/disk_init_exec_live_context_v1.hepta',
   source_sha256=PINS['src/disk_init_exec_live_context_v1.hepta'],parameters=['u64','readbuf','readbuf'],
   result='u64',effects=['read','trap'],machine_argument_words=5,current_return_forwarded_unchanged=True),
  original_sources=PINS,retained_helpers_inverse_sha256=inverse,
  context_comparison=[dict(live=[0,4096],workspace=[PACKET_AT+BEFORE_CONTEXT,4096],role='original before context'),
                      dict(live=[4096,4096],workspace=[AFTER_META,4096],role='authoritative lease after metadata'),
                      dict(live=[8192,CONTEXT_BYTES-8192],workspace=[PACKET_AT+BEFORE_CONTEXT+8192,CONTEXT_BYTES-8192],role='original before context')],
  packet_old_pmm_must_equal_lease_before=True,bound_pmm_copies_must_equal_unique_lease=True,
  all_bound_page_bytes_and_records_checked=True,entire_binder_header_and_padding_checked=True,
  capture_ready_must_be_retired=True,current_observation_mask=7,all_current_record_statuses_checked=True,
  packet_before_after_unchanged_ranges=[[0,70112],[70880,8232],[79136,39904],[119104,3776]],
  preconditions=[
   'The scalar is the complete current return from native_disk_init_exec_path_reserve_v1, never inferred from READY or a saved status.',
   'Workspace is the same unique allocation directly written by that caller and still owns the sole authoritative PRIVATE_READY lease.',
   'Actual live context and private workspace are resident, stable, disjoint read-only views under the same exclusive nonreentrant BSP interval.',
   'Original admitted pool provenance, allocator ownership, no interfering CPU/DMA writers and protected immutable code remain caller obligations.',
   'This check and the future original handoff/terminal require continuous exclusion; a successful observation is not an enduring authorization.'],
  guarantees=dict(invalid_extents_zero_payload_access=True,nonzero_current_status_consumed_full_width_before_payload=True,
   canonical_nonzero_return_forwarded_unchanged=True,canonical_provider_called_once=True,
   all_paths_zero_writes=True,all_paths_preserve_lease=True,all_loans_end=True,
   original_packet_consistency_helpers_retained=True,full_live_context_checked=True,
   official_metadata_compared_to_authoritative_after_snapshot=True,packet_after_context_not_published=True),
  failures=dict(invalid_shape_or_remaining_lease_geometry=-22,non_private_lease=-16,
   changed_live_context=-11,unexpected_positive_current_status=-71,invalid_packet_binding_or_observation=-5),
  original_pmm_replay_handoff_required=True,shadow_table_owner='SEPARATE_AND_UNIMPLEMENTED',
  no_physical_materialization=True,hardware_publications=0,subject_executions=0,guest_executions=0,
  runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')
 return source,(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true')
 args=parser.parse_args();source,abi=compose()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),functions=13,
  exact_inverse_helpers=len(HELPERS),external_imports=1,mutable_descriptors=0,subject_executions=0,guest_executions=0),sort_keys=True))
if __name__=='__main__':main()
