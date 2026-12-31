#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose joint current-context admission with complete eight-page binding checks."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_joint_bound_context_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-joint-bound-context-v1-abi.json'
BINDER=ROOT/'src/disk_init_exec_joint_bind_v1.hepta'
LIVE_SOURCE=ROOT/'src/disk_init_exec_joint_live_context_v1.hepta'
EXPORT='native_disk_init_exec_joint_bound_context_v1'
LIVE_EXPORT='native_disk_init_exec_joint_live_context_v1'
PINS={
 'tools/author_disk_init_exec_bound_context_v1.py':'026147cfd07cc2004dd8e89b30eb5bd16e1deb9b4308451acc64878c3524eb92',
 'src/disk_init_exec_joint_bind_v1.hepta':'0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f',
 'compatibility/disk-init-exec-joint-bind-v1-abi.json':'21a7f6517617592cdbf316769163b0af29878ed20f062774e1761764ee4b4955',
 'src/disk_init_exec_joint_live_context_v1.hepta':'ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3',
 'compatibility/disk-init-exec-joint-live-context-v1-abi.json':'2ee999141b3e783faf4b296a9de832d8e9bd98eb7c6c5d0ff0445888fcfe0fb8'}
CONTEXT_BYTES=122880
WORK_BYTES=522800
PACKET_AT=132096
PACKET_BYTES=390704
BEFORE_CONTEXT=144320
AFTER_CONTEXT=267200
LEASE_BYTES=20480
BIND_AT=20480
BUNDLE_BYTES=65536
RECORDS=20736
PAGES=24576
TABLES=49152
BEFORE_META=12288
AFTER_META=16384
BOUND_BEFORE=57344
BOUND_AFTER=61440
REPORT_AT=65536
PAGE_SOURCES=(74784,49536,53632,57728,61824,65920)
GENERATED_TAGS=((1<<64)-1,(1<<64)-2)
HELPERS=('jb_lease','jb_packet','jb_tables','jk_bindings','jk_context_preserved','jk_canonical',
         'jk_frame_valid','jk_nonblock','jk_match','jk_zero','jk_read')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def function(raw,name):
 found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M);assert len(found)==1,name
 return found[0]
def compose():
 for path,expected in PINS.items():assert sha((ROOT/path).read_bytes())==expected,path
 spec=importlib.util.spec_from_file_location('bound_context_author_class',ROOT/'tools/author_disk_init_exec_bound_context_v1.py')
 parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent);Function=parent.Function
 binder=json.loads((ROOT/'compatibility/disk-init-exec-joint-bind-v1-abi.json').read_text())
 assert binder['exact_descriptor_bytes']==[PACKET_BYTES,BUNDLE_BYTES]
 assert binder['regions']['shadow_user_pd']==[TABLES,4096]
 assert binder['regions']['bound_before_snapshot']==[BOUND_BEFORE,4096]
 assert binder['regions']['bound_after_snapshot']==[BOUND_AFTER,4096]
 assert binder['generated_page_record_tags']==list(GENERATED_TAGS)
 parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+EXPORT+')\n',
        'import '+LIVE_EXPORT+'(u64,readbuf,readbuf) -> (u64) effects(read,trap)\n']
 def add(fn):parts.append(fn.end())
 f=Function(EXPORT,'caller_status:u64,context:readbuf,workspace:readbuf','u64')
 current=f.call('u64',LIVE_EXPORT,'caller_status','context','workspace')
 valid=f.eq(current,f.c(0));f.emit(f'  branch {valid} lease(context,workspace) forward({current})')
 f.block('lease','lc:readbuf,lw:readbuf')
 lease=f.view('lw',0,LEASE_BYTES);valid=f.call('bool','ecb_lease',lease);f.end_view(lease)
 f.emit(f'  branch {valid} packet(lc,lw) invalid()')
 f.block('packet','pc:readbuf,pw:readbuf')
 packet=f.view('pw',PACKET_AT,PACKET_BYTES);valid=f.call('bool','ecb_packet',packet);f.end_view(packet)
 f.emit(f'  branch {valid} binding(pc,pw) malformed()')
 f.block('binding','bc:readbuf,bw:readbuf')
 valid=f.all([f.call('bool','ejb_binding','bw'),f.call('bool','ejb_observation','bw')])
 f.emit(f'  branch {valid} yes() malformed()')
 f.block('yes');f.ret(f.c(0));f.block('forward','code:u64');f.ret('code')
 for name,errno in [('invalid',22),('malformed',5)]:
  f.block(name);f.ret(f.c((-errno)%(1<<64)))
 add(f)
 f=Function('ejb_observation','w:readbuf','bool')
 fixed={0:int.from_bytes(b'HKXTC001','little'),8:1,16:7,24:0,32:0,40:0,48:(1<<64)-1,56:0}
 tests=[f.eq(f.r('w',REPORT_AT+at),f.c(value)) for at,value in fixed.items()]
 for at in [123040,131912]:tests.append(f.eq(f.r('w',at),f.c(0)))
 f.ret(f.all(tests));add(f)
 f=Function('ejb_binding','w:readbuf','bool')
 fixed={0:int.from_bytes(b'HKXJB001','little'),8:1,16:BUNDLE_BYTES,24:PACKET_BYTES,32:LEASE_BYTES,
        40:BUNDLE_BYTES-BIND_AT,48:8,56:4096,64:1,72:0,80:0,168:RECORDS,176:PAGES,
        184:BOUND_BEFORE,192:BOUND_AFTER,200:BEFORE_META,208:AFTER_META,
        216:0,224:1,232:6,240:2,248:0}
 tests=[f.eq(f.r('w',BIND_AT+at),f.c(value)) for at,value in fixed.items()]
 for target,source in [(88,32),(96,40),(104,48),(112,56)]:
  tests.append(f.eq(f.r('w',BIND_AT+target),f.r('w',source)))
 for target,source in [(120,48),(128,56),(136,64),(144,72),(152,80),(160,88)]:
  tests.append(f.eq(f.r('w',BIND_AT+target),f.r('w',PACKET_AT+source)))
 for index,source in enumerate(PAGE_SOURCES+GENERATED_TAGS):
  for field,value in [(0,f.c(index)),(8,f.r('w',128+8*index)),
                      (16,f.c(source)),(24,f.c(PAGES+4096*index))]:
   tests.append(f.eq(f.r('w',RECORDS+32*index+field),value))
  if index<6:tests.append(f.match('w',PAGES+4096*index,PACKET_AT+source,4096))
 lease=f.view('w',0,LEASE_BYTES);tables=f.view('w',TABLES,8192)
 tests.append(f.call('bool','ecb_tables',lease,tables));f.end_view(tables);f.end_view(lease)
 tests.append(f.call('bool','eck_zero','w',f.c(RECORDS+256),f.c(PAGES-RECORDS-256)))
 for left,right in [(BOUND_BEFORE,BEFORE_META),(BOUND_AFTER,AFTER_META),
                    (PACKET_AT+BEFORE_CONTEXT+4096,BEFORE_META)]:
  tests.append(f.match('w',left,right,4096))
 f.ret(f.all(tests));add(f)
 original=BINDER.read_bytes();inverse={}
 for name in HELPERS:
  raw=function(original,name);new=raw.replace(b'jb_',b'ecb_').replace(b'jk_',b'eck_')
  assert new.replace(b'ecb_',b'jb_').replace(b'eck_',b'jk_')==raw
  assert b'mutbuf' not in new and b'effects(read,trap)' in new
  parts.append(new.decode());inverse[name]=sha(raw)
 source=''.join(parts).encode()
 names=set(re.findall(rb'^fn (\w+)\(',source,re.M));calls=set(re.findall(rb'"function":"(\w+)"',source))
 assert len(names)==14 and calls<=names|{LIVE_EXPORT.encode()} and source.count(b'\nimport ')==1
 assert all(token not in source for token in [b'mutbuf',b'buffer.store',b'buffer.fill',b'x86.'])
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
 contract=dict(schema='heptakernel.disk-init-exec-joint-bound-context-abi.v1',
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),profile='hepta.hia.program.disjoint.v1',
  export=EXPORT,parameters=['u64','readbuf','readbuf'],result='u64',machine_argument_words=5,effects=['read','trap'],
  exact_root_bytes=[CONTEXT_BYTES,WORK_BYTES],original_sources=PINS,functions=14,
  ordinary_import=dict(name=LIVE_EXPORT,parameters=['u64','readbuf','readbuf'],result='u64',
   machine_argument_words=5,effects=['read','trap'],source_sha256=PINS['src/disk_init_exec_joint_live_context_v1.hepta']),
  exact_inverse_helpers=inverse,canonical_provider_called_once=True,canonical_nonzero_return_forwarded_unchanged=True,
  exact_joint_geometry=True,complete_256_byte_header=True,complete_eight_records=True,
  complete_six_packet_pages=True,complete_8192_shadow_table_bytes=True,all_padding_checked=True,
  generated_record_tags=list(GENERATED_TAGS),generated_tags_dereferenced=False,
  authoritative_lease_preserved=True,full_before_after_copies_checked=True,
  full_packet_before_pmm_checked=True,exact_current_observation_checked=True,capture_readies_retired=True,
  current_caller='native_disk_init_exec_joint_path_reserve_v1',report_at=REPORT_AT,
  preconditions=[
   'The scalar and both roots come from the same actual current joint pathname prepare/reserve/bind call.',
   'The workspace is the original unique authoritative eight-frame PRIVATE_READY allocation under continuous exclusive nonreentrant ownership.',
   'The resident, stable, disjoint roots have no interfering CPU/DMA writer; the observed success is not an enduring authorization.',
   'The admitted pool and official PMM provenance remain caller-authenticated inputs. Copies of valid receipt bytes do not create a new authority.',
   'The future terminal must invoke the original joint owner replay/handoff and own all later failures, physical materialization, topology, TLB, old-resource and syscall-frame obligations.'],
  failures=dict(canonical_provider_forwarded=True,invalid_remaining_joint_lease_geometry=-22,
   invalid_remaining_packet_or_binding_or_observation=-5),
  all_paths_zero_writes=True,all_loans_end=True,original_handoff_required=True,
  physical_provenance_proven=False,physical_frame_accesses=0,hardware_publications=0,subject_executions=0,
  guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')
 return source,(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
 source,abi=compose()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),functions=14,
  exact_inverse_helpers=11,ordinary_imports=1,mutable_descriptors=0,subject_executions=0,guest_executions=0),sort_keys=True))
if __name__=='__main__':main()
