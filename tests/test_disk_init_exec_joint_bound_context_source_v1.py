#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret joint current-context and eight-page checks on actual caller-produced roots."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
ROOT=Path(__file__).resolve().parents[1]
def guard(event,args):
 if event in ('subprocess.Popen','os.system','os.posix_spawn','ctypes.dlopen','ctypes.dlsym') or event.startswith('socket.'):
  raise RuntimeError('source/data check forbids '+event)
sys.addaudithook(guard)
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value
author=module('joint_bound_context_author',ROOT/'tools/author_disk_init_exec_joint_bound_context_v1.py')
producer=module('joint_bound_context_producer',ROOT/'tests/test_disk_init_exec_joint_path_reserve_source_v1.py')
model=producer.model
BOUND=author.SOURCE.read_bytes()
CANONICAL=author.LIVE_SOURCE.read_bytes()
SOURCE=BOUND+CANONICAL
sha=lambda raw:hashlib.sha256(raw).hexdigest()
NEG=model.NEG
class GateVM(model.SourceInterpreter):
 def __init__(self,pair,source,caller_status):
  super().__init__(source=source);self.pair=pair;self.caller_status=caller_status;self.canonical_calls=[]
 def run(self,name,args):
  if name!=author.LIVE_EXPORT:return super().run(name,args)
  assert len(args)==3 and args[0]==self.caller_status
  for view,original in zip(args[1:],self.pair,strict=True):
   assert view.storage is original.storage and view.start==0 and view.size==original.size and not view.writable
  row=dict(status_argument=args[0],context_bytes=args[1].size,workspace_bytes=args[2].size)
  self.canonical_calls.append(row)
  result=super().run(name,args);row['return']=result
  return result
RESULTS=[]
def retain_roots(path,roots,suffix):
 for root in roots:(path/(root.storage.name+'.'+suffix)).write_bytes(bytes(root.storage.data))
def make_producer(out):
 buffers,origin=producer.roots();before=tuple(bytes(v.storage.data) for v in buffers)
 dest=out/'actual-caller-fixture';dest.mkdir();retain_roots(dest,buffers,'before')
 model.WRITE_CLOCK=0;vm=producer.VM(buffers)
 status=producer.execute(vm,'reserve',buffers)
 producer.verify(vm,buffers,before,origin,status,0,'success',{})
 retain_roots(dest,buffers,'after')
 record=dict(status='PASS',current_caller_return=status,original_pmm_interpreted_calls=vm.provider_calls,
  events=vm.events,instructions=vm.instructions,prepare_boundary_model=True,privileged_prepare_executed=False,
  roots=[dict(name=v.storage.name,ordered_writes=v.storage.writes,reads=v.storage.reads) for v in buffers],
  source_sha256=sha(producer.SOURCE),subject_executions=0,guest_executions=0)
 (dest/'trace.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
 return buffers[1:],status,record
def cloned(pair):
 return tuple(model.root(bytes(v.storage.data),v.storage.name,True) for v in pair)
def flip(pair,index,offset):
 pair=cloned(pair);pair[index].storage.data[offset]^=1;return pair
def setword(pair,index,offset,value):
 pair=cloned(pair);model.put(pair[index].storage.data,offset,value);return pair
def changed_extent(pair,index,delta):
 pair=cloned(pair);data=bytes(pair[index].storage.data)
 data=data[:len(data)+delta] if delta<0 else data+bytes(delta)
 result=list(pair);result[index]=model.root(data,pair[index].storage.name,True);return tuple(result)
def run_case(out,label,pair,expected=0,caller_status=0,source=SOURCE,
             no_payload=False,full_live_read=False,control_error=None,same_current_allocation=False):
 destination=out/label;destination.mkdir()
 before=tuple(bytes(v.storage.data) for v in pair)
 for v in pair:
  assert not v.storage.loans
  v.storage.reads=0;v.storage.writes.clear()
 model.WRITE_CLOCK=0
 retain_roots(destination,pair,'before')
 vm=GateVM(pair,source,caller_status)
 views=[v.borrow(0,v.size,False) for v in pair]
 result=None;failure=None;detected=False
 try:
  result=vm.run(author.EXPORT,[caller_status,*views])
  assert result==expected,'current result mismatch'
  assert tuple(bytes(v.storage.data) for v in pair)==before,'root bytes changed'
  assert all(not v.storage.writes for v in pair),'readonly gate wrote bytes'
  assert not vm.provider_calls,'readonly gate invoked original PMM'
  assert len(vm.canonical_calls)==1,'canonical live-context call count'
  assert all(len(v.storage.loans)==1 for v in pair),'internal loan survived return'
  if no_payload:assert all(v.storage.reads==0 for v in pair),'refusal read payload'
  if full_live_read:assert pair[0].storage.reads==author.CONTEXT_BYTES,'live context coverage'
  if control_error is not None:raise RuntimeError('source control was not detected')
 except AssertionError as error:
  failure=str(error)
  if control_error is None:raise
  assert failure==control_error,'unexpected control failure: '+failure
  detected=True
 finally:
  for view in reversed(views):view.end()
  retain_roots(destination,pair,'after')
  record=dict(label=label,status=result,expected=expected,caller_status=caller_status,
   source_sha256=sha(source),source_control=control_error is not None,control_detected=detected,
   verification_error=failure,instructions=vm.instructions,
   current_caller_same_allocation=same_current_allocation,
   original_pmm_interpreted_calls=len(vm.provider_calls),canonical_calls=vm.canonical_calls,
   roots=[dict(name=v.storage.name,bytes=v.size,reads=v.storage.reads,ordered_writes=v.storage.writes,
               remaining_loans=len(v.storage.loans),sha256=sha(bytes(v.storage.data))) for v in pair],
   native_subject_executions=0,guest_executions=0,hardware_publications=0)
  (destination/'trace.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
  if source!=SOURCE:(destination/'source-control.hepta').write_bytes(source)
  if failure:(destination/'verification-error.txt').write_text(failure+'\n')
 assert tuple(bytes(v.storage.data) for v in pair)==before
 assert not any(v.storage.writes or v.storage.loans for v in pair)
 row={k:record[k] for k in ('label','status','expected','instructions','source_control','control_detected')}
 row['context_bytes_read']=pair[0].storage.reads
 RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--output',type=Path,required=True);parser.add_argument('--smoke',action='store_true')
 args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
 source,abi=author.compose();assert source==BOUND and abi==author.ABI.read_bytes()
 paths={Path(__file__).resolve(),Path(author.__file__),author.SOURCE,author.ABI,
  Path(producer.__file__),Path(producer.caller.__file__),Path(producer.binder.__file__),
  Path(model.__file__),Path(model.author.__file__),ROOT/'src/pmm_multi_arena.hepta',
  ROOT/'src/disk_init_user_memory_claim.hepta'}
 paths.update(ROOT/p for p in ('src/disk_init_exec_shadow_tables_v1.hepta',
  'compatibility/disk-init-exec-shadow-tables-v1-abi.json','tools/author_disk_init_exec_shadow_tables_v1.py',
  'tools/author_disk_init_exec_joint_bind_v1.py','tools/author_disk_init_exec_joint_frames_v1.py',
  'compatibility/disk-init-exec-joint-path-reserve-v1-abi.json','tools/author_disk_init_exec_joint_live_context_v1.py'))
 paths.update(ROOT/p for p in ('tests/test_disk_init_exec_frame_reserve_source_v1.py',
  'tools/author_disk_init_exec_frame_reserve_v1.py','tools/author_disk_init_exec_frame_bind_v1.py'))
 paths.update(ROOT/p for p in author.PINS)
 paths.update(ROOT/p for p in producer.caller.PINS)
 frozen={str(p.relative_to(ROOT)):p.read_bytes() for p in paths}
 for name,raw in sorted(frozen.items()):
  target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
 pair,current,fixture=make_producer(out)
 run_case(out,'positive-current-allocation',pair,caller_status=current,full_live_read=True,same_current_allocation=True)
 if not args.smoke:
  for index,name in enumerate(('context','workspace')):
   for delta in (-1,1):
    run_case(out,f'invalid-{name}-{delta}',changed_extent(pair,index,delta),expected=NEG(22),no_payload=True)
  for label,value in [('negative5',NEG(5)),('negative16',NEG(16)),('allones',(1<<64)-1),
                      ('positive1',1),('high32',1<<32),('high32low5',0x100000005)]:
   run_case(out,'current-status-'+label,cloned(pair),caller_status=value,expected=(value if value>=1<<63 else NEG(71)),no_payload=True)
  run_case(out,'shape-before-current-status',changed_extent(pair,0,-1),caller_status=NEG(5),expected=NEG(22),no_payload=True)
  for phase in (0,2):run_case(out,'lease-phase-'+str(phase),setword(pair,1,96,phase),expected=NEG(16))
  for label,offset in [('magic',0),('count',16),('alignment',128)]:
   run_case(out,'lease-'+label,flip(pair,1,offset),expected=NEG(22) if label=='alignment' else NEG(5))
  for label,offset in [('ready',author.PACKET_AT),('after-pmm',author.PACKET_AT+author.AFTER_CONTEXT+4096)]:
   run_case(out,'packet-'+label,flip(pair,1,offset),expected=NEG(5))
  for label,offset in [
   ('header-version',author.BIND_AT+8),('header-reserved',author.BIND_AT+248),
   ('header-current-status-high32',author.BIND_AT+72+4),
   ('old-pin',author.BIND_AT+120),('new-pin',author.BIND_AT+128),
   ('record-physical-address',author.RECORDS+8),('record-source-offset',author.RECORDS+16),
   ('padding-last',author.PAGES-1),('bound-before-capacity-tail',author.BOUND_BEFORE+4095),
   ('bound-after-capacity-tail',author.BOUND_AFTER+4095),
   ('lease-before-capacity-tail',author.BEFORE_META+4095),
   ('observation-called-mask',author.REPORT_AT+16),
   ('observation-current-status-high32',author.REPORT_AT+24+4),
   ('observation-abort-uncalled',author.REPORT_AT+48),
   ('capture-ready-a',123040),('capture-ready-b',131912)]:
   run_case(out,'binding-'+label,flip(pair,1,offset),expected=NEG(5))
  for i in range(8):
   run_case(out,'bound-page-'+str(i),flip(pair,1,author.PAGES+4096*i+4095),expected=NEG(5))
  for label,at in [('data-count',232),('shadow-count',240)]:
   run_case(out,'joint-header-'+label,flip(pair,1,author.BIND_AT+at),expected=NEG(5))
  for index in range(8):
   for field,label in [(0,'index'),(8,'physical'),(16,'source-tag'),(24,'destination')]:
    run_case(out,f'joint-record-{index}-{label}',flip(pair,1,author.RECORDS+32*index+field),expected=NEG(5))
  for at in (0,4096,4112,4128,4136,4144,4152):
   run_case(out,'joint-table-entry-'+str(at),flip(pair,1,author.TABLES+at),expected=NEG(5))
  for at in (8,4095,4104,4120,4160,8191):
   run_case(out,'joint-table-zero-'+str(at),flip(pair,1,author.TABLES+at),expected=NEG(5))
  for index in (6,7):
   run_case(out,'joint-shadow-alignment-'+str(index),flip(pair,1,128+8*index),expected=NEG(22))
   run_case(out,'joint-shadow-arena-'+str(index),setword(pair,1,192+8*index,(1<<64)-1),expected=NEG(22))
  for label,offset in [('prefix',0),('pmm-used',4096),('pmm-capacity-tail',8191),
                       ('pool',40960),('fd',70112),('pin',79112),('nonblock',119040),('tail',122879)]:
   run_case(out,'live-'+label,flip(pair,0,offset),expected=NEG(11))
  restored_old=cloned(pair)
  restored_old[0].storage.data[4096:8192]=pair[1].storage.data[author.BEFORE_META:author.BEFORE_META+4096]
  run_case(out,'live-old-pmm-would-discard-new-reservation',restored_old,expected=NEG(11))
  copied_after=cloned(pair);at=author.PACKET_AT+author.AFTER_CONTEXT
  copied_after[0].storage.data[:]=pair[1].storage.data[at:at+author.CONTEXT_BYTES]
  run_case(out,'live-whole-old-packet-after-copy',copied_after,expected=NEG(11))
  live=author.function(CANONICAL,'ejv_current')
  always=b'fn ejv_current(c:readbuf,w:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(c:readbuf,w:readbuf)\n  yes:bool = const() {"value":true}\n  ret(yes)\nend\n'
  assert CANONICAL.count(live)==1
  mutant=BOUND+CANONICAL.replace(live,always,1)
  run_case(out,'control-skip-canonical-freshness',flip(pair,0,8191),expected=NEG(11),
           source=mutant,control_error='current result mismatch')
  needle=b'const() {"value":16384}'
  assert live.count(needle)==1
  wrong=live.replace(needle,('const() {"value":'+str(author.PACKET_AT+author.BEFORE_CONTEXT+4096)+'}').encode(),1)
  mutant=BOUND+CANONICAL.replace(live,wrong,1)
  run_case(out,'control-use-old-pmm-snapshot',cloned(pair),source=mutant,control_error='current result mismatch')
  call=re.findall(rb'^  \w+:u64 = call\([^\n]+\) \{"function":"native_disk_init_exec_joint_live_context_v1"\}\n',BOUND,re.M)
  assert len(call)==1
  replacement=re.sub(rb'call\([^\n]+\) \{"function":"native_disk_init_exec_joint_live_context_v1"\}',b'const() {"value":0}',call[0])
  mutant=BOUND.replace(call[0],replacement,1)+CANONICAL
  run_case(out,'control-skip-canonical-current-return',cloned(pair),caller_status=1<<32,expected=NEG(71),
           source=mutant,control_error='current result mismatch')
  binding=re.findall(rb'^  \w+:bool = call\(bw\) \{"function":"ejb_binding"\}\n',BOUND,re.M)
  assert len(binding)==1
  mutant=BOUND.replace(binding[0],re.sub(rb'call\(bw\) \{"function":"ejb_binding"\}',
                         b'const() {"value":true}',binding[0]),1)+CANONICAL
  run_case(out,'control-skip-bound-plan',flip(pair,1,author.PAGES+4095),expected=NEG(5),
           source=mutant,control_error='current result mismatch')
  tables=author.function(BOUND,'ecb_tables')
  always_tables=b'fn ecb_tables(lease:readbuf,tables:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(lease:readbuf,tables:readbuf)\n  yes:bool = const() {"value":true}\n  ret(yes)\nend\n'
  mutant=BOUND.replace(tables,always_tables,1)+CANONICAL
  run_case(out,'control-skip-complete-shadow-tables',flip(pair,1,author.TABLES+4104),expected=NEG(5),
           source=mutant,control_error='current result mismatch')
 assert all((ROOT/name).read_bytes()==raw for name,raw in frozen.items()),'input source changed'
 result=dict(schema='heptakernel.disk-init-exec-joint-bound-context-source-data.v1',status='PASS',
  source_sha256=sha(BOUND),source_bytes=len(BOUND),canonical_source_sha256=sha(CANONICAL),
  combined_interpreted_source_sha256=sha(SOURCE),canonical_provider_called_once_per_fixed_case=True,smoke=args.smoke,cases=len(RESULTS),
  fixed_source_cases=sum(not r['source_control'] for r in RESULTS),
  source_weakening_controls=sum(r['source_control'] for r in RESULTS),
  complete_before_after_roots=True,all_cases_zero_writes=True,all_loans_ended=True,
  positive_actual_bound_context_bytes_read=author.CONTEXT_BYTES,
  positive_uses_same_actual_caller_allocation=True,
  original_pmm_interpreted_fixture_calls=len(fixture['original_pmm_interpreted_calls']),
  gate_original_pmm_calls=0,prepare_boundary_model=True,privileged_prepare_executed=False,
  native_subject_executions=0,guest_executions=0,physical_frame_accesses=0,hardware_publications=0,
  original_handoff_still_required=True,live_pmm_provenance_or_exclusion_proven=False,
  linked_joint_bound_context_graph='SEPARATE_EVIDENCE',default_runtime_adopted=False,
  inputs_unchanged=True,cases_summary=RESULTS,
  inputs=[dict(path=name,bytes=len(raw),sha256=sha(raw)) for name,raw in sorted(frozen.items())])
 (out/'summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps({k:v for k,v in result.items() if k not in ('cases_summary','inputs')},sort_keys=True),flush=True)
if __name__=='__main__':main()
