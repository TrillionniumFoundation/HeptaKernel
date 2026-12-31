#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret shadow table bytes from an actual joint-owner source transition."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def guard(event,args):
 if event in ('subprocess.Popen','os.system','os.posix_spawn','ctypes.dlopen','ctypes.dlsym') or event.startswith('socket.'):
  raise RuntimeError('source/data check forbids '+event)
sys.addaudithook(guard)
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value
author=module('shadow_tables_author',ROOT/'tools/author_disk_init_exec_shadow_tables_v1.py')
model=module('shadow_tables_model',ROOT/'tests/test_disk_init_exec_frame_reserve_source_v1.py')
SOURCE=author.SOURCE.read_bytes()
JOINT=(ROOT/'src/disk_init_exec_joint_frames_v1.hepta').read_bytes()
NEG=model.NEG
sha=lambda raw:hashlib.sha256(raw).hexdigest()
RESULTS=[]
def keep(path,roots,suffix):
 for view in roots:(path/(view.storage.name+'.'+suffix)).write_bytes(bytes(view.storage.data))
def fixture(out):
 rows=[(0xc01000,5),(0xd00000,9)];occupied=[{0,3},{0,2}]
 pool,metadata,_,_=model.fixture(rows=rows,occupied=occupied,tail=0x53)
 expected=[set(v) for v in occupied]
 selections=[(i,p,base+p*4096) for i,((base,pages),taken) in enumerate(zip(rows,occupied,strict=True))
             for p in range(pages) if p not in taken][:8]
 assert len(selections)==8 and {i for i,_,_ in selections}=={0,1}
 for arena,page,_ in selections:expected[arena].add(page)
 expected_after=model.fixture(rows=rows,occupied=expected,tail=0x53)[1]
 roots=(model.root(pool,'pool',False),model.root(metadata,'metadata',True),model.root(model.blank(),'lease',True))
 directory=out/'actual-joint-owner-fixture';directory.mkdir();keep(directory,roots,'before')
 model.WRITE_CLOCK=0;vm=model.SourceInterpreter(source=JOINT)
 status=vm.run('native_disk_init_exec_joint_reserve_v1',list(roots))
 assert status==0 and len(vm.provider_calls)==10
 lease=bytes(roots[2].storage.data)
 assert bytes(roots[0].storage.data)==pool and bytes(roots[1].storage.data)==expected_after
 assert lease[12288:16384]==metadata and lease[16384:20480]==expected_after
 assert [model.word(lease,128+8*i) for i in range(8)]==[pa for _,_,pa in selections]
 assert [model.word(lease,192+8*i) for i in range(8)]==[arena for arena,_,_ in selections]
 assert all(not root.storage.loans for root in roots)
 keep(directory,roots,'after')
 trace=dict(status='PASS',current_return=status,original_pmm_interpreted_calls=vm.provider_calls,
  instructions=vm.instructions,independent_set_fixture=rows,initial_occupied=[sorted(v) for v in occupied],
  selected=selections,source_sha256=sha(JOINT),
  roots=[dict(name=v.storage.name,reads=v.storage.reads,ordered_writes=v.storage.writes) for v in roots],
  physical_provenance_claimed=False,subject_executions=0,guest_executions=0)
 (directory/'trace.json').write_text(json.dumps(trace,indent=2,sort_keys=True)+'\n')
 return roots[2],status,trace
def clone(lease):return model.root(bytes(lease.storage.data),'lease',True)
def change(lease,at,value):
 result=clone(lease);model.put(result.storage.data,at,value);return result
def extent(view,delta):
 raw=bytes(view.storage.data);raw=raw[:len(raw)+delta] if delta<0 else raw+bytes(delta)
 return model.root(raw,view.storage.name,True)
def expected_tables(lease):
 # Independent x86-64 page-entry oracle, without author helpers or lists.
 pages=[model.word(lease,128+8*i) for i in range(8)]
 result=bytearray(8192);model.put(result,0,pages[7]|0x007);model.put(result,4096,pages[1]|0x005)
 model.put(result,4112,pages[0]|0x8000000000000007)
 for slot,index in [(4,2),(5,3),(6,4),(7,5)]:model.put(result,4096+8*slot,pages[index]|0x8000000000000007)
 return bytes(result)
def run_case(out,label,lease,expected=0,status=0,source=SOURCE,tables=None,
             no_payload=False,no_lease_reads=False,same_current_allocation=False,control_error=None):
 destination=out/label;destination.mkdir()
 if tables is None:tables=model.root(bytes([0xa5])*8192,'tables',True)
 roots=(lease,tables);before=tuple(bytes(v.storage.data) for v in roots)
 for view in roots:
  assert not view.storage.loans;view.storage.reads=0;view.storage.writes.clear()
 model.WRITE_CLOCK=0;keep(destination,roots,'before')
 vm=model.SourceInterpreter(source=source);loan=lease.borrow(0,lease.size,False)
 value=None;failure=None;detected=False
 try:
  value=vm.run(author.EXPORT,[status,loan,tables])
  assert value==expected,'current result mismatch'
  assert bytes(lease.storage.data)==before[0] and not lease.storage.writes,'lease changed'
  assert not vm.provider_calls,'table constructor invoked PMM'
  assert len(lease.storage.loans)==1 and not tables.storage.loans,'internal loan survived return'
  if no_payload:
   assert all(v.storage.reads==0 and not v.storage.writes for v in roots),'invalid extent payload access'
   assert bytes(tables.storage.data)==before[1],'invalid extent changed output'
  else:
   assert tables.storage.reads==0,'table output was read'
   assert tables.storage.writes and tables.storage.writes[0][:3]==[0,8192,bytes(8192).hex()],'whole output was not retired first'
   if no_lease_reads:assert lease.storage.reads==0,'nonzero status read lease'
   target=expected_tables(before[0]) if expected==0 else bytes(8192)
   assert bytes(tables.storage.data)==target,'complete table bytes mismatch'
   assert len(tables.storage.writes)==(57 if expected==0 else 1),'unexpected table write count'
  if control_error is not None:raise RuntimeError('source control was not detected')
 except AssertionError as error:
  failure=str(error)
  if control_error is None:raise
  assert failure==control_error,'unexpected control failure: '+failure
  detected=True
 finally:
  loan.end();keep(destination,roots,'after')
  record=dict(label=label,status=value,expected=expected,current_reserve_status=status,
   source_sha256=sha(source),source_control=control_error is not None,control_detected=detected,
   verification_error=failure,instructions=vm.instructions,same_current_allocation=same_current_allocation,
   original_pmm_calls=len(vm.provider_calls),
   roots=[dict(name=v.storage.name,bytes=v.size,reads=v.storage.reads,ordered_writes=v.storage.writes,
      remaining_loans=len(v.storage.loans),sha256=sha(bytes(v.storage.data))) for v in roots],
   subject_executions=0,guest_executions=0,hardware_publications=0)
  (destination/'trace.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
  if source!=SOURCE:(destination/'source-control.hepta').write_bytes(source)
  if failure:(destination/'verification-error.txt').write_text(failure+'\n')
 assert bytes(lease.storage.data)==before[0] and not lease.storage.writes
 assert not any(v.storage.loans for v in roots)
 row={k:record[k] for k in ('label','status','expected','instructions','source_control','control_detected')}
 RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
 return tables
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--smoke',action='store_true');args=parser.parse_args()
 out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
 source,abi=author.compose();assert source==SOURCE and abi==author.ABI.read_bytes()
 paths={Path(__file__).resolve(),Path(author.__file__),author.SOURCE,author.ABI,Path(model.__file__),
        Path(model.author.__file__),ROOT/'src/pmm_multi_arena.hepta',ROOT/'src/disk_init_user_memory_claim.hepta'}
 paths.update(ROOT/path for path in author.PINS)
 frozen={str(p.relative_to(ROOT)):p.read_bytes() for p in paths}
 for name,raw in sorted(frozen.items()):
  dest=out/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 lease,current,trace=fixture(out)
 output=run_case(out,'positive-current-multiarena',lease,status=current,same_current_allocation=True)
 if not args.smoke:
  for delta in (-1,1):
   run_case(out,'extent-lease-'+str(delta),extent(lease,delta),expected=NEG(22),no_payload=True)
   run_case(out,'extent-tables-'+str(delta),clone(lease),tables=extent(output,delta),expected=NEG(22),no_payload=True)
  run_case(out,'extent-before-status',extent(lease,-1),status=NEG(5),expected=NEG(22),no_payload=True)
  for label,value in [('negative5',NEG(5)),('negative16',NEG(16)),('allones',(1<<64)-1),('signbit',1<<63),('signbitplus5',(1<<63)+5),
                      ('positive1',1),('high32',1<<32),('high32low5',0x100000005),('positive-max',(1<<63)-1)]:
   run_case(out,'current-status-'+label,clone(lease),status=value,expected=value if value>=1<<63 else NEG(71),no_lease_reads=True)
  run_case(out,'retire-prior-success',lease,status=NEG(5),expected=NEG(5),tables=output,no_lease_reads=True,same_current_allocation=True)
  run_case(out,'reconstruct-after-retire',lease,status=current,tables=output,same_current_allocation=True)
  for phase in (0,2,(1<<64)-1):
   run_case(out,'phase-'+str(phase),change(lease,96,phase),expected=NEG(16))
  for at in (0,8,16,24,64,72,80,88,104,112,120):
   run_case(out,'header-'+str(at),change(lease,at,model.word(lease.storage.data,at)^1),expected=NEG(22))
  for label,at,value in [('used0',32,0),('used31',32,31),('used4097',32,4097),
                         ('used-wrap',32,(1<<64)-1),('arenas0',40,0),('arenas513',40,513),
                         ('free7',48,7),('free-transition',56,model.word(lease.storage.data,56)+1)]:
   run_case(out,label,change(lease,at,value),expected=NEG(22))
  for i in range(8):
   pa=model.word(lease.storage.data,128+8*i)
   for label,value in [('unaligned',pa+1),('below',0xc00000),('above',0x4000000)]:
    run_case(out,f'page-{i}-{label}',change(lease,128+8*i,value),expected=NEG(22))
   run_case(out,f'arena-{i}-outside',change(lease,192+8*i,2),expected=NEG(22))
   for j in range(i):
    run_case(out,f'alias-{i}-{j}',change(lease,128+8*i,model.word(lease.storage.data,128+8*j)),expected=NEG(22))
  fill=re.findall(rb'^  _ = buffer.fill_range\(rt,\w+,\w+,\w+\)\n',SOURCE,re.M);assert len(fill)==1
  run_case(out,'control-skip-retire',clone(lease),source=SOURCE.replace(fill[0],b'',1),
           control_error='whole output was not retired first')
  compare=re.findall(rb'^  \w+:bool = compare.eq\(rs,\w+\)\n',SOURCE,re.M);assert len(compare)==1
  replacement=re.sub(rb'compare.eq\(rs,\w+\)',b'const() {"value":true}',compare[0])
  run_case(out,'control-ignore-current-status',clone(lease),status=1<<32,expected=NEG(71),
           source=SOURCE.replace(compare[0],replacement,1),control_error='current result mismatch')
  body=author.function(SOURCE,author.EXPORT)
  old=b'const() {"value":184}';assert body.count(old)==1
  wrong=body.replace(old,b'const() {"value":176}',1)
  run_case(out,'control-pd-points-to-itself',clone(lease),source=SOURCE.replace(body,wrong,1),
           control_error='complete table bytes mismatch')
  old=b'const() {"value":9223372036854775815}';assert body.count(old)==5
  wrong=body.replace(old,b'const() {"value":7}',1)
  run_case(out,'control-executable-stack',clone(lease),source=SOURCE.replace(body,wrong,1),
           control_error='complete table bytes mismatch')
  original=author.function(SOURCE,'xt_lease')
  replacement=b'fn xt_lease(lease:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(lease:readbuf)\n  valid:bool = const() {"value":true}\n  ret(valid)\nend\n'
  run_case(out,'control-skip-shadow-distinctness',change(lease,176,model.word(lease.storage.data,128)),
           expected=NEG(22),source=SOURCE.replace(original,replacement,1),control_error='current result mismatch')
 assert all((ROOT/name).read_bytes()==raw for name,raw in frozen.items()),'input source changed'
 result=dict(schema='heptakernel.disk-init-exec-shadow-tables-source-data.v1',status='PASS',
  source_sha256=sha(SOURCE),source_bytes=len(SOURCE),joint_source_sha256=sha(JOINT),smoke=args.smoke,
  cases=len(RESULTS),fixed_source_cases=sum(not row['source_control'] for row in RESULTS),
  weakening_controls=sum(row['source_control'] for row in RESULTS),
  actual_joint_owner_fixture_original_pmm_calls=len(trace['original_pmm_interpreted_calls']),
  shadow_constructor_original_pmm_calls=0,whole_output_bytes=8192,all_1024_entries_checked=True,
  complete_before_after_roots=True,all_lease_bytes_unchanged=True,all_loans_ended=True,
  initial_whole_output_retirement_checked=True,nonzero_current_status_checked_full_width=True,
  independent_multiarena_fixture=True,physical_provenance_claimed=False,original_handoff_required=True,
  inputs_unchanged=True,subject_executions=0,guest_executions=0,physical_frame_accesses=0,
  hardware_publications=0,default_runtime_adopted=False,full_linux_acceptance='HOLD',
  cases_summary=RESULTS,inputs=[dict(path=name,bytes=len(raw),sha256=sha(raw)) for name,raw in sorted(frozen.items())])
 (out/'summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps({k:v for k,v in result.items() if k not in ('cases_summary','inputs')},sort_keys=True),flush=True)
if __name__=='__main__':main()
