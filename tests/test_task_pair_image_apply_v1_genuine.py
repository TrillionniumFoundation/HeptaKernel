#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply an exact saved boot111 plan to host copies of its observed pages."""
from __future__ import annotations
import argparse,ctypes,json,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_task_pair_image_apply_v1_native as native

def contains(tree,value):
 if tree==value:return True
 if isinstance(tree,dict):return any(contains(child,value) for child in tree.values())
 if isinstance(tree,list):return any(contains(child,value) for child in tree)
 return False

def origin(path):
 receipt=json.loads(path.read_bytes())
 assert receipt['schema']=='heptakernel.genuine-image-plan-host-input.v1' and receipt['status']=='PASS'
 assert receipt['new_native_calls']==receipt['new_guest_boots']==receipt['physical_addresses_dereferenced']==0
 assert receipt['physical_grant'] is False
 files={name:native.support.checked(row) for name,row in receipt['files'].items()}
 case=json.loads(native.support.checked(receipt['source_case']))
 guest=json.loads(native.support.checked(receipt['source_guest_report']))
 runtime=json.loads(native.support.checked(receipt['runtime_report']))
 assert contains(case,receipt['source_snapshot'])
 assert contains(guest,receipt['source_case'])
 memory=[]
 for row in receipt['source_snapshot']['dumps'].values():
  data=native.support.checked(row['file']);assert len(data)==row['bytes']
  memory.append((row['address'],data))
 def read(address,size):
  eligible=[data[address-base:address-base+size] for base,data in memory if base<=address and address+size<=base+len(data)]
  assert len(eligible)==1,(address,size);return eligible[0]
 symbols=runtime['physical_binding']['symbols']
 assert read(symbols['user_memory_work'],256)==files['old-claim.bin']
 assert read(symbols['task_pair_bootstrap_pair'],49408)==files['pair.bin']
 assert read(symbols['task_pair_image_plan'],1024)==files['plan.bin']
 old=files['old-claim.bin'];pair=files['pair.bin'];plan=files['plan.bin'];arena=files['arena.bin']
 status,wanted=native.model.planner.reference(old,pair,bytes(1024));assert status==0 and wanted==plan
 frames=native.model.planner.words(pair,16640+128,6)+native.model.planner.words(pair,33024+128,6)
 assert frames==receipt['pfn_order'] and len(set(frames))==12
 pages=[]
 for address,row in zip(frames,receipt['source_pages'],strict=True):
  assert row['address']==address and row['bytes']==4096 and contains(case,row)
  data=native.support.checked(row['file']);assert len(data)==4096;pages.append(data)
 assert b''.join(pages)==arena
 old_frames=native.model.planner.words(old,128,6)
 old_pages=[pages[frames.index(physical)] for physical in old_frames]
 expected_arena=b''.join([old_pages[1],bytes(4096),*old_pages[2:]])*2
 return (plan,arena,bytes(24576)),expected_arena,receipt

def verify(report):
 assert report['schema']=='heptakernel.task-pair-image-apply-genuine-host.v1' and report['status']=='PASS'
 for row in report['source_inputs']+report['artifacts']:native.support.checked(row)
 qualification=json.loads(native.support.checked(report['qualification']))
 native.verify(qualification)
 roots,expected_arena,_=origin(Path(report['input_case']['path']))
 assert native.identity(report['input_case']['path'])==report['input_case']
 assert len(report['cases'])==2
 first,again=report['cases']
 actual_roots,status=native.verify_row(first);assert status==0 and actual_roots==roots
 assert native.checked(first['after'][1])[64:-64]==expected_arena
 assert again['pointers']==first['pointers'] and again['before']==first['after']
 _,status=native.verify_row(again);assert status==-16
 assert native.checked(report['loaded_before'])==native.checked(report['loaded_after'])==native.checked(qualification['production']['loaded_before'])
 trace=[json.loads(line) for line in Path(report['trace']['path']).read_text().splitlines()]
 assert len(trace)==4
 for i,row in enumerate(report['cases']):
  before={key:value for key,value in row.items() if key not in ('actual_u64','expected_signed','after')}
  assert trace[2*i]==dict(event='ENTER',**before) and trace[2*i+1]==dict(event='RETURN',**row)
 assert report['new_native_subject_calls']==2 and report['new_compiler_calls']==report['new_guest_boots']==report['new_physical_page_accesses']==report['physical_grants']==0
 return dict(status='PASS',saved_subject_calls=2,new_native_subject_calls=0,new_compiler_calls=0,physical_grants=0)

def run(args):
 output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);(output/'blobs').mkdir()
 report=dict(schema='heptakernel.task-pair-image-apply-genuine-host.v1',status='FAIL',new_native_subject_calls=0,
  new_compiler_calls=0,new_guest_boots=0,new_physical_page_accesses=0,physical_grants=0,
  legacy_claim_revoked=False,default_runtime_changed=False,source_inputs=[native.identity(__file__)])
 native.write(output/'report.json',report)
 try:
  qualification=json.loads(args.qualification.read_bytes());native.verify(qualification)
  roots,expected_arena,_=origin(args.input_case)
  gate,stack=native.support.helpers(Path(qualification['support_root']))
  production=qualification['production'];parsed,binding=native.inspect(Path(production['library']['path']),Path(production['object']['path']),gate,stack)
  assert binding==production['binding']
  lib,fn,address,text=native.load(Path(production['library']['path']),parsed)
  before=native.blob(output,text);assert text==native.checked(production['loaded_before'])
  first,buffers=native.call_case(output,fn,'genuine-boot111-plan',roots,native.model.LENGTHS)
  report['new_native_subject_calls']=1
  after_roots=tuple(bytes(buffer)[64:-64] for buffer,_ in buffers)
  assert after_roots[1]==expected_arena
  again,_=native.call_case(output,fn,'genuine-retained-work-reuse',after_roots,native.model.LENGTHS,buffers=buffers)
  report['new_native_subject_calls']=2
  after=native.blob(output,ctypes.string_at(address,len(text)));assert native.checked(before)==native.checked(after)
  report.update(status='PASS',qualification=native.identity(args.qualification),input_case=native.identity(args.input_case),
   cases=[first,again],loaded_before=before,loaded_after=after,trace=native.identity(output/'execution.jsonl'),
   expected_role_bytes_source='original saved old-role physical-page contents; no operation replay',
   artifacts=[native.identity(path) for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'])
  native.write(output/'report.json',report)
  saved=verify(json.loads((output/'report.json').read_bytes()));native.write(output/'saved-verification.json',saved)
 except BaseException as error:
  report['status']='FAIL';report['error']=type(error).__name__+': '+str(error)
  trace=output/'execution.jsonl'
  if trace.exists():report['retained_native_returns']=sum(json.loads(line)['event']=='RETURN' for line in trace.read_text().splitlines())
  native.write(output/'report.json',report);raise
 return dict(status='PASS',new_native_subject_calls=2,new_guest_boots=0,physical_grants=0,output=str(output))

def main():
 p=argparse.ArgumentParser()
 for key in ('qualification','input-case','output','verify-report'):p.add_argument('--'+key,type=Path)
 args=p.parse_args()
 if args.verify_report:
  assert not any((args.qualification,args.input_case,args.output));result=verify(json.loads(args.verify_report.read_bytes()))
 else:
  assert all((args.qualification,args.input_case,args.output));result=run(args)
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
