#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Additive saved-only replay: complete ordered inputs, text and stack binding."""
from __future__ import annotations
import argparse, copy, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_task_pair_image_snapshot_v1_native as original
model,author=original.model,original.author

def matrix(report,*,first_only=False):
 rows=report['cases'];assert len(rows)==64
 wanted=model.cases()
 for i,(row,case) in enumerate(zip(rows,wanted,strict=True)):
  label,old,pair,plan,lengths=case
  assert row['label']==label and row['lengths']==list(lengths),(i,'ordered case')
  before=[original.checked(x) for x in row['before']]
  assert [x[64:-64] for x in before]==[old,pair,plan],(i,'actual inputs')
  assert len(row['pointers'])==3
  intervals=[(p-64,p+len(raw)-64) for p,raw in zip(row['pointers'],before,strict=True)]
  for j,(low,high) in enumerate(intervals):
   assert low>0 and high>low and high<=(1<<64)
   assert all(high<=lo or hi<=low for lo,hi in intervals[:j]),(i,'overlapping native roots')
  if first_only:break

def verify(report):
 matrix(report)
 retained=original.verify(report)
 support=Path(report['binding']['stack']['checker']['path']).parents[1]
 gate,stack=original.helpers(support)
 obj=Path(report['object']['path']);library=Path(report['library']['path'])
 assert original.identity(obj)==report['object'] and original.identity(library)==report['library']
 parsed,binding=original.inspect(library,obj,gate,stack)
 assert author.encoded(binding)==author.encoded(report['binding'])
 whole_text=parsed['sections']['.text']['data']
 assert original.checked(report['loaded_before'])==whole_text==original.checked(report['loaded_after'])
 assert report['subject_compiler_invocations']==2 and report['native_admission_compiler_invocations']==report['native_admission_calls']==1
 assert len(report['compilation'])==2
 for compiled in report['compilation']:
  assert compiled['arguments']==[report['compiler']['path']] and compiled['empty_PATH'] is True and compiled['returncode']==0
  assert original.checked(compiled['stdout'])==obj.read_bytes() and original.checked(compiled['stderr'])==b''
 assert (obj.parent/'planner.hepta').read_bytes()==author.SOURCE.read_bytes()==author.compose()
 trace=[json.loads(line) for line in (obj.parent/'execution.jsonl').read_text().splitlines()]
 assert trace==report['cases']
 assert report['independent_snapshot_model']==model.selftest()
 mutations=[]
 changes=[('duplicate-case',lambda r:r['cases'].__setitem__(0,copy.deepcopy(r['cases'][1]))),
  ('missing-case',lambda r:r['cases'].pop()),
  ('length',lambda r:r['cases'][0]['lengths'].__setitem__(0,255)),
  ('input-substitution',lambda r:r['cases'][0]['before'].__setitem__(0,r['cases'][1]['before'][0])),
  ('root-alias',lambda r:r['cases'][0]['pointers'].__setitem__(1,r['cases'][0]['pointers'][0])),
  ('null-root',lambda r:r['cases'][0]['pointers'].__setitem__(0,0)),
  ('label',lambda r:r['cases'][0].__setitem__('label','fabricated'))]
 for name,change in changes:
  altered=copy.deepcopy(report);change(altered)
  try:matrix(altered,first_only=True)
  except (AssertionError,ValueError):mutations.append(name)
  else:raise AssertionError('saved mutation accepted: '+name)
 assert len(mutations)==7
 return dict(schema='heptakernel.task-pair-image-snapshot-saved.v1',status='PASS',original_saved_verifier=retained,
  actual_original_calls=64,ordered_cases=64,entire_text_and_abi_rebound=True,stack_recomputed=binding['stack'],
  immutable_trace_equals_report=True,complete_input_matrix_reconstructed=True,mutation_refusals=mutations,
  new_compiler_calls=0,new_native_subject_calls=0,new_admission_calls=0,guest_executions=0,physical_page_accesses=0)

def main():
 p=argparse.ArgumentParser();p.add_argument('--report',required=True,type=Path);p.add_argument('--output',required=True,type=Path);args=p.parse_args()
 assert not args.output.exists();report=json.loads(args.report.read_bytes());result=verify(report)
 result.update(report=original.identity(args.report),reviewer=original.identity(__file__))
 original.write(args.output,result);print(json.dumps(dict(status=result['status'],calls=64,mutation_refusals=7,new_native_subject_calls=0),sort_keys=True))
if __name__=='__main__':main()
