#!/usr/bin/env python3
"""Empirical strict ordinary x64 frame ceiling and actual user-stack guards for synthetic shapes."""
import argparse,importlib.util,json,resource,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_payload_limits_v1 as base
R=Path(__file__).resolve().parents[1];sha=base.sha;run=base.run
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'probe'}
 fixture=R/'tests/fixtures/hia_disjoint_ordinary_stack_frontier_v1/guard.c';outcomes=[];cache={}
 factories={'function':base.function_case,'block':base.block_case,'instruction':base.instruction_case}
 samples={'function':[1,8,16,32,64,96,128],'block':[2,16,32,64,96,128,192,256],'instruction':[2,32,64,96,128,192,256,384,512,1024,2048]}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  def test(axis,n):
   key=(axis,n)
   if key in cache:return cache[key]
   source,value=factories[axis](n);r,q=base.compile_case(comp,source);assert r==q
   item={'axis':axis,'target_count':n,'literal_counts':base.actual_counts(source),'source_sha256':sha(source),'expected_value':value,'compiler_exit':r[0],'object_sha256':sha(r[1]),'cold_results_equal':True}
   if r[0]==0:
    o=d/'probe.o';o.write_bytes(r[1]);so=d/'probe.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    try:
     stack=sm.analyze(so,n if axis=='function' else 1);item['strict_static']=stack
     stat='pass' if stack['engineering_pass']==1 else 'hold'
    except AssertionError as e:
     item['strict_static_decoder_refusal']=str(e);stat='decoder_hold'
    exe=d/'guard';run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',f'-DEXPECTED={value}',fixture,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:probe.so','-o',exe)
    ctrl=subprocess.run([str(exe),'controls'],capture_output=True,timeout=15);assert ctrl.returncode==0 and json.loads(ctrl.stdout)=={'actual_guard_fault_controls':2}
    actual=subprocess.run([str(exe)],capture_output=True,timeout=15)
    item['actual_guard']={'exit':actual.returncode,'stdout_sha256':sha(actual.stdout),'stderr_sha256':sha(actual.stderr),'independent_fault_controls':2}
    if actual.returncode==0:
     item['actual_guard']['observed']=json.loads(actual.stdout);assert item['actual_guard']['observed']=={'actual_calls':1,'stack_bytes':16384,'caller_reserve_bytes':4096,'guard_faults':2}
    item['linked_elf_sha256']=sha(so.read_bytes());item['guard_elf_sha256']=sha(exe.read_bytes())
    for q0 in [o,so,exe]:q0.unlink()
   else:
    assert not r[1];stat='compiler_hold'
   item['observed_strict_status']=stat;outcomes.append(item);cache[key]=stat;return stat
  brackets={}
  for axis,numbers in samples.items():
   for n in numbers:test(axis,n)
   passes=[n for n in numbers if cache[(axis,n)]=='pass'];holds=[n for n in numbers if cache[(axis,n)]=='hold']
   if passes and holds:
    lo=max(passes);greater=[n for n in holds if n>lo]
    if greater:
     hi=min(greater)
     while hi-lo>1:
      mid=(lo+hi)//2;status=test(axis,mid)
      if status=='pass':lo=mid
      elif status=='hold':hi=mid
      else:break
     for n in range(max(numbers[0],lo-1),hi+2):test(axis,n)
     brackets[axis]={'last_sampled_pass':lo,'first_sampled_hold':hi,'adjacent':hi-lo==1}
  grouped={}
  for axis in factories:
   rr=[x for x in outcomes if x['axis']==axis];grouped[axis]={'strict_pass':sorted(x['target_count'] for x in rr if x['observed_strict_status']=='pass'),'strict_hold':sorted(x['target_count'] for x in rr if x['observed_strict_status']=='hold'),'other_hold':sorted(x['target_count'] for x in rr if x['observed_strict_status'] not in ('pass','hold')),'actual_guard_pass':sorted(x['target_count'] for x in rr if x.get('actual_guard',{}).get('exit')==0),'actual_guard_failed':[[x['target_count'],x['actual_guard']['exit']] for x in rr if 'actual_guard' in x and x['actual_guard']['exit']!=0]}
  report={'schema':'hia-disjoint-ordinary-stack-frontier-v1','status':'OBSERVED_FIXED_SYNTHETIC_SHAPE_GATES','compiler_sha256':base.COMP,'decoder_sha256':sha(dec.read_bytes()),'guard_source_sha256':sha(fixture.read_bytes()),'prior_payload_limits_receipt_sha256':sha((R/'validation/hia-disjoint-ordinary-payload-limits-v1-20261224/receipt.json').read_bytes()),'cases':len(outcomes),'empirical_strict_brackets':brackets,'summaries':grouped,'outcomes':outcomes,'scope':'Pure synthetic scalar functions/blocks/instructions only. Old conservative 3*(SP+8)+4096 formula unchanged, separate actual guarded 16KiB user-space pthread with a 4KiB caller reserve. Actual guard passing does not waive static HOLD; observed local adjacent shape transitions do not prove arbitrary compiler semantics. No kernel, hardware, privilege or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','cases','empirical_strict_brackets','summaries')}))
if __name__=='__main__':main()
