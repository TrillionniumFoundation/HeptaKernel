#!/usr/bin/env python3
"""Finite pure scalar shape refinement: single-function vs partitioned fixed compiler capacities."""
import argparse,json,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_payload_limits_v1 as base
COMP=base.COMP;PROFILE=base.PROFILE;sha=base.sha;run=base.run
R=Path(__file__).resolve().parents[1]
def partitions(n,k):
 q,r=divmod(n,k);return [q+(i<r) for i in range(k)]
def probe_prefix(k):
 lines=[PROFILE,'exports(probe)','fn probe() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}'];last='zero'
 for i in range(k):
  lines.extend([f'  v{i}:u64 = call() {{"function":"f{i}"}}',f'  sum{i}:u64 = int.add.wrap({last},v{i})']);last=f'sum{i}'
 lines.extend([f'  ret({last})','end']);return lines
def partitioned_blocks(n,k=16):
 parts=partitions(n-1,k);assert min(parts)>=2
 lines=probe_prefix(k)
 for f,count in enumerate(parts):
  lines.extend([f'fn f{f}() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}','  jump b1(zero,one)'])
  for i in range(1,count):
   lines.extend([f'block b{i}(v{i}:u64,o{i}:u64)',f'  x{i}:u64 = int.add.wrap(v{i},o{i})',f'  ret(x{i})' if i==count-1 else f'  jump b{i+1}(x{i},o{i})'])
  lines.append('end')
 return ('\n'.join(lines)+'\n').encode(),sum(c-1 for c in parts)
def partitioned_instructions(n,k=16):
 parts=partitions(n-(1+2*k),k);assert min(parts)>=2
 lines=probe_prefix(k)
 for f,count in enumerate(parts):
  lines.extend([f'fn f{f}() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}']);last='zero'
  for i in range(count-2):lines.append(f'  vv{i}:u64 = int.add.wrap({last},one)');last=f'vv{i}'
  lines.extend([f'  ret({last})','end'])
 return ('\n'.join(lines)+'\n').encode(),sum(c-2 for c in parts)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 prior_path=R/'validation/hia-disjoint-ordinary-payload-limits-v1-20261224/receipt.json';prior=json.loads(prior_path.read_bytes())
 outcomes=[];cache={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  def test(axis,n,generator):
   key=(axis,n)
   if key in cache:return cache[key]
   source,value=generator(n);counts=base.actual_counts(source);r,q=base.compile_case(comp,source)
   result={'axis':axis,'target_count':n,'literal_counts':counts,'source_bytes':len(source),'source_sha256':sha(source),'compiler_exit':r[0],'emitted_bytes':len(r[1]),'emitted_sha256':sha(r[1]),'stderr_sha256':sha(r[2]),'cold_results_equal':r==q,'expected_value':value}
   status='unclassified'
   if r==q and r[0]==0:
    assert r[1].startswith(b'\x7fELF')
    o=d/'probe.o';o.write_bytes(r[1]);so=d/'probe.so'
    h=run('readelf','-Wh',o).decode();assert 'ELF64' in h and 'Advanced Micro Devices X86-64' in h
    assert not run('nm','-u',o).strip() and '.hia.abi' in run('readelf','-SW',o).decode()
    run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
    csrc=f'#include <stdint.h>\nextern uint64_t probe(void);\nint main(void){{return probe()==UINT64_C({value})?0:2;}}\n'.encode();(d/'consumer.c').write_bytes(csrc);exe=d/'consumer'
    run('cc','-std=c11','-O2','-ffile-prefix-map='+str(d)+'=.','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:probe.so','-o',exe,cwd=d)
    child=subprocess.run([str(exe)],capture_output=True,timeout=30);result['actual_external_C_value_exit']=child.returncode;result['linked_elf_sha256']=sha(so.read_bytes());result['consumer_sha256']=sha(csrc);result['consumer_elf_sha256']=sha(exe.read_bytes())
    status='accepted' if child.returncode==0 else 'unclassified'
    for v in [o,so,exe]:v.unlink()
   elif r==q and isinstance(r[0],int) and r[0]!=0 and not r[1]:status='rejected'
   result['observed_status']=status;outcomes.append(result);cache[key]=status;return status
  brackets={}
  for axis,lo,hi,gen in [('single_block',256,1024,base.block_case),('single_instruction',1024,4096,base.instruction_case)]:
   # Endpoints established by preceding exact receipt; independently recheck.
   assert test(axis,lo,gen)=='accepted' and test(axis,hi,gen)=='rejected'
   while hi-lo>1:
    mid=(lo+hi)//2;status=test(axis,mid,gen)
    if status=='accepted':lo=mid
    elif status=='rejected':hi=mid
    else:break
   for near in range(max(2,lo-3),hi+4):test(axis,near,gen)
   brackets[axis]={'last_sampled_accepted_before_transition':lo,'first_sampled_rejected_after_transition':hi,'adjacent':hi-lo==1,'empirical_shape_boundary_only':True}
  for n in [1024,1535,1536,1537,1540]:test('partitioned_block_16',n,partitioned_blocks)
  for n in [4096,8180,8190,8191,8192,8193,8200]:test('partitioned_instruction_16',n,partitioned_instructions)
  grouped={}
  for axis in sorted({x['axis'] for x in outcomes}):
   grouped[axis]={status:sorted(x['target_count'] for x in outcomes if x['axis']==axis and x['observed_status']==status) for status in ['accepted','rejected','unclassified']}
  report={'schema':'hia-disjoint-ordinary-payload-refinement-v1','status':'OBSERVED_FIXED_SHAPE_FRONTIERS','compiler_sha256':COMP,'profile':PROFILE,'prior_receipt_sha256':sha(prior_path.read_bytes()),'cases':len(outcomes),'actual_caller_acceptances':sum(x['observed_status']=='accepted' for x in outcomes),'empirical_single_function_brackets':brackets,'summaries':grouped,'outcomes':outcomes,'scope':'Only generated pure ordinary scalar acyclic shapes with same fixed compiler; observed local single-function transitions and independently partitioned 16-helper shapes. Bisection is a sampled empirical shape boundary, not general monotonicity or proof of compiler correctness, no actual kernel code or 16 KiB stack qualification, hardware, system state or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','cases','actual_caller_acceptances','empirical_single_function_brackets','summaries')}))
if __name__=='__main__':main()
