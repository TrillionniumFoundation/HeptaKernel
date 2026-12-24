#!/usr/bin/env python3
"""Four independent counterbalanced neutral metadata benchmark processes."""
import hashlib,json,os,random,statistics,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident,oracle as oracle64
from test_hia_view_prelink192_ordinary import oracle as oracle192
import hia_view_prelink192 as p192
import hia_view_prelink64 as p64
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def stage(p):return sum(f.stat().st_size for f in p.rglob('*') if f.is_file())
def worker(w,o,block):
 hia=w/'hk_bit_scan_20261224';q=hia/'prelink192-native-qualification-r2'
 raw=(q/'report.json').read_bytes()
 assert sha(raw)=='0514e50712e9a8c86dbd9c5c26c79e61601e1ccbc002691f685062da814baa41'
 old=json.loads(raw);pins={r['name']:r for r in old['compiled_objects']}
 chain=[];dense=[]
 for i in range(192):
  for name,arr in [(f'neutral192_node_{i:03}',chain),(f'dense-{i:03}',dense)]:
   b=(q/'fixtures'/(name+'.o')).read_bytes();assert ident(b)==pins[name]['object']
   rec,rel=records(b);assert (len(rec),rel)==(pins[name]['records'],pins[name]['relocations']);arr.append(b)
 budget(o.parent);o.mkdir();(o/'64').mkdir();(o/'192').mkdir()
 cc=hia/'qualified_tools/core/native-compiler-rebuilt-2'
 l64,f64,r64=p64.load_gate(o/'64',cc);l192,f192,r192=p192.load_gate(o/'192',cc)
 assert r64==old['old64_gate'] and r192==old['new_gate']
 samples=[];cases=[(mode,n) for n in (16,32,64,128,192) for mode in ('chain-forward','chain-reverse','dense-forward')]
 # Deterministic shuffled case placement in first/third independent processes; reverse in second/fourth.
 random.Random(19264+block//2).shuffle(cases)
 if block%2:cases.reverse()
 for case_index,(mode,n) in enumerate(cases):
  objs=(dense if mode.startswith('dense') else chain)[:n]
  if mode.endswith('reverse'):objs.reverse()
  data=bundle(objs);assert len(data)<=16777216
  profiles=[64,192] if n<=64 else [192]
  if (block+case_index)%2:profiles.reverse()
  # Reversed case order means paired block has 15-case symmetric index. Explicit
  # block parity yields opposite profile order for each pair (15-1 is even).
  case_rows=[]
  for cap in profiles:
   f,(outsize,worksize),oracle=(f64,(576,65536),oracle64) if cap==64 else (f192,(1600,131072),oracle192)
   elapsed=[];cpu=[]
   def timed(*a):
    ts=time.perf_counter_ns();cs=time.process_time_ns()
    code=f(*a)
    cpu.append(time.process_time_ns()-cs);elapsed.append(time.perf_counter_ns()-ts)
    return code
   host=time.perf_counter_ns();code,out,ws,mem=gate_call_guarded(timed,data,output_size=outsize,scratch_size=worksize);host=time.perf_counter_ns()-host
   assert len(elapsed)==len(cpu)==1 and code==0 and all(v.get('complete_mapping_matches') for v in mem.values())
   info=oracle(objs,out,ws)
   normalized=out[:32+8*n];assert out[32+8*n:]==bytes(len(out)-len(normalized))
   row={'block':block,'case_index':case_index,'mode':mode,'objects':n,'profile':cap,'arm_position':len(case_rows),'records':info['records'],'typed_imports':info['typed_imports'],'relocations':info['relocations'],'payload':ident(data),'normalized_output':ident(normalized),'full_output':ident(out),'workspace':ident(ws),'native_wall_ns':elapsed[0],'native_cpu_ns':cpu[0],'guarded_host_wall_ns':host,'exact_oracle_and_guard':True}
   case_rows.append(row);samples.append(row)
  if n<=64:assert case_rows[0]['normalized_output']==case_rows[1]['normalized_output']
 assert len(samples)==24 and stage(o)<12*(1<<20);budget(o)
 result={'block':block,'sample_count':len(samples),'source_gate64':r64,'source_gate192':r192,'samples':samples,'process_independent_cold_build':True,'candidate_object_compiles':0,'candidate_objects_linked':0,'candidate_objects_executed':0,'stage_bytes':stage(o)}
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve()
 if len(sys.argv)==4:return worker(w,o,int(sys.argv[3]))
 assert not o.exists() and not o.is_relative_to(ROOT);budget(o.parent,True);o.mkdir()
 results=[]
 for block in range(4):
  d=o/f'block-{block}'
  p=subprocess.run([sys.executable,__file__,str(w),str(d),str(block)],capture_output=True,timeout=120);assert p.returncode==0,(block,p.stderr.decode())
  results.append(json.loads((d/'receipt.json').read_text()))
  assert stage(o)<12*(1<<20);budget(o)
 rows=sum((r['samples'] for r in results),[])
 groups=[]
 for mode in ('chain-forward','chain-reverse','dense-forward'):
  for n in (16,32,64,128,192):
   support=(64,192) if n<=64 else (192,)
   a=[x for x in rows if x['mode']==mode and x['objects']==n]
   assert len({x['normalized_output']['sha256'] for x in a})==1 and len({x['payload']['sha256'] for x in a})==1
   g={'mode':mode,'objects':n,'records':a[0]['records'],'typed_imports':a[0]['typed_imports'],'relocations':a[0]['relocations'],'payload_bytes':a[0]['payload']['bytes'],'profiles':{}}
   for cap in support:
    b=[x for x in a if x['profile']==cap];assert len(b)==4 and len({x['workspace']['sha256'] for x in b})==1 and len({x['full_output']['sha256'] for x in b})==1
    g['profiles'][str(cap)]={'workspace_bytes':b[0]['workspace']['bytes'],'output_bytes':b[0]['full_output']['bytes']}
    for name in ('native_wall_ns','native_cpu_ns','guarded_host_wall_ns'):
     c=[x[name] for x in b];g['profiles'][str(cap)][name]={'median':statistics.median(c),'min':min(c),'max':max(c),'all':c}
   if n<=64:
    l=[x for x in a if x['profile']==64];r=[x for x in a if x['profile']==192]
    assert sorted(x['arm_position'] for x in l)==[0,0,1,1] and sorted(x['arm_position'] for x in r)==[0,0,1,1]
    g['paired_native_wall_ratio_192_over_64']=[y['native_wall_ns']/x['native_wall_ns'] for x,y in zip(l,r)]
   groups.append(g)
 assert len(rows)==96
 receipt={'scope':'Neutral fixture metadata only; four separate cold gate processes with profile AB/BA and case order counterbalance, no candidate linking or execution. No giant or kernel/production claims. Single shared-host engineering measurement; timing not performance SLA.','clock':'perf_counter_ns across direct C ABI call; process_time_ns same interval plus guarded end-to-end host wall time including exact guard setup/inspection; no compilation time','blocks':results,'summary':groups,'old_profile_locks_unchanged':True,'candidate_object_compiles':0,'candidate_objects_linked':0,'candidate_objects_executed':0,'actual_gate_calls':len(rows),'resource_stage_bytes':stage(o)}
 (o/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'calls':len(rows),'summary':[{k:x[k] for k in ('mode','objects','records')}|{'median_ms':{c:round(z['native_wall_ns']['median']/1e6,3) for c,z in x['profiles'].items()}} for x in groups]},indent=2))
if __name__=='__main__':main()
