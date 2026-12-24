#!/usr/bin/env python3
"""Compare independent neutral indegree gate with all fixed old192 fixtures."""
import hashlib,json,os,random,shutil,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate,elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident
from test_hia_view_prelink192_ordinary import oracle,start_guard,STACK_CASES,MASK
from test_hia_view_prelink32 import no_touch_child
import hia_view_prelink192 as old_profile
import author
SOURCE=ROOT/'src/hia_view_prelink192_indegree.hepta'
SOURCE_SHA='7a52c75640a2af1e62a8b610a4d969162ded946bab4dc6accb49ce04ee0890d9'
OBJECT_SHA='51ea7282570c4e79baf600c4139a910b28171d6960cebaea81a6744ad95b8186'
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def model(matrix,inc):
 n=len(matrix);finished=[False]*n;order=[];steps=0;count=[sum(r) for r in matrix]
 while len(order)<n:
  previous=len(order)
  for i in range(n):
   if finished[i]:continue
   if inc:ready=count[i]==0
   else:ready=all(not a or finished[j] for j,a in enumerate(matrix[i]))
   if ready:
    finished[i]=True;order.append(i)
    if inc:
     for j in range(n):
      count[j]-=matrix[j][i];assert count[j]>=0
   steps+=1
  if len(order)==previous:return 11,order,finished
 return 0,order,finished
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();assert not o.exists() and not o.is_relative_to(ROOT);budget(o.parent,True)
 assert SOURCE.read_bytes()==author.source() and sha(SOURCE.read_bytes())==SOURCE_SHA
 a=w/'hk_bit_scan_20261224/prelink192-native-qualification-r2';base=(a/'report.json').read_bytes();assert sha(base)=='0514e50712e9a8c86dbd9c5c26c79e61601e1ccbc002691f685062da814baa41'
 old=json.loads(base);pins={r['name']:r for r in old['compiled_objects']}
 past={r['name']:r for r in old['observations']}
 def fixture(n):
  b=(a/'fixtures'/(n+'.o')).read_bytes();assert ident(b)==pins[n]['object'];return b
 chain=[fixture(f'neutral192_node_{i:03}') for i in range(193)]
 dense=[fixture(f'dense-{i:03}') for i in range(192)]
 o.mkdir();(o/'old').mkdir();(o/'new-a').mkdir();(o/'new-b').mkdir()
 core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 lo,fo,go=old_profile.load_gate(o/'old',core);assert go==old['new_gate']
 la,fa,ga=load_gate(o/'new-a',SOURCE,core);lb,fb,gb=load_gate(o/'new-b',SOURCE,core)
 assert ga==gb and ga['object_sha256']==OBJECT_SHA and (o/'new-a/gate.so').read_bytes()==(o/'new-b/gate.so').read_bytes()
 obs=[];cases={}
 def call(f,data,timed=False,start=False):
  ns=[]
  def wrap(*args):
   t=time.perf_counter_ns();c=f(*args);ns.append(time.perf_counter_ns()-t);return c
  code,out,ws,mem=(start_guard(wrap,data) if start else gate_call_guarded(wrap,data,output_size=1600,scratch_size=131072))
  assert len(ns)==1
  if start:assert mem['canaries_unchanged'] and mem['read_only_input']
  else:assert all(x['complete_mapping_matches'] for x in mem.values())
  return code,out,ws,ns[0]
 def check(n,objs,raw=None,start=False):
  data=bundle(objs) if raw is None else raw;q=past[n];assert ident(data)==q['input']
  oldv=call(fo,data,start=start);av=call(fa,data,start=start);bv=call(fb,data,start=start)
  assert oldv[:3]==av[:3]==bv[:3],n
  code,out,ws,_=av;assert code==q['expected'] and ident(out)==q['output'] and ident(ws)==q['workspace'],n
  if code:assert out==b'\xa5'*1600
  else:oracle(objs,out,ws)
  obs.append({'name':n,'status':code,'input':ident(data),'output':ident(out),'workspace':ident(ws),'two_new_cold_exact_old':True,'guard':True})
  cases[n]=data
 for count in (1,32,64,65,128,191,192):
  orders=[list(range(count)),list(reversed(range(count)))]
  if count in (64,192):
   q=list(range(count));random.Random(19264+count).shuffle(q);orders.append(q)
  for k,order in enumerate(orders):check(f'chain-{count}-order-{k}',[chain[i] for i in order])
 check('chain-193-refused',chain)
 check('chain-192-cold-gate-b',chain[:192]);check('chain-192-exact-start-guard',list(reversed(chain[:192])),start=True)
 check('full-192-1024-records',dense);check('record-1025-refused',dense[:-1]+[fixture('dense-overflow')])
 provider=fixture('typed-provider');caller=fixture('typed-caller');prefix=dense[:190]
 check('late-typed-pair',prefix+[caller,provider])
 for label,last in [('last-object-type-mismatch',[caller,fixture('wrong-type')]),('last-object-effect-mismatch',[caller,fixture('wrong-effect')]),('last-object-duplicate',[provider,provider]),('last-object-unresolved',[provider,fixture('missing-caller')]),('late-cycle',[fixture('cycle-a'),fixture('cycle-b')])]:check(label,prefix+last)
 late=bundle(prefix+[provider,caller]);start=struct.unpack_from('<Q',late,16+191*16)[0];sections=elf(caller)['sections'];abi=start+sections['.hia.abi']['offset'];rela=start+sections['.rela.text']['offset'];calloff=struct.unpack_from('<Q',late,rela)[0]
 for name,at,value,width in [('elf-class',start+4,1,1),('abi-record-count',abi+16,MASK,8),('relocation-offset',rela,MASK,8),('relocation-type',rela+8,1,4),('call-opcode',start+sections['.text']['offset']+calloff-1,144,1)]:
  z=bytearray(late);z[at:at+width]=int(value).to_bytes(width,'little');check('malformed-last-'+name,[],bytes(z))
 z=bytearray(late);struct.pack_into('<Q',z,24+191*16,1048577);check('object-length-1MiB-plus-one',[],bytes(z))
 check('trailing-byte',[],late+b'\0');check('truncated-object',[],late[:-1])
 expected={n for n in past if 'old64' not in n};assert set(cases)==expected
 protected=[]
 def nt(name,**kw):
  prior=next(x for x in old['no_touch'] if x['name']==name);out=[]
  for f in (fa,fb):
   z=no_touch_child(f,**kw);assert z['actual']==prior['actual'];out.append(z)
  assert out[0]==out[1];protected.append({'name':name,**out[0]})
 for n in (0,320,576,1599,1601,MASK):nt('output-shape-'+str(n),input_size=MASK,output_size=n,workspace_size=131072)
 for n in (0,65536,131071,131073,MASK):nt('workspace-shape-'+str(n),input_size=MASK,output_size=1600,workspace_size=n)
 for n in (0,15,31,16777217,MASK):nt('input-length-'+str(n),input_size=n,output_size=1600,workspace_size=131072)
 for name,header in [('bad-magic',bytes(32)),('count-zero',b'HIALVS01'+bytes(24)),('count-193',b'HIALVS01'+struct.pack('<Q',193)+bytes(16))]:nt(name,input_size=32,output_size=1600,workspace_size=131072,header=header)
 stack=[]
 harness=a/'stack-test';assert ident(harness.read_bytes())==old['stack_harness_elf']
 for name in sorted(STACK_CASES):
  paths=[a/'stack-cases'/(name+'.'+s) for s in ('bundle','output','workspace')]
  for k,p in zip(('input','output','workspace'),paths):assert ident(p.read_bytes())==past[name][k]
  for tag in ('new-a','new-b'):
   z=subprocess.run([str(harness),str(o/tag/'gate.so'),*map(str,paths),str(past[name]['expected'])],capture_output=True,timeout=60);assert z.returncode==0,(name,z.stderr)
   q=json.loads(z.stdout);assert q=={'status':'PASS','actual_gate_calls':1,'actual_stack_bytes':131072,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'observed_return_code':past[name]['expected'],'exact_output_workspace':True,'read_only_input':True}
   stack.append({'name':name,'cold':tag,**q})
 # Exhaust all binary directed matrices including loops through n=4 in the independent
 # mathematical model. This does not count as a native call.
 model_count=0
 for n in range(1,5):
  for bits in range(1<<(n*n)):
   m=[[bool(bits&(1<<(i*n+j))) for j in range(n)] for i in range(n)]
   assert model(m,False)==model(m,True);model_count+=1
 # Counterbalanced observed old/new exact same input, separate from correctness passes.
 bench=[];select=['chain-32-order-0','chain-32-order-1','chain-64-order-0','chain-64-order-1','chain-128-order-0','chain-128-order-1','chain-192-order-0','chain-192-order-1','full-192-1024-records']
 for k in range(4):
  sequence=select.copy();random.Random(192+ k//2).shuffle(sequence)
  if k%2:sequence.reverse()
  for j,n in enumerate(sequence):
   # 9 cases, even mirror index; opposite arm order per paired block.
   fs=[('old',fo),('new',fa if k<2 else fb)]
   if (j+k)%2:fs.reverse()
   for pos,(tag,f) in enumerate(fs):
    code,out,ws,elapsed=call(f,cases[n]);assert code==0 and ident(out)==past[n]['output'] and ident(ws)==past[n]['workspace']
    bench.append({'block':k,'name':n,'arm':tag,'arm_position':pos,'native_wall_ns':elapsed,'output':ident(out),'workspace':ident(ws)})
 # Precise static arithmetic counts for neutral chain matrix reads vs candidate.
 static=[]
 for n in (16,32,64,128,192):
  for direction in ('forward','reverse'):
   unfinished_visits=n if direction=='forward' else n*(n+1)//2
   static.append({'n':n,'records':2*n-1,'order':direction,'old_resolve_record_pairs':(2*n-1)**2,'old_topology_matrix_reads':n*unfinished_visits,'new_topology_matrix_reads':2*n*n,'old_topology_unfinished_tests':unfinished_visits,'new_topology_scan_checks_upper':n*n if direction=='reverse' else n,'max_indegree':1})
 result={'scope':'Fixed prior neutral metadata only; no graph candidates linked or executed. Earlier profiles exact; only f16 replaced and scratch gap restored. No kernel or giant.','source':ident(SOURCE.read_bytes()),'old_fixed_report':ident(base),'old_gate':go,'new_gate':ga,'two_new_cold_equal':True,'exact_prior_controls':obs,'new_actual_gate_calls':2*len(obs),'prior_positive':sum(x['status']==0 for x in obs),'prior_negative':sum(x['status']!=0 for x in obs),'protected_no_touch_cases_per_new_gate':len(protected),'protected':protected,'actual_protected_stack':stack,'exhaustive_model_graphs':model_count,'static_loop_counts':static,'benchmark':bench,'old_profile_still_exact':old_profile.load_lock()==old_profile.load_lock(),'candidate_objects_linked':0,'candidate_objects_executed':0,'candidate_objects_compiled':0}
 budget(o);assert sum(p.stat().st_size for p in o.rglob('*') if p.is_file())<=12*(1<<20)
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k] for k in ('new_gate','new_actual_gate_calls','prior_positive','prior_negative','protected_no_touch_cases_per_new_gate','exhaustive_model_graphs')},indent=2))
if __name__=='__main__':main()
