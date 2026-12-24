#!/usr/bin/env python3
"""Compare independent neutral name-index gate with fixed exact prior fixtures."""
import hashlib,json,os,random,shutil,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate,elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident
from test_hia_view_prelink192_ordinary import oracle,start_guard,STACK_CASES,MASK
from test_hia_view_prelink32 import no_touch_child
import hia_view_prelink192_indegree as old_profile
import author
SOURCE=ROOT/'src/hia_view_prelink192_index.hepta'
SOURCE_SHA='a25aaf971b7be2521f2d3e98815b7c1e1e3cbaa766262882e81441fd1241bdff'
OBJECT_SHA='33802d3b865f593846a2bba9434303da38d10a7de7e38e523447ad22672dd9eb'
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def resolver_model(rows,indexed):
 # All names intentionally collide in this independent tiny index model.
 slots=[None]*16
 def slot(name):
  i=0
  while slots[i] is not None and slots[i][0]!=name:i=(i+1)%len(slots)
  return i
 if indexed:
  for j,(kind,name,sig) in enumerate(rows):
   if kind!=2:continue
   i=slot(name);v=slots[i]
   slots[i]=(name,j,False) if v is None else (name,v[1],True)
 writes=[]
 for i,(kind,name,sig) in enumerate(rows):
  if indexed:
   v=slots[slot(name)];hits=[] if v is None else [v[1]]* (2 if v[2] else 1)
  else:hits=[j for j,(k,n,t) in enumerate(rows) if k==2 and n==name]
  if len(hits)>1:return 9,writes
  if kind==1:
   if not hits:return 10,writes
   if rows[hits[0]][2]!=sig:return 8,writes
   writes.append((i,hits[0]))
 return 0,writes

def probe_stats(raws):
 table=[None]*2048;collisions=0;max_probe=0;queries=0
 def slot(name):
  nonlocal collisions,max_probe,queries
  h=0
  for x in name.encode():h=(h*131+x)&2047
  steps=1
  while table[h] is not None and table[h]!=name:
   h=(h+1)&2047;steps+=1
  collisions+=steps-1;max_probe=max(max_probe,steps);queries+=1
  return h
 rec=[r for q in raws for r in records(q)[0]]
 for k,n,s in rec:
  if k==2:table[slot(n)]=n
 for k,n,s in rec:slot(n)
 return {'records':len(rec),'occupied_slots':sum(x is not None for x in table),'lookup_queries':queries,'unequal_full_name_collisions':collisions,'max_probe':max_probe,'model_only_probe_count_not_native_instrumentation':True}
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
 lo,fo,go=old_profile.load_gate(o/'old',core);assert go['object_sha256']=='51ea7282570c4e79baf600c4139a910b28171d6960cebaea81a6744ad95b8186'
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
 # Exact existing neutral fixtures, several simultaneous faults in differing
 # record order. Compare original-qualified predecessor and candidate whole workspace.
 extra=[]
 d0=fixture('dense-000');missing=fixture('missing-caller');wrong=fixture('wrong-type')
 scenarios=[
  ('missing-before-duplicate',[missing,d0,d0],10),
  ('duplicate-before-missing',[d0,d0,missing],9),
  ('signature-before-missing-duplicate',[caller,wrong,missing,d0,d0],8),
  ('missing-before-signature-duplicate',[missing,caller,wrong,d0,d0],10),
  ('duplicate-before-signature-missing',[d0,d0,caller,wrong,missing],9),
  ('earlier-bound-import-then-missing',[caller,provider,missing,d0,d0],10),
  ('earlier-bound-import-then-duplicate',[caller,provider,d0,d0,missing],9),
 ]
 for name,raws,want in scenarios:
  data=bundle(raws);x=call(fo,data);y=call(fa,data);z=call(fb,data)
  assert x[:3]==y[:3]==z[:3] and x[0]==want and y[1]==b'\xa5'*1600
  extra.append({'case':name,'status':want,'input':ident(data),'output':ident(y[1]),'workspace':ident(y[2]),'both_cold_exact':True})
 stats=probe_stats(dense);assert stats['occupied_slots']==1024 and stats['unequal_full_name_collisions']>0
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
 # Exhaust short ordered records with deliberately colliding distinct names,
 # duplicates, missing imports and mismatching signatures. Only independent model.
 import itertools
 model_count=0
 variants=list(itertools.product((1,2),('a','b'),(0,1)))
 for n in range(1,7):
  for rr in itertools.product(variants,repeat=n):
   assert resolver_model(rr,False)==resolver_model(rr,True);model_count+=1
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
 result={'scope':'Fixed prior neutral metadata only; no graph candidates linked or executed. Earlier profiles exact; only f16 replaced and scratch gap restored. No kernel or giant.','source':ident(SOURCE.read_bytes()),'old_fixed_report':ident(base),'old_gate':go,'new_gate':ga,'two_new_cold_equal':True,'exact_prior_controls':obs,'new_actual_gate_calls':2*len(obs),'prior_positive':sum(x['status']==0 for x in obs),'prior_negative':sum(x['status']!=0 for x in obs),'protected_no_touch_cases_per_new_gate':len(protected),'protected':protected,'actual_protected_stack':stack,'exhaustive_ordered_collision_model_rows':model_count,'actual_multi_error_cases':extra,'dense_probe_model':stats,'benchmark':bench,'old_profile_still_exact':old_profile.load_lock()==old_profile.load_lock(),'candidate_objects_linked':0,'candidate_objects_executed':0,'candidate_objects_compiled':0}
 budget(o);assert sum(p.stat().st_size for p in o.rglob('*') if p.is_file())<=12*(1<<20)
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k] for k in ('new_gate','new_actual_gate_calls','prior_positive','prior_negative','protected_no_touch_cases_per_new_gate','exhaustive_ordered_collision_model_rows')},indent=2))
if __name__=='__main__':main()
