#!/usr/bin/env python3
"""Only exact previously qualified 122 ordinary metadata; three locked profiles."""
import hashlib,json,itertools,os,statistics,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
prior_script=HERE.parent/'native-hia-view-prelink192-approved-union-v1-20261224/run.py'
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
p=prior_script.read_bytes();assert git_blob(p)=='43be15547bd4cea07c0893dca35ee48e31d5397d'
# Exact existing materializer only, not any prior gate execution. It fixes all
# source and object pins, and checks the authorized archives before returning.
prefix=p.decode().split(' # No candidate shared object or executable is produced.',1)[0]
def finish(w,o,rows,objects,allrec,prior15):
 import hia_view_prelink192_indegree as indegree
 import hia_view_prelink192_index as indexed
 previous_dir=HERE.parent/'native-hia-view-prelink192-approved-union-v1-20261224'
 ixraw=(previous_dir/'index.json').read_bytes();assert git_blob(ixraw)=='3808a27d9a3c4a3e8d15c5f0fd69bb43a835c5ff'
 prior_raw=(w/'hk_bit_scan_20261224/prelink192-approved-union-r1/receipt.json').read_bytes()
 ix=json.loads(ixraw);assert ident(prior_raw)=={'bytes':ix['receipt_bytes'],'sha256':ix['receipt_sha256']}
 prior=json.loads(prior_raw);assert prior['objects']==rows and ident(bundle(objects))==prior['actual_envelope']
 assert len(objects)==122 and prior['actual_records']==510
 past={q['name']:q for q in prior['observations']}
 o.mkdir()
 gates={};pins={};keep={}
 core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 for name,mod in (('base',profile),('indegree-a',indegree),('indegree-b',indegree),('index-a',indexed),('index-b',indexed),('old64',previous)):
  d=o/name;d.mkdir();keep[name],gates[name],pins[name]=mod.load_gate(d,core)
 for a,b in (('indegree-a','indegree-b'),('index-a','index-b')):
  assert pins[a]==pins[b] and (o/a/'gate.o').read_bytes()==(o/b/'gate.o').read_bytes() and (o/a/'gate.so').read_bytes()==(o/b/'gate.so').read_bytes()
 assert pins['base']==prior['gate192'] and pins['old64']==prior['gate64']
 full=list(range(122));shuf=full.copy();random.Random(192122).shuffle(shuf)
 cases=[('prior107-forward',list(range(107)),0,'prior107-forward'),('prior107-reverse',list(range(106,-1,-1)),0,'prior107-reverse'),('prior15-forward',prior15,0,'prior15-forward'),('prior15-reverse',prior15[::-1],0,'prior15-reverse')]
 for name,ids in [('forward',full),('reverse',full[::-1]),('shuffle',shuf)]:cases.append((name,ids,0,name+'-192-a'))
 providers={n:i for i,rr in enumerate(allrec) for k,n,_ in rr if k==2};extra=[providers[n] for i in prior15 for k,n,_ in allrec[i] if k==1];assert len(extra)==1 and extra[0]>=107
 for label,provider in [('math',74),('root',92),('P1',extra[0])]:
  for kind,seq,code in [('missing',[i for i in full if i!=provider],10),('duplicate',full+[provider],9)]:
   name=label+'-'+kind+'-provider';cases.append((name,seq,code,name))
 cases.append(('post-controls',full,0,'post-controls'))
 def call(name,arm,ids,want,reference):
  raws=[objects[i] for i in ids];data=bundle(raws);assert len(data)<=16777216
  old=arm=='old64';f=gates[arm];ns=[]
  def timed(*args):
   t=time.perf_counter_ns();r=f(*args);ns.append(time.perf_counter_ns()-t);return r
  code,out,ws,mem=gate_call_guarded(timed,data,output_size=576 if old else 1600,scratch_size=65536 if old else 131072)
  assert code==want and len(ns)==1 and all(x['complete_mapping_matches'] for x in mem.values())
  r={'name':name,'arm':arm,'actual':code,'input':ident(data),'output':ident(out),'workspace':ident(ws),'native_wall_ns':ns[0],'guarded_and_readonly':True}
  ref=past[reference];assert ref['actual']==want and all(ref[k]==r[k] for k in ('input','output','workspace')),(name,arm)
  if want:assert out==b'\xa5'*len(out)
  else:r['oracle']=oracle(raws,out,ws)
  return r
 obs=[]
 for name,ids,want,reference in cases:
  for arm in ('base','indegree-a','indegree-b','index-a','index-b'):obs.append(call(name,arm,ids,want,reference))
 for name,ids in [('forward',full),('reverse',full[::-1]),('shuffle',shuf)]:obs.append(call(name+'-64-capacity','old64',ids,2,name+'-64-capacity'))
 # Six permutations of profile order: balanced positions for all three profiles,
 # case order rotated across blocks; alternate the two cold candidates.
 bench=[];perms=list(itertools.permutations(('base','indegree','index')));seq=[('forward',full),('reverse',full[::-1]),('shuffle',shuf)]
 for block,perm in enumerate(perms):
  for k in range(3):
   name,ids=seq[(k+block)%3]
   for pos,kind in enumerate(perm):
    arm=kind if kind=='base' else kind+('-a' if block%2==0 else '-b')
    r=call(name,arm,ids,0,name+'-192-a');bench.append(dict(r,block=block,arm_position=pos,profile=kind))
 summaries=[]
 for name,_ in seq:
  row={'name':name,'profiles':{}}
  for k in ('base','indegree','index'):
   a=[r for r in bench if r['name']==name and r['profile']==k];assert len(a)==6 and sorted(r['arm_position'] for r in a)==[0,0,1,1,2,2]
   times=[r['native_wall_ns'] for r in a];row['profiles'][k]={'all_ns':times,'median_ns':statistics.median(times),'min_ns':min(times),'max_ns':max(times)}
  summaries.append(row)
 assert len(bench)==54 and len(obs)==73
 stage=sum(p.stat().st_size for p in o.rglob('*') if p.is_file());assert stage<=12*(1<<20);budget(o)
 result={'scope':'Exactly the already-approved 122-object ordinary metadata union #434 83c07747. No other graph or unknown source, no input-object execution/link, no production. 15 root previously approved objects only exact rematerialization, all remaining archived.','prior_commit':'83c077470784ba8402cecc7618673a76720d0be9','prior_script_blob':git_blob(p),'prior_receipt_index_blob':git_blob(ixraw),'prior_receipt':ident(prior_raw),'all_122_roster_exact':True,'objects':rows,'input_object_compiles':30,'input_object_executions':0,'candidate_links':0,'profile_gates':pins,'both_new_profiles_two_cold_identical':True,'actual_correctness_calls':len(obs),'actual_benchmark_calls':len(bench),'observations':obs,'benchmark':bench,'summary':summaries,'stage_bytes':stage,'whole_linux_acceptance':'HOLD','giant_274_touched':False}
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'correctness_calls':len(obs),'benchmark_calls':len(bench),'summary':summaries},indent=2))
exec(compile(prefix+'\n finish(w,o,rows,objects,allrec,prior15)\n',str(prior_script),'exec'),globals())
if __name__=='__main__':main()
