#!/usr/bin/env python3
"""Historical causal edge identity and ordinary current good-output comparison."""
import argparse,collections,ctypes as C,hashlib,json,os,pathlib as P,re
p=argparse.ArgumentParser()
for k in ('receipt-root','prior-edge-root','cfg-root','condition-root','condition-v2-root','condition-v3-root','history-stage','source-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-edge-historic-causality-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def load(pin,root):
 f=root/pin['path'];return f,json.loads(check(f.read_bytes(),pin))
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource();M=(1<<64)-1
pf,plan=load(lock['plan'],a.receipt_root);parts={n:json.loads(check((pf.parent/n).read_bytes(),v)) for n,v in plan['shards'].items() if n.startswith(('selected_rows-','source_typed_edges-'))}
def rows(prefix):return sum([v for n,v in sorted(parts.items()) if n.startswith(prefix)],[])
selected=rows('selected_rows-');edges=rows('source_typed_edges-');assert len(selected)==180 and len(edges)==316
byobj={r['object_sha256']:r for r in selected};owners={n:r['object_sha256'] for r in selected for n in r['exports']};assert len(owners)==477
key=lambda e:(e['caller_object'],e['symbol'],e['provider_object'])
edges={key(e):e for e in edges}
cfgf,cfg=load(lock['cfg_receipt'],a.cfg_root);old=[]
for n,v in sorted(cfg['shards'].items()):
 if n.startswith('edge_ledger-'):old+=json.loads(check((cfgf.parent/n).read_bytes(),v))
proved={key(e) for e in old if e['status']!='UNPROVEN_DYNAMIC_EDGE_HOLD'}
for k,root,prefix in [('condition_receipt',a.condition_root,'conditioned-row-'),('condition_v2_receipt',a.condition_v2_root,'rows-'),('narrow_receipt',a.condition_v3_root,'rows-')]:
 f,v=load(lock[k],root)
 for n,x in sorted(v['shards'].items()):
  if n.startswith(prefix):
   for rr in json.loads(check((f.parent/n).read_bytes(),x)):proved.add(tuple(rr['edge']))
assert len(proved)==76
af,act=load(lock['actual'],a.receipt_root);act=act['terminal_summary'];libs=[]
for i,path in enumerate((a.forward,a.reverse)):
 b=path.read_bytes();assert hashlib.sha256(b).hexdigest()==act['ordered_link_images'][i]['sha256'];libs.append(C.CDLL(str(path.resolve())))
K={'u64':C.c_uint64,'i64':C.c_int64,'u32':C.c_uint32,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool}
srcfn={};sig={}
for h,r in byobj.items():
 f=r['source'];t=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']).decode()
 for m in re.finditer(r'^fn (\w+)\(([^\n]*?)\) -> \(([^\n]*?)\) effects\([^\n]*\) entry\(\w+\)\n(.*?)\nend$',t,re.M|re.S):
  n,ps,ret,body=m.groups();srcfn[h,n]=set(re.findall(r'call\(.*?\) \{"function":"(\w+)"\}',body))
  if n in r['exports']:sig[n]=([p.split(':')[1] for p in ps.split(',') if p],ret)
assert len(sig)==477
confirmed={};declined=[];checks=collections.Counter();witnesses=[]
for hp in lock['historic']:
 hrec=json.loads(check((a.history_stage/hp['stage_name']).read_bytes(),hp));normal=set(hrec['typed_graph']['admitted_object_sha256'])
 assert hrec['typed_graph']['code']==0 and hrec['ordinary_scalar_only'] and not hrec['production_changed']
 ids={o['object']['sha256']:o for o in hrec['object_identities'].values()};assert set(ids)==normal
 hexp={};himp={}
 for h,r in ids.items():
  himp[h]={x['name'] for x in r['actual_abi'] if x['kind']==1 and x['calls']}
  for x in r['actual_abi']:
   if x['kind']==2:assert x['name'] not in hexp;hexp[x['name']]=h
 assert all(n in hexp for x in himp.values() for n in x)
 for h in normal&set(byobj):
  assert ids[h]['source']['sha256']==byobj[h]['source_sha256']
 for label,control in hrec.items():
  if not isinstance(control,dict) or 'mutant_object' not in control or 'mismatches' not in control:continue
  checks['historical_controls_examined']+=1
  wrong=set(control['typed_graph']['admitted_object_sha256']);rem=normal-wrong;add=wrong-normal
  assert len(rem)==len(add)==1 and add=={control['mutant_object']['sha256']} and control['typed_graph']['code']==0
  mutant_old=next(iter(rem))
  if mutant_old not in byobj:continue
  # Exact function-level syntactic call paths where source is selected;
  # unknown historical objects remain maximally conservative: every declared
  # ordinary import is possible, never inferred to be absent.
  def paths(start,goal):
   results=set();unknown=False
   def dfs(h,n,seq,seen):
    nonlocal unknown
    if h==goal:results.add(seq);return
    u=(h,n)
    if u in seen:return
    seen=seen|{u}
    if u in srcfn:
     for c in srcfn[u]:
      if (h,c) in srcfn:dfs(h,c,seq,seen)
      else:
       assert c in himp[h] and c in hexp
       ph=hexp[c];dfs(ph,c,seq+((h,c,ph),),seen)
    else:
     unknown=True
     for c in himp[h]:
      ph=hexp[c];dfs(ph,c,seq+((h,c,ph),),seen)
   dfs(hexp[start],start,(),set());return results,unknown
  for n,x in control['mismatches'].items():
   checks['historical_mismatch_exports_examined']+=1
   if n not in owners or n not in hexp or owners[n]!=hexp[n] or owners[n]==mutant_old:continue
   routes,unknown=paths(n,mutant_old)
   if len(routes)!=1 or unknown or not all(e in edges for e in next(iter(routes),())):
    declined.append(dict(history=hp['stage_name'],control=label,export=n,distinct_paths=len(routes),unknown_other_object_source=unknown,reason='no uniquely attributable exact selected typed path'));continue
   route=next(iter(routes));assert route
   ps,ret=sig[n];args=x['example'];want=x['expected']&M;priorbad=x['observed']&M;assert want!=priorbad and x['count']>0
   if len(args)!=len(ps) or any(t not in K for t in ps+[ret]):declined.append(dict(history=hp['stage_name'],control=label,export=n,reason='example does not map to exact selected scalar ABI'));continue
   # Current exact selected ordinary machine comparison; historical mutant
   # not relinked or executed here, and its causal tests are not claimed as
   # direct current bad-ELF observations.
   actual=[]
   for l in libs:
    f=getattr(l,n);f.argtypes=[K[t] for t in ps];f.restype=K[ret];actual.append(int(f(*args))&M)
   assert actual==[want,want],(n,args,want,actual,ret)
   witness=dict(history=hp['stage_name'],history_head=hp['head'],control=label,export=n,normal_object=owners[n],historical_removed_provider_object=mutant_old,historical_mutant_object=control['mutant_object']['sha256'],historic_normal_graph_sha256=hrec['typed_graph']['output_sha256'],historic_mutant_graph_sha256=control['typed_graph']['output_sha256'],historical_mismatch_count=x['count'],historical_expected=want,historical_mutant_observed=priorbad,example=args,actual_selected_both=actual,unique_exact_selected_typed_route=[list(e) for e in route])
   witnesses.append(witness)
   for e in route:confirmed.setdefault(e,[]).append((hp['stage_name'],label,n))
end=resource()
print(json.dumps(dict(scope=lock['scope'],current_exact_selected_mandatory_or_causal_edges_before=76,current_exact_selected_mandatory_or_causal_edges_after=76,additional_historical_exact_edge_causality_not_current_mutant=len(set(confirmed)-proved),historical_exact_edge_causality_distinct=len(confirmed),historical_already_current_proved=len(set(confirmed)&proved),historical_plus_current_distinct_union=len(proved|set(confirmed)),current_unproven_dynamic_edges_unchanged=316-76,checks=dict(checks),history_witnesses=witnesses,distinct_exact_edge_history=[dict(edge=list(e),previous_current_proved=e in proved,witnesses=v) for e,v in sorted(confirmed.items())],conservative_declined_examples=declined,actual_new_good_native_calls=2*len(witnesses),actual_new_mutant_calls=0,actual_new_builds=0,selected_objects=180,held_objects=103,actual_linux_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),sort_keys=True,indent=2))
