#!/usr/bin/env python3
"""Exact previously approved 107+15 metadata only. Never link or execute input objects."""
import hashlib,json,os,random,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident
from test_hia_view_prelink192_ordinary import oracle
import hia_view_prelink192 as profile
import hia_view_prelink64 as previous
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def budget(path):
 s=os.statvfs(path);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();assert not o.exists() and not o.is_relative_to(ROOT)
 budget(o.parent)
 math=w/'hk_math_values_20261224';v=math/'repo/validation'
 prior=v/'native-linux-ordinary-math-v23-root15-prelink192-20261224'
 header=(prior/'header.json').read_bytes();index=(prior/'receipt-index.json').read_bytes()
 assert blob(header)=='3cc48c1990b30d9885ca53336df0c518725ba69c' and blob(index)=='bc64cd71042ea907131e50b8600f65c021740911'
 p=json.loads(header); ix=json.loads(index)
 priorfull=(prior/'receipt.json').read_bytes();assert ident(priorfull)=={'bytes':ix['receipt_bytes'],'sha256':ix['receipt_sha256']}
 old107=json.loads(priorfull)
 lock=(v/'native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(lock)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
 same=(HERE.parent/'native-hia-view-prelink192-ordinary-components-v1-20261224/archived-prelink.json').read_bytes()
 assert blob(same)=='425fae36564faf8fd9a53c998238a04220d104ea'
 old15=json.loads(same); rows=[];objects=[];allrec=[]
 def add(b,source,source_hash,origin,expected,ex=None,im=None):
  assert sha(b)==expected and len(b)<=1048576
  rr,rl=records(b)
  exports={n:s for k,n,s in rr if k==2};imports={n:s for k,n,s in rr if k==1}
  if ex is not None:assert set(exports)==set(ex)
  if im is not None:assert set(imports)==set(im)
  # An exact duplicate can be removed only with equal source/object/ABI. Different
  # objects sharing an export are a hard refusal, never silently selected.
  for i,row in enumerate(rows):
   if source==row['source_blob'] or expected==row['object']['sha256']:
    assert source==row['source_blob'] and expected==row['object']['sha256'] and rr==allrec[i]
    row['origins'].append(origin);return i
   assert not set(exports)&{n for k,n,_ in allrec[i] if k==2},'export conflict'
  rows.append({'ordinal':len(rows),'source_blob':source,'source_sha256':source_hash,'object':ident(b),'origins':[origin],'exports':sorted(exports),'imports':sorted(imports),'records':len(rr),'actual_plt32':rl})
  objects.append(b);allrec.append(rr);return len(rows)-1
 for i,r in enumerate(json.loads(lock)['source_objects']):
  a=math/f'ordinary_math_v23_independent_cold1/objects/{i:02}.o';c=math/f'ordinary_math_v23_independent_cold2/objects/{i:02}.o';b=a.read_bytes();assert b==c.read_bytes()
  pr=p['math_roster'][i];assert pr['object_sha256']==r['object_sha256'] and pr['bytes']==len(b)
  add(b,r['source_blob'],r['source_sha256'],'math92',r['object_sha256'],r['exports'],r['actual_plt32'])
 assert len(rows)==92
 # Explicit exact original source paths for the 15 prior approved objects.
 # Prior 107 runner used a temporary directory and did not retain root .o files.
 stages=['lz4-scalar-stage']*3+['lz4hc-hash-stage','lz4hc-sequence-stage']+['842-bit-values-stage']*5+['font-glyph-values-stage']*2+['gf-mktables-values-stage']+['link-abi-envelope-stage']*2
 cc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
 assert sha(cc.read_bytes())==json.loads(lock)['compiler_sha256']
 for r,s in zip(p['root_roster'],stages,strict=True):
  src=(w/'hk_root_20261224'/s/'src'/(r['name']+'.hepta')).read_bytes()
  assert blob(src)==r['source_blob'] and sha(src)==r['source_sha256']
  out=[]
  for _ in range(2):
   x=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert x.returncode==0 and sha(x.stdout)==r['object_sha256'];out.append(x.stdout)
  assert out[0]==out[1] and len(out[0])==r['object_bytes']
  add(out[0],r['source_blob'],r['source_sha256'],'root15_exact_source_rematerialized',r['object_sha256'],r['exports'],r['imports'])
 assert len(rows)==107
 prior15=[]
 for r in old15['actual_objects']:
  b=(w/r['archived_path']).read_bytes();assert ident(b)==r['object'];assert len(records(b)[0])==r['records'] and records(b)[1]==r['actual_plt32']
  prior15.append(add(b,r['source_blob'],None,'P1_15_archive',r['object']['sha256']))
 assert len(objects)==122 and prior15==list(range(107,122))
 assert sum(q['records'] for q in rows)==510 and sum(len(q['exports']) for q in rows)==289 and sum(len(q['imports']) for q in rows)==221
 assert sum(q['actual_plt32'] for q in rows)==511
 # No candidate shared object or executable is produced.
 o.mkdir();(o/'a').mkdir();(o/'b').mkdir();(o/'old64').mkdir()
 core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 la,fa,ga=profile.load_gate(o/'a',core);lb,fb,gb=profile.load_gate(o/'b',core);lc,fc,gc=previous.load_gate(o/'old64',core)
 assert ga==gb and (o/'a/gate.o').read_bytes()==(o/'b/gate.o').read_bytes() and (o/'a/gate.so').read_bytes()==(o/'b/gate.so').read_bytes()
 obs=[]
 def call(name,fn,ids,want=0,new=True):
  raw=[objects[i] for i in ids];payload=bundle(raw);assert len(payload)<=16777216
  status,output,scratch,mem=gate_call_guarded(fn,payload,output_size=1600 if new else 576,scratch_size=131072 if new else 65536)
  assert status==want,(name,status,want)
  r={'name':name,'expected':want,'actual':status,'input':ident(payload),'output':ident(output),'workspace':ident(scratch),'readonly_input_and_canaries':all(v.get('complete_mapping_matches',False) for v in mem.values())}
  assert r['readonly_input_and_canaries']
  if want:assert output==b'\xa5'*len(output);r['output_unchanged']=True
  else:r['oracle']=oracle(raw,output,scratch if new else None)
  obs.append(r);return r
 full=list(range(122));shuf=full.copy();random.Random(192122).shuffle(shuf)
 past={r['name']:r for r in old107['observations']}
 p15={r['name']:r for r in old15['observations']}
 for name,ids in [('forward',list(range(107))),('reverse',list(range(106,-1,-1)))]:
  r=call('prior107-'+name,fa,ids);q=past['all107-'+name]
  assert r['input']==q['payload'] and r['output']==q['output'] and r['workspace']==q['workspace']
 for name,ids in [('forward',prior15),('reverse',prior15[::-1])]:
  r=call('prior15-'+name,fa,ids);q=p15[name+'-192-a']
  assert all(r[k]==q[k] for k in ('input','output','workspace'))
 for name,ids in [('forward',full),('reverse',full[::-1]),('shuffle',shuf)]:
  a=call(name+'-192-a',fa,ids);b=call(name+'-192-b',fb,ids)
  assert all(a[k]==b[k] for k in ('input','output','workspace','oracle'))
  call(name+'-64-capacity',fc,ids,2,False)
 # Provider omission in each prior closed set, and duplicate exact provider.
 for label,provider in [('math',74),('root',92)]:
  call(label+'-missing-provider',fa,[i for i in full if i!=provider],10)
  call(label+'-duplicate-provider',fb,full+[provider],9)
 providers={n:i for i,rr in enumerate(allrec) for k,n,_ in rr if k==2}
 extra=[providers[n] for i in prior15 for k,n,_ in allrec[i] if k==1];assert len(extra)==1 and extra[0]>=107
 provider=extra[0];call('P1-missing-provider',fa,[i for i in full if i!=provider],10);call('P1-duplicate-provider',fb,full+[provider],9)
 call('post-controls',fa,full)
 budget(o.parent)
 result={'scope':'Only exact existing approved 107 math/root metadata plus fifteen archived anonymous numerical objects; zero input-object execution/link, no giant/kernel/production. Root 15 only exact source rematerialization, math and P1 archives read only.','prior_107_commit':'d097a9a31a54e60d06e878a6b9187be333a25220','prior_107_header_blob':blob(header),'prior_107_index_blob':blob(index),'prior_107_receipt':ident(priorfull),'prior_15_commit':'7ae9a75b09eef1cdce89f1dbe8fb917a980bd765','prior_15_receipt_blob':blob(same),'math_source_lock_blob':blob(lock),'objects':rows,'actual_unique_objects':len(rows),'actual_exports':sum(len(q['exports']) for q in rows),'actual_import_records':sum(len(q['imports']) for q in rows),'actual_records':sum(q['records'] for q in rows),'actual_plt32':sum(q['actual_plt32'] for q in rows),'actual_envelope':ident(bundle(objects)),'prior_graphs_exact_replay':4,'duplicate_sources_or_objects':0,'input_object_compiles':30,'input_object_executions':0,'new_candidate_links':0,'actual_positive_metadata_gate_calls':sum(x['actual']==0 for x in obs),'actual_negative_metadata_gate_calls':sum(x['actual']!=0 for x in obs),'gate192':ga,'gate64':gc,'gate_two_cold_equal':True,'whole_linux_acceptance':'HOLD','giant_274_touched':False,'observations':obs}
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in result.items() if k not in ('objects','observations','gate192','gate64')},sort_keys=True))
if __name__=='__main__':main()
