#!/usr/bin/env python3
"""Read only explicit already-approved archived numeric objects; metadata gate, never execute objects."""
import argparse,json,random,sys
from pathlib import Path
from composition import compute,inventory,ARCHIVED,ROOT,HERE
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident
from test_hia_view_prelink192_ordinary import oracle
import hia_view_prelink192 as profile
import hia_view_prelink64 as previous
TYPES={'u64':1,'usize':2,'u32':3,'u8':4,'bool':5,'readbuf':6,'mutbuf':7,'u16':10,'i64':11,'isize':12,'i32':13,'i8':14,'i16':15}
EFFECTS={'read':2,'write':4,'trap':8}
EXPLICIT_PATHS={
 '745110e9652aa4ed9b085fcb1a08017649caad8c8168723cdd54cd4684e07946':'hk_bit_scan_20261224/ewma-ilp32-r3/native.o',
 'abf5dd4a01c884544091943d26b58601108ef5eb9d8b2a66661e6c1389678f02':'hk_bit_scan_20261224/rotate-build-r1/objects/subject.o',
 'f8d5ced981d6014972ed61b21f79f5e9e1d5bd904b57450eab175b9358f7cb4d':'hk_bit_scan_20261224/provenance42-r1/batch-00-corrected/15495aa17246001a74a784c2e796393dea88f69b/cold-a/stdout.o',
 '44634eaabc47deab1a6b07029933ffb2c4bce868cf7177a932f819a5e5cc41c3':'hk_sched_values_20261224/closest-benches-v3-1/v3.o',
 '6ab028e01094831fed3e72d88d34415c3e369ab67a4f5c14f2b1f1a719ba4188':'hk_sched_values_20261224/closest-profiles-probe4/closest.o',
 'efa7db4eff0a0c41c533acab6e7eda6fcb186175535f68e9ea7a657933242ed4':'hk_sched_values_20261224/closest-profiles-build2/prior-lp64.o',
 'bbc238dbf54fbee3ae6480509f119e7efd84be5ff08b0b53dd603311bc899fa2':'hk_sched_values_20261224/closest-benches-v3-1/v2.o',
}
def main():
 import os
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',required=True,type=Path);p.add_argument('--core-compiler',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args();assert __debug__
 w=a.workspace.resolve();o=a.output.resolve();assert not o.exists() and not o.is_relative_to(ROOT)
 st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>=5.3*(1<<30) and st.f_favail>=70000
 audit=compute(w);assert audit==json.loads((HERE/'composition.json').read_text())
 inv,rows,edges=inventory();selected=[c for c in inv['components'][1:] if c['component'] in ARCHIVED]
 pins={b:h for c in selected for b,h in zip(c['sources'],c['objects'])};assert len(pins)==15
 # The new provenance batch's exact prior integer hash artifact is selected by SHA.
 hashblob='fbad941dad4dd4912d11147d15402ea0fc7fb8a9'
 assert hashblob in pins
 paths=dict(EXPLICIT_PATHS);paths[pins[hashblob]]='hk_bit_scan_20261224/provenance42-r1/batch-35/'+hashblob+'/cold-a/stdout.o'
 assert set(paths)<=set(pins.values())
 objects=[];recs=[]
 for b,h in sorted(pins.items()):
  relpath=paths.get(h,'hk_block_values_20261224/six_pr_union_actual_build/cold_0/'+h+'.o')
  f=w/relpath;raw=f.read_bytes();assert sha(raw)==h and len(raw)<=1048576
  rr,rel=records(raw);exp={}
  for k,key in [(1,'imports'),(2,'exports')]:
   for n,(pa,ret,eff) in rows[b][key].items():exp[k,n]=(tuple(TYPES[t] for t in pa),TYPES[ret[0]] if ret else 0,sum(EFFECTS[t] for t in eff))
  assert {(k,n):sig for k,n,sig in rr}==exp
  objects.append((b,raw));recs.append({'source_blob':b,'object':ident(raw),'archived_path':relpath,'records':len(rr),'actual_plt32':rel})
 assert sum(x['records'] for x in recs)==46 and sum(x['actual_plt32'] for x in recs)>0
 o.mkdir();(o/'a').mkdir();(o/'b').mkdir();(o/'old64').mkdir()
 ce=a.core_compiler.resolve();la,fa,ga=profile.load_gate(o/'a',ce);lb,fb,gb=profile.load_gate(o/'b',ce);lc,fc,gc=previous.load_gate(o/'old64',ce)
 assert ga==gb and (o/'a/gate.o').read_bytes()==(o/'b/gate.o').read_bytes() and (o/'a/gate.so').read_bytes()==(o/'b/gate.so').read_bytes()
 root_order=list(range(len(objects)));shuffled=list(root_order);random.Random(19215).shuffle(shuffled)
 observations=[]
 def run(name,fn,seq,expected,new=True):
  raw=[objects[i][1] for i in seq];payload=bundle(raw);assert len(payload)<=16777216
  code,output,scratch,mem=gate_call_guarded(fn,payload,output_size=1600 if new else 576,scratch_size=131072 if new else 65536)
  assert code==expected,(name,code,expected)
  rec={'name':name,'expected':expected,'actual':code,'input':ident(payload),'output':ident(output),'workspace':ident(scratch),'readonly_input_and_canaries':all(v.get('complete_mapping_matches',False) for v in mem.values())}
  # guard helper already asserts complete maps; its field name may differ in old receipts.
  rec['guarded_call_completed']=True
  if expected:assert output==b'\xa5'*len(output);rec['output_unchanged']=True
  else:rec['oracle']=oracle(raw,output,scratch if new else None)
  observations.append(rec);return output
 for name,order in [('forward',root_order),('reverse',root_order[::-1]),('shuffle',shuffled)]:
  x=run(name+'-192-a',fa,order,0);y=run(name+'-192-b',fb,order,0);z=run(name+'-64',fc,order,0,new=False)
  assert x==y and x[:576]==z and x[576:]==bytes(1024)
 # Only one import in this subset; its exact provider is component 8 LP64 wordpart.
 edge=[e for e in edges if e[0] in pins];assert len(edge)==1 and edge[0][2] in pins
 provider=next(i for i,(b,_) in enumerate(objects) if b==edge[0][2])
 missing=[i for i in root_order if i!=provider];dup=root_order+[provider]
 for name,seq,code in [('provider-missing',missing,10),('provider-duplicate',dup,9)]:
  run(name+'-192-a',fa,seq,code);run(name+'-192-b',fb,seq,code)
 report={'status':'PASS_ARCHIVED_NEUTRAL_NUMERIC_COMPONENT_COMPOSITION_METADATA','whole_linux_acceptance':'HOLD','actual_candidate_object_executions':0,'actual_fixture_or_candidate_compiler_runs':0,'actual_new_link_of_candidate_objects':False,'actual_kernel_or_production_changed':False,'math_overlap_counted_new':False,'giant_274_touched':False,'composition':ident((HERE/'composition.json').read_bytes()),'actual_components':sorted(ARCHIVED),'actual_objects':recs,'new192_gate':ga,'old64_gate':gc,'new_gate_cold_identical':True,'observations':observations,'old64_prefix_parity':3,'actual_positive_metadata_gate_calls':9,'actual_negative_metadata_gate_calls':4,'actual_object_bytes':sum(len(q) for _,q in objects),'actual_envelope_input_bytes':len(bundle([q for _,q in objects])),'actual_exports':45,'actual_typed_import_records':1,'actual_total_abi_records':46,'actual_plt32_sites':sum(q['actual_plt32'] for q in recs),'scope':'only fourteen explicitly approved independent ordinary numeric components, prior archived object bytes as metadata; no source bodies or excluded objects read'}
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ['observations','actual_objects','new192_gate','old64_gate']},sort_keys=True))
if __name__=='__main__':main()
