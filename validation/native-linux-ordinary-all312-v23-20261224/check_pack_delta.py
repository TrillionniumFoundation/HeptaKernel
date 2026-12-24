#!/usr/bin/env python3
"""Recompute exact 90/2 prior math object difference and all221 ABI identities."""
import argparse,json,hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--math-root',required=True,type=Path);a=p.parse_args();m=a.math_root.resolve()
 assert __debug__
 lockpaths={v:m/'repo/validation'/f'native-linux-ordinary-math-{v}-cold-20261224/source-lock.json' for v in ['v22','v23']}
 locks={v:json.loads(q.read_bytes()) for v,q in lockpaths.items()}
 assert ident(lockpaths['v22'].read_bytes())['git_blob']=='7df6aa78760fff55ac971f3cd4162e76c83cf55e'
 assert ident(lockpaths['v23'].read_bytes())['git_blob']=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
 refs={};catalogs={};objectsets={}
 for v,k in locks.items():
  rows=k['source_objects'];assert len(rows)==92
  results=[]
  for i,r in enumerate(rows):
   if v=='v22':dirs=[m/'ordinary_math_v22_independent_cold1']
   else:dirs=[m/'ordinary_math_v23_independent_cold1',m/'ordinary_math_v23_independent_cold2']
   vals=[ident((d/'objects'/f'{i:02d}.o').read_bytes()) for d in dirs]
   assert all(z['sha256']==r['object_sha256'] for z in vals) and all(z==vals[0] for z in vals)
   results.append({'old_path':r['old_path'],'source_blob':r['source_blob'],'object':vals[0],'prior_cold_objects_rechecked':len(vals)})
  assert len({r['old_path'] for r in results})==92
  objectsets[v]={r['old_path']:r for r in results}
  pth=dirs[0]/'catalog.json';raw=pth.read_bytes();assert sha(raw)==k['catalog_sha256'];catalogs[v]=json.loads(raw)['exports'];refs[v]={'source_lock':ident(lockpaths[v].read_bytes()),'catalog':ident(raw),'commit':k['remote_commit'],'tree':k['remote_tree'],'actual_plt32_sites':k['actual_plt32_sites'],'typed_edges':k['typed_edges']}
 d=[]
 for n,p in objectsets['v22'].items():
  q=objectsets['v23'][n]
  if (p['source_blob'],p['object'])!=(q['source_blob'],q['object']):d.append({'old':p,'new':q})
 assert len(d)==2 and {r['old']['old_path'] for r in d}=={'src/linux_polynomial_calc_v1.hepta','src/linux_polynomial_calc_linked_v1.hepta'}
 a,b=catalogs['v22'],catalogs['v23'];assert set(a)==set(b) and len(a)==221
 assert all(all(a[n][k]==b[n][k] for k in ['hia_arguments','hia_result','effects','c_declaration']) for n in a)
 changed=sorted(n for n in a if a[n]!=b[n]);assert changed==['native_linux_polynomial_calc_linked_v1','native_linux_polynomial_calc_v1']
 print(json.dumps({'status':'PASS_EXACT_V23_PACK_DELTA_90_SAME_2_CHANGED','whole_linux_acceptance':'HOLD','actual_new_link_this_verifier':False,'source_lock_refs':refs,'object_rows_rechecked':92*3,'unchanged_source_and_object_rows':90,'changed_source_and_object_rows':d,'unchanged_abi_signatures':221,'unchanged_complete_catalog_records':219,'changed_catalog_exports':changed},sort_keys=True,indent=2))
if __name__=='__main__':main()
