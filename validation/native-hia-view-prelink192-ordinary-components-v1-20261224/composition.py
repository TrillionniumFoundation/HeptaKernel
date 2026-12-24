#!/usr/bin/env python3
"""Fixed small ordinary component accounting, explicitly excluding giant and adjacency."""
import argparse,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
COMP=HERE.parent/'native-linux-six-pr-ordinary-components-v1-20261224'
sys.path.insert(0,str(COMP))
from inventory import inventory,ident,require
# Explicit conservative ordinary memberships; not an inference from a path name.
# Prior owner evidence: checksums on anonymous bytes; copied integer/wordpart,
# EWMA and closest-index inputs; synthetic Dhrystone; literal string/byte helper;
# non-cryptographic supplied hash, packing and base64; numerical interval values.
STRICT={5,6,7,8,9,12,16,19,21,23,25,26,27,29,30,32,35,36,38,39,40,41,42,44,47,49,56,57,59,63,69,70,72,74,75,78,80,84,85,86}
ARCHIVED={8,16,21,26,38,40,41,49,63,69,75,78,85,86}
FRESH_STANDALONE={1,2,4,9}
OWNER_STANDALONE={3,5,6,7,11,12}
def tally(cs):
 n=sum(len(x['sources']) for x in cs);e=sum(x['exports'] for x in cs);t=sum(x['typed_edges'] for x in cs)
 return {'components':len(cs),'objects':n,'exports':e,'typed_import_records':t,'total_abi_records':e+t,'64_capacity_count_fit':n<=64,'192_capacity_count_fit':n<=192,'1024_record_count_fit':e+t<=1024}
def compute(workspace):
 inv,rows,edges=inventory();small=inv['components'][1:];assert len(small)==88 and inv['components'][0]['component']==0
 # No giant source or object body is read. Only previously fixed component and source declaration metadata.
 mpath=workspace/'hk_math_values_20261224/repo/validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json';raw=mpath.read_bytes();assert ident(raw)['git_blob']=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
 m=json.loads(raw);math_sources={x['source_blob'] for x in m['source_objects']};math_names={n for x in m['source_objects'] for n in x['exports']}
 overlap=[];distinct=[];seen=set();all_names=set()
 for c in small:
  s=set(c['sources']);assert not (s&seen);seen|=s;n={k for b in s for k in rows[b]['exports']};assert len(n)==c['exports'] and not n&all_names;all_names|=n
  e=[x for x in edges if x[0] in s];assert len(e)==c['typed_edges'] and all(x[2] in s for x in e)
  assert len(c['objects'])==len(s) and all(len(x)==64 for x in c['objects'])
  if s&math_sources or n&math_names:overlap.append(c)
  else:distinct.append(c)
 assert (tally(small)['objects'],len(all_names),tally(small)['typed_import_records'])==(107,224,28)
 assert tally(overlap)['components']==17 and tally(distinct)['objects']==80
 strict=[c for c in distinct if c['component'] in STRICT];arch=[c for c in strict if c['component'] in ARCHIVED]
 assert {c['component'] for c in strict}==STRICT and {c['component'] for c in arch}==ARCHIVED
 eligible={h:b for c in strict for b,h in zip(c['sources'],c['objects'])}
 sizes={};refs={}
 def put(h,n,path,key):
  if h not in eligible or not isinstance(n,int) or n<=0:return
  if h in sizes:assert sizes[h]==n
  else:sizes[h]=n;refs[h]={'prior_size_metadata':path,'row':key}
 def metadata(path):
  p=workspace/path;return json.loads(p.read_bytes())
 # Read only prior metadata/ordinary artifact file-size stat for explicit eligible IDs.
 base=Path('hk_block_values_20261224/six_pr_union_actual_build/cold_0')
 for h in sorted(eligible):
  p=base/(h+'.o')
  if (workspace/p).is_file():put(h,(workspace/p).stat().st_size,str(p),'prior exact SHA filename stat; frozen180 receipt')
 p=Path('hk_lib_string_20261224/repo/validation/native-linux-ordinary-post-v8-link-smoke-v12-20261224/report.json')
 for q in metadata(p)['objects']:put(q['object_sha256'],q.get('object_bytes'),str(p),q['module'])
 prefix=Path('hk_bit_scan_20261224/repo/validation/native-linux-six-pr-ordinary-machine-provenance-v1-20261224')
 for i in range(0,42,7):
  p=prefix/f'batch-{i:02}.json'
  for q in metadata(p)['results']:
   z=q['inspection']['object'];put(z['sha256'],z['bytes'],str(p),q['source']['git_blob'])
 # Specific metadata rows directly confirmed by owner, no source body opened.
 def visit(x,p):
  if isinstance(x,dict):
   for a,b in [('object_sha256','object_bytes'),('sha256','bytes')]:put(x.get(a),x.get(b),str(p),'exact matching nested metadata')
   for z in x.values():visit(z,p)
  elif isinstance(x,list):
   for z in x:visit(z,p)
 for p in [Path('hk_bit_scan_20261224/ewma-ilp32-r3/report.json'),Path('hk_bit_scan_20261224/rotate-build-r1/report.json'),Path('hk_lib_string_20261224/repo/validation/native-linux-stable-index-sort-stack-alt-v1-20261224/report.json'),Path('hk_block_values_20261224/compactidentity_publish/validation/native-linux-held-ordinary-compact-identity-v2-20261224/paired-identities-01.json')]:visit(metadata(p),p)
 archived_paths={
 '02c09ac71aad4ae230663a5ee08af2a77ace307de7aa10383b8fa7f5709a0fee':'hk_block_values_20261224/crc64_build/cold_a.o',
 '44634eaabc47deab1a6b07029933ffb2c4bce868cf7177a932f819a5e5cc41c3':'hk_sched_values_20261224/closest-benches-v3-1/v3.o',
 '6ab028e01094831fed3e72d88d34415c3e369ab67a4f5c14f2b1f1a719ba4188':'hk_sched_values_20261224/closest-profiles-probe4/closest.o',
 'efa7db4eff0a0c41c533acab6e7eda6fcb186175535f68e9ea7a657933242ed4':'hk_sched_values_20261224/closest-profiles-build2/prior-lp64.o',
 'bbc238dbf54fbee3ae6480509f119e7efd84be5ff08b0b53dd603311bc899fa2':'hk_sched_values_20261224/closest-benches-v3-1/v2.o'}
 for h,p in archived_paths.items():
  if h in eligible and (workspace/p).is_file():put(h,(workspace/p).stat().st_size,p,'owner exact archived identity size metadata')
 # Prior receipt graph has stable sort size; verify directly rather than infer.
 ready=[c for c in strict if all(h in sizes for h in c['objects'])]
 known_bytes=sum(sizes[h] for c in ready for h in c['objects'])
 assert all(sizes[h]<=1048576 for c in ready for h in c['objects'])
 result={'status':'PASS_STATIC_ONLY_SMALL_COMPONENT_COMPOSITION_WITH_EXPLICIT_SCOPE_HOLDS','whole_linux_acceptance':'HOLD','production_changed':False,'giant_component_body_read_or_linked':False,'actual_candidate_executions':0,'actual_new_prelink_this_audit':False,'component_inventory':ident((COMP/'inventory.json').read_bytes()),'math_v23_source_lock':ident(raw),'all_non_giant_prior_inventory_static_capacity_potential':tally(small),'math_overlap_not_counted_new':tally(overlap),'non_math_prior_inventory_static_capacity_potential':tally(distinct),'strict_explicit_ordinary_membership':tally(strict),'strict_exact_size_evidence_complete_components':{**tally(ready),'object_bytes':known_bytes,'envelope_input_bytes':known_bytes+16+16*sum(len(x['sources']) for x in ready),'all_objects_at_most_1MiB':True},'archived_neutral_numeric_subselection':tally(arch),'new_independently_linked_standalone_ids':sorted(FRESH_STANDALONE),'prior_owner_confirmed_standalone_ids_not_retested':sorted(OWNER_STANDALONE),'math_overlap_component_ids':sorted(c['component'] for c in overlap),'scope_adjacency_or_not_selected_component_ids':sorted(c['component'] for c in distinct if c['component'] not in STRICT),'strict_component_ids':sorted(STRICT),'archive_component_ids':sorted(ARCHIVED),'strict_known_size_rows':[{'object_sha256':h,'source_blob':eligible[h],'object_bytes':sizes[h],**refs[h]} for h in sorted(sizes)],'strict_missing_size_rows':[{'object_sha256':h,'source_blob':eligible[h]} for h in sorted(eligible.keys()-sizes.keys())]}
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',required=True,type=Path);a=p.parse_args();print(json.dumps(compute(a.workspace.resolve()),sort_keys=True,indent=2))
