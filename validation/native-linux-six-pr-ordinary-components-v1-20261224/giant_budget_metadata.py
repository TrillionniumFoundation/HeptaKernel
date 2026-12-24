#!/usr/bin/env python3
"""Read earlier approved artifact-size metadata only; no compiler, source bodies, object bytes or link."""
import argparse,json,sys
from pathlib import Path
from inventory import inventory,HERE
from verify import ident,require
def compute(workspace):
 report,rows,_=inventory();c=report['components'][0];require(len(c['sources'])==274,'wrong component')
 # Network-identifier adjacent member expressly excluded from any new giant link.
 held={b for b in c['sources'] if any(o['path']=='src/linux_mac_pton_v1.hepta' for o in rows[b]['occurrences'])}
 require(len(held)==1,'wrong held roster')
 eligible={h:b for b,h in zip(c['sources'],c['objects']) if b not in held}
 sizes={};evidence={}
 def reg(h,n,source):
  if h not in eligible or not isinstance(n,int) or n<=0:return
  if h in sizes:require(sizes[h]==n,'existing size evidence disagrees')
  else:sizes[h]=n;evidence[h]=source
 def data(path):
  raw=(workspace/path).read_bytes();return json.loads(raw),ident(raw)
 def source(path,info,extra=None):
  return {'metadata_path':str(path),'metadata_identity':info,**(extra or {})}
 # Prior frozen180 actual machine objects were named by exact SHA, with all identities
 # independently read at that acceptance. Current run uses only current stat sizes.
 base=Path('hk_block_values_20261224/six_pr_union_actual_build/cold_0')
 p=Path('hk_block_values_20261224/sixpractual_publish/validation/native-linux-six-pr-ordinary-selected-actual-link-v1-20261224/receipt.json')
 x,info=data(p);require(x['post_run_identity_check']['all_180_cold_machine_sha_and_bytes_independently_reread'] is True,'wrong prior frozen receipt')
 for h in sorted(eligible):
  obj=base/(h+'.o')
  if (workspace/obj).is_file():reg(h,(workspace/obj).stat().st_size,source(p,info,{'prior_exact_artifact_stat':str(obj)}))
 # Existing #438 184-object actual receipt contains explicit recorded byte lengths.
 p=Path('hk_lib_string_20261224/repo/validation/native-linux-ordinary-post-v8-link-smoke-v12-20261224/report.json');x,info=data(p)
 for v in x['objects']:reg(v['object_sha256'],v.get('object_bytes'),source(p,info))
 # Prior v22 independent cold source-lock order and actual receipt fix each object's SHA.
 p=Path('hk_math_values_20261224/repo/validation/native-linux-ordinary-math-v22-cold-20261224/source-lock.json');x,info=data(p)
 rp=Path('hk_math_values_20261224/ordinary_math_v22_independent_cold1/receipt.json');rr,ri=data(rp);require(rr['objects_exact']==92,'wrong prior cold result')
 for i,v in enumerate(x['source_objects']):
  h=v['object_sha256'];obj=rp.parent/'objects'/f'{i:02}.o'
  if h in eligible and (workspace/obj).is_file():reg(h,(workspace/obj).stat().st_size,source(p,info,{'prior_exact_artifact_stat':str(obj),'prior_actual_receipt_identity':ri}))
 # Fresh 42 already fixed in P1; no object opens.
 prefix=Path('hk_bit_scan_20261224/repo/validation/native-linux-six-pr-ordinary-machine-provenance-v1-20261224')
 for start in range(0,42,7):
  p=prefix/f'batch-{start:02}.json';x,info=data(p)
  for v in x['results']:
   z=v['inspection']['object'];reg(z['sha256'],z['bytes'],source(p,info))
 # Independent compact NLS alternatives: only metadata for selected matching object SHA.
 prefix=Path('hk_block_values_20261224/compactidentity_publish/validation/native-linux-held-ordinary-compact-identity-v2-20261224')
 for suffix in ['01','02']:
  p=prefix/f'paired-identities-{suffix}.json';x,info=data(p)
  for v in x:
   z=v['selected_object'];reg(z['sha256'],z['bytes'],source(p,info))
 # Individual ordinary value receipts used only for exact source/object rows still missing.
 for name in ['closest-tuple-r3','copied-bitmap-weight-r1','copied-pair-weight-direct-r2','count-order-r1','dynamic-bitfield-r1','fixp-interpolate-r1','fns32-r1','linear-range-array-count-r3','linear-range-r1','scalar-parity-fns-r2','temperature-ilp32-r1']:
  p=Path('hk_bit_scan_20261224')/name/'report.json';x,info=data(p)
  for v in x.get('source_objects',{}).values():
   z=v.get('object',{});reg(z.get('sha256'),z.get('bytes'),source(p,info))
 # Stack alternate receipt may use object size as a distinct top-level or nested field.
 p=Path('hk_lib_string_20261224/repo/validation/native-linux-scanf-numeric-literal-stack-alt-v1-20261224/receipt.json')
 if not (workspace/p).is_file():p=p.with_name('report.json')
 if (workspace/p).is_file():
  x,info=data(p)
  def visit(v):
   if isinstance(v,dict):
    for hkey,bkey in [('object_sha256','object_bytes'),('sha256','bytes'),('candidate_object_sha256','candidate_object_bytes')]:reg(v.get(hkey),v.get(bkey),source(p,info))
    for z in v.values():visit(z)
   elif isinstance(v,list):
    for z in v:visit(z)
  visit(x)
 # Compact exact index: source and object identities bind through the fixed inventory.
 refs=[];ref_keys={};entries=[];ordinal={b:i for i,b in enumerate(c['sources'])}
 for h in sorted(sizes):
  v=dict(evidence[h]);artifact=v.pop('prior_exact_artifact_stat',None);key=json.dumps(v,sort_keys=True)
  if key not in ref_keys:ref_keys[key]=len(refs);refs.append(v)
  entries.append([ordinal[eligible[h]],sizes[h],ref_keys[key],artifact])
 entries.sort()
 require(len({x[0] for x in entries})==len(entries) and all(c['sources'][x[0]] not in held for x in entries),'bad entry index')
 missing=[{'source_blob':eligible[h],'object_sha256':h} for h in sorted(eligible.keys()-sizes.keys())]
 lower=sum(sizes.values())
 # ELF64 dynamic symbol record lower bound only, not a prediction of actual output.
 # All 818 dynamic exports would require distinct symbols plus null, each 24 bytes.
 elf_min=64+24*(c['exports']+1)
 return {'status':'HOLD_GIANT_SCOPE_ADJACENCY_NO_NEW_BUILD_OR_LINK','actual_compiler_runs':0,'actual_new_link':False,'actual_candidate_calls':0,'whole_linux_acceptance':'HOLD','production_changed':False,'component_inventory':ident((HERE/'inventory.json').read_bytes()),'component':0,'component_source_count':274,'exports':818,'typed_edges':555,'scope_hold_source_blobs':sorted(held),'scope_hold_reason':'network-identifier adjacent source not newly admitted; same-name historic scope does not grant new giant-link approval','held_source_or_object_body_read':False,'safe_existing_size_evidence_objects':len(sizes),'safe_missing_size_evidence_objects':len(missing),'safe_object_byte_lower_bound':lower,'whole_274_exact_total_unknown':True,'candidate_ELF64_header_plus_minimum_dynamic_symbol_bytes':elf_min,'hypothetical_single_cold_phase_conservative_lower_bound_bytes':lower+elf_min,'stage_cap_bytes':12*(1<<20),'budget_eligibility_not_established':True,'prior_size_metadata_only':True,'missing_safe_object_sizes':missing,'entry_columns':['component_source_ordinal_zero_based','recorded_object_bytes','prior_metadata_reference_index','prior_exact_artifact_stat_or_null'],'prior_metadata_references':refs,'entries':entries}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',type=Path,required=True);a=p.parse_args();print(json.dumps(compute(a.workspace.resolve()),sort_keys=True,separators=(',',':')))
