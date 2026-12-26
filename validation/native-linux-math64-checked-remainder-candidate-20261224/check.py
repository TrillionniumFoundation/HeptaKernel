#!/usr/bin/env python3
import json,pathlib,hashlib,statistics,re,sys
here=pathlib.Path(__file__).resolve().parent
raw=(here/'receipt.json').read_bytes();r=json.loads(raw)
def fs(b):return {m.group(1):m.group(0) for m in re.finditer(rb'^fn (\w+)\(.*?^end\n',b,re.M|re.S)}
a,b=fs(pathlib.Path(sys.argv[1]).read_bytes()),fs((here/'candidate.hepta').read_bytes())
assert set(a)==set(b) and len(a)==6
assert all(a[n].splitlines()[0]==b[n].splitlines()[0] for n in a)
assert sum(a[n]!=b[n] for n in a)==3 and all(a[n]==b[n] for n in a if b'remainder' not in n)
assert r['original_valid_rows_by_kind']==[66290,97874,170249] and r['original_undefined_rows_excluded']==[191,376,376]
assert all(g['positive']['calls']==668826 and g['positive']['mismatches']==0 and g['wrong_expected_exit']==1 for g in r['actual_guard'])
assert all(x['quotient_body_unchanged'] and x['old_body_sha256']==x['candidate_body_sha256'] for x in r['machine_comparisons'] if 'remainder' not in x['name'])
assert all(x['candidate_remainder_uses_RDX'] and x['old_body_bytes']-x['candidate_body_bytes']==46 for x in r['machine_comparisons'] if 'remainder' in x['name'])
for x in r['static']:
 for n,sz in x['original_bounds'].items():
  old=r['prior_v23_exact_static_bounds'][n]['forward']['original_formula_bytes']
  assert old-sz==(96 if 'remainder' in n else 0)
cost=[];total=0
for row in r['costs']:
 for c in row['comparisons']:
  ratios=[]
  for p in c['processes']:
   for q in p['paired']:
    ratios.append(q['candidate_total_ns']/q['first_total_ns']);total+=4*row['timed_calls_per_arm']
  assert statistics.median(ratios)==c['ratio_median'] and min(ratios)==c['ratio_min'] and max(ratios)==c['ratio_max']
  cost.append({'function':row['function'],**{k:c[k] for k in ('label','ratio_median','ratio_min','ratio_max','first_median_ns_per_call','candidate_median_ns_per_call')}})
assert total==301989888
print(json.dumps({'scope':'Independent full six ordinary scalar provider candidate; existing v23 remains unchanged. Mixed timing, no robust speed win; no production change.','receipt_sha256':hashlib.sha256(raw).hexdigest(),'defined_rows':334413,'excluded_undefined_not_executed':943,'actual_guarded_calls':1337652,'three_quotient_machine_bodies_exact':True,'three_remainder_body_byte_reduction_each':46,'three_remainder_raw_stack_reduction_each':32,'candidate_max_original_formula_bytes':6520,'timed_calls':total,'comparisons':cost},indent=2,sort_keys=True))
