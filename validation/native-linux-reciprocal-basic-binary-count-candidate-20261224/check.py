#!/usr/bin/env python3
import json,pathlib,hashlib,statistics,sys
here=pathlib.Path(__file__).resolve().parent
raw=(here/'receipt.json').read_bytes();r=json.loads(raw);a=pathlib.Path(sys.argv[1]).read_bytes();b=(here/'candidate.hepta').read_bytes()
assert a[a.index(b'block multiplier('):]==b[b.index(b'block multiplier('):]
assert hashlib.sha256(b).hexdigest()==r['candidate_source_sha256']
assert r['machine_evidence']['direct_divide_private_body_exact'] and r['machine_evidence']['old_divide_body_sha256']==r['machine_evidence']['new_divide_body_sha256']
assert r['machine_evidence']['invalid_input_executions']==0 and r['machine_evidence']['invalid_zero_old_count64_preserved_source']
assert r['original_generated_rows']==482427 and r['original_arbitrary_valid_shift_rows']==95536
assert all(q['positive']['calls']==1060390 and q['positive']['mismatches']==0 and q['positive']['guard_faults']==2 and q['wrong_expected_exit']==1 for q in r['actual_guard'])
assert all(x['original_formula_bounds']=={'native_linux_reciprocal_value_packed_v1':9736,'native_linux_reciprocal_divide_scalar_v1':7144} for x in r['static'])
total=0;res=[]
for cost in r['costs']:
 for rnd in cost['rounds']:
  for c in rnd['comparisons']:
   ratios=[]
   for p in c['processes']:
    for q in p['paired']:
     ratios.append(q['candidate_total_ns']/q['first_total_ns']);total+=4*cost['timed_calls_per_arm']
   assert statistics.median(ratios)==c['ratio_median'] and min(ratios)==c['ratio_min'] and max(ratios)==c['ratio_max']
   res.append({'function':cost['function'],'round':rnd['round'],**{k:c[k] for k in ('label','ratio_median','ratio_min','ratio_max','first_median_ns_per_call','candidate_median_ns_per_call')}})
assert total==452984832
assert all(c['ratio_max']<1 for c in res if 'value_packed' in c['function'] and c['label'].startswith('old'))
print(json.dumps({'scope':'Independent basic two-export scalar candidate, original v23 unchanged, no practical kernel claim. Value generation meaningfully faster against old scalar in all paired blocks across both rounds; residual original C gap; direct divide exact machine bytes, observed mixed timing.','receipt_sha256':hashlib.sha256(raw).hexdigest(),'defined_original_rows':577963,'actual_guarded_calls':2120780,'timed_calls':total,'value_formula_bytes_old':8248,'value_formula_bytes_new':9736,'divide_formula_bytes_unchanged':7144,'cost':res},indent=2,sort_keys=True))
