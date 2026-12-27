#!/usr/bin/env python3
import json,pathlib,hashlib,statistics
here=pathlib.Path(__file__).resolve().parent;rraw=(here/'receipt.json').read_bytes();r=json.loads(rraw)
assert r['original_corpus_rows_by_kind']==[66290,97874,170249] and sum(r['original_corpus_rows_by_kind'])==334413
assert r['original_rejected_input_rows_not_called']==[191,376,376] and sum(r['original_rejected_input_rows_not_called'])==943
assert r['original_corpus_digest']=='8da6a9cd575a38882788ba50f4af50416fef0be5a1ecbe678ddfdc4fc3ef148a'
assert r['actual_original_C_profiles']==3 and r['actual_native_profiles']==4
assert max(b['original_formula_bytes'] for s in r['prior_exact_static_bounds'].values() for b in s.values())==6616
assert all(g['positive']['calls']==668826 and g['positive']['mismatches']==0 and g['positive']['guard_faults']==2 and g['wrong_expected_exit']==1 and g['wrong_expected']['mismatches']==1 for g in r['actual_guard'])
total=0;out=[]
for p in r['costs']:
 ratios=[];assert len(p['processes'])==4
 for x in p['processes']:
  assert len(x['arms'])==8
  for a in x['arms']:assert a['checksum']==(p['oracle_sum_u64']*64)&((1<<64)-1)
  for q in x['paired']:
   ratios.append(q['HIA_total_ns']/q['C_total_ns']);total+=4*p['timed_calls_per_arm']
 assert p['paired_ratio_median']==statistics.median(ratios) and p['paired_ratio_min']==min(ratios) and p['paired_ratio_max']==max(ratios) and min(ratios)>1
 out.append({k:p[k] for k in ('function','C_scalar_wrapper','paired_ratio_median','paired_ratio_min','paired_ratio_max','C_median_ns_per_call','HIA_median_ns_per_call','identity_median_ns_per_call')})
assert total==201326592 and len(r['costs'])==6 and r['wrong_expected_cost_control_exit']==1
print(json.dumps({'scope':'Existing ordinary six-export scalar numerical cost only; no candidate or production changes. Original excluded UB never evaluated.','receipt_sha256':hashlib.sha256(rraw).hexdigest(),'actual_original_defined_rows':334413,'excluded_UB_rows':943,'actual_guarded_calls':1337652,'max_original_formula':6616,'timed_calls_total':total,'all_48_paired_blocks_HIA_slower':True,'results':out},indent=2,sort_keys=True))
