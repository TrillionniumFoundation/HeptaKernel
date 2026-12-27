#!/usr/bin/env python3
import json,pathlib,hashlib,statistics
p=pathlib.Path(__file__).resolve().parent;raw=(p/'receipt.json').read_bytes();r=json.loads(raw)
assert r['original_defined_rows']==5120 and r['actual_invalid_original_C_calls']==0
assert r['actual_C_profiles']==3 and r['actual_native_cold_profiles']==2
assert r['prior_scalar_stack_bound']['old_engineering_formula_bytes']==8200
assert r['exact_CRC4_only_prefix_digest']=='1336c88e8d5683aa7347df0ef5debdc89c8dd6d1b233c17b30db21528777fdc7'
assert all(z['positive']['calls']==5123 and z['positive']['mismatches']==0 and z['positive']['guard_faults']==2 and z['wrong_expected_exit']==1 for z in r['actual_guard'])
rr=[];total=0
for x in r['processes']:
 for a in x['arms']:assert a['checksum']==(r['oracle_sum_u64']*128)&((1<<64)-1)
 for q in x['paired']:rr.append(q['HIA_total_ns']/q['C_total_ns']);total+=4*r['timed_calls_per_arm']
assert statistics.median(rr)==r['ratio_median'] and min(rr)==r['ratio_min'] and max(rr)==r['ratio_max'] and min(rr)>1
assert total==20971520
print(json.dumps({'scope':'Previously approved public scalar CRC4 only, no real data, network, security or actual kernel. Original implementation unchanged.','receipt_sha256':hashlib.sha256(raw).hexdigest(),'original_defined_rows':5120,'guarded_calls':10246,'original_invalid_C_calls':0,'timed_calls':total,'all_eight_paired_blocks_HIA_slower':True,**{k:r[k] for k in ('ratio_median','ratio_min','ratio_max','C_median_ns_per_call','HIA_median_ns_per_call','identity_median_ns_per_call')}},indent=2,sort_keys=True))
