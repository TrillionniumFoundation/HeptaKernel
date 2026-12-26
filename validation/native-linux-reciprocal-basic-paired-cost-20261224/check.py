#!/usr/bin/env python3
import pathlib,json,hashlib,statistics
here=pathlib.Path(__file__).resolve().parent;root=here.parent.parent
raw=(here/'receipt.json').read_bytes();r=json.loads(raw)
prior=(root/'validation/native-linux-reciprocal-div-v1-20261224/receipt.json').read_bytes();assert hashlib.sha1(b'blob '+str(len(prior)).encode()+b'\0'+prior).hexdigest()==r['original_receipt_blob']
p=json.loads(prior)
assert r['original_generated_rows']==p['generated_reciprocal_division_rows']==482427
assert r['original_arbitrary_valid_shift_rows']==p['arbitrary_struct_valid_shift_rows']==95536
assert r['original_transcript_sha256']==p['transcript_sha256']=='53bd98893f2e60519db935319c4210e6313f858dcca669eceaff1e44f9c0380c'
assert r['invalid_input_executions']==0 and not r['advanced_or_JIT_compiled_or_called']
assert max(q['original_formula_bytes'] for v in r['prior_static_bounds'].values() for q in v.values())==8248
assert all(g['positive']['calls']==1060390 and g['positive']['mismatches']==0 and g['positive']['guard_faults']==2 and g['wrong_expected_exit']==1 and g['wrong_expected']['mismatches']==1 for g in r['actual_guard'])
tot=0;res=[]
for c in r['costs']:
    ratios=[]
    for p in c['processes']:
        assert len(p['arms'])==8
        for a in p['arms']:assert a['checksum']==(c['oracle_sum_u64']*(c['timed_calls_per_arm']//16384))&((1<<64)-1)
        for z in p['paired']:
            ratios.append(z['HIA_total_ns']/z['C_total_ns']);tot+=4*c['timed_calls_per_arm']
    assert statistics.median(ratios)==c['ratio_median'] and min(ratios)==c['ratio_min'] and max(ratios)==c['ratio_max'] and min(ratios)>1
    res.append({k:c[k] for k in ('function','ratio_median','ratio_min','ratio_max','C_median_ns_per_call','HIA_median_ns_per_call','identity_median_ns_per_call')})
assert tot==75497472 and len(res)==2
print(json.dumps({'scope':'Existing basic reciprocal scalar cost only; no numerical change, no advanced/JIT compiled/called, no undefined inputs evaluated.','receipt_sha256':hashlib.sha256(raw).hexdigest(),'defined_original_rows':577963,'historical_no_write_refusals':219,'historical_UB_controls':3,'actual_guarded_calls':2120780,'timed_calls':tot,'all_16_paired_blocks_HIA_slower':True,'results':res},indent=2,sort_keys=True))
