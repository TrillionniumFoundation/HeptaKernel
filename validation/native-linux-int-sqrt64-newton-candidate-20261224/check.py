#!/usr/bin/env python3
import hashlib,json,pathlib,statistics
here=pathlib.Path(__file__).resolve().parent
raw=(here/'receipt.json').read_bytes();r=json.loads(raw)
sha=lambda b:hashlib.sha256(b).hexdigest()
a=(here/'layout-rejected.hepta').read_bytes();b=(here/'candidate.hepta').read_bytes();block=b'block done(d:u64)\n  ret(d)\n'
assert a.count(block)==b.count(block)==1 and a.replace(block,b'')==b.replace(block,b'')
assert sha(a)==json.loads((here/'layout-rejected.json').read_bytes())['source_sha256'] and sha(b)==r['new_source_sha256']
assert r['actual_original_rows']==r['original_64_typed_rows']+r['original_proof_rows']+r['original_stock_kunit_rows']+r['original_reduced_width_replay_rows']==103294
hist={int(k):v for k,v in r['independent_model_division_count_histogram'].items()};assert sum(hist.values())==103294 and max(hist)==7
assert all(q['raw']==1568 and q['original_formula']==8824 for q in r['static'])
assert all(x['positive']['calls']==103294 and x['positive']['mismatches']==0 and x['positive']['guard_faults']==2 and x['wrong_expected_exit']==1 for x in r['actual_guard'])
tot=0;cost=[]
for x in r['costs']:
    ratios=[]
    for p in x['processes']:
        for q in p['paired']:
            ratios.append(q['candidate_two_arm_ns']/q['first_two_arm_ns']);tot+=4*x['timed_calls_per_arm']
    assert statistics.median(ratios)==x['median_ratio'] and min(ratios)==x['min_ratio'] and max(ratios)==x['max_ratio'] and max(ratios)<1
    cost.append({k:x[k] for k in ('label','median_ratio','min_ratio','max_ratio','median_first_ns_per_call','median_candidate_ns_per_call')})
assert tot==25165824
print(json.dumps({'scope':'Independent ordinary scalar only; unchanged v23 and original gates. No general Linux speed or production replacement claim.','receipt_sha256':sha(raw),'layout_only_reorder_verified':True,'original_numeric_rows':103294,'actual_guard_calls':206588,'max_independent_model_divisions':max(hist),'original_formula_bytes':8824,'timed_calls_total':tot,'all_paired_blocks_candidate_faster':True,'cost':cost},indent=2,sort_keys=True))
