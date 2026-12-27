#!/usr/bin/env python3
import json,pathlib,hashlib,re,statistics,sys
here=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes();newton=pathlib.Path(sys.argv[2]).read_bytes();candidate=(here/'candidate.hepta').read_bytes()
def funcs(b):return {m.group(1):m.group(0) for m in re.finditer(rb'^fn (\w+)\(.*?^end\n',b,re.M|re.S)}
a,b,c=funcs(old),funcs(newton),funcs(candidate)
assert set(a)==set(c)=={b'native_linux_int_sqrt32_v1',b'native_linux_int_sqrt64_v1'}
assert c[b'native_linux_int_sqrt32_v1']==a[b'native_linux_int_sqrt32_v1'] and c[b'native_linux_int_sqrt64_v1']==b[b'native_linux_int_sqrt64_v1']
raw=(here/'receipt.json').read_bytes();r=json.loads(raw);assert hashlib.sha256(candidate).hexdigest()==r['new_provider_sha256']
assert r['actual_typed_relocations']==2 and r['real_link_orders']==2
assert r['complete_scalar32_rows']+r['complete_scalar64_rows']==r['total_rows']==205942
assert all(x['positive']['calls']==411884 and x['positive']['mismatches']==0 and x['positive']['guard_faults']==2 and x['wrong_expected_exit']==1 and x['wrong_expected']['mismatches']==2 for x in r['actual_guard'])
assert max(b['original_formula'] for x in r['static'] for b in x['actual_export_bounds'].values())==11080
assert len(r['negative_controls'])==6
total=0;cost=[]
for x in r['costs']:
    ratios=[]
    for p in x['processes']:
        for q in p['paired']:
            ratios.append(q['candidate_two_arm_ns']/q['first_two_arm_ns']);total+=4*x['timed_calls_per_arm']
    assert statistics.median(ratios)==x['median_ratio'] and min(ratios)==x['min_ratio'] and max(ratios)==x['max_ratio'] and max(ratios)<1
    cost.append({k:x[k] for k in ('label','median_ratio','min_ratio','max_ratio','median_first_ns_per_call','median_candidate_ns_per_call')})
assert total==25165824
print(json.dumps({'scope':'Independent complete ordinary two-export provider and unchanged typed consumer; no v23 selection, no production change','receipt_sha256':hashlib.sha256(raw).hexdigest(),'source_sqrt32_exact':True,'source_newton64_exact':True,'typed_actual_imports':2,'rows':r['total_rows'],'guarded_calls':823768,'max_original_formula_bytes':11080,'timed_calls':total,'all_paired_blocks_candidate_faster':True,'cost':cost},indent=2,sort_keys=True))
