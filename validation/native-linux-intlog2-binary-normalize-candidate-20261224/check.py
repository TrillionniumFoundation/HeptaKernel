#!/usr/bin/env python3
import hashlib,json,pathlib,sys,re,statistics
here=pathlib.Path(__file__).resolve().parent
orig=pathlib.Path(sys.argv[1]).read_bytes();candidate=(here/'candidate.hepta').read_bytes()
def fs(b):return {m.group(1):m.group(0) for m in re.finditer(rb'^fn (\w+)\(.*?^end\n',b,re.M|re.S)}
old,new=fs(orig),fs(candidate)
assert set(new)=={b'native_linux_intlog2_scalar_v1',b'log_prepare',b'log_compute',b'log_finish',b'log_table',*[f'log_chunk_{k}'.encode() for k in range(4)]}
assert all(new[n]==old[n] for n in new if n!=b'log_prepare')
checks=0
for r in range(32):
    low=1<<(31-r);high=(low<<1)-1
    for v in (low,high):
        n=v;t=0
        for k in (16,8,4,2,1):
            assert 31-(n.bit_length()-1)<2*k
            if n<(1<<(32-k)):n<<=k;t+=k
            assert n<1<<32 and 31-(n.bit_length()-1)<k
        assert t==r and n==v<<r and n>=1<<31;checks+=1
r=json.loads((here/'receipt.json').read_bytes());assert r['new_source_sha256']==hashlib.sha256(candidate).hexdigest()
assert len(r['static'])==2 and all(q['raw']==3760 and q['original_formula']==15400 for q in r['static'])
assert all(x['positive']['calls']==130199 and x['positive']['mismatches']==0 and x['positive']['guard_faults']==2 and x['wrong_expected_exit']==1 for x in r['actual_guard'])
tot=0;cost=[]
for x in r['costs']:
    ratios=[]
    for p in x['processes']:
        for q in p['paired']:
            ratios.append(q['candidate_two_arm_ns']/q['first_two_arm_ns']);tot+=4*x['timed_calls_per_arm']
    assert statistics.median(ratios)==x['median_ratio'] and min(ratios)==x['min_ratio'] and max(ratios)==x['max_ratio']
    cost.append({k:x[k] for k in ('label','median_ratio','min_ratio','max_ratio','median_first_ns_per_call','median_candidate_ns_per_call')})
assert tot==100663296
print(json.dumps({'scope':'Independent scalar candidate, unchanged v23; not pack or production replacement','unchanged_scalar_and_table_functions':len(new)-1,'leading_zero_class_endpoints':checks,'proof':'For residual leading zeros r<2k, shift iff r>=k; after stage residual<k. Repeated with k16/8/4/2/1, sum equals initial r.','receipt_sha256':hashlib.sha256((here/'receipt.json').read_bytes()).hexdigest(),'timed_calls_total':tot,'cost':cost},indent=2,sort_keys=True))
