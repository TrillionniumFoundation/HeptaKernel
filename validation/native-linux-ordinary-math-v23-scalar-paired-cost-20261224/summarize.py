#!/usr/bin/env python3
"""Recheck persisted measured scalar timings and original source identities."""
import hashlib,json,pathlib,statistics
here=pathlib.Path(__file__).resolve().parent;root=here.parent.parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
raw=(here/'receipt.json').read_bytes();r=json.loads(raw)
header=root/'tests/linux_reference/int_log_locked/include/linux/int_log.h';b=header.read_bytes()
assert blob(b)=='0a6f58c38b61ded3487c02c47dbcc5e08edcf780'
assert sha(b)==r['C_dependency_shim_sha256']['linux/int_log.h']
assert sha((here/'bench.c').read_bytes())==r['bench_C_sha256']
tot=0;res=[]
for p in r['profiles']:
    assert len(p['processes'])==len(p['checks'])==4 and p['input_rows']==16384
    ratios=[];calls=p['timed_calls_per_arm'];reps=calls//p['input_rows'];assert calls%p['input_rows']==0
    for proc in p['processes']:
        assert len(proc['arms'])==8 and len(proc['paired_blocks'])==2
        for b in range(2):
            z=[a for a in proc['arms'] if a['block']==b]
            assert all(a['checksum']==(p['oracle_sum_u64']*reps)&((1<<64)-1) and a['cpu']==r['cpu'] for a in z)
            c=sum(a['elapsed_ns'] for a in z if a['provider']=='C');h=sum(a['elapsed_ns'] for a in z if a['provider']=='H')
            q=proc['paired_blocks'][b];assert c==q['C_ns_total_two_arms'] and h==q['HIA_ns_total_two_arms'] and h/c==q['HIA_over_C']
            ratios.append(h/c);tot+=4*calls
    assert statistics.median(ratios)==p['paired_HIA_over_C_median'] and min(ratios)==p['paired_HIA_over_C_min'] and max(ratios)==p['paired_HIA_over_C_max']
    res.append({k:p[k] for k in ('function','native_symbol','timed_calls_per_arm','paired_HIA_over_C_median','paired_HIA_over_C_min','paired_HIA_over_C_max','C_median_ns_per_call','HIA_median_ns_per_call','baseline_median_ns_per_call')})
assert tot==125829120 and r['wrong_expected_input_control']['exit']==1
out={'scope':'Observed four ordinary external scalar functions only, no end-to-end performance, no inlined C or production/kernel conclusions. All four tested HIA medians are slower; every paired block also slower in this host run. No optimization or implementation changes performed.','receipt_sha256':sha(raw),'source_log_header_original_git_blob':blob(header.read_bytes()),'timed_calls_total_C_plus_HIA':tot,'timed_C_calls':tot//2,'timed_HIA_calls':tot//2,'all_checksum_checks_match':True,'negative_expected_control':r['wrong_expected_input_control'],'results':res,'overhead':r['overhead']}
print(json.dumps(out,indent=2,sort_keys=True))
