#!/usr/bin/env python3
import json,pathlib,hashlib,statistics,re,sys
here=pathlib.Path(__file__).resolve().parent
raw=(here/'receipt.json').read_bytes();r=json.loads(raw);p=json.loads((here/'proof.json').read_bytes())
assert r['proof_receipt_sha256']==hashlib.sha256((here/'proof.json').read_bytes()).hexdigest() and p['total_rows']==r['all_rows']==208880
assert [r[k] for k in ('original_rows','basis_rows','exhaustive_small_rows','boundary_rows')]==[5120,66560,131056,6144]
old=pathlib.Path(sys.argv[1]).read_bytes();new=(here/'candidate.hepta').read_bytes()
body=re.search(rb'^fn native_linux_crc4_supplied_values_v1\(.*?^end\n',old,re.M|re.S).group(0)
prefix=body[:body.index(b'  jump loop(s_crc,masked,aligned)')];suffix=body[body.index(b'block invalid()'):]
assert prefix in new and new.endswith(suffix) and b'native_linux_crc7' not in new
assert r['new_unchanged_guard_and_mask_prefix_sha256']==hashlib.sha256(prefix).hexdigest() and r['new_unchanged_invalid_BAD_suffix_sha256']==hashlib.sha256(suffix).hexdigest()
assert r['invalid_original_C_calls']==0 and all(q['raw']==1664 and q['original_formula']==9112 for q in r['candidate_static'])
assert all(x['positive']['calls']==208883 and x['positive']['mismatches']==0 and x['positive']['guard_faults']==2 and x['wrong_expected_exit']==1 for x in r['actual_guard'])
assert len(r['compiled_mutants'])==2 and all(x['expected']!=x['wrong_actual'] for x in r['compiled_mutants'])
tot=0;cost=[]
for x in r['costs']:
 rr=[]
 for z in x['processes']:
  for q in z['paired']:
   rr.append(q['candidate_total_ns']/q['first_total_ns']);tot+=4*x['timed_calls_per_arm']
 assert statistics.median(rr)==x['median_ratio'] and min(rr)==x['min_ratio'] and max(rr)==x['max_ratio']
 if x['label'].startswith('old'):assert max(rr)<1
 cost.append({k:x[k] for k in ('label','median_ratio','min_ratio','max_ratio','first_median_ns_per_call','candidate_median_ns_per_call')})
assert tot==62914560
print(json.dumps({'scope':'Independent public CRC4 scalar numerical candidate only, no actual data/protocol/security/kernel use, unchanged old provider','receipt_sha256':hashlib.sha256(raw).hexdigest(),'independent_proof_rows':208880,'actual_guard_calls':417766,'original_bound_bytes':9112,'invalid_original_C_calls':0,'timed_calls':tot,'all_old_HIA_paired_blocks_candidate_faster':True,'cost':cost},indent=2,sort_keys=True))
