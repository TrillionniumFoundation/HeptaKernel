#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only audit of exact ordinary candidate delta snapshot; no runtime action."""
import collections,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LEDGER=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v3-20261224/ledger.json'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def main():
    d=json.loads(LEDGER.read_text())
    assert d['prior_commit']=='c7e8e542213e3a7db08847de8ac155e5a5b39df9' and d['fixed_candidate_commit']=='dbfb15663bb6ad9d08f5c8ebdf69a7bad50cd513'
    assert d['ahead_commits']==34 and d['behind_commits']==0 and d['modified_prior_paths']==d['removed_prior_paths']==0
    rows={r['path']:r for r in d['paths']};assert len(rows)==d['added_paths_verified']==d['added_paths']==144
    for path,r in rows.items():
        raw=(ROOT/path).read_bytes();assert (len(raw),sha(raw),blob(raw))==(r['bytes'],r['sha256'],r['blob'])
        assert r['mode'] in ('100644','100755')
    prev=(ROOT/d['prior_ledger_path']).read_bytes();assert sha(prev)==d['prior_ledger_sha256'] and json.loads(prev)['own_candidate_source_path_total']==114
    assert collections.Counter(x.split('/')[0] for x in rows)==d['added_categories']
    names=collections.Counter();groups=set();paths=set()
    for v in d['source_versions']:
        p=v['source_path'];paths.add(p);groups.add(v['group']);s=(ROOT/p).read_text()
        assert (rows[p]['sha256'],rows[p]['blob'])==(v['source_sha256'],v['source_blob'])
        ex=re.search(r'^exports\((.*)\)$',s,re.M)[1].split(',');assert ex==v['exports'];names.update(ex)
        sigs=[re.findall(r'^fn '+re.escape(e)+r'\(.*$',s,re.M) for e in ex];assert all(len(x)==1 for x in sigs) and [x[0] for x in sigs]==v['signatures']
        rec=(ROOT/v['receipt_path']).read_text();assert rows[v['receipt_path']]['blob']==v['receipt_blob'] and sha(rec.encode())==v['receipt_sha256'] and v['source_sha256'] in rec
        assert json.loads(rec)['status']==v['value_or_stack_status']
    assert paths=={p for p in rows if p.startswith('src/')} and len(paths)==d['new_own_source_versions']==22
    assert len(groups)==d['new_mathematical_contract_groups']==15 and sum(names.values())==24 and len(names)==20
    assert {k:v for k,v in names.items() if v>1}==d['duplicate_export_names_alternatives']
    assert d['own_candidate_source_path_total']==114+22 and not d['original_function_coverage_denominator_claimed'] and not d['production_promoted'] and d['actual_original_kernel_replacements']==0 and d['new_original_C_rows']==d['new_native_calls']==0
    for k,v in d['separate_stack_evidence'].items():
        q=(ROOT/v['path']).read_bytes();r=json.loads(q)
        assert sha(q)==v['sha256'] and r['status']==v['status'] and all(t['guard']['status']=='PASS' for t in r['results'])==v['actual_guard_pass']
        assert r.get('old_engineering_gate_pass',False)==v['entry_gate_pass']
    print(json.dumps({'status':'PASS','verified_paths':len(rows),'source_versions':len(paths),'contract_groups':len(groups),'export_occurrences':sum(names.values()),'distinct_export_names':len(names),'kernel_replacements':0},sort_keys=True))
if __name__=='__main__':main()
