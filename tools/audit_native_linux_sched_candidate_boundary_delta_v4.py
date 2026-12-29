#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed append-only ordinary numerical path identity and alternative classification."""
import collections,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LEDGER=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v4-20261224/ledger.json'
PREV=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v3-20261224/ledger.json'
BASE='1f9581d858a96e33bbf73a17e4eaf7eaa4988d93'
HEAD='a48518bf5957fb3eb485b74a42f4572dcfc2520c'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def rec(slug):return 'validation/native-linux-sched-supplied-'+slug+'-20261224/receipt.json'
def load_record(path):return json.loads((ROOT/path).read_text())
def identity(path):
    raw=(ROOT/path).read_bytes();return {'path':path,'bytes':len(raw),'sha256':sha(raw),'blob':blob(raw)}
def evidence(path):
    d=identity(path);d['status']=load_record(path)['status'];return d
def stack_details(path,group=None):
    data=load_record(path)
    if group:
        if 'results' in data and 'guards' in data['results'][0]:
            r=next(x for x in data['results'] if x['group']==group)
            guards=r['guards']
        else:guards=[x for x in data['results'] if x['group']==group]
    else:guards=data.get('guards',data.get('results'))
    assert guards
    gates=[x.get('old_engineering_gate_pass',x.get('static',{}).get('entries',{}).get('native_linux_sched_supplied_word_mask_chain_v1',{}).get('old_16KiB_engineering_bound_pass',False)) for x in guards]
    actual=[x.get('actual_guard',x.get('actual'))['status']=='PASS' for x in guards]
    return {'evidence':evidence(path),'strict_gate':'PASS' if all(gates) else 'HOLD','actual_guard':'PASS' if all(actual) else 'HOLD'}
def describe(path):
    stem=Path(path).stem.removeprefix('linux_sched_supplied_')
    alternate='_stack_alt_v1' in stem
    group=stem.replace('_stack_alt_v1','').removesuffix('_v1').replace('_','-')
    source=identity(path);text=(ROOT/path).read_text()
    ex=re.search(r'^exports\((.*)\)$',text,re.M)[1].split(',')
    signatures=[re.search(r'^fn '+re.escape(e)+r'\(.*$',text,re.M)[0] for e in ex]
    if alternate and group in ('word-zero-masks','zero-bytemask','word-byte-count-mask'):
        numeric_path=rec('word-stack-alt-v1');r=next(x for x in load_record(numeric_path)['results'] if x['group']==group)
        assert r['alt_source_sha256']==source['sha256'];obj=r['alt_object_sha256']
        stack=stack_details(numeric_path,group)
    elif alternate:
        numeric_path=rec(group+'-stack-alt-v1');r=load_record(numeric_path)
        assert r['alt_source_sha256']==source['sha256'];obj=r['alt_object_sha256']
        stack=stack_details(numeric_path)
    else:
        numeric_path=rec(group+'-v1');r=load_record(numeric_path)
        assert r['source_sha256']==source['sha256'];obj=r['native_object_sha256']
        if group in ('word-zero-masks','zero-bytemask','word-mask-projection64','word-byte-count-mask'):
            stack=stack_details(rec('word-value-stack-v1'),group)
        elif group=='word-mask-chain':stack=stack_details(numeric_path)
        elif group in ('word-vector-shift','word-vector-not-blend','word-width-projection'):
            stack=stack_details(rec(group+'-stack-v1'))
        else:stack={'evidence':None,'strict_gate':'NOT_EVALUATED','actual_guard':'NOT_EVALUATED'}
    return dict(source_path=path,source_sha256=source['sha256'],source_blob=source['blob'],source_bytes=source['bytes'],group=group,source_version_kind='mutually_exclusive_alternative' if alternate else 'original_candidate_value_contract',exports=ex,signatures=signatures,object_sha256=obj,numeric_receipt=evidence(numeric_path),historical_numeric_differential_pass=True,**stack)
def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--build-from-remote-verified',type=Path)
    a=p.parse_args()
    if a.build_from_remote_verified:
        d=json.loads(a.build_from_remote_verified.read_text())
        assert (d['base'],d['head'],d['ahead'],d['behind'],d['total_commits'])==(BASE,HEAD,22,0,22)
        assert len(d['commits'])==22 and d['commits'][0]['parent']==BASE and d['commits'][-1]['sha']==HEAD
        assert all(x['sha']==y['parent'] for x,y in zip(d['commits'],d['commits'][1:]))
        rows=d['rows'];assert len(rows)==101 and all(identity(r['path'])==r for r in rows)
        versions=[describe(r['path']) for r in rows if r['path'].startswith('src/')]
        names=collections.Counter(e for v in versions for e in v['exports']);groups=collections.defaultdict(list)
        for v in versions:groups[v['group']].append(v)
        assert len(versions)==16 and len(groups)==9 and len(names)==9
        for g in groups.values():
            assert sum(v['source_version_kind']=='original_candidate_value_contract' for v in g)==1
            if len(g)>1:assert len(g)==2 and g[0]['signatures']==g[1]['signatures']
        pp=PREV.read_bytes();assert json.loads(pp)['own_candidate_source_path_total']==136
        strict_eligible=[v['source_path'] for v in versions if v['strict_gate']==v['actual_guard']=='PASS']
        result=dict(status='PASS',scope='append-only ordinary supplied numerical candidate path identity and same-ABI alternative gate classification; no actual original kernel coverage denominator or live-state change',prior_commit=BASE,fixed_candidate_commit=HEAD,commit_chain=d['commits'],ahead_commits=22,behind_commits=0,added_paths=101,added_paths_verified=101,modified_prior_paths=0,removed_prior_paths=0,added_categories=dict(collections.Counter(r['path'].split('/')[0] for r in rows)),paths=rows,prior_ledger_path=str(PREV.relative_to(ROOT)),prior_ledger_sha256=sha(pp),prior_own_paths=136,new_own_source_versions=16,own_candidate_source_path_total=152,new_distinct_export_names=9,new_source_export_occurrences=16,new_mathematical_contract_groups=9,duplicate_export_names_alternatives={k:v for k,v in names.items() if v>1},source_versions=versions,strict_and_actual_guard_eligible_source_paths=strict_eligible,selected_or_adopted_source_paths=[],original_function_coverage_denominator_claimed=False,new_native_calls=0,new_original_C_rows=0,actual_original_kernel_replacements=0,live_kernel_calls=0,production_promoted=False)
        LEDGER.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    r=json.loads(LEDGER.read_text());assert r['prior_commit']==BASE and r['fixed_candidate_commit']==HEAD
    assert r['ahead_commits']==22 and r['behind_commits']==0 and r['modified_prior_paths']==r['removed_prior_paths']==0
    assert len(r['paths'])==r['added_paths_verified']==101 and all(identity(v['path'])==v for v in r['paths'])
    assert len(r['commit_chain'])==22 and r['commit_chain'][0]['parent']==BASE and r['commit_chain'][-1]['sha']==HEAD and all(x['sha']==y['parent'] for x,y in zip(r['commit_chain'],r['commit_chain'][1:]))
    prior=(ROOT/r['prior_ledger_path']).read_bytes();assert sha(prior)==r['prior_ledger_sha256'] and json.loads(prior)['own_candidate_source_path_total']==136
    versions=[describe(v['source_path']) for v in r['source_versions']];assert versions==r['source_versions'] and len(versions)==16
    names=collections.Counter(e for v in versions for e in v['exports']);assert len(names)==9 and sum(names.values())==16
    groups=collections.defaultdict(list)
    for v in versions:groups[v['group']].append(v)
    assert len(groups)==9 and all(sum(v['source_version_kind']=='original_candidate_value_contract' for v in g)==1 and (len(g)==1 or len(g)==2 and g[0]['signatures']==g[1]['signatures']) for g in groups.values())
    assert r['strict_and_actual_guard_eligible_source_paths']==[v['source_path'] for v in versions if v['strict_gate']==v['actual_guard']=='PASS']
    assert not r['selected_or_adopted_source_paths'] and not r['production_promoted'] and not r['original_function_coverage_denominator_claimed'] and r['actual_original_kernel_replacements']==r['new_original_C_rows']==r['new_native_calls']==0
    assert r['own_candidate_source_path_total']==136+16
    print(json.dumps({'status':'PASS','verified_paths':len(r['paths']),'new_source_versions':len(versions),'new_groups':len(groups),'new_distinct_exports':len(names),'eligible_standalone_candidates':len(r['strict_and_actual_guard_eligible_source_paths']),'actual_kernel_replacements':0},sort_keys=True))
if __name__=='__main__':main()
