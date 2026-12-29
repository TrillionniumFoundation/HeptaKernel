#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate four candidate revisions, mathematical proof and replay from actual adoption."""
import argparse,collections,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v2-20261224'
OLD=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v1-20261224'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def identity(path):
    d=(ROOT/path).read_bytes();return dict(path=path,sha256=sha(d),git_blob=blob(d))
def generate(snapshot):
    s=json.loads(snapshot.read_bytes());p=s['pr'];c=s['compare'];old=json.loads((OLD/'ledger.json').read_bytes());old_snap=json.loads((OLD/'remote-snapshot.json').read_bytes())
    assert p['draft'] and p['state']=='open' and not p['merged'] and p['number']==439
    assert old['status']=='PASS' and p['base_sha']==old['remote_pr']['base_sha'] and c['base']==old['remote_pr']['head_sha']==c['merge_base_commit']['sha'] and c['head']==p['head_sha']=='9adbc0db1ad2a884da04f28a0f8ca89cc0132ec2'
    assert c['ahead_by']==c['total_commits']==p['commits']-old['remote_pr']['commits']==12 and c['behind_by']==0 and not c['too_large']
    before=set(old_snap['all_changed_paths']);assert len(before)==926;add={r['filename'] for r in c['files']};assert len(add)==len(c['files'])==52 and not add&before
    assert all(r['status']=='added' and r['deletions']==0 and not r['previous_filename'] for r in c['files']) and sorted(before|add)==s['all_changed_paths'] and len(before|add)==p['changed_files']==978
    pins={r['path']:r['git_blob'] for r in s['added_path_identities']};assert len(pins)==len(s['added_path_identities'])==52 and set(pins)==add and all(identity(f)['git_blob']==v for f,v in pins.items())
    new=[]
    for name in ('lp64_v1','profiles_v2','profiles_v3','profiles_v4'):
        source='src/linux_sched_supplied_closest_index_'+name+'.hepta'
        recip='validation/native-linux-sched-supplied-closest-index-'+name.replace('_','-')+'-20261224/receipt.json'
        assert source in add and recip in add;d=json.loads((ROOT/recip).read_bytes());assert d['status']=='PASS' and not d['deployment'] and d['live_scheduler_calls']==0 and d['source_sha256']==identity(source)['sha256']
        new.append(dict(source=identity(source),receipt=identity(recip),object_sha256=d['native_object_sha256'],comparison_rows=d['comparison_cases'],original_contracts=['find_closest','find_closest_descending'],runtime_replacement=False))
    assert {r['source']['path'] for r in new}=={p for p in add if p.startswith('src/')}
    def rec(name,filename='receipt.json'):
        path=f'validation/native-linux-{name}-20261224/{filename}';assert path in add;return json.loads((ROOT/path).read_bytes())
    sh=rec('supplied-shdi3-public-test-v1');st=rec('supplied-is-signed-type-public-test-v1');pack=rec('supplied-packing-box-numeric-proof-v1');closest=rec('sched-supplied-closest-index-optin-v1');public=rec('supplied-public-numeric-tests-optin-v1')
    assert all(r['status']=='PASS' and not r['deployment'] and r['live_scheduler_calls']==0 for r in (sh,st,pack,closest,public))
    assert pack['actual_pack_unpack_calls']==pack['actual_memory_offset_dereferences']==pack['new_production_exports']==0
    assert sh['actual_compiler_runtime_replacement_count']==st['actual_kernel_type_macro_replacements']==closest['native_kernel_replacements']==public['kernel_or_toolchain_replacement_count']==0
    bench={}
    for v in (3,4):
        for i in (1,2):
            x=rec(f'sched-supplied-closest-index-profiles-v{v}-benchmark',f'run-{i}.json');assert x['status']=='PASS' and not x['deployment']
            bench[f'v{v}-run-{i}']=dict(actual_calls=x['actual_calls'],profile_count=x['profiles'],grouped=x['grouped'])
    result=dict(status='PASS',scope='exact append-only source and evidence delta; four candidate versions of two ordinary numeric macro contracts, no kernel route adoption',
      remote_pr=p,prior_head=c['base'],added_paths=52,modified_prior_paths=0,removed_prior_paths=0,added_path_categories=dict(collections.Counter(x.split('/')[0] for x in add)),added_paths_verified=52,
      prior_own_source_candidates_unchanged=old['own_hia_sources_unchanged'],new_own_source_versions=len(new),own_candidate_source_path_total=old['own_hia_sources_unchanged']+len(new),prior_in_tree_external_sources_unchanged=old['external_in_tree_hia_sources_unchanged'],new_source_contracts=2,
      latest_closest_candidate='profiles_v4',new_rows=new,benchmark_observations=bench,
      separate_evidence_counts=dict(shdi3_existing_external_comparisons=sh['comparisons'],signed_type_numeric_original_cases=st['numeric_original_cases'],signed_type_disposable_hia_probes=st['explicit_hia_type_probe_cases'],
        packing_numeric_domain_rows_per_full_original_profile=pack['full_integer_domain_rows_per_profile'],packing_sampled_existing_scalar_hia_rows=pack['sampled_original_lp64_and_hia_arithmetic_rows'],packing_actual_offset_uses=0,
        closest_clean_replay_overlap_rows=closest['comparison_rows_with_overlap'],public_numeric_clean_replay_historical_receipts=public['historical_receipts_exact']),
      parent_ledger_sha256=sha((OLD/'ledger.json').read_bytes()),remote_snapshot_sha256=sha(snapshot.read_bytes()),actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--snapshot',type=Path,default=OUT/'remote-snapshot.json');a=p.parse_args()
    d=generate(a.snapshot)
    if a.check:assert d==(OUT/'ledger.json').read_bytes()
    else:(OUT/'ledger.json').write_bytes(d)
    print(json.dumps({k:v for k,v in json.loads(d).items() if k not in ('new_rows','benchmark_observations')},sort_keys=True))
if __name__=='__main__':main()
