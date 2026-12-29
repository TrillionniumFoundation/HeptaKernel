#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay exact appended evidence-only source boundary, without executing any kernel code."""
import argparse,collections,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v1-20261224'
OLD=ROOT/'validation/native-linux-sched-candidate-boundary-v1-20261224'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def generate(snapshot):
    x=json.loads(snapshot.read_bytes());p=x['pr'];c=x['compare']
    assert p['number']==439 and p['state']=='open' and p['draft'] and not p['merged']
    old=json.loads((OLD/'ledger.json').read_bytes());oldp=old['pr'];assert old['status']=='PASS'
    assert c['base']==oldp['head_sha']==c['merge_base_commit']['sha'] and c['head']==p['head_sha']=='d0340b74f466ff9227a5096f3ec59e1d49e46722'
    assert p['base_sha']==oldp['base_sha'] and c['ahead_by']==c['total_commits']==p['commits']-oldp['commits']==11 and c['behind_by']==0 and c['status']=='ahead' and not c['too_large']
    oldpaths=(OLD/'changed-paths.txt').read_bytes();assert sha(oldpaths)==old['changed_paths_sha256']
    base=set(oldpaths.decode().splitlines());assert len(base)==888
    adds={f['filename'] for f in c['files']};assert len(adds)==len(c['files'])==38 and not adds&base
    assert all(f['status']=='added' and f['deletions']==0 and not f['previous_filename'] for f in c['files'])
    assert sorted(base|adds)==x['all_changed_paths'] and p['changed_files']==len(base|adds)==926
    bycat=collections.Counter(s.split('/')[0] for s in adds);assert set(bycat)=={'docs','compatibility','tests','tools','validation'}
    pins={r['path']:r['git_blob'] for r in x['added_path_identities']};assert set(pins)==adds and len(pins)==len(x['added_path_identities'])
    for f,b in pins.items():assert blob((ROOT/f).read_bytes())==b
    # The source identities inherited from the original frozen snapshot
    # are checked locally, and connector compare establishes no modification.
    oldsource={r['source']['path']:r for r in old['rows']};assert len(oldsource)==110
    for f,r in oldsource.items():assert sha((ROOT/f).read_bytes())==r['source']['sha256'] and blob((ROOT/f).read_bytes())==r['source']['git_blob']
    for r in old['external_provider_paths']:assert blob((ROOT/r['source']['path']).read_bytes())==r['source']['git_blob']
    win=oldsource['src/linux_sched_win_minmax_copy_v1.hepta'];new_kind=[]
    for f in sorted(adds):
        if f.startswith('validation/native-linux-sched-win-minmax-') and f.endswith('/receipt.json'):
            r=json.loads((ROOT/f).read_text());assert r['status']=='PASS' and r['source_sha256']==win['source']['sha256'] and r['native_object_sha256']==win['qualified_object_identity'] and r['live_scheduler_calls']==0 and not r['deployment']
            new_kind.append(dict(path=f,kind='additional_math_and_proof_existing_source',count=r['comparison_cases']))
        if f.startswith('validation/native-linux-sched-supplied-win-minmax-optin-') and f.endswith('/receipt.json'):
            r=json.loads((ROOT/f).read_text());assert r['status']=='PASS' and r['one_distinct_hia_object'] and r['native_object_sha256']==win['qualified_object_identity'] and r['exact_historical_receipts']==6 and r['actual_runtime_replacement_count']==0
            new_kind.append(dict(path=f,kind='historical_clean_replay_existing_source',count=r['proof_and_differential_rows_with_overlap']))
        if f.startswith('validation/native-linux-supplied-integer-hash-public-test-') and f.endswith('/receipt.json'):
            r=json.loads((ROOT/f).read_text());assert r['status']=='PASS' and r['live_scheduler_calls']==0 and not r['deployment']
            lock=json.loads((ROOT/'compatibility/native-linux-supplied-integer-hash-public-test-v1-lock.json').read_text());assert lock['provider']['pull_request']==434 and lock['provider']['object_sha256']==r['native_object_sha256'] and r['provider_source_sha256']==lock['provider']['paths']['src/linux_integer_hash_copied_values_v1.hepta']['sha256'] 
            assert 'src/linux_integer_hash_copied_values_v1.hepta' not in base|adds
            new_kind.append(dict(path=f,kind='public_integer_subtest_external_provider_true_i386_original',count=r['comparison_cases']))
    bykind=collections.defaultdict(list)
    for r in new_kind:bykind[r['kind']].append(r)
    assert {k:len(v) for k,v in bykind.items()}=={'additional_math_and_proof_existing_source':6,'historical_clean_replay_existing_source':1,'public_integer_subtest_external_provider_true_i386_original':1}
    prov=json.loads((ROOT/'validation/native-linux-sched-reference-provenance-v1-20261224/ledger.json').read_text());assert prov['status']=='PASS'
    result=dict(status='PASS',scope='exact frozen evidence-only delta to prior source boundary, no new native or kernel execution',remote_pr=p,old_source_boundary_sha256=sha((OLD/'ledger.json').read_bytes()),old_pr_changed_paths=len(base),new_pr_changed_paths=p['changed_files'],
        compare_ahead=c['ahead_by'],compare_behind=c['behind_by'],added_paths=len(adds),modified_old_paths=0,removed_paths=0,added_path_types=dict(bycat),added_paths_verified=len(pins),
        own_hia_sources_unchanged=len(oldsource),external_in_tree_hia_sources_unchanged=len(old['external_provider_paths']),new_in_tree_hia_sources=0,new_external_test_provider=1,
        evidence_class_counts_with_overlap={k:sum(r['count'] for r in v) for k,v in sorted(bykind.items())},evidence_rows=sorted(new_kind,key=lambda r:r['path']),exact_added_path_blob_identities=sorted(x['added_path_identities'],key=lambda r:r['path']),
        provenance_ledger_sha256=sha((ROOT/'validation/native-linux-sched-reference-provenance-v1-20261224/ledger.json').read_bytes()),remote_snapshot_sha256=sha(snapshot.read_bytes()),
        actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--snapshot',type=Path,default=OUT/'remote-snapshot.json');a=p.parse_args()
    r=generate(a.snapshot)
    if a.check:assert r==(OUT/'ledger.json').read_bytes()
    else:(OUT/'ledger.json').write_bytes(r)
    print(json.dumps({k:v for k,v in json.loads(r).items() if k not in ('exact_added_path_blob_identities','evidence_rows')},sort_keys=True))
if __name__=='__main__':main()
