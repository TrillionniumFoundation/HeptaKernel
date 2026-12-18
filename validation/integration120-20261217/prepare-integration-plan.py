#!/usr/bin/env python3
"""Plan an additions-only merge from verified Git metadata; perform no Git writes."""
from pathlib import Path
import copy
import hashlib
import json

ROOT=Path('/tmp/heptakernel-284970-integration120')
ROOT_COMMIT='865704bc817849812b7a9d61e733b61901ee087a'
ROOT_TREE='015e7aa982e465fe8f3ab1eff893e6a650cf91f9'
OWNER='031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00'
ARCHIVE='b6ea759f290abcc0a39b53f755565c7875309b5d'
def read(name):
    wrapper=json.loads((ROOT/(name+'.fetch-original.json')).read_text())
    assert wrapper['isError'] is False
    return json.loads(wrapper['original_content'])
def tree(name):
    obj=read(name);assert obj['truncated'] is False
    entries={e['path']:e for e in obj['tree']};assert len(entries)==len(obj['tree'])
    return obj,{p:e for p,e in entries.items() if e['type']!='tree'}
def same(a,b):return all(a[k]==b[k] for k in ('mode','type','sha'))
def dump(name,obj):
    (ROOT/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')

rt,root=tree('root-tree')
ot0,o0=tree('owner-f2a2-base-tree');ot1,o1=tree('owner-979797-tree')
ot2,o2=tree('owner-current-tree');ot3,o3=tree('owner-final-tree')
at0,a0=tree('archive-f44a-base-tree');at1,a1=tree('archive-tree')
bindings=[('root-commit',ROOT_COMMIT,rt),
          ('owner-f2a2-base-commit','f2a2ea741c1fc3ddc97ec0345dc35a5eb216203c',ot0),
          ('owner-979797-commit','97979794cb0234b88df2840136b31a51ec6c94d3',ot1),
          ('owner-current-commit','7f756db6d644e62a632b5b11907051deb3d88ff7',ot2),
          ('owner-final-commit',OWNER,ot3),
          ('archive-f44a-base-commit','f44a8253e8b5b1bd800b1f540180418327dafa7d',at0),
          ('archive-commit',ARCHIVE,at1)]
for name,commit,t in bindings:
    c=read(name);assert c['sha']==commit and c['tree']['sha']==t['sha']
assert rt['sha']==ROOT_TREE and len(root)==8824
assert read('owner-979797-commit')['parents'][0]['sha']=='f2a2ea741c1fc3ddc97ec0345dc35a5eb216203c'
assert read('owner-current-commit')['parents'][0]['sha']=='97979794cb0234b88df2840136b31a51ec6c94d3'
assert read('owner-final-commit')['parents'][0]['sha']=='7f756db6d644e62a632b5b11907051deb3d88ff7'

stages=[];additions=[]
for label,source_commit,before,after,count in [
    ('owner979797','97979794cb0234b88df2840136b31a51ec6c94d3',o0,o1,14),
    ('owner117','7f756db6d644e62a632b5b11907051deb3d88ff7',o1,o2,11),
    ('owner118',OWNER,o2,o3,10),
    ('archive115',ARCHIVE,a0,a1,40)]:
    added=sorted(after.keys()-before.keys())
    changed=sorted(p for p in before.keys()&after.keys() if not same(before[p],after[p]))
    removed=sorted(before.keys()-after.keys())
    assert len(added)==count and changed==removed==[],label
    assert not any(p in root for p in added),(label,'root collision')
    rows=[{k:after[p][k] for k in ('path','mode','type','sha','size')} for p in added]
    for row in rows:additions.append({**row,'stage':label,'source_commit':source_commit})
    stages.append({'stage':label,'source_commit':source_commit,'added_path_count':len(rows),
                   'changed_paths':changed,'removed_paths':removed,'root_collisions':[], 'paths':rows})
assert len(additions)==len({x['path'] for x in additions})==75
additions.sort(key=lambda x:x['path'])
allowed_code=['tests/task_waitid_normal_siginfo_step_build_support.py','tests/test_task_waitid_normal_siginfo_step.py']
assert sorted(x['path'] for x in additions if not x['path'].startswith('validation/'))==allowed_code
assert sum(x['path'].startswith('validation/') for x in additions)==73
assert all(x['path']!='Makefile' for x in additions)
candidate=dict(root)
for row in additions:candidate[row['path']]={k:row[k] for k in ('path','mode','type','sha','size')}
assert len(candidate)==8899 and all(same(candidate[p],old) for p,old in root.items())

protected={
 'Makefile':'6e7d592054d2c766eb4f34175bc25aeb1ba72f40',
 'tests/disk_init_fionbio_usercopy_closure.py':'a17f4da69ae1d71bfe71908465d4659c88b0a9f4',
 'tools/build_disk_init_fionbio_runtime.py':'a7432091711cdcca38826f7fc1423fef519e8fe6',
 'tools/ensure_disk_init_fionbio_runtime.py':'b53a7f96f2ac36f34d77576211477d701e673726',
}
protected_rows=[]
for path,wanted in protected.items():
    assert root[path]['sha']==candidate[path]['sha']==wanted
    protected_rows.append({'path':path,'root_and_candidate_sha':wanted,'owner_sha_excluded':o3[path]['sha'],
                           'owner_equals_root':same(o3[path],root[path]),'mode':root[path]['mode'],'status':'PRESERVED_BYTE_IDENTITY'})

# Include existing empty trees and preserve exact Git filename sorting.
def make_nodes(full_tree):
    rootnode={'children':{}}
    for entry in sorted(full_tree['tree'],key=lambda e:(e['path'].count('/'),e['path'])):
        parts=entry['path'].split('/');node=rootnode
        for part in parts[:-1]:
            node=node['children'].setdefault(part,{'children':{}});assert 'children' in node
        if entry['type']=='tree':
            child=node['children'].setdefault(parts[-1],{'children':{}});assert 'children' in child
        else:
            assert parts[-1] not in node['children'];node['children'][parts[-1]]=dict(entry)
    return rootnode
def hash_nodes(node,path='',seen=None):
    if seen is None:seen={}
    body=[]
    for name,child in sorted(node['children'].items(),key=lambda item:item[0].encode()+ (b'/' if 'children' in item[1] else b'')):
        if 'children' in child:
            mode='40000';digest=hash_nodes(child,path+'/'+name if path else name,seen)
        else:mode=child['mode'].lstrip('0');digest=child['sha']
        body.append(mode.encode()+b' '+name.encode()+b'\0'+bytes.fromhex(digest))
    raw=b''.join(body);digest=hashlib.sha1(b'tree '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    seen[path]={'sha':digest,'direct_entries':len(node['children']),'raw_bytes':len(raw)}
    return digest
base_nodes=make_nodes(rt);base_trees={};assert hash_nodes(base_nodes,seen=base_trees)==ROOT_TREE
for entry in rt['tree']:
    if entry['type']=='tree':assert base_trees[entry['path']]['sha']==entry['sha']
new_nodes=copy.deepcopy(base_nodes)
for row in additions:
    parts=row['path'].split('/');node=new_nodes
    for part in parts[:-1]:
        node=node['children'].setdefault(part,{'children':{}});assert 'children' in node
    assert parts[-1] not in node['children'];node['children'][parts[-1]]=dict(row)
new_trees={};predicted=hash_nodes(new_nodes,seen=new_trees)
tree_delta=[{'path':p,'before_sha':base_trees.get(p,{}).get('sha'),'after_sha':r['sha']}
            for p,r in sorted(new_trees.items()) if base_trees.get(p,{}).get('sha')!=r['sha']]

pending=json.loads((ROOT/'pending-scope114-eight-files.json').read_text())
assert len(pending['files'])==8 and pending['included_in_predicted_75_tree'] is False
for row in pending['files']:
    assert row['path'].startswith('validation/full-linux-scope-review-20261217/review114/')
    assert row['path'] not in candidate
    raw=Path(row['local_path']).read_bytes()
    assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['sha']

elements=[{k:x[k] for k in ('path','mode','type','sha')} for x in additions]
pending_elements=[{k:x[k] for k in ('path','mode','type','sha')} for x in pending['files']]
parents=[ROOT_COMMIT,OWNER,ARCHIVE]
plan={'schema':'heptakernel.integration120-additions-only-plan.v1','status':'READY_READ_ONLY_PLAN_NOT_PUBLISHED',
      'target_repository':'TrillionniumFoundation/HeptaKernel',
      'target_branch':'codex/hia-nonblock-default-integration-284970',
      'required_ref_lease':ROOT_COMMIT,'base_commit':ROOT_COMMIT,'base_tree':ROOT_TREE,
      'owner_commit':OWNER,'owner_tree':ot3['sha'],'archive_commit':ARCHIVE,'archive_tree':at1['sha'],
      'ordered_parents':parents,'root_parent_first':True,'intermediate_owner_commits_already_ancestors':True,
      'added_paths':75,'added_non_validation_source_paths':allowed_code,'added_validation_paths':73,
      'existing_base_leaves':len(root),'predicted_75_path_leaves':len(candidate),
      'predicted_75_path_tree_sha':predicted,'base_git_tree_objects_recomputed':len(base_trees),
      'predicted_git_tree_objects':len(new_trees),'changed_existing_paths':[],'removed_paths':[],
      'all_existing_root_file_modes_types_and_git_shas_preserved':True,'protected_root_paths':protected_rows,
      'owner_makefile_wholesale_replacement':False,'makefile_modified':False,
      'existing_stop_source_paths_modified':False,'main_ref_read_or_written':False,
      'pending_scope114_files':8,'pending_scope114_bytes':sum(x['bytes'] for x in pending['files']),
      'pending_scope114_included_in_predicted_tree':False,
      'root_will_add_scope114_and_plan_receipts_after_upload':True,
      'scope_snapshots_qualification_flags_not_rewritten':True,'coverage_files_modified':False,
      'counts_are_scope_snapshot_evidence_not_new_execution_qualification':True,
      'native_ci_or_linux_reference_launches':0,'h_calls':0,'git_object_commit_or_ref_writes':0,
      'desktop_reference105_unknown_preserved':True,'ongoing_formatter_execution02_results_not_included':True,
      'full_linux_acceptance':'HOLD'}
comparison={'schema':'heptakernel.integration120-complete-tree-comparison.v1','status':'PASS',
            'stages':stages,'all_75_paths_are_absent_from_root':True,'added_path_collisions':[],
            'modified_root_paths':[],'deleted_root_paths':[],
            'unselected_owner_only_paths':sorted(o3.keys()-root.keys()-{x['path'] for x in additions}),
            'unselected_archive_only_paths':sorted(a1.keys()-root.keys()-{x['path'] for x in additions}),
            'owner_existing_path_differences_preserved_from_root':[{'path':p,'owner_sha':o3[p]['sha'],'root_sha':root[p]['sha']} for p in sorted(o3.keys()&root.keys()) if not same(o3[p],root[p])],
            'root_base_sha_reconstructed':ROOT_TREE,'predicted_75_path_tree_sha':predicted}
dump('integration-plan.json',plan);dump('complete-tree-comparison.json',comparison)
dump('added-paths75.json',additions);dump('tree-elements75.json',elements)
dump('pending-scope114-tree-elements8.json',pending_elements)
dump('protected-root-paths.json',protected_rows)
dump('predicted-tree75.json',{'status':'PREDICTED_ONLY_NOT_CREATED','base_tree':ROOT_TREE,'tree':predicted,
                            'leaf_count':len(candidate),'root_existing_leaves_preserved':len(root),
                            'added_leaves':75,'scope114_eight_paths_excluded':True,'tree_deltas':tree_delta})
dump('commit-plan75.json',{'status':'DO_NOT_EXECUTE_BEFORE_ROOT_ADDS_REMAINING_VALIDATION',
                          'repository_full_name':'TrillionniumFoundation/HeptaKernel','parent_sha':ROOT_COMMIT,
                          'additional_parent_shas':[OWNER,ARCHIVE],
                          'intermediate_tree_sha':predicted,'final_tree_sha':'TO_BE_COMPUTED_BY_ROOT_AFTER_SCOPE114_AND_PLAN_RECEIPTS',
                          'required_update_ref_expected_sha':ROOT_COMMIT,'force':False})
description=f'''# Integration 120 read-only merge plan

The reviewed composition verification tools and subsequent formatter recovery evidence are absent from root integration `{ROOT_COMMIT}`. Add the exact 75 new paths listed in `added-paths75.json`: owner 979797 adds 14, publication117 adds 11, publication118 adds 10, and archive adds 40 after f44a. The candidate has 8,899 leaves, preserves all 8,824 existing root leaves, and has predicted Git tree `{predicted}`.

The two new source paths are `tests/task_waitid_normal_siginfo_step_build_support.py` and `tests/test_task_waitid_normal_siginfo_step.py`. The other 73 additions are validation evidence. No existing source, Make include, runtime file, or STOP source is replaced. Preserve root Makefile `6e7d592054d2c766eb4f34175bc25aeb1ba72f40` and the three identities in `protected-root-paths.json`; the owner's different versions are intentionally excluded.

Use ordered parents `{ROOT_COMMIT}`, `{OWNER}`, and `{ARCHIVE}`. The owner intermediate commits are already ancestors of the selected owner head. Use the exact root SHA as the final ref lease and `force=false`.

Eight fixed scope114 snapshots are listed separately in `pending-scope114-eight-files.json` and are excluded from this 75-path tree prediction. Root will upload these and the selected plan/receipt artifacts, then calculate and verify the final complete tree. The scope snapshots remain historical assessments; their coverage and qualification flags are not rewritten to reflect the ongoing formatter run.

The archive additions retain original CI evidence and exact compiler inputs. Their static audits and stored CI results do not resolve desktop reference105 UNKNOWN or assert new local native execution. Owner publication118 preserves execution01's pre-phase disk failure and execution02's frozen plan. The ongoing execution02 result is outside this integration snapshot. Full Linux acceptance remains HOLD.

This task read pinned commit/tree metadata and local snapshots only. It created no Git object, commit, ref, h process, native execution, or CI run, and did not access main by ref. All outputs are under `/tmp/heptakernel-284970-integration120`.
'''
(ROOT/'integration-plan.md').write_text(description)
print(json.dumps({'status':plan['status'],'base_leaves':len(root),'additions':75,'predicted_leaves':len(candidate),
                  'predicted_tree':predicted,'parents':parents,'scope114_pending':8,
                  'unselected_owner_only':len(comparison['unselected_owner_only_paths']),
                  'unselected_archive_only':len(comparison['unselected_archive_only_paths']),
                  'existing_owner_root_differences':len(comparison['owner_existing_path_differences_preserved_from_root'])}))
