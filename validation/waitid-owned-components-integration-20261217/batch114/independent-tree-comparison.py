#!/usr/bin/env python3
"""Read saved complete Git trees, verify their Merkle identities, and plan additions only."""
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

BASE=Path(__file__).resolve().parent
ROLES={'owner':'76d5b161','root':'4a215107','archive':'30e5db4d','archive_baseline':'f1f9abe'}
EXPECTED={
    'owner':('76d5b161212b297046e78a3e7e0be9d66afc0f85','51a667c6d9c220173bb6fca83f22914460394bd7'),
    'root':('4a215107d1fd2cc458d864a3e51d128de96087a1','61430ae4a54024680004ffbd8094ab2a2c9743f5'),
    'archive':('30e5db4d05879d58e8f6ac05a974760c46d5243d','6759468659792ffcb44b2be84e23fb51e11a3adc'),
    'archive_baseline':('f1f9abe913d4b083ce3db11f921baa078d027ebf','30dc9edf3abc9254b55ab92c97e80f34d8ef01e2')}

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

def write_json(name,data):
    path=BASE/name;path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x') as stream:stream.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    return identity(path)

def validate_path(path):
    assert isinstance(path,str) and path and not path.startswith('/')
    assert path==str(PurePosixPath(path)) and all(part not in ('','.','..') for part in path.split('/'))
    assert '\0' not in path and '\n' not in path and '\r' not in path

def merkle(leaves,directories):
    dirs=set(directories)|{''};children={name:[] for name in dirs}
    for path in sorted(dirs-{''}):
        parent,_,name=path.rpartition('/');assert parent in dirs
        children[parent].append(dict(name=name,path=path,mode='040000',type='tree'))
    for path,row in leaves.items():
        parent,_,name=path.rpartition('/');assert parent in dirs
        children[parent].append(dict(name=name,path=path,mode=row['mode'],type=row['type'],sha=row['sha']))
    hashes={};byte_counts={}
    for directory in sorted(dirs,key=lambda name:(name.count('/'),len(name)),reverse=True):
        rows=children[directory]
        rows.sort(key=lambda row:row['name'].encode('utf-8')+(b'/' if row['type']=='tree' else b''))
        body=bytearray()
        assert len({row['name'] for row in rows})==len(rows)
        for row in rows:
            mode=row['mode'].lstrip('0')
            sha=hashes[row['path']] if row['type']=='tree' else row['sha']
            body+=mode.encode()+b' '+row['name'].encode('utf-8')+bytes([0])+bytes.fromhex(sha)
        header=b'tree '+str(len(body)).encode()+bytes([0])
        hashes[directory]=hashlib.sha1(header+body).hexdigest();byte_counts[directory]=len(body)
    return hashes,byte_counts

trees={};leaves={};directories={};tree_receipts={}
for role,short in ROLES.items():
    path=BASE/'trees'/(short+'.json');value=json.loads(path.read_bytes())
    assert value['schema']=='heptakernel.integration-readonly-recursive-tree.v1'
    assert value['truncated'] is False
    assert (value['commit']['sha'],value['sha'])==EXPECTED[role]
    assert value['commit']['tree']==value['sha']
    rows=value['tree'];assert len({row['path'] for row in rows})==len(rows)
    for row in rows:
        validate_path(row['path']);assert re.fullmatch('[0-9a-f]{40}',row['sha'])
        assert row['type'] in ('blob','tree','commit')
        if row['type']=='tree':assert row['mode']=='040000'
        elif row['type']=='blob':assert row['mode'] in ('100644','100755','120000') and type(row['size']) is int and row['size']>=0
        else:assert row['mode']=='160000'
    trees[role]=value;leaves[role]={row['path']:row for row in rows if row['type']!='tree'}
    directories[role]={row['path']:row['sha'] for row in rows if row['type']=='tree'}
    computed,byte_counts=merkle(leaves[role],directories[role])
    assert computed['']==value['sha'],role
    assert all(computed[name]==digest for name,digest in directories[role].items()),role
    tree_receipts[role]=dict(input=identity(path),commit=value['commit']['sha'],tree=value['sha'],
        entries=len(rows),leaf_entries=len(leaves[role]),tree_entries=len(directories[role]),
        type_counts=dict(Counter(row['type'] for row in rows)),truncated=False,
        reconstructed_tree_count=len(computed),all_subtrees_and_root_reconstructed=True)

def signature(row):return row['mode'],row['type'],row['sha']
def diff(left,right):
    a=leaves[left];b=leaves[right]
    return dict(left=left,right=right,
        only_left=[a[name] for name in sorted(a.keys()-b.keys())],
        only_right=[b[name] for name in sorted(b.keys()-a.keys())],
        changed=[dict(path=name,left=a[name],right=b[name]) for name in sorted(a.keys()&b.keys()) if signature(a[name])!=signature(b[name])])

owner_root=diff('owner','root');archive_delta=diff('archive','archive_baseline');archive_root=diff('archive','root')
owner_add=owner_root['only_left'];archive_add=archive_delta['only_left']
assert len(owner_add)==23 and len(owner_root['only_right'])==276 and len(owner_root['changed'])==4
assert len(archive_add)==65 and not archive_delta['only_right'] and not archive_delta['changed']
assert all(row['path'].startswith('validation/') for row in archive_add)
expected_production={
    'compatibility/task-waitid-normal-siginfo-step-abi.json':'9e1207f11c4ad6406fd80d019844a1763c4fd3bd',
    'docs/native-task-waitid-normal-siginfo-step.md':'388d62a453ad47d128071bc56f0cc197c2cac635',
    'src/task_waitid_normal_siginfo_step.hepta':'dc4b0d63c1e8316f8ca7abc92687acc5ba2981f9',
    'tools/author_task_waitid_normal_siginfo_step.py':'7aeb6a3f39aafc58419836187cad038139a10336'}
production=[row for row in owner_add if not row['path'].startswith('validation/')]
validation=[row for row in owner_add if row['path'].startswith('validation/')]
assert {row['path']:row['sha'] for row in production}==expected_production
assert len(validation)==19
local_composition={}
for row in production:
    local=BASE.parent/'waitid-composition107/source'/row['path'];ident=identity(local)
    assert ident['git_blob']==row['sha'] and ident['bytes']==row['size']
    local_composition[row['path']]=ident

protected_expected={
    'Makefile':'f8d24e45d1d622f60b27d0c9b3a462ff41797402',
    'tests/disk_init_fionbio_usercopy_closure.py':'a17f4da69ae1d71bfe71908465d4659c88b0a9f4',
    'tools/build_disk_init_fionbio_runtime.py':'a7432091711cdcca38826f7fc1423fef519e8fe6',
    'tools/ensure_disk_init_fionbio_runtime.py':'b53a7f96f2ac36f34d77576211477d701e673726'}
assert {row['path']:row['right']['sha'] for row in owner_root['changed']}==protected_expected
for name,digest in protected_expected.items():assert leaves['root'][name]['sha']==digest
protected=[row for name,row in sorted(leaves['root'].items()) if name in protected_expected or (
    not name.startswith('validation/') and ('task_waitid_admit' in name or 'task-waitid-admit' in name or name=='tools/diagnose_task_waitid_compiler.py'))]
assert any(row['path']=='tools/task_waitid_admit.mk' for row in protected)
assert all(row['path'] not in leaves['root'] for row in owner_add+archive_add)
assert len({row['path'] for row in owner_add+archive_add})==88
assert all(row['mode']=='100644' and row['type']=='blob' for row in owner_add+archive_add)

baseline_missing=[row for name,row in sorted(leaves['archive_baseline'].items()) if name.startswith('validation/') and name not in leaves['root']]
baseline_changed=[dict(path=name,baseline=row,root=leaves['root'][name]) for name,row in sorted(leaves['archive_baseline'].items())
    if name.startswith('validation/') and name in leaves['root'] and signature(row)!=signature(leaves['root'][name])]
assert len(baseline_missing)==34 and not baseline_changed
assert all(row['path'].startswith('validation/native106-original-runtime-archive-20261217/preparation/') for row in baseline_missing)
assert not {row['path'] for row in baseline_missing}&{row['path'] for row in owner_add+archive_add}
archive_production_changed=[row for row in archive_root['changed'] if not row['path'].startswith('validation/')]
archive_production_missing=[row for row in archive_root['only_left'] if not row['path'].startswith('validation/')]
assert len(archive_production_changed)==26 and not archive_production_missing

def forecast(additions):
    candidate=dict(leaves['root']);dirs=set(directories['root'])
    for row in additions:
        path=row['path'];assert path not in candidate;candidate[path]=row
        parent=path.rpartition('/')[0]
        while parent:
            assert parent not in candidate;dirs.add(parent);parent=parent.rpartition('/')[0]
    for name,row in leaves['root'].items():assert signature(candidate[name])==signature(row)
    hashes,byte_counts=merkle(candidate,dirs)
    changed_trees=[dict(path=name,old_tree=directories['root'].get(name),new_tree=digest,serialized_bytes=byte_counts[name])
        for name,digest in sorted(hashes.items()) if name=='' or directories['root'].get(name)!=digest]
    return dict(base_commit=EXPECTED['root'][0],base_tree=EXPECTED['root'][1],predicted_tree=hashes[''],
        added_leaf_count=len(additions),final_leaf_count=len(candidate),final_directory_count=len(dirs),
        existing_root_leaf_entries_preserved=len(leaves['root']),all_root_modes_types_blobs_unchanged=True,
        modified_existing_leaf_count=0,deleted_leaf_count=0,changed_or_new_trees=changed_trees,
        tree_object_created=False,commit_created=False,ref_updated=False)

forecasts={name:forecast(rows) for name,rows in (('owner_only',owner_add),('archive_only',archive_add),('combined',owner_add+archive_add))}
def additions_manifest(role,rows):
    return [dict(path=row['path'],mode=row['mode'],type=row['type'],sha=row['sha'],bytes=row['size'],
        operation='add',root_before=None,origin_commit=EXPECTED[role][0]) for row in rows]
owner_manifest=additions_manifest('owner',owner_add);archive_manifest=additions_manifest('archive',archive_add)
outputs={}
outputs['owner_additions']=write_json('owner-additions.json',owner_manifest)
outputs['archive_additions']=write_json('archive-additions.json',archive_manifest)
outputs['protected_root_paths']=write_json('protected-root-paths.json',protected)
outputs['excluded_old_baseline']=write_json('excluded-old-baseline-validation.json',baseline_missing)
outputs['complete_comparison']=write_json('complete-tree-comparison.json',dict(
    owner_vs_root=owner_root,archive_vs_integrated_baseline=archive_delta,archive_vs_root=archive_root,
    archive_production_conflicts_excluded=archive_production_changed,
    old_baseline_missing_validation_excluded=baseline_missing,old_baseline_changed_validation=baseline_changed))
for label,rows in (('owner',owner_add),('archive',archive_add),('combined',owner_add+archive_add)):
    elements=[{key:row[key] for key in ('path','mode','type','sha')} for row in rows]
    outputs['elements_'+label]=write_json('tree-elements-'+label+'.json',elements)
outputs['forecasts']=write_json('predicted-tree-identities.json',forecasts)
requests=json.loads((BASE/'github-read-requests.json').read_bytes())
assert len(requests['calls'])==12 and sum(row['status']=='SUCCESS' for row in requests['calls'])==8
report=dict(schema='heptakernel.integration-plan112.v1',status='COMPLETE_TREE_COMPARISON_AND_ADDITIONS_PLAN',
    scope='Read-only exact comparison and local planned tree hashing; no repository objects or refs written.',
    repository='TrillionniumFoundation/HeptaKernel',inputs=tree_receipts,
    owner_plan=dict(origin_commit=EXPECTED['owner'][0],addition_count=23,production_count=4,validation_count=19,
        existing_root_conflicts_preserved=owner_root['changed'],root_only_entries_preserved=276,
        owner_only_production=production,local_four_source_identities_match=local_composition),
    archive_plan=dict(origin_commit=EXPECTED['archive'][0],since_commit=EXPECTED['archive_baseline'][0],
        added_validation_count=65,modified_paths_since_baseline=0,deleted_paths_since_baseline=0,
        overlap_with_current_root=0,old_archive_production_paths_not_imported=26,
        old_baseline_missing_validation_not_backfilled=34),
    combined_plan=dict(added_paths=88,production_added=4,validation_added=84,existing_leaf_changes=0,
        existing_leaf_deletions=0,all_8703_existing_root_leaf_entries_preserved=True),
    protected_paths=protected,forecasts=forecasts,artifacts=outputs,
    publication_preconditions=[
        'The applicable root base is exactly 4a215107d1fd2cc458d864a3e51d128de96087a1 and tree 61430ae4a54024680004ffbd8094ab2a2c9743f5.',
        'Use only listed path/mode/type/blob additions against the current root tree; do not replace it with owner or archive tree.',
        'If the actual root head has advanced, recompare new paths against that head and recompute the forecast; do not force old predicted tree or old root Make.',
        'After tree construction, all preexisting root leaf mode/type/SHA triples must remain unchanged and only the chosen listed additions may appear.',
        'The 34 old native106 preparation paths absent before this task are intentionally excluded from this requested post-f1 increment.',
        'Archived start requests, transport scripts and status receipts are evidence files only; this plan does not execute or relaunch them.'],
    activity=dict(GitHub_GET_calls=12,successful_GET_calls=8,short_git_commit_endpoint_404s=4,
        GitHub_write_calls=0,Git_ref_updates=0,Git_objects_created=0,production_files_written=0,
        local_Git_commands=0,HIA_compiler_runs=0,C_compiler_runs=0,native_entries=0,CI_runs=0,h_calls=0,
        execution_qualification_added=0),
    full_linux_acceptance='HOLD',comparison_driver=identity(Path(__file__)))
outputs['report']=write_json('integration-plan.json',report)

lines=['# Exact additive integration plan112','',
    'This is a read-only comparison and local Git tree hash calculation. No tree or commit object was created and no ref was updated.',
    '',f"Root base: `{EXPECTED['root'][0]}`; tree `{EXPECTED['root'][1]}`.",
    '',f"Owner: `{EXPECTED['owner'][0]}`. Archive: `{EXPECTED['archive'][0]}`, compared from `{EXPECTED['archive_baseline'][0]}`.",
    '', '## Decision','',
    'Add exactly 23 owner paths (four production, nineteen validation) and 65 post-baseline archive validation paths. The combined plan adds 88 paths, changes no existing path and preserves all 8703 existing root file mode/type/blob identities.',
    '', 'Both comparisons use complete untruncated recursive trees. Every downloaded subtree and root tree was reconstructed from Git tree serialization and checked against its recorded object identity.',
    '', '## Predicted trees, not created objects','',
    '| Selection | Additions | Predicted root tree |','| --- | ---: | --- |']
for label,row in forecasts.items():lines.append(f"| {label} | {row['added_leaf_count']} | `{row['predicted_tree']}` |")
lines+=['','These predictions apply only to the exact root base above. If root advances, preserve the new tree and recompute; never substitute the older tree or Makefile.','',
    '## Existing differences that remain at root','',
    '| Path | Preserved root blob | Rejected owner blob |','| --- | --- | --- |']
for row in owner_root['changed']:lines.append(f"| `{row['path']}` | `{row['right']['sha']}` | `{row['left']['sha']}` |")
lines+=['','The root admission Make include, workflow, documentation, helper and all other existing root paths remain present. Root has 276 entries absent from owner, including seven outside validation; none is deleted.',
    '', '## Exact owner additions','', '| Path | Bytes | Git blob |','| --- | ---: | --- |']
for row in owner_add:lines.append(f"| `{row['path']}` | {row['size']} | `{row['sha']}` |")
lines+=['','## Exact archive additions after f1f9abe','',
    'All 65 paths are new validation entries, with no modified or deleted path in this archive increment. None overlaps the current root. Import no old archive production file: 26 existing production paths differ from the current root.',
    '', '| Path | Bytes | Git blob |','| --- | ---: | --- |']
for row in archive_add:lines.append(f"| `{row['path']}` | {row['size']} | `{row['sha']}` |")
lines+=['','## Older baseline paths intentionally excluded','',
    'Thirty-four native106 preparation paths already present at f1f9abe are absent from the selected root tree. They are not new after f1f9abe. This plan does not backfill them or describe their absence as a new deletion. Their exact identities are recorded separately.',
    '', '| Excluded old baseline path | Git blob |','| --- | --- |']
for row in baseline_missing:lines.append(f"| `{row['path']}` | `{row['sha']}` |")
lines+=['','## Qualification boundary','',
    'GitHub activity was GET only: eight successful responses and four 404 responses from abbreviated git-commit object URLs before resolving the complete commits. Local work parsed trees and hashed bytes. Git object writes, ref updates, production writes, local Git commands, HIA/C compiles, native entries, CI, h calls and added execution qualification are all zero. Full Linux remains HOLD.',
    '', 'Archived requests and scripts remain saved evidence; this plan does not launch them.','']
doc=BASE/'integration-plan.md'
with doc.open('x') as stream:stream.write('\n'.join(lines))
outputs['document']=identity(doc)
manifest=write_json('artifact-identities.json',outputs)
print(json.dumps(dict(status=report['status'],owner_additions=23,archive_additions=65,combined_additions=88,
    existing_root_leaves_preserved=8703,old_baseline_excluded=34,forecast_trees={key:value['predicted_tree'] for key,value in forecasts.items()},
    report=outputs['report'],document=outputs['document'],artifact_manifest=manifest,
    GitHub_writes=0,production_writes=0,native_entries=0),sort_keys=True))
