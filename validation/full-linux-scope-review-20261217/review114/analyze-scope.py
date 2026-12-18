#!/usr/bin/env python3
"""Read-only Git tree/JSON/source audit; imports or executes no project module."""
import ast
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

ROOT = Path('/workspace/scratch/284970d60e09/full-linux-scope114')
COMMITS = {'main': '61b75bf7d07708f963ae549240e3a285bec57b9f',
           'integration': '865704bc817849812b7a9d61e733b61901ee087a'}
TREE_PINS = {'main': '0c6b99a05ffcfad5bb8192f5ae783b95a357a212',
             'integration': '015e7aa982e465fe8f3ab1eff893e6a650cf91f9'}
REPO = 'https://github.com/TrillionniumFoundation/HeptaKernel'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def oid(kind, raw):
    return hashlib.sha1(kind+b' '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def identity(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=digest(raw), git_blob=oid(b'blob', raw))

def canonical(value):
    return digest(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())

def verify_tree(tree):
    assert tree['truncated'] is False
    index = {row['path']: row for row in tree['tree']}
    assert len(index) == len(tree['tree'])
    children = defaultdict(list)
    expected = {'': tree['sha']}
    for path, row in index.items():
        assert not path.startswith('/') and all(p not in ('', '.', '..') for p in path.split('/'))
        parent, _, name = path.rpartition('/')
        assert not parent or index[parent]['type'] == 'tree'
        children[parent].append((name, row))
        if row['type'] == 'tree':
            expected[path] = row['sha']
    for directory in sorted(expected, key=lambda x: x.count('/'), reverse=True):
        rows = sorted(children[directory], key=lambda x: x[0].encode()+
                      (b'/' if x[1]['type'] == 'tree' else b''))
        raw = b''.join(row['mode'].lstrip('0').encode()+b' '+name.encode()+b'\0'+bytes.fromhex(row['sha'])
                       for name, row in rows)
        assert oid(b'tree', raw) == expected[directory], directory
    return dict(root_sha=tree['sha'], directories_including_root=len(expected),
                complete_entries=len(index), leaf_entries=sum(row['type'] != 'tree' for row in index.values()),
                all_subtree_and_root_object_ids_match=True, truncated=False), index

checker = ROOT/'source/main/tools/check_closure.py'
checker_ast = ast.parse(checker.read_bytes(), filename=str(checker))
constants = {}
for node in checker_ast.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        name = node.targets[0].id
        if name in ('SCHEMA', 'SCOPE', 'LINUX_SHA', 'GATE_IDS', 'FAMILY_IDENTITIES',
                    'SYSCALL_COUNT', 'SYSCALL_IDENTITIES', 'NONEXECUTABLE_SUFFIXES'):
            constants[name] = ast.literal_eval(node.value)
assert set(constants) == {'SCHEMA', 'SCOPE', 'LINUX_SHA', 'GATE_IDS', 'FAMILY_IDENTITIES',
                         'SYSCALL_COUNT', 'SYSCALL_IDENTITIES', 'NONEXECUTABLE_SUFFIXES'}
sources, branches, trees, indexes = [], {}, {}, {}
for branch, commit in COMMITS.items():
    stored_commit = json.loads((ROOT/'remote'/f'{branch if branch == "main" else "integration"}-pinned-commit.json').read_text())['response']
    assert stored_commit['sha'] == commit and stored_commit['tree']['sha'] == TREE_PINS[branch]
    tree = json.loads((ROOT/'remote'/f'{branch}-tree.json').read_text())
    assert tree['sha'] == TREE_PINS[branch]
    tree_check, index = verify_tree(tree)
    trees[branch], indexes[branch] = tree, index
    for path in sorted((ROOT/'source'/branch).rglob('*')):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT/'source'/branch).as_posix()
        row = identity(path)
        assert row['git_blob'] == index[relative]['sha'] and row['bytes'] == index[relative]['size'], relative
        sources.append(dict(branch=branch, commit=commit, path=relative,
                            url=REPO+'/blob/'+commit+'/'+relative, **row))
    coverage = json.loads((ROOT/'source'/branch/'compatibility/coverage.json').read_text())
    assert coverage['schema'] == constants['SCHEMA'] and coverage['scope'] == constants['SCOPE']
    assert coverage['baseline']['linux_commit'] == constants['LINUX_SHA']
    assert Counter(row['id'] for row in coverage['gates']) == Counter(constants['GATE_IDS'])
    family_rows = [row for rows in coverage['source_family_obligations'].values() for row in rows]
    for name, (count, expected_hash) in constants['FAMILY_IDENTITIES'].items():
        rows = coverage['source_family_obligations'][name]
        assert len(rows) == count
        assert canonical(sorted((row['path'], row['upstream_tree_sha']) for row in rows)) == expected_hash
    calls = coverage['x86_64_syscall_table']
    fields = ('number', 'abi', 'name', 'entry', 'extra', 'baseline_behavior')
    assert len(calls) == constants['SYSCALL_COUNT']
    assert canonical(sorted([{key: row[key] for key in fields} for row in calls],
                            key=lambda row: (row['number'], row['abi']))) == constants['SYSCALL_IDENTITIES']
    obligations = coverage['gates']+family_rows+calls
    assert not any(row['status'] in ('VERIFIED_SCOPE', 'NOT_APPLICABLE_WITH_EVIDENCE') for row in obligations)
    assert not any('qualification' in row for row in obligations)
    targets = {path: row for path, row in index.items() if row['type'] != 'tree' and path.startswith(('src/', 'arch/'))}
    non_hia = [dict(path=path, git_blob=row['sha'], mode=row['mode']) for path, row in targets.items()
               if Path(path).suffix != '.hepta' and Path(path).suffix.lower() not in constants['NONEXECUTABLE_SUFFIXES']]
    branches[branch] = dict(commit=commit, tree_check=tree_check,
        coverage_blob=index['compatibility/coverage.json']['sha'],
        closure_checker_blob=index['tools/check_closure.py']['sha'],
        scope=coverage['scope'], inventory_complete=coverage['inventory_complete'],
        full_rewrite_complete=coverage['full_rewrite_complete'],
        gate_status_counts=dict(Counter(row['status'] for row in coverage['gates'])),
        gates=[dict(id=row['id'], title=row['title'], status=row['status'], acceptance=row['acceptance'],
                    declared_implementation_paths=len(row['implementation_paths']),
                    declared_evidence_references=len(row['evidence'])) for row in coverage['gates']],
        source_family_rows=len(family_rows),
        source_family_status_counts={name:dict(Counter(row['status'] for row in rows))
                                     for name, rows in coverage['source_family_obligations'].items()},
        source_family_rows_not_NOT_IMPLEMENTED=[dict(path=row['path'], status=row['status'])
                                               for row in family_rows if row['status'] != 'NOT_IMPLEMENTED'],
        syscall_rows=len(calls), syscall_status_counts=dict(Counter(row['status'] for row in calls)),
        syscall_row_ABIs=dict(Counter(row['abi'] for row in calls)),
        pending_inferred_from_nonfinal_statuses=dict(gates=len(coverage['gates']), source_families=len(family_rows), x86_syscall_rows=len(calls)),
        qualification_reference_count=0,
        empty_evidence_arrays={name:sum(not row['evidence'] for row in rows)
                               for name, rows in [('gate',coverage['gates']),('source',family_rows),('syscall',calls)]},
        first_tranche={key:coverage['first_tranche'][key] for key in ('status','goal','completion_credit')},
        source_inventory_limitations=coverage['inventory_limitations'],
        target_hepta_path_count=sum(Path(path).suffix == '.hepta' for path in targets),
        all_hepta_headers_rechecked=False, all_target_link_provenance_rechecked=False,
        non_hia_suffix_candidates=non_hia,
        wait_syscall_rows=[row for row in calls if row['name'] in ('wait4','waitid')],
        full_closure_checker_executed=False, current_whole_candidate_sha256_computed=False,
        inferred_closure_state='HOLD_FROM_CURRENT_MANIFEST_FALSE_FLAGS_AND_PENDING_STATUSES')
    ledger = dict(source_families=[dict(path=row['path'], upstream_tree_sha=row['upstream_tree_sha'], status=row['status'],
                                      implementation_paths=row['implementation_paths'], evidence=row['evidence']) for row in family_rows],
                  syscall_rows=[{key:row[key] for key in ('number','abi','name','entry','status','implementation_paths','evidence')}
                                for row in calls])
    (ROOT/f'{branch}-obligation-ledger.json').write_text(json.dumps(ledger,sort_keys=True,indent=2)+'\n')

linux_path = ROOT/'source/linux/kernel/exit.c'
linux_id = identity(linux_path)
assert linux_id['git_blob'] == '25a68e1a960529dbeb2dd3f966d81a21f8fe1399'
assert linux_id['sha256'] == 'f544201997253c81d5446dec93eba74aa588efacacb05d3415ddf736d2642a68'
sources.append(dict(branch='linux', commit=constants['LINUX_SHA'], path='kernel/exit.c',
                    url='https://github.com/gregkh/linux/blob/'+constants['LINUX_SHA']+'/kernel/exit.c', **linux_id))
coverage_main=json.loads((ROOT/'source/main/compatibility/coverage.json').read_text())
coverage_integration=json.loads((ROOT/'source/integration/compatibility/coverage.json').read_text())
changed_coverage=[]
def differences(left,right,path=''):
    if type(left) != type(right):
        changed_coverage.append(path);return
    if isinstance(left,dict):
        for key in sorted(set(left)|set(right)):
            if key not in left or key not in right:changed_coverage.append(path+'/'+key)
            else:differences(left[key],right[key],path+'/'+key)
    elif isinstance(left,list):
        if len(left)!=len(right):changed_coverage.append(path+'/length')
        for number,(a,b) in enumerate(zip(left,right)):differences(a,b,path+'/'+str(number))
    elif left!=right:changed_coverage.append(path)
differences(coverage_main,coverage_integration)
leaf_indices={branch:{p:r for p,r in index.items() if r['type']!='tree'} for branch,index in indexes.items()}
a,b=leaf_indices['main'],leaf_indices['integration']
tree_diff=dict(main_only=[a[p] for p in sorted(a.keys()-b.keys())],
               integration_only=[b[p] for p in sorted(b.keys()-a.keys())],
               changed=[dict(path=p,main=a[p],integration=b[p]) for p in sorted(a.keys()&b.keys())
                        if (a[p]['mode'],a[p]['type'],a[p]['sha'])!=(b[p]['mode'],b[p]['type'],b[p]['sha'])])
(ROOT/'current-tree-differences.json').write_text(json.dumps(tree_diff,sort_keys=True,indent=2)+'\n')
prefix='source/main/validation/callback-observe-full-matrix-8180-20261216/qualified-240-minute-run/'
receipt=json.loads((ROOT/prefix/'receipt-from-log.json').read_text())
matches=[]
for number,line in enumerate((ROOT/prefix/'job.log').read_text().splitlines(),1):
    start=line.find('{')
    if start<0:continue
    try:value=json.loads(line[start:])
    except ValueError:continue
    if isinstance(value,dict) and value.get('schema')=='heptakernel.coordinated-runtime-ci-receipt.v1':
        assert value==receipt;matches.append(number)
assert len(matches)==1
api=json.loads((ROOT/'remote/runtime82-api.json').read_text())['response']
assert (api['id'],api['head_sha'],api['status'],api['conclusion']) == (
    49768412257,'255dbe3992576596bbbf57732f1fc01cb13714db','completed','success')
assert receipt['source_commit']==api['head_sha'] and receipt['runtime_target_count']==82
assert receipt['full_linux_acceptance']=='HOLD' and receipt['full_hia_rewrite_complete'] is False
runtime_evidence=dict(run_url=api['html_url'], head_sha=api['head_sha'], observed_run_status=api['status'],
                      observed_run_conclusion=api['conclusion'], saved_log_receipt_lines=matches,
                      saved_receipt_equals_original_log_JSON=True, runtime_targets=82,
                      native_objects=receipt['native_object_count'], source_inputs=receipt['source_inputs'],
                      exact_current_main_candidate_requalification=False, independent_entire_ZIP_readback=False,
                      new_runtime_executions=0, full_linux_acceptance='HOLD')
latest_commit=json.loads((ROOT/'remote/latest-main-commit.json').read_text())['response']
latest_tree=json.loads((ROOT/'remote/latest-main-tree.json').read_text())
latest_check,latest_index=verify_tree(latest_tree)
assert latest_commit['sha']=='d7bed0488b6cfd8acd5264cb907531c38127cf5c'
assert latest_commit['tree']['sha']==latest_tree['sha']=='29a7165e9c861298861f7acbd311d9ae504cad0d'
assert [row['sha'] for row in latest_commit['parents']]==[COMMITS['main']]
for path in ('compatibility/coverage.json','tools/check_closure.py','tools/linux_inventory.py',
             'tools/linux_x86_syscall_matrix.py','src/task_terminal_wait.hepta','src/task_wait4_plan.hepta'):
    assert latest_index[path]['sha']==indexes['main'][path]['sha']
latest_sources=[]
for source in sources:
    if source['branch']=='main':
        assert latest_index[source['path']]['sha']==source['git_blob']
        latest_sources.append(dict(source,branch='latest_main',commit=latest_commit['sha'],
                                   url=REPO+'/blob/'+latest_commit['sha']+'/'+source['path'],
                                   bytes_reused_by_verified_identical_Git_blob=True))
for path in sorted((ROOT/'source/latest-main').rglob('*')):
    if not path.is_file():continue
    relative=path.relative_to(ROOT/'source/latest-main').as_posix();value=identity(path)
    assert value['git_blob']==latest_index[relative]['sha'] and value['bytes']==latest_index[relative]['size']
    latest_sources.append(dict(branch='latest_main',commit=latest_commit['sha'],path=relative,
                               url=REPO+'/blob/'+latest_commit['sha']+'/'+relative,**value))
latest_branch=json.loads(json.dumps(branches['main']))
latest_branch.update(commit=latest_commit['sha'],tree_check=latest_check,
                     coverage_bytes_reused_by_identical_current_tree_blob=True,
                     previous_reviewed_main=COMMITS['main'])
latest_branch['non_hia_suffix_candidates']=[dict(path=p,git_blob=row['sha'],mode=row['mode'])
    for p,row in latest_index.items() if row['type']!='tree' and p.startswith(('src/','arch/'))
    and Path(p).suffix!='.hepta' and Path(p).suffix.lower() not in constants['NONEXECUTABLE_SUFFIXES']]
latest_branch['target_hepta_path_count']=sum(row['type']!='tree' and p.startswith(('src/','arch/'))
                                             and Path(p).suffix=='.hepta' for p,row in latest_index.items())
branches['latest_main']=latest_branch
latest_leaf={p:r for p,r in latest_index.items() if r['type']!='tree'}
latest_delta=dict(added=[latest_leaf[p] for p in sorted(latest_leaf.keys()-a.keys())],
                  changed=[dict(path=p,previous=a[p],current=latest_leaf[p])
                           for p in sorted(latest_leaf.keys()&a.keys()) if a[p]['sha']!=latest_leaf[p]['sha']],
                  removed=[a[p] for p in sorted(a.keys()-latest_leaf.keys())])
latest_vs_integration=dict(latest_main_only=[latest_leaf[p] for p in sorted(latest_leaf.keys()-b.keys())],
                           integration_only=[b[p] for p in sorted(b.keys()-latest_leaf.keys())],
                           changed=[dict(path=p,latest_main=latest_leaf[p],integration=b[p])
                                    for p in sorted(latest_leaf.keys()&b.keys())
                                    if (latest_leaf[p]['sha'],latest_leaf[p]['mode'])!=(b[p]['sha'],b[p]['mode'])])
(ROOT/'latest-main-delta.json').write_text(json.dumps(latest_delta,sort_keys=True,indent=2)+'\n')
(ROOT/'latest-main-versus-integration.json').write_text(json.dumps(latest_vs_integration,sort_keys=True,indent=2)+'\n')
latest_receipt=json.loads((ROOT/'source/latest-main/validation/native-disk-init-callback-finish-20261218/receipt.json').read_text())
assert latest_receipt['status']=='BUILD_AND_COMPONENTS_VERIFIED_GUEST_CAMPAIGNS_PENDING'
assert latest_receipt['published_guest_execution_credit']==0
latest_runtime=dict(source_commit=latest_commit['sha'],receipt_status=latest_receipt['status'],
                    reported_native_objects=latest_receipt['native_objects'],
                    reported_preserved_predecessor_objects=latest_receipt['preserved_predecessor_objects'],
                    reported_host_calls=latest_receipt['reports']['host']['observations']['total_native_coordinator_calls'],
                    reported_transport_calls=latest_receipt['reports']['transport']['observations']['native_entries'],
                    reported_binding_controls=latest_receipt['reports']['binding']['observations']['rejected_controls'],
                    reported_stack_controls=latest_receipt['reports']['stack']['observations']['rejection_controls'],
                    guest_campaign_states=latest_receipt['guest_campaigns'],
                    published_guest_execution_credit=latest_receipt['published_guest_execution_credit'],
                    terminal_exit_stack_controls=latest_receipt['terminal_exit_stack_controls'],
                    complete_runtime_qualified=False, new_executions_in_this_review=0,
                    underlying_local_native_files_independently_replayed_here=False,
                    full_linux_acceptance='HOLD')
sources.extend(latest_sources)
report=dict(schema='heptakernel.full-linux-readonly-scope-review.v1',
            status='READ_ONLY_SCOPE_AUDIT_COMPLETE',branches=branches, sources=sources,
            coverage_main_to_integration_difference_paths=changed_coverage,
            complete_tree_difference_counts={key:len(rows) for key,rows in tree_diff.items()},
            runtime82_evidence=runtime_evidence,
            main_advanced_during_review=dict(previous=COMMITS['main'],current=latest_commit['sha'],
                previous_to_current_tree_delta_counts={k:len(v) for k,v in latest_delta.items()},
                current_to_integration_difference_counts={k:len(v) for k,v in latest_vs_integration.items()},
                relevant_coverage_checker_and_wait_source_blobs_unchanged=True),
            latest_main_runtime_evidence=latest_runtime,
            historical_audit_document_is_not_current_counts=True,
            stale_document_examples=dict(document_commit='c140549d67563f9f00ffb7536a78ffb908d525be',
                                         document_HIA_sources=318, document_non_HIA_sources=40,
                                         document_empty_or_missing_evidence_counts=dict(gate=6,source=347,syscall=397)),
            limitations=['No project code or closure checker was imported or executed.',
                         'Empty evidence arrays are declaration counts, not a full validation of all referenced evidence files.',
                         'HIA path counts use current complete Git trees; complete source headers and linked instruction provenance were not reverified.',
                         'Current manifests contain no final gate/source/syscall rows and no qualification references; HOLD follows without claiming a full checker run.',
                         'Historical raw logs and bounded receipts do not qualify a different current whole candidate.'],
            execution=dict(project_module_imports=0,HIA_compiler_invocations=0,C_compiler_invocations=0,
                           native_entries=0,h_calls=0,CI_runs_started=0,Git_writes=0,
                           broad_tests_run=0,production_file_mutations=0),checker=identity(Path(__file__)))
(ROOT/'scope-analysis.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
(ROOT/'source-identities.json').write_text(json.dumps(sources,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],report=identity(ROOT/'scope-analysis.json'),
                      branch_counts={name:dict(leaves=row['tree_check']['leaf_entries'],
                        hepta_paths=row['target_hepta_path_count'],non_hia_candidates=len(row['non_hia_suffix_candidates']),
                        gates=row['gate_status_counts'],syscalls=row['syscall_status_counts']) for name,row in branches.items()},
                      source_files_verified=len(sources),tree_difference_counts=report['complete_tree_difference_counts']),sort_keys=True))
