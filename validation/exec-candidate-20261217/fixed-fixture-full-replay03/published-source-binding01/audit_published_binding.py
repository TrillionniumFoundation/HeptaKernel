#!/usr/bin/env python3
import ast,hashlib,json,stat,time
from pathlib import Path
D=Path('/tmp/heptakernel-284970/exec101-published6ee-binding01')
ROOT=Path('/tmp/heptakernel-284970/exec101-b506-replay03')
E=ROOT/'build/exec101-replay-evidence'
Q=ROOT/'build/exec-vectors-candidate-qualification'
A=Path('/tmp/heptakernel-284970/exec101-replay03-retention')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw),git_blob_sha1=git(raw),mode=stat.S_IMODE(path.stat().st_mode))
def old_identity(actual):return {k:actual[k] for k in ('path','bytes','sha256')}
def write(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
primary=json.loads((D/'primary-git-inputs.json').read_bytes())
commit=primary['commit'];tree={row['path']:row for row in primary['selected_source_tree_entries']}
assert commit['sha']=='6ee1541036c3dd561b844e6ad8b4d0d6cdaece0b'
assert commit['tree']['sha']==primary['tree']['sha']=='bc70ba210b8e6d1d08195a1143cfaadad78276e8'
assert [row['sha'] for row in commit['parents']]==['b506aabe730194a3becd4b4e52cc455b8120824d']
assert primary['tree']['truncated'] is False
assert len(primary['changed_files'])==17
assert len([r for r in primary['changed_files'] if r['path'].startswith('validation/')])==14
protected={
 'execution-summary':E/'execution-summary.json',
 'qualification-summary':Q/'summary.json',
 'native-report':Q/'native/report.json',
 'host-report':Q/'host/report.json',
 'source-freeze':E/'source-freeze.json',
 'producer-snapshot':E/'producers-before.json',
 'immutability-readback':E/'immutability-readback.json',
 'driver-identity':E/'driver-identity.json',
 'original-workflow':E/'native-exec-vectors.b506.yml',
 'original-driver':E/'candidate-workflow-original.py',
 'execution-driver':E/'candidate-workflow-replay.py',
 'original-archive':A/'complete-original-exec101-replay03.tar.xz',
 'original-preservation-report':A/'preservation-report.json'}
before={name:identity(p) for name,p in protected.items()}
expected_protected={
 'execution-summary':'19d29f4086fa0e8dd561401fe729419bf8b8923e',
 'qualification-summary':'bae0aaa7a281615d953d434ecf3a59a17685319a',
 'native-report':'07a3c0ab87afeb77ebdd1f922e9d98de0e0a2264',
 'host-report':'aa36a93beb8da55e80376575fb00aba1f9d73f60',
 'source-freeze':'647ee6d605ec486c417763a15af182109bd6d912',
 'immutability-readback':'666d32095c571ae7bc2e788fe2901b769d469d63',
 'driver-identity':'bf4133302bdc5767533bffbdaeec0fa4a8b068e8',
 'original-archive':'1a9431cf0a8f7b34525199a96f9034061bd5ea2a',
 'original-preservation-report':'397331d41a5e6ef40ab1049d8a073ea4665fb5c7'}
for name,digest in expected_protected.items():assert before[name]['git_blob_sha1']==digest,name
frozen=json.loads(protected['source-freeze'].read_bytes())
native=json.loads(protected['native-report'].read_bytes())
host=json.loads(protected['host-report'].read_bytes())
execution=json.loads(protected['execution-summary'].read_bytes())
qualification=json.loads(protected['qualification-summary'].read_bytes())
assert execution['source_commit'] is None and qualification['source_commit'] is None and frozen['source_commit'] is None
assert execution['source_base_commit']==qualification['source_base_commit']==frozen['base_commit']==commit['parents'][0]['sha']
assert execution['status']==qualification['status']==host['status']=='PASS' and native['status']=='COMPILED'
assert len(frozen['files'])==len(tree)==245
assert len(native['source_inputs'])==len(host['source_inputs'])==242
assert native['source_inputs']==host['source_inputs']
assert set(native['source_inputs'])<=set(frozen['files'])
sources={}
for rel,wanted in frozen['files'].items():
 actual=identity(ROOT/rel);assert actual==wanted,rel
 remote=tree[rel];assert remote['type']=='blob' and remote['sha']==actual['git_blob_sha1'],rel
 assert remote['size']==actual['bytes'],rel
 assert int(remote['mode'],8)&0o777==actual['mode'],rel
 if rel in native['source_inputs']:
  assert native['source_inputs'][rel]==old_identity(actual),rel
 sources[rel]=dict(local=actual,published_git_blob_sha1=remote['sha'],published_git_mode=remote['mode'],
  full_local_bytes_match_frozen_identity=True,full_local_git_blob_equals_published_tree=True,
  native_input=rel in native['source_inputs'],host_input=rel in host['source_inputs'])
patch_bodies=[]
for patch in primary['remote_patch_bodies']:
 raw=patch['remote_content'].encode();local=(ROOT/patch['path']).read_bytes()
 assert raw==local and git(raw)==patch['git_blob_sha1']
 patch_bodies.append({k:v for k,v in patch.items() if k!='remote_content'}|dict(full_remote_body_equals_executed_source=True))
workflow_tree=json.loads((D/'published-workflow-tree-entry.json').read_bytes())
assert before['original-workflow']['git_blob_sha1']==workflow_tree['sha']
driver=json.loads(protected['driver-identity'].read_bytes())
assert driver['original']==before['original-driver'] and driver['replay']==before['execution-driver']
assert driver['all_original_assertions_byte_structure_equal'] and driver['assertion_count']==34
producer_snapshot=json.loads(protected['producer-snapshot'].read_bytes())
tool_roots=[Path(row['directory']).resolve() for row in producer_snapshot.values()]
tool_actual={};observations=[]
def observe(path,wanted,origin):
 path=Path(path).resolve()
 actual=tool_actual.setdefault(str(path),identity(path))
 assert all(actual[k]==wanted[k] for k in ('path','bytes','sha256')),origin
 if 'mode' in wanted:assert actual['mode']==wanted['mode']
 if 'git_blob_sha1' in wanted:assert actual['git_blob_sha1']==wanted['git_blob_sha1']
 observations.append(dict(report_location=origin,path=str(path),reported_identity=wanted,actual_identity_matches=True))
def visit(value,where):
 if isinstance(value,dict):
  if {'path','bytes','sha256'}<=set(value) and isinstance(value['path'],str):
   p=Path(value['path'])
   if p.is_absolute() and (str(p).startswith('/usr/bin/') or any(p.is_relative_to(root) for root in tool_roots)):
    observe(p,value,where)
  for name,item in value.items():visit(item,where+'.'+str(name))
 elif isinstance(value,list):
  for i,item in enumerate(value):visit(item,where+'['+str(i)+']')
for name,path in [('native',Q/'native/report.json'),('host',Q/'host/report.json'),
 ('usercopy-plan',Q/'usercopy-plan/report.json'),('transfer',Q/'transfer/report.json'),
 ('fd-plan',Q/'fd-plan/report.json'),('execution-summary',E/'execution-summary.json')]:
 visit(json.loads(path.read_bytes()),name)
for name,row in producer_snapshot.items():observe(row['binary']['path'],row['binary'],'producer-snapshot.'+name+'.binary')
assert any(row['sha256']=='889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9' for row in tool_actual.values())
for rel,row in sources.items():assert identity(ROOT/rel)==row['local']
after={name:identity(p) for name,p in protected.items()};assert after==before
receipt=dict(schema='heptakernel.exec101-executed-inputs-to-published-commit.v1',status='PASS',
 binding_kind='Read-only later publication binding of immutable earlier execution inputs; not a rewritten execution report.',
 published_commit=commit['sha'],published_tree=primary['tree']['sha'],published_parent=commit['parents'][0]['sha'],
 real_git_commit_and_complete_tree_retrieved=True,remote_tree_truncated=False,
 commit_record=commit,remote_tree_identity=primary['tree'],published_changes=primary['changed_files'],
 installed_frozen_source_files=245,native_source_input_files=242,host_source_input_files=242,
 native_and_host_source_input_maps_equal=True,all_245_frozen_source_bytes_and_modes_equal_published_git_tree=True,
 all_242_native_and_host_report_inputs_equal_actual_and_published=True,
 published_patch_bodies=patch_bodies,source_files=sources,
 workflow_source_matches_published_tree=True,original_workflow_git_blob=workflow_tree['sha'],
 original_workflow_assertions_retained=34,
 tool_unique_paths=len(tool_actual),tool_identity_observations=len(observations),
 tools=tool_actual,tool_observations=observations,all_tools_and_producer_binaries_match_reported_bytes=True,
 original_reports_archive_drivers_and_receipts=before,protected_original_files_reread_unchanged=True,
 source_commit_fields_remain_null=True,original_replay_still_base_plus_patches=True,full_git_checkout=False,
 new_test_executions=0,new_producer_validator_executions=0,new_compiler_executions=0,new_native_entry_calls=0,new_guest_executions=0,
 runtime_qualified=False,full_linux_acceptance='HOLD',
 source_comparison_method='Read full local bytes, independently recompute SHA256 and Git blob SHA1, compare against frozen report identities and actual published tree rows. The three changed source bodies were also fetched and compared as complete bytes.',
 primary_git_inputs=identity(D/'primary-git-inputs.json'),
 audit_program=identity(Path(__file__)),
 observed_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
write(D/'published-source-binding-receipt.json',receipt)
print(json.dumps(dict(status='PASS',published_commit=receipt['published_commit'],installed_source_files=245,native_source_inputs=242,host_source_inputs=242,tool_unique_paths=len(tool_actual),tool_identity_observations=len(observations),new_test_executions=0,original_reports_and_archive_unchanged=True,receipt=identity(D/'published-source-binding-receipt.json')),sort_keys=True))
