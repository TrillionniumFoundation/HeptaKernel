#!/usr/bin/env python3
"""Verify complete preserved reports and objects; never execute HIA subjects."""
import argparse,hashlib,json,subprocess,sys,tarfile
from pathlib import Path
assert __debug__ and not sys.flags.optimize
p=argparse.ArgumentParser()
for name in ('repository','evidence','output'):p.add_argument('--'+name,type=Path,required=True)
a=p.parse_args();root,evidence,out=(x.resolve() for x in (a.repository,a.evidence,a.output))
out.mkdir(parents=True,exist_ok=False)
sha=lambda b:hashlib.sha256(b).hexdigest()
read=lambda f:json.loads(Path(f).read_bytes())
def write(f,v):Path(f).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
candidate='b9ba901bedd10af6bb16a160f890a91eb9500f7b'
manifest=read(evidence/'manifest.json');archive=evidence/'retirement-owner-v2-priority.tar.xz'
assert sha((evidence/'manifest.json').read_bytes())=='74ee20a9d50ebbf469f95eb123aa343af93d0b85889ff051e94b416d41c136cf'
assert archive.stat().st_size==148764 and sha(archive.read_bytes())=='bf652b862f5ae4afa07314b81f46d086e9beb24a82c8e3458eee0a9c7f381c08'
assert manifest['candidate']==candidate and len(manifest['files'])==58
seen=set()
with tarfile.open(archive,'r:xz') as tar:
 for m in tar:
  assert m.isfile() and not m.name.startswith('/') and '..' not in Path(m.name).parts and m.name not in seen
  seen.add(m.name);raw=tar.extractfile(m).read();assert raw==(evidence/m.name).read_bytes()
  if m.name!='manifest.json':
   pin=manifest['files'][m.name];assert (len(raw),sha(raw))==(pin['bytes'],pin['sha256'])
assert seen==set(manifest['files'])|{'manifest.json'}
old=evidence/'original-r1';replay=evidence/'independent-replay-r2'
native,host,prepared=[read(old/name/'report.json') for name in ('native','host','prepared')]
closure=read(old/'source-closure.json')
assert closure['candidate']==candidate and len(closure['source_paths'])==246
canonical={}
for row in subprocess.check_output(['git','ls-tree','-r','-z',candidate],cwd=root).split(b'\0'):
 if row:
  metadata,path=row.split(b'\t',1);canonical[path.decode()]=metadata.decode().split()[2]
for name,pin in closure['source_paths'].items():
 raw=(root/name).read_bytes();assert dict(bytes=len(raw),sha256=sha(raw))==pin,name
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==canonical[name],name
for report in (native,host,prepared):
 for name,pin in report['source_inputs'].items():assert {k:pin[k] for k in ('bytes','sha256')}==closure['source_paths'][name]
stages=[]
for label,code,limit in [('prepare',0,600),('strict-native',0,300),('saved-native-verification',0,300),('host',0,1200),('saved-replay',1,900)]:
 row=read(old/(label+'-command.json'));assert row['returncode']==code and row['timeout_seconds']==limit and 0<row['elapsed_seconds']<limit
 stages.append(dict(label=label,returncode=code,timeout_seconds=limit,elapsed_seconds=row['elapsed_seconds']))
assert b'OSError: [Errno 122] Disk quota exceeded' in (old/'saved-replay.stderr').read_bytes()
terminals={}
for label,job,code in [('original-r1-edquot','1a291771157-774e-ad48',1),('independent-replay-r2','1a291a871ec-774e-b0cb',0)]:
 d=evidence/'job-records'/label;t,w,r=[read(d/(n+'.json')) for n in ('exit','exit.witness','request')]
 assert t['job_id']==w['job_id']==r['job_id']==job and t['launch_nonce']==w['launch_nonce']==r['launch_nonce']
 assert w['exit_sha256']==sha((d/'exit.json').read_bytes()) and t['exit_code']==code
 assert t['output_complete'] is t['output_durable'] is True and t['timed_out'] is t['cancelled'] is False
 assert r['cpu_quota_percent']==200 and r['nice']==5 and set(r['env'])<={'PATH','LD_LIBRARY_PATH','PYTHONDONTWRITEBYTECODE','TMPDIR'}
 terminals[label]=dict(job_id=job,terminal=t,witness=w,request_digest=r['request_digest'])
assert native['status']=='COMPILED'
assert (native['native_object_count'],native['ordinary_export_count'],native['total_subject_object_compiles'],native['original_native_gate_calls_with_subject_inputs'])==(7,14,44,8)
gate=native['graph']['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['code'])==(7,20,7,0)
roles=['caller','workspace_mapping','workspace_ram','initial_paging','domain_owner','e820','reservation']
for role in roles:
 pin=manifest['files']['native-final-objects/'+role+'.o'];assert pin['path']==native[role]['path'] and pin['sha256']==native[role]['object_sha256']
assert [native[role]['object_sha256'] for role in roles]==native['graph']['object_sha256']==gate['admitted_object_sha256']
assert manifest['files']['native-final-objects/complete-subject.so']==native['shared_library']==host['library']['subject_library']
assert host['library']['all_fourteen_exports_bound'] is host['library']['complete_seven_whole_objects_bound'] is True
assert host['library']['linux_memfd_seals']==15 and host['library']['no_subject_machine_code_changes'] is True
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_workspace_retirement_owner_v2_build_support as component
measured=component.measure_stack(evidence/'native-final-objects/complete-subject.so')
assert measured['exports']==native['stack']['exports']
assert measured['complete_export_count']==measured['export_analysis_attempts']==14
assert (measured['fixed_stack_bytes'],measured['minimum_capacity_multiple'],measured['additional_reserve_bytes'],measured['required_stack_bytes'])==(65536,3,4096,63808)
write(out/'local-all-export-stack.json',measured)
assert host['status']=='PASS' and host['host_qualified'] is True
assert host['actual_subject_calls']==host['attempted_subject_calls']==host['execution']['actual_calls']==18849
entries=dict(check=10135,prepare=1048,validate=7666);assert host['execution']['actual_by_entry']==entries
assert len(host['execution']['actual_by_category'])==25 and sum(host['execution']['actual_by_category'].values())==18849
continuity=host['execution']['continuity']
assert (continuity['complete_entries'],continuity['completed_lifetimes'],continuity['distinct_allocations'],continuity['root_arguments'],continuity['root_reuses'])==(18849,18529,45612,46412,800)
assert continuity==prepared['model_only_inventory'] and prepared['actual_completed_model_inventory_rows']==18849 and prepared['actual_subject_calls']==0
assert host['complete_readback']['status']=='PASS' and host['complete_readback']['complete_calls']==18849
assert host['complete_readback']['additional_subject_calls']==0 and host['complete_readback']['full_live_and_dormant_bytes_replayed'] is True
result=read(replay/'summary.json');cmd=read(replay/'saved-replay-command.json')
assert result['status']=='PASS' and result['candidate']==candidate and result['independent_saved_replay_complete_calls']==18849
assert result['additional_subject_calls']==result['compiler_executions']==result['guest_executions']==0
assert result['unchanged_source_paths']==246 and result['original_evidence_unchanged'] is True
assert result['original_job_state']=='failed' and result['original_failure_preserved'] is True
assert cmd==result['command'] and cmd['returncode']==0 and cmd['timeout_seconds']==900 and cmd['args'][-1]=='--replay-only' and 0<cmd['elapsed_seconds']<900
raw=(replay/'saved-replay.stdout').read_bytes();assert raw==(old/'host.stdout').read_bytes() and json.loads(raw)==host
assert (replay/'saved-replay.stderr').read_bytes()==b''
assert (replay/'original-identities-before.json').read_bytes()==(replay/'original-identities-after.json').read_bytes()
for pin in read(replay/'original-identities-before.json').values():
 matches=[row for row in manifest['files'].values() if row['path']==pin['path']];assert matches==[pin]
journals=manifest['original_journals_retained_remotely']
assert len(journals)==5 and sum(row['bytes'] for row in journals.values())==298544194
assert journals=={name:row for name,row in host['output_files'].items() if '.jsonl' in name}
assert host['guest_executions']==0 and host['runtime_qualified'] is False
assert host['full_linux_acceptance']==native['full_linux_acceptance']=='HOLD'
report=dict(schema='heptakernel.retirement-owner-v2-preserved-evidence-review.v1',status='PASS',candidate=candidate,
 source_paths_checked=246,complete_preserved_raw_files=58,complete_archive_members=59,archive_bytes=148764,
 archive_sha256=sha(archive.read_bytes()),manifest_sha256=sha((evidence/'manifest.json').read_bytes()),
 original_execution=dict(job_id='1a291771157-774e-ad48',state='failed',exit_code=1,ordinary_host_calls=18849,internal_replayed_calls=18849,final_separate_replay='EDQUOT',compiler_executions=44,original_native_gate_calls=8),
 independent_replay=dict(job_id='1a291a871ec-774e-b0cb',state='succeeded',exit_code=0,complete_calls=18849,additional_subject_calls=0,elapsed_seconds=cmd['elapsed_seconds']),
 actual_by_entry=entries,actual_categories=25,completed_lifetimes=18529,distinct_allocations=45612,root_arguments=46412,root_reuses=800,
 full_graph_exports_remeasured=14,fixed_stack_bytes=65536,required_stack_bytes=63808,original_objects_and_complete_library_preserved=True,
 original_journals_retained_remotely=journals,original_journal_payloads_downloaded=False,
 this_review_additional_subject_calls=0,this_review_compiler_executions=0,this_review_guest_executions=0,
 this_review_local_journal_replay=False,runtime_qualified=False,full_linux_acceptance='HOLD',new_ci_workflow_executed=False,
 original_failed_job_reclassified=False,terminals=terminals,stages=stages)
write(out/'local-verification.json',report)
print(json.dumps(dict(status='PASS',source_paths=246,raw_files=58,exports=14,calls=18849,
 original_failed_job_preserved=True,independent_saved_replay='PASS',additional_subject_calls=0,report=str(out/'local-verification.json')),sort_keys=True))
