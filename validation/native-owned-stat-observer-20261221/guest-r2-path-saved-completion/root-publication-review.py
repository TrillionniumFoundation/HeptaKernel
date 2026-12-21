import os,json,hashlib,gzip,traceback,time
from pathlib import Path
os.umask(0o077)
BASE=Path('/home/qq/heptakernel-2a79-20261221')
WORK=BASE/'owned-path-saved-completion'
OUT=WORK/'root-publication-review-r2';OUT.mkdir(exist_ok=False)
def identity(path):
 p=Path(path);assert p.is_file() and not p.is_symlink()
 h=hashlib.sha256();n=0
 with p.open('rb') as f:
  while b:=f.read(1048576):h.update(b);n+=len(b)
 return dict(path=str(p.resolve()),bytes=n,sha256=h.hexdigest())
def check_id(row):
 value=identity(row['path']);assert value==row,(value,row);return value
def walk_ids(value):
 if isinstance(value,dict):
  if {'path','bytes','sha256'}<=set(value):
   check_id({k:value[k] for k in ('path','bytes','sha256')})
  for child in value.values():walk_ids(child)
 elif isinstance(value,list):
  for child in value:walk_ids(child)
def write():
 (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
start=time.monotonic()
report=dict(schema='heptakernel.owned-path-root-publication-review.v1',status='RUNNING',new_native_calls=0,new_guest_boots=0,new_syscall_executions=0,original_verify_inputs_reexecuted=0,review_driver=identity(__file__))
try:
 previous=WORK/'root-publication-review-r1/report.json'
 assert identity(previous)['sha256']=='e3f64fa6745624ede3546bee929c05ca21e488dfe655f2d291b3bceb807291cb'
 prior=json.loads(previous.read_bytes())
 assert prior['status']=='FAIL' and prior['error']=="KeyError('source_inputs_count')"
 assert len(prior['capsules'])==3 and sum(r['members'] for r in prior['capsules'])==1408
 assert sum(r['raw_bytes'] for r in prior['capsules'])==865000753
 assert all(r['all_archive_members_and_originals_reread'] is True for r in prior['capsules'])
 check_id(prior['review_driver'])
 for row in prior['capsules']:check_id(row['archive'])
 pubpath=WORK/'final-publication.json'
 assert identity(pubpath)['sha256']=='9d502400809011bdd0c4609e0da02bd112db24a6ea3eb6d43eb2235170b08cb0'
 pub=json.loads(pubpath.read_bytes())
 expected={r['path']:r for r in prior['publication_entries']}
 assert len(expected)==len(pub['entries'])==23
 for e in pub['entries']:
  raw=Path(e['local']).read_bytes();row=expected[e['path']]
  assert len(raw)==e['bytes']==row['bytes']
  assert hashlib.sha256(raw).hexdigest()==e['sha256']==row['sha256']
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==e['sha']==row['git_blob_sha1']
 completed=Path(pub['paths']['completed_capsule'])
 summary=json.loads((completed/'summary.json').read_bytes())
 complete=check_id(summary['complete_report'])
 assert complete['bytes']==2475304 and complete['sha256']=='3b767d5960d81d285efdb6f65a8997f44e00060a4cb8f1d15fac00e6977df811'
 raw=Path(complete['path']).read_bytes()
 assert gzip.decompress((completed/'report.json.gz').read_bytes())==raw
 done=json.loads(raw)
 assert done['status']=='PASS' and done['saved_evidence_qualified'] is True
 assert done['original_campaign_qualified'] is done['original_make_target_exit_zero'] is False
 assert done['new_guest_boots']==done['new_syscall_executions']==done['new_qmp_commands']==0
 assert done['original_verify_inputs_calls']==2
 assert done['historical_completed_returns']==done['replayed_totals']['completed_returns']==done['replayed_totals']['actual_syscalls']==122
 assert done['full_linux_acceptance']=='HOLD'
 assert len(done['native_build_inputs'])==553 and len(done['module_origins'])==233 and len(done['verifier_functions'])==168
 walk_ids(done['native_build_inputs'])
 for row in done['module_origins'].values():check_id(row['file'])
 for row in done['verifier_functions']:check_id(row['source'])
 for key in ('complete_memory_oracle_replayed','complete_qmp_records_rebound','two_original_verify_inputs_completed','all_saved_evidence_reread','all_modules_and_native_source_copies_reread','original_failed_campaign_and_cancelled_job_unchanged','original_native_preflight_and_final_constraints_retained','full_native_artifact_closure_required_externally','source_module_selection_restored'):
  assert done[key] is True,key
 assert done['native_verifier_replaced'] is done['native_source_paths_rewritten'] is done['original_receipts_modified'] is False
 assert len(done['results'])==4 and {(r['case']['board'],r['case']['variant']) for r in done['results']}=={('pc','c'),('pc','d'),('q35','c'),('q35','d')}
 outputs=0
 for row in done['results']:
  assert row['status']=='PASS' and row['new_guest_boots']==row['new_syscall_executions']==0
  assert len(row['replayed_outputs'])==3
  for pair in row['replayed_outputs'].values():
   before=check_id(pair['original']);after=check_id(pair['replayed'])
   assert (before['bytes'],before['sha256'])==(after['bytes'],after['sha256']);outputs+=1
 assert outputs==12
 for key in ('original_report','original_binding','runtime_report','runtime_image','replay_driver','python','interruption'):
  check_id(done[key])
 assert json.loads(Path(done['original_report']['path']).read_bytes())['status']=='FAIL'
 assert json.loads(Path(done['original_binding']['path']).read_bytes())['status']=='FAIL'
 state=summary['process_status']
 assert state['job_id']=='1a29a09707c-d253-54f2' and state['state']=='succeeded' and type(state['exit_code']) is int and state['exit_code']==0
 assert state['cancelled'] is state['timed_out'] is False and state['output_complete'] is True
 assert summary['regression_tests']==44 and summary['old_helper_fails_new_representation_controls']==4
 report.update(status='PASS',previous_complete_capsule_readback=identity(previous),previous_root_script_error='The root review used source_inputs_count; the actual path schema stores native_build_inputs. Original evidence and qualification code were unchanged.',capsules=prior['capsules'],native_dependency_inventory=prior['native_dependency_inventory'],publication_entries=prior['publication_entries'],all_23_publication_files_exact=True,all_three_capsules_fully_reread=True,complete_report=complete,full_report_gzip_exact=True,native_source_inputs=553,module_origins=233,verifier_functions=168,exact_replayed_outputs=12,historical_completed_returns=122,original_verify_inputs_completed=2,original_failed_reports_preserved=True,original_make_target_exit_zero=False,full_linux_acceptance='HOLD',publication_manifest=identity(pubpath),elapsed=time.monotonic()-start)
except BaseException as e:
 report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc(),elapsed=time.monotonic()-start);raise
finally:
 write();print(json.dumps(dict(status=report['status'],report=str(OUT/'report.json'),error=report.get('error'),new_native_calls=0,new_guest_boots=0)))
