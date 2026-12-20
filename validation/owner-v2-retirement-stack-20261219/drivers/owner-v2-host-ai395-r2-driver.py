import hashlib,json,os,pathlib,subprocess,sys,time,traceback
native_candidate='67a32464ec69cfbd04eec6e824f761d532beaa8a'
candidate='a045d1a659530258b98d0b2c1492f76419e46d9a'
root=pathlib.Path('/home/qq/heptakernel-owner-v2-r4-951e7f116f9f')
original=root/'build/owner-v2-stack-ai395-r4-20261219'
assert not (root/'build/owner-v2-host-ai395-r1-20261219').exists(), 'historical host output requires separate reconciliation'
output=root/'build/owner-v2-host-ai395-r2-20261219'
output.mkdir(parents=True,exist_ok=False)
os.chdir(root)
def write(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def identity(path):
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def digest(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def git(*args):return subprocess.check_output(['git','-C',str(root),*args],timeout=300)
commands=[]
def run(label,args,timeout):
 started=time.monotonic();out=output/(label+'.stdout');err=output/(label+'.stderr')
 record=dict(label=label,args=args,status='RUNNING',timeout_seconds=timeout,candidate=candidate)
 path=output/(label+'-command.json');write(path,record)
 try:
  with out.open('xb') as stdout,err.open('xb') as stderr:
   completed=subprocess.run(args,stdout=stdout,stderr=stderr,timeout=timeout)
  record.update(returncode=completed.returncode,status='PASS' if completed.returncode==0 else 'FAIL')
 except BaseException as error:
  record.update(status='FAIL',error=repr(error));raise
 finally:
  record['elapsed_seconds']=time.monotonic()-started
  for name,file in [('stdout',out),('stderr',err)]:
   if file.exists():record[name]=identity(file)
  commands.append(record);write(path,record)
  print(json.dumps(dict(stage=label,status=record['status'],returncode=record.get('returncode'),elapsed_seconds=record['elapsed_seconds'])),flush=True)
 assert record['returncode']==0,record
 return record
try:
 assert git('rev-parse','HEAD').decode().strip()==native_candidate
 assert git('status','--porcelain','--untracked-files=no')==b''
 job='1a29139c327-774e-a961';nonce='f0a7669fbc44043e2cca905c924e1ff2'
 state=pathlib.Path('/home/qq/.local/state/hepta-runtime-mac-worker/jobs')/job
 exit_raw=(state/'exit.json').read_bytes();witness_raw=(state/'exit.witness.json').read_bytes()
 assert digest(exit_raw)==dict(bytes=500,sha256='cb7687a029e20f02f061553bf1c7544186c30634fdddf1495b6dcf5b0c67ad2d')
 assert digest(witness_raw)==dict(bytes=207,sha256='d397969c7aca4f4ec5f14a244ab6e6ae2a41ae00a0bc4463b390672e9d2d673f')
 terminal=json.loads(exit_raw);witness=json.loads(witness_raw)
 assert terminal['job_id']==witness['job_id']==job
 assert terminal['launch_nonce']==witness['launch_nonce']==nonce
 assert terminal['exit_code']==0 and terminal['cancelled'] is terminal['timed_out'] is False
 assert terminal['output_complete'] is terminal['output_durable'] is True
 assert witness['exit_sha256']==digest(exit_raw)['sha256']
 (output/'native-producer-exit.json').write_bytes(exit_raw)
 (output/'native-producer-exit.witness.json').write_bytes(witness_raw)
 required={
  'native/report.json':dict(bytes=1365665,sha256='1b6e556d91995a474aebbdacb35407de136cfe210253b1de9bf0b316e6ac1503'),
  'native/owner-v2-reference/report.json':dict(bytes=151784,sha256='9298a51b8295387cd700a0bf0a799cc46a2c480135db7f5afbda71d56a68e56b'),
  'summary.json':dict(bytes=5032,sha256='f46bcda27a303e1666be30edd99a36fb42910159dd5db93891eee669c9e55baa')}
 for name,row in required.items():assert digest((original/name).read_bytes())==row,name
 before=json.loads((original/'source-closure.json').read_bytes())
 assert before['candidate']==native_candidate and before['source_path_count']==218
 assert before['all_sources_match_candidate'] is True
 for name,row in before['source_paths'].items():
  raw=(root/name).read_bytes();assert digest(raw)==row,name
  assert git('show',native_candidate+':'+name)==raw,name
 git('fetch','--no-tags','origin',candidate)
 assert git('rev-parse',candidate+'^').decode().strip()==native_candidate
 additions=['compatibility/default-task-domain-owner-v2-host-contract.json','docs/native-default-task-domain-owner-v2-host.md','tests/test_default_task_domain_owner_v2.py']
 assert git('diff','--name-only',native_candidate,candidate).decode().splitlines()==additions
 assert git('diff','--name-status',native_candidate,candidate).decode().splitlines()==['A\t'+name for name in additions]
 git('checkout','--detach',candidate)
 assert git('rev-parse','HEAD').decode().strip()==candidate and git('status','--porcelain','--untracked-files=no')==b''
 for name,row in before['source_paths'].items():
  raw=(root/name).read_bytes();assert digest(raw)==row,name
  assert git('show',candidate+':'+name)==raw,name
 sys.path[:0]=[str(root/'tests'),str(root/'tools')]
 import default_task_workspace_retirement_owner_v2_build_support as native
 import test_default_task_domain_owner_v2 as host
 assert {str(p.relative_to(root)) for p in native.source_paths()}==set(before['source_paths'])
 derivation=host.verify_variant_derivation()
 closure={}
 for path in sorted(set(native.source_paths())|set(host.source_paths())):
  name=str(path.relative_to(root));raw=path.read_bytes();assert git('show',candidate+':'+name)==raw,name
  closure[name]=digest(raw)
 write(output/'source-closure.json',dict(native_execution_candidate=native_candidate,host_candidate=candidate,
  original_native_source_count=218,all_original_native_sources_unchanged=True,host_source_count=len(host.source_paths()),
  union_source_count=len(closure),source_paths=closure,all_sources_match_host_candidate=True,
  native_candidate_to_host_candidate_added_only=additions,host_derivation=derivation))
 write(output/'checkout.json',dict(native_execution_candidate=native_candidate,host_candidate=candidate,
  tracked_clean=True,root=str(root),python=identity(pathlib.Path(sys.executable).resolve()),
  native_job_terminal_verified=True,native_job_id=job,native_launch_nonce=nonce,
  native_reports_unchanged=required))
 python=[sys.executable,'-I','-S','-B']
 driver=str(root/'tests/test_default_task_domain_owner_v2.py')
 run('saved-native-prerequisite',python+[str(root/'tests/default_task_workspace_retirement_owner_v2_build_support.py'),
  '--verify-report',str(original/'native/report.json')],300)
 run('prepare',python+[driver,'--prepare-only','--output',str(output/'prepared')],900)
 run('host',python+[driver,'--output',str(output/'host'),'--native-report',str(original/'native/owner-v2-reference/report.json'),
  '--prepared',str(output/'prepared')],1200)
 run('saved-replay',python+[driver,'--output',str(output/'host'),'--replay-only'],900)
 report=json.loads((output/'host/report.json').read_bytes())
 prepared=json.loads((output/'prepared/report.json').read_bytes())
 assert json.loads((output/'saved-replay.stdout').read_bytes())==report
 assert report['status']=='PASS' and report['host_qualified'] is True
 assert report['actual_subject_calls']==report['attempted_subject_calls']==report['execution']['actual_calls']==2381
 assert report['execution']['actual_by_entry']==dict(domain_init=93,domain_check=2137,pair_check=151)
 assert report['execution']['actual_root_reuses']==232 and report['execution']['allocated_roots']==4681
 assert report['guest_executions']==0 and report['runtime_qualified'] is False
 assert prepared['status']=='PREPARED' and prepared['actual_subject_calls']==prepared['compiler_executions']==prepared['guest_executions']==0
 for name,row in closure.items():assert digest((root/name).read_bytes())==row,name
 for name,row in required.items():assert digest((original/name).read_bytes())==row,name
 assert git('status','--porcelain','--untracked-files=no')==b'' and git('rev-parse','HEAD').decode().strip()==candidate
 summary=dict(status='PASS',native_execution_candidate=native_candidate,host_candidate=candidate,
  source_path_count=len(closure),host_source_path_count=len(host.source_paths()),all_native_inputs_unchanged=True,
  fixed_object_sha256=host.CALLER_SHA256,commands=commands,prepared_report=identity(output/'prepared/report.json'),
  host_report=identity(output/'host/report.json'),complete_readback=report['complete_readback'],execution=report['execution'],
  actual_subject_calls=2381,separate_saved_replay=True,saved_replay_additional_subject_calls=0,
  host_qualified=True,retirement_behavior_qualified=False,runtime_qualified=False,guest_executions=0,
  native_reports_unchanged=required)
 write(output/'summary.json',summary)
 print(json.dumps(dict(status='PASS',native_execution_candidate=native_candidate,host_candidate=candidate,
  actual_subject_calls=2381,host_report=summary['host_report'],all_native_inputs_unchanged=True,separate_saved_replay=True),sort_keys=True),flush=True)
except BaseException as error:
 write(output/'driver-failure.json',dict(status='FAIL',native_execution_candidate=native_candidate,host_candidate=candidate,
  error=repr(error),commands=commands,traceback=traceback.format_exc()))
 raise
