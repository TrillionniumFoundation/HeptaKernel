import hashlib,json,subprocess,sys,time,traceback
from pathlib import Path
W=Path(__file__).resolve().parent
ROOT=W/'source'
P='/usr/bin/python3.12'
packet=json.loads((W/'inputs.json').read_bytes())
def identity(path):
 p=Path(path);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def sources():
 return {str(p.relative_to(ROOT)):identity(p) for p in sorted(ROOT.rglob('*')) if p.is_file()}
before=sources()
report=dict(schema='heptakernel.wait-observe-isolated-execution.v1',status='RUNNING',
 component_commit=packet['component_commit'],component_tree=packet['component_tree'],
 base_source_commit=packet['base_source_commit'],full_git_checkout=False,
 source_kind='frozen original3d source copy with seven exact owner source replacements/additions',
 source_preflight_job='1a287801f5b-774e-4426',source_preflight_stdout_git_blob='e34401de309570c2010ee69c0729c0ae526ba07c',
 commands=[],guest_executions=0,actual_wait_syscalls=0,runtime_qualified=False,full_linux_acceptance='HOLD')
save(W/'summary.json',report)
started=time.monotonic()
def run(name,argv,timeout):
 row=dict(name=name,argv=argv,timeout_seconds=timeout)
 report['commands'].append(row);save(W/'summary.json',report);save(W/(name+'.command.json'),row)
 print(json.dumps(dict(phase=name,event='start')),flush=True)
 tick=time.monotonic()
 try:
  with (W/(name+'.stdout')).open('xb') as out,(W/(name+'.stderr')).open('xb') as err:
   result=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout,check=False)
  row['exit_code']=result.returncode
 except BaseException as error:
  row.update(error=repr(error),timed_out=isinstance(error,subprocess.TimeoutExpired));raise
 finally:
  row['duration_seconds']=time.monotonic()-tick
  for stream in ('stdout','stderr'):
   path=W/(name+'.'+stream)
   if path.exists():row[stream]=identity(path)
  save(W/(name+'.status.json'),row);save(W/'summary.json',report)
 print(json.dumps(dict(phase=name,event='complete',exit_code=row['exit_code'],duration_seconds=row['duration_seconds'])),flush=True)
 assert row['exit_code']==0,(name,row)
try:
 assert sys.executable==P and sys.version_info[:2]==(3,12) and __debug__
 for item in packet['files']:
  row=identity(ROOT/item['path'])
  assert row['sha256']==item['sha256'] and row['git_blob']==item['git_blob']
 run('build',[P,'-I','-S','-B',str(ROOT/'tests/task_terminal_wait_build_support.py'),
  '--core-compiler','/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler',
  '--disjoint-compiler-dir','/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler',
  '--output',str(W/'native')],600)
 run('legacy',[P,'-I','-S','-B',str(ROOT/'tests/test_task_terminal_wait.py'),
  '--native-report',str(W/'native/report.json'),'--output',str(W/'legacy')],1800)
 run('observe',[P,'-I','-S','-B',str(ROOT/'tests/test_task_wait_observe.py'),
  '--native-report',str(W/'native/report.json'),'--output',str(W/'observe')],600)
 legacy_saved="import json,sys;from pathlib import Path;r=Path(sys.argv[1]);sys.path[:0]=[str(r/'tests'),str(r/'tools')];import task_terminal_wait_build_support as n;import test_task_terminal_wait as h;p=Path(sys.argv[2]);b=Path(sys.argv[3]);s=json.loads(p.read_bytes());assert s['status']=='PASS';assert h.identity(b)==s['native_report'];n.verify(json.loads(b.read_bytes()));v=h.verify_saved(p.parent);assert v==s['complete_readback'];assert v['complete_records']==5678;print(json.dumps(dict(status='SAVED_OBSERVATIONS_VERIFIED',records=v['complete_records'],native_entries_added=0)))"
 run('legacy-saved',[P,'-I','-S','-B','-c',legacy_saved,str(ROOT),str(W/'legacy/report.json'),str(W/'native/report.json')],120)
 run('observe-saved',[P,'-I','-S','-B',str(ROOT/'tests/test_task_wait_observe.py'),
  '--verify-only',str(W/'observe/report.json')],120)
 native=json.loads((W/'native/report.json').read_bytes())
 legacy=json.loads((W/'legacy/report.json').read_bytes())
 observe=json.loads((W/'observe/report.json').read_bytes())
 assert native['status']=='COMPILED' and legacy['status']==observe['status']=='PASS'
 assert (native['native_object_count'],native['ordinary_export_count'],native['external_provider_count'])==(1,5,0)
 assert native['native_text_binding']['metadata']['bytes']==1632
 assert native['native_text_binding']['metadata']['exact_complete_section'] is True
 assert native['native_text_binding']['relocations']==[]
 assert native['caller']['empty_PATH_identical_compiles']==2
 assert (native['graph']['prelink']['objects'],native['graph']['prelink']['records'],native['graph']['prelink']['relocations'],native['graph']['prelink']['object_capacity'])==(1,5,0,24)
 assert native['stack']['fixed_stack_bytes']==65536 and 0<native['stack']['required_stack_bytes']<=65536
 assert legacy['actual_calls']==legacy['attempted_calls']==legacy['actual_owner_entry_calls']==5678
 assert legacy['original_owner_entry_calls']==5646 and legacy['compiled_control_entry_calls']==len(legacy['controls'])==32
 assert legacy['observe_entry_calls']==0
 assert observe['native_entry_attempts']==observe['native_entry_returns']==1102
 assert observe['returned_entry_counts']==dict(observe=1054,prepare=16,validate=8,consume=24)
 assert observe['same_allocation_histories']==observe['epoch_max_histories']==8
 for result in (native,legacy,observe):
  assert result['runtime_qualified'] is False and result['guest_executions']==0
  assert result['full_linux_acceptance']=='HOLD'
  for name,row in result['source_inputs'].items():
   actual=identity(ROOT/name)
   assert actual['git_blob']==packet['published_leaf_git'][name] and actual['sha256']==row['sha256'],name
 report.update(status='NATIVE_LEGACY_OBSERVE_AND_SAVED_PASS',
  native_report=identity(W/'native/report.json'),legacy_report=identity(W/'legacy/report.json'),
  observe_report=identity(W/'observe/report.json'),object_sha256=native['caller']['object_sha256'],
  text_sha256=native['caller']['text_sha256'],native_objects=1,exports=5,abi_records=5,
  metadata_bytes=1632,relocations=0,standalone_required_stack_bytes=native['stack']['required_stack_bytes'],
  legacy_total_calls=5678,legacy_original_object_calls=5646,compiled_source_control_calls=32,
  observe_campaign_calls=1102,observe_entry_calls=1054,observe_campaign_original_auxiliary_calls=48,
  total_original_object_calls=6748,total_calls_including_source_controls=6780,
  same_allocation_histories=8,epoch_max_histories=8,all_dependency_sources_match_published_Git=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 observations={}
 for phase,attempt_key,return_key in (('legacy','attempted_calls','actual_calls'),('observe','native_entry_attempts','native_entry_returns')):
  launched=any(row['name']==phase for row in report['commands'])
  path=W/phase/'report.json'
  if not launched:
   observations[phase]=dict(status='NOT_STARTED',attempts=0,returns=0)
  else:
   try:
    saved=json.loads(path.read_bytes())
    attempts=saved[attempt_key];returns=saved[return_key]
    assert type(attempts) is int and type(returns) is int and 0<=returns<=attempts
    observations[phase]=dict(status=saved['status'],attempts=attempts,returns=returns,report=identity(path))
   except BaseException as observation_error:
    observations[phase]=dict(status='UNOBSERVED',attempts=None,returns=None,observation_error=repr(observation_error))
 report['actual_phase_observations']=observations
 after=sources();report.update(source_file_count=len(before),sources_unchanged=before==after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after)
 save(W/'summary.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after
