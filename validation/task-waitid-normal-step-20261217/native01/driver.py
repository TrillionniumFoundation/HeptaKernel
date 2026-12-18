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
report=dict(schema='heptakernel.waitid-normal-step-isolated-execution.v1',status='RUNNING',
 component_commit=packet['component_commit'],component_tree=packet['component_tree'],
 base_source_commit=packet['base_source_commit'],full_git_checkout=False,
 source_kind='frozen original3d source copy with eighteen exact owner, admission and caller replacements/additions',
 source_preflight_job='1a287a423cc-774e-4591',source_preflight_stdout_git_blob='743840e8f835bcfe44b9ca801a5d24dbfa7cbaa6',
 commands=[],guest_executions=0,actual_wait_syscalls=0,runtime_qualified=False,
 default_waitid_qualified=False,full_linux_acceptance='HOLD')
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
 assert len(before)==3050,len(before)
 for item in packet['files']:
  row=identity(ROOT/item['path'])
  assert row['sha256']==item['sha256'] and row['git_blob']==item['git_blob']
 run('build',[P,'-I','-S','-B',str(ROOT/'tests/task_waitid_normal_step_build_support.py'),
  '--core-compiler','/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler',
  '--disjoint-compiler-dir','/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler',
  '--output',str(W/'native')],600)
 run('host',[P,'-I','-S','-B',str(ROOT/'tests/test_task_waitid_normal_step.py'),
  '--native-report',str(W/'native/report.json'),'--output',str(W/'host')],2100)
 run('saved',[P,'-I','-S','-B',str(ROOT/'tests/test_task_waitid_normal_step.py'),
  '--verify-only',str(W/'host/report.json')],300)
 native=json.loads((W/'native/report.json').read_bytes())
 host=json.loads((W/'host/report.json').read_bytes())
 assert native['status']=='COMPILED' and host['status']=='PASS' and host['host_qualified'] is True
 assert (native['native_object_count'],native['ordinary_export_count'],native['complete_provider_count'])==(3,7,2)
 gate=native['graph']['prelink']
 assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,11,4,24,0)
 assert native['native_text_binding']['metadata']['bytes']==3616
 assert native['caller']['empty_PATH_identical_compiles']==2
 for role,row in native['providers'].items():
  assert row['empty_PATH_identical_compiles']==2
  assert role in ('admission','owner')
 assert native['stack']['fixed_stack_bytes']==65536 and 0<native['stack']['required_stack_bytes']<=65536
 assert len(native['stack']['exports'])==7
 assert host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==3215
 assert host['baseline_entries']==3198 and host['source_control_entries']==17
 assert host['compiled_source_controls']==host['rejected_source_controls']==17
 assert host['control_compiler_invocations']==34
 assert host['actual_root_reuses_without_host_reset']==496 and host['oracle_control_refusals']==77
 assert host['direct_provider_entry_calls']==0 and host['internal_provider_call_count_measured'] is False
 assert host['complete_readback']['complete_records']==3215
 all_reports=[native,host]
 for role,row in native['provider_reports'].items():
  saved=json.loads(Path(row['path']).read_bytes())
  actual=identity(row['path'])
  assert actual['sha256']==row['sha256'] and actual['bytes']==row['bytes']
  assert saved['status']=='COMPILED'
  all_reports.append(saved)
 for result in all_reports:
  assert result['runtime_qualified'] is False and result['guest_executions']==0
  assert result['full_linux_acceptance']=='HOLD'
  for name,row in result['source_inputs'].items():
   actual=identity(ROOT/name)
   assert actual['git_blob']==packet['published_leaf_git'][name] and actual['sha256']==row['sha256'],name
 report.update(status='NATIVE_THREE_OBJECT_HOST_AND_SAVED_PASS',
  native_report=identity(W/'native/report.json'),host_report=identity(W/'host/report.json'),
  caller_object_sha256=native['caller']['object_sha256'],caller_text_sha256=native['caller']['text_sha256'],
  caller_text_bytes=native['caller']['text_bytes'],
  complete_provider_identities=native['providers'],provider_report_identities=native['provider_reports'],
  native_objects=3,complete_exports=7,abi_records=11,metadata_bytes=3616,relocations=4,
  standalone_required_stack_bytes=native['stack']['required_stack_bytes'],
  caller_required_stack_bytes=native['stack']['caller_required_stack_bytes'],
  original_caller_entry_calls=3198,compiled_source_control_entry_calls=17,
  total_caller_entry_attempts=3215,total_caller_entry_returns=3215,
  compiled_source_control_programs=17,control_compiler_invocations=34,
  direct_provider_entry_calls=0,internal_provider_call_count_measured=False,
  actual_root_reuses_without_host_reset=496,pure_model_rejection_controls=77,
  all_dependency_sources_match_published_Git=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 launched=any(row['name']=='host' for row in report['commands'])
 if not launched:
  observed=dict(status='NOT_STARTED',attempts=0,returns=0,verified=0)
 else:
  try:
   saved=json.loads((W/'host/report.json').read_bytes())
   attempts=saved['native_entry_attempts'];returns=saved['native_entry_returns'];verified=saved['verified_entries']
   assert all(type(x) is int for x in (attempts,returns,verified)) and 0<=verified<=returns<=attempts
   observed=dict(status=saved['status'],attempts=attempts,returns=returns,verified=verified,report=identity(W/'host/report.json'))
  except BaseException as observation_error:
   observed=dict(status='UNOBSERVED',attempts=None,returns=None,verified=None,error=repr(observation_error))
 report['actual_host_observation']=observed
 after=sources();report.update(source_file_count=len(before),sources_unchanged=before==after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after)
 save(W/'summary.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after
