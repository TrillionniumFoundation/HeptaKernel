import hashlib,json,subprocess,sys,time,traceback
from pathlib import Path
W=Path(__file__).resolve().parent
ROOT=W/'source'
P='/usr/bin/python3.12'
REF=Path('/data/heptakernel-284970-build/wait-linux-reference-inputs01-99')
packet=json.loads((W/'inputs.json').read_bytes())
def identity(path):
 p=Path(path);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def sources():return {str(p.relative_to(ROOT)):identity(p) for p in sorted(ROOT.rglob('*')) if p.is_file()}
before=sources()
reference_before={name:identity(REF/name) for name in ('report.json','archive-manifest.json','artifact-manifest.json','complete-evidence.tar.gz')}
report=dict(schema='heptakernel.wait-owner-compat-execution.v1',status='RUNNING',component_commit=packet['component_commit'],component_tree=packet['component_tree'],base_source_commit=packet['base_source_commit'],full_git_checkout=False,source_kind='original3d source copy with eighteen exact owner and compatibility files',source_preflight=packet['preflight'],commands=[],guest_executions=0,actual_wait_syscalls=0,runtime_qualified=False,default_wait4_qualified=False,default_waitid_qualified=False,full_linux_acceptance='HOLD')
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
 assert len(before)==3039,len(before)
 for item in packet['files']:
  actual=identity(ROOT/item['path'])
  assert actual['sha256']==item['sha256'] and actual['git_blob']==item['git_blob']
 for label,script in (('owner','task_terminal_wait_build_support.py'),('wait4','task_wait4_plan_build_support.py')):
  run(label+'-build',[P,'-I','-S','-B',str(ROOT/'tests'/script),
   '--core-compiler','/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler',
   '--disjoint-compiler-dir','/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler',
   '--output',str(W/(label+'-native'))],600)
 run('owner-fixed-host',[P,'-I','-S','-B',str(ROOT/'tests/test_task_terminal_wait_linux_reference.py'),
  '--native-report',str(W/'owner-native/report.json'),'--linux-evidence-dir',str(REF),
  '--output',str(W/'owner-fixed-host')],600)
 run('wait4-host',[P,'-I','-S','-B',str(ROOT/'tests/test_task_wait4_plan.py'),
  '--native-report',str(W/'wait4-native/report.json'),'--linux-evidence-dir',str(REF),
  '--output',str(W/'wait4-host')],2100)
 for label,module,zero_key in (('owner-fixed','test_task_terminal_wait_linux_reference','added_native_calls'),('wait4','test_task_wait4_plan','actual_replay_native_entries')):
  code='import json,sys;from pathlib import Path;sys.path[:0]='+repr([str(ROOT/'tests'),str(ROOT/'tools')])+';import '+module+' as subject;result=subject.verify_saved(Path('+repr(str(W/(label+'-host')))+'));assert result['+repr(zero_key)+']==0;Path('+repr(str(W/(label+'-saved.json')))+').write_text(json.dumps(result,sort_keys=True,indent=2)+"\\n");print(json.dumps(result,sort_keys=True))'
  run(label+'-saved',[P,'-I','-S','-B','-c',code],300)
 owner=json.loads((W/'owner-native/report.json').read_bytes())
 native=json.loads((W/'wait4-native/report.json').read_bytes())
 fixed=json.loads((W/'owner-fixed-host/report.json').read_bytes())
 host=json.loads((W/'wait4-host/report.json').read_bytes())
 assert owner['status']==native['status']=='COMPILED' and fixed['status']==host['status']=='PASS'
 assert fixed['host_qualified'] is True and host['semantic_qualification'] is True
 assert owner['caller']['object_sha256']==native['provider']['object_sha256']=='3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19'
 assert owner['caller']['text_sha256']==native['provider']['text_sha256']=='030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28'
 assert owner['stack']['required_stack_bytes']==35632 and len(owner['stack']['exports'])==5
 assert (native['native_object_count'],native['ordinary_export_count'],native['original_provider_exports'])==(2,6,5)
 gate=native['graph']['prelink']
 assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,7,1,24,0)
 assert native['native_text_binding']['metadata']['bytes']==2304
 assert native['stack']['fixed_stack_bytes']==65536 and 0<native['stack']['required_stack_bytes']<=65536
 assert len(native['stack']['exports'])==6
 assert fixed['actual_owner_entry_calls']==fixed['attempted_owner_entry_calls']==fixed['normal_return_calls']==896
 assert fixed['entry_counts']==dict(publish=128,prepare=384,validate=0,consume=384)
 assert fixed['new_observe_export_calls']==0 and fixed['pinned_fixture_count']==128
 assert fixed['actual_roots_reused_without_host_reset']==1792
 assert host['actual_native_entry_calls']==host['execution']['complete_returned_records']==host['complete_readback']['complete_records']==2097
 assert host['complete_readback']['complete_attempt_records']==2097
 assert host['actual_compiled_control_calls']==32 and len(host['control_builds'])==32
 assert host['actual_controlled_wrapper_calls']==46 and host['actual_controlled_c_import_calls']==32
 assert host['observed_no_import_refusals']==14 and host['actual_root_reuses']==1952
 assert host['fixed_linux_case_comparisons']==128 and host['fixed_linux_native_plan_comparisons']==384
 for result in (owner,native,fixed,host):
  assert result['runtime_qualified'] is False and result['guest_executions']==result['actual_wait_syscalls']==0
  assert result['full_linux_acceptance']=='HOLD'
  for name,row in result['source_inputs'].items():
   actual=identity(ROOT/name)
   assert actual['git_blob']==packet['published_leaf_git'][name] and actual['sha256']==row['sha256'],name
 report.update(status='NATIVE_OWNER_FIXED_WAIT4_HOST_AND_SAVED_PASS',
  original_reports={name:identity(W/name/'report.json') for name in ('owner-native','wait4-native','owner-fixed-host','wait4-host')},
  owner_fixed_entry_attempts=896,owner_fixed_entry_returns=896,owner_fixed_pinned_cases=128,
  owner_fixed_allocation_reuses=1792,owner_fixed_new_observe_calls=0,
  wait4_total_entry_attempts=2097,wait4_total_entry_returns=2097,
  wait4_original_graph_entries=2019,wait4_compiled_control_entries=32,
  wait4_controlled_wrapper_entries=46,observed_controlled_c_import_calls=32,
  wait4_no_import_refusals=14,wait4_allocation_reuses=1952,
  separate_campaign_total_outer_entries=2993,internal_production_provider_call_count_measured=False,
  wait4_fixed_linux_cases=128,wait4_fixed_linux_native_plan_comparisons=384,
  wait4_objects=2,wait4_exports=6,wait4_abi_records=7,wait4_relocations=1,wait4_metadata_bytes=2304,
  owner_required_stack_bytes=35632,wait4_required_stack_bytes=native['stack']['required_stack_bytes'],
  wait4_caller_required_stack_bytes=native['stack']['caller_required_stack_bytes'],
  wait4_caller_object_sha256=native['caller']['object_sha256'],wait4_caller_text_sha256=native['caller']['text_sha256'],
  wait4_shared_library=native['shared_library'],all_dependency_sources_match_published_Git=True,
  original_reference_inputs=reference_before)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 observations={}
 for label in ('owner-fixed','wait4'):
  launched=any(row['name']==label+'-host' for row in report['commands'])
  if not launched:observed=dict(status='NOT_STARTED',attempts=0,returns=0)
  else:
   try:
    saved=json.loads((W/(label+'-host')/'report.json').read_bytes())
    if label=='owner-fixed':attempts=saved['attempted_owner_entry_calls'];returns=saved['normal_return_calls']
    else:attempts=saved['complete_readback']['complete_attempt_records'];returns=saved['execution']['complete_returned_records']
    assert type(attempts) is int and type(returns) is int and 0<=returns<=attempts
    observed=dict(status=saved['status'],attempts=attempts,returns=returns,report=identity(W/(label+'-host')/'report.json'))
   except BaseException as error:observed=dict(status='UNOBSERVED',attempts=None,returns=None,error=repr(error))
  observations[label]=observed
 report['actual_host_observations']=observations
 after=sources();reference_after={name:identity(REF/name) for name in reference_before}
 report.update(source_file_count=len(before),sources_unchanged=before==after,reference_inputs_unchanged=reference_before==reference_after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after);save(W/'summary.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after and reference_before==reference_after
