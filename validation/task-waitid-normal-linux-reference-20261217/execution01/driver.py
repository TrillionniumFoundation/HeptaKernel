import ast,hashlib,json,subprocess,sys,time,traceback
from pathlib import Path
W=Path(__file__).resolve().parent
ROOT=W/'source'
P='/usr/bin/python3.12'
COMPONENT=Path('/data/heptakernel-284970-build/waitid-normal-step-native01-100/source')
NATIVE=COMPONENT.parent/'native/report.json'
packet=json.loads((W/'inputs.json').read_bytes())
def identity(path):
 p=Path(path);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def sources(root):return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob('*')) if p.is_file()}
before=sources(ROOT);component_before=sources(COMPONENT);linux_before=sources(W/'linux-source');native_before=identity(NATIVE)
report=dict(schema='heptakernel.waitid-normal-linux-isolated-execution.v1',status='RUNNING',source_commit=packet['source_commit'],source_tree=packet['source_tree'],component_commit=packet['component_commit'],component_tree=packet['component_tree'],component_source_root=str(COMPONENT),additional_source_root=str(ROOT),full_git_checkout=False,original_native_report=native_before,commands=[],runtime_qualified=False,default_waitid_qualified=False,pinned_kernel_executed=False,guest_executions=0,full_linux_acceptance='HOLD')
save(W/'summary.json',report);started=time.monotonic()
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
 assert len(before)==4 and len(component_before)==3050 and len(linux_before)==3
 assert native_before['git_blob']=='79ddeffba190ce66e7d5c70074b59890f3abec8f'
 assert native_before['bytes']==119244 and native_before['sha256']=='401324535076f91b4a0e6b8c6228eb54c5d98a395eed31905e9f9ad607204a53'
 for label,items in (('source',packet['files']),('linux-source',packet['linux_files'])):
  for item in items:
   path=W/label/item['path'];row=identity(path)
   assert row['git_blob']==item['git_blob'] and row['sha256']==item['sha256'] and row['bytes']==item['bytes']
   if item['path'].endswith('.py'):ast.parse(path.read_bytes(),filename=item['path'])
 reference=ROOT/'tests/linux_waitid_normal_reference.py'
 comparison=ROOT/'tests/test_task_waitid_normal_linux_reference.py'
 run('linux-reference',[P,'-I','-S','-B',str(reference),'--linux-source-root',str(W/'linux-source'),'--cc','/usr/bin/gcc','--output',str(W/'linux-reference')],300)
 run('comparison-prepare',[P,'-I','-S','-B',str(comparison),'--component-source-root',str(COMPONENT),'--linux-reference-report',str(W/'linux-reference/report.json'),'--prepare-only','--output',str(W/'prepared')],300)
 prepared=json.loads((W/'prepared/report.json').read_bytes())
 assert prepared['status']=='PREPARED' and prepared['planned_entries']==288
 assert prepared['planned_entry_counts']==dict(publish=32,step=256) and prepared['planned_actual_root_reuses']==512
 assert prepared['native_entry_attempts']==prepared['native_entry_returns']==prepared['compiler_invocations_added']==0
 run('comparison-host',[P,'-I','-S','-B',str(comparison),'--component-source-root',str(COMPONENT),'--native-report',str(NATIVE),'--linux-reference-report',str(W/'linux-reference/report.json'),'--output',str(W/'comparison')],2100)
 run('linux-saved',[P,'-I','-S','-B',str(reference),'--verify-only',str(W/'linux-reference/report.json')],300)
 run('comparison-saved',[P,'-I','-S','-B',str(comparison),'--verify-only',str(W/'comparison/report.json')],600)
 linux=json.loads((W/'linux-reference/report.json').read_bytes())
 host=json.loads((W/'comparison/report.json').read_bytes())
 assert linux['status']==host['status']=='PASS'
 assert linux['actual_forks']==linux['actual_children']==linux['consumed_children']==32
 assert linux['actual_waitid_attempts']==linux['actual_waitid_returns']==256
 assert linux['owned_children_remaining']==linux['cleanup_waits']==linux['cleanup_kills']==0
 assert linux['hia_entries']==linux['guest_executions']==0 and linux['pinned_kernel_executed'] is False
 assert host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==288
 assert host['attempted_entry_counts']==host['returned_entry_counts']==host['verified_entry_counts']==dict(publish=32,step=256)
 assert host['complete_readback']['actual_root_reuses_without_host_reset']==512
 assert host['compiler_invocations_added']==host['source_control_entries_added']==0
 assert host['actual_wait_syscalls_in_this_harness']==host['guest_executions']==0
 assert host['normal_linux_projection_qualified'] is True
 assert host['runtime_qualified'] is host['default_waitid_qualified'] is host['pinned_kernel_executed'] is False
 assert linux['actual_uname']==host['actual_linux_uname']
 for result in (linux,host,prepared):assert result['full_linux_acceptance']=='HOLD'
 for name,pair in host['source_inputs'].items():
  group,relative=name.split('/',1);root=COMPONENT if group=='component' else ROOT
  actual=identity(root/relative)
  published=packet['component_leaf_git'][relative] if group=='component' else packet['additional_leaf_git'][relative]
  assert actual['git_blob']==published and actual['sha256']==pair['original']['sha256'],name
 report.update(status='NORMAL_LINUX_WAITID_AND_ORIGINAL_HIA_COMPARISON_PASS',
  original_reports={name:identity(W/name/'report.json') for name in ('linux-reference','prepared','comparison')},
  actual_linux_uname=linux['actual_uname'],actual_linux_children=32,actual_linux_waitid_attempts=256,actual_linux_waitid_returns=256,
  actual_hia_entry_attempts=288,actual_hia_entry_returns=288,actual_hia_publish_entries=32,actual_hia_normal_step_entries=256,actual_hia_root_reuses=512,
  new_hia_compiler_invocations=0,source_control_entries_added=0,complete_linux_reference_readback=linux['complete_readback'],complete_hia_comparison_readback=host['complete_readback'],
  all_consumed_sources_match_published_Git=True,component_dependency_count=sum(name.startswith('component/') for name in host['source_inputs']),original_native_report_unchanged=identity(NATIVE)==native_before)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 observed={}
 for label,filename in (('linux-reference','linux-reference'),('comparison-host','comparison')):
  if not any(row['name']==label for row in report['commands']):value=dict(status='NOT_STARTED',attempts=0,returns=0)
  else:
   try:
    saved=json.loads((W/filename/'report.json').read_bytes())
    fields=('actual_waitid_attempts','actual_waitid_returns') if filename=='linux-reference' else ('native_entry_attempts','native_entry_returns')
    value=dict(status=saved['status'],attempts=saved.get(fields[0]),returns=saved.get(fields[1]),report=identity(W/filename/'report.json'))
    if 'partial_record_progress' in saved:value['partial_record_progress']=saved['partial_record_progress']
   except BaseException as error:value=dict(status='UNOBSERVED',attempts=None,returns=None,error=repr(error))
  observed[label]=value
 after=sources(ROOT);component_after=sources(COMPONENT);linux_after=sources(W/'linux-source')
 report.update(actual_execution_observations=observed,additional_source_files=len(before),component_source_files=len(component_before),pinned_primary_source_files=len(linux_before),additional_sources_unchanged=before==after,component_sources_unchanged=component_before==component_after,pinned_primary_sources_unchanged=linux_before==linux_after,original_native_report_unchanged=identity(NATIVE)==native_before,duration_seconds=time.monotonic()-started)
 save(W/'additional-sources-before.json',before);save(W/'additional-sources-after.json',after)
 save(W/'component-sources-before.json',component_before);save(W/'component-sources-after.json',component_after)
 save(W/'summary.json',report);print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after and component_before==component_after and linux_before==linux_after and identity(NATIVE)==native_before
