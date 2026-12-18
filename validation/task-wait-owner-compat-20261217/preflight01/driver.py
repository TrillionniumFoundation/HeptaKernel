import ast,hashlib,json,subprocess,sys,time,traceback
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
report=dict(schema='heptakernel.wait-owner-compat-preflight.v1',status='RUNNING',component_commit=packet['component_commit'],component_tree=packet['component_tree'],base_source_commit=packet['base_source_commit'],full_git_checkout=False,source_kind='original3d source copy with eighteen exact owner and compatibility files',compiler_executions=0,native_entries=0,guest_executions=0,actual_wait_syscalls=0,commands=[],ast_files=[],runtime_qualified=False,full_linux_acceptance='HOLD')
save(W/'report.json',report)
started=time.monotonic()
def run(name,argv,timeout):
 row=dict(name=name,argv=argv,timeout_seconds=timeout)
 report['commands'].append(row);save(W/'report.json',report);save(W/(name+'.command.json'),row)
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
  save(W/(name+'.status.json'),row);save(W/'report.json',report)
 assert row['exit_code']==0,(name,row)
try:
 assert sys.executable==P and sys.version_info[:2]==(3,12) and __debug__
 assert len(before)==3039,len(before)
 for item in packet['files']:
  path=ROOT/item['path'];actual=identity(path)
  assert actual['sha256']==item['sha256'] and actual['git_blob']==item['git_blob']
  if path.suffix=='.py':
   ast.parse(path.read_bytes(),filename=str(path));report['ast_files'].append(identity(path))
 assert len(report['ast_files'])==7
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import task_terminal_wait_build_support as owner
 import task_wait4_plan_build_support as wait4
 import test_task_terminal_wait_linux_reference as fixed
 import test_task_wait4_plan as host
 binding=dict(owner=owner.source_binding(),wait4=wait4.source_binding());save(W/'source-binding.json',binding)
 paths=set(owner.source_paths())|set(wait4.source_paths())|set(fixed.source_paths())|set(host.source_paths())
 bindings={}
 for path in sorted(paths):
  path=Path(path).resolve();assert path.is_relative_to(ROOT)
  name=str(path.relative_to(ROOT));actual=identity(path)
  assert actual['git_blob']==packet['published_leaf_git'][name],name
  bindings[name]=actual
 save(W/'dependency-sources.json',bindings)
 report.update(source_binding=identity(W/'source-binding.json'),dependency_sources=identity(W/'dependency-sources.json'),dependency_source_count=len(bindings),all_dependency_sources_match_published_Git=True)
 run('owner-author-check',[P,'-I','-S','-B',str(ROOT/'tools/author_task_terminal_wait.py'),'--check',str(ROOT/'src/task_terminal_wait.hepta')],60)
 for label,script in (('owner-fixed','test_task_terminal_wait_linux_reference.py'),('wait4','test_task_wait4_plan.py')):
  run(label+'-prepare',[P,'-I','-S','-B',str(ROOT/'tests'/script),'--prepare-only','--linux-evidence-dir',str(REF),'--output',str(W/(label+'-prepared'))],180)
 fixed_prepared=json.loads((W/'owner-fixed-prepared/report.json').read_bytes())
 wait4_prepared=json.loads((W/'wait4-prepared/report.json').read_bytes())
 assert fixed_prepared['status']==wait4_prepared['status']=='PREPARED'
 assert fixed_prepared['planned_owner_entries']==896 and fixed_prepared['pinned_fixture_count']==128
 assert fixed_prepared['actual_owner_entry_calls']==fixed_prepared['normal_return_calls']==0
 assert fixed_prepared['source_binding']==binding['owner']
 counts=wait4_prepared['designed_inventory']
 assert counts['entries']==2097 and counts['by_entry']==dict(wrapper=1585,consume=384,publish=128)
 assert counts['by_kind']==dict(original=1987,**{'original-witness':32,'compiled-control':32,'controlled-import':46})
 assert wait4_prepared['actual_native_entry_calls']==wait4_prepared['actual_controlled_c_import_calls']==0
 for result in (fixed_prepared,wait4_prepared):
  assert result['runtime_qualified'] is False and result['guest_executions']==0
  assert result['actual_wait_syscalls']==0 and result['full_linux_acceptance']=='HOLD'
  for name,row in result['source_inputs'].items():
   actual=identity(ROOT/name)
   assert actual['git_blob']==packet['published_leaf_git'][name] and actual['sha256']==row['sha256'],name
 report.update(status='SOURCE_PREFLIGHT_PASS',fixed_reference_prepared=identity(W/'owner-fixed-prepared/report.json'),wait4_prepared=identity(W/'wait4-prepared/report.json'),planned_owner_fixed_entries=896,planned_wait4_entries=2097,planned_wait4_compiled_controls=32,planned_controlled_wrapper_entries=46,source_author_checks=1,reference_inputs=reference_before)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 after=sources();reference_after={name:identity(REF/name) for name in reference_before}
 report.update(source_file_count=len(before),sources_unchanged=before==after,reference_inputs_unchanged=reference_before==reference_after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after);save(W/'report.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after and reference_before==reference_after
