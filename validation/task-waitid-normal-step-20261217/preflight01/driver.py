import ast,hashlib,json,subprocess,sys,time,traceback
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
report=dict(schema='heptakernel.waitid-normal-step-preflight.v1',status='RUNNING',
 component_commit=packet['component_commit'],component_tree=packet['component_tree'],
 base_source_commit=packet['base_source_commit'],full_git_checkout=False,
 source_kind='frozen original3d source copy with eighteen exact owner, admission and caller source replacements/additions',
 compiler_executions=0,native_entries=0,guest_executions=0,actual_wait_syscalls=0,
 commands=[],ast_files=[],full_linux_acceptance='HOLD')
save(W/'report.json',report)
started=time.monotonic()
def run(name,argv,timeout):
 row=dict(name=name,argv=argv,timeout_seconds=timeout)
 report['commands'].append(row);save(W/'report.json',report);save(W/(name+'.command.json'),row)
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
 assert len(before)==3050,len(before)
 for item in packet['files']:
  path=ROOT/item['path'];actual=identity(path)
  assert actual['sha256']==item['sha256'] and actual['git_blob']==item['git_blob']
  if path.suffix=='.py':
   ast.parse(path.read_bytes(),filename=str(path));report['ast_files'].append(identity(path))
 assert len(report['ast_files'])==9
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import task_waitid_normal_step_build_support as native
 import test_task_waitid_normal_step as host
 binding=native.source_binding();save(W/'source-binding.json',binding)
 paths=set(native.source_paths())|set(host.source_paths())
 bindings={}
 for path in sorted(paths):
  path=Path(path).resolve();assert path.is_relative_to(ROOT)
  name=str(path.relative_to(ROOT));actual=identity(path)
  assert actual['git_blob']==packet['published_leaf_git'][name],name
  bindings[name]=actual
 save(W/'dependency-sources.json',bindings)
 report.update(source_binding=identity(W/'source-binding.json'),
  dependency_sources=identity(W/'dependency-sources.json'),
  dependency_source_count=len(bindings),all_dependency_sources_match_published_Git=True)
 run('owner-author-check',[P,'-I','-S','-B',str(ROOT/'tools/author_task_terminal_wait.py'),'--check',str(ROOT/'src/task_terminal_wait.hepta')],60)
 run('caller-author-check',[P,'-I','-S','-B',str(ROOT/'tools/author_task_waitid_normal_step.py'),'--check',str(ROOT/'src/task_waitid_normal_step.hepta')],60)
 run('caller-prepare',[P,'-I','-S','-B',str(ROOT/'tests/test_task_waitid_normal_step.py'),'--prepare-only','--output',str(W/'prepared')],180)
 prepared=json.loads((W/'prepared/report.json').read_bytes())
 assert prepared['status']=='PREPARED' and prepared['source_binding']==binding
 assert prepared['native_entry_attempts']==prepared['native_entry_returns']==prepared['compiler_executions']==0
 metrics=prepared['metrics']
 assert metrics['planned_entries']==3215 and metrics['planned_baseline_entries']==3198
 assert metrics['planned_source_control_entries']==metrics['planned_compiled_source_controls']==17
 assert metrics['planned_control_compiler_invocations']==34 and metrics['planned_root_reuses']==496
 assert prepared['oracle_control_refusals']==77
 for name,row in prepared['source_inputs'].items():
  actual=identity(ROOT/name)
  assert actual['git_blob']==packet['published_leaf_git'][name] and actual['sha256']==row['sha256'],name
 report.update(status='SOURCE_PREFLIGHT_PASS',prepared_report=identity(W/'prepared/report.json'),
  planned_metrics=metrics,pure_model_rejection_controls=77,source_author_checks=2,
  default_waitid_qualified=False,runtime_qualified=False)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 after=sources();report.update(source_file_count=len(before),sources_unchanged=before==after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after)
 save(W/'report.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after
