import ast,hashlib,json,os,subprocess,sys,time,traceback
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
report=dict(schema='heptakernel.wait-observe-preflight.v1',status='RUNNING',
 component_commit=packet['component_commit'],component_tree=packet['component_tree'],
 base_source_commit=packet['base_source_commit'],full_git_checkout=False,
 source_kind='frozen original3d source copy with seven exact owner source replacements/additions',
 compiler_executions=0,native_owner_calls=0,guest_executions=0,actual_wait_syscalls=0,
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
 for item in packet['files']:
  path=ROOT/item['path'];actual=identity(path)
  assert actual['sha256']==item['sha256'] and actual['git_blob']==item['git_blob']
  if path.suffix=='.py':
   ast.parse(path.read_bytes(),filename=str(path));report['ast_files'].append(identity(path))
 assert len(report['ast_files'])==4
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import task_terminal_wait_build_support as native
 import test_task_terminal_wait as legacy
 import test_task_wait_observe as observe
 report['source_binding']=native.source_binding()
 paths=set(native.source_paths())|set(legacy.source_paths())|set(observe.source_paths())
 bindings={}
 for path in sorted(paths):
  path=Path(path).resolve();assert path.is_relative_to(ROOT)
  name=str(path.relative_to(ROOT));actual=identity(path)
  assert actual['git_blob']==packet['published_leaf_git'][name],name
  bindings[name]=actual
 save(W/'dependency-sources.json',bindings)
 report['dependency_source_count']=len(bindings)
 report['all_dependency_sources_match_published_Git']=True
 run('author-check',[P,'-I','-S','-B',str(ROOT/'tools/author_task_terminal_wait.py'),'--check',str(ROOT/'src/task_terminal_wait.hepta')],60)
 run('legacy-prepare',[P,'-I','-S','-B',str(ROOT/'tests/test_task_terminal_wait.py'),'--prepare-only','--output',str(W/'legacy-prepared')],120)
 run('observe-prepare',[P,'-I','-S','-B',str(ROOT/'tests/test_task_wait_observe.py'),'--prepare-only','--output',str(W/'observe-prepared')],120)
 old=json.loads((W/'legacy-prepared/report.json').read_bytes())
 new=json.loads((W/'observe-prepared/report.json').read_bytes())
 assert old['status']==new['status']=='PREPARED'
 assert old['planned_owner_entries']==5678 and old['planned_source_controls']==32
 assert old['native_owner_calls']==old['compiler_executions']==0
 assert new['planned_entries']==1102
 assert new['planned_entry_counts']==dict(observe=1054,prepare=16,validate=8,consume=24)
 assert new['native_entry_attempts']==new['native_entry_returns']==0
 assert old['source_binding']==new['source_binding']==report['source_binding']
 report.update(status='SOURCE_PREFLIGHT_PASS',legacy_prepared=identity(W/'legacy-prepared/report.json'),
  observe_prepared=identity(W/'observe-prepared/report.json'),planned_legacy_calls=5678,
  planned_source_controls=32,planned_observe_campaign_calls=1102)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 after=sources();report.update(source_file_count=len(before),sources_unchanged=before==after,duration_seconds=time.monotonic()-started)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after)
 save(W/'report.json',report)
 print(json.dumps(report,sort_keys=True),flush=True)
 assert before==after
