import hashlib,json,os,subprocess,sys,time
from pathlib import Path
W=Path(__file__).resolve().parent
ROOT=W/'source'
P='/usr/bin/python3.12'
packet=json.loads((W/'inputs.json').read_text())
def identity(path):
 p=Path(path);raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def sources():
 result={}
 for path in sorted(ROOT.rglob('*')):
  if path.is_file():result[str(path.relative_to(ROOT))]=identity(path)
 return result
before=sources()
summary=dict(schema='heptakernel.waitid-admission-isolated-execution.v1',status='RUNNING',
 published_component_commit=packet['component_commit'],published_component_tree=packet['component_tree'],
 source_kind='frozen original3d source copy with five new exact Git component files',
 full_git_checkout=False,base_source_commit=packet['base_source_commit'],
 commands=[],full_linux_acceptance='HOLD',runtime_qualified=False,guest_executions=0)
save(W/'summary.json',summary)
started=time.monotonic()
try:
 assert sys.executable==P
 for item in packet['files']:
  actual=identity(ROOT/item['path'])
  assert actual['sha256']==item['sha256'] and actual['git_blob']==item['git_blob']
 commands=[
 ('build',[P,'-I','-S','-B',str(ROOT/'tests/task_waitid_admit_build_support.py'),
 '--core-compiler','/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler',
 '--disjoint-compiler-dir','/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler',
 '--output',str(W/'native')],600),
 ('host',[P,'-I','-S','-B',str(ROOT/'tests/test_task_waitid_admit.py'),
 '--native-report',str(W/'native/report.json'),'--output',str(W/'host')],240),
 ('saved',[P,'-I','-S','-B',str(ROOT/'tests/test_task_waitid_admit.py'),
 '--verify-only',str(W/'host/report.json')],180)]
 for name,argv,timeout in commands:
  record=dict(name=name,argv=argv,timeout_seconds=timeout,started_unix_ns=time.time_ns())
  save(W/(name+'.command.json'),record)
  print(json.dumps(dict(phase=name,event='start')),flush=True)
  tick=time.monotonic()
  with (W/(name+'.stdout')).open('xb') as out,(W/(name+'.stderr')).open('xb') as err:
   returned=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout,check=False)
  record.update(exit_code=returned.returncode,duration_seconds=time.monotonic()-tick,
   finished_unix_ns=time.time_ns(),stdout=identity(W/(name+'.stdout')),stderr=identity(W/(name+'.stderr')))
  save(W/(name+'.status.json'),record);summary['commands'].append(record);save(W/'summary.json',summary)
  print(json.dumps(dict(phase=name,event='complete',exit_code=returned.returncode,duration_seconds=record['duration_seconds'])),flush=True)
  if returned.returncode:raise RuntimeError(name+' failed')
 native=json.loads((W/'native/report.json').read_text());host=json.loads((W/'host/report.json').read_text())
 assert native['status']=='COMPILED' and host['status']=='PASS'
 for name,row in native['source_inputs'].items():
  actual=identity(ROOT/name)
  assert actual['git_blob']==packet['published_leaf_git'][name],name
  assert actual['sha256']==row['sha256'],name
 summary.update(status='NATIVE_AND_HOST_AND_SAVED_PASS',native_report=identity(W/'native/report.json'),
  host_report=identity(W/'host/report.json'),native_objects=native['native_object_count'],
  compiler_runs=native['caller']['empty_PATH_identical_compiles'],
  actual_native_entries=host['completed_native_entries'],actual_host_linux_waitid_syscalls=host['host_linux_waitid_syscalls'],
  actual_component_dependency_sources_match_published_Git=True)
except BaseException as error:
 summary.update(status='FAIL',error=repr(error));raise
finally:
 after=sources();summary.update(duration_seconds=time.monotonic()-started,source_file_count=len(before),
  sources_unchanged=before==after)
 save(W/'source-inputs-before.json',before);save(W/'source-inputs-after.json',after)
 save(W/'summary.json',summary)
 assert before==after
