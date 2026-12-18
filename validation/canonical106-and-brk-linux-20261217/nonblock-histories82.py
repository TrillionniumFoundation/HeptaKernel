import concurrent.futures,hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba')
ROOT=D/'source';BUILD=ROOT/'build';CACHE=BUILD/'disk-init-runtime'
EV=D/'evidence';ATT=EV/'nonblock-histories02';EXTRA=ROOT
COMMIT='3d282b5fc6bad2127f00188ec6ce27c4be43793a'
TREE='6a8c729a4330614982f5e426e0e82cc92aabe204'
QEMU='/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu'
QB='/home/qian-qi/heptakernel-284970-build/qemu/runtime/usr/bin/qemu-system-x86_64'
SELECTED=BUILD/'linux-ofd-nonblock-reference105/report.json'
EXPECTED={
 'tests/test_disk_init_nonblock106_runtime.py':'6d5dd3c54b1db3954f01d1af4ef4fdda304fee3b',
 'tests/test_disk_init_nonblock106_pinned_history.py':'6de2f03383667a3c9e568f2731053215cab2b8a9',
 'tests/test_disk_init_nonblock106_dupfd_runtime.py':'08af8259a126f804661ef9169a4e2b12a3196ff8',
 'tests/linux_nonblock106_runtime_reference.py':'bd03c2193c603508e7dbf2189bf0384d23aaa6e9',
 'tests/linux_nonblock106_pinned_history_reference.py':'d6a043d684b7fe9782b9f4c360c470fb3672b302'}
ATT.mkdir()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def git_identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(absolute_path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
  mode='100755' if path.stat().st_mode&0o111 else '100644')
def write(path,value):
 with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
freeze=EV/'source-freeze-before.json';freeze_id=identity(freeze)
frozen=json.loads(freeze.read_bytes())
def verify_sources():
 assert identity(freeze)==freeze_id
 assert frozen['source_commit']==COMMIT and frozen['source_tree']==TREE
 assert not frozen['problems'] and len(frozen['all_files'])==3037
 for name,row in frozen['all_files'].items():
  path=ROOT/name;assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
  assert git_identity(path)==row,name
 return 3037
def verify_extra():
 rows={}
 assert frozen['source_count']==617 and frozen['native_source_count']==550
 for name,sha in EXPECTED.items():
  path=ROOT/name;assert path.is_file() and not path.is_symlink()
  item=git_identity(path)
  assert item['git_blob_sha1']==sha and item['mode']=='100644'
  assert frozen['all_files'][name]==item
  rows[name]=dict(identity=item,source_commit=COMMIT,source_tree=TREE,
                 included_in_frozen_candidate=True)
 return rows

def bound_execution_python(build_summary,built,build_summary_path):
 def original_file(path):
  path=Path(path).resolve();raw=path.read_bytes()
  return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
   git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
 invocation=build_summary['argv'][0]
 assert invocation==build_summary['independent_verify_command'][0]==sys.executable=='/usr/bin/python3.12'
 python=original_file(invocation)
 closure_identity=built['native']['fionbio_usercopy_closure_report']
 assert {k:v for k,v in original_file(closure_identity['path']).items() if k!='git_blob_sha1'}==closure_identity
 closure=json.loads(Path(closure_identity['path']).read_bytes())
 assert closure==built['native']['fionbio_usercopy_closure']
 worker_argv0={}
 for label in ('original105','component'):
  saved=closure['input_verifications'][label]['command']
  worker_argv0[label]=saved['argv'][0]
  assert saved['argv'][0]==invocation and saved['returncode']==0
  assert saved['python']=={k:v for k,v in python.items() if k!='git_blob_sha1'}
 return dict(invocation=invocation,python=python,native_build_summary=original_file(build_summary_path),
  closure_report=closure_identity,worker_argv0=worker_argv0,
  original_workflow_python='python3',actual_make_python=invocation)

def runtime_snapshot():
 return dict(current=os.readlink(CACHE/'current'),
  files={name:identity(CACHE/name) for name in ('report.json','kernel-multiboot.elf','kernel.elf')},
  symlinks={name:os.readlink(CACHE/name) for name in ('report.json','kernel-multiboot.elf','kernel.elf')},
  revisions=sorted(p.name for p in (CACHE/'revisions').iterdir()))
def unchanged():
 assert runtime_snapshot()==summary['initial_runtime']
 assert identity(SELECTED)==summary['selected_reference']
 assert verify_extra()==summary['additional_test_sources']
 assert verify_sources()==3037
BOOTSTRAP="import runpy,sys;from pathlib import Path;r=Path(sys.argv[1]);a=Path(sys.argv[2]);p=Path(sys.argv[3]);sys.path[:0]=[str(a/'tests'),str(r/'tools'),str(r/'tests')];sys.argv=[str(p)]+sys.argv[4:];runpy.run_path(str(p),run_name='__main__')"
def argv(script,*args):
 return [sys.executable,'-I','-S','-B','-c',BOOTSTRAP,str(ROOT),str(EXTRA),str(EXTRA/'tests'/script),*[str(x) for x in args]]

def invoke(name,command):
 row=dict(name=name,argv=command,cwd=str(ROOT),started_unix_ns=time.time_ns())
 write(ATT/(name+'.command.json'),row)
 print(json.dumps(dict(phase=name,argv=command),sort_keys=True),flush=True)
 start=time.monotonic()
 with (ATT/(name+'.stdout')).open('xb') as out,(ATT/(name+'.stderr')).open('xb') as err:
  result=subprocess.run(command,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=False)
 row.update(exit_code=result.returncode,duration_seconds=time.monotonic()-start,
  stdout=identity(ATT/(name+'.stdout')),stderr=identity(ATT/(name+'.stderr')),
  finished_unix_ns=time.time_ns())
 write(ATT/(name+'.status.json'),row)
 print(json.dumps(dict(phase=name,exit_code=result.returncode,duration_seconds=row['duration_seconds']),sort_keys=True),flush=True)
 return row
def observe_report(path):
 if not path.is_file():return dict(path=str(path),status='NOT_PRODUCED')
 data=json.loads(path.read_bytes())
 return dict(identity=identity(path),**{k:data[k] for k in (
  'schema','status','error','guest_boots','pinned_linux_boots','actual_syscalls','completed_returns',
  'nonblock_guest_qualified','nonblock_dupfd_guest_qualified','same_history_pinned_linux_qualified',
  'new_pinned_reference_boots','pinned_history_syscalls') if k in data})
summary=dict(schema='heptakernel.native106-original-nonblock-histories-execution.v1',
 source_commit=COMMIT,source_tree=TREE,status='RUNNING',commands=[],blocked=[],
 source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,
 frozen_source_file_count=3037,frozen_runtime_source_count=617,frozen_native_source_count=550,
 test_sources_in_frozen_candidate=True,additional_test_source_count=5,source_freeze=freeze_id,
 original_runtime_reports_modified=False,original105_histories_preserved=True,
 original_internal_timeouts_unchanged=True,workers=2,finite_job_timeout_seconds=10800,
 full_linux_acceptance='HOLD',full_runtime_qualification_claimed=False)
def progress():
 path=ATT/'progress.json.tmp';path.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 os.replace(path,ATT/'progress.json')
started=time.monotonic()
try:
 assert not sys.flags.optimize and __debug__
 assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
 assert os.environ['GITHUB_SHA']==COMMIT and 'LD_LIBRARY_PATH' not in os.environ and 'LD_PRELOAD' not in os.environ
 assert frozen['freezer']['git_blob_sha1']=='e284108774d6870c5ee4a96ed698fdb22cc5119c'
 assert verify_sources()==3037
 build=json.loads((EV/'build01/summary.json').read_bytes())
 assert build['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and build['exit_code']==0
 assert build['source_commit']==COMMIT and build['sources_unchanged'] and build['pinned_tools_unchanged']
 assert all(build['source_freeze'][key]==value for key,value in freeze_id.items())
 refs=json.loads((EV/'reference01/summary.json').read_bytes())
 assert refs['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS' and refs['source_commit']==COMMIT and refs['source_inputs_unchanged']
 summary['native_build_summary']=identity(EV/'build01/summary.json')
 summary['reference_summary']=identity(EV/'reference01/summary.json')
 summary['initial_runtime']=runtime_snapshot()
 summary['selected_reference']=identity(SELECTED)
 summary['additional_test_sources']=verify_extra()
 built=json.loads((CACHE/'report.json').read_bytes())
 assert built['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1' and built['status']=='BUILT'
 assert built['runtime_qualified'] is False and built['native_linked_object_count']==106
 assert len(built['native_call_binding'])==44 and len({x['target_symbol'] for x in built['native_call_binding'].values()})==34
 expected_runtime=summary['initial_runtime']['files']['report.json']
 assert all(build['runtime_report'][k]==v for k,v in expected_runtime.items())
 selected_identity=refs['reports']['nonblock604']['identity']
 assert all(selected_identity[k]==v for k,v in summary['selected_reference'].items())
 summary['execution_python_binding']=bound_execution_python(build,built,EV/'build01/summary.json')
 summary['runtime_report']=expected_runtime
 summary['runtime_image']=built['executable']['image']
 outputs={name:BUILD/('disk-init-nonblock-runtime106-'+name) for name in ('guest','pinned-history','dupfd')}
 assert all(not p.exists() and not p.is_symlink() for p in outputs.values())
 common=['--runtime-report',CACHE/'report.json','--linux-reference',SELECTED,'--qemu',QEMU,'--qemu-binary',QB]
 commands={
  'ordinary':argv('test_disk_init_nonblock106_runtime.py',*common,'--output',outputs['guest']),
  'dupfd':argv('test_disk_init_nonblock106_dupfd_runtime.py',*common,'--output',outputs['dupfd']),
  'pinned':argv('test_disk_init_nonblock106_pinned_history.py','--guest-report',outputs['guest']/'report.json',
   '--qemu',QEMU,'--qemu-binary',QB,'--output',outputs['pinned-history'])}
 summary['planned_commands']=commands;progress()
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  pending={pool.submit(invoke,name,commands[name]):name for name in ('ordinary','dupfd')}
  while pending:
   done,_=concurrent.futures.wait(pending,return_when=concurrent.futures.FIRST_COMPLETED)
   for future in done:
    name=pending.pop(future);row=future.result();summary['commands'].append(row);progress()
    unchanged()
    if name=='ordinary':
     if row['exit_code']==0:
      pending[pool.submit(invoke,'pinned',commands['pinned'])]='pinned'
     else:summary['blocked'].append(dict(stage='pinned',reason='original four-guest campaign failed',exit_code=row['exit_code']));progress()
 summary['reports']={name:observe_report(path/'report.json') for name,path in outputs.items()}

 passed=len(summary['commands'])==3 and all(row['exit_code']==0 for row in summary['commands']) and not summary['blocked']
 if passed:
  ordinary=json.loads((outputs['guest']/'report.json').read_bytes())
  duplicate=json.loads((outputs['dupfd']/'report.json').read_bytes())
  pinned=json.loads((outputs['pinned-history']/'report.json').read_bytes())
  assert ordinary['schema']=='heptakernel.disk-init-nonblock106-runtime-qualification.v1'
  assert duplicate['schema']=='heptakernel.disk-init-nonblock106-dupfd-runtime-qualification.v1'
  assert pinned['schema']=='heptakernel.disk-init-nonblock106-pinned-histories.v1'
  assert all(r['status']=='PASS' and r['native_linked_object_count']==106 and r['runtime_qualified'] is False for r in (ordinary,duplicate,pinned))
  assert all(r['runtime_report']==expected_runtime and r['runtime_image']==summary['runtime_image'] for r in (ordinary,duplicate))
  assert pinned['original_runtime_report']==expected_runtime and pinned['original_runtime_image']==summary['runtime_image']
  assert pinned['original_guest_report']==identity(outputs['guest']/'report.json')
  assert ordinary['nonblock_guest_qualified'] is True and (ordinary['guest_boots'],ordinary['actual_syscalls'],ordinary['completed_returns'])==(4,158,154)
  assert duplicate['nonblock_dupfd_guest_qualified'] is True and (duplicate['guest_boots'],duplicate['actual_syscalls'],duplicate['completed_returns'])==(2,82,80)
  assert duplicate['new_pinned_reference_boots']==2 and duplicate['same_history_pinned_Linux_equal'] is True
  assert (duplicate['fcntl_dupfd_calls'],duplicate['fcntl_dupfd_cloexec_calls'])==(4,6)
  assert pinned['same_history_pinned_linux_qualified'] is True and pinned['pinned_linux_boots']==4
  assert pinned['pinned_history_syscalls']==158 and pinned['completed_pinned_returns']==154
  assert pinned['new_heptakernel_guest_executions']==pinned['new_host_history_executions']==0
  saved=pinned['complete_saved_readback']
  assert saved['status']=='VERIFIED' and saved['original_heptakernel_boots_rechecked']==saved['pinned_linux_boots']==4
  assert saved['matched_target_history_syscalls']==158 and saved['full_original_guest_artifact_set_reread'] is True
  assert saved['new_executions_during_readback']==0 and saved['runtime_qualified'] is False
  summary.update(status='ORIGINAL_NONBLOCK_HISTORIES_ON106_PASS',heptakernel_guest_executions=6,
   pinned_linux_guest_executions=6,actual_hia_syscalls=240,actual_completed_hia_returns=234,
   actual_host_history_syscalls=240,actual_pinned_history_syscalls=240)
 else:summary['status']='GATES_FAILED'
 unchanged()
 summary['final_runtime']=runtime_snapshot()
 summary['sources_unchanged']=verify_sources()==3037
 summary['additional_test_sources_unchanged']=verify_extra()==summary['additional_test_sources']
except BaseException as error:
 summary['status']='RUNNER_ERROR';summary['error']=repr(error);traceback.print_exc()
finally:
 summary['duration_seconds']=time.monotonic()-started
 write(ATT/'summary.json',summary);progress()
 print(json.dumps({k:summary[k] for k in ('status','error','duration_seconds','blocked','reports') if k in summary},sort_keys=True),flush=True)
sys.exit(0 if summary['status']=='ORIGINAL_NONBLOCK_HISTORIES_ON106_PASS' else 1)
