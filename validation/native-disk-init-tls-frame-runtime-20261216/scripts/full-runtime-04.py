from pathlib import Path
import hashlib,json,os,subprocess,sys,time,traceback
base=Path('/home/qian-qi/heptakernel-284970-build')
root=(base/'work98-runtime').resolve()
out=Path('/data/heptakernel-284970-build/verify98-build04')
assert not Path('/data/heptakernel-284970-build/verify98-build02').exists(), 'unobserved prior attempt output exists; do not overlap it'
out.mkdir(parents=True,exist_ok=False)
task_tmp=Path('/data/heptakernel-284970-build/tmp103-build04')
task_tmp.mkdir(mode=0o700,parents=True,exist_ok=False)
assert task_tmp.is_dir() and not task_tmp.is_symlink()
assert os.statvfs(task_tmp).f_bavail*os.statvfs(task_tmp).f_frsize>8*1024**3
os.environ['TMPDIR']=str(task_tmp)
report=dict(schema='heptakernel.tls98-full-runtime-execution.v1',status='RUNNING',base_commit='0b1c068aaee0a6c56970568b5061263e996d3603',runtime_qualified=False,full_linux_acceptance='HOLD',started_unix_ns=time.time_ns(),stages={})
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ident(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def save():
 tmp=out/'summary.tmp';tmp.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');os.replace(tmp,out/'summary.json')
try:
 save()
 manifest_path=base/'tls98-candidate-source-manifest.json'
 raw=manifest_path.read_bytes()
 assert sha(raw)=='8c941855383cda16fa770965b3d4700fcd2ad8dc6ad217ee579e0ac6ff7cc58b'
 manifest=json.loads(raw);assert len(manifest)==66
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()==report['base_commit']
 for name,row in manifest.items():
  p=root/name;b=p.read_bytes()
  assert len(b)==row['bytes'] and sha(b)==row['sha256'],('changed source',name)
  assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==row['git_blob']
 changed=subprocess.check_output(['git','diff','--name-only','HEAD'],cwd=root,text=True).splitlines()
 untracked=subprocess.check_output(['git','ls-files','--others','--exclude-standard'],cwd=root,text=True).splitlines()
 # The filesystem connector creates this empty basename-derived lock when
 # publishing the helper. It is not a source input, remains outside Git, and
 # is recorded rather than removed or hidden through a broad ignore rule.
 import stat
 lock_name='tools/.hepta-lock-'+hashlib.sha256(b'prepare_released_tls_producers.py').hexdigest()[:24]
 assert lock_name=='tools/.hepta-lock-936f95125836fd1cc80697e7'
 transport_artifacts={}
 if lock_name in untracked:
  st=(root/lock_name).lstat()
  assert stat.S_ISREG(st.st_mode) and st.st_size==0 and st.st_nlink==1 and st.st_uid==os.geteuid()
  transport_artifacts[lock_name]=dict(bytes=0,sha256=sha(b''),mode=stat.S_IMODE(st.st_mode),uid=st.st_uid,links=st.st_nlink,
   purpose='empty filesystem connector lock for prepare_released_tls_producers.py',source_input=False)
 assert set(changed+untracked)-set(transport_artifacts)<=set(manifest),('unexpected source modification',sorted(set(changed+untracked)-set(transport_artifacts)-set(manifest)))
 report['non_source_transport_artifacts']=transport_artifacts
 report['previous_execution']=dict(job_id='1a2831865dc-774e-10e2',state='cancelled',exit_code=-15,cancellation_confirmed=True,reason='isolate scratch storage after actual ENOSPC in exact97 independent verification',source_code_changed=False)
 sys.path[:0]=[str(root/'tools'),str(root/'tests')]
 import build_disk_init_runtime as runtime
 sources={str(p.relative_to(root)):ident(p) for p in runtime.source_paths()}
 for name in sources:assert (root/name).is_file()
 (out/'source-freeze.json').write_text(json.dumps(sources,sort_keys=True,indent=2)+'\n')
 report.update(source_inputs=ident(out/'source-freeze.json'),source_input_count=len(sources),changed_source_manifest=ident(manifest_path),changed_source_count=66,git_dirty_paths=changed,git_untracked_paths=untracked)
 inputs=base/'runtime103-default-compiler-inputs.json';raw=inputs.read_bytes()
 assert sha(raw)=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
 settings=json.loads(raw);arguments=settings['compiler_arguments']
 assert settings['input_count']==15 and len(arguments)==30
 assert arguments[::2]==['--'+n for n in runtime.COMPILERS]
 for key in ('default_environment_validation','fresh_kernel242_report','fresh_tlscall244_report','snapshot_compiler','unchanged12_previous_request'):
  assert ident(settings[key]['path'])==settings[key],key
 env={**os.environ,'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','TMPDIR':str(task_tmp)}
 env.pop('LD_LIBRARY_PATH',None)
 report.update(compiler_inputs=ident(inputs),environment={'PATH':env['PATH'],'LD_LIBRARY_PATH':'ABSENT','TMPDIR':str(task_tmp)},compiler_arguments=arguments)
 argv=[sys.executable,'-I','-S','-B',str(root/'tools/ensure_disk_init_runtime.py'),'--output',str(out/'runtime'),*arguments]
 stdout=out/'ensure-runtime.stdout';stderr=out/'ensure-runtime.stderr'
 stage=dict(status='RUNNING',started_unix_ns=time.time_ns(),argv=argv,wrapper_timeout_seconds=16000,per_command_budget_seconds=7200)
 report['stages']['ensure-runtime']=stage;save()
 print('START full103 ensure runtime with frozen sources',len(sources),flush=True)
 with stdout.open('wb') as so,stderr.open('wb') as se:
  done=subprocess.run(argv,cwd=root,env=env,stdout=so,stderr=se,timeout=16000)
 stage.update(status='PASS' if done.returncode==0 else 'FAIL',exit=done.returncode,finished_unix_ns=time.time_ns(),stdout=ident(stdout),stderr=ident(stderr));save()
 assert done.returncode==0,('ensure-runtime',done.returncode)
 published=out/'runtime/report.json'
 built=json.loads(published.read_bytes())
 assert built['status']=='BUILT' and built['runtime_qualified'] is False
 assert built['native_linked_object_count']==103
 assert len(built['native_call_binding'])==39
 for name,row in sources.items():assert ident(root/name)==row,('source changed during build',name)
 for name,row in manifest.items():
  b=(root/name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256']
 report.update(status='BUILT_AND_INDEPENDENTLY_VERIFIED',runtime_report=ident(published),image=built['executable']['image'],native_objects=103,native_calls=39,source_reread_unchanged=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error));traceback.print_exc();raise
finally:
 report['finished_or_observed_unix_ns']=time.time_ns();save()
 print(json.dumps(dict(status=report['status'],summary=str(out/'summary.json'),error=report.get('error'))),flush=True)
