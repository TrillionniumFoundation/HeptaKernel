from pathlib import Path
from collections import Counter
import hashlib,json,os,subprocess,sys,time,traceback
BASE=Path('/data/heptakernel-284970-build')
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work99-get')
OUT=BASE/'verify99-build01'
TMP=Path('/data/hk284970-104-tmp01')
BUNDLE=BASE/'python312-original-release-001'
SOURCE_PRE=BASE/'tls99-source-freeze-preflight01'
CONFIG=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
QUAL=BASE/'python018-isolation-dev-validators-01/summary.json'
OUT.mkdir(exist_ok=False);TMP.mkdir(mode=0o700,exist_ok=False)
(OUT/'driver.py').write_text(sys.orig_argv[-1])
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def identity(p):
 p=Path(p).resolve();return dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p))
def gitblob(p):
 raw=Path(p).read_bytes();return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
record=dict(schema='heptakernel.tls99-full104-runtime-execution.v1',status='PREFLIGHT',
 source_root=str(ROOT),publication_commit='1f670a4e0137d4efeb0214d6365d446c7a626f11',
 expected_native_objects=104,expected_native_calls=41,expected_unique_native_targets=31,
 native_build_reuses_static_fixture=False,runtime_qualified=False,guest_executions=0,
 full_linux_acceptance='HOLD',full_hia_rewrite_complete=False,stages={},
 started_unix_ns=time.time_ns(),system_python_modified=False,source_files_modified=False)
def save():
 p=OUT/'summary.tmp';p.write_text(json.dumps(record,sort_keys=True,indent=2)+'\n');p.replace(OUT/'summary.json')
def source_check():
 for row in manifest['files']:
  p=ROOT/row['path'];actual=identity(p)
  assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256'] and gitblob(p)==row['blob'],row['path']
 for name,row in source_pre['connector_lock_artifacts'].items():
  p=ROOT/name
  assert p.is_file() and not p.is_symlink() and p.stat().st_size==0 and sha(p)==row['sha256'],name
 raw=subprocess.check_output(['/usr/bin/git','-C',str(ROOT),'status','--porcelain=v1','-z','--untracked-files=all'])
 assert raw==(SOURCE_PRE/'git-status.stdout').read_bytes(),'Unexpected worktree status change'
def run(label,argv,timeout,env):
 so=OUT/(label+'.stdout');se=OUT/(label+'.stderr')
 row=dict(argv=list(map(str,argv)),cwd=str(ROOT),status='RUNNING',started_unix_ns=time.time_ns(),
  timeout_seconds=timeout)
 record['stages'][label]=row;save();print('START '+label,flush=True)
 try:
  with so.open('xb') as stdout,se.open('xb') as stderr:
   p=subprocess.run(row['argv'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,env=env,timeout=timeout)
  row.update(exit=p.returncode,status='PASS' if p.returncode==0 else 'FAIL')
 except subprocess.TimeoutExpired as e:row.update(exit=124,status='TIMEOUT',error=repr(e))
 finally:row.update(stdout=identity(so),stderr=identity(se),finished_unix_ns=time.time_ns());save()
 print('EXIT '+label+' '+str(row['exit']),flush=True)
 return row['exit']
try:
 save()
 assert sha(CONFIG)=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
 assert sha(BUNDLE/'report.json')=='a8f86040672e4457344f4200445cab963d8fc99854f5161a0ef9099338d073ae'
 assert sha(QUAL)=='715e4111e75c5a417db2e29776c3485a04d9c8bed43c13aac0814cd08feddceb'
 qual=json.loads(QUAL.read_bytes())
 assert qual['status']=='PASS' and qual['exit']==0 and qual['stderr']['bytes']==0
 assert qual['system_python_before']==qual['system_python_after']
 for key in ('git.stdout','git.stderr','tlscall-original-validation.json','kernel-tls-original-validation.json'):
  assert identity(qual[key]['path'])==qual[key],key
 assert '--dev' in qual['namespace_argv_prefix']
 config=json.loads(CONFIG.read_bytes());args=config['compiler_arguments']
 assert len(args)==30 and len(set(args[::2]))==15 and config['input_count']==15
 source_pre=json.loads((SOURCE_PRE/'report.json').read_bytes())
 assert source_pre['status']=='PASS_73_SOURCE_BYTES_SHA256_GIT_BLOB'
 manifest=json.loads((SOURCE_PRE/'source-manifest.json').read_bytes())
 assert gitblob(SOURCE_PRE/'source-manifest.json')=='37e396487686dc314c207a450f491f4d720d98bb'
 assert len(manifest['files'])==73;source_check()
 record.update(changed_source_manifest=identity(SOURCE_PRE/'source-manifest.json'),
  changed_source_count=73,source_preflight=identity(SOURCE_PRE/'report.json'),
  compiler_inputs=identity(CONFIG),compiler_arguments=args,python_restore=identity(BUNDLE/'report.json'),
  isolated_original_tls_validator_qualification=identity(QUAL),host_python_before=identity('/usr/bin/python3.12'))
 namespace=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev',
  '--bind',str(OUT),str(OUT),'--bind',str(TMP),str(TMP),
  '--ro-bind',str(BUNDLE/'root/usr/bin/python3.12'),'/usr/bin/python3.12',
  '--ro-bind',str(BUNDLE/'root/usr/lib/python3.12'),'/usr/lib/python3.12','--']
 env={k:v for k,v in os.environ.items() if k!='LD_LIBRARY_PATH'}
 env.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
  TMPDIR=str(TMP),TMP=str(TMP),TEMP=str(TMP),GITHUB_SHA=record['publication_commit'])
 record.update(namespace_argv_prefix=namespace,environment=dict(PATH=env['PATH'],LC_ALL='C',
  LD_LIBRARY_PATH='ABSENT',TMPDIR=str(TMP)),temporary_directory=str(TMP))
 freeze=OUT/'freeze-runtime-inputs.py'
 freeze.write_text("from pathlib import Path\nimport hashlib,json,sys\nROOT=Path("+repr(str(ROOT))+")\nOUT=Path("+repr(str(OUT))+")\nsys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]\nimport build_disk_init_runtime as runtime\nassert runtime.ROOT==ROOT\np=Path(sys.executable).resolve();b=p.read_bytes()\nassert len(b)==8025024 and hashlib.sha256(b).hexdigest()=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'\nrows={}\nfor p in runtime.source_paths():\n name=str(p.relative_to(ROOT));b=p.read_bytes();rows[name]={'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()};dst=OUT/'frozen-source'/name;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(b)\nassert len(rows)>555 and len(runtime.CALLS)==41 and len(set(runtime.CALLS.values()))==31\nfor n in ('tests/test_disk_init_tls_get_copyout.py','tests/fixtures/disk_init_tls_get_copyout_double.c','tests/test_disk_init_tls_get_runtime_binding.py'):assert n in rows\nfor n,r in rows.items():assert hashlib.sha256((ROOT/n).read_bytes()).hexdigest()==r['sha256']\n(OUT/'source-freeze.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\\n')\nprint(json.dumps({'status':'PASS','source_inputs':len(rows),'calls':41,'unique_targets':31,'python_sha256':hashlib.sha256(Path(sys.executable).resolve().read_bytes()).hexdigest()}))\n")
 record['source_freeze_driver']=identity(freeze);save()
 assert run('source-freeze-isolated',namespace+['/usr/bin/python3','-I','-S','-B',str(freeze)],900,env)==0
 source_rows=json.loads((OUT/'source-freeze.json').read_bytes())
 record.update(source_inputs=identity(OUT/'source-freeze.json'),source_input_count=len(source_rows),
  source_reread_before_build=True,status='BUILDING')
 source_check();save()
 assert run('ensure-runtime',namespace+['/usr/bin/python3','-I','-S','-B',
  str(ROOT/'tools/ensure_disk_init_runtime.py'),'--output',str(OUT/'runtime'),*args],16000,env)==0
 report_path=(OUT/'runtime/report.json').resolve()
 built=json.loads(report_path.read_bytes())
 assert built['status']=='BUILT' and built['runtime_qualified'] is False
 assert built['native_linked_object_count']==built['native']['linked_object_count']==104
 assert len(built['native_call_binding'])==41
 assert len({row['target_symbol'] for row in built['native_call_binding'].values()})==31
 assert built['source_inputs']==source_rows
 assert built['tools']['python']['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
 attempt=report_path.parent.parent
 for name in ('build','verify'):
  status=attempt/(name+'.status.json')
  assert json.loads(status.read_bytes())=={'exit_code':0}
  record.setdefault('native_builder_and_readback',{})[name]=dict(
   status=identity(status),command=identity(attempt/(name+'.command.json')),
   stdout=identity(attempt/(name+'.stdout')),stderr=identity(attempt/(name+'.stderr')))
 verify_command=json.loads((attempt/'verify.command.json').read_bytes())
 assert '--verify-only' in verify_command and verify_command[-1]==str(report_path)
 for name,row in source_rows.items():
  assert identity(ROOT/name)==row
  assert sha(OUT/'frozen-source'/name)==row['sha256']
 source_check()
 record.update(status='BUILT_AND_INDEPENDENTLY_VERIFIED',
  runtime_report=identity(report_path),image=identity(built['executable']['image']['path']),
  native_objects=104,native_calls=41,unique_native_targets=31,
  source_reread_unchanged=True,runtime_qualified=False,
  normal_full102_target_matrix_executed=False,host_python_after=identity('/usr/bin/python3.12'))
 assert record['host_python_after']==record['host_python_before']
except BaseException as error:
 record.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
 try:
  if 'manifest' in globals():source_check();record['declared_sources_unchanged_on_failure']=True
  record['host_python_on_failure']=identity('/usr/bin/python3.12')
 except BaseException as check_error:record['failure_check_error']=repr(check_error)
 raise
finally:
 record['finished_or_observed_unix_ns']=time.time_ns();save()
 print(json.dumps({k:record[k] for k in ('status','error','source_input_count','native_objects','native_calls','runtime_report') if k in record}),flush=True)
