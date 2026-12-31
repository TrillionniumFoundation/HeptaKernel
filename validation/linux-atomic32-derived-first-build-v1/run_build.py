from pathlib import Path
import hashlib,json,os,signal,subprocess,sys,time,traceback
base=Path('/tmp/heptakernel-a10c-atomic32-derived-build-r1')
source=base/'source'
builder=source/'tools/build_linux_atomic32_derived_v1.py'
hia=source/'src/linux_atomic32_derived_v1.hepta'
provider=Path('/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/provider')
qualification=Path('/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/source')
record=base/'process'
record.mkdir(mode=0o700,exist_ok=False)
def ident(path):
 b=path.read_bytes()
 return dict(path=str(path),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
frozen=[ident(builder),ident(hia)]
assert frozen[0]['git_blob_sha1']=='79628eb1952fb4f04bdd37bae8b50e2276663493'
assert frozen[1]['git_blob_sha1']=='5628cc8de56091fe0b61c2796bb2aa0e024fa4e7'
report=dict(schema='heptakernel.atomic32-derived-first-build-execution.v1',status='FAIL',commands=[],source_inputs=frozen,hia_compiler_invocations=0,hia_compiler_count_known=True,new_provider_qualification_invocations=0,native_subject_calls=0,c_reference_compilations=0,guest_executions=0)
def save():
 (record/'execution.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
def run(label,flags,out,expected):
 argv=['/usr/bin/python3','-I','-S','-B']+flags+[str(builder),'--compiler-dir',str(provider),'--qualification-root',str(qualification),'--source',str(hia),'--output',str(out)]
 row=dict(label=label,argv=argv,cwd=str(source),started=False,launch_attempted=False,exit_code=None,timed_out=False,environment={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
 report['commands'].append(row)
 if label=='build':
  report.update(hia_compiler_invocations=None,hia_compiler_count_known=False)
 save()
 process=None
 began=time.monotonic_ns()
 try:
  row['launch_attempted']=True
  save()
  process=subprocess.Popen(argv,cwd=source,env=row['environment'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
  row['started']=True;row['pid']=process.pid;save()
  try:
   stdout,stderr=process.communicate(timeout=300)
  except subprocess.TimeoutExpired:
   row['timed_out']=True
   os.killpg(process.pid,signal.SIGKILL)
   stdout,stderr=process.communicate(timeout=10)
  row['exit_code']=process.returncode
  for name,raw in [('stdout',stdout),('stderr',stderr)]:
   path=record/(label+'.'+name)
   path.write_bytes(raw)
   row[name]=ident(path)
  if label=='build' and (out/'report.json').is_file():
   doc=json.loads((out/'report.json').read_bytes())
   report['inner_report']=ident(out/'report.json')
   report['partial_hia_compiler_invocations']=doc.get('hia_compiler_invocations')
   lines=stdout.splitlines()
   keys=('status','hia_compiler_invocations','native_subject_calls','guest_executions')
   if not row['timed_out'] and lines and json.loads(lines[-1])=={key:doc[key] for key in keys} and all(not cmd['started'] or type(cmd['exit_code']) is int for cmd in doc['commands']):
    report.update(hia_compiler_invocations=doc['hia_compiler_invocations'],hia_compiler_count_known=True)
  save()
  assert not row['timed_out'] and row['exit_code']==expected
  if flags:
   assert not out.exists() and stdout==b'' and stderr==b'Atomic32 derived qualification requires assertions\n'
  else:
   assert doc['status']=='PASS' and report['hia_compiler_count_known'] and report['hia_compiler_invocations']==2
   assert doc['locked_cmpxchg_sites']==6 and doc['locked_cmpxchg_operand_bits']==32 and doc['cas_return_normalization_sites']==6
   assert doc['public_exports']==['f'+str(i) for i in range(6)]
   assert doc['native_subject_calls']==doc['guest_executions']==0
 except BaseException as error:
  row['error']=repr(error)
  raise
 finally:
  if process is not None and process.poll() is None:
   os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
  row['elapsed_monotonic_ns']=time.monotonic_ns()-began
  save()
try:
 run('guard-O',['-O'],base/'guard-output-O',1)
 run('guard-OO',['-OO'],base/'guard-output-OO',1)
 run('build',[],base/'build',0)
 assert [ident(Path(row['path'])) for row in frozen]==frozen
 report.update(status='PASS',optimization_guards=2,source_inputs_unchanged=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc())
finally:
 save()
print(json.dumps({key:report[key] for key in ('status','hia_compiler_invocations','hia_compiler_count_known','native_subject_calls','guest_executions')},sort_keys=True))
sys.exit(0 if report['status']=='PASS' else 1)
