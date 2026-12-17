from pathlib import Path
from collections import Counter
import ast,gc,hashlib,json,os,shlex,subprocess,sys,time,traceback
BASE=Path('/home/qian-qi/heptakernel-284970-build')
DATA=Path('/data/heptakernel-284970-build')
ROOT=BASE/'work99-get'
BUILD=DATA/'verify99-build01'
OUT=DATA/'verify99-original102-private-tmp'
TMP=Path('/data/hk284970-104-gates02')
PYBUNDLE=DATA/'python312-original-release-001'
OUT.mkdir(exist_ok=False);TMP.mkdir(mode=0o700,exist_ok=False)
(OUT/'driver.py').write_text(sys.orig_argv[-1])
GATE=OUT/'gate-campaign';GATE.mkdir()
record=dict(schema='heptakernel.exact99-original102-target-campaign.v1',status='WAITING_FOR_ACTUAL_FULL_BUILD',
 source_root=str(ROOT),publication_commit='1f670a4e0137d4efeb0214d6365d446c7a626f11',
 build_output=str(BUILD),native_build_repeated=False,static_relink_fixture_used=False,
 source_modified=False,system_python_modified=False,requested_target_count=102,
 full_linux_acceptance='HOLD',full_hia_rewrite_complete=False,commands={},
 started_unix_ns=time.time_ns(),dependency_wait_budget_seconds=18000,matrix_budget_seconds=28800)
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def identity(p):
 p=Path(p).resolve();return dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p))
def save():
 p=OUT/'summary.tmp';p.write_text(json.dumps(record,sort_keys=True,indent=2)+'\n');p.replace(OUT/'summary.json')
def source_check():
 for name,row in source_rows.items():assert identity(ROOT/name)==row,name
 for row in manifest['files']:
  path=ROOT/row['path'];raw=path.read_bytes()
  assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['blob']
 return True
def link(path,target):
 path=Path(path);target=Path(target).resolve();path.parent.mkdir(parents=True,exist_ok=True)
 if path.exists() or path.is_symlink():assert path.is_symlink() and path.resolve()==target,(str(path),str(target))
 else:path.symlink_to(target,target_is_directory=target.is_dir())
def run(label,argv,timeout=28800,env=None):
 so=GATE/(label+'.stdout');se=GATE/(label+'.stderr')
 row=dict(argv=list(map(str,argv)),cwd=str(ROOT),status='RUNNING',started_unix_ns=time.time_ns(),timeout_seconds=timeout)
 record['commands'][label]=row;save();print('START '+label,flush=True)
 try:
  with so.open('xb') as f,se.open('xb') as e:
   p=subprocess.run(row['argv'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=f,stderr=e,env=env,timeout=timeout)
  row.update(exit=p.returncode,status='PASS' if p.returncode==0 else 'FAIL')
 except subprocess.TimeoutExpired as e:row.update(exit=124,status='TIMEOUT',error=repr(e))
 finally:row.update(stdout=identity(so),stderr=identity(se),finished_unix_ns=time.time_ns());save()
 print('EXIT '+label+' '+str(row['exit']),flush=True);return row['exit']
def expanded(path):return Counter(line.strip() for line in Path(path).read_text().splitlines() if line.strip() and not line.startswith('make:'))
try:
 prior_wait=DATA/'verify99-original102/summary.json'
 previous=json.loads(prior_wait.read_bytes())
 assert previous['status']=='WAITING_FOR_ACTUAL_FULL_BUILD' and previous['commands']=={}
 record.update(prior_waiting_campaign=identity(prior_wait),prior_waiting_job='1a284b8687f-774e-27ba',
  prior_waiting_job_cancelled_and_confirmed=True,prior_waiting_exit_code=-15,
  original_target_executions_in_predecessor=0,namespace_correction='bind job-private TMP to /tmp',
  namespace_diagnosis=dict(path=str(DATA/'python018-make-isolation-diagnosis-01/report.json'),
   sha256='650b0b3a8fe00751f83f8159ae609b2f871f98a8d4c68ecc7525dd15f3fbc253'))
 assert sha(record['namespace_diagnosis']['path'])==record['namespace_diagnosis']['sha256']
 save();print('WAIT actual complete104 build and independent readback',flush=True)
 deadline=time.monotonic()+record['dependency_wait_budget_seconds']
 while True:
  if (BUILD/'summary.json').is_file():
   full=json.loads((BUILD/'summary.json').read_bytes())
   if full['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED':break
   if full['status']=='FAIL':
    record.update(status='BLOCKED_BY_ACTUAL_FULL_BUILD_FAILURE',full_build_summary=identity(BUILD/'summary.json'))
    save();raise RuntimeError('Actual full104 build failed; no runtime targets started')
  assert time.monotonic()<deadline,'Full104 dependency wait deadline exceeded'
  time.sleep(15)
 assert full['source_reread_unchanged'] is True and (full['native_objects'],full['native_calls'],full['unique_native_targets'])==(104,41,31)
 assert full['publication_commit']==record['publication_commit']
 RUNTIME=Path(full['runtime_report']['path']);assert identity(RUNTIME)==full['runtime_report']
 assert identity(full['image']['path'])==full['image']
 assert identity(full['source_inputs']['path'])==full['source_inputs']
 assert identity(full['changed_source_manifest']['path'])==full['changed_source_manifest']
 source_rows=json.loads(Path(full['source_inputs']['path']).read_bytes())
 manifest=json.loads(Path(full['changed_source_manifest']['path']).read_bytes())
 assert len(manifest['files'])==73;source_check()
 built=json.loads(RUNTIME.read_bytes())
 assert built['status']=='BUILT' and built['native_linked_object_count']==104
 assert built['source_inputs']==source_rows and len(built['native_call_binding'])==41
 provider_report=built['native']['usercopy_providers_report']['path']
 record.update(status='PREFLIGHT',actual_completed_build_summary=identity(BUILD/'summary.json'),
  runtime_report=identity(RUNTIME),runtime_image=full['image'],source_inputs=source_rows,
  source_input_count=len(source_rows),source_verified_before=True,
  compiler_inputs=full['compiler_inputs'],compiler_arguments=full['compiler_arguments'],
  native_object_count=104,native_calls=41,source_manifest=full['changed_source_manifest'])
 del built;gc.collect()
 assert identity(full['compiler_inputs']['path'])==full['compiler_inputs']
 config=json.loads(Path(full['compiler_inputs']['path']).read_bytes());compiler_args=config['compiler_arguments']
 assert compiler_args==full['compiler_arguments'] and len(compiler_args)==30 and config['input_count']==15
 cli=dict(zip(compiler_args[::2],compiler_args[1::2]));assert len(cli)==15
 assert not (ROOT/'build').exists() and not (ROOT/'build').is_symlink(),'Existing build alias requires reconciliation'
 storage=OUT/'target-artifacts';storage.mkdir()
 link(ROOT/'build',storage);link(storage/'disk-init-runtime',BUILD/'runtime')
 linux=BASE/'verify94/linux-owned-cloexec-reference'
 assert json.loads((linux/'report.json').read_bytes())['status']=='PASS'
 link(storage/'linux-owned-cloexec-reference',linux)
 link(storage/'pinned-linux-shmem-cloexec',BASE/'verify94/pinned-linux-shmem-cloexec')
 record['retained_linux_cloexec_reference']=dict(report=identity(linux/'report.json'),new_reference_boots=0,
  qualification='Original consumer validators retained; unrelated new GET oracle is not inferred')
 workflow=ROOT/'.github/workflows/native-ext2-vfs-syscall.yml'
 assert sha(workflow)=='7737c00d5e1f058bf3750b0f90d13d5a8b1ee62b6c64922aa3848a3a04142a1e'
 wf=workflow.read_text();lines=wf.splitlines();candidates=[]
 for i,line in enumerate(lines):
  if not line.strip().startswith('make test-'):continue
  pieces=[];j=i
  while True:
   value=lines[j].strip();more=value.endswith('\\');pieces.append(value[:-1] if more else value)
   if not more:break
   j+=1
  words=shlex.split(' '.join(pieces));targets=[x for x in words[1:] if '=' not in x]
  if len(targets)==102:candidates.append((words,targets))
 assert len(candidates)==1
 original,targets=candidates[0];assert len(targets)==len(set(targets))==102
 assignments=dict(x.split('=',1) for x in original[1:] if '=' in x)
 variables={'HEPTA_COMPILER':'--core-compiler','HEPTA_KERNEL_COMPILER_DIR':'--kernel-compiler-dir',
  'HEPTA_LINK_VIEWS_COMPILER_DIR':'--views-compiler-dir','HEPTA_LINK_SUBVIEWS_COMPILER_DIR':'--subviews-compiler-dir',
  'HEPTA_LINK_DISJOINT_COMPILER_DIR':'--disjoint-compiler-dir','HEPTA_SYSCALL_CAPTURE_COMPILER_DIR':'--capture-compiler-dir',
  'HEPTA_USER_FRAME_COMPILER_DIR':'--user-frame-compiler-dir','HEPTA_IRQ_USER_COMPILER_DIR':'--irq-compiler-dir',
  'HEPTA_VM_VIEWS_COMPILER_DIR':'--vm-views-compiler-dir','HEPTA_USER_VIEWS_COMPILER_DIR':'--user-views-compiler-dir',
  'HEPTA_ANONCALL_COMPILER_DIR':'--anoncall-compiler-dir','HEPTA_BOOTCALL_COMPILER_DIR':'--bootcall-compiler-dir',
  'HEPTA_TLS_SNAPSHOT_COMPILER':'--tls-snapshot-compiler','HEPTA_KERNEL_TLS_COMPILER_REPORT':'--kernel-tls-compiler-report',
  'HEPTA_TLSCALL_COMPILER_DIR':'--tlscall-compiler-dir'}
 assert set(variables.values())==set(cli)
 original_assignments=assignments.copy()
 for name,flag in variables.items():
  lexical=ROOT/assignments[name];actual=Path(cli[flag])
  if name=='HEPTA_COMPILER':link(lexical.parent,actual.parent)
  elif name=='HEPTA_KERNEL_TLS_COMPILER_REPORT':link(lexical.parent.parent,actual.parent.parent)
  else:link(lexical,actual)
  assignments[name]=str(actual)
 tls_root=(ROOT/original_assignments['HEPTA_TLS_SNAPSHOT_COMPILER']).parent
 link(tls_root/'report.json',BASE/'tls98-qualified-binutils244/report.json')
 assignments.update(PYTHON='/usr/bin/python3',QEMU=str(BASE/'qemu/runtime/run-qemu'),
  QEMU_BINARY=str(BASE/'qemu/runtime/usr/bin/qemu-system-x86_64'))
 assert sha(assignments['QEMU_BINARY'])=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
 priority=['test-disk-init-tls-get-runtime','test-disk-init-tls-get-binding',
  'test-disk-init-syscall-exit-stack','test-native-disk-init-tls-get-copyout',
  'test-disk-init-tls-set-runtime','test-disk-init-tls-frame-binding']
 assert set(priority)<=set(targets)
 schedule=priority+[t for t in targets if t not in priority]
 assert Counter(schedule)==Counter(targets)
 namespace=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev',
  '--bind',str(OUT),str(OUT),'--bind',str(TMP),str(TMP),'--bind',str(TMP),'/tmp',
  '--ro-bind',str(PYBUNDLE/'root/usr/bin/python3.12'),'/usr/bin/python3.12',
  '--ro-bind',str(PYBUNDLE/'root/usr/lib/python3.12'),'/usr/lib/python3.12','--']
 environment={k:v for k,v in os.environ.items() if k!='LD_LIBRARY_PATH'}
 environment.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
  TMPDIR=str(TMP),TMP=str(TMP),TEMP=str(TMP),GITHUB_SHA=record['publication_commit'])
 shell=BASE/'exact94-gate-shell.py'
 assert sha(shell)=='1341944f6dc76a7a3b0d2dea24a55cd7af2d47669fea186322cbf86933214d22'
 logroot=GATE/'targets';logroot.mkdir()
 overlay=GATE/'logging-only.mk'
 overlay.write_text('SHELL := '+str(shell)+'\nexport HEPTA_GATE_LOG_ROOT := '+str(logroot)+'\n'+
  '\n'.join(t+': export HEPTA_GATE_TARGET := '+t for t in targets)+'\n')
 common=['/usr/bin/make','--no-print-directory','--keep-going','--output-sync=target','-j2',
  '-f',str(ROOT/'Makefile'),'-o','disk-init-runtime',*(k+'='+v for k,v in assignments.items())]
 logged=common+['-f',str(overlay)]
 record.update(requested_targets=targets,scheduled_targets=schedule,priority_targets=priority,
  make_workers=2,one_make_invocation=True,artificial_priority_dependencies=False,
  no_duplicate_requested_targets=True,workflow=identity(workflow),shell_logger=identity(shell),
  logging_makefile=identity(overlay),temporary_directory=str(TMP),
  namespace_argv_prefix=namespace,completed_runtime_prerequisite_reused=True,
  host_python_before=identity('/usr/bin/python3.12'))
 save()
 assert run('original102-dryrun',namespace+[common[0],'-n',*common[1:],*targets],180,environment)==0
 assert run('prioritized102-dryrun',namespace+[logged[0],'-n',*logged[1:],*schedule],180,environment)==0
 before=expanded(GATE/'original102-dryrun.stdout');after=expanded(GATE/'prioritized102-dryrun.stdout')
 assert before==after,{'missing':dict(before-after),'added':dict(after-before)}
 record.update(original_expanded_recipe_counter_preserved=True,expanded_recipe_lines=sum(before.values()),status='RUNNING_MATRIX')
 save()
 rc=run('original102-target-matrix',namespace+logged+schedule,28800,
  {**environment,'HEPTA_GATE_LOG_ENABLE':'1'})
 outcomes={}
 for target in targets:
  commands=[json.loads(p.read_bytes()) for p in sorted((logroot/target).glob('command-*.json'))]
  state='NOT_EXECUTED' if not commands else 'UNKNOWN_INCOMPLETE' if any(c.get('exit') is None for c in commands) else 'PASS' if all(c['exit']==0 for c in commands) else 'FAIL'
  outcomes[target]=dict(status=state,commands=commands)
 record.update(target_results=outcomes,passed_targets=sum(x['status']=='PASS' for x in outcomes.values()),
  failed_targets=[t for t,x in outcomes.items() if x['status']=='FAIL'],
  not_completed_targets=[t for t,x in outcomes.items() if x['status'] not in ('PASS','FAIL')],matrix_exit=rc)
 source_check();assert identity(RUNTIME)==record['runtime_report']
 assert identity(record['runtime_image']['path'])==record['runtime_image']
 record['source_verified_after']=True;save()
 if rc==0 and record['passed_targets']==102:
  assert run('original-pio-providers',namespace+['/usr/bin/python3','-B',
   str(ROOT/'tests/test_disk_init_pio_providers.py'),'--provider-report',provider_report,
   '--output',str(ROOT/'build/disk-init-pio-providers-host')],7200,environment)==0
  section=wf[wf.index('      - name: Record the exact coordinated runtime receipt'):]
  marker="          python3 -I -S -B - <<'PYCODE'\n";start=section.index(marker)+len(marker);end=section.index('\n          PYCODE',start)
  receipt='\n'.join(line[10:] if line.startswith('          ') else line for line in section[start:end].splitlines())+'\n'
  p=GATE/'original-workflow-receipt.py';p.write_text(receipt)
  tree=ast.parse(receipt);assertions=sum(isinstance(n,ast.Assert) for n in ast.walk(tree))
  assert assertions==1432,assertions
  record.update(original_receipt_assertions=assertions,original_receipt_script=identity(p));save()
  erc=run('original-workflow-receipt',namespace+['/usr/bin/python3','-I','-S','-B',str(p)],1800,environment)
  record['status']='PASS' if erc==0 else 'TARGETS_PASS_ORIGINAL_RECEIPT_FAIL'
 else:record.update(status='FAIL',original_receipt_status='NOT_EXECUTED_ORIGINAL_TARGET_DEPENDENCY_FAILED')
 record['host_python_after']=identity('/usr/bin/python3.12')
 assert record['host_python_after']==record['host_python_before']
 source_check();assert identity(RUNTIME)==record['runtime_report'];save()
 print(json.dumps({k:record[k] for k in ('status','passed_targets','failed_targets','not_completed_targets')},sort_keys=True),flush=True)
except BaseException as error:
 if record['status']!='BLOCKED_BY_ACTUAL_FULL_BUILD_FAILURE':record['status']='FAIL'
 record.update(error=repr(error),traceback=traceback.format_exc())
 try:
  if 'source_rows' in globals():source_check();record['source_verified_on_failure']=True
  record['host_python_on_failure']=identity('/usr/bin/python3.12')
 except BaseException as e:record['failure_check_error']=repr(e)
 save();raise
