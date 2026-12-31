#!/usr/bin/env python3
"""Freeze completed compiler and initial interpretation attempts without execution."""
from pathlib import Path
import hashlib,io,json,shutil,stat,subprocess,sys,tarfile
BASE=Path('/tmp/HeptaKernel-joint-admit-532aafcf-v1')
OUT=BASE/'source/validation/exec-joint-path-admit-v1-20261231/early-evidence'
STAGE=BASE/'early-evidence-inputs-v1'
RESTORER=BASE/'tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py'
OUT.mkdir(parents=True,exist_ok=False);STAGE.mkdir(exist_ok=False)
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def write(path,value):
 path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n');path.chmod(0o600)
modes=[]
def retain(source,name):
 metadata=source.lstat();assert stat.S_ISREG(metadata.st_mode)
 raw=source.read_bytes();target=STAGE/name;target.parent.mkdir(parents=True,exist_ok=True)
 target.write_bytes(raw);target.chmod(0o600);assert source.read_bytes()==raw==target.read_bytes()
 modes.append(dict(path=name,original_path=str(source),original_mode=stat.S_IMODE(metadata.st_mode),captured_mode=0o600,bytes=len(raw),sha256=sha(raw)))
def tree(directory,name):
 for p in sorted(directory.rglob('*')):
  if p.is_dir():assert not p.is_symlink();continue
  retain(p,(Path(name)/p.relative_to(directory)).as_posix())
for name in ('attempt-01-source','attempt-01-compile','attempt-01-smoke','attempt-02-smoke','process-smoke-v1','process-smoke-v2','history'):
 tree(BASE/name,name)
for name in ('generate_v1.py','compile_smoke_v1.py','run_source_suite_v1.py','run_source_suite_v2.py'):
 retain(BASE/name,name)
retain(Path(__file__),'packaging/pack_early_evidence.py')
retain(RESTORER,'tools/'+RESTORER.name)
assert sha(RESTORER.read_bytes())=='ffc367d75e216ee307088838dd4e5ac3d7aa726950f16c003d174a9aad8fb4d0'
compiler=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v1/restored-ai395-18/toolchains/profiles/user-views/compiler')
assert len(compiler.read_bytes())==885245 and sha(compiler.read_bytes())=='8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a'
retain(compiler,'selected-compiler/user-views/compiler')
compiled=json.loads((BASE/'attempt-01-compile/report.json').read_bytes())
assert compiled['status']=='COMPILED_IDENTICAL' and compiled['compiler_invocations']==2
source=(BASE/'attempt-01-compile/joint-path-admit.hepta').read_bytes()
obj=(BASE/'attempt-01-compile/joint-path-admit.o').read_bytes()
assert len(source)==69895 and sha(source)=='2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f'
assert len(obj)==55568 and sha(obj)=='a176a37b830c1d79092612d3c8b35aa1b4fc3616a101581ffea501e0cba4e3c0'
for index in range(2):
 stem=BASE/'attempt-01-compile'/f'joint-path-admit.compile-{index}'
 command=json.loads(stem.with_name(stem.name+'.command.json').read_bytes())
 assert command==compiled['runs'][index] and command['returncode']==0 and command['env']=={'PATH':''}
 assert command['timeout_seconds']==60
 for suffix,want in (('.stdin',source),('.stdout',obj),('.stderr',b'')):
  assert stem.with_name(stem.name+suffix).read_bytes()==want
failed=json.loads((BASE/'process-smoke-v1/command.json').read_bytes())
passed=json.loads((BASE/'process-smoke-v2/command.json').read_bytes())
assert failed['returncode']==1 and passed['returncode']==0
for label,row in (('process-smoke-v1',failed),('process-smoke-v2',passed)):
 for name,expected in row['streams'].items():
  raw=(BASE/label/name).read_bytes();assert len(raw)==expected['bytes'] and sha(raw)==expected['sha256']
assert b'unbounded source execution' in (BASE/'process-smoke-v1/stderr').read_bytes()
failure=json.loads((BASE/'attempt-01-smoke/complete-private-admission/trace.json').read_bytes())
success=json.loads((BASE/'attempt-02-smoke/complete-private-admission/trace.json').read_bytes())
assert failure['verification_error']=='unbounded source execution' and failure['instructions']==20000000
assert failure['status'] is None and failure['caller_return']==0
assert not (BASE/'attempt-01-smoke/summary.json').exists()
assert success['status']==0 and success['verification_error'] is None and success['instructions']==23969294
assert success['wrapper_instructions']==14
assert [(r['phase'],r['instructions']) for r in success['phase_instruction_ledger']]==[
 ('retained-caller',7691389),('complete-bound-gate',16277891)]
assert all(r['completed'] and r['instructions']<r['original_instruction_limit']==20000000 for r in success['phase_instruction_ledger'])
write_checks=[]
for directory,record in (('attempt-01-smoke',failure),('attempt-02-smoke',success)):
 case=BASE/directory/'complete-private-admission'
 stamps=set()
 for root in record['roots']:
  before=(case/(root['name']+'.before')).read_bytes();after=(case/(root['name']+'.after')).read_bytes()
  assert len(before)==len(after)==root['bytes']
  replay=bytearray(before);previous=0
  for at,count,payload,clock in root['ordered_writes']:
   raw=bytes.fromhex(payload);assert len(raw)==count and 0<=at<=len(before) and count<=len(before)-at
   assert clock>previous and clock not in stamps;previous=clock;stamps.add(clock)
   if root['name']=='raw':raise AssertionError('raw write')
   if root['name']=='context':assert 4096<=at and at+count<=8192
   replay[at:at+count]=raw
  assert replay==after
  if root['name']=='raw':assert before==after
  if directory=='attempt-02-smoke':assert root['remaining_loans']==0
  write_checks.append(dict(attempt=directory,root=root['name'],bytes=len(before),complete_ordered_write_replay=True))
summary=dict(schema='heptakernel.disk-init-exec-joint-path-admit-early-evidence.v1',
 status='COMPILER_AND_NEW_SCOPE_SMOKE_PASS_ORIGINAL_FAILURE_RETAINED',
 source_bytes=len(source),source_sha256=sha(source),object_bytes=len(obj),object_sha256=sha(obj),
 actual_compiler_invocations=2,actual_compiler_exits=[0,0],complete_compiler_stdin_stdout_stderr=True,
 original_shared_20000000_instruction_run='FAILED_LIMIT_RETAINED',
 new_composition_budget_scope_changed=True,
 original_interpreter_sha256='08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796',
 original_per_complete_entry_limit=20000000,new_wrapper_limit=4096,new_total_limit=60004096,
 smoke_instructions=23969294,smoke_wrapper_instructions=14,smoke_phase_ledger=success['phase_instruction_ledger'],
 smoke_cases=1,actual_smoke_abort_calls=0,
 smoke_scope='Positive admission only. Generic earlier smoke coverage flags do not establish abort-path coverage.',
 finite_full_suite='RUNNING_SEPARATELY_NOT_INCLUDED',root_write_readback=write_checks,
 native_subject_executions=0,guest_executions=0,physical_frame_accesses=0,hardware_publications=0,
 runtime_qualified=False,default_runtime_adopted=False)
write(STAGE/'completed-attempt-readback.json',summary)
write(STAGE/'file-mode-provenance.json',dict(scope='Separate immutable 0600 copies; originals untouched.',files=modes))
members=[]
for p in sorted(STAGE.rglob('*')):
 if not p.is_file():continue
 raw=p.read_bytes();assert stat.S_IMODE(p.stat().st_mode)==0o600
 members.append(dict(path=p.relative_to(STAGE).as_posix(),kind='file',bytes=len(raw),sha256=sha(raw),mode=0o600))
archive=OUT/'evidence.tar.xz'
with tarfile.open(archive,'w:xz',format=tarfile.GNU_FORMAT,preset=6) as handle:
 for row in members:
  raw=(STAGE/row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
  item=tarfile.TarInfo(row['path']);item.size=len(raw);item.mode=0o600;item.uid=item.gid=item.mtime=0
  handle.addfile(item,io.BytesIO(raw))
packed=archive.read_bytes()
manifest=dict(schema='heptakernel.disk-init-exec-frame-reserve-source-capsule.v1',
 archive=dict(path='evidence.tar.xz',bytes=len(packed),sha256=sha(packed)),
 member_count=len(members),uncompressed_file_bytes=sum(r['bytes'] for r in members),members=members,
 new_subject_executions=0,new_guest_executions=0)
write(OUT/'manifest.json',manifest);write(OUT/'summary.json',summary)
argv=[sys.executable,'-I','-S','-B',str(RESTORER),'--archive',str(archive),
      '--manifest',str(OUT/'manifest.json'),'--output',str(BASE/'early-evidence-restored-v1')]
write(OUT/'restore-command.json',dict(argv=argv,cwd=str(BASE),timeout_seconds=120))
try:r=subprocess.run(argv,cwd=BASE,capture_output=True,timeout=120)
except subprocess.TimeoutExpired as error:
 (OUT/'restore.stdout').write_bytes(error.stdout or b'');(OUT/'restore.stderr').write_bytes(error.stderr or b'');raise
(OUT/'restore.stdout').write_bytes(r.stdout);(OUT/'restore.stderr').write_bytes(r.stderr)
(OUT/'restore.exit').write_text(str(r.returncode)+'\n');assert r.returncode==0,(r.returncode,r.stderr)
shutil.copyfile(BASE/'early-evidence-restored-v1/restore-readback.json',OUT/'restore-readback.json')
restored=json.loads((OUT/'restore-readback.json').read_bytes())
assert restored['complete_member_readback'] and restored['member_count']==len(members)
(OUT/'README.md').write_text("""# Admission compiler and initial interpretation attempts

Two actual selected user-views compiler calls exited zero with identical complete 55568-byte objects. Both full stdin/stdout/stderr/argv/empty environment and the selected compiler bytes are retained as data; no object was executed.

The first composed source smoke hit the original shared 20,000,000-instruction interpreter limit. Its original test, all original roots/writes, incomplete-gate trace, process streams and exit 1 are preserved. This result remains a failure.

A second smoke passed under an explicitly different composition budget: the unchanged original interpreter retains its 20M limit inside each entire original entry, with a separate bounded wrapper. Actual counts were caller 7,691,389, full gate 16,277,891, and wrapper 14: total 23,969,294. It does not pass the old whole-chain 20M scope. The actual VM and roots remain continuous. This one-case smoke only covers successful admission, with zero actual abort calls; generic coverage flags in that original smoke summary do not establish abort-path coverage.

The finite full suite is running separately and is not included in this checkpoint. Actual kernel/guest/publication qualification remains false. The strict unchanged restorer validated every archived member's complete bytes and mode. All archive members are separate 0600 copies; original modes and paths are recorded.
""")
publication=[]
for p in sorted(OUT.iterdir()):
 if p.is_file():
  raw=p.read_bytes();publication.append(dict(path=p.relative_to(BASE/'source').as_posix(),bytes=len(raw),sha256=sha(raw),git_blob=blob(raw),mode='100644'))
write(BASE/'early-evidence-publication-index-v1.json',publication)
print(json.dumps(dict(status='PASS',archive=manifest['archive'],member_count=len(members),
 uncompressed_file_bytes=manifest['uncompressed_file_bytes'],complete_member_readback=True,publication=publication),sort_keys=True))
