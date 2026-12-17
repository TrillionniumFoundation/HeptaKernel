import ast,hashlib,json,runpy,subprocess,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/fionbio-reference-canonical28')
NEW=D/'source'
RUNTIME=Path('/data/heptakernel-284970-build/native106-94056ce96251/source')
REFERENCE=Path('/data/heptakernel-284970-build/fionbio-linux-reference-02')
OUT=D/'output';OUT.mkdir()
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):
 Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
published=json.loads((D/'sources.json').read_bytes())
for row in published:
 path=NEW/row['path'];raw=path.read_bytes()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
 if path.suffix=='.py':compile(ast.parse(raw,filename=str(path)),str(path),'exec')
sys.path[:0]=[str(NEW/'tests'),str(RUNTIME/'tools'),str(RUNTIME/'tests')]
import test_disk_init_fionbio_runtime as runner
history=runner.history
assert history.source_roots()==dict(runtime=RUNTIME,additional_tests=NEW)
paths=history.source_paths()
before={str(path):identity(path) for path in paths}
baseline_report=REFERENCE/'output/component-report.json'
baseline_driver=REFERENCE/'driver.py'
assert hashlib.sha1(b'blob '+str(baseline_driver.stat().st_size).encode()+b'\0'+baseline_driver.read_bytes()).hexdigest()=='ec54c9795ed702d090533f6e2ef3c5cbe1a68901'
original=json.loads(baseline_report.read_bytes())
assert original['status']=='PASS'
baseline_files={str(path):identity(path) for path in (baseline_report,baseline_driver,REFERENCE/'launch-config.json')}
worker=r'''import hashlib,json,runpy,sys
from pathlib import Path
driver=Path(sys.argv[1])
ns=runpy.run_path(str(driver),run_name='retained_reference_replay')
selected,checked,tools,cross=ns['load_helpers']()
report=json.loads((driver.parent/'output/component-report.json').read_bytes())
verified=ns['verify_component'](report,selected)
assert verified==report['complete_saved_readback']
print(json.dumps(verified,sort_keys=True))
'''
report=dict(schema='heptakernel.fionbio-canonical-reference-replay.v1',status='FAIL',
 runtime_source_commit='94056ce962519c1dafe978e1f77e684b0e3e4241',
 additional_tests_commit='608e9907b60a1a3ace67497fdc57d371e1b4a883',
 source_inputs=before,original_reference_inputs=baseline_files,results=[],
 new_linux_executions=0,new_heptakernel_guest_executions=0,new_native_hia_executions=0,
 runtime_qualified=False,full_linux_acceptance='HOLD',
 fixture_scope='reference-only VFS input dictionary, no ext2 image or guest execution')
def checkpoint():write(OUT/'report.json',report)
checkpoint()
try:
 recorded_python=original['selected_reference_reverification']['argv'][0]
 assert recorded_python=='/usr/bin/python3'
 assert identity(Path(recorded_python).resolve())==original['selected_reference_reverification']['python']
 argv=[recorded_python,'-I','-S','-B','-c',worker,str(baseline_driver)]
 started=time.monotonic_ns()
 p=subprocess.run(argv,capture_output=True,timeout=150,check=False)
 (OUT/'original-verifier.stdout').write_bytes(p.stdout)
 (OUT/'original-verifier.stderr').write_bytes(p.stderr)
 report['original_verifier']=dict(argv=argv,returncode=p.returncode,
  started_monotonic_ns=started,finished_monotonic_ns=time.monotonic_ns(),
  stdout=identity(OUT/'original-verifier.stdout'),stderr=identity(OUT/'original-verifier.stderr'))
 checkpoint()
 assert p.returncode==0 and not p.stderr,(p.returncode,p.stdout,p.stderr)
 report['original_reference_saved_readback']=json.loads(p.stdout)
 assert report['original_reference_saved_readback']['status']=='VERIFIED'
 for item in original['results']:
  variant=item['variant'];current=OUT/variant;current.mkdir()
  source=REFERENCE/'output'/variant
  program_path=source/'program/program.json';host_path=source/'host/report.json'
  assert identity(program_path)==item['program']
  assert identity(host_path)==item['host_report']
  program=json.loads(program_path.read_bytes());linux=json.loads(host_path.read_bytes())
  assert program['variant']==variant and program['plan']==history.plan(variant)
  fixture=dict(program=program,files={
   '/vfs/alpha.bin':dict(payload_path=str(source/'inputs/alpha.bin')),
   '/vfs/beta.bin':dict(payload_path=str(source/'inputs/beta.bin'))})
  for name,observed in zip(('alpha','beta'),linux['files'],strict=True):
   assert observed['name']==name
   assert (source/'inputs'/(name+'.bin')).read_bytes()==Path(observed['initial']['path']).read_bytes()
  binding=runner.verify_program_plan(program,linux)
  witnesses=history.semantic_witnesses(program,linux)
  assert witnesses==item['semantic_witnesses']
  state=history.canonical_after_exit(fixture,linux)
  assert len(state)==9024
  state_path=current/'canonical-after-exit.bin';state_path.write_bytes(state)
  pages=history.expected_user_pages(program,linux)
  saved={}
  for name,value in pages.items():
   if isinstance(value,(bytes,bytearray)):
    path=current/(name+'.bin');path.write_bytes(value)
    assert path.read_bytes()==value;saved[name]=identity(path)
  again=history.canonical_after_exit(fixture,linux)
  assert again==state_path.read_bytes()
  inputs={str(path):identity(path) for path in [program_path,host_path,
   source/'inputs/alpha.bin',source/'inputs/beta.bin',
   Path(program['path']),Path(program['linked']['path']),Path(program['syscall_plan']['path']),
   Path(linux['observation']['path']),Path(linux['inputs']['path']),Path(linux['plan']['path']),
   Path(linux['code_page']['path'])]}
  report['results'].append(dict(status='PASS',variant=variant,inputs=inputs,
   authored_plan_binding=binding,semantic_witnesses=witnesses,
   canonical_state=identity(state_path),expected_user_pages=saved,
   exact_canonical_state_bytes=9024,complete_linux_final_files_compared=2,
   old_vfs_model_executed=True,ioctl_input_page_never_written=True,
   expected_pages_replayed_from_actual_linux_records=True))
  checkpoint()
  print(json.dumps(dict(event='CANONICAL_PASS',variant=variant,calls=len(program['plan']),
   canonical_state_bytes=len(state),fionbio_calls=witnesses['ioctl_calls']),sort_keys=True),flush=True)
 assert [x['variant'] for x in report['results']]==list(history.VARIANTS)
 for path,item in before.items():assert identity(path)==item
 for path,item in baseline_files.items():assert identity(path)==item
 for result in report['results']:
  for path,item in result['inputs'].items():assert identity(path)==item
 report.update(status='PASS',source_inputs_unchanged=True,original_reference_inputs_unchanged=True,
  actual_canonical_model_histories=4,total_canonical_state_bytes=4*9024,
  original_reference_host_histories=4,original_reference_pinned_linux_boots=8)
 checkpoint()
 print(json.dumps({k:v for k,v in report.items() if k not in
  ('source_inputs','original_reference_inputs','results','original_verifier')},sort_keys=True),flush=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
 checkpoint();traceback.print_exc();raise
