#!/usr/bin/env python3
"""One bounded GCD evaluation, retaining the exact stream and per-pop observations."""
from pathlib import Path
import hashlib,json,os,platform,resource,signal,subprocess,sys,time,traceback
ROOT=Path('/workspace/scratch/8180d1087e74/gcd-smt-recovery-work')
REPO=ROOT.parent/'scalar-local-work/repo'
CONFIG={
 'gcd':('validation/linux-gcd-source-8180/gcd-local-obligations.smt2','ad37a440c8d1a8d4040c66a547dbe96657b8df3f',14,5)}
DRIVER_ID={"bytes":6617,"sha256":"91cd04d64234e7118834da182ba310577b60401cf4bc2c8d2e55d736317339f9","git_blob":"75e44f4704043ffc92c10245667b10622772191d"}
SEGMENTATION_ID={"bytes":8730,"sha256":"258a90dde445c0f8480d6e1e36b92d562ca72bd052293f91dca262083e3fbdb7","git_blob":"372ca919d40fb6f1508a03eeb33e95a57f30d83f"}
ORIGINAL_FAILED_RESULT={"bytes":3828,"sha256":"d6e2256349b6f9b85e38d563b15c7ffb0c86018411389df0de929d612da5eb2b","git_blob":"748c6c46bc7f4738944592c78abedcfc1323fd46"}
os.umask(0o077)
assert len(sys.argv)==2 and sys.argv[1] in CONFIG
module=sys.argv[1];name,sha,positive,negative=CONFIG[module]
source=(ROOT if module=='swab' else REPO)/name
reader=ROOT/'inputs/swab-reader.py' if module=='swab' else REPO/'tools/check_linux_scalar_math_numeric_results.py.in'
reader_sha='3604a71651a033e84ba9baec51d3145520c01193' if module=='swab' else '195d693bdcf40e0d258edfec6e0dff46c5c6c759'
target=ROOT/module;assert not target.exists();target.mkdir(mode=0o700)
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def save(name,raw):
 with (target/name).open('xb') as f:
  f.write(raw);f.flush();os.fsync(f.fileno())
 assert (target/name).read_bytes()==raw
 return ident(raw)
def record(name,value):return save(name,json.dumps(value,sort_keys=True,indent=2).encode()+b'\n')
raw=source.read_bytes();reader_raw=reader.read_bytes()
assert ident(raw)['git_blob']==sha and ident(reader_raw)['git_blob']==reader_sha
save('original.smt2',raw);save('original-reader.py',reader_raw)
driver=ROOT/'capi_eval_pop_segments.py';driver_raw=driver.read_bytes()
assert ident(driver_raw)==DRIVER_ID
plan_path=ROOT/'segmentation.json';plan_raw=plan_path.read_bytes()
assert ident(plan_raw)==SEGMENTATION_ID
save('engine-observer.py',driver_raw);save('parent-observer.py',Path(__file__).read_bytes())
save('segmentation.json',plan_raw)
python=Path(sys.executable).resolve()
argv=[str(python),'-I','-S','-B',str(driver),str(target/'original.smt2'),str(target/'engine-metadata.json')]
environment={'PATH':'','LC_ALL':'C','LANG':'C','TZ':'UTC'}
start={'schema':'heptakernel.gcd-original-smt-pop-segment-invocation.v1','module':module,'argv':argv,'cwd':str(ROOT),
 'environment':environment,'python':ident(python.read_bytes()),'python_version':sys.version,
 'platform':platform.platform(),'driver':ident(driver_raw),'original_source':ident(raw),
 'original_reader':ident(reader_raw),'timeout_seconds':600,'address_space_bytes':2147483648,
 'per_file_bytes':67108864,'expected_unsat':positive,'expected_sat_controls':negative,
 'CLI_executable_used':False,'official_GitHub_CI_result':None,'automatic_retry':False,
 'original_failed_result':ORIGINAL_FAILED_RESULT,'original_failure_preserved':True,
 'segmentation':ident(plan_raw),'planned_fresh_contexts':1,'planned_queries':19,
 'planned_SMT_evaluation_calls':20,'source_rewritten':False}
record('start.json',start)
def limits():
 resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
 resource.setrlimit(resource.RLIMIT_CPU,(601,601))
 resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
began=time.monotonic();process=None;problem=None;timed_out=False;numeric=None
try:
 with (target/'stdout').open('xb') as out,(target/'stderr').open('xb') as err:
  process=subprocess.Popen(argv,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
   close_fds=True,start_new_session=True,preexec_fn=limits)
  try:process.wait(timeout=600)
  except subprocess.TimeoutExpired:
   timed_out=True;os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
 assert process.returncode==0 and not timed_out
 stdout=(target/'stdout').read_bytes();stderr=(target/'stderr').read_bytes()
 engine=json.loads((target/'engine-metadata.json').read_bytes())
 plan=json.loads(plan_raw)
 assert engine['schema']=='heptakernel.gcd-original-smt-pop-segment-c-api-engine.v1'
 assert engine['fresh_contexts']==1 and engine['completed_SMT_evaluation_calls']==20
 assert engine['planned_queries']==engine['completed_queries']==19
 assert engine['source_passed_byte_for_byte_across_all_calls'] is True
 assert engine['source_exit_call_completed'] is True and engine['source_rewritten'] is False
 assert engine['original_source']==engine['source_after']==ident(raw)
 assert engine['library_before']==engine['library_after']
 assert engine['segmentation']==engine['segmentation_after']==ident(plan_raw)
 assert engine['returned_output']==ident(stdout)
 assert engine['API_error_code']==0 and engine['API_error_callback_codes']==[]
 original_parts=[];returned_parts=[]
 assert len(engine['completed_segments'])==len(plan['parts'])==20
 for part,item in zip(plan['parts'],engine['completed_segments']):
  index=part['index']
  original=(target/'segments'/('%02d.smt2'%index)).read_bytes()
  returned=(target/'segments'/('%02d.stdout'%index)).read_bytes()
  receipt=json.loads((target/'segments'/('%02d.json'%index)).read_bytes())
  assert ident(original)=={k:part[k] for k in ('bytes','sha256','git_blob')}
  assert item==receipt and item['index']==index and item['query_ordinal']==part['query_ordinal']
  assert item['input']==ident(original) and item['returned_output']==ident(returned)
  assert item['API_error_code']==0 and item['API_error_callback_codes']==[]
  original_parts.append(original);returned_parts.append(returned)
 assert b''.join(original_parts)==raw and b''.join(returned_parts)==stdout
 assert plan_path.read_bytes()==plan_raw
 namespace={'__name__':'frozen_saved_smt_response_reader'}
 exec(compile(reader_raw,str(reader),'exec'),namespace)
 numeric=namespace['verify_smt_stdout'](stdout,stderr,module)
 record('numeric-results.json',numeric)
 assert source.read_bytes()==raw and reader.read_bytes()==reader_raw and driver.read_bytes()==driver_raw
 assert ident(python.read_bytes())==start['python']
except BaseException as exc:problem={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
finally:
 if process is not None:
  try:os.killpg(process.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  process.wait(timeout=10)
 outputs={}
 for p in sorted(target.rglob('*')):
  assert not p.is_symlink()
  if p.is_dir():continue
  assert p.is_file()
  outputs[str(p.relative_to(target))]={**ident(p.read_bytes()),'mode':p.stat().st_mode&0o777}
 result={**start,'status':'LOCAL_Z3_C_API_ORIGINAL_GCD_SEGMENTED_SMT_PASS' if problem is None else 'LOCAL_Z3_C_API_ORIGINAL_GCD_SEGMENTED_SMT_NOT_PASSED',
  'process_starts':1 if process is not None else 0,'exit_code':process.returncode if process is not None else None,
  'timed_out':timed_out,'problem':problem,'elapsed_seconds':time.monotonic()-began,
  'all_existing_outputs':outputs,'all_original_inputs_and_partial_outputs_preserved':True,'numeric_results':numeric}
 rid=record('result.json',result)
 print(json.dumps({'module':module,'status':result['status'],'exit_code':result['exit_code'],'timed_out':timed_out,
  'problem':problem,'result':rid,'elapsed_seconds':result['elapsed_seconds'],'numeric_results':numeric},sort_keys=True))
sys.exit(0 if problem is None else 1)
