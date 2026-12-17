#!/usr/bin/env python3
"""One bounded original SMT evaluation; every output is retained and read as data."""
from pathlib import Path
import hashlib,json,os,platform,resource,signal,subprocess,sys,time,traceback
ROOT=Path('/workspace/scratch/8180d1087e74/solver-local-work')
REPO=ROOT.parent/'scalar-local-work/repo'
CONFIG={
 'sqrt':('validation/linux-int-sqrt-source-8180/smt/counterexamples.smt2','4de56cf2834882fa1c662506e954512d7c57e63d',37,5),
 'gcd':('validation/linux-gcd-source-8180/gcd-local-obligations.smt2','ad37a440c8d1a8d4040c66a547dbe96657b8df3f',14,5),
 'pow':('validation/linux-int-pow-source-8180/smt/counterexamples.smt2','33bf7a7ac0e5d3038f0e8681dd6b0a585df6f9f0',10,5),
 'swab':('inputs/swab.smt2','d21a37902f8a39354c6d6210ace805392d57b1d1',7,4)}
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
 with (target/name).open('xb') as f:f.write(raw)
 assert (target/name).read_bytes()==raw
 return ident(raw)
def record(name,value):return save(name,json.dumps(value,sort_keys=True,indent=2).encode()+b'\n')
raw=source.read_bytes();reader_raw=reader.read_bytes()
assert ident(raw)['git_blob']==sha and ident(reader_raw)['git_blob']==reader_sha
save('original.smt2',raw);save('original-reader.py',reader_raw)
driver=ROOT/'capi_eval_once.py';driver_raw=driver.read_bytes()
save('engine-observer.py',driver_raw);save('parent-observer.py',Path(__file__).read_bytes())
python=Path(sys.executable).resolve()
argv=[str(python),'-I','-S','-B',str(driver),str(target/'original.smt2'),str(target/'engine-metadata.json')]
environment={'PATH':'','LC_ALL':'C','LANG':'C','TZ':'UTC'}
start={'schema':'heptakernel.local-z3-c-api-invocation.v1','module':module,'argv':argv,'cwd':str(ROOT),
 'environment':environment,'python':ident(python.read_bytes()),'python_version':sys.version,
 'platform':platform.platform(),'driver':ident(driver_raw),'original_source':ident(raw),
 'original_reader':ident(reader_raw),'timeout_seconds':600,'address_space_bytes':2147483648,
 'per_file_bytes':67108864,'expected_unsat':positive,'expected_sat_controls':negative,
 'CLI_executable_used':False,'official_GitHub_CI_result':None,'retry':False}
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
 for p in sorted(target.iterdir()):
  if p.is_file():outputs[p.name]={**ident(p.read_bytes()),'mode':p.stat().st_mode&0o777}
 result={**start,'status':'LOCAL_Z3_C_API_ORIGINAL_SMT_PASS' if problem is None else 'LOCAL_Z3_C_API_ORIGINAL_SMT_NOT_PASSED',
  'process_starts':1 if process is not None else 0,'exit_code':process.returncode if process is not None else None,
  'timed_out':timed_out,'problem':problem,'elapsed_seconds':time.monotonic()-began,
  'all_existing_outputs':outputs,'all_original_inputs_and_partial_outputs_preserved':True,'numeric_results':numeric}
 rid=record('result.json',result)
 print(json.dumps({'module':module,'status':result['status'],'exit_code':result['exit_code'],'timed_out':timed_out,
  'problem':problem,'result':rid,'elapsed_seconds':result['elapsed_seconds'],'numeric_results':numeric},sort_keys=True))
sys.exit(0 if problem is None else 1)
