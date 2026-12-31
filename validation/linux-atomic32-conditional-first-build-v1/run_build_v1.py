#!/usr/bin/env python3
"""Record one two-compile conditional build and assertion refusals; no native calls."""
from __future__ import annotations
import ast,hashlib,json,os,signal,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Conditional build recording requires assertions')
sys.dont_write_bytecode=True
BASE=Path('/tmp/heptakernel-a10c-linux-atomic32-conditional-build-v1')
ROOT=BASE/'source'
BUILDER=ROOT/'tools/build_linux_atomic32_conditional_v1.py'
SOURCE=ROOT/'src/linux_atomic32_conditional_v1.hepta'
PROVIDER=Path('/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/provider')
QUALIFICATION=Path('/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/source')
OUT=BASE/'operation'
BUILD=BASE/'build-r1'
BUILDER_SHA='eabd7c61038452a092220d868b4a0486aad92c24896c48fb41e6930f47802c6a'
SOURCE_SHA='28205f14415e71bae81994286df3eb08a9b1282ee25b86dc936c29795a62041a'
def identity(p):
 p=Path(p).resolve(strict=True);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def read(p):return json.loads(Path(p).read_text())
def save(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def main():
 assert Path(sys.executable).resolve()==Path('/usr/bin/python3').resolve()
 assert not OUT.exists() and not BUILD.exists()
 assert identity(BUILDER)['sha256']==BUILDER_SHA
 assert identity(SOURCE)['bytes']==4812 and identity(SOURCE)['sha256']==SOURCE_SHA
 ast.parse(BUILDER.read_bytes())
 OUT.mkdir()
 report=dict(schema='heptakernel.linux-atomic32-conditional-first-build-operation.v1',
     status='FAIL',commands=[],hia_compiler_invocations=0,hia_compiler_invocations_known=True,
     c_compiler_invocations=0,native_subject_calls=0,native_reference_calls=0,guest_executions=0,
     compiler_rebootstrap_invocations=0,original_provider_qualification_reexecuted=False,
     optimization_rejections=0,python=identity(sys.executable),python_version=sys.version)
 frozen=[identity(p) for p in (SOURCE,BUILDER,__file__)]
 report['inputs']=frozen
 def snapshot():save(OUT/'report.json',report)
 def observe_build_count():
  p=BUILD/'report.json'
  if p.exists():
   current=read(p);count=current['hia_compiler_invocations']
   assert type(count) is int and count>=0
   report['hia_compiler_invocations']=count
   report['hia_compiler_invocations_known']=True
   report['observed_build_report']=identity(p)
 def run(label,argv,building=False):
  row=dict(label=label,argv=list(map(str,argv)),started=False,exit_code=None,
      timeout_seconds=300,timed_out=False,start_new_session=True)
  report['commands'].append(row);snapshot()
  process=None;started=time.monotonic_ns()
  try:
   process=subprocess.Popen(row['argv'],cwd=ROOT,stdin=subprocess.DEVNULL,
       stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
   row['started']=True
   if building:
    report['hia_compiler_invocations']=None
    report['hia_compiler_invocations_known']=False
   snapshot()
   try:stdout,stderr=process.communicate(timeout=300)
   except subprocess.TimeoutExpired:
    row['timed_out']=True;os.killpg(process.pid,signal.SIGKILL);stdout,stderr=process.communicate()
   row['exit_code']=process.returncode
   for name,raw in [('stdout',stdout),('stderr',stderr)]:
    p=OUT/(label+'.'+name);p.write_bytes(raw);row[name]=identity(p)
  finally:
   if process is not None:
    if process.poll() is None:
     os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
    row['outer_command_terminated']=process.returncode is not None
   if building:observe_build_count()
   row['duration_monotonic_ns']=time.monotonic_ns()-started;snapshot()
  assert not row['timed_out'] and row['outer_command_terminated'],row
  return row
 snapshot()
 try:
  for flag in ('-O','-OO'):
   forbidden=BASE/('forbidden-'+flag[1:])
   command=run('guard-'+flag[1:],[sys.executable,'-I','-S','-B',flag,BUILDER,
       '--compiler-dir',BASE/'absent-provider','--qualification-root',BASE/'absent-source','--output',forbidden])
   assert command['exit_code']==1 and not forbidden.exists()
   assert Path(command['stdout']['path']).read_bytes()==b''
   assert Path(command['stderr']['path']).read_bytes()==b'Atomic32 conditional qualification requires assertions\n'
   report['optimization_rejections']+=1;snapshot()
  command=run('build',[sys.executable,'-I','-S','-B',BUILDER,
      '--compiler-dir',PROVIDER,'--qualification-root',QUALIFICATION,
      '--source',SOURCE,'--output',BUILD],building=True)
  original=read(BUILD/'report.json')
  assert command['exit_code']==0 and original['status']=='PASS'
  assert original['schema']=='heptakernel.linux-atomic32-conditional-build.v1'
  assert original['source']==identity(SOURCE)
  assert original['hia_compiler_invocations']==2
  assert original['native_subject_calls']==original['guest_executions']==0
  assert original['public_exports']==['f'+str(i) for i in range(6)]
  assert original['locked_cmpxchg_sites']==original['cas_return_normalization_sites']==8
  assert original['locked_cmpxchg_operand_bits']==32
  assert original['retained_provider_admission_equal'] is True
  assert original['compiler_admission']==original['compiler_qualification']
  assert original['compiler_admission']['status']=='PASS'
  assert original['compiler_admission']['profile']=='hepta.hia.program.kcas32.v1'
  assert [r['label'] for r in original['commands']]==['compile-0','compile-1','undefined','object-disassembly','link','library-exports','library-text']
  for row in original['commands']:
   assert row['started'] is True and row['exit_code']==0 and row['timed_out'] is False
   for name in ('stdout','stderr'):
    assert identity(row[name]['path'])==row[name]
  for row in original['commands'][:2]:
   assert row['environment']=={'PATH':''}
   assert row['stdout']['sha256']==original['object']['sha256']
  for name in ('object','library','library_text'):
   assert identity(original[name]['path'])==original[name]
  report['build_report']=identity(BUILD/'report.json')
  report['object']=original['object']
  report['library']=original['library']
  report['library_text']=original['library_text']
  report['retained_provider_admission_equal']=True
  report['provider_files']=len(original['provider_file_inventory'])
  report['provider_directories']=len(original['provider_directory_inventory'])
  report['locked_cmpxchg_sites']=8
  report['cas_return_normalization_sites']=8
  report['locked_cmpxchg_operand_bits']=32
  report['public_exports']=original['public_exports']
  report['status']='PASS'
 except BaseException as error:
  report.update(error=repr(error),traceback=traceback.format_exc())
 finally:
  try:
   for row in frozen:assert identity(row['path'])==row
   report['input_readback_completed']=True
  except BaseException as error:
   report['status']='FAIL';report['input_readback_completed']=False;report['custody_error']=repr(error)
  snapshot()
 print(json.dumps({key:report[key] for key in ('status','hia_compiler_invocations',
     'hia_compiler_invocations_known','c_compiler_invocations','native_subject_calls',
     'native_reference_calls','guest_executions','optimization_rejections')},sort_keys=True))
 return 0 if report['status']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
