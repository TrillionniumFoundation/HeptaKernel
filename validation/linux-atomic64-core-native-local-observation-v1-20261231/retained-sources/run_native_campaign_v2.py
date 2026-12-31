#!/usr/bin/env python3
"""One reviewed atomic64 campaign; preserve every command, stream and actual outcome."""
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import time

ROOT=Path('/tmp/heptakernel-a10c-linux-atomic64-core-local-v1')
SOURCE=ROOT/'source'
OUTPUT=ROOT/'native-campaign-r2'
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C'}
PINS={
 'tests/test_linux_atomic64_core_v1.py':'d7177e241736823160ba585a268eaa1ea41ee795b65375eceabe5aad9cf18ffe',
 'tests/linux_atomic64_core_native_transport_v1.c':'68d12b341c9719455ace25a84065b183557a8853ece740058086776de2fdc2e1',
 'src/linux_atomic64_core_v1.hepta':'b0d728425c01242dc3af302d23c0a41849524a6de08693c71a54dad413b475cf',
 'compatibility/linux-atomic64-core-v1-abi.json':'4a96f9e2f673d2c90957cf0aab9f07c0aa4c55e03500f962b166aef0709424f3',
}
def identity(path):
 p=Path(path).resolve(strict=True);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):
 Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def usage():
 u=resource.getrusage(resource.RUSAGE_CHILDREN)
 return {name:getattr(u,name) for name in ('ru_utime','ru_stime','ru_maxrss','ru_minflt','ru_majflt',
   'ru_inblock','ru_oublock','ru_nvcsw','ru_nivcsw')}
def main():
 for name,pin in PINS.items():
  if identity(SOURCE/name)['sha256']!=pin:raise RuntimeError('Reviewed input changed: '+name)
 filesystem=os.statvfs(ROOT)
 if filesystem.f_flag & os.ST_NOEXEC:raise RuntimeError('Execution filesystem is noexec; no alternate execution attempted')
 OUTPUT.mkdir(exist_ok=False)
 report=dict(schema='heptakernel.linux-atomic64-core-native-campaign.v1',status='RUNNING',
  commands=[],guards=[],outcomes=[],hia_compiler_invocations=0,guest_executions=0,new_downloads=0,
  reference_c_compiler_invocations=0,reference_c_compiler_count_known=True,
  native_subject_calls=0,native_reference_calls=0,native_call_count_known=True,
  inputs={name:identity(SOURCE/name) for name in PINS},
  environment=dict(machine=platform.machine(),python=sys.version,python_executable=identity(sys.executable),
   make=identity('/usr/bin/make'),cpu_count=os.cpu_count(),affinity=sorted(os.sched_getaffinity(0)),
   execution_filesystem_noexec=False,available_bytes=filesystem.f_bavail*filesystem.f_frsize,
   limits={str(k):list(resource.getrlimit(k)) for k in
           (resource.RLIMIT_AS,resource.RLIMIT_CORE,resource.RLIMIT_CPU,resource.RLIMIT_STACK)}),
  resource_note='RUSAGE_CHILDREN before/after are actual cumulative counters; maxrss is cumulative high-water, not a per-command subtraction.')
 report['prior_failed_campaign']=identity(ROOT/'native-campaign-r1/operation-report.json')
 report['prior_failed_correct_attempt']=identity(ROOT/'native-correct-r1/report.json')
 report_path=OUTPUT/'operation-report.json';save(report_path,report)
 def run(label,argv,timeout=60,native=False):
  row=dict(label=label,argv=list(map(str,argv)),cwd=str(SOURCE),environment=ENV,started=False,
   exit_code=None,timed_out=False,timeout_seconds=timeout,stdout_captured=False,stderr_captured=False,
   child_rusage_before=usage())
  report['commands'].append(row);save(report_path,report)
  start=time.monotonic_ns();process=None
  try:
   process=subprocess.Popen(row['argv'],cwd=SOURCE,env=ENV,stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
   row['started']=True
   if native:
    report['native_call_count_known']=False;report['reference_c_compiler_count_known']=False
   save(report_path,report)
   try:stdout,stderr=process.communicate(timeout=timeout)
   except subprocess.TimeoutExpired:
    row['timed_out']=True;os.killpg(process.pid,signal.SIGKILL);stdout,stderr=process.communicate()
   row['exit_code']=process.returncode
   for channel,raw in [('stdout',stdout),('stderr',stderr)]:
    path=OUTPUT/(label+'.'+channel)
    with path.open('xb') as stream:stream.write(raw)
    row[channel]=identity(path);row[channel+'_captured']=True
   return row,stdout,stderr
  except OSError as error:
   row['launch_error']=repr(error);raise
  finally:
   row['duration_monotonic_ns']=time.monotonic_ns()-start
   if process is not None:
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
   row['child_rusage_after']=usage();save(report_path,report)
 try:
  for name,relative,message in [
   ('author','tools/author_linux_atomic64_core_v1.py','Linux atomic64 core author requires assertions'),
   ('builder','tools/build_linux_atomic64_core_v1.py','Atomic64 core qualification requires assertions'),
   ('native','tests/test_linux_atomic64_core_v1.py','Atomic64 core native checks require assertions')]:
   if name!='native':continue
   for optimization in ('-O','-OO'):
    output=ROOT/('guard-'+name+'-'+optimization[1:]+'-must-not-exist')
    if output.exists():raise RuntimeError('Guard output is not fresh')
    # Nonexistent execution inputs keep this negative check data-only even
    # if an entry guard regresses; the exact rejection text is still required.
    extra=['--check'] if name=='author' else \
     ['--compiler-dir',str(ROOT/'nonexistent-compiler'), '--output',str(output)] if name=='builder' else \
     ['--build-report',str(ROOT/'build-correct/report.json'),
      '--library',str(ROOT/'nonexistent-library.so'),'--output',str(output)]
    row,stdout,stderr=run('guard-'+name+'-'+optimization[1:],
      ['/usr/bin/python3','-I','-S','-B',optimization,SOURCE/relative,*extra])
    if row['timed_out'] or row['exit_code']!=1 or stdout or stderr!=(message+'\n').encode() or output.exists():
     raise RuntimeError('Optimization entry guard did not reject before output: '+name+optimization)
    report['guards'].append(dict(component=name,optimization=optimization,status='REJECTED_PASS',
     rejected_before_output=True,hia_compiler_invocations=0,native_subject_calls=0,guest_executions=0))
    save(report_path,report)
  for name,export in [('correct',None),('control-fetch-add-returns-new','f12'),
                      ('control-try-cmpxchg-drops-expected','f15')]:
   build=ROOT/('build-'+name);native=ROOT/('native-'+name+'-r2')
   argv=['/usr/bin/make','--no-builtin-rules','-f','tools/linux_atomic64_core_v1.mk',
    'native-linux-atomic64-core-v1','HIA_ATOMIC64_CORE_PYTHON=/usr/bin/python3',
    'HIA_ATOMIC64_CORE_BUILD_REPORT='+str(build/'report.json'),
    'HIA_ATOMIC64_CORE_LIBRARY='+str(build/'linux-atomic64-core.so'),
    'HIA_ATOMIC64_CORE_NATIVE_OUTPUT='+str(native)]
   row,stdout,stderr=run(name,argv,timeout=420,native=True)
   actual=json.loads((native/'report.json').read_bytes());execution=actual.get('execution',{})
   readback=json.loads((native/'readback.json').read_bytes()) if (native/'readback.json').exists() else {}
   report['outcomes'].append(dict(variant=name,report=identity(native/'report.json'),
    status=actual['status'],native_subject_calls=actual['native_subject_calls'],
    native_reference_calls=actual['native_reference_calls'],
    native_call_count_known=actual['native_call_count_known'],
    behavioral_mismatch=actual.get('behavioral_mismatch'),
    first_failure=execution.get('first_failure'),readback=readback))
   report['reference_c_compiler_invocations']+=actual['reference_c_compiler_invocations']
   report['reference_c_compiler_count_known']=True
   report['native_subject_calls']+=actual['native_subject_calls']
   report['native_reference_calls']+=actual['native_reference_calls']
   report['native_call_count_known']=all(r['native_call_count_known'] for r in report['outcomes'])
   save(report_path,report)
   if row['timed_out'] or row['exit_code']!=(0 if export is None else 2):
    raise RuntimeError('Unexpected terminal Make result: '+name)
   if actual['hia_compiler_invocations'] or actual['guest_executions']:
    raise RuntimeError('Native target exceeded its scope')
   if actual['reference_c_compiler_invocations']!=1 or not actual['final_custody_readback_completed']:
    raise RuntimeError('C build or final custody did not complete')
   if not actual['native_call_count_known'] or actual['native_subject_calls']<=0:
    raise RuntimeError('No known actual subject returns')
   if readback.get('status')!='PASS':raise RuntimeError('Independent return-record readback failed')
   if export is None:
    if actual['status']!='PASS' or execution['status']!='PASS':raise RuntimeError('Correct candidate failed')
   elif actual['status']!='FAIL' or execution['status']!='FAIL' or \
        actual.get('behavioral_mismatch') is not True or execution.get('first_failure',{}).get('export')!=export:
    raise RuntimeError('Incorrect candidate was not rejected by its behavior: '+name)
   print(json.dumps(dict(variant=name,status=actual['status'],
    hia_returns=actual['native_subject_calls'],c_returns=actual['native_reference_calls'])),flush=True)
  for name,pin in PINS.items():
   if identity(SOURCE/name)['sha256']!=pin:raise RuntimeError('Reviewed input changed: '+name)
  report['status']='PASS'
 except BaseException as error:
  report['status']='FAIL';report['error']=repr(error);raise
 finally:save(report_path,report)
 print(json.dumps({k:report[k] for k in ('status','reference_c_compiler_invocations',
  'native_subject_calls','native_reference_calls','native_call_count_known',
  'hia_compiler_invocations','guest_executions')},sort_keys=True),flush=True)
if __name__=='__main__':main()
