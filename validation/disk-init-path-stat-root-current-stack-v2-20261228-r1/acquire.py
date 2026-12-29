#!/usr/bin/env python3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
from threading import Lock
import hashlib,json,os,subprocess,sys,time
TASK=Path("/home/qq/heptakernel-b6dee9659703");ROOT=TASK/'repo'
OUT=TASK/'path-stat-root-current103-stack-v2-r1'
RUN=TASK/'path-stat-root-current103-r1'
OUT.mkdir(exist_ok=False);(OUT/'logs').mkdir()
lock=Lock()
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):
 p=Path(path);q=p.with_name(p.name+'.new');q.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n');q.replace(p)
r=dict(schema='heptakernel.current103-stack-v2-acquisition.v1',status='RUNNING',output=str(OUT),
 driver=identity(__file__),python=identity(sys.executable),make=identity('/usr/bin/make'),
 image_report=identity(RUN/'image/link-report.json'),transport_report=identity(RUN/'transport/report.json'),
 previous_failures={kind:dict(wrapper=identity(TASK/f'path-stat-root-current103-{kind}-r1/report.json'),
 child=identity(TASK/f'path-stat-root-current103-{kind}-r1/controls/report.json')) for kind in ('syscall','fault')},
 stages=[],hia_compiler_invocations=0,native_owner_calls=0,guest_executions=0,
 altered_image_executions=0,runtime_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')
def save():write(OUT/'report.json',r)
def stage(name,args):
 row=dict(name=name,argv=list(map(str,args)),status='RUNNING',started_unix=time.time())
 with lock:r['stages'].append(row);save();print('START',name,flush=True)
 try:
  with (OUT/'logs'/(name+'.stdout')).open('wb') as a,(OUT/'logs'/(name+'.stderr')).open('wb') as b:
   process=subprocess.run(row['argv'],cwd=ROOT,env=os.environ.copy(),stdout=a,stderr=b,timeout=3600)
  row.update(exit_code=process.returncode,status='PASS' if process.returncode==0 else 'FAIL')
  if process.returncode:raise RuntimeError(name+' exited '+str(process.returncode))
 except BaseException as error:
  row.update(status='FAIL',error=repr(error));raise
 finally:
  row['finished_unix']=time.time()
  for stream in ('stdout','stderr'):row[stream]=identity(OUT/'logs'/(name+'.'+stream))
  with lock:save();print(row['status'],name,flush=True)
mk=['/usr/bin/make','-f','tools/disk_init_path_stat_root_current_stack_controls_v2.mk',
    'PYTHON='+str(Path(sys.executable).resolve())]
def cohort(kind):
 stage(kind+'-public-build',mk+['test-disk-init-path-stat-root-current-stack-controls-v2',
  'PATH_STAT_ROOT_STACK_V2_PROFILE='+kind,
  'PATH_STAT_ROOT_CURRENT_IMAGE_REPORT='+str(RUN/'image/link-report.json'),
  'PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT='+str(RUN/'transport/report.json'),
  'PATH_STAT_ROOT_STACK_V2_OUTPUT='+str(OUT/kind)])
 stage(kind+'-public-replay',mk+['verify-disk-init-path-stat-root-current-stack-controls-v2',
  'PATH_STAT_ROOT_STACK_V2_SAVED_REPORT='+str(OUT/kind/'report.json')])
 return identity(OUT/kind/'report.json')
try:
 stage('derive',[sys.executable,'-I','-S','-B',ROOT/'tools/author_disk_init_path_stat_root_current_stack_controls_v2.py','--write'])
 stage('public-source',mk+['test-disk-init-path-stat-root-current-stack-controls-v2-source'])
 results={};errors=[]
 with ThreadPoolExecutor(max_workers=2) as pool:
  futures={pool.submit(cohort,kind):kind for kind in ('syscall','fault')}
  for future in as_completed(futures):
   kind=futures[future]
   try:results[kind]=future.result()
   except BaseException as error:errors.append(dict(profile=kind,error=repr(error)))
 if errors:raise RuntimeError(json.dumps(errors,sort_keys=True))
 for field,path in (('image_report',RUN/'image/link-report.json'),('transport_report',RUN/'transport/report.json')):
  if identity(path)!=r[field]:raise RuntimeError('Frozen input changed: '+field)
 r.update(status='PASS',cohort_reports=results,all_inputs_reread=True)
except BaseException as error:
 r.update(status='FAIL',error=repr(error));raise
finally:save()
