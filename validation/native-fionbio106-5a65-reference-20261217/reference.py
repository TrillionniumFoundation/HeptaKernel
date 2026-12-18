import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-5a65bec5e394');ROOT=D/'source';EV=D/'evidence/reference01';BUILD=ROOT/'build'
EV.mkdir();sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_linux_shmem_reference as reference
COMMIT='5a65bec5e3940a3b60f0f99fc36cae65c8146cb2'
CACHE=Path('/home/qian-qi/heptakernel-284970-build/verify94/pinned-linux-shmem-cloexec')
QEMU=Path('/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu')
BINARY=QEMU.parent/'usr/bin/qemu-system-x86_64'
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def write(path,value):
 with Path(path).open('x') as h:json.dump(value,h,indent=2,sort_keys=True);h.write('\n')
freeze=json.loads((D/'evidence/source-freeze-before.json').read_bytes())
def sources():
 for name,row in freeze['all_files'].items():
  observed=identity(ROOT/name);assert observed['sha256']==row['sha256'] and observed['git_blob_sha1']==row['git_blob_sha1']
 return len(freeze['all_files'])
assert freeze['source_commit']==COMMIT and os.environ['GITHUB_SHA']==COMMIT and sources()==3031
assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
assert identity(BINARY)['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
record=dict(schema='heptakernel.native106-fixed-linux-reference-execution.v1',status='FAIL',source_commit=COMMIT,source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,source_freeze=identity(D/'evidence/source-freeze-before.json'),new_linux_kernel_builds=0,native_hia_compilations=0,native_hia_calls=0,heptakernel_guest_executions=0,full_linux_acceptance='HOLD',runtime_qualified=False,commands=[],reports={})
start=time.time()
try:
 original_validation=reference.validate_reference(CACHE)
 assert original_validation['retained_build_artifacts_reread']==15 and original_validation['kernel_release']=='7.3.4'
 names=(*reference.RETAINED_ARTIFACTS,'reference-build-report.json')
 old={name:identity(CACHE/name) for name in names}
 record['original_kernel_cache_validation']=original_validation
 record['original_kernel_cache_files']=old
 lock=json.loads(reference.LOCK.read_bytes());copies=[]
 for label in ('nonblock-pinned-linux','pinned-linux-shmem-cloexec'):
  target=BUILD/label;target.mkdir()
  for name in names:
   source=CACHE/name;destination=target/name;destination.parent.mkdir(parents=True,exist_ok=True)
   raw=source.read_bytes();assert identity(source)==old[name]
   with destination.open('xb') as h:h.write(raw)
   destination.chmod(source.stat().st_mode&0o777)
   assert destination.read_bytes()==raw
  before=reference.validate_reference(target);assert before==original_validation
  consumer=[]
  if label=='nonblock-pinned-linux':
   for name,new,key in (('arch/x86/boot/bzImage','bzImage','bzImage_sha256'),('.config','config','configuration_sha256')):
    data=(target/name).read_bytes();assert hashlib.sha256(data).hexdigest()==lock[key]==before[key]
    with (target/new).open('xb') as h:h.write(data)
    assert (target/new).read_bytes()==data
    consumer.append(dict(source=identity(target/name),consumer=identity(target/new)))
  assert reference.validate_reference(target)==before
  layout=dict(schema='heptakernel.nonblock-reference-layout.v1',status='COPIED_AND_REVERIFIED',original_reference=before,
   copied_from=old,byte_identical_consumer_paths=consumer,original_artifacts_modified=False,new_kernel_builds=0,guest_executions=0,runtime_qualified=False,
   preparation_method='Copy the same 15 retained artifact bytes and original build receipt, validate with unchanged released validator; no archive extraction claimed')
  write(target/'consumer-layout.json',layout);copies.append(identity(target/'consumer-layout.json'))
 record['consumer_layouts']=copies
 for label,script,kernel,output in (
  ('nonblock604','linux_ofd_nonblock_reference.py','nonblock-pinned-linux','linux-ofd-nonblock-reference105'),
  ('cloexec','linux_owned_cloexec_reference.py','pinned-linux-shmem-cloexec','linux-owned-cloexec-reference')):
  argv=[sys.executable,'-B',str(ROOT/'tests'/script),'--repository',str(ROOT),'--kernel-build',str(BUILD/kernel),'--qemu',str(QEMU),'--qemu-binary',str(BINARY),'--output',str(BUILD/output)]
  print(json.dumps(dict(phase=label,argv=argv),sort_keys=True),flush=True)
  begin=time.time()
  with (EV/(label+'.stdout')).open('xb') as out,(EV/(label+'.stderr')).open('xb') as err:
   process=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=420,check=False)
  command=dict(argv=argv,exit_code=process.returncode,duration_seconds=time.time()-begin,stdout=identity(EV/(label+'.stdout')),stderr=identity(EV/(label+'.stderr')))
  record['commands'].append(command);write(EV/(label+'.status.json'),command)
  assert process.returncode==0,label
  path=BUILD/output/'report.json';report=json.loads(path.read_bytes())
  assert report['status']=='PASS' and report['runtime_qualified'] is False and report['heptakernel_guest_executions']==0
  assert report['pinned_linux_boots']==2
  assert report['complete_saved_observation_readback']
  if label=='nonblock604':assert report['cases']==604 and report['host_tested_syscalls']==1208 and report['pinned_tested_syscalls']==2416
  record['reports'][label]=dict(identity=identity(path),summary={k:report[k] for k in ('status','cases','host_tested_syscalls','pinned_linux_boots','pinned_tested_syscalls','complete_saved_observation_readback') if k in report})
  print(json.dumps(dict(phase=label,status='PASS',report=record['reports'][label]),sort_keys=True),flush=True)
 assert {name:identity(CACHE/name) for name in names}==old
 assert reference.validate_reference(CACHE)==original_validation
 record['source_inputs_unchanged']=sources()==3031
 record['status']='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS'
except BaseException as error:
 record['error']=repr(error);record['traceback']=traceback.format_exc();traceback.print_exc()
finally:
 record['duration_seconds']=time.time()-start
 write(EV/'summary.json',record)
 print(json.dumps(dict(status=record['status'],summary=identity(EV/'summary.json'),duration_seconds=record['duration_seconds']),sort_keys=True),flush=True)
sys.exit(0 if record['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS' else 1)
