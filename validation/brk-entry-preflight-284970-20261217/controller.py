import hashlib,json,os,shutil,subprocess,sys,time,traceback
from pathlib import Path,PurePosixPath
data=json.load(sys.stdin)
A=Path('/data/heptakernel-284970-build/brk-entry-preflight68')
D=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba')
BASE=D/'source';F=D/'evidence/source-freeze-before.json'
ROOT=A/'source'
def ident(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):
 with Path(path).open('x') as out:json.dump(value,out,indent=2,sort_keys=True);out.write('\n')
fid=ident(F)
assert fid['sha256']=='05b09d51290d92527055b5420eeff6b7cdf507bcdd81bdfa9dcc8b7bcb98edff'
frozen=json.loads(F.read_bytes())
assert frozen['source_commit']=='3d282b5fc6bad2127f00188ec6ce27c4be43793a'
assert len(frozen['all_files'])==3037 and not frozen['problems']
def verify_original():
 assert ident(F)==fid
 for name,row in frozen['all_files'].items():
  path=BASE/name;actual=ident(path)
  assert path.is_file() and not path.is_symlink()
  assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob_sha1')),name
  assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
 return 3037
assert verify_original()==3037
needed=sum(row['bytes'] for row in frozen['all_files'].values())
assert shutil.disk_usage(D).free>2*needed+1024**3
A.mkdir();ROOT.mkdir();(A/'tmp').mkdir()
save(A/'input-payload.json',data)
for name,row in frozen['all_files'].items():
 source=BASE/name;target=ROOT/name
 target.parent.mkdir(parents=True,exist_ok=True)
 with target.open('xb') as out:out.write(source.read_bytes())
 target.chmod(0o755 if row['mode']=='100755' else 0o644)
 assert all(ident(target)[key]==row[key] for key in ('bytes','sha256','git_blob_sha1'))
proposed={}
for row in data['sources']:
 name=row['path'];relative=PurePosixPath(name)
 assert relative.as_posix()==name and not relative.is_absolute() and '..' not in relative.parts
 raw=row['content'].encode();sha=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
 assert sha==row['sha'] and row['mode']=='100644'
 target=ROOT/name
 if target.exists():assert name=='Makefile'
 target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(0o644)
 proposed[name]=ident(target)
assert len(proposed)==14
(A/'original-guest.py').write_text(data['original_guest'])
assert ident(A/'original-guest.py')['git_blob_sha1']=='40685ffaf098b991e256b432c5ccdae3ace9ba92'
(A/'workload.py').write_text(data['workload'])
save(A/'proposed-source-identities.json',proposed)
prefix=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--bind',str(A),str(A),
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/bin/python3.12','/usr/bin/python3.12',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_LIBRARY_PATH','--unsetenv','LD_PRELOAD','--unsetenv','GITHUB_SHA',
 '--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin','--setenv','LC_ALL','C',
 '--setenv','PYTHONDONTWRITEBYTECODE','1','--setenv','TMPDIR',str(A/'tmp'),
 '--chdir',str(ROOT),'--','/usr/bin/python3.12','-I','-S','-B',str(A/'workload.py')]
summary=dict(schema='heptakernel.brk-entry-preflight-execution.v1',status='RUNNING',
 frozen_source_commit=frozen['source_commit'],component_source_checkpoint='23d7cc386a4e68c3764e057e0a5c3f048875eece',
 original_source_freeze=fid,source_kind='Git-API-bound-composite-source-preflight',
 proposed_sources=proposed,argv=prefix,native_builds=0,native_calls=0,guest_executions=0)
save(A/'command.json',summary);start=time.monotonic()
try:
 with (A/'workload.stdout').open('xb') as out,(A/'workload.stderr').open('xb') as err:
  result=subprocess.run(prefix,stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=False,timeout=240)
 summary['exit_code']=result.returncode
 summary['original_frozen_files_unchanged']=verify_original()
 assert {name:ident(ROOT/name) for name in proposed}==proposed
 assert result.returncode==0
 report=json.loads((A/'report.json').read_bytes())
 assert report['status']=='PASS' and report['native_executions']==report['guest_executions']==report['compiler_executions']==0
 summary.update(status='PASS',report=ident(A/'report.json'),proposed_sources_unchanged=True)
except BaseException as error:
 summary.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 summary.update(duration_seconds=time.monotonic()-start,stdout=ident(A/'workload.stdout'),stderr=ident(A/'workload.stderr'))
 save(A/'execution.json',summary)
 print(json.dumps({key:summary[key] for key in ('status','exit_code','error','duration_seconds','report','original_frozen_files_unchanged') if key in summary},sort_keys=True),flush=True)
sys.exit(0 if summary['status']=='PASS' else 1)
