import hashlib,json,tarfile,time
from pathlib import Path
ROOT=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba');EV=ROOT/'evidence';BUILD=ROOT/'matrix-build'
D=Path('/data/heptakernel-284970-build/native106-reference-preservation57')
assert not D.exists();D.mkdir(mode=0o700)
def identity(path):
 p=Path(path);raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
summary=json.loads((EV/'reference01/summary.json').read_bytes())
assert summary['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS' and summary['source_commit']=='3d282b5fc6bad2127f00188ec6ce27c4be43793a'
assert summary['source_inputs_unchanged'] and all(x['exit_code']==0 for x in summary['commands'])
files={}
def add(path,name):
 p=Path(path);assert p.is_file() and not p.is_symlink() and p.stat().st_nlink==1,str(p)
 assert name not in files;files[name]=identity(p)
for name in ('linux-ofd-nonblock-reference105','linux-owned-cloexec-reference'):
 root=BUILD/name
 for p in sorted(root.rglob('*')):
  assert not p.is_symlink(),str(p)
  if p.is_file():add(p,'matrix-build/'+name+'/'+str(p.relative_to(root)))
for p in sorted((EV/'reference01').rglob('*')):
 assert not p.is_symlink()
 if p.is_file():add(p,'evidence/reference01/'+str(p.relative_to(EV/'reference01')))
for name in ('source-freeze-before.json','namespace-layout.json','candidate-git-source-manifest.json','stage-init-report.json','freeze.stdout','freeze.stderr','freeze.status.json','linux-reference.py','linux-reference-request.json','linux-reference.stdout','linux-reference.stderr','linux-reference.status.json'):
 add(EV/name,'evidence/'+name)
for name in ('freeze-source.py','source-freezer-command.json','pipeline-parameters.json',
 'fresh-build-pipeline-summary.json','stage-files-report.json','original-copy-inputs.json'):
 add(EV/name,'evidence/'+name)
for name in ('closure-difference.json','reverify-frozen-source.command.json',
 'reverify-frozen-source.stdout','reverify-frozen-source.stderr','reverify-frozen-source.status.json'):
 add(EV/'recovered-freeze-build56'/name,'evidence/recovered-freeze-build56/'+name)
for name in ('nonblock-pinned-linux','pinned-linux-shmem-cloexec'):
 add(BUILD/name/'consumer-layout.json','matrix-build/'+name+'/consumer-layout.json')
for row in summary['reports'].values():
 logical=Path(row['identity']['path']);actual=BUILD/logical.relative_to(ROOT/'source/build')
 actual_identity=identity(actual)
 assert all(actual_identity[k]==row['identity'][k] for k in ('bytes','sha256','git_blob_sha1'))
for name,row in summary['original_kernel_cache_files'].items():
 observed=identity(row['path']);assert observed==row,(name,observed,row)
manifest=dict(schema='heptakernel.native106-reference-original-files.v1',source_commit=summary['source_commit'],files=files,
 physical_build_root=str(BUILD),logical_build_root=str(ROOT/'source/build'),
 original_kernel_cache_files=summary['original_kernel_cache_files'],
 unchanged_shared_kernel_artifacts_retained_in_previous_publication=True,
 native_build_outputs_excluded_because_in_progress=True,
 new_native_or_guest_execution=0,full_linux_acceptance='HOLD')
(D/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
archive=D/'native106-linux-reference-originals.tar.xz'
with tarfile.open(archive,'w:xz') as tar:
 for name,row in files.items():tar.add(row['path'],arcname=name,recursive=False)
 tar.add(D/'manifest.json',arcname='manifest.json',recursive=False)
for row in files.values():assert identity(row['path'])==row
for row in summary['original_kernel_cache_files'].values():assert identity(row['path'])==row
with tarfile.open(archive,'r:xz') as tar:
 members=tar.getmembers();assert len(members)==len(files)+1
 assert len({m.name for m in members})==len(members)
 for member in members:
  assert member.isfile();raw=tar.extractfile(member).read()
  if member.name=='manifest.json':assert raw==(D/'manifest.json').read_bytes()
  else:
   row=files[member.name];assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
record=dict(schema='heptakernel.native106-reference-original-archive-readback.v1',status='PASS',
 source_commit=summary['source_commit'],manifest=identity(D/'manifest.json'),archive=identity(archive),
 member_count=len(files)+1,original_bytes=sum(row['bytes'] for row in files.values()),
 all_members_reopened_and_hash_checked=True,all_originals_reread_unchanged=True,
 new_native_or_guest_execution=0,full_linux_acceptance='HOLD')
(D/'receipt.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
print(json.dumps(record,sort_keys=True),flush=True)
