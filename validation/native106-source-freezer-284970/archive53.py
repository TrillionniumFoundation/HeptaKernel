import hashlib,json,tarfile
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-source-freezer-evidence53')
roots={
 'prototype43':Path('/data/heptakernel-284970-build/native106-source-freezer-preflight43'),
 'comparison44':Path('/data/heptakernel-284970-build/native106-freezer-comparison44'),
 'final46':Path('/data/heptakernel-284970-build/native106-source-freezer-preflight46')}
def identity(path):
 raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
rows=[]
for label,root in roots.items():
 assert root.is_dir()
 for path in sorted(root.rglob('*')):
  assert not path.is_symlink()
  if path.is_dir():continue
  assert path.is_file() and path.stat().st_nlink==1
  row=identity(path);row['member']=label+'/'+path.relative_to(root).as_posix();rows.append(row)
assert len(rows)==len({r['member'] for r in rows}) and sum(r['bytes'] for r in rows)<16*1024*1024
assert {'prototype43/source-freeze.json','comparison44/report.json','final46/source-freeze.json','final46/report.json'}<={r['member'] for r in rows}
archive=D/'source-freezer-originals.tar.xz'
with tarfile.open(archive,'x:xz',preset=6) as t:
 for row in rows:t.add(row['path'],arcname=row['member'],recursive=False)
with tarfile.open(archive,'r:xz') as t:
 members=t.getmembers();assert [m.name for m in members]==[r['member'] for r in rows]
 for m,row in zip(members,rows,strict=True):
  assert m.isfile();raw=t.extractfile(m).read()
  assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
for row in rows:
 assert identity(Path(row['path']))=={k:v for k,v in row.items() if k!='member'}
manifest=dict(schema='heptakernel.source-freezer-original-evidence-archive.v1',
 status='PASS',archive=identity(archive),members=rows,all_members_reread=True,
 original_sources_unchanged=True,failed43_still_failed=True,final46_api_mode_passed=True,
 full_git_mode_executed=False,native_compilations=0,guest_executions=0)
with (D/'manifest.json').open('x') as f:json.dump(manifest,f,indent=2,sort_keys=True);f.write('\n')
print(json.dumps(dict(status='PASS',archive=manifest['archive'],members=len(rows),
 original_bytes=sum(r['bytes'] for r in rows),manifest=identity(D/'manifest.json'),
 native_compilations=0,guest_executions=0),sort_keys=True),flush=True)
