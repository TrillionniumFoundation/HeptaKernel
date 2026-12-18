import hashlib,io,json,tarfile
from pathlib import Path
A=Path('/data/heptakernel-284970-build/brk-entry-preflight68')
OUT=A/'preservation69'
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
rows={}
for path in sorted(A.rglob('*')):
 if not path.is_file():continue
 relative=path.relative_to(A)
 if relative.parts[0] in ('source','tmp','preservation69'):continue
 assert not path.is_symlink()
 rows[relative.as_posix()]=identity(path)
assert json.loads((A/'execution.json').read_bytes())['status']=='PASS'
assert json.loads((A/'report.json').read_bytes())['status']=='PASS'
OUT.mkdir()
archive=OUT/'original-preflight.tar.xz'
with tarfile.open(archive,'w:xz') as tar:
 for name,row in rows.items():
  raw=(A/name).read_bytes();assert identity(A/name)==row
  member=tarfile.TarInfo(name);member.size=len(raw);member.mode=0o644;member.mtime=0
  tar.addfile(member,io.BytesIO(raw))
with tarfile.open(archive,'r:xz') as tar:
 assert tar.getnames()==list(rows)
 for member in tar.getmembers():
  assert member.isfile();raw=tar.extractfile(member).read();row=rows[member.name]
  assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
assert {name:identity(A/name) for name in rows}==rows
manifest=dict(schema='heptakernel.brk-entry-source-preflight-preservation.v1',status='PASS',
 files=rows,file_count=len(rows),original_bytes=sum(x['bytes'] for x in rows.values()),
 archive=identity(archive),complete_archive_readback=True,originals_unchanged=True,
 frozen_source_copies_included=False,source_copies_available_by_original_Git_and_manifest=True,
 new_native_executions=0,new_guest_executions=0)
with (OUT/'index.json').open('x') as out:json.dump(manifest,out,indent=2,sort_keys=True);out.write('\n')
print(json.dumps({k:manifest[k] for k in ('status','file_count','original_bytes','archive','complete_archive_readback')},sort_keys=True))
