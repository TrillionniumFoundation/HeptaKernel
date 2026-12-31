from pathlib import Path
import hashlib,json,tarfile,stat
root=Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1/build-r1')
out=Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1/build-evidence-r1')
out.mkdir(exist_ok=False)
def identity(path):
 raw=path.read_bytes()
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
rows=[]
paths=[root]+sorted(root.rglob('*'))
for path in paths:
 state=path.lstat()
 assert not path.is_symlink()
 name='build-r1'+('/'+str(path.relative_to(root)) if path!=root else '')
 row=dict(name=name,mode=stat.S_IMODE(state.st_mode),kind='directory' if path.is_dir() else 'file')
 if path.is_file():row.update(identity(path))
 else:assert path.is_dir()
 rows.append(row)
archive=out/'build-r1.tar.xz'
with tarfile.open(archive,'w:xz',format=tarfile.PAX_FORMAT) as tar:
 for path,row in zip(paths,rows):tar.add(path,arcname=row['name'],recursive=False)
expected={row['name']:row for row in rows}
with tarfile.open(archive,'r:xz') as tar:
 members=tar.getmembers();assert len(members)==len(rows)
 assert len({x.name for x in members})==len(members)
 for member in members:
  row=expected[member.name];assert member.mode==row['mode']
  assert member.isdir()==(row['kind']=='directory')
  if row['kind']=='file':
   assert member.isfile()
   raw=tar.extractfile(member).read()
   assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
for path,row in zip(paths,rows):
 assert stat.S_IMODE(path.stat().st_mode)==row['mode']
 if path.is_file():
  actual=identity(path)
  assert all(actual[k]==row[k] for k in actual)
index=dict(schema='heptakernel.atomic64-derived-build-archive-index.v1',members=rows)
(out/'index.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
proof=dict(schema='heptakernel.atomic64-derived-build-seal.v1',status='PASS',archive=identity(archive),
 archive_name=archive.name,index=identity(out/'index.json'),index_name='index.json',
 member_count=len(rows),regular_files=sum(r['kind']=='file' for r in rows),
 original_file_bytes=sum(r.get('bytes',0) for r in rows),whole_archive_bytes_modes_read_back=True,
 final_original_files_unchanged=True,hia_compiler_invocations_during_seal=0,
 native_subject_calls=0,guest_executions=0)
(out/'report.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
files=[dict(path=str(p),name=p.name,**identity(p)) for p in sorted(out.iterdir())]
print(json.dumps(dict(proof=proof,files=files),sort_keys=True))
