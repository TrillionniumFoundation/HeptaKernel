import hashlib,io,json,os,stat,sys,tarfile,time
from pathlib import Path
args=json.load(sys.stdin)
source=Path(args['source']).resolve(strict=True)
archive_path=Path(args['archive']).resolve()
manifest_path=Path(args['manifest']).resolve()
assert not archive_path.exists() and not manifest_path.exists()
assert not archive_path.is_relative_to(source) and not manifest_path.is_relative_to(source)
def identity(path):
 digest=hashlib.sha256();length=0
 with path.open('rb') as stream:
  while raw:=stream.read(1048576):digest.update(raw);length+=len(raw)
 return dict(bytes=length,sha256=digest.hexdigest())
started=time.time_ns()
rows={}
for path in sorted(source.rglob('*')):
 info=path.lstat()
 if stat.S_ISDIR(info.st_mode):continue
 assert stat.S_ISREG(info.st_mode) and info.st_nlink==1,path
 name=path.relative_to(source).as_posix()
 rows[name]={**identity(path),'mode':stat.S_IMODE(info.st_mode)}
assert rows
with archive_path.open('xb') as sink:
 with tarfile.open(fileobj=sink,mode='w:xz',format=tarfile.PAX_FORMAT,preset=9) as archive:
  for name,row in sorted(rows.items(),key=lambda entry:(entry[1]['sha256'],entry[0])):
   path=source/name
   assert identity(path)=={k:row[k] for k in ('bytes','sha256')}
   info=tarfile.TarInfo(name);info.size=row['bytes'];info.mode=row['mode'];info.mtime=0
   with path.open('rb') as stream:archive.addfile(info,stream)
observed=set()
with tarfile.open(archive_path,'r:xz') as archive:
 for member in archive:
  assert member.name in rows and member.name not in observed
  row=rows[member.name]
  assert member.type==tarfile.REGTYPE and not member.issparse() and not member.linkname
  assert member.size==row['bytes'] and member.mode==row['mode']
  digest=hashlib.sha256();length=0
  with archive.extractfile(member) as stream:
   while raw:=stream.read(1048576):length+=len(raw);digest.update(raw)
  assert length==row['bytes'] and digest.hexdigest()==row['sha256']
  assert identity(source/member.name)=={k:row[k] for k in ('bytes','sha256')}
  observed.add(member.name)
assert observed==set(rows)
now={p.relative_to(source).as_posix() for p in source.rglob('*') if not p.is_dir()}
assert now==set(rows)
result=dict(schema='heptakernel.complete-regular-file-archive.v1',status='ARCHIVE_READBACK_PASS',
 source=str(source),archive={**identity(archive_path),'path':str(archive_path)},members=len(rows),
 payload_bytes=sum(x['bytes'] for x in rows.values()),regular_file_modes_preserved=True,
 every_original_file_present=True,embedded_absolute_paths_preserved=True,
 content_grouped_member_order=True,entries=rows,started_unix_ns=started,finished_unix_ns=time.time_ns())
with manifest_path.open('x') as sink:sink.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='entries'},sort_keys=True))
