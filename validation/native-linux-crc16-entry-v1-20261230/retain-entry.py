#!/usr/bin/env python3
"""Retain and read back the completed first CRC16 public-entry integration."""
from pathlib import Path
import hashlib,json,stat,tarfile,time
BASE=Path(__file__).resolve().parent
ROOT=Path('/tmp/heptakernel-0095-review')
ENTRY=ROOT/'validation/native-linux-crc16-entry-v1-20261230'
ARCHIVE=ENTRY/'preparation-and-first-entry.tar.xz'
MANIFEST=ENTRY/'preparation-manifest.json'
READBACK=ENTRY/'preparation-readback.json'
assert not ARCHIVE.exists() and not MANIFEST.exists() and not READBACK.exists()
files={}
def add(name,path):
 path=Path(path);info=path.lstat()
 assert name not in files and stat.S_ISREG(info.st_mode) and not path.is_symlink()
 raw=path.read_bytes()
 files[name]=dict(source=str(path),bytes=len(raw),mode=stat.S_IMODE(info.st_mode),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def directory(prefix,path):
 for file in sorted(Path(path).rglob('*')):
  assert not file.is_symlink()
  if file.is_file():add(prefix+'/'+str(file.relative_to(path)),file)
directory('preparation',BASE/'entry-preparation-g7')
for name in ('git-objects.json','snapshot-plan.json',*[f'payload-{i}.json' for i in range(5)]):add('upstream-snapshot/'+name,BASE/'git-snapshot'/name)
for name in ('materialize_snapshot.py','materialize_api_source_r2.py','raw-commit-materialization-r1-failure.json','materialization-api-r2.json'):
 add('materialization/'+name,BASE/'git-snapshot'/name)
directory('first-entry-execution',BASE/'first-entry-execution-g7')
directory('original-checker-launch',Path('/tmp/heptakernel-0095-native-work-5/crc16-v1-entry-execution-r1'))
directory('entry-outputs',ENTRY)
for name in ('restore_only_g7.py','restore_bound_artifacts.py','restoration-g7.json','bound-artifact-restoration.json',
             'saved-binding-preflight-g7.json','manifest.json','parts.json','execute_entry_g7.py',
             'first-entry-summary.json','upstream-additive-comparison.json','generated-entry-README.md'):
 add('recovery/'+name,BASE/name)
manifest=dict(schema='heptakernel.crc16-entry-first-execution-archive.v1',source_baseline='35b2e59c2ebf66cc0df5ab6ee0da3ad054777185',
 original_component='b5fa18873059fb44446aeb230518854bebb76ae1',members=len(files),logical_bytes=sum(v['bytes'] for v in files.values()),
 files=files,archive_name=ARCHIVE.name,original_native_archive_referenced_not_duplicated=True)
MANIFEST.write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
start=time.monotonic()
with tarfile.open(ARCHIVE,'w:xz',format=tarfile.PAX_FORMAT) as archive:
 for name,row in sorted(files.items()):
  source=Path(row['source']);raw=source.read_bytes()
  assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'] and stat.S_IMODE(source.stat().st_mode)==row['mode']
  info=tarfile.TarInfo(name);info.size=len(raw);info.mode=row['mode'];info.mtime=0;info.uid=info.gid=0;info.uname=info.gname=''
  with source.open('rb') as stream:archive.addfile(info,stream)
seen=set();total=0
with tarfile.open(ARCHIVE,'r:xz') as archive:
 for member in archive:
  assert member.isfile() and not member.issparse() and member.name in files and member.name not in seen
  row=files[member.name];raw=archive.extractfile(member).read()
  assert member.size==len(raw)==row['bytes'] and member.mode==row['mode']
  assert hashlib.sha256(raw).hexdigest()==row['sha256'] and Path(row['source']).read_bytes()==raw
  seen.add(member.name);total+=len(raw)
assert seen==set(files) and total==manifest['logical_bytes']
raw=ARCHIVE.read_bytes();mraw=MANIFEST.read_bytes()
receipt=dict(status='FULL_ENTRY_ARCHIVE_BYTE_AND_MODE_READBACK_PASS',members=len(seen),logical_bytes=total,
 archive=dict(filename=ARCHIVE.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()),
 manifest=dict(filename=MANIFEST.name,bytes=len(mraw),sha256=hashlib.sha256(mraw).hexdigest()),
 source_baseline=manifest['source_baseline'],original_component=manifest['original_component'],
 extra_native_campaigns=0,extra_Make_replays=0,extra_compilers=0,extra_decoders=0,extra_target_calls=0,extra_guest_runs=0,
 seconds=time.monotonic()-start)
READBACK.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True))
