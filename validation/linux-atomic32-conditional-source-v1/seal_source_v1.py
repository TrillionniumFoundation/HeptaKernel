#!/usr/bin/env python3
"""Seal the source-only conditional atomic32 checkpoint and actual pure checks."""
import hashlib,json,stat,tarfile
from pathlib import Path
BASE=Path('/tmp/heptakernel-a10c-linux-atomic32-conditional-v2')
OUT=BASE/'sealed'
ROOTS=('source','source-check','source-check-guarded','guard-checks','before-branch-guard',
       'source-check.stdout','source-check.stderr','source-check-guarded.stdout',
       'source-check-guarded.stderr','check_source_controls_v1.py','branch-guard-update.diff',
       'operation.json','seal_source_v1.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(p):
 raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=sha(raw),git_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def main():
 assert not OUT.exists()
 for name in ('source-check-guarded/report.json','guard-checks/report.json'):
  r=json.loads((BASE/name).read_text());assert r['status']=='PASS' and r['hia_compiler_invocations']==r['c_compiler_invocations']==r['native_subject_calls']==r['native_reference_calls']==r['guest_executions']==0
 OUT.mkdir()
 paths=[]
 for name in ROOTS:
  p=BASE/name;assert p.exists() and not p.is_symlink()
  paths.append(p)
  if p.is_dir():paths.extend(p.rglob('*'))
 paths=sorted(paths,key=lambda p:p.relative_to(BASE).as_posix())
 assert len(paths)==len(set(paths))
 rows=[]
 for p in paths:
  st=p.lstat();row=dict(path=p.relative_to(BASE).as_posix(),mode=stat.S_IMODE(st.st_mode))
  if stat.S_ISDIR(st.st_mode):row.update(kind='directory',bytes=0)
  else:
   assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
   raw=p.read_bytes();row.update(kind='file',bytes=len(raw),sha256=sha(raw),git_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
  rows.append(row)
 archive=OUT/'source-capsule.tar.xz'
 with tarfile.open(archive,'x:xz',format=tarfile.PAX_FORMAT,preset=6) as t:
  for p in paths:t.add(p,arcname=p.relative_to(BASE).as_posix(),recursive=False)
 archive_before=identity(archive)
 with tarfile.open(archive,'r:xz') as t:
  members=t.getmembers();assert [m.name for m in members]==[r['path'] for r in rows]
  for m,r in zip(members,rows):
   p=BASE/r['path'];assert m.mode==r['mode']==stat.S_IMODE(p.lstat().st_mode)
   if r['kind']=='directory':assert m.isdir() and p.is_dir()
   else:
    assert m.isfile() and m.size==r['bytes']
    raw=t.extractfile(m).read();assert len(raw)==r['bytes'] and sha(raw)==r['sha256'] and raw==p.read_bytes()
 assert identity(archive)==archive_before
 index=dict(schema='heptakernel.linux-atomic32-conditional-source-capsule-index.v1',original_root=str(BASE),roots=list(ROOTS),archive=archive_before,members=rows)
 save(OUT/'index.json',index)
 report=dict(schema='heptakernel.linux-atomic32-conditional-source-capsule-seal.v1',status='PASS',
 archive=archive_before,index=identity(OUT/'index.json'),files=sum(r['kind']=='file' for r in rows),members=len(rows),payload_bytes=sum(r['bytes'] for r in rows),
 complete_archive_byte_and_mode_readback=True,all_original_bytes_unchanged=True,
 source_stage_only=True,hia_compiler_invocations=0,c_compiler_invocations=0,native_subject_calls=0,native_reference_calls=0,guest_executions=0)
 save(OUT/'report.json',report);print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
