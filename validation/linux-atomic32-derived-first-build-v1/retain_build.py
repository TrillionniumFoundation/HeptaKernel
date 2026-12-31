from pathlib import Path
import hashlib,io,json,os,stat,tarfile
source=Path('/tmp/heptakernel-a10c-atomic32-derived-build-r1')
output=Path('/tmp/heptakernel-a10c-atomic32-derived-build-r1-publication')
output.mkdir(mode=0o700,exist_ok=False)
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
files,dirs={},{}
for path in sorted(source.rglob('*')):
 state=path.lstat();name=path.relative_to(source).as_posix()
 if stat.S_ISDIR(state.st_mode):
  dirs[name]=stat.S_IMODE(state.st_mode)
 else:
  assert stat.S_ISREG(state.st_mode) and state.st_nlink==1
  files[name]=dict(identity(path.read_bytes()),mode=stat.S_IMODE(state.st_mode))
archive=output/'complete-build.tar.xz'
with tarfile.open(archive,'w:xz',format=tarfile.USTAR_FORMAT,preset=6) as tar:
 for name in sorted(set(files)|set(dirs),key=lambda n:(n.count('/'),n)):
  item=tarfile.TarInfo(name);item.uid=item.gid=item.mtime=0
  if name in dirs:
   item.type=tarfile.DIRTYPE;item.mode=dirs[name];tar.addfile(item)
  else:
   raw=(source/name).read_bytes()
   assert identity(raw)=={k:files[name][k] for k in ('bytes','sha256','git_blob_sha1')}
   item.type=tarfile.REGTYPE;item.mode=files[name]['mode'];item.size=len(raw)
   tar.addfile(item,io.BytesIO(raw))
archive_id=identity(archive.read_bytes())
seen_files,seen_dirs={},{}
with tarfile.open(archive,'r:xz') as tar:
 for member in tar:
  assert not member.issym() and not member.islnk()
  if member.isdir():
   seen_dirs[member.name]=member.mode
  else:
   assert member.isfile()
   seen_files[member.name]=dict(identity(tar.extractfile(member).read()),mode=member.mode)
assert seen_files==files and seen_dirs==dirs
index=dict(schema='heptakernel.atomic32-derived-first-build-archive.v1',source=str(source),archive=archive_id,files=files,directories=dirs)
(output/'archive-index.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
build=json.loads((source/'build/report.json').read_bytes())
execution=json.loads((source/'process/execution.json').read_bytes())
assert build['status']==execution['status']=='PASS'
summary=dict(schema='heptakernel.atomic32-derived-first-build-retention.v1',status='PASS',
 source=identity((source/'source/src/linux_atomic32_derived_v1.hepta').read_bytes()),
 builder=identity((source/'source/tools/build_linux_atomic32_derived_v1.py').read_bytes()),
 build_report=identity((source/'build/report.json').read_bytes()),
 execution=identity((source/'process/execution.json').read_bytes()),
 archive=archive_id,regular_files=len(files),directories=len(dirs),
 payload_bytes=sum(r['bytes'] for r in files.values()),all_member_bytes_and_modes_checked=True,
 hia_compiler_invocations=build['hia_compiler_invocations'],optimization_guards=execution['optimization_guards'],
 c_reference_compilations=0,native_subject_calls=0,guest_executions=0,new_provider_qualification_invocations=0,
 object=build['object'],library=build['library'],library_text=build['library_text'],
 locked_cmpxchg_sites=build['locked_cmpxchg_sites'],locked_cmpxchg_operand_bits=32,public_exports=build['public_exports'],
 archive_creation_new_native_calls=0,full_linux_acceptance='HOLD')
(output/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps(summary,sort_keys=True))
