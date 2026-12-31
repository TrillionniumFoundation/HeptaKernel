#!/usr/bin/env python3
"""Archive completed 24-object static build and exact consumed toolchain data."""
from pathlib import Path
import hashlib,json,lzma,os,stat,tarfile
ROOT=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v2')
DEST=ROOT/'capsule-build-v2'
BLOCK=65536
def identity(path):
 h=hashlib.sha256();size=0
 with path.open('rb') as f:
  for data in iter(lambda:f.read(BLOCK),b''):h.update(data);size+=len(data)
 return {'bytes':size,'sha256':h.hexdigest(),'mode':stat.S_IMODE(path.lstat().st_mode)}
report=json.loads((ROOT/'attempt-02/build/report.json').read_bytes())
command=json.loads((ROOT/'attempt-02/command.json').read_bytes())
assert report['status']=='STATIC_LINKED' and command['returncode']==0
assert report['compiler_invocations']==48 and len(report['objects'])==24
assert len(report['process_results'])==51 and all(x['returncode']==0 and x['status']=='COMPLETED' for x in report['process_results'])
assert report['subject_calls']==0 and report['runtime_qualified'] is False
assert len(report['source_inputs'])==431 and len(report['artifacts'])==804
DEST.mkdir()
paths=[]
for prefix in ('attempt-02','provenance','relocation-evidence','selected-toolchains'):
 for path in sorted((ROOT/prefix).rglob('*')):
  assert not path.is_symlink()
  if path.is_file():paths.append(path)
  else:assert path.is_dir()
paths.extend(ROOT/p for p in ('builder-source-preflight-02.json',
 'source/tools/check_disk_init_exec_joint_path_admit_stack_v1.py',
 'source/tools/check_disk_init_boot_stack.py','source/compatibility/disk-init-boot-stack-abi.json'))
paths=sorted(set(paths),key=lambda x:x.relative_to(ROOT).as_posix())
members=[dict(path=p.relative_to(ROOT).as_posix(),kind='file',**identity(p)) for p in paths]
assert len(members)==len({x['path'] for x in members})
archive=DEST/'evidence.tar.xz'
with lzma.open(archive,'xb',format=lzma.FORMAT_XZ,preset=6) as xz:
 with tarfile.open(fileobj=xz,mode='w|',format=tarfile.PAX_FORMAT) as tar:
  for path,row in zip(paths,members,strict=True):
   item=tarfile.TarInfo(row['path']);item.size=row['bytes'];item.mode=row['mode']
   item.uid=item.gid=item.mtime=0;item.uname=item.gname=''
   with path.open('rb') as f:tar.addfile(item,f)
for path,row in zip(paths,members,strict=True):
 assert identity(path)=={key:row[key] for key in ('bytes','sha256','mode')},row['path']
archive_id=identity(archive)
manifest={'schema':'heptakernel.exec-joint-admit-static-build-capsule.v1','scope':'Complete fresh v2 attempt-02 static build, all original selected compiler payloads, relocation and source preflight; checker source is a separate proof implementation, numerical results excluded from this build capsule.','archive':dict(path=archive.name,bytes=archive_id['bytes'],sha256=archive_id['sha256']),'member_count':len(members),'members':members,'uncompressed_file_bytes':sum(x['bytes'] for x in members),'buffer_bound_bytes':BLOCK,'source_readback_complete':True,'new_subject_executions':0,'new_guest_executions':0,'prior_v1_attempt_01':'UNKNOWN_NOT_RESUMED'}
(DEST/'manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
parts=[]
with archive.open('rb') as f:
 index=0;offset=0
 while True:
  data=f.read(196605)
  if not data:break
  path=DEST/('evidence.tar.xz.part-'+str(index).zfill(3))
  with path.open('xb') as out:out.write(data)
  assert path.read_bytes()==data
  parts.append(dict(path=path.name,offset=offset,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()))
  index+=1;offset+=len(data)
assert offset==archive_id['bytes']
index={'schema':'heptakernel.exec-joint-admit-static-build-parts.v1','archive':manifest['archive'],'manifest':identity(DEST/'manifest.json'),'parts':parts}
(DEST/'parts.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
summary={'schema':'heptakernel.exec-joint-admit-static-build-summary.v1','status':'STATIC_LINKED','attempt':'fresh-v2-attempt-02','prior_v1_attempt_01':'UNKNOWN_NOT_RESUMED','source_inputs':431,'artifacts':804,'compiler_invocations':48,'completed_original_processes':51,'all_original_processes_exit_zero':True,'objects':24,'external_rel32':31,'exports':32,'library':report['graph']['shared_library'],'context_abi_binding':report['graph']['context_abi_binding'],'complete_source_readback':True,'complete_native_text_and_metadata_bound':True,'runtime_qualified':False,'subject_calls':0,'generated_library_loads':0,'guest_executions':0,'default_runtime_adopted':False,'stack_proof_in_this_build_capsule':'NOT_INCLUDED_SEPARATE_PROOF','member_count':len(members),'uncompressed_file_bytes':manifest['uncompressed_file_bytes'],'archive':manifest['archive'],'parts':len(parts),'complete_restore_readback':'PENDING_SEPARATE_RUN'}
(DEST/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps({key:summary[key] for key in ('status','compiler_invocations','completed_original_processes','objects','external_rel32','exports','member_count','uncompressed_file_bytes','archive','parts','runtime_qualified')},sort_keys=True),flush=True)
