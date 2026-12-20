import hashlib,io,json,os,pathlib,stat,tarfile,time
root=pathlib.Path('/home/qq/heptakernel-work/2d97/main-owned')
sparse=root/'build/owned-ci-sparse-bootstrap-r1'
base=root/'build/owned-remote-reproduction-evidence-r1'
out=root/'build/owned-ci-sparse-bootstrap-evidence-r1'
assert not out.exists()
base_data=(base/'manifest.json').read_bytes()
assert hashlib.sha256(base_data).hexdigest()=='b6ed6cb25544ea7b841ade8570360ae1cb40eca696b652b553e371e02caa241b'
base_m=json.loads(base_data)
completion=json.loads((sparse/'completion.json').read_bytes())
assert completion['status']=='PASS_SPARSE_COLD_BOOTSTRAPS'
assert completion['native_kernel_subject_calls']==0 and completion['guest_executions']==0
files={}
embedded={}
reused=0
for p in sorted(sparse.rglob('*')):
 if p.is_dir():continue
 assert p.is_file() and not p.is_symlink(),str(p)
 rel=p.relative_to(sparse).as_posix()
 data=p.read_bytes()
 row=dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),mode=stat.S_IMODE(p.stat().st_mode))
 prior=base_m['files'].get('toolchains/'+rel)
 if prior and all(prior[k]==row[k] for k in ['bytes','sha256','mode']):
  row['origin']='base_archive'
  row['base_member']='toolchains/'+rel
  reused+=1
 else:
  row['origin']='delta_archive'
  row['delta_member']='payload/'+rel
  embedded['payload/'+rel]=data
 files[rel]=row
assert len(files)>500 and reused>0
manifest=dict(schema='heptakernel.sparse-cold-bootstrap-delta.v1',source_root=str(sparse),base_archive_sha256='0f30a3a0485a593df00016f945a137329231b6d9f5ba89777e93217f2e94af49',base_manifest_sha256=hashlib.sha256(base_data).hexdigest(),source_commit='1688ca06efb15993c51b6591ad0649e6f4ce2bdb',file_count=len(files),reused_file_count=reused,embedded_file_count=len(embedded),files=files,native_kernel_subject_calls=0,guest_executions=0,not_a_github_actions_run=True)
manifest_data=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
out.mkdir()
archive=out/'evidence-delta.tar.xz'
with tarfile.open(archive,'w:xz',preset=6) as tf:
 for name,data in embedded.items():
  row=files[name.removeprefix('payload/')]
  ti=tarfile.TarInfo(name);ti.size=len(data);ti.mode=row['mode'];ti.mtime=0;tf.addfile(ti,io.BytesIO(data))
 ti=tarfile.TarInfo('MANIFEST.json');ti.size=len(manifest_data);ti.mode=0o644;ti.mtime=0;tf.addfile(ti,io.BytesIO(manifest_data))
(out/'manifest.json').write_bytes(manifest_data)
with tarfile.open(archive,'r:xz') as tf:
 members=tf.getmembers()
 assert len(members)==len(embedded)+1
 assert len({m.name for m in members})==len(members)
 for member in members:
  assert member.isfile()
  data=tf.extractfile(member).read()
  if member.name=='MANIFEST.json':assert data==manifest_data and member.mode==0o644
  else:
   row=files[member.name.removeprefix('payload/')]
   assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'] and member.mode==row['mode']
# Recheck every unchanged byte against the original archived payload, not only manifest claims.
with tarfile.open(base/'evidence.tar.xz','r:xz') as tf:
 for rel,row in files.items():
  if row['origin']!='base_archive':continue
  member=tf.getmember(row['base_member']);data=tf.extractfile(member).read()
  assert member.mode==row['mode'] and len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
receipt=dict(schema='heptakernel.sparse-cold-bootstrap-delta-receipt.v1',status='PASS_COMPLETE_DELTA_AND_BASE_READBACK',path=str(archive),bytes=archive.stat().st_size,sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),manifest_bytes=len(manifest_data),manifest_sha256=hashlib.sha256(manifest_data).hexdigest(),total_files=len(files),reused_files=reused,embedded_files=len(embedded),total_payload_bytes=sum(r['bytes'] for r in files.values()),native_kernel_subject_calls=0,guest_executions=0,not_a_github_actions_run=True)
(out/'archive-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt),flush=True)
