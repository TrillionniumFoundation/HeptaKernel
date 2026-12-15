import hashlib,json,os,pathlib,tarfile
ARC=pathlib.Path('/tmp/heptakernel-r3-recovered.tar.xz')
BASE=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace')
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
assert ident(ARC.read_bytes())==dict(bytes=6412036,sha256='d3b9d0940380ba000953c355562be51c5f4761fbdd7ca39bb7d3cbd026353192',git_blob='82c5a7586cfef492db1300680b13258cf05c69b5')
targets={'source-snapshot':pathlib.Path('/tmp/heptakernel-r3-source'),'native-output':pathlib.Path('/tmp/heptakernel-r3-native'),'command':pathlib.Path('/tmp/heptakernel-r3-command'),'source-preflight':pathlib.Path('/tmp/heptakernel-r3-preflight'),'materialization':pathlib.Path('/tmp/heptakernel-r3-recovered-materialization')}
for p in targets.values():assert not p.exists(),p
with tarfile.open(ARC,'r:xz') as tf:
 manifest_bytes=tf.extractfile('MANIFEST.json').read();manifest=json.loads(manifest_bytes)
 assert manifest['payload_files']==2114 and manifest['payload_bytes']==59138671
 wanted={r['path']:r for r in manifest['files']};assert len(wanted)==2114
 members=list(tf.getmembers());assert len(members)==2115 and len({t.name for t in members})==len(members)
 for t in members:
  assert t.isfile();p=pathlib.PurePosixPath(t.name);assert not p.is_absolute() and '..' not in p.parts and p.as_posix()==t.name
  b=tf.extractfile(t).read()
  if t.name=='MANIFEST.json':assert b==manifest_bytes;continue
  row=wanted[t.name];assert ident(b)=={k:row[k] for k in ('bytes','sha256','git_blob')} and t.mode==int(row['mode'],8)
 for t in members:
  if t.name=='MANIFEST.json':continue
  head,relative=t.name.split('/',1);root=targets[head];p=root/relative;assert p.is_relative_to(root)
  p.parent.mkdir(parents=True,exist_ok=True)
  with p.open('xb') as stream:stream.write(tf.extractfile(t).read())
  os.chmod(p,t.mode);row=wanted[t.name]
  assert ident(p.read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob')} and (p.stat().st_mode&0o7777)==int(row['mode'],8)
receipt=dict(schema='heptakernel.r3-complete-static-archive-restoration.v1',status='RESTORED_COMPLETE_EXACT',original_archive=ident(ARC.read_bytes()),source_commit=manifest['source_commit'],source_tree=manifest['source_tree'],payload_files=2114,payload_bytes=59138671,restored_original_path_groups={k:str(v) for k,v in targets.items()},all_payload_bytes_modes_and_original_reports_reread=True,new_compilations=0,new_gate_calls=0,new_subject_calls=0,reason='Execution environment replacement removed temporary files; recover already preserved original successful outputs without relabelling as a new build.')
(BASE/'r3-restoration.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps(receipt,sort_keys=True),flush=True)
