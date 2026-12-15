import gzip,hashlib,io,json,pathlib,tarfile
W=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace');OUT=W/'r3-prepared-preservation';OUT.mkdir(exist_ok=False)
groups={'prepared':pathlib.Path('/tmp/heptakernel-r3-prepared'),'command':pathlib.Path('/tmp/heptakernel-r3-prepare-command')}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
r=json.loads((groups['prepared']/'report.json').read_bytes());assert r['status']=='PREPARED' and r['actual_subject_calls']==0
assert r['model_only_inventory']['complete_entries']==6136
entries=[]
for group,root in groups.items():
 for p in sorted(root.rglob('*')):
  if p.is_file():entries.append(dict(path=group+'/'+p.relative_to(root).as_posix(),local_path=str(p),mode=oct(p.stat().st_mode&0o7777),**ident(p.read_bytes())))
for name in ['prepare-r3-ordinary-model.py','r3-host-inputs.json','preflight-r3-host.py','restore-r3-complete.py','r3-restoration.json']:
 p=W/name;entries.append(dict(path='execution-source/'+name,local_path=str(p),mode=oct(p.stat().st_mode&0o7777),**ident(p.read_bytes())))
manifest=dict(schema='heptakernel.r3-complete-prepared-preservation.v1',source_candidate='1b4c0c01c7c626411206e245446e22f4215ce418',status='PREPARED',actual_subject_calls=0,payload_files=len(entries),payload_bytes=sum(x['bytes'] for x in entries),files=[{k:v for k,v in x.items() if k!='local_path'} for x in entries])
mb=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode();arc=pathlib.Path('/tmp/heptakernel-r3-complete-prepared.tar.xz')
with tarfile.open(arc,'w:xz',preset=3,format=tarfile.PAX_FORMAT) as tf:
 for x in entries:
  b=pathlib.Path(x['local_path']).read_bytes();assert ident(b)=={k:x[k] for k in ('bytes','sha256','git_blob')}
  t=tarfile.TarInfo(x['path']);t.size=len(b);t.mode=int(x['mode'],8);t.mtime=0;tf.addfile(t,io.BytesIO(b))
 t=tarfile.TarInfo('MANIFEST.json');t.size=len(mb);t.mode=0o644;t.mtime=0;tf.addfile(t,io.BytesIO(mb))
expected={x['path']:x for x in entries};seen=False
with tarfile.open(arc,'r:xz') as tf:
 for t in tf:
  assert t.isfile();b=tf.extractfile(t).read()
  if t.name=='MANIFEST.json':assert b==mb and not seen;seen=True
  else:
   x=expected.pop(t.name);assert ident(b)=={k:x[k] for k in ('bytes','sha256','git_blob')} and t.mode==int(x['mode'],8)
assert seen and not expected
b=arc.read_bytes();(OUT/'parts').mkdir();parts=[]
for n,offset in enumerate(range(0,len(b),524288)):
 piece=b[offset:offset+524288];p=OUT/'parts'/f'part-{n:04d}.bin';p.write_bytes(piece);parts.append(dict(path=p.name,**ident(piece)))
assert b''.join((OUT/'parts'/x['path']).read_bytes() for x in parts)==b
index=dict(schema='heptakernel.r3-complete-prepared-parts.v1',archive=ident(b),parts=parts,payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],all_bytes_modes_and_parts_reread=True,subject_calls=0)
(OUT/'parts/index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n');(OUT/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
for name in ['report.json','progress.json','seed.bin']:(OUT/name).write_bytes((groups['prepared']/name).read_bytes())
(OUT/'command.json').write_bytes((groups['command']/'command.json').read_bytes())
delivery=[dict(path=p.relative_to(OUT).as_posix(),local_path=str(p),**ident(p.read_bytes())) for p in sorted(OUT.rglob('*')) if p.is_file()]
(OUT/'delivery.json').write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(archive=index['archive'],payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],parts=len(parts),delivery=delivery),sort_keys=True),flush=True)
