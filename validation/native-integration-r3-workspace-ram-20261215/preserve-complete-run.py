import argparse,datetime,gzip,hashlib,io,json,pathlib,stat,tarfile
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
p=argparse.ArgumentParser();p.add_argument('spec');a=p.parse_args()
spec_path=pathlib.Path(a.spec);spec=json.loads(spec_path.read_bytes());OUT=pathlib.Path(spec['delivery']);OUT.mkdir(parents=True,exist_ok=False)
entries=[]
def add(path,p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode),(str(p),'not regular')
 b=p.read_bytes();after=p.stat();assert (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 entries.append(dict(path=path,local_path=str(p),mode=oct(st.st_mode&0o7777),**ident(b)))
for group,root_name in spec['groups'].items():
 root=pathlib.Path(root_name);assert root.is_dir()
 for f in sorted(root.rglob('*')):
  assert not f.is_symlink(),str(f)
  if f.is_file():add(group+'/'+f.relative_to(root).as_posix(),f)
for row in spec.get('files',[]):add(row['path'],pathlib.Path(row['local_path']))
add('preservation/spec.json',spec_path);add('preservation/preserve-complete.py',pathlib.Path(__file__))
assert len(entries)==len({x['path'] for x in entries})
manifest=dict(schema='heptakernel.complete-run-preservation.v1',qualification=spec['qualification'],references=spec.get('references',{}),payload_files=len(entries),payload_bytes=sum(x['bytes'] for x in entries),files=[{k:v for k,v in x.items() if k!='local_path'} for x in entries])
mb=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode();arc=pathlib.Path(spec['archive'])
with tarfile.open(arc,'w:xz',preset=3,format=tarfile.PAX_FORMAT) as tf:
 for x in entries:
  q=pathlib.Path(x['local_path']);b=q.read_bytes()
  assert ident(b)=={k:x[k] for k in ('bytes','sha256','git_blob')} and oct(q.stat().st_mode&0o7777)==x['mode']
  t=tarfile.TarInfo(x['path']);t.size=len(b);t.mode=int(x['mode'],8);t.mtime=0;tf.addfile(t,io.BytesIO(b))
 t=tarfile.TarInfo('MANIFEST.json');t.size=len(mb);t.mode=0o644;t.mtime=0;tf.addfile(t,io.BytesIO(mb))
expected={x['path']:x for x in entries};seen=False
with tarfile.open(arc,'r:xz') as tf:
 for t in tf:
  assert t.isfile();b=tf.extractfile(t).read()
  if t.name=='MANIFEST.json':assert b==mb and not seen and t.mode==0o644;seen=True
  else:
   x=expected.pop(t.name);assert ident(b)=={k:x[k] for k in ('bytes','sha256','git_blob')} and t.mode==int(x['mode'],8)
assert seen and not expected
b=arc.read_bytes();(OUT/'parts').mkdir();parts=[]
for n,offset in enumerate(range(0,len(b),524288)):
 piece=b[offset:offset+524288];f=OUT/'parts'/f'part-{n:04d}.bin';f.write_bytes(piece);parts.append(dict(path=f.name,**ident(piece)))
assert b''.join((OUT/'parts'/x['path']).read_bytes() for x in parts)==b
index=dict(schema='heptakernel.complete-run-parts.v1',archive=ident(b),parts=parts,payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],all_bytes_modes_and_parts_reread=True,qualification=spec['qualification'])
(OUT/'parts/index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n');(OUT/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
for row in spec.get('expose',[]):
 dst=OUT/row['path'];dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(pathlib.Path(row['local_path']).read_bytes())
delivery=[dict(path=f.relative_to(OUT).as_posix(),local_path=str(f),**ident(f.read_bytes())) for f in sorted(OUT.rglob('*')) if f.is_file()]
(OUT/'delivery.json').write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(archive=index['archive'],payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],parts=len(parts),delivery=delivery),sort_keys=True),flush=True)
