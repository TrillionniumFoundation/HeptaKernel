import argparse,datetime,gzip,hashlib,io,json,pathlib,stat,tarfile,traceback
CHUNK=65536
def digest_stream(stream,size):
 h1=hashlib.sha1(b'blob '+str(size).encode()+b'\0');h2=hashlib.sha256();count=0
 while True:
  b=stream.read(CHUNK)
  if not b:break
  h1.update(b);h2.update(b);count+=len(b)
 assert count==size,(count,size)
 return dict(bytes=count,sha256=h2.hexdigest(),git_blob=h1.hexdigest())
def ident_file(p):
 a=p.stat()
 with p.open('rb') as f:r=digest_stream(f,a.st_size)
 z=p.stat();assert (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 return r
def ident_bytes(b):return digest_stream(io.BytesIO(b),len(b))
p=argparse.ArgumentParser();p.add_argument('spec');a=p.parse_args();spec_path=pathlib.Path(a.spec);spec=json.loads(spec_path.read_bytes())
OUT=pathlib.Path(spec['delivery']);OUT.mkdir(parents=True,exist_ok=False);arc=pathlib.Path(spec['archive']);arc.parent.mkdir(parents=True,exist_ok=True)
state=dict(schema='heptakernel.complete-streaming-preservation-command.v1',status='RUNNING',stage='inventory',source_spec=str(spec_path),archive=str(arc),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),read_chunk_bytes=CHUNK)
def progress():(OUT/'preservation-command.json').write_text(json.dumps(state,indent=2,sort_keys=True)+'\n')
progress();entries=[]
def add(name,path):
 st=path.lstat();assert stat.S_ISREG(st.st_mode),str(path)
 entries.append(dict(path=name,local_path=str(path),mode=oct(st.st_mode&0o7777),**ident_file(path)))
try:
 for group,root_name in spec['groups'].items():
  root=pathlib.Path(root_name);assert root.is_dir()
  for f in sorted(root.rglob('*')):
   assert not f.is_symlink()
   if f.is_file():add(group+'/'+f.relative_to(root).as_posix(),f)
 for row in spec.get('files',[]):add(row['path'],pathlib.Path(row['local_path']))
 add('preservation/spec.json',spec_path);add('preservation/preserve-streaming.py',pathlib.Path(__file__))
 assert len(entries)==len({x['path'] for x in entries})
 manifest=dict(schema='heptakernel.complete-run-streaming-preservation.v1',qualification=spec['qualification'],references=spec.get('references',{}),payload_files=len(entries),payload_bytes=sum(x['bytes'] for x in entries),files=[{k:v for k,v in x.items() if k!='local_path'} for x in entries])
 mb=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode();state.update(stage='archive-write',payload_files=len(entries),payload_bytes=manifest['payload_bytes']);progress()
 with tarfile.open(arc,'w:xz',preset=3,format=tarfile.PAX_FORMAT) as tf:
  for n,x in enumerate(entries):
   f=pathlib.Path(x['local_path']);assert ident_file(f)=={k:x[k] for k in ('bytes','sha256','git_blob')}
   t=tarfile.TarInfo(x['path']);t.size=x['bytes'];t.mode=int(x['mode'],8);t.mtime=0
   with f.open('rb') as data:tf.addfile(t,data)
   assert ident_file(f)=={k:x[k] for k in ('bytes','sha256','git_blob')} and oct(f.stat().st_mode&0o7777)==x['mode']
   state.update(last_written=n,last_path=x['path']);progress()
  t=tarfile.TarInfo('MANIFEST.json');t.size=len(mb);t.mode=0o644;t.mtime=0;tf.addfile(t,io.BytesIO(mb))
 state.update(stage='complete-archive-readback');progress();expected={x['path']:x for x in entries};seen=False
 with tarfile.open(arc,'r:xz') as tf:
  for t in tf:
   assert t.isfile()
   with tf.extractfile(t) as data:
    if t.name=='MANIFEST.json':
     assert data.read()==mb and not seen and t.mode==0o644;seen=True
    else:
     x=expected.pop(t.name);assert digest_stream(data,t.size)=={k:x[k] for k in ('bytes','sha256','git_blob')} and t.mode==int(x['mode'],8)
 assert seen and not expected
 archive_id=ident_file(arc);state.update(stage='parts',archive_identity=archive_id);progress();(OUT/'parts').mkdir();parts=[]
 with arc.open('rb') as f:
  n=0
  while True:
   b=f.read(524288)
   if not b:break
   name=f'part-{n:04d}.bin';q=OUT/'parts'/name;q.write_bytes(b);row=dict(path=name,**ident_bytes(b));assert ident_file(q)=={k:row[k] for k in ('bytes','sha256','git_blob')};parts.append(row);n+=1
 h1=hashlib.sha1(b'blob '+str(archive_id['bytes']).encode()+b'\0');h2=hashlib.sha256();count=0
 for x in parts:
  with (OUT/'parts'/x['path']).open('rb') as f:
   while True:
    b=f.read(CHUNK)
    if not b:break
    h1.update(b);h2.update(b);count+=len(b)
 assert dict(bytes=count,sha256=h2.hexdigest(),git_blob=h1.hexdigest())==archive_id
 index=dict(schema='heptakernel.complete-run-streaming-parts.v1',archive=archive_id,parts=parts,payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],all_bytes_modes_and_parts_reread=True,qualification=spec['qualification'])
 (OUT/'parts/index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n');(OUT/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
 for row in spec.get('expose',[]):
  src=pathlib.Path(row['local_path']);dst=OUT/row['path'];dst.parent.mkdir(parents=True,exist_ok=True)
  with src.open('rb') as f,dst.open('wb') as out:
   while True:
    b=f.read(CHUNK)
    if not b:break
    out.write(b)
  same=[x for x in entries if pathlib.Path(x['local_path']).resolve()==src.resolve()]
  assert same,('exposed source absent from frozen archive',str(src))
  original_identity={k:same[0][k] for k in ('bytes','sha256','git_blob')}
  assert all({k:x[k] for k in original_identity}==original_identity for x in same)
  assert ident_file(src)==ident_file(dst)==original_identity
 assert gzip.decompress((OUT/'complete-manifest.json.gz').read_bytes())==mb
 state.update(status='PASS',stage='complete',finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),parts=len(parts));progress()
 delivery=[dict(path=f.relative_to(OUT).as_posix(),local_path=str(f),**ident_file(f)) for f in sorted(OUT.rglob('*')) if f.is_file()]
 (OUT/'delivery.json').write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
 print(json.dumps(dict(archive=archive_id,payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],parts=len(parts),delivery_path=str(OUT/'delivery.json'),delivery_files=len(delivery)),sort_keys=True),flush=True)
except BaseException as error:
 state.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());progress();raise
