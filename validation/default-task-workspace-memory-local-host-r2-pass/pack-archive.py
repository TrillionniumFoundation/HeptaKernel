import hashlib,json,pathlib,datetime
ROOT=pathlib.Path('/tmp/heptakernel-ram-r2-delivery');OUT=pathlib.Path('/tmp/heptakernel-ram-r2-git-packs');OUT.mkdir(exist_ok=False)
old=json.loads((ROOT/'parts/index.json').read_bytes());archive=pathlib.Path('/tmp/heptakernel-ram-r2-complete.tar.xz')
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
h1=hashlib.sha1(b'blob '+str(old['archive']['bytes']).encode()+b'\0');h2=hashlib.sha256();rows=[];offset=0
with archive.open('rb') as f:
 while True:
  b=f.read(3*1048576)
  if not b:break
  p=OUT/f'pack-{len(rows):04d}.bin';p.write_bytes(b);row=dict(path=p.name,offset=offset,local_path=str(p),**ident(b));assert ident(p.read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob')}
  h1.update(b);h2.update(b);offset+=len(b);rows.append(row)
assert dict(bytes=offset,sha256=h2.hexdigest(),git_blob=h1.hexdigest())==old['archive']
# Reconstruct every original 512KiB partition from the new packs without a second archive.
source=iter(rows);stream=None;pending=b'';originals=[];combined_h1=hashlib.sha1(b'blob '+str(offset).encode()+b'\0');combined_h2=hashlib.sha256();total=0
for expected in old['parts']:
 wanted=expected['bytes']
 while len(pending)<wanted:
  if stream is None:
   row=next(source);stream=pathlib.Path(row['local_path']).open('rb')
  b=stream.read(min(65536,wanted-len(pending)))
  if b:pending+=b
  else:stream.close();stream=None
 b=pending[:wanted];pending=pending[wanted:];assert ident(b)=={k:expected[k] for k in ('bytes','sha256','git_blob')};originals.append(expected['path'])
 combined_h1.update(b);combined_h2.update(b);total+=len(b)
assert not pending
if stream is not None:assert stream.read(1)==b'';stream.close()
assert next(source,None) is None
assert dict(bytes=total,sha256=combined_h2.hexdigest(),git_blob=combined_h1.hexdigest())==old['archive']
index=dict(schema='heptakernel.complete-archive-git-packing.v1',archive=old['archive'],pack_bytes=3*1048576,packs=[{k:v for k,v in r.items() if k!='local_path'} for r in rows],original_partition_index=dict(path='original-512k-parts-index.json',**ident((ROOT/'parts/index.json').read_bytes())),original_partitions_reconstructed_and_verified=len(originals),all_packs_and_original_partitions_fully_reread=True,payload_files=old['payload_files'],payload_bytes=old['payload_bytes'],qualification=old['qualification'])
(OUT/'index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
(OUT/'original-512k-parts-index.json').write_bytes((ROOT/'parts/index.json').read_bytes())
delivery=[]
for p in sorted(OUT.iterdir()):
 if p.is_file():delivery.append(dict(path=p.name,local_path=str(p),**ident(p.read_bytes())))
(OUT/'delivery.json').write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',archive=old['archive'],packs=len(rows),original_partitions_verified=len(originals),delivery_files=len(delivery),new_subject_calls=0),sort_keys=True))
