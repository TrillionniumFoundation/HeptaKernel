import gzip,hashlib,json,pathlib,stat,os
spec=json.loads(pathlib.Path('/tmp/heptakernel-r3-verified-cleanup-input.json').read_bytes())
receipt=pathlib.Path('/tmp/heptakernel-r3-verified-cleanup-receipt.json')
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def expected(row):return {k:row[k] for k in ('bytes','sha256','git_blob')}
def bound(path,git_path):
 b=path.read_bytes();assert ident(b)['git_blob']==spec['published_file_blobs'][git_path],git_path
 return b
delivery=pathlib.Path(spec['host_delivery'])
index=json.loads(bound(delivery/'parts/index.json',spec['host_prefix']+'parts/index.json'))
chunks=[]
for row in index['parts']:
 b=bound(delivery/'parts'/row['path'],spec['host_prefix']+'parts/'+row['path']);assert ident(b)==expected(row);chunks.append(b)
assert ident(b''.join(chunks))==index['archive']
manifest=json.loads(gzip.decompress(bound(delivery/'complete-manifest.json.gz',spec['host_prefix']+'complete-manifest.json.gz')))
targets=[];groups=[]
for label,name in spec['prune_groups'].items():
 root=pathlib.Path(name);wanted={row['path'][len(label)+1:]:row for row in manifest['files'] if row['path'].startswith(label+'/')}
 files=[p for p in root.rglob('*') if p.is_file()];assert all(not p.is_symlink() for p in root.rglob('*'))
 assert {p.relative_to(root).as_posix() for p in files}==set(wanted)
 for p in files:
  row=wanted[p.relative_to(root).as_posix()];assert ident(p.read_bytes())==expected(row) and oct(p.stat().st_mode&0o7777)==row['mode']
  targets.append(dict(local_path=str(p),archive_path=row['path'],**expected(row)))
 groups.append(dict(root=str(root),files=len(files),bytes=sum(row['bytes'] for row in wanted.values())))
part_groups=[]
for group in spec['duplicate_parts']:
 root=pathlib.Path(group['directory']);idx=group['index']
 if idx is None:idx=json.loads(bound(root/'index.json',group['prefix']+'index.json'))
 else:assert json.loads(bound(root/'index.json',group['prefix']+'index.json'))==idx
 full=[]
 for row in idx['parts']:
  p=root/row['path'];b=bound(p,group['prefix']+row['path']);assert ident(b)==expected(row);full.append(b)
  targets.append(dict(local_path=str(p),git_path=group['prefix']+row['path'],**expected(row)))
 assert ident(b''.join(full))==idx['archive']
 part_groups.append(dict(root=str(root),parts=len(idx['parts']),bytes=sum(x['bytes'] for x in idx['parts']),archive=idx['archive']))
record=dict(schema='heptakernel.git-verified-complete-r3-local-copy-pruning.v1',status='VERIFIED_BEFORE_PRUNING',commit=spec['commit'],tree=spec['tree'],host_archive=index['archive'],groups=groups,duplicate_parts=part_groups,verified_files=len(targets),verified_bytes=sum(x['bytes'] for x in targets),files=targets,remote_bytes_untouched=True,original_producers_untouched=True)
receipt.write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
for row in targets:pathlib.Path(row['local_path']).unlink()
for group in groups:
 root=pathlib.Path(group['root'])
 for p in sorted(root.rglob('*'),key=lambda x:len(x.parts),reverse=True):
  assert p.is_dir();p.rmdir()
 root.rmdir()
record.update(status='COMPLETE',removed_files=len(targets),removed_bytes=sum(x['bytes'] for x in targets))
receipt.write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:record[k] for k in ('status','removed_files','removed_bytes','groups','duplicate_parts','remote_bytes_untouched','original_producers_untouched')},sort_keys=True))
