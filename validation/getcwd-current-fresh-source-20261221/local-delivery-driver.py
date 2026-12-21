import gzip,hashlib,json,lzma,pathlib,subprocess,sys,tarfile,time
root=pathlib.Path('/tmp/heptakernel-279157f5dc56/delivery-fresh102-r1')
args=pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\0')
(root/'local-delivery-driver.py').write_bytes(args[args.index(b'-c')+1])
def put(name,value):
 p=root/name
 with p.open('xb') as f:f.write((json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n').encode())
def ident(path):
 h=hashlib.sha256();n=0
 with path.open('rb') as f:
  while b:=f.read(1048576):h.update(b);n+=len(b)
 return dict(path=str(path),bytes=n,sha256=h.hexdigest())
report=json.loads((root/'report.json').read_bytes())
archive=root/'fresh-current102-source-transport-evidence.tar.xz'
assert ident(archive)['sha256']==report['archive']['sha256'] and archive.stat().st_size==report['archive']['bytes']
manifest=root/'manifest.json';seen=False
with tarfile.open(archive,mode='r|xz') as tar:
 for member in tar:
  if member.name!='manifest.json':continue
  assert not seen and member.isfile() and member.size==report['manifest']['bytes']
  seen=True
  with manifest.open('xb') as dest:
   source=tar.extractfile(member)
   while chunk:=source.read(1048576):dest.write(chunk)
assert seen and ident(manifest)['sha256']==report['manifest']['sha256']
validator=root/'verify_archive.py'
assert ident(validator)['sha256']==report['verifier']['sha256']
argv=[sys.executable,'-I','-S','-B',str(validator),'--archive',str(archive),'--manifest',str(manifest),
 '--expected-manifest-sha256',report['manifest']['sha256'],'--expected-archive-sha256',report['archive']['sha256']]
command=dict(argv=argv,cwd=str(root),started_monotonic_ns=time.monotonic_ns(),validator=ident(validator),archive=ident(archive),manifest=ident(manifest))
put('local-readback.command.json',command)
with (root/'local-readback.stdout').open('xb') as stdout,(root/'local-readback.stderr').open('xb') as stderr:
 result=subprocess.run(argv,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=600,check=False)
status=dict(exit_code=result.returncode,finished_monotonic_ns=time.monotonic_ns(),stdout=ident(root/'local-readback.stdout'),stderr=ident(root/'local-readback.stderr'))
put('local-readback.status.json',status)
assert result.returncode==0,status
readback=json.loads((root/'local-readback.stdout').read_bytes())
assert readback['status']=='PASS' and readback['members']==25730
assert readback['tar_bytes']==report['tar_stream']['tar_bytes'] and readback['tar_sha256']==report['tar_stream']['tar_sha256']
assert readback['fresh_guest_executions']==readback['fresh_compiler_invocations']==0 and readback['native_oracle_reexecuted'] is False
assert readback['external_tool_archives_checked'] is False
put('local-readback.json',readback)
parts=json.loads((root/'archive-parts.json').read_bytes())
directory=root/'parts';directory.mkdir(exist_ok=False)
combined=hashlib.sha256();total=0;part_blobs=[]
with archive.open('rb') as stream:
 for expected in parts['parts']:
  data=stream.read(parts['chunk_bytes']);p=directory/pathlib.Path(expected['path']).name
  assert len(data)==expected['bytes'] and hashlib.sha256(data).hexdigest()==expected['sha256']
  with p.open('xb') as out:out.write(data)
  combined.update(data);total+=len(data)
  git=subprocess.run(['git','hash-object','--no-filters',str(p)],capture_output=True,text=True,check=True).stdout.strip()
  independent=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
  assert git==independent
  part_blobs.append(dict(relative_path=str(p.relative_to(root)),**ident(p),git_blob_sha=git,index=expected['index']))
 assert stream.read(1)==b''
assert total==report['archive']['bytes'] and combined.hexdigest()==report['archive']['sha256']
chunk_records=[json.loads(line) for line in (root/'chunk-readback.jsonl').read_bytes().splitlines()]
assert len(chunk_records)==284
offset=0;version=chunk_records[0]['version']
for n,row in enumerate(chunk_records):
 assert row['offset']==offset and row['version']==version and row['host']=='rog'
 assert row['chunk_sha256']==row['local_chunk_sha256']
 assert row['requested_expected_version']==(None if n==0 else version)
 offset=row['next_offset']
assert offset==total and chunk_records[-1]['eof'] is True
with (root/'chunk-readback.jsonl.gz').open('xb') as f:
 with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write((root/'chunk-readback.jsonl').read_bytes())
receipt=dict(schema='heptakernel.fresh-current102-local-delivery.v1',status='PASS',
 archive=ident(archive),manifest=ident(manifest),validator=ident(validator),local_readback=ident(root/'local-readback.json'),
 source_version=version,chunks=284,full_source_version_pinned=True,per_chunk_and_whole_hashes_verified=True,
 local_archive_members_verified=readback['members'],uncompressed_tar=report['tar_stream'],
 external_tool_archives_rechecked_locally=False,external_tool_archives_checked_by_remote_package=True,
 raw_manifest_in_archive=True,parts=part_blobs,chunk_receipts=ident(root/'chunk-readback.jsonl.gz'),
 initial_local_receiver_failure='plain-pipe stdin closed immediately; zero bytes; retained without overwriting',
 fresh_compiler_invocations=0,fresh_guest_executions=0,native_oracle_reexecuted=False,github_ref_updated=False,full_linux_acceptance='HOLD')
put('local-delivery-receipt.json',receipt)
base=['README.md','verify_archive.py','report.json','readback.json','archive-parts.json','inventory-summary.json',
 'package-terminal.json','package.stdout.txt','package.stderr.txt','publication-files.json',
 'download-receipt.json','metadata-download-receipt.json','local-readback.command.json','local-readback.stdout',
 'local-readback.stderr','local-readback.status.json','local-readback.json','local-delivery-receipt.json','chunk-readback.jsonl.gz']
files=[]
for name in base:
 p=root/name
 git=subprocess.run(['git','hash-object','--no-filters',str(p)],capture_output=True,text=True,check=True).stdout.strip()
 files.append(dict(relative_path=name,**ident(p),git_blob_sha=git))
files.extend(part_blobs)
blob_manifest=dict(schema='heptakernel.source-blob-manifest.v1',status='LOCAL_IDENTITIES_VERIFIED',
 files=files,full_archive_retained=str(archive),full_manifest_retained=str(manifest),
 full_archive_and_manifest_not_duplicated_in_git=True,github_blobs_created=False,github_ref_updated=False)
put('source-blob-manifest.json',blob_manifest)
print(json.dumps({'status':'PASS','root':str(root),'members':readback['members'],'archive':ident(archive),
 'manifest':ident(manifest),'local_readback':ident(root/'local-readback.json'),
 'local_delivery':ident(root/'local-delivery-receipt.json'),'source_blob_manifest':ident(root/'source-blob-manifest.json'),
 'parts':part_blobs},sort_keys=True))
