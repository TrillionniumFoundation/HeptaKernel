import pathlib,hashlib,json,gzip,tarfile
BASE=pathlib.Path('/workspace/scratch/f5e805a347a4')
ARCHIVE=pathlib.Path('/tmp/heptakernel-request-9ec4739d-complete-failure.tar.xz')
DELIVERY=pathlib.Path('/tmp/heptakernel-request-9ec-delivery')
COMMAND=BASE/'root-transfer/request-fixed-local-command'
DELIVERY.mkdir(exist_ok=False);(DELIVERY/'parts').mkdir()
def identity(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
with tarfile.open(ARCHIVE,'r:xz') as tar:
 mb=tar.extractfile('MANIFEST.json').read();manifest=json.loads(mb)
 expected={r['path']:r for r in manifest['files']}
forcheck={}
with tarfile.open(ARCHIVE,'r:xz') as tar:
 for m in tar:
  assert m.isfile();b=tar.extractfile(m).read()
  if m.name=='MANIFEST.json':assert b==mb;continue
  row=expected[m.name];got=identity(b);assert got=={k:row[k] for k in ('bytes','sha256','git_blob')};assert m.mode==int(row['mode'],8)
  forcheck[m.name]=got
assert set(forcheck)==set(expected)
raw=ARCHIVE.read_bytes();parts=[]
for i,off in enumerate(range(0,len(raw),524288)):
 b=raw[off:off+524288];name='parts/original-failure.part-%04d.bin'%i;(DELIVERY/name).write_bytes(b);parts.append(dict(index=i,path=name,**identity(b)))
assert b''.join((DELIVERY/r['path']).read_bytes() for r in parts)==raw
index=dict(schema='heptakernel.ordered-complete-archive-parts.v1',archive=identity(raw),part_count=len(parts),parts=parts,source_candidate=manifest['source_candidate'],original_payload_files=len(forcheck),original_payload_bytes=sum(r['bytes'] for r in forcheck.values()),complete_tar_readback_verified=True,complete_ordered_part_reassembly_verified=True)
(DELIVERY/'parts/index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
(DELIVERY/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
for name in ('command.json','stdout.txt','stderr.txt','materialization-overlay.json','native-report.json','standalone-stack.json','root-static-diagnostic.json'):(DELIVERY/name).write_bytes((COMMAND/name).read_bytes())
recovery=dict(schema='heptakernel.request-local-failure-delivery-recovery.v1',original_archive_complete_before_delivery_failure=True,first_delivery_status='FAIL',first_delivery_error='OSError errno 28 while writing the first part to the workspace',observed_partial_parts=1,observed_partial_bytes=0,only_exact_archive_prefix_partial_files_removed=True,original_archive_unchanged=True,all_original_members_reread=True,second_delivery_status='PASS',additional_compilers=0,additional_subject_calls=0,additional_guest_entries=0)
(DELIVERY/'delivery-recovery.json').write_text(json.dumps(recovery,indent=2,sort_keys=True)+'\n')
files=[]
for p in sorted(DELIVERY.rglob('*')):
 if p.is_file():files.append(dict(path='validation/default-task-domain-vm-request-local-static-9ec4739d-failure/'+str(p.relative_to(DELIVERY)),local_path=str(p),**identity(p.read_bytes())))
out=dict(archive=index,file_count=len(files),total_bytes=sum(r['bytes'] for r in files),files=files)
pathlib.Path('/tmp/request-9ec-complete-delivery.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(archive=index['archive'],parts=len(parts),payload_files=len(forcheck),payload_bytes=index['original_payload_bytes'],delivery_files=len(files),delivery_bytes=out['total_bytes'])))
