import gzip,hashlib,io,json,lzma,os,shutil,tarfile
from pathlib import Path
SOURCE_COMMIT='1180d2538e5c0d992ab38027c7f4335956a01803'
BASE=Path('/dev/shm/kernel_gap_exec_image_plan_evidence3')
REPO=Path('/dev/shm/kernel_gap_exec_image_plan_repo2')
ARCHIVE=BASE/'1180d253-complete-local-qualification.tar.xz'
DURABLE=Path('/workspace/library-files/heptakernel-f5e805a347a4/exec-image-plan-qualification-local')
def identity(path):
    path=Path(path);digest=hashlib.sha256();count=0
    with path.open('rb') as stream:
        while chunk:=stream.read(1048576):digest.update(chunk);count+=len(chunk)
    return dict(path=str(path.resolve()),bytes=count,sha256=digest.hexdigest())
class HashWriter:
    def __init__(self):self.digest=hashlib.sha256();self.bytes=0
    def write(self,raw):self.digest.update(raw);self.bytes+=len(raw);return len(raw)
    def flush(self):pass
def encode_trace(stream):
    sink=HashWriter();plain=HashWriter();lines=0
    with gzip.GzipFile(filename='calls.jsonl.gz',fileobj=sink,mode='wb',compresslevel=6,mtime=0) as zipped:
        for line in stream:
            plain.write(line);zipped.write(line);zipped.flush();lines+=1
    return dict(bytes=sink.bytes,sha256=sink.digest.hexdigest(),
        plain_bytes=plain.bytes,plain_sha256=plain.digest.hexdigest(),lines=lines)
roots={'native':Path('/dev/shm/kernel_gap_exec_image_plan_native2'),
    'prepared':Path('/dev/shm/kernel_gap_exec_image_plan_prepared3'),
    'host':Path('/dev/shm/kernel_gap_exec_image_plan_host3'),
    'ci':REPO/'build/exec-image-plan-ci'}
assert json.loads((roots['host']/'report.json').read_bytes())['status']=='PASS'
entries={}
for prefix,root in roots.items():
    for path in sorted(root.rglob('*')):
        if path.is_file():entries[prefix+'/'+str(path.relative_to(root))]=identity(path)
for name in ('local_ci_receipt.py','local-receipt-report.json','exact-ci-receipt-assertions.py','exact-ci-receipt-stdout.txt','archive_local_evidence.py'):
    entries['local/'+name]=identity(BASE/name)
source_files=('.github/workflows/native-hia-exec-image-plan.yml','src/disk_init_exec_image_plan.hepta',
    'compatibility/disk-init-exec-image-plan-abi.json','tests/disk_init_exec_image_plan_build_support.py',
    'tests/test_disk_init_exec_image_plan.py','docs/native-disk-init-exec-image-plan.md',
    'docs/native-disk-init-exec-image-plan-host.md')
for name in source_files:entries['source/'+name]=identity(REPO/name)
trace_name='host/calls.jsonl.gz';trace=entries[trace_name]
with gzip.open(trace['path'],'rb') as stream:representation=encode_trace(stream)
assert representation['bytes']==trace['bytes'] and representation['sha256']==trace['sha256']
assert representation['lines']==3336
manifest=dict(schema='heptakernel.exec-image-plan-archive-inputs.v1',source_commit=SOURCE_COMMIT,
    original_files=entries,trace_storage=dict(original_member=trace_name,stored_member='host/calls.jsonl',
        gzip_filename='calls.jsonl.gz',compresslevel=6,mtime=0,flush_after_each_jsonl_record=True,
        exact_gzip_reencoding_verified=representation),native_entries_added=0,guest_entries_added=0)
manifest_bytes=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
print(json.dumps(dict(stage='gzip-roundtrip',original_bytes=trace['bytes'],
    plain_bytes=representation['plain_bytes'],original_files=len(entries),status='PASS')),flush=True)
def tar_info(name,size):
    row=tarfile.TarInfo(name);row.size=size;row.mode=0o644;row.uid=row.gid=0;row.mtime=0;return row
with lzma.open(ARCHIVE,'wb',preset=6) as compressed,tarfile.open(fileobj=compressed,mode='w|') as archive:
    archive.addfile(tar_info('ARCHIVE_MANIFEST.json',len(manifest_bytes)),io.BytesIO(manifest_bytes))
    for name,row in sorted(entries.items()):
        if name==trace_name:
            with gzip.open(row['path'],'rb') as stream:
                archive.addfile(tar_info('host/calls.jsonl',representation['plain_bytes']),stream)
        else:
            with open(row['path'],'rb') as stream:archive.addfile(tar_info(name,row['bytes']),stream)
archive_id=identity(ARCHIVE)
print(json.dumps(dict(stage='compressed',**archive_id)),flush=True)
seen=set();total=0;reencoded=None
with lzma.open(ARCHIVE,'rb') as compressed,tarfile.open(fileobj=compressed,mode='r|') as archive:
    for member in archive:
        assert member.isfile() and member.name not in seen
        seen.add(member.name);stream=archive.extractfile(member);assert stream is not None
        if member.name=='ARCHIVE_MANIFEST.json':
            assert stream.read()==manifest_bytes
        elif member.name=='host/calls.jsonl':
            reencoded=encode_trace(stream);assert reencoded==representation
            total+=trace['bytes']
        else:
            expected=entries[member.name];digest=HashWriter()
            while chunk:=stream.read(1048576):digest.write(chunk)
            assert digest.bytes==expected['bytes'] and digest.digest.hexdigest()==expected['sha256'],member.name
            total+=digest.bytes
expected_members=(set(entries)-{trace_name})|{'host/calls.jsonl','ARCHIVE_MANIFEST.json'}
assert seen==expected_members and reencoded==representation
assert total==sum(row['bytes'] for row in entries.values())
for row in entries.values():assert identity(row['path'])==row
assert identity(ARCHIVE)==archive_id
result=dict(schema='heptakernel.exec-image-plan-archive.v1',status='VERIFIED',source_commit=SOURCE_COMMIT,
    archive=archive_id,original_files=entries,archive_member_count=len(seen),
    original_file_bytes=total,all_original_members_exact_sha256_roundtrip=True,
    trace_storage=manifest['trace_storage'],trace_stored_decoded_but_reencoded_to_exact_original_gzip=True,
    native_entries_added=0,guest_entries_added=0,durable_copy_verified=False)
DURABLE.mkdir(parents=True,exist_ok=True)
free=shutil.disk_usage(DURABLE).free
result['durable_available_bytes_before_copy']=free
if free>=archive_id['bytes']+2*1024*1024:
    target=DURABLE/ARCHIVE.name;temporary=DURABLE/(ARCHIVE.name+'.partial')
    assert not target.exists() and not temporary.exists()
    shutil.copyfile(ARCHIVE,temporary)
    copied=identity(temporary)
    assert copied['bytes']==archive_id['bytes'] and copied['sha256']==archive_id['sha256']
    temporary.replace(target)
    durable=identity(target)
    assert durable['bytes']==archive_id['bytes'] and durable['sha256']==archive_id['sha256']
    result.update(status='PASS',durable_archive=durable,durable_copy_verified=True)
    (DURABLE/'archive-manifest.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    shutil.copyfile(BASE/'local-receipt-report.json',DURABLE/'local-receipt-report.json')
else:
    result['durability_pending_reason']='insufficient free bytes for this verified archive and 2MiB reserve'
(BASE/'archive-manifest.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:result[k] for k in ('status','archive','archive_member_count','original_file_bytes','durable_copy_verified')}),flush=True)
