import gzip,hashlib,io,json,shutil,tarfile
from pathlib import Path
BASE=Path('/dev/shm/kernel_gap_exec_image_plan_evidence3')
REPO=Path('/dev/shm/kernel_gap_exec_image_plan_repo2')
TARGET='1180d2538e5c0d992ab38027c7f4335956a01803'
ARCHIVE=BASE/'1180d253-verbatim-local-qualification.tar.gz'
DURABLE=Path('/workspace/library-files/heptakernel-f5e805a347a4/exec-image-plan-qualification-local')
def identity(path):
    path=Path(path);digest=hashlib.sha256();count=0
    with path.open('rb') as stream:
        while chunk:=stream.read(1048576):digest.update(chunk);count+=len(chunk)
    return dict(path=str(path.resolve()),bytes=count,sha256=digest.hexdigest())
entries={}
roots={'native':Path('/dev/shm/kernel_gap_exec_image_plan_native2'),
       'prepared':Path('/dev/shm/kernel_gap_exec_image_plan_prepared3'),
       'host':Path('/dev/shm/kernel_gap_exec_image_plan_host3'),
       'ci':REPO/'build/exec-image-plan-ci'}
assert json.loads((roots['host']/'report.json').read_bytes())['status']=='PASS'
for prefix,root in roots.items():
    for path in sorted(root.rglob('*')):
        if path.is_file():entries[prefix+'/'+str(path.relative_to(root))]=identity(path)
for name in ('local_ci_receipt.py','local-receipt-report.json','exact-ci-receipt-assertions.py',
             'exact-ci-receipt-stdout.txt','archive_verbatim_evidence.py'):
    entries['local/'+name]=identity(BASE/name)
for name in ('.github/workflows/native-hia-exec-image-plan.yml','src/disk_init_exec_image_plan.hepta',
    'compatibility/disk-init-exec-image-plan-abi.json','tests/disk_init_exec_image_plan_build_support.py',
    'tests/test_disk_init_exec_image_plan.py','docs/native-disk-init-exec-image-plan.md',
    'docs/native-disk-init-exec-image-plan-host.md'):
    entries['source/'+name]=identity(REPO/name)
manifest=dict(schema='heptakernel.exec-image-plan-verbatim-archive-inputs.v1',
    source_commit=TARGET,original_files=entries,all_original_files_stored_verbatim=True,
    native_entries_added=0,guest_entries_added=0)
raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
def info(name,size):
    row=tarfile.TarInfo(name);row.size=size;row.mode=0o644;row.mtime=0;row.uid=row.gid=0;return row
with ARCHIVE.open('wb') as file,gzip.GzipFile(filename=ARCHIVE.name,fileobj=file,mode='wb',mtime=0,compresslevel=1) as zipped,tarfile.open(fileobj=zipped,mode='w|') as archive:
    archive.addfile(info('ARCHIVE_MANIFEST.json',len(raw)),io.BytesIO(raw))
    for name,row in sorted(entries.items()):
        with open(row['path'],'rb') as stream:archive.addfile(info(name,row['bytes']),stream)
sealed=identity(ARCHIVE);seen=set();total=0
print(json.dumps(dict(stage='verbatim-compressed',**sealed)),flush=True)
with gzip.open(ARCHIVE,'rb') as zipped,tarfile.open(fileobj=zipped,mode='r|') as archive:
    for member in archive:
        assert member.isfile() and member.name not in seen;seen.add(member.name)
        stream=archive.extractfile(member);assert stream is not None
        if member.name=='ARCHIVE_MANIFEST.json':assert stream.read()==raw;continue
        expected=entries[member.name];digest=hashlib.sha256();count=0
        while chunk:=stream.read(1048576):digest.update(chunk);count+=len(chunk)
        assert count==expected['bytes'] and digest.hexdigest()==expected['sha256'],member.name
        total+=count
assert seen==set(entries)|{'ARCHIVE_MANIFEST.json'}
assert total==sum(row['bytes'] for row in entries.values())
assert identity(ARCHIVE)==sealed
for row in entries.values():assert identity(row['path'])==row
DURABLE.mkdir(parents=True,exist_ok=True)
assert shutil.disk_usage(DURABLE).free>sealed['bytes']+2*1024*1024
target=DURABLE/ARCHIVE.name;temporary=DURABLE/(ARCHIVE.name+'.partial')
assert not target.exists() and not temporary.exists()
shutil.copyfile(ARCHIVE,temporary)
copy=identity(temporary)
assert copy['sha256']==sealed['sha256'] and copy['bytes']==sealed['bytes']
temporary.replace(target)
durable=identity(target);assert durable['sha256']==sealed['sha256'] and durable['bytes']==sealed['bytes']
result=dict(schema='heptakernel.exec-image-plan-verbatim-archive.v1',status='PASS',
    source_commit=TARGET,archive=sealed,durable_archive=durable,durable_copy_verified=True,
    archive_member_count=len(seen),original_file_count=len(entries),original_file_bytes=total,
    all_original_files_stored_verbatim=True,all_members_sha256_roundtrip=True,
    all_original_files_reread_unchanged=True,original_files=entries,
    native_entries_added=0,guest_entries_added=0)
for directory in (BASE,DURABLE):
    (directory/'verbatim-archive-manifest.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:result[k] for k in ('status','durable_archive','archive_member_count','original_file_count','original_file_bytes','all_original_files_stored_verbatim','all_members_sha256_roundtrip')}),flush=True)
