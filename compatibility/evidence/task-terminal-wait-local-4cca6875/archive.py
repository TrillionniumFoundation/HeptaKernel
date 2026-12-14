from pathlib import Path
import gzip,hashlib,io,json,os,shutil,tarfile,time
ROOT=Path('/dev/shm/kernel_gap_terminal_wait_repo2')
WORK=Path('/dev/shm/kernel_gap_terminal_wait_archive')
WORK.mkdir(exist_ok=False)
DEST=Path('/workspace/library-files/heptakernel-f5e805a347a4/task-terminal-wait-local')
DEST.mkdir(parents=True,exist_ok=True)
CACHE=Path('/workspace/library-files/heptakernel-f5e805a347a4/runtime96-build')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1<<20),b''):h.update(chunk)
    return h.hexdigest()
groups={
    'prepared':Path('/dev/shm/kernel_gap_terminal_wait_prepared'),
    'native':Path('/dev/shm/kernel_gap_terminal_wait_native3'),
    'host':Path('/dev/shm/kernel_gap_terminal_wait_host'),
    'receipt':Path('/dev/shm/kernel_gap_terminal_wait_receipt'),
    'ci-assertions':ROOT/'build/task-terminal-wait-ci',
    'authoring-first-refusal':Path('/dev/shm/kernel_gap_terminal_wait_native'),
    'authoring-compile-diagnostics':Path('/dev/shm/kernel_gap_terminal_wait_compile_diagnostic'),
    'earlier-compiled-no-host-credit':Path('/dev/shm/kernel_gap_terminal_wait_native2')}
for name in ('core','kernel','views','subviews','disjoint'):
    groups['released-compilers/'+name]=CACHE/('ext2-syscall-'+name+'-compiler')
files=[]
for prefix,directory in groups.items():
    assert directory.is_dir(),directory
    for path in sorted(directory.rglob('*')):
        assert not path.is_symlink(),path
        if path.is_file():files.append((prefix+'/'+str(path.relative_to(directory)),path))
paths=['.github/workflows/native-hia-task-terminal-wait.yml','src/task_terminal_wait.hepta',
    'compatibility/task-terminal-wait-abi.json','tests/task_terminal_wait_build_support.py',
    'tests/test_task_terminal_wait.py','docs/native-task-terminal-wait.md','docs/native-task-terminal-wait-host.md']
files.extend(('source/'+name,ROOT/name) for name in paths)
assert len({name for name,path in files})==len(files)
rows=[]
for name,path in sorted(files):
    stat=path.stat();rows.append(dict(member=name,source=str(path.resolve()),bytes=stat.st_size,
        sha256=file_sha(path),mode=stat.st_mode&0o777))
manifest=dict(schema='heptakernel.task-terminal-wait-local-archive.v1',
    source_commit='4cca68750f098082157d29f19d75b9c10f242714',
    verbatim_members=True,qualification_scope='local normal-buffer owner only',
    files=rows,total_files=len(rows),total_bytes=sum(row['bytes'] for row in rows),
    archived_compilers_are_existing_released_outputs=True,
    earlier_refusal_and_diagnostics_separate_not_credited=True,
    original_object_and_all_source_control_objects_preserved=True,
    actual_component_entry_calls=5678,archive_native_calls_added=0,
    runtime_qualified=False,default_wait4_supported=False,full_linux_acceptance='HOLD')
payload=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
(WORK/'archive-manifest.json').write_bytes(payload)
archive=WORK/'4cca6875-complete-local-qualification.tar.gz'
with archive.open('wb') as out,gzip.GzipFile(filename='',mode='wb',fileobj=out,mtime=0,compresslevel=6) as zipout,tarfile.open(fileobj=zipout,mode='w|') as tf:
    for row in rows:
        path=Path(row['source']);raw=path.read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        info=tarfile.TarInfo(row['member']);info.size=len(raw);info.mode=row['mode'];info.mtime=0
        tf.addfile(info,io.BytesIO(raw))
    info=tarfile.TarInfo('archive-manifest.json');info.size=len(payload);info.mode=0o644;info.mtime=0
    tf.addfile(info,io.BytesIO(payload))
expected={row['member']:row for row in rows};seen=set()
with tarfile.open(archive,'r:gz') as tf:
    for member in tf:
        assert member.isfile() and member.name not in seen
        seen.add(member.name);raw=tf.extractfile(member).read()
        if member.name=='archive-manifest.json':assert raw==payload
        else:
            row=expected[member.name];assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
assert seen==set(expected)|{'archive-manifest.json'}
for row in rows:
    path=Path(row['source']);assert path.stat().st_size==row['bytes'] and file_sha(path)==row['sha256']
digest=file_sha(archive);size=archive.stat().st_size
assert shutil.disk_usage(DEST).free>size+64*1024*1024
target=DEST/archive.name;assert not target.exists()
shutil.copyfile(archive,target)
with target.open('rb') as stream:os.fsync(stream.fileno())
assert target.stat().st_size==size and file_sha(target)==digest
shutil.copyfile(WORK/'archive-manifest.json',DEST/'archive-manifest.json')
assert (DEST/'archive-manifest.json').read_bytes()==payload
report=dict(schema='heptakernel.task-terminal-wait-local-archive-verification.v1',status='PASS',
    source_commit=manifest['source_commit'],archive=str(target),archive_bytes=size,archive_sha256=digest,
    manifest_sha256=sha(payload),verbatim_source_files=len(rows),
    verbatim_source_bytes=manifest['total_bytes'],archive_members=len(seen),
    every_archive_member_roundtrip_sha256=True,all_original_inputs_reread_unchanged=True,
    durable_copy_full_sha256_verified=True,native_calls_added=0,guest_executions=0,
    source_commit_files_preserved=True,original_files_deleted=0,
    failed_authoring_artifacts_are_not_qualification=True)
(WORK/'archive-verification.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
(DEST/'archive-verification.json').write_bytes((WORK/'archive-verification.json').read_bytes())
print(json.dumps(report),flush=True)
