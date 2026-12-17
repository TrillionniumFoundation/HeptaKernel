#!/usr/bin/env python3
"""Package already completed static observations; execute no analyzed program."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

BASE=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
WORK=BASE/'task-owner-stack-work'
OUT=WORK/'delivery'
PREFIX='validation/task-owner-component-stack-8180-20261216'


def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    assert path.read_bytes()==raw


def main():
    assert not OUT.exists();OUT.mkdir(parents=True)
    originals={};report_paths=[];final_reports=[]
    for kind in ('start','guard'):
        for revision in ('01','02'):
            path=BASE/('task-owner-'+kind+'-component-stack-'+revision)/'report.json'
            raw=path.read_bytes();report=json.loads(raw);assert report['status']=='PASS'
            report_paths.append(path);originals[str(path)]=identity(raw)
            for name,row in report['input_and_saved_output_identities'].items():
                # The original observer was moved, unchanged, to a retained
                # history path. The final report records both identities.
                if name.endswith('/task-owner-stack-work/tools/check_disk_init_task_owner_component_stack.py') and row['git_blob']=='559c2901dc037f5dd8747aebef6790f212d57f90':
                    name=str(WORK/'history/original-observer-559c2901.py')
                wanted={k:row[k] for k in ('bytes','sha256','git_blob')}
                assert name not in originals or originals[name]==wanted
                originals[name]=wanted
            if revision=='02':
                final_reports.append(dict(component=kind,identity=identity(raw)))
    direct=[('tools/check_disk_init_task_owner_component_stack.py',WORK/'tools/check_disk_init_task_owner_component_stack.py'),
        ('docs/disk-init-task-owner-component-stack.md',WORK/'docs/disk-init-task-owner-component-stack.md'),
        (PREFIX+'/replay-comparison.json',WORK/'replay-comparison.json'),
        (PREFIX+'/history/original-observer-559c2901.py',WORK/'history/original-observer-559c2901.py'),
        (PREFIX+'/export_task_owner_stack_evidence.py',Path(__file__))]
    for path in report_paths:
        direct.append((PREFIX+'/'+path.parent.name+'/report.json',path))
    for _,path in direct:
        raw=path.read_bytes();name=str(path.resolve());actual=identity(raw)
        assert name not in originals or originals[name]==actual
        originals[name]=actual
    contents={};members=[]
    for name,wanted in sorted(originals.items()):
        path=Path(name);assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes();assert identity(raw)==wanted
        entry='raw/'+wanted['sha256'];assert entry not in contents or contents[entry]==raw
        contents[entry]=raw;members.append(dict(original_path=name,archive_member=entry,**wanted))
    custody=dict(schema='heptakernel.raw-custody-archive.v1',raw_json_reserialized=False,
        original_file_paths=len(members),unique_raw_members=len(contents),members=members,
        observation_source_relocation=dict(original_source_blob='559c2901dc037f5dd8747aebef6790f212d57f90',
            stored_unchanged_at=str(WORK/'history/original-observer-559c2901.py')),
        scope='Complete actual file ledgers from both original and replayed component-stack reports; original JSON bytes preserved.')
    custody_raw=(json.dumps(custody,indent=2,sort_keys=True)+'\n').encode()
    archive=OUT/'evidence.tar.gz'
    with archive.open('xb') as stream:
        with gzip.GzipFile(filename='',mode='wb',fileobj=stream,mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode='w|',format=tarfile.USTAR_FORMAT) as tar:
                for name,raw in [('custody-manifest.json',custody_raw)]+sorted(contents.items()):
                    item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o600
                    item.uid=item.gid=item.mtime=0;item.uname=item.gname='';tar.addfile(item,io.BytesIO(raw))
    archive_raw=archive.read_bytes();seen=set()
    with tarfile.open(fileobj=io.BytesIO(archive_raw),mode='r:gz') as tar:
        for item in tar:
            assert item.isfile() and item.name not in seen;seen.add(item.name)
            raw=tar.extractfile(item).read()
            assert raw==(custody_raw if item.name=='custody-manifest.json' else contents[item.name])
    assert seen==set(contents)|{'custody-manifest.json'}
    for name,wanted in originals.items():assert identity(Path(name).read_bytes())==wanted
    entries=[];parts=[];recovered=[]
    for index,start in enumerate(range(0,len(archive_raw),512*1024)):
        chunk=archive_raw[start:start+512*1024];raw=base64.b64encode(chunk)+b'\n'
        path=OUT/'parts'/('evidence.tar.gz.part-%04d.b64'%index);write(path,raw)
        decoded=base64.b64decode(path.read_bytes());assert decoded==chunk;recovered.append(decoded)
        row=identity(raw);entry=dict(path=PREFIX+'/parts/'+path.name,local_path=str(path),mode='100644',type='blob',sha=row['git_blob'],bytes=row['bytes'],sha256=row['sha256'])
        entries.append(entry);parts.append(dict(**entry,raw_archive_offset=start,raw_chunk=identity(chunk)))
    assert b''.join(recovered)==archive_raw
    descriptor=dict(schema='heptakernel.task-owner-stack-raw-export.v1',status='LOCAL_FULL_BYTE_READBACK_PASS',
        archive=identity(archive_raw),parts=parts,members=members,raw_json_reserialized=False,
        unique_archive_members=len(seen),original_file_paths=len(originals),all_original_files_reread=True,
        all_archive_members_full_bytes_compared=True,archive_reconstruction_full_bytes_compared=True,
        restore='Order parts by raw_archive_offset, base64-decode and concatenate, check archive byte/SHA256/Git identity, read regular tar members and custody-manifest.json. Never parse/reserialize original JSON to restore it.')
    descriptor_path=OUT/'archive-manifest.json';write(descriptor_path,(json.dumps(descriptor,indent=2,sort_keys=True)+'\n').encode());direct.append((PREFIX+'/archive-manifest.json',descriptor_path))
    for dest,path in direct:
        row=identity(path.read_bytes());entries.append(dict(path=dest,local_path=str(path),mode='100644',type='blob',sha=row['git_blob'],bytes=row['bytes'],sha256=row['sha256']))
    manifest=dict(schema='heptakernel.task-owner-component-stack-delivery.v1',status='FROZEN_LOCAL_READBACK_PASS',
        manifest_repository_path=PREFIX+'/manifest.json',entries=entries,archive=identity(archive_raw),
        raw_final_reports=final_reports,original_observations_preserved=True,complete_path_and_stack_records_equal_after_coverage_flag_fix=True,
        actual_readonly_objdump_processes=2,replay_objdump_processes=0,compiler_invocations=0,linker_invocations=0,
        subject_entries=0,source_interpreter_entries=0,library_loads=0,guest_executions=0,
        original_Analyzer_and_policy_changed=False,current_task_authority_established=False,
        whole_runtime_stack_qualified=False,raw_json_reserialized=False,refs_updated=0)
    path=OUT/'manifest.json';write(path,(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode())
    print(json.dumps(dict(manifest=str(path),identity=identity(path.read_bytes()),archive=identity(archive_raw),parts=len(parts),entries=len(entries)+1,paths=len(originals),archive_members=len(seen)),sort_keys=True))


if __name__=='__main__':
    main()
