#!/usr/bin/env python3
"""Package existing analysis bytes; no subject, checker, compiler or tool execution."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

BASE=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
WORK=BASE/'shared-frame-stack-work'
OUT=WORK/'delivery'
PREFIX='validation/shared-frame-component-stack-8180-20261216'


def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def exact_write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    assert path.read_bytes()==raw


def main():
    assert not OUT.exists();OUT.mkdir(parents=True)
    report_path=BASE/'shared-frame-component-stack-03/report.json'
    report_raw=report_path.read_bytes()
    assert identity(report_raw)['git_blob']=='ab6bac2a7a89a1aa52b5d5bfac596d312bc9be7f'
    report=json.loads(report_raw)
    originals={path:{k:row[k] for k in ('bytes','sha256','git_blob')}
               for path,row in report['input_and_saved_output_identities'].items()}
    assert len(originals)==113
    additions=[report_path,WORK/'docs/disk-init-shared-frame-component-stack.md',WORK/'summary.json',
        WORK/'tools/inspect_disk_init_shared_frame_text.py',
        WORK/'history/first-reader-PC32-expectation.py',
        WORK/'history/second-reader-whole-text-control-scan.py',
        BASE/'shared-frame-component-stack-01/report.json',
        BASE/'shared-frame-component-stack-02/report.json',Path(__file__)]
    for path in additions:
        raw=path.read_bytes();key=str(path.resolve());row=identity(raw)
        assert key not in originals or originals[key]==row
        originals[key]=row
    contents={};members=[]
    for name,wanted in sorted(originals.items()):
        path=Path(name);assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes();actual=identity(raw);assert actual==wanted
        member='raw/'+actual['sha256']
        assert member not in contents or contents[member]==raw
        contents[member]=raw
        members.append(dict(original_path=name,archive_member=member,**actual))
    custody=dict(schema='heptakernel.raw-custody-archive.v1',raw_json_reserialized=False,
        raw_report=identity(report_raw),paths=len(members),unique_raw_members=len(contents),members=members,
        file_source='Exact successful 113-file final ledger plus original raw report, documentation, summaries and preserved failed-driver histories.',
        archive_effect='Byte packaging and compression only; no analysis or native operation rerun.')
    custody_raw=(json.dumps(custody,indent=2,sort_keys=True)+'\n').encode()
    archive=OUT/'evidence.tar.gz'
    with archive.open('xb') as raw_stream:
        with gzip.GzipFile(filename='',mode='wb',fileobj=raw_stream,mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode='w|',format=tarfile.USTAR_FORMAT) as tar:
                for name,raw in [('custody-manifest.json',custody_raw)]+sorted(contents.items()):
                    item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o600
                    item.uid=item.gid=item.mtime=0;item.uname=item.gname=''
                    tar.addfile(item,io.BytesIO(raw))
    archive_raw=archive.read_bytes();seen={}
    with tarfile.open(fileobj=io.BytesIO(archive_raw),mode='r:gz') as tar:
        for item in tar:
            assert item.isfile() and item.name not in seen
            raw=tar.extractfile(item).read();seen[item.name]=identity(raw)
            assert raw==(custody_raw if item.name=='custody-manifest.json' else contents[item.name])
    assert set(seen)==set(contents)|{'custody-manifest.json'}
    # Re-read every original path after compression and full-member verification.
    for name,wanted in originals.items():
        assert identity(Path(name).read_bytes())==wanted
    parts=[];recovered=[]
    for index,start in enumerate(range(0,len(archive_raw),512*1024)):
        chunk=archive_raw[start:start+512*1024];encoded=base64.b64encode(chunk)+b'\n'
        path=OUT/'parts'/('evidence.tar.gz.part-%04d.b64'%index);exact_write(path,encoded)
        decoded=base64.b64decode(path.read_bytes(),validate=False);assert decoded==chunk;recovered.append(decoded)
        parts.append(dict(path=PREFIX+'/parts/'+path.name,local_path=str(path),mode='100644',type='blob',
            sha=identity(encoded)['git_blob'],bytes=len(encoded),sha256=identity(encoded)['sha256'],
            raw_archive_offset=start,raw_archive_chunk=identity(chunk),encoding='base64 with final LF'))
    assert b''.join(recovered)==archive_raw
    descriptor=dict(schema='heptakernel.shared-frame-stack-raw-export.v1',status='LOCAL_ALL_BYTE_READBACK_PASS',
        archive=identity(archive_raw),archive_format='deterministic USTAR then gzip, mtime zero',
        restore='Sort parts by raw_archive_offset, base64-decode each file, concatenate, verify archive bytes/SHA256/Git blob, then read the regular tar members and custody-manifest.json. Raw JSON members must not be parsed/reserialized to restore them.',
        parts=parts,unique_archive_members=len(seen),original_file_paths=len(originals),
        raw_report=identity(report_raw),custody_manifest=identity(custody_raw),members=members,
        all_original_paths_reread=True,all_archive_members_compared_full_bytes=True,
        reconstructed_archive_compared_full_bytes=True,raw_json_reserialized=False,
        actual_export_executions=dict(compiler=0,linker=0,checker=0,objdump=0,source_model=0,subject=0,library=0,guest=0))
    descriptor_path=OUT/'archive-manifest.json';exact_write(descriptor_path,(json.dumps(descriptor,indent=2,sort_keys=True)+'\n').encode())
    direct=[('tools/check_disk_init_shared_frame_component_stack.py',WORK/'tools/check_disk_init_shared_frame_component_stack.py'),
            ('tools/inspect_disk_init_shared_frame_text.py',WORK/'tools/inspect_disk_init_shared_frame_text.py'),
            ('docs/disk-init-shared-frame-component-stack.md',WORK/'docs/disk-init-shared-frame-component-stack.md'),
            (PREFIX+'/summary.json',WORK/'summary.json'),
            (PREFIX+'/export_shared_frame_stack_evidence.py',Path(__file__)),
            (PREFIX+'/archive-manifest.json',descriptor_path)]
    entries=[]
    for path,local in direct:
        raw=local.read_bytes();row=identity(raw)
        entries.append(dict(path=path,local_path=str(local),mode='100644',type='blob',sha=row['git_blob'],bytes=row['bytes'],sha256=row['sha256']))
    entries.extend({k:v for k,v in row.items() if k in ('path','local_path','mode','type','sha','bytes','sha256')} for row in parts)
    delivery=dict(schema='heptakernel.shared-frame-component-stack-delivery.v1',status='FROZEN_LOCAL_BYTE_READBACK_PASS',
        manifest_repository_path=PREFIX+'/manifest.json',entries=entries,
        archive=identity(archive_raw),raw_report=identity(report_raw),component_only=True,
        whole_runtime_stack_qualified=False,unique_objdump_observations=1,subject_entries=0,
        source_interpreter_entries=0,compiler_invocations=0,linker_invocations=0,guest_executions=0,
        first_and_second_refusals_preserved=True,independent_review_status='Parent review separate; no independent PASS claimed by this author manifest.',
        remote_readback='To be performed by blob transport before delivery handoff; this immutable file records local byte checks.')
    path=OUT/'manifest.json';exact_write(path,(json.dumps(delivery,indent=2,sort_keys=True)+'\n').encode())
    print(json.dumps(dict(manifest=str(path),manifest_identity=identity(path.read_bytes()),archive=identity(archive_raw),parts=len(parts),files=len(entries)+1,original_paths=len(originals),archive_members=len(seen)),sort_keys=True))


if __name__=='__main__':
    main()
