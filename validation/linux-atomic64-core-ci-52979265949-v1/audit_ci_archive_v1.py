#!/usr/bin/env python3
"""Audit the fixed atomic64 core CI ZIP, retain every member, and inspect inherited bitops evidence.

This consumer executes no archived program. Llist raw-record replay is separate.
Derived from the published bitops auditor v2; original archive/report bytes stay unchanged.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('CI archive audit requires assertions')

RUN_ID=52979265949
HEAD='720d6eb289ea849cfc81662872a4f38808deb84d'
JOB_ID=164034124268
ARCHIVE='linux-atomic64-unless-52979265949-1.tar.xz'
INDEX=ARCHIVE+'.index.json'
REQUIRED_FILES={
    'context.json','bitops-build/report.json','bitops-native/report.json',
    'bitops-native/worker-result.json','bitops-native/worker-config.json',
    'bitops-readback-report.json','toolchains/report.json',
    'native/report.json','signed-native/report.json','signed-text-readback/report.json',
    'archive-evidence.py','archive-evidence.identity.json',
    'source-git-head.stdout',
    'llist-build/report.json','llist-native/report.json','llist-native/readback.json',
    'llist-native/artifact-index.json','llist-native/driver/summary.json',
    'llist-readback-report.json','llist-report-readback.py',
    'atomic64-core/operation.json','atomic64-core-readback-report.json',
    'atomic64-core-run-campaign.py','atomic64-core-report-readback.py',
}
for label in ('bitops-source','bitops-build','bitops-native','bitops-readback',
                  'llist-source','llist-build','llist-native','llist-readback'):
    REQUIRED_FILES.update(label+'.'+suffix for suffix in ('argv.json','exitcode','stdout','stderr'))


for variant in ('correct','fetch-add-returns-new','try-cmpxchg-drops-expected'):
    REQUIRED_FILES.update('atomic64-core/'+variant+'/'+name for name in (
        'build/report.json','native/report.json','native/worker-result.json',
        'native/worker-config.json','native/readback.json'))

def digest(raw):return hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=digest(raw))


def safe_name(name):
    path=PurePosixPath(name)
    assert name and not path.is_absolute() and str(path)==name
    assert all(part not in ('','.','..') for part in path.parts)
    return name


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--zip',required=True,type=Path)
    parser.add_argument('--run',required=True,type=Path)
    parser.add_argument('--job',required=True,type=Path)
    parser.add_argument('--artifact',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(exist_ok=False)
    report=dict(schema='heptakernel.atomic64-core-ci-archive-audit.v1',status='FAIL',
                new_hia_compiler_invocations=0,new_c_compiler_invocations=0,
                new_native_subject_calls=0,new_guest_executions=0,
                archived_programs_executed=False,full_linux_acceptance='HOLD',
                auditor=identity(__file__),python=identity(sys.executable),argv=sys.argv)
    selected={};observed={}

    def save():
        (output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

    def parse(name):return json.loads(selected[name])

    save()
    try:
        run=json.loads(args.run.read_bytes());job=json.loads(args.job.read_bytes())
        artifact=json.loads(args.artifact.read_bytes())
        assert run['id']==RUN_ID and run['head_sha']==HEAD and run['run_attempt']==1
        assert run['repository']['full_name']=='TrillionniumFoundation/HeptaKernel'
        assert run['path']=='.github/workflows/native-linux-atomic64-unless-v1.yml'
        assert run['status']=='completed'
        assert job['id']==JOB_ID and job['run_id']==RUN_ID and job['head_sha']==HEAD
        assert job['status']=='completed' and job['name']=='native-reference'
        assert artifact['name']=='linux-atomic64-unless-52979265949-1'
        assert artifact['expired'] is False and artifact['id']==18336361277
        assert artifact['size_in_bytes']==38925861
        assert artifact['digest']=='sha256:7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692'
        assert artifact['workflow_run']['id']==RUN_ID and artifact['workflow_run']['head_sha']==HEAD
        zip_id=identity(args.zip)
        assert zip_id['bytes']==artifact['size_in_bytes']
        assert 'sha256:'+zip_id['sha256']==artifact['digest']
        report.update(run_identity=identity(args.run),job_identity=identity(args.job),
                      artifact_metadata_identity=identity(args.artifact),zip=zip_id,
                      original_run_conclusion=run['conclusion'],original_job_conclusion=job['conclusion'])
        with zipfile.ZipFile(args.zip) as outer:
            assert outer.namelist()==[ARCHIVE,INDEX] or outer.namelist()==[INDEX,ARCHIVE]
            assert len(set(outer.namelist()))==2
            index_raw=outer.read(INDEX);archive_raw=outer.read(ARCHIVE)
        index=json.loads(index_raw)
        assert index['schema']=='heptakernel.production-entry-ci-archive.v3'
        assert index['status']=='ARCHIVE_READBACK_PASS' and index['archive_phase']=='final'
        assert index['archive']==ARCHIVE and index['bytes']==len(archive_raw)
        assert index['sha256']==digest(archive_raw)
        assert len(index['files'])==index['members'] and 0<=index['root_mode']<=0o777
        for name in index['files']:safe_name(name)
        inventory=index['files'];payload=0
        retained=output/'retained';retained.mkdir(mode=index['root_mode'])
        retained.chmod(index['root_mode'])
        with tarfile.open(fileobj=io.BytesIO(archive_raw),mode='r:xz') as archive:
            for member in archive:
                name=safe_name(member.name)
                assert name in inventory and name not in observed
                expected=inventory[name]
                for parent in PurePosixPath(name).parents:
                    if str(parent)=='.':continue
                    assert inventory[str(parent)]['kind']=='directory'
                destination=retained/name
                destination.parent.mkdir(parents=True,exist_ok=True)
                assert member.mode==expected['mode'] and not member.linkname and not member.issparse()
                assert member.mtime==0
                if expected['kind']=='directory':
                    assert member.type==tarfile.DIRTYPE
                    destination.mkdir(exist_ok=True)
                    observed[name]=dict(kind='directory',mode=member.mode)
                    continue
                assert expected['kind']=='file' and member.type==tarfile.REGTYPE
                assert member.size==expected['bytes']
                stream=archive.extractfile(member);sha=hashlib.sha256()
                git=hashlib.sha1(b'blob '+str(member.size).encode()+b'\0')
                length=0;chunks=[]
                with destination.open('xb') as copied:
                    while chunk:=stream.read(1048576):
                        sha.update(chunk);git.update(chunk);length+=len(chunk)
                        copied.write(chunk)
                        if name in REQUIRED_FILES:chunks.append(chunk)
                destination.chmod(member.mode)
                assert length==member.size and sha.hexdigest()==expected['sha256']
                observed[name]=dict(kind='file',mode=member.mode,bytes=length,
                                    sha256=sha.hexdigest(),git_sha1=git.hexdigest())
                payload+=length
                if name in REQUIRED_FILES:selected[name]=b''.join(chunks)
        assert set(observed)==set(inventory)
        for name,row in sorted(observed.items(),key=lambda pair:len(PurePosixPath(pair[0]).parts),reverse=True):
            path=retained/name
            if row['kind']=='directory':path.chmod(row['mode'])
            assert stat.S_IMODE(path.lstat().st_mode)==row['mode']
            if row['kind']=='file':
                assert stat.S_ISREG(path.lstat().st_mode)
                raw=path.read_bytes()
                assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
        assert {p.relative_to(retained).as_posix() for p in retained.rglob('*')}==set(observed)
        assert stat.S_IMODE(retained.stat().st_mode)==index['root_mode']
        assert REQUIRED_FILES<=set(selected)
        report.update(archive=dict(name=ARCHIVE,bytes=len(archive_raw),sha256=digest(archive_raw)),
                      index=dict(name=INDEX,bytes=len(index_raw),sha256=digest(index_raw)),
                      all_archive_members_read_back=True,members=len(observed),payload_bytes=payload,
                      retained_tree=str(retained),retained_tree_byte_mode_readback=True,
                      retained_root_mode=index['root_mode'],
                      llist_saved_records_extracted=True,llist_raw_replay_performed_by_this_auditor=False)
        (output/ARCHIVE).write_bytes(archive_raw)
        (output/INDEX).write_bytes(index_raw)
        for name,raw in selected.items():
            path=output/'selected-originals'/name;path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as stream:stream.write(raw)
            assert path.read_bytes()==raw
        context=parse('context.json');build=parse('bitops-build/report.json')
        native=parse('bitops-native/report.json');execution=parse('bitops-native/worker-result.json')
        readback=parse('bitops-readback-report.json')
        assert context['status']=='SOURCE_FREEZE_PASS' and context['source_commit']==context['expected_commit']==HEAD
        assert selected['source-git-head.stdout'].decode().strip()==HEAD
        checkout=PurePosixPath(context['checkout'])
        original_root=PurePosixPath(build['library']['path']).parent.parent
        assert original_root.name=='linux-atomic64-unless-52979265949-1'

        def row_name(row):
            path=PurePosixPath(row['path'])
            assert path.is_absolute() and '..' not in path.parts
            if path.is_relative_to(original_root):return path.relative_to(original_root).as_posix()
            assert path.is_relative_to(checkout)
            return 'sources/'+path.relative_to(checkout).as_posix()

        def checked(row):
            name=row_name(row);actual=observed[name]
            assert actual['kind']=='file'
            assert all(actual[key]==row[key] for key in ('bytes','sha256'))
            return name

        for name,row in context['source_inputs'].items():
            assert PurePosixPath(row['path'])==checkout/name
            actual=observed['sources/'+safe_name(name)]
            assert all(actual[key]==row[key] for key in ('bytes','sha256','mode'))
            assert actual['git_sha1']==row['git_blob_sha1']
            assert row['git_mode'] in ('100644','100755')
        for label in ('bitops-source','bitops-build','bitops-native','bitops-readback',
                  'llist-source','llist-build','llist-native','llist-readback'):
            assert selected[label+'.exitcode']==b'0\n'
            argv=parse(label+'.argv.json');assert isinstance(argv,list) and argv
        assert build['schema']=='heptakernel.linux-atomic-bitops-build.v1' and build['status']=='PASS'
        assert build['hia_compiler_invocations']==2 and build['guest_executions']==build['native_subject_calls']==0
        assert native['schema']=='heptakernel.linux-atomic-bitops-native.v1'
        assert native['status']==execution['status']==readback['status']=='PASS'
        assert native['execution']==execution
        assert native['native_call_count_known'] is execution['native_call_count_known'] is True
        assert native['behavioral_mismatch'] is False and native['final_custody_readback_completed'] is True
        assert native['hia_compiler_invocations']==native['guest_executions']==0
        assert native['reference_c_compiler_invocations']==1
        assert native['full_linux_acceptance']=='HOLD' and native['default_runtime_adopted'] is False
        assert native['library_input']['original']==build['library']
        assert checked(native['build_report']['original'])=='bitops-build/report.json'
        assert native['subject_source']==build['source']
        for key in ('library','object','library_text','compiler_stdin'):checked(build[key])
        for key in ('library_input','build_report','test_driver','transport_input','subject_source_retained'):
            pair=native[key]
            for row in pair.values():checked(row)
            assert all(pair['original'][field]==pair['retained'][field] for field in ('bytes','sha256'))
        for row in native['linux_original_headers'].values():
            for side in row.values():checked(side)
        for key in ('reference_library','worker_result','worker_configuration'):checked(native[key])
        checked(execution['case_stream'])
        configuration=parse('bitops-native/worker-config.json')
        assert configuration['subject_library']==native['library_input']['retained']
        assert configuration['reference_library']==native['reference_library']
        assert configuration['test_driver']==native['test_driver']['original']
        for key in ('native_subject_calls','native_reference_calls'):
            assert native[key]==execution[key]>0
        assert execution['sequential_cases']==2688 and execution['sequential_return_comparisons']==7392
        assert execution['concurrent_trials']==48 and execution['lock_pair_trials']==4
        assert len(execution['concurrent_observations'])==48 and len(execution['lock_pair_observations'])==4
        assert readback['observed_subject_calls']==native['native_subject_calls']
        assert readback['observed_reference_calls']==native['native_reference_calls']
        for key in ('build_report','native_report','worker_result','case_stream','readback_script','subject_library','reference_library'):
            checked(readback[key])
        assert run['conclusion']==job['conclusion']=='success'
        report.update(status='PASS',source_commit=HEAD,source_files_verified=len(context['source_inputs']),
                      bitops_native_subject_calls=native['native_subject_calls'],
                      bitops_native_reference_calls=native['native_reference_calls'],
                      bitops_sequential_cases=execution['sequential_cases'],
                      bitops_sequential_return_comparisons=execution['sequential_return_comparisons'],
                      bitops_concurrent_trials=execution['concurrent_trials'],
                      bitops_lock_pair_trials=execution['lock_pair_trials'],
                      bitops_source_error_controls_executed_in_this_ci=0,
                      bitops_optimization_refusal_controls_executed_in_this_ci=0,
                      bitops_build_hia_compiler_invocations=build['hia_compiler_invocations'],
                      bitops_reference_c_compiler_invocations=native['reference_c_compiler_invocations'])
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:save()
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':main()
