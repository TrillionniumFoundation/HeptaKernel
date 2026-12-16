#!/usr/bin/env python3
"""Read original CI archives; never import or execute their contents."""
import hashlib
import json
import stat
import struct
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path('/tmp/heptakernel-8180/new-components-ci-readback-v1')
PROFILES = [
    dict(name='payload', stem='disk-init-mm-policy-payload', run=49914605125,
         job=153836784906, artifact=17051694978, commit='522a4f3f33ae3829288523ea9148f20252faa3db',
         archive='/tmp/heptakernel-8180/mm-policy-payload-ci-49914605125.zip',
         archive_bytes=15009604, archive_sha='24dc635dba73c2afcbb39642d0c28a84c01e483a81e3724904d25d8f3d77e68a',
         local='/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/disk_init_mm_policy_payload-compile-v1/report.json',
         source_count=24, artifacts=78, exports=1, source='src/disk_init_mm_policy_payload.hepta',
         object_sha='120b2d5ae883db90900c0e519848502bf331fa4fcbebc0c6ddc0900b55aa6a07'),
    dict(name='lifecycle', stem='task-mm-policy-lifetime', run=49916548732,
         job=153843669066, artifact=17053653332, commit='8771a7a47eb671643df4e5fc942f5c2f2db99771',
         archive='/tmp/heptakernel-8180/mm-policy-lifetime-ci-49916548732.zip',
         archive_bytes=14981361, archive_sha='710e61b0c9fe4310e421e37a68d67471294c6d9b6910ec13721234e1ee72cdb8',
         local='/tmp/heptakernel-8180/results/task-mm-policy-lifetime-compile-v1/report.json',
         source_count=25, artifacts=79, exports=3, source='src/task_mm_policy_lifetime.hepta',
         object_sha='1b9e57355b8c27de086a94d6b796aca5a32fd0957c0884896acafd79020ddc55'),
]
PREFIX = '/__w/HeptaKernel/HeptaKernel/'
FIELDS = ('bytes', 'sha256', 'git_blob')

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def same(actual, claimed):
    assert all(actual[k] == claimed[k] for k in FIELDS), (actual, claimed)

def write_new(path, raw):
    assert not path.exists(), str(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    assert path.read_bytes() == raw
    return dict(path=str(path), **identity(raw))

def sections(raw):
    assert raw[:6] == b'\x7fELF\x02\x01'
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert header[2] == 62 and header[11] == 64
    shoff, count, strings = header[6], header[12], header[13]
    assert shoff + count*64 == len(raw) and 0 < strings < count
    headers = [struct.unpack_from('<IIQQQQIIQQ', raw, shoff+i*64) for i in range(count)]
    namesh = headers[strings]
    names = raw[namesh[4]:namesh[4]+namesh[5]]
    result = {}
    for h in headers:
        end = names.index(0, h[0])
        name = names[h[0]:end].decode('ascii')
        if name:
            assert name not in result and h[4]+h[5] <= len(raw)
            result[name] = raw[h[4]:h[4]+h[5]]
    return result

def verify(profile):
    folder = ROOT/profile['name']
    run = json.loads((folder/'api-run.json').read_bytes())
    jobs = json.loads((folder/'api-jobs.json').read_bytes())['jobs']
    artifacts = json.loads((folder/'api-artifacts.json').read_bytes())['artifacts']
    assert (run['id'], run['head_sha'], run['event'], run['status'], run['conclusion']) == (
        profile['run'], profile['commit'], 'push', 'completed', 'success')
    assert len(jobs) == 1 and jobs[0]['id'] == profile['job']
    assert len(jobs[0]['steps']) == 19 and jobs[0]['conclusion'] == 'success'
    assert all(s['status'] == 'completed' and s['conclusion'] == 'success' for s in jobs[0]['steps'])
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact['id'] == profile['artifact'] and not artifact['expired']
    assert artifact['workflow_run']['id'] == profile['run']
    assert artifact['workflow_run']['head_sha'] == profile['commit']
    archive_path = Path(profile['archive'])
    archive = archive_path.read_bytes()
    archive_id = identity(archive)
    assert archive_id['bytes'] == artifact['size_in_bytes'] == profile['archive_bytes']
    assert 'sha256:'+archive_id['sha256'] == artifact['digest']
    assert archive_id['sha256'] == profile['archive_sha']
    local = json.loads(Path(profile['local']).read_bytes())
    native_prefix = 'build/'+profile['stem']+'-native/'
    ci_path = 'build/'+profile['stem']+'-ci/report.json'
    index = {}
    with zipfile.ZipFile(archive_path) as z:
        infos = z.infolist()
        assert len({i.filename for i in infos}) == len(infos)
        for info in infos:
            path = PurePosixPath(info.filename)
            assert not path.is_absolute() and '..' not in path.parts
            assert not stat.S_ISLNK(info.external_attr >> 16)
            if info.is_dir():
                continue
            raw = z.read(info)
            assert len(raw) == info.file_size
            index[info.filename] = identity(raw)
        ci_raw = z.read(ci_path)
        ci = json.loads(ci_raw)
        raw_report = z.read(native_prefix+'report.json')
        report = json.loads(raw_report)
        assert ci['status'] == report['status'] == local['status'] == 'PASS'
        assert ci['source_commit'] == profile['commit'] and ci['strict_clean_git_tree'] is True
        same(identity(raw_report), ci['build_report'])
        for key in ('subject_entries_executed','native_libraries_loaded','native_prelink_entries_executed',
                    'guest_executions','privileged_executions'):
            assert ci[key] == report[key] == 0
        assert ci['native_compilations'] == report['native_compilations'] == 2
        assert ci['runtime_activation'] is False and ci['full_linux_acceptance'] == 'HOLD'
        assert ci['source_inputs'] == len(report['source_inputs']) == profile['source_count']
        assert ci['compiler_inputs'] == len(report['compiler_inputs']) == 43
        assert ci['tools'] == len(report['tool_snapshots']) == 3
        assert ci['saved_artifacts'] == len(report['artifact_inventory']) == profile['artifacts']
        assert ci['metadata'] == report['metadata'] == local['metadata']
        assert ci['metadata']['records'] == profile['exports']
        assert set(report['source_inputs']) == set(local['source_inputs']) == set(report['source_snapshots'])
        checked = 0
        for group in ('source_inputs','compiler_inputs'):
            snapshots = report[group.replace('_inputs','_snapshots')]
            assert set(snapshots) == set(report[group])
            for name, original in report[group].items():
                snap = snapshots[name]
                same(snap, original)
                assert snap['path'].startswith(PREFIX)
                same(index[snap['path'][len(PREFIX):]], snap)
                if group == 'source_inputs':
                    same(original, local[group][name])
                else:
                    assert original['path'].startswith(PREFIX)
                    same(index[original['path'][len(PREFIX):]], original)
                checked += 1
        for group in ('tool_snapshots','artifact_inventory'):
            for item in report[group].values():
                assert item['path'].startswith(PREFIX)
                same(index[item['path'][len(PREFIX):]], item)
                checked += 1
        actual_artifacts = {n for n in index if n.startswith(native_prefix)}
        reported_artifacts = {r['path'][len(PREFIX):] for r in report['artifact_inventory'].values()}
        assert actual_artifacts == reported_artifacts | {native_prefix+'report.json'}
        object_raw = z.read(native_prefix+'original.o')
        assert identity(object_raw)['sha256'] == profile['object_sha']
        same(identity(object_raw), ci['original_object'])
        assert object_raw == Path(local['original_object']['path']).read_bytes()
        elf_raw = z.read(native_prefix+'analysis.elf')
        same(identity(elf_raw), ci['analysis_elf'])
        object_sections, elf_sections = sections(object_raw), sections(elf_raw)
        assert object_sections['.text'] == elf_sections['.text']
        assert object_sections['.hia.abi'] == elf_sections['.hia.abi']
        assert hashlib.sha256(object_sections['.text']).hexdigest() == ci['metadata']['text_sha256']
        assert hashlib.sha256(object_sections['.hia.abi']).hexdigest() == ci['metadata']['metadata_sha256']
        assert len(report['commands']) == 3
        assert [c['label'] for c in report['commands']] == ['compile-1','compile-2','link']
        source = report['source_inputs'][profile['source']]
        for command in report['commands']:
            assert command['started'] is True and command['exit_code'] == 0
            assert command['environment']['PATH'] == ''
            for stream in ('stdout','stderr'):
                item = command[stream]
                same(index[item['path'][len(PREFIX):]], item)
            if command['label'].startswith('compile-'):
                assert command['stdin_bytes'] == source['bytes'] and command['stdin_sha256'] == source['sha256']
                compiler_member = command['argv'][0][len(PREFIX):]
                assert index[compiler_member]['sha256'] == '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
                assert z.read(command['stdout']['path'][len(PREFIX):]) == object_raw
            assert command['stderr']['bytes'] == 0
        saved = {
            'ci-report.json': write_new(folder/'ci-report.json',ci_raw),
            'build-report.json': write_new(folder/'build-report.json',raw_report),
        }
        index_raw = (json.dumps({'schema':'heptakernel.complete-archive-member-identities.v1',
                                  'archive':dict(path=str(archive_path),**archive_id),'members':index},sort_keys=True,indent=2)+'\n').encode()
        saved['archive-members.json'] = write_new(folder/'archive-members.json', index_raw)
        summary = dict(schema='heptakernel.mm-component-ci-independent-readback.v1',status='PASS',
            component=profile['name'],run=profile['run'],job=profile['job'],source_commit=profile['commit'],
            all_job_steps_success=19,artifact_id=profile['artifact'],archive=archive_id,
            original_archive_members_completely_read=len(index),original_uncompressed_bytes=sum(i['bytes'] for i in index.values()),
            source_inputs=profile['source_count'],compiler_inputs=43,tool_snapshots=3,
            complete_reported_artifacts=profile['artifacts'],identity_entries_checked=checked,
            full_source_inputs_equal_local_qualified_inputs=True,original_complete_object_equal_local_object=True,
            original_object=identity(object_raw),analysis_elf=identity(elf_raw),
            complete_original_and_linked_text_equal=True,complete_original_and_linked_ABI_equal=True,
            original_compile_commands=2,original_static_link_commands=1,original_subject_entries=0,
            original_guest_executions=0,original_privileged_executions=0,
            this_reader_imports_or_executes_artifact_contents=False,this_reader_compiler_or_subject_calls=0,
            runtime_activation=False,full_linux_acceptance='HOLD',raw_reports_not_reserialized=True,
            earlier_reader_attempts='Two read-only attempts stopped before output creation on a mistaken ABI section name; the reader now uses the original .hia.abi section. No artifact, subject, compiler or linker changed.',saved=saved)
        result = write_new(folder/'independent-readback.json',(json.dumps(summary,sort_keys=True,indent=2)+'\n').encode())
        print(json.dumps(dict(component=profile['name'],status='PASS',members=len(index),readback=result)))

if __name__ == '__main__':
    for item in PROFILES:
        verify(item)
