#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive fresh cached evidence with saved replay and full member readback."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence packaging requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.getrusage-cached-evidence.v1'
ROLES = {
    'mapped-native': ('task_getrusage_mapped_copyout_build_support', 'native', 'mapped-copyout'),
    'mapped-host': ('test_task_getrusage_mapped_copyout', 'host', 'mapped-copyout'),
    'mapped-linux': ('test_task_getrusage_mapped_linux_reference', 'linux-reference', 'mapped'),
    'frame-native': ('task_getrusage_frame_build_support', 'native', 'frame'),
    'frame-host': ('test_task_getrusage_frame', 'host', 'frame'),
    'frame-linux': ('test_task_getrusage_frame_linux_reference', 'linux-reference', 'frame'),
}


def sha(raw):return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve();raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path = Path(path);raw = (json.dumps(value, indent=2, sort_keys=True)+'\n').encode()
    temporary = path.with_name(path.name+'.writing')
    with temporary.open('wb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes() == raw


def regular_files(directory):
    directory = Path(directory).resolve();assert directory.is_dir()
    result = []
    for path in sorted(directory.rglob('*')):
        assert not path.is_symlink(), path
        if path.is_dir():continue
        assert path.is_file() and path.resolve().is_relative_to(directory), path
        result.append(path)
    assert result
    return result


def referenced_files(value):
    if isinstance(value, dict):
        if set(('path', 'bytes', 'sha256')) <= set(value) and isinstance(value['path'], str):
            yield {key: value[key] for key in ('path', 'bytes', 'sha256')}
        for item in value.values():yield from referenced_files(item)
    elif isinstance(value, list):
        for item in value:yield from referenced_files(item)


def reports_at(build_root):
    reports = {}
    for role, (observer, kind, family) in ROLES.items():
        path = build_root/role/'report.json';report = json.loads(path.read_bytes())
        expected = 'heptakernel.task-getrusage-'+family+'-'+kind+'.cached-observers.v1'
        assert report['schema'] == expected, (role, report['schema'])
        assert report['status'] == ('COMPILED' if kind == 'native' else 'PASS')
        assert report['guest_executions'] == 0 and report['full_linux_acceptance'] == 'HOLD'
        if kind == 'native':
            assert report['subject_entry_calls'] == report['actual_getrusage_calls'] == report['real_scheduler_samples'] == 0
            assert report['control'] is None and report['default_syscalls_qualified'] is False
            assert Path(report['output']) == path.parent
            assert len(report['source_inputs']) == (106 if role == 'mapped-native' else 119)
        elif kind == 'host':
            assert report['subject_entry_calls'] == (409 if role == 'mapped-host' else 231)
            assert report['actual_getrusage_calls'] == report['real_scheduler_samples'] == 0
            assert report['default_syscalls_qualified'] is report['current_task_authority_authenticated'] is False
            assert Path(report['output']) == path.parent
        else:
            assert report['native_subject_entry_calls'] == (54 if role == 'mapped-linux' else 72)
            assert report['default_syscall_integration_qualified'] is report['pinned_linux_execution_qualified'] is False
            assert report['real_scheduler_samples_acquired_by_hia'] == 0
        reports[role] = report
    assert reports['mapped-linux']['host_linux_getrusage_calls'] == 21
    assert reports['frame-linux']['new_host_linux_getrusage_calls'] == 0
    assert reports['frame-linux']['reused_host_linux_getrusage_calls'] == 21
    assert reports['frame-linux']['reused_mapper_observations'] == 54
    for family in ('mapped', 'frame'):
        expected = build_root/(family+'-native')/'report.json'
        assert Path(reports[family+'-linux']['native_report']) == expected
        assert Path(reports[family+'-host']['native_reports']['production']['path']) == expected
    reference = build_root/'mapped-linux'/'report.json'
    assert Path(reports['frame-linux']['reference_report']) == reference
    assert reports['frame-linux']['reference_report_sha256'] == sha(reference.read_bytes())
    return reports


def replay_reports(build_root, output):
    directory = output/'replay-receipts';directory.mkdir()
    receipts = {}
    for role, (observer, unused_kind, unused_family) in ROLES.items():
        report = build_root/role/'report.json';before = identity(report)
        script = ROOT/'tests'/(observer+'_cached_v1.py')
        command = [str(Path(sys.executable).resolve()), '-I', '-S', '-B', str(script), '--verify-only', str(report)]
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=900)
        stdout = directory/(role+'.stdout.log');stderr = directory/(role+'.stderr.log')
        stdout.write_bytes(completed.stdout);stderr.write_bytes(completed.stderr)
        receipt = dict(schema='heptakernel.getrusage-cached-saved-replay.v1',
            status='PASS' if completed.returncode == 0 else 'FAIL', role=role,
            command=command, returncode=completed.returncode, observer=identity(script),
            python=identity(sys.executable), report_before=before, report_after=identity(report),
            stdout=identity(stdout), stderr=identity(stderr), native_entries_added=0,
            host_linux_syscalls_added=0, guest_executions_added=0)
        write_json(directory/(role+'.json'), receipt)
        assert completed.returncode == 0, (role, completed.returncode, completed.stderr[-4000:])
        assert receipt['report_before'] == receipt['report_after'] and completed.stdout.strip()
        receipts[role] = receipt
    return receipts


def add_file(files, path, archive_path, category):
    path = Path(path)
    assert path.is_file() and not path.is_symlink(), path
    assert not Path(archive_path).is_absolute() and '..' not in Path(archive_path).parts
    row = dict(original_path=str(path.resolve()), archive_path=archive_path,
        bytes=path.stat().st_size, sha256=sha(path.read_bytes()),
        mode=path.stat().st_mode & 0o777, category=category)
    if archive_path in files:assert files[archive_path] == row
    else:files[archive_path] = row


def add_directory(files, directory, prefix, category):
    directory = Path(directory).resolve()
    for path in regular_files(directory):
        add_file(files, path, prefix+'/'+str(path.relative_to(directory)), category)


def verify_members(archive, rows, *, compare_sources=False, extra=None):
    extra = {} if extra is None else extra
    expected = {row['archive_path']: row for row in rows}
    assert len(expected) == len(rows) and not set(expected).intersection(extra)
    count = 0
    with tarfile.open(archive, 'r:xz') as stream:
        members = stream.getmembers()
        assert len(members) == len(expected)+len(extra)
        assert len({member.name for member in members}) == len(members)
        assert {member.name for member in members} == set(expected)|set(extra)
        for member in members:
            assert member.isfile() and not member.name.startswith('/') and '..' not in Path(member.name).parts
            if member.name in extra:
                assert stream.extractfile(member).read() == extra[member.name]
                continue
            row = expected[member.name];raw = stream.extractfile(member).read()
            assert member.size == len(raw) == row['bytes'] and sha(raw) == row['sha256']
            if 'mode' in row:assert member.mode == row['mode']
            if compare_sources:assert Path(row['original_path']).read_bytes() == raw
            count += 1
    return count


def previous_archive(directory):
    receipt = json.loads((directory/'archive-receipt.json').read_bytes())
    manifest_raw = (directory/'manifest.json').read_bytes();manifest = json.loads(manifest_raw)
    archive = directory/'evidence.tar.xz'
    assert receipt['status'] == 'PASS' and receipt['complete_archive_member_readback'] is True
    assert len(manifest_raw) == receipt['manifest']['bytes'] and sha(manifest_raw) == receipt['manifest']['sha256']
    assert identity(archive)['sha256'] == receipt['archive']['sha256']
    assert archive.stat().st_size == receipt['archive']['bytes']
    assert manifest['total_hia_subject_entries'] == receipt['total_retained_hia_subject_entries'] == 126
    assert manifest['unique_host_linux_getrusage_calls'] == 21
    assert verify_members(archive, manifest['files'], extra={'manifest.json':manifest_raw}) == receipt['verified_original_file_members']
    return manifest, receipt


def retain_histories(files, paths):
    assert set(paths) == {'r1', 'r2', 'r3'}
    histories = {}
    for label, path in paths.items():
        data = json.loads(path.read_bytes())
        assert data.get('status') not in ('PASS', 'COMPILED'), (label, 'not interruption history')
        add_file(files, path, 'history/'+label+'/checkpoint.json', 'failed-history')
        available, unavailable = [], []
        for row in referenced_files(data):
            source = Path(row['path'])
            assert source.is_absolute()
            if not source.is_file():
                unavailable.append(row);continue
            assert source.is_relative_to(path.parent), (label, source, 'history path outside checkpoint directory')
            assert identity(source) == row
            add_file(files, source, 'history/'+label+'/original/'+str(source).lstrip('/'), 'failed-history')
            available.append(row)
        histories[label] = dict(checkpoint=identity(path), status=data.get('status'),
            retained_referenced_files=available, unavailable_referenced_files=unavailable,
            unavailable_original_output_paths=data.get('original_output_paths',{}) if data.get('raw_host_evidence_available') is False else {},
            successful_campaign_entries_credited=0, complete_campaign_qualified=False)
    return histories


def retain_custody(files, toolchain_root, previous, reports):
    wanted = {row['original_path']: row for row in previous['files']
        if any(Path(row['original_path']).is_relative_to(toolchain_root/name) for name in ('core', 'disjoint'))}
    observed = {str(path): path for name in ('core', 'disjoint') for path in regular_files(toolchain_root/name)}
    assert wanted and set(wanted) == set(observed), 'Original complete core/disjoint custody differs'
    for name, path in observed.items():
        row = wanted[name];current = identity(path)
        assert (current['bytes'], current['sha256']) == (row['bytes'], row['sha256'])
        add_file(files, path, 'custody/'+str(path.relative_to(toolchain_root)), 'original-compiler-custody')
    identities = dict(core=identity(toolchain_root/'core'/'native-compiler'),
                      disjoint=identity(toolchain_root/'disjoint'/'compiler-rebuilt-2'))
    for role in ('mapped-native', 'frame-native'):assert reports[role]['compilers'] == identities
    return dict(file_count=len(observed), compilers=identities,
        complete_original_directories=True, same_bytes_as_published_reference_custody=True)


def write_archive(path, rows):
    with tarfile.open(path, 'w:xz', format=tarfile.PAX_FORMAT, preset=6) as stream:
        for row in rows:
            source = Path(row['original_path']);raw = source.read_bytes()
            assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
            assert source.stat().st_mode & 0o777 == row['mode']
            member = tarfile.TarInfo(row['archive_path']);member.size = len(raw)
            member.mode = row['mode'];member.mtime = 0;member.uid = member.gid = 0
            stream.addfile(member, io.BytesIO(raw))


def package(build_root, toolchain_root, previous_dir, output, histories, extra_evidence):
    builder = identity(Path(__file__))
    output.mkdir(parents=True, exist_ok=False)
    reports = reports_at(build_root)
    previous, old_receipt = previous_archive(previous_dir)
    files = {}
    for role in ROLES:add_directory(files, build_root/role, 'fresh/'+role, 'fresh-cached-evidence')
    custody = retain_custody(files, toolchain_root, previous, reports)
    history = retain_histories(files, histories)
    for name in ('evidence.tar.xz', 'manifest.json', 'archive-receipt.json'):
        add_file(files, previous_dir/name, 'previously-published/'+name, 'previously-published-no-credit-transfer')
    sources = {}
    for role in ('mapped-native', 'frame-native'):sources.update(reports[role]['source_inputs'])
    for name, row in sources.items():
        path = ROOT/name;assert identity(path) == row
        add_file(files, path, 'current-sources/'+name, 'current-qualified-source')
    for name in ('tools/pack_task_getrusage_cached_evidence_v1.py', 'docs/native-getrusage-cached-evidence-v1.md'):
        add_file(files, ROOT/name, 'packager-sources/'+name, 'packager-source')
    for index, path in enumerate(extra_evidence):
        if path.is_dir():add_directory(files, path, 'supplemental/'+str(index), 'supplemental-zero-credit')
        else:add_file(files, path, 'supplemental/'+str(index)+'/'+path.name, 'supplemental-zero-credit')
    replays = replay_reports(build_root, output)
    add_directory(files, output/'replay-receipts', 'saved-replays', 'saved-replay-zero-new-calls')
    rows = [files[name] for name in sorted(files)]
    counts = dict(host_campaign_mapper=409, host_campaign_frame=231, host_campaign_entries=640,
        reference_mapper_native=54, reference_frame_native=72, reference_native_entries=126,
        total_fresh_native_entries=766, new_host_linux_calls=21,
        frame_reused_linux_calls=21, reused_linux_calls_add_execution_credit=False)
    report_rows = {role:dict(identity=identity(build_root/role/'report.json'),
        status=report['status'],schema=report['schema']) for role,report in reports.items()}
    prior = dict(native_reference_entries=126, host_linux_calls=21,
        archive_receipt=identity(previous_dir/'archive-receipt.json'),
        archive=identity(previous_dir/'evidence.tar.xz'), credit_transferred_to_fresh=0)
    manifest = dict(schema=SCHEMA, builder=builder, reports=report_rows,
        fresh_qualified_counts=counts, compiler_custody=custody, saved_replays=replays,
        previously_published=prior, failed_or_incomplete_history=history,
        file_count=len(rows), files=rows, uncompressed_file_bytes=sum(row['bytes'] for row in rows),
        packaging_native_calls=0, packaging_host_linux_calls=0, guest_executions=0,
        default_syscall_integration_qualified=False, real_scheduler_samples_acquired_by_hia=0,
        full_linux_acceptance='HOLD', host_runtime_binaries_and_libraries_included=False,
        saved_replay_requires_original_paths_runtime_and_tool_identities=True)
    write_json(output/'manifest.json', manifest)
    write_archive(output/'evidence.tar.xz', rows)
    count = verify_members(output/'evidence.tar.xz', rows, compare_sources=True)
    for role in ROLES:
        expected = {row['original_path'] for row in rows if row['archive_path'].startswith('fresh/'+role+'/')}
        assert expected == {str(path) for path in regular_files(build_root/role)}
    assert identity(Path(__file__)) == builder
    receipt = dict(schema=SCHEMA+'.archive-receipt', status='PASS',
        archive={key:value for key,value in identity(output/'evidence.tar.xz').items() if key!='path'},
        manifest={key:value for key,value in identity(output/'manifest.json').items() if key!='path'},
        verified_file_members=count, complete_archive_member_readback=True,
        saved_replay_roles=sorted(replays), fresh_qualified_counts=counts,
        previous_observations_credited_to_fresh=0, failed_history_entries_credited=0,
        packaging_native_calls=0, packaging_host_linux_calls=0, guest_executions=0,
        full_linux_acceptance='HOLD')
    write_json(output/'archive-receipt.json', receipt)
    verify_package(output)
    return receipt


def verify_package(directory):
    receipt = json.loads((directory/'archive-receipt.json').read_bytes())
    manifest_raw = (directory/'manifest.json').read_bytes();manifest = json.loads(manifest_raw)
    assert receipt['schema'] == SCHEMA+'.archive-receipt' and receipt['status'] == 'PASS'
    assert manifest['schema'] == SCHEMA
    assert (len(manifest_raw),sha(manifest_raw)) == (receipt['manifest']['bytes'],receipt['manifest']['sha256'])
    archive = directory/'evidence.tar.xz';archived = identity(archive)
    assert (archived['bytes'],archived['sha256']) == (receipt['archive']['bytes'],receipt['archive']['sha256'])
    assert verify_members(archive,manifest['files']) == receipt['verified_file_members'] == manifest['file_count']
    assert receipt['complete_archive_member_readback'] is True
    assert receipt['fresh_qualified_counts'] == manifest['fresh_qualified_counts']
    assert receipt['saved_replay_roles'] == sorted(ROLES)
    counts = manifest['fresh_qualified_counts']
    assert (counts['host_campaign_entries'], counts['reference_native_entries'],
            counts['total_fresh_native_entries'], counts['new_host_linux_calls']) == (640,126,766,21)
    assert receipt['previous_observations_credited_to_fresh'] == receipt['failed_history_entries_credited'] == 0
    assert set(manifest['failed_or_incomplete_history']) == {'r1','r2','r3'}
    assert all(row['successful_campaign_entries_credited']==0 for row in manifest['failed_or_incomplete_history'].values())
    with tarfile.open(archive, 'r:xz') as stream:
        for role,(observer,kind,family) in ROLES.items():
            replay = json.loads(stream.extractfile('saved-replays/'+role+'.json').read())
            assert replay == manifest['saved_replays'][role]
            assert replay['status'] == 'PASS' and replay['returncode'] == 0
            assert replay['report_before'] == replay['report_after'] == manifest['reports'][role]['identity']
            assert replay['native_entries_added'] == replay['host_linux_syscalls_added'] == replay['guest_executions_added'] == 0
            assert replay['command'] == [replay['python']['path'],'-I','-S','-B',replay['observer']['path'],'--verify-only',replay['report_before']['path']]
            for channel in ('stdout','stderr'):
                raw = stream.extractfile('saved-replays/'+role+'.'+channel+'.log').read()
                assert len(raw) == replay[channel]['bytes'] and sha(raw) == replay[channel]['sha256']
            script = 'tests/'+observer+'_cached_v1.py'
            assert sha(stream.extractfile('current-sources/'+script).read()) == replay['observer']['sha256']
            report = json.loads(stream.extractfile('fresh/'+role+'/report.json').read())
            assert report['schema'] == 'heptakernel.task-getrusage-'+family+'-'+kind+'.cached-observers.v1'
            assert report['status'] == ('COMPILED' if kind=='native' else 'PASS')
            assert report['guest_executions']==0 and report['full_linux_acceptance']=='HOLD'
    assert receipt['packaging_native_calls'] == receipt['packaging_host_linux_calls'] == receipt['guest_executions'] == 0
    assert receipt['full_linux_acceptance'] == 'HOLD'
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-root',type=Path)
    parser.add_argument('--toolchain-root',type=Path)
    parser.add_argument('--history-root',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--previous-archive',type=Path,default=ROOT/'validation/task-getrusage-native-20261220/references')
    parser.add_argument('--evidence',type=Path,action='append',default=[])
    parser.add_argument('--verify-only',type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert not any((args.build_root,args.toolchain_root,args.history_root,args.output,args.evidence))
        result = verify_package(args.verify_only.resolve())
    else:
        assert args.build_root and args.toolchain_root and args.history_root and args.output
        history_root = args.history_root.resolve()
        histories = dict(r1=history_root/'getrusage-r1-reset-interruption.json',
            r2=history_root/'getrusage-r2-storage-failure.json',r3=history_root/'getrusage-r3-storage-failure.json')
        output = args.output.resolve()
        assert not output.exists(), ('Evidence destination already exists',output)
        try:
            result = package(args.build_root.resolve(),args.toolchain_root.resolve(),
                args.previous_archive.resolve(),output,histories,[p.resolve() for p in args.evidence])
        except BaseException as error:
            if output.is_dir():
                write_json(output/'packaging-failure.json',dict(schema=SCHEMA,status='FAIL',error=repr(error),
                    packaging_native_calls=0,packaging_host_linux_calls=0,guest_executions=0))
                if (output/'archive-receipt.json').is_file():
                    failed = json.loads((output/'archive-receipt.json').read_bytes())
                    failed.update(status='FAIL',error=repr(error))
                    write_json(output/'archive-receipt.json',failed)
            raise
    print(json.dumps(dict(status=result['status'],verified_file_members=result['verified_file_members'],
        fresh_qualified_counts=result['fresh_qualified_counts'],packaging_native_calls=0,
        packaging_host_linux_calls=0,guest_executions=0),sort_keys=True))


if __name__=='__main__':main()
