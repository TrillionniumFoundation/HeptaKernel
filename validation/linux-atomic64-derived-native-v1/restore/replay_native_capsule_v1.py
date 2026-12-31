#!/usr/bin/env python3
"""Restore and reread the original derived-helper capsule without execution."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Derived capsule restoration requires assertions')
sys.dont_write_bytecode = True
ARCHIVE_SHA = 'afa9a0c31ac41b1d369d8863326427f45c415eb5d20c02bac138b88c73a73b0e'
INDEX_SHA = '286855bd3813f0a84a72b74b69dc9c946a518707123e2cfdb9ce7bff5af12c1e'
ORIGIN = Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1')
DRIVER_SHA = 'f2980753afe8ee9e4ddd52120ff773c2afd856c38294351fa70287c56a04858b'
DRIVER_GIT = '12451a7880ce690af10e87219fdc21406a57e2f0'
SOURCES = {
    'correct': '31449d35ffb3ef7b12341ce88ddd836b607015018ea37e673843b6ca05f5df40',
    'inc-return-returns-old': '0735cdd506c0b651963284eacc0554570ee0e8f476551d5d4292a5c0b247aceb',
    'andnot-missing-complement': 'f42eab129acd04300f2f92f7dc946f9ffa1eb833a92b3bb5f780cdc2192fb482',
}
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def git(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))
def read(path):
    return json.loads(Path(path).read_text())
def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--index', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    archive, index_path = args.archive.resolve(strict=True), args.index.resolve(strict=True)
    output = args.output.resolve()
    assert not output.exists()
    archive_id, index_id = identity(archive), identity(index_path)
    assert (archive_id['bytes'], archive_id['sha256']) == (452208, ARCHIVE_SHA)
    assert (index_id['bytes'], index_id['sha256']) == (134528, INDEX_SHA)
    index = read(index_path)
    assert index['schema'] == 'heptakernel.linux-atomic64-derived-native-capsule-index.v1'
    assert index['original_root'] == str(ORIGIN)
    assert (index['archive']['bytes'], index['archive']['sha256']) == (452208, ARCHIVE_SHA)
    rows = index['members']
    assert len(rows) == 514 and sum(r['kind'] == 'file' for r in rows) == 407
    assert sum(r['bytes'] for r in rows) == 36172547
    assert len({r['path'] for r in rows}) == len(rows)
    for row in rows:
        name = PurePosixPath(row['path'])
        assert not name.is_absolute() and str(name) == row['path']
        assert all(part not in ('', '.', '..') for part in name.parts)
        assert row['kind'] in ('file', 'directory') and row['mode'] in (0o600, 0o644, 0o755)
    assert {mode: sum(r['mode'] == mode for r in rows) for mode in (0o600, 0o644, 0o755)} == {0o600: 15, 0o644: 376, 0o755: 123}
    output.mkdir(parents=True, exist_ok=False)
    retained = output / 'retained'
    retained.mkdir()
    with tarfile.open(archive, 'r:xz') as tar:
        members = tar.getmembers()
        assert [m.name for m in members] == [r['path'] for r in rows]
        for member, row in zip(members, rows):
            assert member.mode == row['mode']
            path = retained / row['path']
            assert path.is_relative_to(retained)
            if row['kind'] == 'directory':
                assert member.isdir()
                path.mkdir(exist_ok=True)
            else:
                assert member.isfile() and member.size == row['bytes']
                raw = tar.extractfile(member).read()
                assert len(raw) == row['bytes'] and sha(raw) == row['sha256'] and git(raw) == row['git_sha1']
                with path.open('xb') as stream:
                    assert stream.write(raw) == len(raw)
            path.chmod(row['mode'])

    def full_readback():
        for row in rows:
            path = retained / row['path']
            state = path.lstat()
            assert stat.S_IMODE(state.st_mode) == row['mode']
            if row['kind'] == 'directory':
                assert stat.S_ISDIR(state.st_mode)
            else:
                assert stat.S_ISREG(state.st_mode) and state.st_nlink == 1
                raw = path.read_bytes()
                assert len(raw) == row['bytes'] and sha(raw) == row['sha256'] and git(raw) == row['git_sha1']
    full_readback()
    driver = retained / 'source/tests/test_linux_atomic64_derived_v1.py'
    assert sha(driver.read_bytes()) == DRIVER_SHA and git(driver.read_bytes()) == DRIVER_GIT
    spec = importlib.util.spec_from_file_location('sealed_original_derived_reader', driver)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    file_rows = {r['path']: r for r in rows if r['kind'] == 'file'}

    def mapped(path):
        path = Path(path)
        assert path.is_absolute()
        if path.is_relative_to(retained):
            relative = path.relative_to(retained)
        else:
            assert path.is_relative_to(ORIGIN), ('Outside saved capsule', str(path))
            relative = path.relative_to(ORIGIN)
        assert relative.as_posix() in file_rows
        actual = retained / relative
        assert actual.resolve(strict=True) == actual
        return actual

    def historic_identity(path):
        actual = mapped(path)
        relative = actual.relative_to(retained)
        raw, row = actual.read_bytes(), file_rows[relative.as_posix()]
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        return dict(path=str(ORIGIN / relative), bytes=len(raw), sha256=sha(raw))

    def checked(row):
        assert historic_identity(row['path']) == row
        return mapped(row['path'])

    def forbidden(*args, **kwargs):
        raise AssertionError('Native execution and process launch are forbidden during capsule replay')

    original_elf_text = module.elf_text
    module.identity = historic_identity
    module.checked = checked
    module.elf_text = lambda path, exported: original_elf_text(mapped(path), exported)
    module.C.CDLL = forbidden
    module.subprocess.Popen = forbidden
    module.os.memfd_create = forbidden

    campaign = read(retained / 'campaign-r2/report.json')
    assert campaign['status'] == 'PASS'
    assert campaign['new_hia_compiler_invocations_known'] is True
    assert campaign['new_reference_c_compiler_invocations_known'] is True
    assert campaign['new_hia_compiler_invocations'] == 4
    assert campaign['new_reference_c_compiler_invocations'] == 3
    assert campaign['native_call_count_known'] is True and campaign['guest_executions'] == 0
    assert [r['label'] for r in campaign['commands']] == [
        'native-correct', 'build-inc-return-returns-old', 'native-inc-return-returns-old',
        'build-andnot-missing-complement', 'native-andnot-missing-complement']
    assert [r['exit_code'] for r in campaign['commands']] == [0, 0, 2, 0, 2]
    for command in campaign['commands']:
        assert command['started'] is True and command['timed_out'] is False
        assert command['outer_command_terminated'] is True
        checked(command['stdout'])
        checked(command['stderr'])
    results = []
    for number, (name, source_sha) in enumerate(SOURCES.items()):
        native = retained / ('native-' + name + '-r2')
        build = retained / ('build-r1' if name == 'correct' else 'build-control-' + name)
        admitted = module.admit(build / 'report.json', build / 'linux-atomic64-derived.so')
        assert admitted['source']['sha256'] == source_sha
        report = read(native / 'report.json')
        execution, config = read(native / 'worker-result.json'), read(native / 'worker-config.json')
        expected_readback = read(native / 'readback.json')
        assert report['schema'] == 'heptakernel.linux-atomic64-derived-native.v1'
        assert report['execution'] == execution
        assert report['worker_result'] == historic_identity(native / 'worker-result.json')
        assert report['worker_configuration'] == historic_identity(native / 'worker-config.json')
        assert report['build_report']['original'] == historic_identity(build / 'report.json')
        assert report['library_input']['original'] == admitted['library']
        assert report['subject_source']['sha256'] == source_sha
        assert report['test_driver']['retained']['sha256'] == DRIVER_SHA
        checked(report['test_driver']['retained'])
        assert report['test_driver']['retained'] == config['test_driver']
        assert report['library_input']['retained'] == config['subject_library']
        assert report['reference_library'] == config['reference_library']
        assert report['case_plan'] == config['case_plan']
        assert report['subject_text_input']['retained'] == config['subject_text']
        assert report['native_call_count_known'] is True
        assert report['hia_compiler_invocations'] == report['guest_executions'] == 0
        assert report['reference_c_compiler_invocations'] == 1
        assert report['final_custody_readback_completed'] is True
        assert report['independent_return_record_readback'] == historic_identity(native / 'readback.json')
        assert report['independent_return_counts'] == expected_readback
        replay = module.verify_execution(native, execution, config)
        assert replay == expected_readback and replay['new_native_calls'] == 0
        assert replay['status'] == 'PASS'
        assert [r['label'] for r in report['commands']] == [
            'compile-original-linux-reference', 'reference-exports', 'reference-disassembly', 'native-worker']
        assert all(r['started'] and not r['timed_out'] and r['process_group_stopped'] for r in report['commands'])
        assert all(r['exit_code'] == 0 for r in report['commands'][:3])
        for command in report['commands']:
            checked(command['stdout'])
            checked(command['stderr'])
        if name == 'correct':
            assert report['status'] == execution['status'] == replay['functional_status'] == 'PASS'
            assert execution['sequential_return_pairs'] == 1170 and execution['concurrent_trials'] == 20
            assert report['commands'][-1]['exit_code'] == 0
        else:
            assert report['status'] == execution['status'] == replay['functional_status'] == 'FAIL'
            assert report['commands'][-1]['exit_code'] == 1
            failure = execution['first_failure']
            expected = ('f0', 'RETURN_VALUE_MISMATCH', 1) if number == 1 else ('f5', 'COMPLETE_PAGE_MISMATCH', 2)
            assert failure['kind'] == 'sequential'
            assert (failure['export'], failure['reason'], execution['sequential_return_pairs']) == expected
            assert execution['behavioral_mismatch'] is True and execution['concurrent_trials'] == 0
        original = campaign['variants'][number]
        assert original['name'] == name
        for key, path in [('build_report', build/'report.json'), ('native_report', native/'report.json'),
                          ('worker_result', native/'worker-result.json'), ('readback', native/'readback.json')]:
            assert original[key] == historic_identity(path)
        for side in ('subject', 'reference'):
            key = 'native_' + side + '_calls'
            assert original[key] == report[key] == execution[key] == replay[key]
        results.append(dict(name=name, original_status=report['status'],
            outcome=original['outcome'], source_sha256=source_sha, replay=replay,
            native_report=historic_identity(native/'report.json')))
    for side in ('subject', 'reference'):
        key = 'native_' + side + '_calls'
        assert campaign[key] == sum(r['replay'][key] for r in results)
    failed = read(retained/'native-correct-r1/worker-result.json')
    failed_native = read(retained/'native-correct-r1/report.json')
    failed_campaign = read(retained/'campaign-r1/report.json')
    assert failed_campaign['status'] == failed_native['status'] == failed['status'] == 'FAIL'
    assert failed_native['reference_c_compiler_invocations'] == 1
    assert failed_native['native_call_count_known'] is failed['native_call_count_known'] is True
    assert failed_native['native_subject_calls'] == failed_native['native_reference_calls'] == 0
    assert failed['native_subject_calls'] == failed['native_reference_calls'] == 0
    assert failed['bound_functions'] == {} and failed['sealed_images'] == []
    assert failed['loaded_text_observations'] == []
    assert failed['error'] == "AttributeError(\"module 'fcntl' has no attribute 'F_SEAL_SEAL'\")"
    assert checked(failed['case_stream']).read_bytes() == b''
    assert checked(failed['sequential_memory']).read_bytes() == b''
    assert failed_campaign['new_reference_c_compiler_invocations'] == 1
    assert failed_campaign['new_reference_c_compiler_invocations_known'] is True
    assert failed_campaign['native_call_count_known'] is False
    assert failed_campaign['native_subject_calls'] is failed_campaign['native_reference_calls'] is None
    full_readback()
    assert identity(archive) == archive_id and identity(index_path) == index_id
    result = dict(schema='heptakernel.linux-atomic64-derived-native-capsule-replay.v1',
        status='PASS', archive=archive_id, index=index_id,
        original_reader_git_sha1=DRIVER_GIT, original_reader_sha256=DRIVER_SHA,
        restored_files=407, restored_members=514, restored_payload_bytes=36172547,
        all_file_bytes_and_modes_verified=True, original_failure_reports_unchanged=True,
        original_environment_failure=dict(c_compiler_invocations=1,
            native_subject_calls=0, native_reference_calls=0, original_status='FAIL'),
        variants=results, original_campaign_hia_calls=campaign['native_subject_calls'],
        original_campaign_c_calls=campaign['native_reference_calls'],
        restoration_and_readback_hia_compiler_invocations=0,
        restoration_and_readback_c_compiler_invocations=0, new_native_calls=0,
        guest_executions=0, process_launch_and_dlopen_forbidden=True)
    save(output/'report.json',result)
    print(json.dumps({key:result[key] for key in ('status','restored_files','restored_members',
        'original_campaign_hia_calls','original_campaign_c_calls','new_native_calls')},sort_keys=True))

if __name__ == '__main__':
    main()
