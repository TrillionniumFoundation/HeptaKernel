#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record the first CCITT/ITU source campaign in an isolated CI directory."""
import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = 'validation/kernel-continuation-g6-20261230'
BASE = '52cff6c3cc2d6df9901c4c788975e4ee0095e1fd'
BRANCH = 'hia/crc-ccitt-itu-source-v1-r1'
WORKFLOW = '.github/workflows/source-linux-crc-ccitt-itu-v1.yml'
CONTROLLER = 'tools/run_linux_crc_ccitt_itu_source_ci_v1.py'
# source path, isolated destination, complete byte count, original Git blob
INPUTS = [
    (SNAPSHOT+'/ccitt-prepared/tools/author_linux_crc_ccitt_itu_v1.py',
     'tools/author_linux_crc_ccitt_itu_v1.py', 10136, '03fb8daa9e404894f75f918d3868b48daab07599'),
    (SNAPSHOT+'/ccitt-prepared/tests/linux_crc_ccitt_itu_v1_text.py',
     'tests/linux_crc_ccitt_itu_v1_text.py', 18150, '92bf80be700616dbd7f487bdad8481a7131aad0f'),
    (SNAPSHOT+'/ccitt-prepared/tests/test_linux_crc_ccitt_itu_v1_source.py',
     'tests/test_linux_crc_ccitt_itu_v1_source.py', 9480, 'b0fd78122bd71171c7e8a4e9df63cd00fb317f5c'),
    (SNAPSHOT+'/ccitt-originals/reconstructed-initial-lock-candidate.json',
     'compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json',
     14530, 'e016e4b240b5f62417d0ca9b1dbde6517d77881d'),
    ('tools/author_linux_bitmap_complement_dynamic_v2.py',
     'tools/author_linux_bitmap_complement_dynamic_v2.py', 9113, '4d7a29bd01399261ecd56178aa01e26705311887'),
]
for original, size, blob in [
    ('lib/crc/crc-ccitt.c', 2984, 'f8692c3de101a65bf711bed9abe90c3fcfc25a1c'),
    ('lib/crc/crc-itu-t.c', 2829, '6e413a290f54f53c6ec327af86d6ae6f903cd108'),
    ('include/linux/crc-ccitt.h', 369, 'cd4f420231bab97e8c90b5e2490edbe566fc04c9'),
    ('include/linux/crc-itu-t.h', 530, '2f991a427aded803da2bf7365662e18eb76451a3'),
]:
    INPUTS.append((SNAPSHOT+'/ccitt-originals/'+original,
                   'tests/linux_reference/crc_ccitt_itu_v1_locked/'+original, size, blob))
GENERATED = [
    'src/linux_crc_ccitt_itu_v1.hepta',
    'src/linux_crc_ccitt_itu_v1.LICENSE',
    'compatibility/native-linux-crc-ccitt-itu-v1-abi.json',
]
GROUPS = [
    'all_512_original_table_entries_through_both_bulk_and_byte_HIA_texts',
    'all_low_crc_bytes_and_five_high_bytes_across_both_bit_directions',
    'full_u64_crc_and_byte_carriers_with_direction_specific_check_values',
    'complete_owner_canaries_full_u64_extents_and_preaccess_refusal',
    '8193_byte_retained_owners_four_part_continuation_and_scalar_bulk_composition',
    'exact_metadata_types_call_free_readonly_effects_and_unchanged_inputs',
]

def blob_sha(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def identity(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Not a regular file: '+str(path))
    data = path.read_bytes()
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob_sha=blob_sha(data), mode=stat.S_IMODE(info.st_mode))

def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2)+'\n', encoding='utf-8')

def copy_new(source, target):
    if source.is_symlink():
        raise ValueError('Symlink input: '+str(source))
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as stream:
        stream.write(source.read_bytes())
    target.chmod(0o644)

def validate_lock(work):
    lock = json.loads((work/'compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json').read_text())
    assert lock['schema'] == 'heptakernel.linux-crc-ccitt-itu-source-lock.v1'
    assert lock['commit'] == '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert lock['repository'] == 'torvalds/linux'
    assert lock['source_only'] is True and lock['source_only_initial_lock'] is True
    assert lock['complete_original_C_build_dependency_closure'] is False
    assert lock['full_original_kernel_translation_unit_compiled'] is False
    assert all(lock[name] == 0 for name in ('HIA_calls', 'compiler_calls', 'original_C_calls', 'source_VM_calls'))
    assert lock['recovery']['status'] == 'RECONSTRUCTED_CANDIDATE_NOT_PREVIOUS_EXACT_LOCK'
    assert lock['recovery']['previous_exact_lock_bytes_available_in_current_cache'] is False
    assert lock['recovery']['previous_known_lock'] == {
        'bytes': 12296, 'sha256': '473e608a9687b1ee0aa0ca5adcbc0f0014f9855a765ef497dd4ad1d3887240a7'}
    expected = {dest: (size, blob) for _, dest, size, blob in INPUTS if '/linux_reference/' in dest}
    assert len(lock['files']) == len(expected) == 4
    seen = set()
    for row in lock['files']:
        path = row['local_path']
        assert path in expected and path not in seen
        seen.add(path)
        item = identity(work/path)
        assert (item['bytes'], item['git_blob_sha']) == expected[path]
        assert (item['bytes'], item['sha256'], item['mode']) == (row['bytes'], row['sha256'], row['mode'])
        assert row['git_blob'] == item['git_blob_sha']
    assert len(lock['definitions']) == 14
    total = 0
    for row in lock['definitions']:
        assert row['parent_path'] in expected
        data = (work/row['parent_path']).read_bytes()
        start, size = row['byte_offset'], row['bytes']
        assert type(start) is int and type(size) is int and start >= 0 and size > 0
        assert start+size <= len(data)
        piece = data[start:start+size]
        assert piece == row['text'].encode('utf-8')
        assert hashlib.sha256(piece).hexdigest() == row['sha256']
        assert data[:start].count(b'\n')+1 == row['first_line']
        total += size
    assert total == lock['exact_region_bytes'] == 5090
    return dict(status='PASS', original_files=4, exact_regions=14, exact_region_bytes=total,
                scope='New source-only review of the distinct reconstructed lock; no inherited execution qualification.')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not args.output.is_absolute():
        raise ValueError('Output must be absolute')
    out = args.output
    out.mkdir(mode=0o700)
    work = out/'workspace'
    work.mkdir(mode=0o700)
    report = dict(schema='heptakernel.ccitt-itu-first-source-ci.v1', status='RUNNING',
                  source_base=BASE, source_model_only=True, full_linux_acceptance='HOLD',
                  native_HIA_calls=0, original_C_calls=0, compiler_calls=0,
                  library_loads=0, guest_boots=0, author_invocations_attempted=0,
                  source_test_invocations_attempted=0, commands=[])
    began = time.monotonic_ns()
    def checkpoint():
        write_json(out/'campaign.json', report)
    def run(label, command, timeout):
        child_env = {'LANG': 'C', 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}
        row = dict(label=label, argv=command, cwd=str(work), environment=child_env,
                   timeout_seconds=timeout, status='RUNNING', process_started=False,
                   cleanup_events=[], cleanup_errors=[],
                   started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        report['commands'].append(row)
        checkpoint()
        start = time.monotonic_ns()
        process = None
        stdout_path, stderr_path = out/(label+'.stdout'), out/(label+'.stderr')
        def stop_and_reap():
            if process is None:
                return
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    row['cleanup_events'].append('SIGKILL sent to owned process group')
                except ProcessLookupError:
                    row['cleanup_events'].append('Owned process group already absent')
                except BaseException as error:
                    row['cleanup_errors'].append(dict(operation='killpg', error=repr(error)))
            try:
                process.wait(timeout=10)
                row['cleanup_events'].append('Owned child reaped')
            except BaseException as error:
                row['cleanup_errors'].append(dict(operation='bounded_wait', error=repr(error)))
        try:
            # Child bytes go directly to distinct raw files, including before a timeout.
            with stdout_path.open('xb', buffering=0) as stdout_stream, stderr_path.open('xb', buffering=0) as stderr_stream:
                try:
                    process = subprocess.Popen(command, cwd=work, env=child_env,
                                               stdout=stdout_stream, stderr=stderr_stream,
                                               start_new_session=True)
                    row.update(pid=process.pid, process_started=True)
                    checkpoint()
                    process.wait(timeout=timeout)
                    row.update(returncode=process.returncode, status='COMPLETED')
                except subprocess.TimeoutExpired as error:
                    row.update(status='TIMEOUT', error=repr(error))
                    stop_and_reap()
                except BaseException as error:
                    row.update(status='FAILED_TO_START_OR_INTERRUPTED', error=repr(error))
                    stop_and_reap()
        except BaseException as error:
            row.update(status='RAW_OUTPUT_OR_CLEANUP_FAILURE', error=repr(error))
            stop_and_reap()
        finally:
            row['returncode'] = None if process is None else process.poll()
            row['terminal_observed'] = process is not None and row['returncode'] is not None
            row['ended_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            row['duration_monotonic_ns'] = time.monotonic_ns()-start
            row['stdout'] = identity(stdout_path) if stdout_path.is_file() else None
            row['stderr'] = identity(stderr_path) if stderr_path.is_file() else None
            checkpoint()
        if row.get('returncode') != 0 or row['status'] != 'COMPLETED' or row['cleanup_errors']:
            raise RuntimeError(label+' did not complete successfully')
        return stdout_path.read_bytes()
    try:
        assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize
        assert os.environ.get('GITHUB_EVENT_NAME') == 'push'
        assert os.environ.get('GITHUB_REF') == 'refs/heads/'+BRANCH
        assert os.environ.get('GITHUB_RUN_ATTEMPT') == '1'
        head = os.environ['GITHUB_SHA']
        assert len(head) == 40 and all(c in '0123456789abcdef' for c in head)
        report['github'] = {key: os.environ[key] for key in
                            ['GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_EVENT_NAME', 'GITHUB_REF']}
        report['python'] = dict(executable=sys.executable, resolved=str(Path(sys.executable).resolve()),
                                version=sys.version, binary=identity(Path(sys.executable).resolve()))
        report['orchestration_inputs'] = {path: identity(ROOT/path) for path in [CONTROLLER, WORKFLOW]}
        for path, dest in [(CONTROLLER, 'controller.py'), (WORKFLOW, 'workflow.yml')]:
            copy_new(ROOT/path, out/dest)
        report['frozen_inputs'] = {}
        for source, dest, size, blob in INPUTS:
            item = identity(ROOT/source)
            assert item['bytes'] == size and item['git_blob_sha'] == blob and item['mode'] == 0o644
            report['frozen_inputs'][dest] = dict(item, checkout_path=source)
            copy_new(ROOT/source, work/dest)
            assert identity(work/dest) == item
        for directory in ['src', 'compatibility', 'tools', 'tests']:
            (work/directory).mkdir(parents=True, exist_ok=True)
        report['reconstructed_lock_review'] = validate_lock(work)
        write_json(out/'reconstructed-lock-review.json', report['reconstructed_lock_review'])
        checkpoint()
        author = [sys.executable, '-I', '-S', '-B', str(work/'tools/author_linux_crc_ccitt_itu_v1.py'), '--write']
        report['author_invocations_attempted'] += 1
        author_result = json.loads(run('author', author, 60))
        assert author_result['status'] == 'SOURCE_PASS'
        assert author_result['hia_functions'] == author_result['exports'] == 4
        assert author_result['original_table_entries_checked'] == 512
        assert author_result['physical_argument_words'] == [4, 2, 4, 2]
        assert all(author_result[key] == 0 for key in ['compiler_calls', 'native_calls', 'actual_original_C_calls'])
        assert author_result['full_linux_acceptance'] == 'HOLD'
        report['author_result'] = author_result
        frozen_originals = {
            dest: {key: item[key] for key in ['bytes', 'sha256', 'git_blob_sha', 'mode']}
            for dest, item in report['frozen_inputs'].items()}
        assert {dest: identity(work/dest) for _, dest, _, _ in INPUTS} == frozen_originals
        complete = dict(frozen_originals)
        complete.update({path: identity(work/path) for path in GENERATED})
        assert len(complete) == 12
        assert author_result['source_sha256'] == complete[GENERATED[0]]['sha256']
        report['source_campaign_inputs'] = complete
        checkpoint()
        command = [sys.executable, '-I', '-S', '-B', str(work/'tests/test_linux_crc_ccitt_itu_v1_source.py'),
                   '--output', str(out/'source-tests')]
        report['source_test_invocations_attempted'] += 1
        run('source-tests', command, 900)
        tests = json.loads((out/'source-tests/report.json').read_text())
        assert tests['status'] == 'PASS' and tests['source_model_only'] is True
        assert tests['functional_groups_completed'] == GROUPS
        assert all(tests[key] == 0 for key in ['native_HIA_calls', 'original_C_calls', 'compiler_calls', 'library_loads'])
        assert tests['full_linux_acceptance'] == 'HOLD'
        assert tests['source_inputs'] == {path: {key: item[key] for key in ['bytes', 'sha256']}
                                         for path, item in complete.items()}
        assert {dest: identity(work/dest) for _, dest, _, _ in INPUTS} == frozen_originals
        assert {path: identity(work/path) for path in complete} == complete
        assert {dest: identity(ROOT/source) for source, dest, _, _ in INPUTS} == {
            dest: {key: item[key] for key in ['bytes', 'sha256', 'git_blob_sha', 'mode']}
            for dest, item in report['frozen_inputs'].items()}
        report['source_tests'] = {key: value for key, value in tests.items() if key != 'source_inputs'}
        report['status'] = 'SOURCE_ONLY_PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        (out/'traceback.txt').write_text(traceback.format_exc(), encoding='utf-8')
    finally:
        report['duration_monotonic_ns'] = time.monotonic_ns()-began
        expected = ['workspace/'+dest for _, dest, _, _ in INPUTS] + ['workspace/'+path for path in GENERATED]
        expected += ['author.stdout', 'author.stderr', 'source-tests.stdout', 'source-tests.stderr', 'source-tests/report.json']
        report['missing_expected_files'] = [path for path in expected if not (out/path).is_file()]
        checkpoint()
        files = []
        for path in sorted(out.rglob('*')):
            if path.is_symlink():
                raise RuntimeError('Unexpected symlink in evidence')
            if path.is_file():
                data = path.read_bytes()
                files.append(dict(path=path.relative_to(out).as_posix(), **identity(path),
                                  base64=base64.b64encode(data).decode('ascii')))
        assert len(files) <= 64 and sum(x['bytes'] for x in files) <= 1048576
        bundle = dict(schema='heptakernel.ccitt-itu-source-evidence-capsule.v1',
                      status=report['status'], github=report.get('github'), file_count=len(files),
                      logical_bytes=sum(x['bytes'] for x in files), files=files)
        payload = (json.dumps(bundle, sort_keys=True, separators=(',', ':'))+'\n').encode('utf-8')
        (out/'evidence-capsule.json').write_bytes(payload)
        encoded = base64.b64encode(payload).decode('ascii')
        pieces = [encoded[i:i+4096] for i in range(0, len(encoded), 4096)]
        capsule_id = hashlib.sha256(payload).hexdigest()
        header = dict(bytes=len(payload), sha256=capsule_id, capsule_id=capsule_id,
                      git_blob_sha=blob_sha(payload), parts=len(pieces), status=report['status'],
                      github=report.get('github'), encoding='base64-utf8-json')
        print('HEPTA_CCITT_SOURCE_CAPSULE_BEGIN '+json.dumps(header, sort_keys=True), flush=True)
        for index, piece in enumerate(pieces):
            print('HEPTA_CCITT_SOURCE_CAPSULE_PART '+capsule_id+' '+str(index)+' '+str(len(pieces))+' '+piece, flush=True)
        print('HEPTA_CCITT_SOURCE_CAPSULE_END '+json.dumps(header, sort_keys=True), flush=True)
    return 0 if report['status'] == 'SOURCE_ONLY_PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
