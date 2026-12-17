#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal one completed data-only CI audit using original retained bytes only."""
from pathlib import Path
import base64
import hashlib
import io
import json
import re
import zipfile

ROOT = Path(__file__).resolve().parent
REPO_PREFIX = 'validation/brk-mlock-admission-source-model-8180/ci-pass-49958890852/'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def read(path):
    need(path.is_file() and not path.is_symlink(), 'regular data input')
    return path.read_bytes()


def main():
    original = {}
    def take(relative):
        raw = read(ROOT / relative)
        original[relative] = raw
        return raw
    run = json.loads(take('run-api-original.json'))
    need(run['id'] == 49958890852 and run['head_sha'] == 'e9501649e56c56231683d8ae67598666aa215694'
         and run['status'] == 'completed' and run['conclusion'] == 'success'
         and run['event'] == 'push' and run['run_attempt'] == 1
         and run['path'] == '.github/workflows/brk-mlock-saved-model-review.yml', 'exact successful run')
    archive = take('artifact.zip')
    need(len(archive) == 3442291 and identity(archive)['sha256'] ==
         'bd0f4d31dd3f6a5bc522afe29076373790fc8558553ac1d6b085cdfd85107488', 'API archive digest')
    members = []
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        need(len(z.infolist()) == 40 and len(set(z.namelist())) == 40, 'complete archive member inventory')
        for info in z.infolist():
            name = info.filename
            need(not info.is_dir() and not Path(name).is_absolute() and '..' not in Path(name).parts,
                 'regular confined archive member')
            raw = take('retained/' + name)
            need(raw == z.read(info) and len(raw) == info.file_size, 'complete archive-member byte binding')
            members.append(dict(path=name, **identity(raw)))
    retained = {p.relative_to(ROOT / 'retained').as_posix()
                for p in (ROOT / 'retained').rglob('*') if p.is_file()}
    need(retained == {r['path'] for r in members}, 'complete retained inventory')
    reviewer = original['retained/reviewer.py']
    runner_source = original['retained/runner.py']
    manifest_raw = original['retained/candidate-inputs.json']
    need(identity(reviewer)['git_blob'] == 'd3221026b94350dc324115cfa51ac60d59318691'
         and identity(runner_source)['git_blob'] == 'c36150c9f8c86a43b28ba8f20cfaf00f42b32e58'
         and identity(manifest_raw)['git_blob'] == 'e382e7206dca37ac0f45fc5a4d5c62d9966af2e2',
         'unchanged fixed reviewer, runner and manifest')
    manifest = json.loads(manifest_raw)
    need(manifest['restored_file_count'] == len(manifest['files']) == 31, 'fixed restored inputs')
    for row in manifest['files']:
        need(identity(original['retained/restored/' + row['path']]) ==
             {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}, 'all original restored byte identities')
    review_raw = original['retained/review/review.json']
    review = json.loads(review_raw)
    local_path = ROOT.parent / 'mlock-saved-model-independent-01/review.json'
    local_raw = read(local_path)
    need(identity(local_raw)['git_blob'] == '5ee197f1447f02f300b649049f06d7a95971f4c9', 'original local review')
    local_review = json.loads(local_raw)
    changed = [key for key in local_review if local_review[key] != review[key]]
    need(set(local_review) == set(review) and changed == ['input_files', 'restoration_root'],
         'all result fields equal local audit except input/restoration locations')
    need(review['status'] == 'PASS' and review['blocking_findings'] == [] and
         review['scope_attribution']['original_attempts_and_source_returns'] == 2474 and
         review['scope_attribution']['new_reviewer_HIA_entries'] == 0 and
         review['scope_attribution']['new_reviewer_compiler_linker_native_provider_library_guest_entries'] == 0,
         'completed saved-data audit scope')
    result = json.loads(original['retained/runner-result.json'])
    invocation = json.loads(original['retained/invocation.json'])
    need(result['ci_run_id'] == '49958890852' and result['ci_run_attempt'] == '1' and
         result['ci_commit'] == run['head_sha'] and result['status'] == 'PASS' and
         result['original_model_cases_audited'] == 2474 and result['reviewer_process_started'] is True
         and result['reviewer_commands'] == [invocation] and result['python'].startswith('3.12.16 '),
         'one completed original reviewer child')
    need(invocation['started'] is True and invocation['exit_code'] == 0 and
         invocation['environment'] == dict(PATH='', LC_ALL='C') and invocation['timeout_seconds'] == 600,
         'exact saved child result')
    need(invocation['argv'] == [
        '/opt/hostedtoolcache/Python/3.12.16/x64/bin/python3', '-I', '-S', '-B',
        '/home/runner/work/HeptaKernel/HeptaKernel/tools/review_disk_init_brk_mlock_saved_model.py',
        '--input-root', '/home/runner/work/HeptaKernel/HeptaKernel/ci-brk-mlock-saved-model-review-01/restored',
        '--output', '/home/runner/work/HeptaKernel/HeptaKernel/ci-brk-mlock-saved-model-review-01/review'],
        'exact original reviewer argv')
    for key in ('new_HIA_model_calls', 'new_compiler_calls', 'new_linker_calls', 'subject_entries',
                'provider_entries', 'native_libraries_loaded', 'guest_executions'):
        need(result[key] == 0, 'no emitted or source subject entry')
    need(result['runtime_activation'] is False and result['full_linux_acceptance'] == 'HOLD',
         'retained complete-system boundary')
    for stream in ('stdout', 'stderr'):
        need(identity(original['retained/review.' + stream]) == invocation[stream], 'original child streams')
    log_raw = take('job.log')
    declared, parts, complete = {}, {}, []
    for line in log_raw.decode().splitlines():
        if ' HK_MLOCK_AUDIT_FILE ' in line:
            row = json.loads(line.split(' HK_MLOCK_AUDIT_FILE ', 1)[1])
            need(row['path'] not in declared, 'unique original log declaration')
            declared[row['path']] = row
        elif ' HK_MLOCK_AUDIT_PART ' in line:
            name, index, encoded = line.split(' HK_MLOCK_AUDIT_PART ', 1)[1].split(' ', 2)
            bucket = parts.setdefault(name, {})
            need(int(index) not in bucket, 'unique original base64 part')
            bucket[int(index)] = encoded
        elif ' HK_MLOCK_AUDIT_MISSING ' in line:
            raise ValueError('successful audit unexpectedly lacks a raw file')
        elif ' HK_MLOCK_AUDIT_COMPLETE ' in line:
            complete.append(json.loads(line.split(' HK_MLOCK_AUDIT_COMPLETE ', 1)[1]))
    expected_names = {'review/review.json', 'review.stdout', 'review.stderr',
                      'restoration.json', 'invocation.json', 'runner-result.json'}
    need(set(declared) == set(parts) == expected_names and len(complete) == 1
         and complete[0]['status'] == 'PASS', 'complete original log-export inventory')
    for name, row in declared.items():
        need(set(parts[name]) == set(range(row['parts'])), 'complete ordered base64 parts')
        payload = ''.join(parts[name][i] for i in range(row['parts']))
        raw = base64.b64decode(payload, validate=True)
        need(base64.b64encode(raw).decode() == payload and raw == original['retained/' + name]
             and identity(raw) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')},
             'every original logged byte equals archived member')
    tree = ROOT / 'sealed-tree'
    need(not tree.exists(), 'fresh delivery directory')
    entries = []
    def put(relative, raw, role):
        destination = tree / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as f:
            need(f.write(raw) == len(raw), 'complete delivery write')
        need(read(destination) == raw, 'full delivery readback')
        entries.append(dict(path=REPO_PREFIX + relative, mode='100644', type='blob',
                            sha=identity(raw)['git_blob'], role=role, local_path=str(destination),
                            **identity(raw)))
    for name in sorted(expected_names):
        put(name, original['retained/' + name], 'original successful CI output, unchanged bytes')
    put('job.log', log_raw, 'original complete decoded job log')
    put('run-api-original.json', original['run-api-original.json'], 'original API UTF-8 response string')
    put('artifact-readback.json', take('artifact-readback.json'), 'complete original ZIP member readback')
    put('seal_successful_saved_mlock_review.py', read(Path(__file__)), 'data-only sealing method, no subprocess')
    archive_parts = []
    for index, start in enumerate(range(0, len(archive), 393216)):
        name = 'parts/artifact.zip.part-' + str(index).zfill(4) + '.b64'
        raw = base64.b64encode(archive[start:start + 393216]) + b'\n'
        put(name, raw, 'canonical lossless original ZIP bytes')
        archive_parts.append(dict(path=REPO_PREFIX + name, **identity(raw)))
    recovered = b''.join(base64.b64decode(read(tree / ('parts/artifact.zip.part-' + str(i).zfill(4) + '.b64'))[:-1],
                                        validate=True) for i in range(len(archive_parts)))
    need(recovered == archive, 'whole original ZIP recovered from every part')
    for name, raw in original.items():
        need(read(ROOT / name) == raw, 'final original input readback')
    need(read(local_path) == local_raw, 'unchanged original local report')
    report = dict(schema='heptakernel.saved-mlock-CI-success-byte-review.v1', status='PASS',
        run_id=49958890852, job_id=153988920149, source_commit=run['head_sha'], artifact_id=17071928445,
        original_archive=identity(archive), archive_members=members, lossless_archive_parts=archive_parts,
        original_CI_review=identity(review_raw), original_local_review=identity(local_raw),
        different_review_fields=changed, all_other_review_fields_equal=True,
        original_cases_audited=2474, original_CI_reviewer_processes=1,
        every_log_export_matches_original_ZIP_member=True, all_original_inputs_final_readback=True,
        raw_original_JSON_reserialized=False, new_HIA_model_calls=0, new_compiler_calls=0,
        new_linker_calls=0, new_reviewer_calls=0, new_native_provider_library_guest_entries=0,
        runtime_activation=False, full_linux_acceptance='HOLD')
    put('independent-byte-review.json', (json.dumps(report, indent=2, sort_keys=True) + '\n').encode(),
        'independent inert archive, log, source and outcome binding')
    ready = dict(schema='heptakernel.saved-mlock-CI-success-ready-tree.v1', status='LOCAL_FULL_BYTE_REVIEW_PASS',
        original_archive=identity(archive), original_review=identity(review_raw), entries=entries,
        original_files_rewritten=False, remote_blobs_created=False, refs_moved=False)
    (ROOT / 'local-ready-tree.json').write_text(json.dumps(ready, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status='PASS', files=len(entries), original_ZIP_members=len(members),
                         original_cases_audited=2474, archive_parts=len(archive_parts),
                         original_review=identity(review_raw), new_HIA_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
