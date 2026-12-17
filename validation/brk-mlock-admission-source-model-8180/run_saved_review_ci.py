#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore fixed inert model records and run one independently reviewed data audit.

The only child command is the pinned Python saved-transcript reviewer.
Original HIA/model/driver/compiler files are data, never imported or executed.
This runner does not compile, link, load or enter any kernel component.
"""
from pathlib import Path, PurePosixPath
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys

MANIFEST_PATH = 'validation/brk-mlock-admission-source-model-8180/independent-review-inputs.json'
MANIFEST_BLOB = 'e382e7206dca37ac0f45fc5a4d5c62d9966af2e2'
REVIEWER_PATH = 'tools/review_disk_init_brk_mlock_saved_model.py'
REVIEWER_BLOB = 'd3221026b94350dc324115cfa51ac60d59318691'
REVIEWER_SHA = '0b3f99770867b7ac332d52f44565431fa2c36334d6de7629f7570ec31f476143'
OUTPUT_NAMES = ('review/review.json', 'review.stdout', 'review.stderr',
                'restoration.json', 'invocation.json', 'runner-result.json')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def regular(path):
    need(path.is_file() and not path.is_symlink(), 'regular file required: ' + str(path))
    return path.read_bytes()


def relative(root, name):
    part = PurePosixPath(name)
    need(name and not part.is_absolute() and all(x not in ('..', '.') for x in part.parts)
         and part.as_posix() == name, 'canonical relative path')
    path = root.joinpath(*part.parts)
    walk = path
    while walk != root:
        need(not walk.is_symlink(), 'symlink refused: ' + str(walk))
        walk = walk.parent
    return path


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(regular(path) == raw, 'saved complete bytes changed')


def publish_raw_files(output):
    """Log canonical base64 chunks; original JSON is never reserialized."""
    for name in OUTPUT_NAMES:
        path = relative(output, name)
        if not path.is_file():
            print('HK_MLOCK_AUDIT_MISSING ' + name, flush=True)
            continue
        raw = regular(path)
        payload = base64.b64encode(raw).decode('ascii')
        parts = [payload[n:n + 4096] for n in range(0, len(payload), 4096)] or ['']
        print('HK_MLOCK_AUDIT_FILE ' + json.dumps(
            {'path': name, **identity(raw), 'parts': len(parts)}, sort_keys=True), flush=True)
        for index, part in enumerate(parts):
            print('HK_MLOCK_AUDIT_PART ' + name + ' ' + str(index) + ' ' + part, flush=True)
        need(regular(path) == raw, 'export bytes changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and __debug__ and not sys.flags.optimize, 'use Python -I -S -B without optimization')
    repo = args.repository.resolve()
    output = args.output.absolute()
    need(repo.is_dir() and not output.exists(), 'existing checkout and fresh output directory')
    output.mkdir(parents=True)
    restored = output / 'restored'
    sources = {}
    snapshots = {}
    result = {
        'schema': 'heptakernel.brk-mlock-saved-model-CI-audit.v1', 'status': 'STARTED',
        'new_HIA_model_calls': 0, 'new_compiler_calls': 0, 'new_linker_calls': 0,
        'subject_entries': 0, 'provider_entries': 0, 'native_libraries_loaded': 0,
        'guest_executions': 0, 'runtime_activation': False,
        'full_linux_acceptance': 'HOLD', 'reviewer_process_started': False,
        'reviewer_commands': [], 'python': sys.version,
        'ci_commit': os.environ.get('GITHUB_SHA'), 'ci_run_id': os.environ.get('GITHUB_RUN_ID'),
        'ci_run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
    }
    failure = None
    try:
        def take(path):
            raw = regular(path)
            key = str(path)
            if key in sources:
                need(identity(raw) == sources[key], 'input changed on repeated read')
            sources[key] = identity(raw)
            return raw

        def retain(name, raw):
            path = relative(output, name)
            save(path, raw)
            snapshots[str(path)] = identity(raw)

        own = take(Path(__file__).resolve())
        manifest_raw = take(relative(repo, MANIFEST_PATH))
        need(identity(manifest_raw)['git_blob'] == MANIFEST_BLOB, 'frozen restoration manifest')
        manifest = json.loads(manifest_raw)
        need(manifest['schema'] == 'heptakernel.brk-mlock-saved-model-review-candidate-inputs.v1'
             and manifest['status'] == 'NOT_EXECUTED', 'preserve historical candidate declaration')
        reviewer = relative(repo, REVIEWER_PATH)
        reviewer_raw = take(reviewer)
        need(identity(reviewer_raw) == {
            'bytes': 52889, 'git_blob': REVIEWER_BLOB, 'sha256': REVIEWER_SHA},
            'exact independently reviewed Python data audit')
        need(manifest['reviewer']['git_blob'] == REVIEWER_BLOB
             and manifest['reviewer']['sha256'] == REVIEWER_SHA, 'reviewer/manifest agreement')
        entries = manifest['files']
        need(len(entries) == manifest['restored_file_count'] == 31
             and len({row['path'] for row in entries}) == 31, 'complete unique original file mapping')
        restored_rows = []
        for row in entries:
            original = take(relative(repo, row['checkout_path']))
            if 'encoding' in row:
                need(row['path'] == 'model-01/cases.jsonl.gz'
                     and row['encoding'] == 'base64_ascii_final_LF_decode_validate_true',
                     'only the fixed original gzip transport is decoded')
                need(identity(original) == row['transport_identity'], 'whole base64 transport identity')
                need(original.endswith(b'\n') and b'\n' not in original[:-1], 'one final LF')
                raw = base64.b64decode(original[:-1], validate=True)
                need(base64.b64encode(raw) + b'\n' == original, 'canonical lossless base64')
            else:
                raw = original
            wanted = {key: row[key] for key in ('bytes', 'git_blob', 'sha256')}
            need(identity(raw) == wanted, 'fixed original restored identity: ' + row['path'])
            destination = relative(restored, row['path'])
            save(destination, raw)
            snapshots[str(destination)] = wanted
            restored_rows.append({'path': row['path'], 'checkout_path': row['checkout_path'],
                                  'identity': wanted})
        retain('runner.py', own)
        retain('reviewer.py', reviewer_raw)
        retain('candidate-inputs.json', manifest_raw)
        restoration = {'schema': 'heptakernel.brk-mlock-raw-restoration.v1',
                       'status': 'PASS', 'files': restored_rows,
                       'raw_original_JSON_preserved': True,
                       'original_project_files_executed': False,
                       'manifest': identity(manifest_raw), 'reviewer': identity(reviewer_raw)}
        retain('restoration.json', encoded(restoration))
        command = {
            'argv': [sys.executable, '-I', '-S', '-B', str(reviewer),
                     '--input-root', str(restored), '--output', str(output / 'review')],
            'environment': {'PATH': '', 'LC_ALL': 'C'}, 'timeout_seconds': 600,
            'cwd': str(output), 'started': False,
        }
        result['reviewer_commands'].append(command)
        with (output / 'review.stdout').open('xb') as out, (output / 'review.stderr').open('xb') as err:
            process = subprocess.Popen(command['argv'], stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, env=command['environment'],
                                       cwd=output, close_fds=True)
            command['started'] = result['reviewer_process_started'] = True
            try:
                process.wait(timeout=600)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                command['exit_code'] = process.returncode
        for stream in ('stdout', 'stderr'):
            path = output / ('review.' + stream)
            path.chmod(0o600)
            command[stream] = identity(regular(path))
        retain('invocation.json', encoded(command))
        need(command['exit_code'] == 0 and command['stderr']['bytes'] == 0,
             'the single pure data audit did not succeed')
        raw_review = regular(output / 'review/review.json')
        review = json.loads(raw_review)
        need(review['schema'] == 'heptakernel.brk-mlock-admission-saved-model-independent-review.v1'
             and review['status'] == 'PASS' and review['blocking_findings'] == [],
             'actual complete review result')
        need(review['independently_checked_original_counts']['completed_model_calls'] == 2474
             and review['scope_attribution']['new_reviewer_HIA_entries'] == 0
             and review['scope_attribution']['new_reviewer_project_module_loads'] == 0
             and review['scope_attribution']['new_reviewer_compiler_linker_native_provider_library_guest_entries'] == 0,
             'all original rows and zero new component/model execution')
        snapshots[str(output / 'review/review.json')] = identity(raw_review)
        for path, wanted in sources.items():
            need(identity(regular(Path(path))) == wanted, 'checkout original changed')
        for path, wanted in snapshots.items():
            need(identity(regular(Path(path))) == wanted, 'retained original changed')
        for stream in ('stdout', 'stderr'):
            need(identity(regular(output / ('review.' + stream))) == command[stream], 'audit command stream changed')
        result.update(status='PASS', original_model_cases_audited=2474,
                      review=identity(raw_review), original_sources=sources,
                      retained_snapshots=snapshots, all_originals_final_whole_readback=True,
                      runner=identity(own), reviewer=identity(reviewer_raw))
    except BaseException as exc:
        result.update(status='FAILED', error_type=type(exc).__name__, error=str(exc),
                      original_sources=sources, retained_snapshots=snapshots)
        failure = exc
    destination = output / 'runner-result.json'
    try:
        save(destination, encoded(result))
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    publish_raw_files(output)
    if failure is not None:
        raise failure
    print('HK_MLOCK_AUDIT_COMPLETE ' + json.dumps(
        {'status': 'PASS', 'original_cases': 2474, 'new_HIA_calls': 0,
         'review': result['review']}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
