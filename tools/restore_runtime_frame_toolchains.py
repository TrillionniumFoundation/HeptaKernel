#!/usr/bin/env python3
"""Recover two original frame toolchains as inert, byte-verified evidence.

Archive members are never imported, loaded, compiled, linked or executed.
This recovers an existing release, without qualifying a new provider.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import zipfile

SOURCE = '255dbe3992576596bbbf57732f1fc01cb13714db'
RUN, JOB, ARTIFACT = 49768412257, 153320641648, 17003328898
ARCHIVE_BYTES = 1092055190
ARCHIVE_SHA = 'd77680877407856bbf4115d3fda20751deb4f50b7529771b537c179444eafe36'
SELECTION_SHA = 'b9150506d5d096eccf5ddb9f812d71669b8c17729a1ef7c74bdc71d8492dafc9'
WORKFLOW_BLOB = '2157b40f2c22487f40c2cc595445ac5a197ddf95'
COMPILERS = {
    'vm': (555, 23245772, 48, 553, 885855,
           'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b'),
    'user': (527, 22539452, 53, 525, 885245,
             '8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    h, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            size += len(block)
            h.update(block)
    return dict(bytes=size, sha256=h.hexdigest())


def safe_name(name):
    rel = PurePosixPath(name)
    require(name and not rel.is_absolute() and '..' not in rel.parts
            and '\\' not in name and '\x00' not in name, 'unsafe member path')
    require(str(rel) == name.rstrip('/'), 'noncanonical member path')
    return rel


def write_raw(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    require(path.read_bytes() == raw, 'output readback differs: ' + str(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive', 'run', 'jobs', 'artifact', 'source-workflow', 'selection', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'output must be new')
    paths = {'api-run.json': args.run, 'api-jobs.json': args.jobs,
             'api-artifact.json': args.artifact, 'source-workflow.yml': args.source_workflow,
             'selection.json': args.selection}
    inputs = {name: path.read_bytes() for name, path in paths.items()}
    require(sha(inputs['selection.json']) == SELECTION_SHA, 'member selection differs')
    selection = json.loads(inputs['selection.json'])
    require((selection['source_commit'], selection['run_id'], selection['job_id'],
             selection['artifact_id'], selection['archive_bytes'], selection['archive_sha256']) ==
            (SOURCE, RUN, JOB, ARTIFACT, ARCHIVE_BYTES, ARCHIVE_SHA), 'selection source differs')
    run, jobs, artifact = (json.loads(inputs[name]) for name in
                           ('api-run.json', 'api-jobs.json', 'api-artifact.json'))
    require((run['id'], run['head_sha'], run['event'], run['run_attempt'],
             run['status'], run['conclusion']) ==
            (RUN, SOURCE, 'push', 1, 'completed', 'success'), 'source run differs')
    matched = [job for job in jobs['jobs'] if job['id'] == JOB]
    require(len(matched) == 1, 'missing or duplicate source job')
    job = matched[0]
    require(job['run_id'] == RUN and job['status'] == 'completed'
            and job['conclusion'] == 'success', 'source job did not succeed')
    require(len(job['steps']) == 34 and all(step['status'] == 'completed'
            and step['conclusion'] == 'success' for step in job['steps']), 'source steps differ')
    require((artifact['id'], artifact['name'], artifact['size_in_bytes'],
             artifact['digest'], artifact['expired']) ==
            (ARTIFACT, 'native-ext2-vfs-syscall-' + SOURCE, ARCHIVE_BYTES,
             'sha256:' + ARCHIVE_SHA, False), 'source artifact differs')
    require(artifact['workflow_run']['id'] == RUN
            and artifact['workflow_run']['head_sha'] == SOURCE, 'artifact source differs')
    workflow = inputs['source-workflow.yml']
    require(hashlib.sha1(b'blob ' + str(len(workflow)).encode() + b'\0' + workflow).hexdigest()
            == WORKFLOW_BLOB, 'source workflow differs')
    archive_id = identity(args.archive)
    require(archive_id == dict(bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA), 'original ZIP differs')

    require([p['profile'] for p in selection['profiles']] == ['vm', 'user'], 'profile order differs')
    expected, prefixes = {}, []
    for profile in selection['profiles']:
        kind = profile['profile']
        count, size, ninputs, nartifacts, compiler_bytes, compiler_sha = COMPILERS[kind]
        prefix = 'ext2-syscall-' + kind + '-views-compiler/'
        require(profile['archive_prefix'] == prefix, 'profile prefix differs')
        prefixes.append(prefix)
        require((profile['member_count'], profile['total_bytes'], profile['source_input_count'],
                 profile['reported_artifact_count'], profile['compiler_sha256']) ==
                (count, size, ninputs, nartifacts, compiler_sha), 'profile identity differs')
        rows = profile['members']
        require(len(rows) == count and sum(r['bytes'] for r in rows) == size, 'selection size differs')
        for row in rows:
            name = row['path']
            safe_name(name)
            require(name.startswith(prefix) and name not in expected, 'overlap or wrong prefix')
            expected[name] = row
        require(expected[prefix + 'compiler']['bytes'] == compiler_bytes
                and expected[prefix + 'compiler']['sha256'] == compiler_sha, 'compiler differs')

    with zipfile.ZipFile(args.archive) as archive:
        infos = archive.infolist()
        require(len(infos) == len({i.filename for i in infos}), 'duplicate member')
        actual = {}
        for info in infos:
            safe_name(info.filename)
            mode = info.external_attr >> 16
            require(not stat.S_ISLNK(mode), 'symlink member')
            if info.is_dir():
                continue
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG)
                    and not info.flag_bits & 1, 'nonregular or encrypted member')
            if any(info.filename.startswith(prefix) for prefix in prefixes):
                actual[info.filename] = info
        require(set(actual) == set(expected), 'selected archive members differ')
        args.output.mkdir(parents=True)
        for name, row in expected.items():
            raw = archive.read(actual[name])
            require(len(raw) == row['bytes'] and sha(raw) == row['sha256'], 'member differs: ' + name)
            write_raw(args.output / 'retained' / safe_name(name), raw)

    profiles = []
    for profile in selection['profiles']:
        kind, prefix = profile['profile'], profile['archive_prefix']
        root = args.output / 'retained' / prefix
        report = json.loads((root / 'report.json').read_bytes())
        qraw = (root / 'qualification/report.json').read_bytes()
        qualification = json.loads(qraw)
        lock = json.loads((root / 'candidate-lock.json').read_bytes())
        require(report['status'] == 'PASS' and report['released'] is True
                and report['compiler_sha256'] == profile['compiler_sha256'], 'release differs')
        # The original bootstrap hashes the stable projection stored in its
        # release lock. The full qualification report has a separate raw-file
        # digest already pinned by the fixed archive-member selection.
        qcanonical = json.dumps(lock['qualification'], sort_keys=True, separators=(',', ':')).encode()
        require(report['qualification'] == qualification and qualification['status'] == 'PASS'
                and report['qualification_sha256'] == lock['qualification_sha256'] == sha(qcanonical),
                'qualification binding differs')
        scanonical = json.dumps(report['source_inputs'], sort_keys=True, separators=(',', ':')).encode()
        require(report['source_inputs_sha256'] == lock['source_inputs_sha256'] == sha(scanonical)
                and lock['compiler_sha256'] == profile['compiler_sha256'], 'release source binding differs')
        require(len(report['artifacts']) == profile['reported_artifact_count'], 'artifact count differs')
        for name, entry in report['artifacts'].items():
            row = expected[prefix + name]
            require(entry == {k: row[k] for k in ('bytes', 'sha256')}, 'artifact differs: ' + name)
        require(len(report['source_inputs']) == profile['source_input_count'], 'input count differs')
        for name, digest in report['source_inputs'].items():
            require(expected[prefix + 'inputs/' + name]['sha256'] == digest, 'source differs: ' + name)
        require(len(report['stages']) == 4, 'compiler stage count differs')
        for stage in report['stages']:
            row = expected[prefix + stage['name']]
            require(stage['exit'] == 0 and stage['sha256'] == profile['compiler_sha256']
                    and stage['bytes'] == row['bytes'] and stage['sha256'] == row['sha256'],
                    'original compiler stage differs')
        require(isinstance(lock, dict) and lock, 'missing original release lock')
        profiles.append(dict(profile=kind, prefix=prefix, member_count=profile['member_count'],
            bytes=profile['total_bytes'], compiler=expected[prefix + 'compiler'],
            release_lock=expected[prefix + 'candidate-lock.json'],
            release_report=expected[prefix + 'report.json'],
            source_inputs_verified=len(report['source_inputs']),
            reported_artifacts_verified=len(report['artifacts']),
            qualification_report_byte_binding=True, original_canonical_qualification_digest_verified=True,
            all_four_original_compilers_identical=True))

    for name, raw in inputs.items():
        require(paths[name].read_bytes() == raw, 'metadata changed during readback')
        write_raw(args.output / name, raw)
    require(identity(args.archive) == archive_id, 'archive changed during readback')
    for name, row in expected.items():
        require(identity(args.output / 'retained' / name) == {k: row[k] for k in ('bytes', 'sha256')},
                'final retained byte readback differs')
    result = dict(schema='heptakernel.original-frame-toolchain-restoration.v1', status='PASS',
        source_commit=SOURCE, run_id=RUN, job_id=JOB, artifact_id=ARTIFACT,
        complete_original_archive=archive_id, selection_sha256=SELECTION_SHA, profiles=profiles,
        retained_original_members=len(expected), retained_original_bytes=sum(r['bytes'] for r in expected.values()),
        all_retained_files_reread_identical=True,
        actions_performed=dict(original_archive_member_reads=len(expected), compiler_invocations=0,
            linker_invocations=0, native_subject_entries=0, native_library_loads=0, guest_runs=0,
            privileged_execution=0), new_provider_compilation_performed=False,
        default_runtime_activated=False, full_linux_acceptance='HOLD', full_hia_rewrite_complete=False,
        limits=['Recovery of original bytes only; future compilation needs its own source/object binding.',
                'Original qualification does not qualify a new provider or linked runtime.',
                'Archive files are retained without executable permission and are never imported or executed.'])
    write_raw(args.output / 'readback.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps({k: result[k] for k in ('status', 'source_commit', 'retained_original_members',
          'retained_original_bytes', 'actions_performed')}, sort_keys=True))


if __name__ == '__main__':
    main()
