#!/usr/bin/env python3
"""Hash an existing qualified runtime archive and export inert evidence.

No archive entry is imported, loaded, compiled, linked or executed. Downloads
belong to the separate read-only GitHub workflow. All integer data stays in
Python's exact integer representation.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

SOURCE = '255dbe3992576596bbbf57732f1fc01cb13714db'
RUN_ID = 49768412257
JOB_ID = 153320641648
ARTIFACT_ID = 17003328898
ARCHIVE_BYTES = 1092055190
ARCHIVE_SHA256 = 'd77680877407856bbf4115d3fda20751deb4f50b7529771b537c179444eafe36'
WORKFLOW_BLOB = '2157b40f2c22487f40c2cc595445ac5a197ddf95'
REPO_ROOT = '/__w/HeptaKernel/HeptaKernel/'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return dict(bytes=path.stat().st_size, sha256=h.hexdigest())


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode('utf-8')
    try:
        path.write_bytes(raw)
        require(path.read_bytes() == raw, 'JSON output readback differs: ' + path.name)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive', 'run', 'jobs', 'artifact', 'source-workflow', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'output must be new')
    input_paths = {'api-run.json': args.run, 'api-jobs.json': args.jobs,
                   'api-artifact.json': args.artifact, 'source-workflow.yml': args.source_workflow}
    input_bytes = {name: path.read_bytes() for name, path in input_paths.items()}
    run, jobs, artifact = (json.loads(input_bytes[name]) for name in ('api-run.json', 'api-jobs.json', 'api-artifact.json'))
    require(run['id'] == RUN_ID and run['head_sha'] == SOURCE, 'wrong source run')
    require(run['event'] == 'push' and run['run_attempt'] == 1, 'wrong event or attempt')
    require(run['status'] == 'completed' and run['conclusion'] == 'success', 'run did not succeed')
    matching_jobs = [j for j in jobs['jobs'] if j['id'] == JOB_ID]
    require(len(matching_jobs) == 1, 'missing or duplicate job')
    job = matching_jobs[0]
    require(job['run_id'] == RUN_ID and job['status'] == 'completed' and job['conclusion'] == 'success', 'job did not succeed')
    require(job['steps'] and all(s['status'] == 'completed' and s['conclusion'] == 'success' for s in job['steps']), 'incomplete step')
    for name in ('Qualify actual boot memory admission and the standalone disk runtime', 'Record the exact coordinated runtime receipt'):
        require(sum(s['name'] == name for s in job['steps']) == 1, 'missing qualification step')
    require(artifact['id'] == ARTIFACT_ID and artifact['name'] == 'native-ext2-vfs-syscall-' + SOURCE, 'wrong artifact')
    require(not artifact['expired'] and artifact['size_in_bytes'] == ARCHIVE_BYTES, 'artifact unavailable or wrong size')
    require(artifact['digest'] == 'sha256:' + ARCHIVE_SHA256, 'wrong archive digest')
    require(artifact['workflow_run']['id'] == RUN_ID and artifact['workflow_run']['head_sha'] == SOURCE, 'artifact source mismatch')
    archive_identity = identity(args.archive)
    require(archive_identity == dict(bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256), 'archive byte mismatch')
    workflow_raw = input_bytes['source-workflow.yml']
    require(hashlib.sha1(b'blob ' + str(len(workflow_raw)).encode() + b'\0' + workflow_raw).hexdigest() == WORKFLOW_BLOB, 'qualified source workflow differs')
    workflow = workflow_raw.decode('utf-8')
    literals = re.findall(r'requested_runtime_targets=(\[[^\n]*\])', workflow)
    require(len(literals) == 1, 'ambiguous target declaration')
    targets = ast.literal_eval(literals[0])
    require(len(targets) == len(set(targets)) == 82, 'target count changed')
    marker = '      - name: Qualify actual boot memory admission and the standalone disk runtime\n'
    require(workflow.count(marker) == 1, 'missing make step')
    step = workflow.split(marker, 1)[1].split('      - name:', 1)[0]
    require(re.findall(r'(?<![\w-])test-[a-z0-9-]+', step) == targets, 'make and receipt target order differ')

    args.output.mkdir(parents=True)
    index, table, selected = [], {}, []
    with zipfile.ZipFile(args.archive) as archive:
        infos = archive.infolist()
        require(len(infos) == len({i.filename for i in infos}), 'duplicate member')
        for info in infos:
            name, mode = info.filename, info.external_attr >> 16
            rel = PurePosixPath(name)
            require(not rel.is_absolute() and '..' not in rel.parts and '\\' not in name and '\x00' not in name, 'invalid member path')
            require(not stat.S_ISLNK(mode), 'symlink member')
            if info.is_dir():
                continue
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG), 'non-regular member')
            require(not info.flag_bits & 1, 'encrypted member')
            keep = rel.name in {'report.json', 'receipt.json'} or 'ext2-syscall-environment' in rel.parts
            dest = args.output / 'retained' / rel
            if keep:
                dest.parent.mkdir(parents=True, exist_ok=True)
            h, count = hashlib.sha256(), 0
            sink = dest.open('wb') if keep else None
            try:
                with archive.open(info) as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        h.update(block)
                        count += len(block)
                        if sink is not None:
                            sink.write(block)
            finally:
                if sink is not None:
                    sink.close()
            require(count == info.file_size, 'truncated member')
            row = dict(path=name, bytes=count, sha256=h.hexdigest(), crc32=f'{info.CRC:08x}', compressed_bytes=info.compress_size, retained=keep)
            if keep:
                require(identity(dest) == dict(bytes=count, sha256=row['sha256']), 'retained output readback differs: ' + name)
            index.append(row)
            table[name] = row
            if keep:
                selected.append(row)

        def resolve(path):
            if path.startswith(REPO_ROOT):
                path = path[len(REPO_ROOT):]
            alternatives = [path, path[6:] if path.startswith('build/') else 'build/' + path]
            found = [p for p in alternatives if p in table]
            require(len(found) == 1, 'missing or ambiguous runtime member: ' + path)
            return found[0]

        receipt_name = resolve('build/disk-init-coordination-summary/report.json')
        build_name = resolve('build/disk-init-runtime/report.json')
        receipt = json.loads(archive.read(receipt_name))
        built = json.loads(archive.read(build_name))
        require(receipt['schema'] == 'heptakernel.coordinated-runtime-ci-receipt.v1', 'wrong receipt schema')
        require(receipt['status'] == 'OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX', 'incomplete matrix')
        require(receipt['source_commit'] == SOURCE and receipt['runtime_target_count'] == 82, 'receipt source/count mismatch')
        require(receipt['requested_runtime_targets'] == targets, 'receipt target order differs')
        require(receipt['build_report_sha256'] == table[build_name]['sha256'], 'build report digest mismatch')
        require(receipt['full_linux_acceptance'] == 'HOLD' and receipt['full_hia_rewrite_complete'] is False, 'unexpected full rewrite claim')
        native = built['native']
        require(native['linked_object_count'] == receipt['native_object_count'] == 90, 'wrong native graph')
        require(native['callback_observe_existing_objects_unchanged'] == receipt['preserved_predecessor_objects'] == 89, 'predecessor count differs')
        require(len(native['object_paths']) == len(native['object_sha256']) == 90, 'incomplete object list')
        objects = []
        for path, digest in zip(native['object_paths'], native['object_sha256']):
            row = table[resolve(path)]
            require(row['sha256'] == digest, 'object digest mismatch')
            objects.append(row)
        readbacks = []

        def check_refs(value, field):
            if isinstance(value, dict):
                if all(k in value for k in ('path', 'bytes', 'sha256')):
                    row = table[resolve(value['path'])]
                    require(row['bytes'] == value['bytes'] and row['sha256'] == value['sha256'], 'identity mismatch at ' + field)
                    readbacks.append(dict(receipt_field=field, archive_path=row['path'], bytes=row['bytes'], sha256=row['sha256']))
                for key, child in value.items():
                    check_refs(child, field + '.' + key)
            elif isinstance(value, list):
                for number, child in enumerate(value):
                    check_refs(child, field + '[' + str(number) + ']')

        check_refs(receipt, 'receipt')
        require(len(built['source_inputs']) == receipt['source_inputs'], 'source input count differs')
        for field in ('boot_stack', 'fault_stack', 'syscall_exit_stack'):
            require(receipt[field]['required_stack_bytes'] <= receipt[field]['configured_stack_bytes'], 'stack budget exceeded')
        require(receipt['syscall_exit_stack']['actual_callback_kind'] == 'hia-callback-observe-v1', 'wrong callback scope')
        summary = dict(schema='heptakernel.runtime-ci-archive-readback.v1', status='PASS', source_commit=SOURCE,
            run_id=RUN_ID, job_id=JOB_ID, artifact_id=ARTIFACT_ID, archive=archive_identity,
            archive_member_count=len(infos), regular_members_hashed=len(index),
            retained_report_and_environment_files=len(selected), retained_bytes=sum(r['bytes'] for r in selected),
            receipt=table[receipt_name], build_report=table[build_name], runtime_target_count=82,
            requested_runtime_targets=targets, native_object_count=90, native_objects=objects,
            receipt_identity_readbacks=readbacks, source_inputs=receipt['source_inputs'],
            source_workflow=identity(args.source_workflow), full_linux_acceptance='HOLD', full_hia_rewrite_complete=False,
            actions_performed=dict(archive_member_reads=len(index), artifact_file_executions=0, native_library_loads=0, guest_executions=0, compiler_invocations=0),
            retained_outputs_reread_identical=True, metadata_copied_from_first_verified_bytes=True,
            limits=['Readback of an existing CI run; no new runtime replay.',
                'The 82 bounded targets do not establish general Linux compatibility or ordinary architectural callback return.',
                'All members are hashed; reports and environment files are retained in this export.'])
    require(identity(args.archive) == archive_identity, 'archive changed during analysis')
    write_json(args.output / 'archive-index.json', index)
    for name, raw in input_bytes.items():
        require(input_paths[name].read_bytes() == raw, 'metadata input changed: ' + name)
        output_path = args.output / name
        output_path.write_bytes(raw)
        require(output_path.read_bytes() == raw, 'metadata output differs: ' + name)
    write_json(args.output / 'readback.json', summary)
    print(json.dumps({k: summary[k] for k in ('status', 'source_commit', 'regular_members_hashed', 'retained_report_and_environment_files', 'retained_bytes', 'runtime_target_count', 'native_object_count', 'actions_performed')}, sort_keys=True))


if __name__ == '__main__':
    main()
