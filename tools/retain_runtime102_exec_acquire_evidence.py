#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive completed exec acquisition outputs without new native execution.

Exact original reports and complete selected execution trees are retained.
Full replay still requires the external absolute baseline dependencies.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    raw = Path(path).read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--producer-report', type=Path, required=True)
    parser.add_argument('--qualification-report', type=Path, action='append', required=True)
    parser.add_argument('--prior-report', type=Path, action='append', default=[])
    parser.add_argument('--retain-tree', action='append', default=[])
    parser.add_argument('--source-file', type=Path, action='append', default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    paths = [args.producer_report, *args.qualification_report, *args.prior_report]
    reports = [json.loads(path.read_bytes()) for path in paths]
    producer = reports[0]
    require(producer['schema'] == 'heptakernel.runtime102-exec-acquire-producer.v1' and
            producer['status'] == 'EXECUTED' and producer['original_mains_executed'] is True,
            'A complete original producer is required')
    require(len(args.qualification_report) == 2, 'Two complete qualifications are required')
    for report in reports[1:3]:
        require(report['schema'] == 'heptakernel.runtime102-exec-acquire-qualification.v1' and
                report['status'] == 'PASS' and report['actual_original_component_calls'] == 527 and
                report['producer_report'] == identity(args.producer_report),
                'Qualification does not bind the selected producer')
        require(all(type(report[name]) is int and report[name] == 0 for name in
                    ('new_hia_native_calls', 'new_hia_compiler_executions',
                     'new_linker_executions', 'new_guest_executions')), 'Qualification scope differs')
    files = {}

    def add(member, path, expected=None):
        name = PurePosixPath(member)
        require(not name.is_absolute() and '..' not in name.parts and str(name) == member and
                member != 'manifest.json', 'Unsafe archive member')
        path = Path(path).absolute()
        require(path.is_file() and not path.is_symlink(), 'Expected regular input: ' + str(path))
        row = dict(identity(path), mode=stat.S_IMODE(path.stat().st_mode))
        if expected is not None:
            require(row['sha256'] == expected['sha256'] and row['bytes'] == expected['bytes'],
                    'Selected identity changed: ' + str(path))
        require(member not in files or files[member] == row, 'Conflicting archive member')
        files[member] = row

    for specification in args.retain_tree:
        label, raw_path = specification.split('=', 1)
        root = Path(raw_path).resolve(strict=True)
        require(root.is_dir() and root != output and output not in root.parents and root not in output.parents,
                'Retained tree overlaps output')
        for path in sorted(root.rglob('*')):
            require(not path.is_symlink(), 'Retained tree contains symlink')
            if path.is_file() and '__pycache__' not in path.parts:
                add(label + '/' + str(path.relative_to(root)), path)
    for path in paths:
        require(any(row['path'] == str(path) for row in files.values()),
                'Complete original report tree missing: ' + str(path))
    selected = {}
    for report in reports:
        for row in report.get('source_inputs', {}).values():
            require(row['path'] not in selected or selected[row['path']] == row,
                    'One source path has conflicting original versions')
            selected[row['path']] = row
    for index, (path, row) in enumerate(sorted(selected.items())):
        add('selected-inputs/sources/%04d-%s' % (index, Path(path).name), path, row)
    for index, path in enumerate([Path(__file__), *args.source_file]):
        add('packaging-sources/%02d-%s' % (index, path.name), path)
    for name, row in {'runtime-report.json': producer['runtime_report'],
                      'baseline-report.json': producer['selection']['baseline_report']}.items():
        add('selected-inputs/' + name, row['path'], row)
        report = json.loads(Path(row['path']).read_bytes())
        images = [report['executable']['image']]
        if isinstance(report['executable'].get('elf64'), dict):
            images.append(report['executable']['elf64'])
        for index, image in enumerate(images):
            add('selected-inputs/' + name.removesuffix('.json') + '-image-%d.elf' % index,
                image['path'], image)
    manifest = dict(schema='heptakernel.complete-exec-acquire-evidence-archive.v1',
        complete_original_outputs_retained=True, complete_original_trace_streams_retained=True,
        complete_qualification_outputs_retained=True, original_reports_reformatted=False,
        compiler_and_full_external_baseline_dependency_trees_included=False,
        relocated_self_contained_replay=False, members=dict(sorted(files.items())),
        original_member_count=len(files), original_member_bytes=sum(row['bytes'] for row in files.values()))
    manifest_raw = (json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    archive = output / 'exec-acquire-producer-r2.tar.xz'
    with tarfile.open(archive, 'x:xz', preset=6) as stream:
        item = tarfile.TarInfo('manifest.json'); item.size = len(manifest_raw); item.mode = 0o644
        stream.addfile(item, io.BytesIO(manifest_raw))
        for name, row in sorted(files.items()):
            raw = Path(row['path']).read_bytes()
            require(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'],
                    'Original changed while archiving: ' + row['path'])
            item = tarfile.TarInfo(name); item.size = len(raw); item.mode = row['mode']
            stream.addfile(item, io.BytesIO(raw))
    verified = set(); total = 0
    with tarfile.open(archive, 'r|xz') as stream:
        for item in stream:
            require(item.isfile() and item.name not in verified, 'Nonregular or duplicated archive member')
            verified.add(item.name); raw = stream.extractfile(item).read(); total += len(raw)
            if item.name == 'manifest.json':
                require(raw == manifest_raw, 'Archived manifest changed')
            else:
                row = files[item.name]
                require(len(raw) == row['bytes'] and item.mode == row['mode'] and
                        hashlib.sha256(raw).hexdigest() == row['sha256'], 'Archived original differs')
    require(verified == set(files) | {'manifest.json'}, 'Archive member inventory differs')
    fields = ('schema', 'status', 'actual_original_component_calls', 'original_real_fetch_parser_calls',
              'original_controlled_fetch_parser_calls', 'original_real_prepare_calls',
              'original_controlled_prepare_calls', 'saved_root_postimage_bytes_replayed',
              'saved_import_observation_bytes_replayed', 'new_debugfs_reference_processes',
              'new_hia_native_calls', 'new_hia_compiler_executions', 'new_linker_executions',
              'new_guest_executions', 'saved_canary_bytes', 'saved_fetch_disk_postimage_bytes')
    receipt = dict(schema='heptakernel.exec-acquire-evidence-publication.v1', status='PASS',
        archive=identity(archive), manifest_bytes=len(manifest_raw),
        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(), all_archive_members_verified=True,
        archive_members=len(verified), archive_uncompressed_bytes=total,
        producer_report=identity(args.producer_report),
        qualification_reports=[dict(identity=identity(path), summary={k:report[k] for k in fields if k in report})
            for path, report in zip(args.qualification_report, reports[1:3])],
        retained_prior_reports=[identity(path) for path in args.prior_report],
        packaging_source=identity(__file__), new_hia_calls=0, new_compiles=0, new_guests=0,
        relocated_self_contained_replay=False, full_linux_acceptance='HOLD')
    (output / 'report.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
