#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive completed getrusage observations, preserving original identities.

Packaging adds no HIA/Linux executions and does not qualify the default kernel.
The original saved verifiers still require their bound paths and environment.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def package(build_root, toolchain_root, output, stage):
    build_root, toolchain_root, output = (Path(p).resolve() for p in
                                         (build_root, toolchain_root, output))
    need(not output.exists(), 'output directory must be new')
    names = ['getrusage-mapped-native-r1', 'getrusage-mapped-linux-r1',
             'getrusage-frame-native-r1', 'getrusage-frame-linux-r1']
    if stage == 'complete':
        names += ['getrusage-mapped-host-r1', 'getrusage-frame-host-r1']
    reports, files = {}, set()
    for name in names:
        directory = build_root / name
        path = directory / 'report.json'
        raw = path.read_bytes()
        report = json.loads(raw)
        wanted = 'COMPILED' if '-native-' in name else 'PASS'
        need(report['status'] == wanted, f'{name}: incomplete report')
        reports[name] = dict(path=str(path), bytes=len(raw), sha256=sha(raw), status=wanted)
        files.update(p for p in directory.rglob('*') if p.is_file())
    # Complete original core/disjoint producer custody. Cold-bootstrap source
    # repositories and the host interpreter/tool libraries remain prerequisites.
    for name in ('core', 'disjoint'):
        directory = toolchain_root / name
        need(directory.is_dir(), f'missing compiler directory {directory}')
        files.update(p for p in directory.rglob('*') if p.is_file())
    need(all(not p.is_symlink() for p in files), 'symlink in evidence closure')
    mapped = json.loads((build_root / 'getrusage-mapped-linux-r1/report.json').read_bytes())
    frame = json.loads((build_root / 'getrusage-frame-linux-r1/report.json').read_bytes())
    need(mapped['native_subject_entry_calls'] == 54, 'mapper reference count')
    need(mapped['host_linux_getrusage_calls'] == 21, 'Linux reference count')
    need(frame['native_subject_entry_calls'] == 72, 'frame reference count')
    need(frame['new_host_linux_getrusage_calls'] == 0, 'Linux reuse count')
    need(frame['reference_report_sha256'] == reports['getrusage-mapped-linux-r1']['sha256'],
         'frame reference is not the retained mapper report')
    calls = dict(reference_mapper=54, reference_frame=72)
    if stage == 'complete':
        for stem, expected, prod, control in [('mapped', 409, 397, 12), ('frame', 231, 222, 9)]:
            directory = build_root / f'getrusage-{stem}-host-r1'
            report = json.loads((directory / 'report.json').read_bytes())
            counter = json.loads((directory / 'counters.json').read_bytes())
            need(report['subject_entry_calls'] == expected, f'{stem}: report total')
            need(counter['status'] == 'PASS' and counter['phase'] == 'DONE', f'{stem}: final state')
            need(all(counter[k] == expected for k in ('attempts', 'returns', 'raw_records', 'verified')),
                 f'{stem}: incomplete entry accounting')
            need(counter['entry_source_checks'] == 2 * expected, f'{stem}: source checks')
            need(counter['verified_by_operation']['production'] == prod, f'{stem}: production entries')
            need(sum(counter['verified_by_operation'].values()) - prod == control, f'{stem}: controls')
            calls[stem + '_campaign_production'] = prod
            calls[stem + '_campaign_control'] = control
    members = []
    for path in sorted(files):
        raw = path.read_bytes()
        members.append(dict(original_path=str(path), archive_path='original' + str(path),
                            bytes=len(raw), sha256=sha(raw),
                            mode=0o755 if path.stat().st_mode & 0o111 else 0o644))
    manifest = dict(schema='heptakernel.getrusage-evidence-archive.v1', stage=stage,
                    reports=reports, files=members, file_count=len(members),
                    uncompressed_file_bytes=sum(x['bytes'] for x in members),
                    subject_entries=calls, total_hia_subject_entries=sum(calls.values()),
                    unique_host_linux_getrusage_calls=21,
                    reused_linux_calls_add_no_execution_credit=True,
                    guest_executions=0, default_syscall_integration_qualified=False,
                    real_scheduler_samples_acquired_by_hia=0, full_linux_acceptance='HOLD',
                    saved_verifier_requires_original_absolute_paths=True,
                    host_runtime_binaries_and_libraries_included=False,
                    builder=dict(path=str(Path(__file__).resolve()), sha256=sha(Path(__file__).read_bytes())))
    manifest_raw = encode(manifest)
    output.mkdir(parents=True)
    archive = output / 'evidence.tar.xz'
    with tarfile.open(archive, 'w:xz', format=tarfile.PAX_FORMAT, preset=6) as handle:
        for row in members:
            raw = Path(row['original_path']).read_bytes()
            need(len(raw) == row['bytes'] and sha(raw) == row['sha256'], f'changed input: {row["original_path"]}')
            item = tarfile.TarInfo(row['archive_path'])
            item.size, item.mode, item.mtime = len(raw), row['mode'], 0
            handle.addfile(item, io.BytesIO(raw))
        item = tarfile.TarInfo('manifest.json')
        item.size, item.mode, item.mtime = len(manifest_raw), 0o644, 0
        handle.addfile(item, io.BytesIO(manifest_raw))
    expected = {row['archive_path']: row for row in members}
    with tarfile.open(archive, 'r:xz') as handle:
        actual = handle.getmembers()
        need(len(actual) == len(expected) + 1, 'archive member count')
        need(len({item.name for item in actual}) == len(actual), 'duplicate member')
        for item in actual:
            need(item.isfile(), 'non-file archive member')
            raw = handle.extractfile(item).read()
            if item.name == 'manifest.json':
                need(raw == manifest_raw, 'manifest readback')
            else:
                row = expected[item.name]
                need(len(raw) == row['bytes'] and sha(raw) == row['sha256'], f'member readback: {item.name}')
    (output / 'manifest.json').write_bytes(manifest_raw)
    raw = archive.read_bytes()
    receipt = dict(schema='heptakernel.getrusage-evidence-archive-receipt.v1', status='PASS', stage=stage,
                   archive=dict(path='evidence.tar.xz', bytes=len(raw), sha256=sha(raw)),
                   manifest=dict(path='manifest.json', bytes=len(manifest_raw), sha256=sha(manifest_raw)),
                   complete_archive_member_readback=True, verified_original_file_members=len(members),
                   new_native_calls=0, new_linux_calls=0, guest_executions=0,
                   total_retained_hia_subject_entries=sum(calls.values()), full_linux_acceptance='HOLD')
    (output / 'archive-receipt.json').write_bytes(encode(receipt))
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-root', type=Path, required=True)
    parser.add_argument('--toolchain-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--stage', choices=('references', 'complete'), required=True)
    args = parser.parse_args()
    print(json.dumps(package(args.build_root, args.toolchain_root, args.output, args.stage), sort_keys=True))
