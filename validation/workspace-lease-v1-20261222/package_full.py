#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the completed lease experiment; never compile, boot, or rewrite evidence.

Identical immutable file bytes with the same mode share one archive member.
The complete absolute-path map retains each frozen report's original identity.
This program deliberately does not install those paths or system executables.
"""
from __future__ import annotations
import argparse, hashlib, io, json, os, stat, tarfile
from pathlib import Path

if not __debug__:
    raise SystemExit('Evidence packaging requires assertions')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('work-root', 'home-root', 'guest-report', 'first-review-report',
                 'matrix-review-report', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--job-log-dir', type=Path, action='append', required=True)
    parser.add_argument('--part-bytes', type=int, default=6 * 1024 * 1024)
    args = parser.parse_args()
    work, home, output = args.work_root.resolve(), args.home_root.resolve(), args.output.resolve()
    assert output.parent == home and not output.exists()
    assert args.part_bytes > 0
    guest_path = args.guest_report.resolve()
    guest_id = identity(guest_path)
    assert guest_id['sha256'] == '57115f8666f0b20c286b684ab8d2e3d9422e345988c22cb457584b834b74ccb3'
    guest = json.loads(guest_path.read_bytes())
    assert guest['status'] == 'PASS' and guest['guest_boots'] == 14
    assert (guest['active_publications'], guest['poisoned_publications'], guest['preflight_refusals']) == (6, 2, 6)
    assert guest['completed_user_syscalls'] == 0 and guest['full_linux_acceptance'] == 'HOLD'
    first = json.loads(args.first_review_report.read_bytes())
    matrix = json.loads(args.matrix_review_report.read_bytes())
    assert first['status'] == matrix['status'] == 'PASS'
    assert matrix['original_report'] == guest_id
    assert matrix['refused_saved_mutations'] == 54 and matrix['whole_object_bindings'] == 1040
    assert matrix['fresh_compiler_executions'] == matrix['fresh_guest_executions'] == 0
    assert first['script']['sha256'] == 'b574f9cd5eca956fb179a49925df8d9e29df36502829519f685fe28419ccd974'
    assert matrix['script']['sha256'] == 'eae41cc4d2e014130e58783baa4e7a467ef02e21d8ab86d09e579204492e3b0b'
    production_path = Path(guest['runtime_reports']['production']['path'])
    production = json.loads(production_path.read_bytes())
    predecessor_path = Path(production['predecessor']['report']['path'])
    predecessor = json.loads(predecessor_path.read_bytes())
    baseline_path = Path(predecessor['baseline']['report']['path'])
    baseline = json.loads(baseline_path.read_bytes())
    claim_path = Path(predecessor['component_report']['path'])
    claim = json.loads(claim_path.read_bytes())
    native_path = Path(production['component_report']['path'])
    native = json.loads(native_path.read_bytes())
    assert identity(native_path)['sha256'] == '748d0d4f3121e0befae17c3390b4b562e9e0ee9792f2fdf2ccc34e11bcd6c94b'
    paths, blobs, expected, groups = {}, {}, {}, {}

    def add(path, group, expected_row=None):
        original = Path(path)
        assert not original.is_symlink(), str(original)
        original = original.resolve()
        assert original.is_file() and stat.S_ISREG(original.stat().st_mode), str(original)
        assert not original.is_relative_to(output)
        raw = original.read_bytes()
        row = dict(path=str(original), bytes=len(raw), sha256=digest(raw), mode=original.stat().st_mode & 0o777)
        if expected_row is not None:
            assert {key: row[key] for key in ('path', 'bytes', 'sha256')} == expected_row
        name = 'payload/' + row['sha256'] + '-' + format(row['mode'], '03o')
        row['member'] = name
        if str(original) in paths:
            assert paths[str(original)] == row
        else:
            paths[str(original)] = row
        groups.setdefault(group, set()).add(str(original))
        if name in blobs:
            assert Path(blobs[name]['path']).read_bytes() == raw
        else:
            blobs[name] = row
        return row

    def tree(root, group):
        root = Path(root).resolve()
        assert root.is_dir() and not root.is_relative_to(output)
        for path in sorted(root.rglob('*')):
            assert not path.is_symlink(), str(path)
            if path.is_file() and '__pycache__' not in path.parts and not path.name.startswith('.hepta-lock-'):
                add(path, group)

    def row(row, group):
        add(row['path'], group, row)

    def identities(value, group):
        if isinstance(value, dict):
            if set(value) == {'path', 'bytes', 'sha256'}:
                row(value, group)
            else:
                for child in value.values():
                    identities(child, group)
        elif isinstance(value, list):
            for child in value:
                identities(child, group)

    # Preserve every retained attempt, including unsuccessful/incomplete ones.
    tree(work, 'owned-work-attempts-and-frozen-sources')
    for path in sorted(home.iterdir()):
        if path == output or path.name == 'tmp' or path.name.startswith('full-package-'):
            continue
        if path.is_dir():
            assert path.name in ('guests-r2', 'native-package-r2'), str(path)
            tree(path, 'owned-home-successful-evidence')
        elif path.is_file() and not path.name.startswith('.hepta-lock-'):
            add(path, 'owned-home-logs-and-storage-receipts')
    for label, report_path, report in (
        ('independent-first-review', args.first_review_report, first),
        ('independent-matrix-review', args.matrix_review_report, matrix)):
        tree(report_path.resolve().parent, label)
        row(report['script'], label)
    for directory in args.job_log_dir:
        for name in ('stdout.log', 'stderr.log', 'exit.json', 'exit.witness.json'):
            add(directory / name, 'durable-replay-and-review-job-logs')
        status = json.loads((directory / 'exit.json').read_bytes())
        assert status['exit_code'] == 0, status

    # Original 103 verifier reads these complete outputs and the exact 101
    # baseline identities/readback. It does not rerun the nested 101 build.
    tree(predecessor_path.parent, 'original-103-runtime')
    tree(claim_path.parent, 'original-claim-native-and-provider-references')
    row(predecessor['baseline']['report'], 'original-101-baseline')
    row(predecessor['baseline']['full_original_readback'], 'original-101-baseline')
    for report in (baseline, predecessor, claim, native):
        for value in report['source_inputs'].values():
            row(value, 'original-frozen-source-inputs')
        for value in report['tools'].values():
            row(value, 'recorded-host-tools')
    for name in ('linked', 'image', 'observer', 'linker'):
        row(baseline['executable'][name], 'original-101-baseline')
    for path, wanted in zip(baseline['native']['object_paths'], baseline['native']['object_sha256'], strict=True):
        added = add(path, 'original-101-native-objects')
        assert added['sha256'] == wanted
    for value in production['predecessor'].values():
        identities(value, 'original-103-readback-and-verifier')
    for report in (guest, production):
        for value in report.get('fixture_tools', report.get('tools', {})).values():
            row(value, 'recorded-host-tools')
    for value in claim['compilers'].values():
        row(value, 'original-claim-native-compilers')
    for qualification in claim['compiler_qualifications'].values():
        tree(qualification['directory'], 'original-claim-compiler-qualification')
    compiler_dir = Path(native['compiler']['path']).parent
    for name in sorted(set(native['compiler_qualification']['artifacts']) | {'report.json'}):
        add(compiler_dir / name, 'kernel-compiler-qualification')

    # Archive the entire exact QEMU runtime manifest, not a substitute binary.
    qemu_root = Path(guest['qemu']['wrapper']['path']).parent
    qemu_manifest = json.loads(Path(guest['qemu']['manifest']['path']).read_bytes())
    for value in (guest['qemu']['wrapper'], guest['qemu']['manifest'], guest['qemu']['binary']):
        row(value, 'qualified-qemu-runtime')
    for value in qemu_manifest['files']:
        added = add(qemu_root / value['path'], 'qualified-qemu-runtime')
        assert all(added[key] == value[key] for key in ('bytes', 'sha256', 'mode'))
    add(__file__, 'packaging-program')
    capsule = predecessor_path.parent.parent / 'capsule-r1/complete-evidence.tar.xz'
    capsule_id = identity(capsule)
    assert capsule_id['sha256'] == '3036585b7729dc2b0b7d0906c493c2f260623faa0488fb39e3de1961e4ca44f7'

    output.mkdir()
    path_manifest = dict(schema='heptakernel.workspace-lease-full-original-paths.v1',
        original_paths=len(paths), original_bytes=sum(r['bytes'] for r in paths.values()),
        paths=sorted(paths.values(), key=lambda r: r['path']),
        groups={key: sorted(value) for key, value in sorted(groups.items())})
    member_manifest = dict(schema='heptakernel.workspace-lease-full-members.v1',
        content_deduplication='SHA256 plus exact original file mode; every alias byte-compared',
        members=[dict(member=name, bytes=value['bytes'], sha256=value['sha256'], mode=value['mode'])
                 for name, value in sorted(blobs.items())])
    inventory = dict(schema='heptakernel.workspace-lease-full-inventory.v1', status='FROZEN',
        native_report=identity(native_path), production_report=identity(production_path), guest_report=guest_id,
        first_independent_review=identity(args.first_review_report),
        matrix_independent_review=identity(args.matrix_review_report),
        predecessor_report=identity(predecessor_path), baseline_report=identity(baseline_path),
        authentic_predecessor_recovery_capsule=capsule_id,
        recovery_capsule_already_published='validation/native-disk-init-workspace-claim-20261221',
        recovery_capsule_not_duplicated=True,
        external_requirements=['Matching Python standard library, dynamic loader and host-tool shared libraries',
            'Restore strict absolute original paths only where authorized; do not rewrite reports or identities',
            'The older full 101-object nested build/compiler tree for rerunning its historical complete verifier; '
            'the unchanged 103-object saved gate consumes the retained complete 101 report, historical PASS '
            'readback, all 101 objects, complete source inputs, images and recorded tools instead'],
        local_executor_reset_scope='Earlier local-only source-refusal prototypes were lost before publication; '
            'all formal native/runtime/guest attempts below are retained on ai395',
        retained_attempts=dict(native_r1='COMPILED', runtime_r1='FAIL original BSS zero-admission gate',
            runtime_r2='FAIL exact SHN_ABS ELF32 representation, full diagnostic retained',
            runtime_r3='BUILT but fresh saved replay rejected tuple/list receipt representation',
            runtime_r4='BUILT and complete fresh saved replay PASS',
            guest_preflight_r1='FAIL before QEMU at runtime-r3 saved receipt',
            guest_preflight_r2='FAIL before QEMU at missing independently pinned model documentation',
            guest_preflight_r3='One actual PC production boot and saved replay PASS',
            guests_r1='Disk quota failure during image preparation; zero machine.json, zero QEMU boots',
            guests_r2='All 14 actual PC/Q35 boots and complete fresh saved replay PASS',
            native_package_r1='Disk quota failure, retained zero-byte partial output',
            native_package_r2='Complete native capsule and byte reread PASS'),
        new_compiler_calls=0, new_guest_boots=0, privileged_host_calls=0,
        full_linux_acceptance='HOLD', default_runtime_changed=False)
    metadata = {'archive-members.json': encoded(member_manifest),
                'original-paths.json': encoded(path_manifest), 'inventory.json': encoded(inventory)}
    for name, raw in metadata.items():
        (output / name).write_bytes(raw)
    archive = output / 'full-evidence.tar.xz'
    with tarfile.open(archive, 'w:xz', format=tarfile.PAX_FORMAT, preset=9) as target:
        for name in sorted(set(blobs) | set(metadata)):
            if name in metadata:
                raw, mode = metadata[name], 0o644
            else:
                value = blobs[name]
                raw, mode = Path(value['path']).read_bytes(), value['mode']
                assert len(raw) == value['bytes'] and digest(raw) == value['sha256']
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(raw), mode, 0, 0, 0
            target.addfile(info, io.BytesIO(raw))
    count = total = 0
    with tarfile.open(archive, 'r:xz') as source:
        members = source.getmembers()
        assert [m.name for m in members] == sorted(set(blobs) | set(metadata))
        for member in members:
            raw = source.extractfile(member).read()
            assert member.isfile()
            if member.name in metadata:
                assert raw == metadata[member.name] and member.mode == 0o644
            else:
                wanted = blobs[member.name]
                assert len(raw) == wanted['bytes'] and digest(raw) == wanted['sha256']
                assert member.mode == wanted['mode']
                assert Path(wanted['path']).read_bytes() == raw
            count += 1
            total += len(raw)
    for value in paths.values():
        raw = Path(value['path']).read_bytes()
        assert len(raw) == value['bytes'] and digest(raw) == value['sha256']
        assert Path(value['path']).stat().st_mode & 0o777 == value['mode']
    archive_id = identity(archive)
    part_rows, aggregate = [], hashlib.sha256()
    with archive.open('rb') as source:
        index = 0
        while raw := source.read(args.part_bytes):
            part = output / ('full-evidence.tar.xz.part-' + format(index, '03d'))
            part.write_bytes(raw)
            assert part.read_bytes() == raw
            aggregate.update(part.read_bytes())
            part_rows.append(identity(part))
            index += 1
    assert aggregate.hexdigest() == archive_id['sha256']
    reread = dict(schema='heptakernel.workspace-lease-full-archive-readback.v1', status='PASS',
        archive=archive_id, archive_members=count, unique_bytes_compared=total,
        original_paths=len(paths), original_path_bytes_compared=path_manifest['original_bytes'],
        every_member_byte_and_mode_reread=True, every_original_file_unchanged=True,
        every_split_part_reread_and_concatenation_matched=True, parts=part_rows,
        new_compiler_calls=0, new_guest_boots=0, privileged_host_calls=0)
    summary = dict(schema='heptakernel.workspace-lease-full-summary.v1', status='PASS',
        archive=archive_id, archive_members=count, archive_uncompressed_bytes=total,
        parts=part_rows, original_paths=len(paths), guest_report=guest_id,
        guest_boots=14, active_publications=6, poisoned_publications=2, preflight_refusals=6,
        first_independent_review=identity(args.first_review_report),
        matrix_independent_review=identity(args.matrix_review_report),
        independent_whole_object_bindings=1040, independent_full_table_word_pairs=43008,
        first_saved_mutations_refused=58, matrix_saved_mutations_refused=54,
        production_objects=104, maximum_complete_boot_stack_bytes=production['boot_stack']['maximum_stack_bytes'],
        required_complete_boot_stack_bytes=production['boot_stack']['required_stack_bytes'],
        fixed_boot_stack_capacity=production['boot_stack']['capacity'],
        hardware_breakpoints_only=True, production_live_memory_writes=0,
        declared_poison_control_writes=2, completed_user_syscalls=0,
        legacy_claim_retyped=False, transferable_task_lease_qualified=False,
        default_runtime_changed=False, full_linux_acceptance='HOLD',
        packaging_new_compiler_calls=0, packaging_new_guest_boots=0)
    for name, value in (('archive-readback.json', reread), ('summary.json', summary)):
        (output / name).write_bytes(encoded(value))
    print(json.dumps(dict(status='PASS', archive=archive_id, archive_members=count,
        uncompressed_bytes=total, original_paths=len(paths), parts=part_rows)))


if __name__ == '__main__':
    main()
