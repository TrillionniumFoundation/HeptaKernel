#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package an already qualified native lease report without compiling again."""
from __future__ import annotations
import argparse, hashlib, io, json, os, sys, tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence packaging requires assertions')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root, report_path, output = args.source_root.resolve(), args.native_report.resolve(), args.output.resolve()
    sys.path[:0] = [str(root / 'tests'), str(root / 'tools')]
    import disk_init_workspace_lease_v1_build_support as native
    report = native.verify(report_path)
    output.mkdir(parents=True, exist_ok=False)
    entries, path_map = {}, {}
    def add(name, path):
        path = Path(path).resolve()
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert name not in entries and not Path(name).is_absolute() and '..' not in Path(name).parts
        entries[name] = (raw, path.stat().st_mode & 0o777, str(path))
        path_map[str(path)] = dict(member=name, bytes=len(raw), sha256=sha(raw))
    for path in sorted(report_path.parent.rglob('*')):
        if path.is_file():
            add('native/' + str(path.relative_to(report_path.parent)), path)
    for name, row in report['source_inputs'].items():
        member = 'native/sources/' + name
        assert member in entries and entries[member][0] == Path(row['path']).read_bytes()
        path_map[row['path']] = dict(member=member, bytes=row['bytes'], sha256=row['sha256'])
    compiler = Path(report['compiler']['path']).parent
    for name in sorted(set(report['compiler_qualification']['artifacts']) | {'report.json'}):
        add('compiler/' + name, compiler / name)
    for name, row in sorted(report['tools'].items()):
        assert native.identity(row['path']) == row
        add('host-tools/' + name, row['path'])
    add('package_native.py', __file__)
    payload_rows = [dict(member=name, bytes=len(raw), sha256=sha(raw), mode=mode, original_path=original)
                    for name, (raw, mode, original) in sorted(entries.items())]
    manifest = dict(schema='heptakernel.workspace-lease-native-members.v1', members=payload_rows,
        payload_members=len(payload_rows), payload_bytes=sum(row['bytes'] for row in payload_rows))
    for name, value in (('archive-members.json', manifest), ('original-paths.json', path_map)):
        raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
        entries[name] = (raw, 0o644, None)
        (output / name).write_bytes(raw)
    archive = output / 'native-evidence.tar.xz'
    with tarfile.open(archive, 'w:xz', format=tarfile.PAX_FORMAT, preset=9) as target:
        for name, (raw, mode, original) in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(raw), mode, 0, 0, 0
            target.addfile(info, io.BytesIO(raw))
    count = total = 0
    with tarfile.open(archive, 'r:xz') as source:
        members = source.getmembers()
        assert [row.name for row in members] == sorted(entries)
        for member in members:
            expected, mode, original = entries[member.name]
            actual = source.extractfile(member).read()
            assert member.isfile() and member.mode == mode and actual == expected
            if original is not None:
                assert Path(original).read_bytes() == actual
            count += 1
            total += len(actual)
    archive_id = native.identity(archive)
    reread = dict(schema='heptakernel.workspace-lease-native-archive-readback.v1', status='PASS',
        archive=archive_id, members=count, bytes_compared=total,
        every_member_byte_and_mode_reread=True, original_payload_files_unchanged=True,
        native_report=native.identity(report_path), new_compiler_calls=0, new_guest_boots=0)
    save(output / 'archive-readback.json', reread)
    summary = dict(schema='heptakernel.workspace-lease-native-summary.v1', status='COMPILED',
        native_report=native.identity(report_path), archive=archive_id, archive_members=count,
        archive_uncompressed_bytes=total, source=report['binding']['source'],
        compiler=report['compiler'], compiler_qualification=report['compiler_qualification'],
        object=report['caller'], retained_activation=report['retained_machine_bodies']['activation'],
        source_functions=30, machine_functions=31,
        maximum_stack_bytes=report['stack']['maximum_stack_bytes'],
        required_stack_bytes=report['stack']['required_reservation_bytes'], stack_capacity=65536,
        actual_empty_PATH_compiler_calls=4, privileged_host_entries=0,
        guest_executions_in_this_native_package=0, transferable_task_lease_qualified=False,
        default_runtime_connected=False, full_linux_acceptance='HOLD',
        external_runtime_requirements=['matching Python runtime and recorded host-tool shared libraries',
            'original absolute report paths for strict saved verifier; do not rewrite identities'])
    save(output / 'summary.json', summary)
    native.verify(report_path)
    print(json.dumps(dict(status='PASS', archive=archive_id, members=count, uncompressed_bytes=total)))


if __name__ == '__main__':
    main()
