#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Plan, archive, split and stream-read back original whole-call CPL3 evidence.

No subject, compiler, native library, emulator or subprocess is invoked. A plan
may be prepared while a campaign runs; packaging requires all five final gates.
Original evidence and absolute paths inside reports are never rewritten.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Evidence retention requires assertions')

SCHEMA = 'heptakernel.whole-call-cpl3-publication.v1'
BLOCK = 1024 * 1024
MAX_PART_BYTES = 2_000_000
PROFILES = ('capture', 'core', 'disjoint', 'kernel', 'subviews', 'user-views', 'views')
ROLES = dict(entry='entry-r1', graph='graph-r1', native='native-r2', saved='saved-r2', controls='controls-r2')
QEMU_REFERENCE = dict(
    repository='TrillionniumFoundation/HeptaKernel',
    commit='5221dd884bb907741b63c73abfa0c52c34668330',
    directory='validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2',
    prefix='payload/r2/qualified-qemu/runtime/',
    archive=dict(bytes=24656740, sha256='5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e'),
    manifest=dict(bytes=525465, sha256='8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb'),
    parts=[
        dict(name='raw-evidence.tar.xz.part-00', bytes=9000000, sha256='68be296ee22fe5518f103cefd4d02b8c2784789bc130bddf668e3283ce8f8fc5'),
        dict(name='raw-evidence.tar.xz.part-01', bytes=9000000, sha256='4a8e2d08aac247c5cf61343092c58e44fbd161bcd379653d1e7ee79bd6830475'),
        dict(name='raw-evidence.tar.xz.part-02', bytes=6656740, sha256='e68d39f9975909c50272395ad54aad0370a849b69570841c78157908355355ad'),
    ],
)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def digest_stream(stream):
    digest = hashlib.sha256(); size = 0
    while chunk := stream.read(BLOCK):
        digest.update(chunk); size += len(chunk)
    return size, digest.hexdigest()


def identity(path):
    path = Path(path).absolute()
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink(), str(path)
    with path.open('rb') as stream:
        size, digest = digest_stream(stream)
    after = path.lstat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), ('changed while read', str(path))
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=digest, mode=stat.S_IMODE(before.st_mode))


def expected_identity(path, expected):
    actual = identity(path)
    assert all(actual[key] == expected[key] for key in ('bytes', 'sha256')), str(path)
    if 'mode' in expected:
        assert actual['mode'] == expected['mode'], ('mode changed', str(path))
    return actual


def files_under(directory):
    directory = Path(directory).resolve()
    assert directory.is_dir() and not directory.is_symlink(), str(directory)
    result = []
    for path in sorted(directory.rglob('*')):
        assert not path.is_symlink(), ('symlink not retained', str(path))
        if path.is_dir():
            continue
        assert path.is_file() and path.resolve().is_relative_to(directory), str(path)
        result.append(path)
    return result


def write_json(path, value):
    path = Path(path); raw = encoded(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    assert path.read_bytes() == raw


def file_references(value):
    if isinstance(value, dict):
        if all(key in value for key in ('path', 'bytes', 'sha256')) and isinstance(value['path'], str):
            yield {key:value[key] for key in ('path', 'bytes', 'sha256')}
        for item in value.values():
            yield from file_references(item)
    elif isinstance(value, list):
        for item in value:
            yield from file_references(item)


def report_values(plan, require_complete):
    values = {}
    for role, path in plan['reports'].items():
        path = Path(path)
        if path.is_file():
            values[role] = json.loads(path.read_bytes())
        elif require_complete:
            raise AssertionError(('missing final report', role, str(path)))
    if not require_complete:
        return values
    assert set(values) == set(ROLES)
    entry, graph, native, saved, controls = (values[key] for key in ROLES)
    assert entry['status'] == 'PASS' and entry['actual_new_compiler_invocations'] == 10
    assert graph['status'] == 'COMPILED' and graph['actual_subject_compilations'] == 24
    assert graph['linked_object_count'] == 15 and graph['current_cohort_total_compilations'] == 34
    assert native['schema'] == 'heptakernel.directory-whole-call-cpl3.v1'
    assert native['status'] == 'PASS' and native['complete_selected_matrix_qualified']
    assert native['actual_guest_executions'] == native['qualified_guest_executions'] == 20
    assert native['qualified_cpl3_user_returns'] == 62 and native['qualified_cpl3_capture_entries'] == 82
    assert len(native['cases']) == 10 and len(native['guest_results']) == 20
    assert all(row['status'] == 'PASS' for row in native['guest_results'])
    assert native['arguments'] == plan['native_arguments']
    assert native['actual_subject_compilations'] == 0
    assert native['actual_core_gate_compilations'] == native['actual_native_gate_calls'] == 1
    assert native['default_runtime_integrated'] is False and native['full_linux_acceptance'] == 'HOLD'
    native_identity = identity(plan['reports']['native'])
    assert saved['status'] == 'PASS' and controls['status'] == 'PASS'
    for key in ('actual_compiler_invocations', 'actual_native_gate_calls', 'actual_native_calls', 'actual_guest_executions'):
        assert saved[key] == 0
    for key in ('new_compiler_processes', 'new_native_calls', 'new_guest_executions'):
        assert controls[key] == 0
    assert controls['rejected_controls'] == 28 and all(row['rejected'] for row in controls['controls'])
    for row in (saved['original'], controls['original_report']):
        assert all(row[key] == native_identity[key] for key in ('path', 'bytes', 'sha256'))
    assert saved['checked_guest_records'] == 20
    return values


def qemu_reference(native, archive_path):
    """Bind current runtime bytes to exact existing published capsule members."""
    archive_path = Path(archive_path).resolve()
    original = expected_identity(archive_path, QEMU_REFERENCE['archive'])
    with tarfile.open(archive_path, mode='r|xz') as archive:
        first = next(iter(archive))
        assert first.name == 'manifest.json' and first.isfile()
        raw = archive.extractfile(first).read()
    assert len(raw) == QEMU_REFERENCE['manifest']['bytes']
    assert hashlib.sha256(raw).hexdigest() == QEMU_REFERENCE['manifest']['sha256']
    published = json.loads(raw)
    assert published['schema'] == 'heptakernel.native-ext2-dir-fd-owner-guest-raw.v1'
    qualification = native['qemu_qualification']
    root = Path(qualification['launcher']['path']).parent
    assert qualification == native['qualifications']['qemu']
    prefix = QEMU_REFERENCE['prefix']
    selected = {name[len(prefix):]:row for name, row in published['files'].items() if name.startswith(prefix)}
    runtime = {path.relative_to(root).as_posix():identity(path) for path in files_under(root)}
    assert set(runtime) == set(selected) and len(runtime) == 171
    for name, row in runtime.items():
        wanted = selected[name]
        assert all(row[key] == wanted[key] for key in ('bytes', 'sha256', 'mode')), name
    for key in ('launcher', 'binary', 'manifest'):
        expected_identity(qualification[key]['path'], qualification[key])
    known = qualification['complete_file_inventory']
    assert set(known) | {'manifest.json', 'run-qemu'} == set(runtime)
    for name, wanted in known.items():
        assert all(runtime[name][key] == wanted[key] for key in ('bytes', 'sha256', 'mode'))
    restoration = archive_path.parent/'receipt.json'
    receipt = json.loads(restoration.read_bytes())
    assert receipt['status'] == 'PASS' and receipt['restored_file_count'] == 171
    assert receipt['archive']['sha256'] == original['sha256'] and receipt['archive']['bytes'] == original['bytes']
    return dict(published_reference=QEMU_REFERENCE, local_verified_archive=original,
        current_runtime_root=str(root), runtime_members=runtime,
        member_mapping={name:prefix+name for name in sorted(runtime)},
        restoration_receipt=identity(restoration), runtime_payload_repacked=False,
        published_manifest_and_current_members_byte_bound=True, new_qemu_executions=0)


def make_plan(args):
    root, base, toolchains = args.repo.resolve(), args.build_root.resolve(), args.toolchains.resolve()
    assert base.is_relative_to(root)
    plan = dict(schema=SCHEMA+'.plan', repository_root=str(root), build_root=str(base),
        reports={role:str(base/getattr(args, role)/'report.json') for role in ROLES},
        command_logs=str(base/'logs'), toolchain_root=str(toolchains),
        phase='PREPARED_NOT_YET_PACKAGED', whole_linux_acceptance='HOLD')
    values = report_values(plan, False)
    assert {'entry', 'graph', 'native'} <= set(values)
    entry, graph, native = (values[key] for key in ('entry', 'graph', 'native'))
    assert entry['status'] == 'PASS' and graph['status'] == 'COMPILED'
    required = {Path(row['compiler']['path']).parent.name for row in graph['objects'].values()}
    required |= {Path(path).name for path in entry['compiler_directories'].values()}
    required.add(Path(native['arguments']['core_compiler']).parent.name)
    user = json.loads((toolchains/'user-views/report.json').read_bytes())
    for name in ('core', 'kernel', 'views', 'subviews', 'disjoint'):
        required.add(Path(user['tools'][name]['path']).parent.name)
    assert required == set(PROFILES), sorted(required)
    profiles = {}
    for name in PROFILES:
        directory = toolchains/name
        rows = {path.relative_to(directory).as_posix():identity(path) for path in files_under(directory)}
        assert rows
        profiles[name] = dict(directory=str(directory), files=rows,
            file_count=len(rows), bytes=sum(row['bytes'] for row in rows.values()),
            complete_original_profile_directory=True)
    plan.update(native_arguments=native['arguments'], required_compiler_profiles=profiles,
        compiler_file_count=sum(row['file_count'] for row in profiles.values()),
        compiler_payload_bytes=sum(row['bytes'] for row in profiles.values()),
        excluded_unrelated_profiles=sorted(path.name for path in toolchains.iterdir()
            if path.is_dir() and path.name not in required),
        qemu=qemu_reference(native, args.qemu_archive),
        original_host_tools=native['qualifications']['host_tools'],
        original_python=native['qualifications']['python'],
        source_inputs=native['sources'],
        statuses_at_plan={key:row.get('status') for key, row in values.items()},
        original_history_retained_in_workspace=[str(base/name) for name in ('native-r1', 'saved-r1', 'controls-r1')
            if (base/name).exists()],
        extra_sources=[str((root/path).resolve()) for path in args.extra_source],
        packager=identity(__file__), new_compiler_processes=0, new_native_calls=0, new_guest_executions=0)
    for path in plan['extra_sources']:
        assert Path(path).is_relative_to(root) and Path(path).is_file()
    write_json(args.output, plan)
    return dict(status='PLAN_READY', plan=identity(args.output), compiler_profiles=list(PROFILES),
        compiler_files=plan['compiler_file_count'], compiler_bytes=plan['compiler_payload_bytes'],
        qemu_runtime_members_referenced=171, packaging_triggered=False)


def add_member(rows, name, path, *, expected=None, category):
    member = PurePosixPath(name)
    assert str(member) == name and not member.is_absolute() and '..' not in member.parts and name not in rows
    row = identity(path) if expected is None else expected_identity(path, expected)
    rows[name] = dict(original_path=row.pop('path'), category=category, **row)


def add_tree(rows, directory, prefix, category):
    directory = Path(directory).resolve()
    paths = files_under(directory)
    for path in paths:
        add_member(rows, prefix+'/'+path.relative_to(directory).as_posix(), path, category=category)
    return [str(path) for path in paths]


def collect_payload(plan, plan_path, values):
    rows, inventories = {}, {}
    for role, report in plan['reports'].items():
        directory = Path(report).parent
        inventories[str(directory)] = add_tree(rows, directory, 'runs/'+directory.name, 'complete-current-'+role)
    log_root = Path(plan['command_logs'])
    inventories[str(log_root)] = add_tree(rows, log_root, 'logs', 'raw-command-record')
    # Current source matches the originally frozen cohort exactly. Copies in
    # individual runs remain retained too; no receipt path is rewritten.
    root = Path(plan['repository_root'])
    assert values['native']['sources'] == plan['source_inputs']
    for name, expected in sorted(plan['source_inputs'].items()):
        path = root/name
        add_member(rows, 'source/'+name, path, expected=expected, category='frozen-original-source')
    for path in plan['extra_sources']:
        path = Path(path)
        add_member(rows, 'publication-source/'+path.relative_to(root).as_posix(), path,
            category='publication-companion-not-retroactive-execution-input')
    for profile, group in plan['required_compiler_profiles'].items():
        directory = Path(group['directory'])
        current = files_under(directory)
        assert {path.relative_to(directory).as_posix() for path in current} == set(group['files'])
        inventories[str(directory)] = [str(path) for path in current]
        for name, row in group['files'].items():
            add_member(rows, 'dependencies/compilers/'+profile+'/'+name, directory/name,
                expected=row, category='complete-required-compiler-profile')
    qemu = qemu_reference(values['native'], plan['qemu']['local_verified_archive']['path'])
    assert qemu == plan['qemu']
    add_member(rows, 'dependencies/qemu-restoration-receipt.json', qemu['restoration_receipt']['path'],
        expected=qemu['restoration_receipt'], category='existing-qemu-capsule-custody')
    add_member(rows, 'metadata/plan.json', plan_path, category='packaging-plan')
    add_member(rows, 'metadata/package_evidence.py', __file__, expected=plan['packager'], category='packager-source')
    # Validate every path-bound original file referenced by the five reports,
    # even when it is an external host dependency rather than archive payload.
    references = {}
    for value in values.values():
        for row in file_references(value):
            path = row['path']
            if not Path(path).is_absolute():
                relative = PurePosixPath(path)
                assert str(relative) == path and '..' not in relative.parts
                path = str(root/relative)
                row = dict(row, path=path)
            if path in references:
                assert references[path] == row, ('inconsistent original file identity', path)
            else:
                references[path] = row
    member_paths = {row['original_path']:row for row in rows.values()}
    external = {}
    for path, expected in references.items():
        actual = member_paths.get(path)
        if actual is not None:
            assert all(actual[key] == expected[key] for key in ('bytes', 'sha256'))
        else:
            external[path] = expected_identity(path, expected)
    return dict(sorted(rows.items())), inventories, external


class CheckedReader:
    def __init__(self, stream):
        self.stream = stream; self.size = 0; self.digest = hashlib.sha256()
    def read(self, size=-1):
        raw = self.stream.read(size); self.size += len(raw); self.digest.update(raw)
        return raw


def deterministic_archive(path, rows, manifest_raw):
    with path.open('xb') as target:
        with lzma.LZMAFile(target, 'w', format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=3) as compressed:
            with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as archive:
                info = tarfile.TarInfo('manifest.json')
                info.size = len(manifest_raw); info.mode = 0o644
                info.mtime = info.uid = info.gid = 0; info.uname = info.gname = ''
                archive.addfile(info, io.BytesIO(manifest_raw))
                for name, row in rows.items():
                    source = Path(row['original_path']); before = source.lstat()
                    assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == row['mode']
                    info = tarfile.TarInfo(name); info.size = row['bytes']; info.mode = row['mode']
                    info.mtime = info.uid = info.gid = 0; info.uname = info.gname = ''
                    with source.open('rb') as stream:
                        observed = CheckedReader(stream); archive.addfile(info, observed)
                    assert observed.size == row['bytes'] and observed.digest.hexdigest() == row['sha256'], name
                    after = source.lstat()
                    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
                        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), name


def verify_archive(path, rows, manifest_raw, compare_originals=False):
    seen = []
    with tarfile.open(path, mode='r|xz') as archive:
        for member in archive:
            assert member.isfile() and member.name not in seen
            assert member.mtime == member.uid == member.gid == 0 and member.uname == member.gname == ''
            seen.append(member.name)
            stream = archive.extractfile(member)
            if member.name == 'manifest.json':
                assert len(seen) == 1 and stream.read() == manifest_raw and member.mode == 0o644
                continue
            row = rows[member.name]
            assert member.size == row['bytes'] and member.mode == row['mode']
            size, digest = digest_stream(stream)
            assert size == row['bytes'] and digest == row['sha256'], member.name
            if compare_originals:
                expected_identity(row['original_path'], row)
        # Drain the stream through its compression footer as well. Only tar
        # end padding may follow the first end-of-archive marker.
        while padding := archive.fileobj.read(BLOCK):
            assert not any(padding), 'unexpected bytes after tar end marker'
    assert seen == ['manifest.json', *rows]
    return dict(verified_members=len(seen), verified_payload_bytes=sum(row['bytes'] for row in rows.values()),
        all_member_bytes_streamed=True, all_member_modes_checked=True, order_exact=True)


def split_archive(path, directory, part_bytes):
    assert 0 < part_bytes <= MAX_PART_BYTES
    directory.mkdir()
    parts = []; whole = hashlib.sha256(); total = 0
    with path.open('rb') as source:
        while raw := source.read(part_bytes):
            name = 'raw-evidence.tar.xz.part-%04d' % len(parts)
            target = directory/name; target.write_bytes(raw)
            parts.append(dict(name=name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
            whole.update(raw); total += len(raw)
    assert parts
    return dict(parts=parts, archive_bytes=total, archive_sha256=whole.hexdigest(), maximum_part_bytes=part_bytes)


def verify_parts(directory, listing):
    assert {path.name for path in files_under(directory)} == {row['name'] for row in listing['parts']}
    whole = hashlib.sha256(); total = 0
    for index, row in enumerate(listing['parts']):
        assert row['name'] == 'raw-evidence.tar.xz.part-%04d' % index
        assert 0 < row['bytes'] <= listing['maximum_part_bytes'] <= MAX_PART_BYTES
        path = directory/row['name']; expected_identity(path, row)
        with path.open('rb') as source:
            while raw := source.read(BLOCK):
                whole.update(raw); total += len(raw)
    assert total == listing['archive_bytes'] and whole.hexdigest() == listing['archive_sha256']
    return dict(parts=len(listing['parts']), bytes=total, sha256=whole.hexdigest(), concatenation_streamed=True)


def package(args):
    plan_path = args.plan.resolve(); plan = json.loads(plan_path.read_bytes())
    assert plan['schema'] == SCHEMA+'.plan'
    values = report_values(plan, True)
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    rows, trees, external = collect_payload(plan, plan_path, values)
    manifest = dict(schema=SCHEMA, files=rows, payload_files=len(rows),
        payload_bytes=sum(row['bytes'] for row in rows.values()),
        reports={role:identity(path) for role, path in plan['reports'].items()},
        complete_trees=trees, compiler_profiles=list(PROFILES),
        qemu_dependency=plan['qemu'], external_original_file_dependencies=external,
        historical_outputs_deleted=False, original_reports_rewritten=False,
        retained_history_paths=plan['original_history_retained_in_workspace'],
        counts=dict(entry_compilations=10, graph_compilations=24, core_gate_compilations=1,
            qualified_guests=20, cpl3_capture_entries=82, cpl3_user_returns=62, saved_new_calls=0,
            rejected_saved_trace_controls=28),
        packaging_compiler_processes=0, packaging_native_calls=0, packaging_guest_executions=0,
        host_os_runtime_binaries_repacked=False, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    raw = encoded(manifest); (output/'manifest.json').write_bytes(raw)
    (output/'manifest.json.gz').write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    archive = output/'raw-evidence.tar.xz'
    deterministic_archive(archive, rows, raw)
    readback = verify_archive(archive, rows, raw, compare_originals=True)
    for directory, expected in trees.items():
        assert [str(path) for path in files_under(directory)] == expected, ('tree changed', directory)
    listing = split_archive(archive, output/'parts', args.part_bytes)
    parts_readback = verify_parts(output/'parts', listing)
    archive_identity = identity(archive)
    assert listing['archive_bytes'] == archive_identity['bytes'] and listing['archive_sha256'] == archive_identity['sha256']
    write_json(output/'parts.json', listing)
    (output/'package_evidence.py').write_bytes(Path(__file__).read_bytes())
    receipt = dict(schema=SCHEMA+'.receipt', status='PASS', archive=archive_identity,
        manifest=identity(output/'manifest.json'), compressed_manifest=identity(output/'manifest.json.gz'),
        part_listing=identity(output/'parts.json'), readback=readback, parts_readback=parts_readback,
        deterministic_tar_metadata=True, compression='XZ/LZMA2 preset3 CRC64',
        original_file_modes_preserved=True, complete_original_file_readback=True,
        maximum_part_bytes=args.part_bytes, packaging_native_calls=0, packaging_guest_executions=0,
        publication_files=['manifest.json.gz', 'parts.json', 'archive-receipt.json', 'package_evidence.py',
            *['parts/'+row['name'] for row in listing['parts']]], full_linux_acceptance='HOLD')
    write_json(output/'archive-receipt.json', receipt)
    return receipt


def assemble_package(args):
    """Reassemble downloaded parts without extracting any archive member."""
    output = args.package.resolve()
    listing = json.loads((output/'parts.json').read_bytes())
    receipt = json.loads((output/'archive-receipt.json').read_bytes())
    expected_identity(output/'parts.json', receipt['part_listing'])
    expected_identity(output/'manifest.json.gz', receipt['compressed_manifest'])
    checked = verify_parts(output/'parts', listing)
    archive = output/'raw-evidence.tar.xz'
    with archive.open('xb') as destination:
        for row in listing['parts']:
            with (output/'parts'/row['name']).open('rb') as source:
                while raw := source.read(BLOCK):
                    destination.write(raw)
    archive.chmod(receipt['archive']['mode'])
    expected_identity(archive, receipt['archive'])
    manifest = gzip.decompress((output/'manifest.json.gz').read_bytes())
    with (output/'manifest.json').open('xb') as destination:
        destination.write(manifest)
    (output/'manifest.json').chmod(receipt['manifest']['mode'])
    expected_identity(output/'manifest.json', receipt['manifest'])
    return dict(status='ASSEMBLED', parts=checked['parts'], bytes=checked['bytes'],
        archive_members_extracted=0, new_native_calls=0, new_guest_executions=0)


def verify_package(args):
    output = args.package.resolve(); receipt = json.loads((output/'archive-receipt.json').read_bytes())
    assert receipt['schema'] == SCHEMA+'.receipt' and receipt['status'] == 'PASS'
    raw = (output/'manifest.json').read_bytes(); manifest = json.loads(raw)
    expected_identity(output/'manifest.json', receipt['manifest'])
    expected_identity(output/'manifest.json.gz', receipt['compressed_manifest'])
    assert gzip.decompress((output/'manifest.json.gz').read_bytes()) == raw
    expected_identity(output/'raw-evidence.tar.xz', receipt['archive'])
    expected_identity(output/'parts.json', receipt['part_listing'])
    readback = verify_archive(output/'raw-evidence.tar.xz', manifest['files'], raw, args.compare_originals)
    listing = json.loads((output/'parts.json').read_bytes())
    parts = verify_parts(output/'parts', listing)
    assert readback == receipt['readback'] and parts == receipt['parts_readback']
    return dict(schema=SCHEMA+'.readback', status='PASS', **readback,
        parts=len(listing['parts']), new_compiler_processes=0, new_native_calls=0, new_guest_executions=0)


def main():
    def audit(event, unused_args):
        if event in ('subprocess.Popen', 'ctypes.dlopen', 'os.system', 'os.posix_spawn'):
            raise AssertionError('Packaging may not execute native programs or load native subject libraries')
    sys.addaudithook(audit)
    parser = argparse.ArgumentParser(description=__doc__); commands = parser.add_subparsers(dest='command', required=True)
    plan = commands.add_parser('plan')
    for name in ('repo', 'build-root', 'toolchains', 'qemu-archive', 'output'):
        plan.add_argument('--'+name, type=Path, required=True)
    for role, default in ROLES.items():
        plan.add_argument('--'+role, default=default)
    plan.add_argument('--extra-source', action='append', default=[])
    pack = commands.add_parser('pack'); pack.add_argument('--plan', type=Path, required=True)
    pack.add_argument('--output', type=Path, required=True); pack.add_argument('--part-bytes', type=int, default=MAX_PART_BYTES)
    verify = commands.add_parser('verify'); verify.add_argument('--package', type=Path, required=True)
    verify.add_argument('--compare-originals', action='store_true')
    assemble = commands.add_parser('assemble'); assemble.add_argument('--package', type=Path, required=True)
    args = parser.parse_args()
    functions = dict(plan=make_plan, pack=package, verify=verify_package, assemble=assemble_package)
    result = functions[args.command](args)
    summary = {key:value for key, value in result.items() if key not in ('publication_files',)}
    print(json.dumps(summary, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
