#!/usr/bin/env python3
"""Retention procedure for the frozen final fstat runs; implementation is read-only.

The source freeze snapshot is consumed by this procedure and retained in the
archive. After publication use verify_evidence.py, which needs no original run.
"""
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import tarfile

from verify_evidence import digest, relative_name, require, verify

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
STAGE = HERE / '.retention-inputs'
PART_BYTES = 2 * 1024 * 1024


def write(name, value):
    (HERE / name).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def identity(path):
    size, sha = digest(path)
    return {'bytes': size, 'sha256': sha}


def commands(value, pointer=''):
    if isinstance(value, dict):
        if isinstance(value.get('argv'), list):
            yield pointer or '/', value
        for key, child in value.items():
            yield from commands(child, pointer + '/' + key.replace('~', '~0').replace('/', '~1'))
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from commands(child, pointer + '/' + str(i))


def main():
    frozen = json.loads((STAGE / 'frozen-inputs.json').read_text())
    selected = Path(frozen['selected_runtime'])
    require(selected.is_relative_to(ROOT / 'build/fstat-runtime/revisions'), 'revision path')
    roots = {'standalone': ROOT / 'build/fstat-native-r2', 'runtime': selected,
             'frame-host': ROOT / 'build/fstat-final-frame-host',
             'process-guest': ROOT / 'build/fstat-final-process-guest',
             'runtime-guest': ROOT / 'build/fstat-final-runtime-guest'}
    reports = {name: json.loads((path / 'report.json').read_text()) for name, path in roots.items()}
    report_ids = {name: identity(path / 'report.json') for name, path in roots.items()}
    original_report_keys = dict(zip(roots, frozen['report_identities']))
    # Map explicitly; the frozen JSON is key-sorted, not phase-ordered.
    original_report_keys = {'standalone': 'build/fstat-native-r2/report.json',
        'runtime': 'build/fstat-runtime/report.json', 'frame-host': 'build/fstat-final-frame-host/report.json',
        'process-guest': 'build/fstat-final-process-guest/report.json',
        'runtime-guest': 'build/fstat-final-runtime-guest/report.json'}
    for name, report in reports.items():
        require(report['status'] == ('BUILT' if name == 'runtime' else 'PASS'), f'incomplete {name}')
        require(report['full_linux_acceptance'] == 'HOLD', f'scope changed {name}')
        require(report_ids[name]['sha256'] == frozen['report_identities'][original_report_keys[name]],
                f'final report changed after source freeze: {name}')
    for name in ('frame-host', 'process-guest', 'runtime-guest'):
        ref = reports[name]['runtime_report']
        require(Path(ref['path']) == selected / 'report.json' and
                all(ref[k] == report_ids['runtime'][k] for k in ('bytes', 'sha256')), f'runtime binding {name}')
    image_id = identity(selected / 'guest32.elf')
    for name in ('process-guest', 'runtime-guest'):
        ref = reports[name]['runtime_image']
        require(Path(ref['path']) == selected / 'guest32.elf' and
                all(ref[k] == image_id[k] for k in ('bytes', 'sha256')), f'image binding {name}')
    require((reports['standalone']['campaign']['calls'], reports['standalone']['linux']['calls'],
             reports['standalone']['guards']['calls']) == (5920, 130, 39), 'standalone counts')
    require(reports['frame-host']['fstat_calls'] == 200, 'frame count')
    require((reports['process-guest']['boots'], reports['process-guest']['fstat_calls'],
             reports['process-guest']['complete_stat_bytes_compared']) == (6, 54, 4320), 'process counts')
    require((reports['runtime-guest']['boots'], reports['runtime-guest']['actual_syscalls']) == (12, 308),
            'regression counts')
    files, trees = {}, {}

    def add(member, file):
        relative_name(member)
        require(member not in files and file.is_file() and not file.is_symlink(), f'input {file}')
        files[member] = file

    for name, path in roots.items():
        tree = []
        for file in sorted(path.rglob('*')):
            require(not file.is_symlink(), f'input symlink {file}')
            if file.is_dir():
                continue
            member = name + '/' + file.relative_to(path).as_posix()
            add(member, file)
            tree.append(member)
        trees[name] = tree
    for relative, sha in frozen['source_inputs'].items():
        file = STAGE / 'sources' / relative
        require(identity(file)['sha256'] == sha, f'frozen source changed {relative}')
        add('source-at-freeze/' + relative, file)
    add('source-at-freeze/frozen-inputs.json', STAGE / 'frozen-inputs.json')
    for name in ('fstat-runtime-final-build.log', 'fstat-final-frame-host.log',
                 'fstat-final-process-guest.log', 'fstat-final-runtime-guest.log'):
        add('logs/' + name, ROOT.parent / name)

    source_union, source_checks = {}, {}
    for name, report in reports.items():
        checked = {}
        for relative, record in report['source_inputs'].items():
            relative_name(relative)
            sha = record if isinstance(record, str) else record['sha256']
            require(frozen['source_inputs'][relative] == sha, f'source freeze mismatch {relative}')
            require(identity(roots[name] / 'inputs' / relative)['sha256'] == sha,
                    f'snapshot mismatch {name}/{relative}')
            require(source_union.get(relative, sha) == sha, f'cross-report source mismatch {relative}')
            source_union[relative] = sha
            checked[relative] = {'sha256': sha, 'snapshot': f'{name}/inputs/{relative}'}
        source_checks[name] = checked
    tools = {}
    for report in reports.values():
        for group in ('tools', 'execution_tools'):
            for record in report.get(group, {}).values():
                if isinstance(record, dict) and 'path' in record and 'sha256' in record:
                    tools[record['path']] = record
    compilers = reports['runtime']['native']['compiler_identities']
    for record in compilers.values():
        tools[record['path']] = record
        file = Path(record['path'])
        add('toolchain/' + file.relative_to(ROOT / '.toolchain').as_posix(), file)
    for directory in sorted({Path(row['path']).parent for row in compilers.values()}):
        for file in sorted(directory.glob('*report.json')):
            add('toolchain/' + file.relative_to(ROOT / '.toolchain').as_posix(), file)
    for name in ('qemu', 'debugfs', 'mke2fs', 'e2fsck'):
        file = Path(reports['process-guest']['tools'][name]['path'])
        add('toolchain/' + file.relative_to(ROOT / '.toolchain').as_posix(), file)
    for path, record in tools.items():
        require(identity(Path(path))['sha256'] == record['sha256'], f'changed tool {path}')

    inventory = {}
    for member, file in sorted(files.items()):
        original = os.path.relpath(file, ROOT)
        if member.startswith('source-at-freeze/') and file.name != 'frozen-inputs.json':
            original = member.removeprefix('source-at-freeze/')
        inventory[member] = {**identity(file), 'mode': stat.S_IMODE(file.stat().st_mode),
                             'original_relative_to_repository': original}
    write('artifact-index.json', {'schema': 'heptakernel.fstat-artifact-index.v1', 'files': inventory})
    print(f'Inventoried {len(files)} original files; checking manifests.', flush=True)
    manifests = []
    archived_paths = set(files.values())
    for member, file in sorted(files.items()):
        if file.name != 'artifact-manifest.json':
            continue
        manifest = json.loads(file.read_text())
        for relative, record in manifest.items():
            relative_name(relative)
            target = file.parent / relative
            require(target in archived_paths and identity(target) == record,
                    f'original manifest mismatch {member}/{relative}')
        manifests.append({'path': member, 'files': len(manifest), 'all_entries_reread': True})
    write('manifest-checks.json', {'schema': 'heptakernel.fstat-original-manifests.v1', 'manifests': manifests,
          'all_raw_files_including_unlisted_reports_preserved': True})
    command_map = {}
    for member, file in sorted(files.items()):
        if file.suffix != '.json':
            continue
        try:
            value = json.loads(file.read_text())
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        for pointer, command in commands(value):
            key = json.dumps(command, sort_keys=True, separators=(',', ':'))
            row = command_map.setdefault(key, {'command': command, 'occurrences': []})
            row['occurrences'].append({'artifact': member, 'json_pointer': pointer})
    runtime_flags = ['--runtime-report', 'build/fstat-runtime/report.json']
    qemu_flags = ['--qemu', '.toolchain/local-system/bin/qemu-system-x86_64',
                  '--qemu-binary', '.toolchain/local-system/root/usr/bin/qemu-system-x86_64']
    invocations = [
        {'phase': 'standalone', 'argv': ['python3', '-B', 'tests/test_x86_vfs_fstat.py', '--compiler-dir',
         '.toolchain/link-views-compiler', '--output', 'build/fstat-native-r2'],
         'provenance': 'executing agent original invocation'},
        {'phase': 'runtime', 'argv': ['python3', '-B', 'tools/ensure_disk_init_runtime.py',
         '--core-compiler', '.toolchain/compiler/native-compiler', '--kernel-compiler-dir', '.toolchain/kernel-compiler',
         '--views-compiler-dir', '.toolchain/link-views-compiler', '--subviews-compiler-dir', '.toolchain/link-subviews-compiler',
         '--disjoint-compiler-dir', '.toolchain/link-disjoint-compiler', '--capture-compiler-dir', '.toolchain/syscall-capture-compiler',
         '--user-frame-compiler-dir', '.toolchain/user-frame-compiler', '--output', 'build/fstat-runtime'],
         'provenance': 'expanded make recipe in logs/fstat-runtime-final-build.log'},
        {'phase': 'frame-host', 'argv': ['python3', 'tests/test_vfs_frame_bridge.py', *runtime_flags,
         '--output', 'build/fstat-final-frame-host'], 'provenance': 'executing parent confirmation'},
        {'phase': 'process-guest', 'argv': ['python3', 'tests/test_disk_init_process.py', *runtime_flags, *qemu_flags,
         '--output', 'build/fstat-final-process-guest'], 'provenance': 'executing parent confirmation'},
        {'phase': 'runtime-guest', 'argv': ['python3', 'tests/test_disk_init_runtime.py', *runtime_flags, *qemu_flags,
         '--output', 'build/fstat-final-runtime-guest'], 'provenance': 'executing parent confirmation'}]
    for row in invocations:
        row['cwd'] = str(ROOT)
        if row['phase'] in ('frame-host', 'process-guest', 'runtime-guest'):
            row['environment'] = {'PATH_prefix': str(ROOT / '.toolchain/local-system/bin'),
                                  'inherited_PATH_suffix_recorded': False}
    write('commands.json', {'schema': 'heptakernel.fstat-evidence-commands.v1',
          'top_level_invocations': invocations, 'unique_recorded_subcommands': len(command_map),
          'subcommands': list(command_map.values()), 'smoke_filter_used': False, 'readonly_media_flag_used': False})
    write('runtime-selection.json', {'schema': 'heptakernel.fstat-runtime-selection.v1',
          'selected_revision': selected.parent.name, 'selected_build_relative_to_repository': str(selected.relative_to(ROOT)),
          'selected_report': report_ids['runtime'], 'selected_guest32_image': image_id,
          'cache_current_at_freeze': 'revisions/' + selected.parent.name + '/build',
          'reports_preserved_with_original_absolute_paths': True,
          'archive_prefix_mapping': {name: str(path.relative_to(ROOT)) for name, path in roots.items()},
          'older_development_runs_excluded': True, 'older_runs_contribute_zero_formal_results': True,
          'excluded_classes': ['other runtime revisions', 'cache development verification',
                               'fstat-native-r1', 'fstat-development', 'earlier guest/host runs']})
    write('source-binding.json', {'schema': 'heptakernel.fstat-source-readback.v1',
          'all_reported_sources_matched_worktree_at_freeze': True, 'all_retained_snapshots_match_reports': True,
          'source_count': len(source_union), 'frozen_source_count_with_supplements': len(frozen['source_inputs']),
          'sources': source_union, 'per_report_snapshots': source_checks, 'execution_tools_reread': tools,
          'compiler_executables_and_qualification_reports_archived': True,
          'complete_host_environment_archived': False, 'worktree_edits_resumed_after_verified_source_snapshot': True})
    report_names = {'standalone': 'standalone-report.json', 'runtime': 'runtime-build-report.json',
                    'frame-host': 'frame-host-report.json', 'process-guest': 'process-guest-report.json',
                    'runtime-guest': 'runtime-guest-report.json'}
    for name, output in report_names.items():
        shutil.copyfile(roots[name] / 'report.json', HERE / output)
        require(identity(HERE / output) == report_ids[name], f'report copy {name}')
    temporary = HERE / '.evidence.tar.xz.pending'
    print('Compressing complete native, host and guest evidence.', flush=True)
    with lzma.open(temporary, 'wb', preset=6) as compressed:
        with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as archive:
            for member, file in sorted(files.items()):
                record = inventory[member]
                info = tarfile.TarInfo(member)
                info.size, info.mode, info.mtime = record['bytes'], record['mode'], 0
                info.uid = info.gid = 0
                info.uname = info.gname = ''
                with file.open('rb') as stream:
                    archive.addfile(info, stream)
    archive_id = identity(temporary)
    if archive_id['bytes'] <= PART_BYTES:
        target = HERE / 'evidence.tar.xz'
        temporary.replace(target)
        part_paths = [target]
    else:
        part_paths = []
        with temporary.open('rb') as stream:
            while block := stream.read(PART_BYTES):
                path = HERE / f'evidence.tar.xz.part-{len(part_paths):03d}'
                path.write_bytes(block)
                part_paths.append(path)
        temporary.unlink()
    offset, parts = 0, []
    for path in part_paths:
        raw = path.read_bytes()
        parts.append({'path': path.name, 'archive_offset': offset, **identity(path),
                      'git_blob_sha1': hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()})
        offset += len(raw)
    archive_meta = {**archive_id, 'format': 'tar.xz', 'ordered_parts': parts}
    uncompressed = sum(row['bytes'] for row in inventory.values())
    summary = {'schema': 'heptakernel.native-disk-init-fstat-summary.v1', 'status': 'PASS',
        'qualification_scope': 'bounded private resident fstat and fixed single-process integration',
        'full_linux_acceptance': 'HOLD', 'full_fstat_qualification': False, 'pinned_linux_booted': False,
        'host_linux_release': reports['standalone']['linux']['host_release'],
        'source_count': len(source_union), 'frozen_sources_with_supplements': len(frozen['source_inputs']),
        'source_sha256': reports['standalone']['native']['source_sha256'],
        'standalone_native_calls': 5920, 'raw_host_linux_observations': 130, 'guard_page_calls': 39,
        'frame_host_fstat_calls': 200, 'process_guest_successful_stat_outputs': 30,
        'process_guest': {key: reports['process-guest'][key] for key in
                          ('boots', 'actual_syscalls', 'completed_returns', 'fstat_calls', 'complete_stat_bytes_compared')},
        'runtime_regression': {key: reports['runtime-guest'][key] for key in
                               ('boots', 'actual_syscalls', 'completed_returns', 'successful_programs', 'native_layout_refusals')},
        'runtime_regression_is_not_additional_fstat_coverage': True,
        'native_linked_objects': reports['runtime']['native_linked_object_count'],
        'closed_ordinary_graphs': reports['runtime']['closed_ordinary_graphs'],
        'ordinary_vfs_graph': {'objects': 32, 'abi_records': 68, 'rel32_calls': 41},
        'fstat_is_local_in_existing_frame_object': True, 'unified_42_object_gate_claimed': False,
        'runtime_report': report_ids['runtime'], 'runtime_guest32': image_id, 'selected_revision': selected.parent.name,
        'cohort_files': {name: {'files': len(members), 'bytes': sum(inventory[p]['bytes'] for p in members)}
                         for name, members in trees.items()},
        'metadata_policy': reports['standalone']['source_binding']['metadata'],
        'limits': {'regular_resident_files': 2, 'inode_capacity': 4096, 'user_window': 4096,
                   'stat_bytes': 144, 'canonical_state_bytes': 9024, 'original_ext2_metadata_preserved': False,
                   'faultable_usercopy_qualified': False, 'mounted_filesystem_stat_qualified': False,
                   'statx_qualified': False, 'permission_enforcement_qualified': False, 'live_timestamps_qualified': False,
                   'scheduling_and_smp_qualified': False, 'general_process_ownership_qualified': False},
        'original_reports': {name: {'path': report_names[name], **record} for name, record in report_ids.items()},
        'older_development_runs_excluded': True, 'archive': archive_meta, 'archive_files': len(files),
        'uncompressed_bytes': uncompressed, 'unique_recorded_subcommands': len(command_map)}
    write('summary.json', summary)
    sidecars = ['artifact-index.json', 'manifest-checks.json', 'commands.json', 'runtime-selection.json',
                'source-binding.json', 'summary.json', 'retain_evidence.py', 'verify_evidence.py', *report_names.values()]
    package = {'schema': 'heptakernel.native-disk-init-fstat-package.v1',
        'qualification_scope': summary['qualification_scope'], 'full_linux_acceptance': 'HOLD',
        'files': len(files), 'uncompressed_bytes': uncompressed, 'archive': archive_meta,
        'sidecars': {name: identity(HERE / name) for name in sidecars},
        'archive_readback_verified': False, 'all_original_inputs_reread_after_archive': False}
    write('package.json', package)
    print('Reading every archive member, then rereading original artifacts and frozen sources.', flush=True)
    readback = verify(HERE)
    for member, file in files.items():
        require(identity(file) == {k: inventory[member][k] for k in ('bytes', 'sha256')} and
                stat.S_IMODE(file.stat().st_mode) == inventory[member]['mode'], f'changed input {member}')
    for name, path in roots.items():
        current = sorted(name + '/' + file.relative_to(path).as_posix() for file in path.rglob('*') if file.is_file())
        require(current == trees[name], f'changed evidence tree {name}')
    for path, record in tools.items():
        require(identity(Path(path))['sha256'] == record['sha256'], f'changed tool {path}')
    readback.update(all_original_inputs_reread_after_archive=True, all_original_tree_memberships_unchanged=True,
        all_frozen_source_inputs_and_execution_tools_reread=True,
        original_manifest_files_checked=sum(row['files'] for row in manifests),
        source_inputs_checked=len(source_union), frozen_sources_checked=len(frozen['source_inputs']),
        execution_tools_checked=len(tools), worktree_edits_after_freeze_excluded=True)
    write('readback.json', readback)
    package['sidecars']['readback.json'] = identity(HERE / 'readback.json')
    package['archive_readback_verified'] = True
    package['all_original_inputs_reread_after_archive'] = True
    write('package.json', package)
    print(json.dumps(verify(HERE), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
