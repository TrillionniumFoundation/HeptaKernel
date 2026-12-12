#!/usr/bin/env python3
"""Retention procedure for the frozen final user-paging runs; implementation is read-only.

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
from independent_readback import check_host_trace, check_guest_roots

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
    global ROOT
    ROOT = Path(frozen['repository'])
    selected = Path(frozen['selected_runtime'])
    require(selected.is_relative_to(ROOT / 'build/paging-runtime/revisions'), 'revision path')
    roots = {'host': ROOT / 'build/paging-final-host', 'runtime': selected,
             'frame-host': ROOT / 'build/paging-final-frame-host',
             'process-guest': ROOT / 'build/paging-final-process-guest',
             'runtime-guest': ROOT / 'build/paging-final-runtime-guest',
             'cache': ROOT / 'build/paging-final-cache'}
    reports = {name: json.loads((path / 'report.json').read_text()) for name, path in roots.items()}
    report_ids = {name: identity(path / 'report.json') for name, path in roots.items()}
    original_report_keys = {name: str(path.relative_to(ROOT) / 'report.json') for name, path in roots.items()}
    original_report_keys['runtime'] = 'build/paging-runtime/report.json'
    for name, report in reports.items():
        require(report['status'] == ('BUILT' if name == 'runtime' else 'PASS'), f'incomplete {name}')
        require(report.get('full_linux_acceptance', 'HOLD') == 'HOLD', f'scope changed {name}')
        require(report_ids[name]['sha256'] == frozen['report_identities'][original_report_keys[name]],
                f'final report changed after source freeze: {name}')
    for name in ('host', 'frame-host', 'process-guest', 'runtime-guest'):
        ref = reports[name]['runtime_report']
        require(Path(ref['path']) == selected / 'report.json' and
                all(ref[k] == report_ids['runtime'][k] for k in ('bytes', 'sha256')), f'runtime binding {name}')
    image_id = identity(selected / 'guest32.elf')
    for name in ('process-guest', 'runtime-guest'):
        ref = reports[name]['runtime_image']
        require(Path(ref['path']) == selected / 'guest32.elf' and
                all(ref[k] == image_id[k] for k in ('bytes', 'sha256')), f'image binding {name}')
    require(reports['host']['native_graph'] == reports['runtime']['native']['boot_graph'], 'host boot graph')
    require((reports['host']['native_calls'], reports['host']['accepted_calls'], reports['host']['refusal_calls'],
             reports['host']['complete_root_bytes_compared']) == (3422, 96, 3326, 84427584), 'host counts')
    require((reports['host']['observer_controls']['accepted_calls'],
             reports['host']['observer_controls']['refusal_calls']) == (2, 113), 'observer counts')
    require(reports['frame-host']['fstat_calls'] == 200, 'frame count')
    require((reports['process-guest']['boots'], reports['process-guest']['actual_syscalls'],
             reports['process-guest']['completed_returns']) == (6, 150, 144), 'process counts')
    require((reports['runtime-guest']['boots'], reports['runtime-guest']['actual_syscalls']) == (12, 308),
            'runtime counts')
    require(Path(reports['cache']['selected_build_report']) == selected / 'report.json', 'cache report')
    require(reports['cache']['identities']['report.json'] == report_ids['runtime'] and
            reports['cache']['identities']['kernel-multiboot.elf'] == image_id, 'cache identities')
    require(all(reports['cache'][key] for key in ('complete_reports_and_images_unchanged',
            'no_new_build_revision', 'selected_revision_unchanged')), 'cache reuse')
    independent = {'schema': 'heptakernel.user-paging-archival-replay.v1',
                   'host_trace': check_host_trace(roots['host'], reports['host']),
                   'guest_roots': check_guest_roots(reports, reports['runtime'])}
    write('independent-readback.json', independent)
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
        require(identity(ROOT / relative)['sha256'] == sha, f'original source changed {relative}')
        add('source-at-freeze/' + relative, file)
    add('source-at-freeze/frozen-inputs.json', STAGE / 'frozen-inputs.json')
    for name in ('paging-runtime-build.log', 'paging-final-host.log', 'paging-final-frame-host.log',
                 'paging-final-process-guest.log', 'paging-final-runtime-guest.log', 'paging-final-cache.log'):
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
    write('artifact-index.json', {'schema': 'heptakernel.user-paging-artifact-index.v1', 'files': inventory})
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
    write('manifest-checks.json', {'schema': 'heptakernel.user-paging-original-manifests.v1', 'manifests': manifests,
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
    write('commands.json', {'schema': 'heptakernel.user-paging-evidence-commands.v1',
          'unique_recorded_subcommands': len(command_map), 'subcommands': list(command_map.values()),
          'top_level_build_command_source': 'logs/paging-runtime-build.log',
          'other_top_level_shell_invocations_not_recorded': True,
          'complete_inherited_environment_not_recorded': True,
          'development_filtered': reports['runtime-guest']['development_filtered'],
          'readonly_media': reports['runtime-guest']['readonly_media']})
    write('runtime-selection.json', {'schema': 'heptakernel.user-paging-runtime-selection.v1',
          'selected_revision': selected.parent.name, 'selected_build_relative_to_repository': str(selected.relative_to(ROOT)),
          'selected_report': report_ids['runtime'], 'selected_guest32_image': image_id,
          'cache_current_at_freeze': 'revisions/' + selected.parent.name + '/build',
          'reports_preserved_with_original_absolute_paths': True,
          'archive_prefix_mapping': {name: str(path.relative_to(ROOT)) for name, path in roots.items()},
          'older_development_runs_excluded': True, 'older_runs_contribute_zero_formal_results': True,
          'excluded_classes': ['other runtime revisions', 'paging-host-development-v1',
                               'paging-boot-graph-development-v1', 'earlier guest/host runs']})
    write('source-binding.json', {'schema': 'heptakernel.user-paging-source-readback.v1',
          'all_reported_sources_matched_worktree_at_freeze': True, 'all_retained_snapshots_match_reports': True,
          'source_count': len(source_union), 'frozen_source_count_with_supplements': len(frozen['source_inputs']),
          'sources': source_union, 'per_report_snapshots': source_checks, 'execution_tools_reread': tools,
          'compiler_executables_and_qualification_reports_archived': True,
          'complete_host_environment_archived': False, 'emulator_binary_and_host_tool_binaries_archived': False, 'original_checkout_read_only': True})
    report_names = {'host': 'host-report.json', 'cache': 'cache-report.json', 'runtime': 'runtime-build-report.json',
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
    archive_meta = {**archive_id, 'format': 'tar.xz', 'part_limit_bytes': PART_BYTES, 'ordered_parts': parts}
    uncompressed = sum(row['bytes'] for row in inventory.values())
    graph = reports['runtime']['native']['boot_graph']['prelink']
    summary = {'schema': 'heptakernel.native-disk-init-user-paging-summary.v1', 'status': 'PASS',
        'qualification_scope': 'bounded exclusive-boot native publication of the fixed init address space',
        'full_linux_acceptance': 'HOLD', 'general_vm_qualified': False,
        'source_count': len(source_union), 'frozen_sources_with_supplements': len(frozen['source_inputs']),
        'source_sha256': source_union['src/disk_init_user_paging.hepta'],
        'host': {key: reports['host'][key] for key in
                 ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')},
        'observer_controls': {'accepted_calls': 2, 'refusal_calls': 113},
        'process_guest': {key: reports['process-guest'][key] for key in
                         ('boots', 'actual_syscalls', 'completed_returns', 'fstat_calls', 'complete_stat_bytes_compared')},
        'runtime_guest': {key: reports['runtime-guest'][key] for key in
                         ('boots', 'actual_syscalls', 'completed_returns', 'successful_programs', 'native_layout_refusals')},
        'guest_paging': {key: independent['guest_roots'][key] for key in
                         ('boots', 'publications', 'memory_refusals', 'table_entries_recompared')},
        'frame_host_calls': sum(reports['frame-host'][key] for key in
                         ('ordinary_calls', 'identity_calls', 'fstat_calls', 'exit_calls', 'cleanup_refusals',
                          'stopped_refusals', 'shape_refusals', 'frame_refusals')),
        'cache_reuse_qualified': True, 'cache_qemu_boots': 0,
        'native_linked_objects': reports['runtime']['native_linked_object_count'],
        'closed_ordinary_graphs': reports['runtime']['closed_ordinary_graphs'],
        'boot_graph': {key: graph[key] for key in ('objects', 'records', 'relocations', 'object_capacity')},
        'external_assembly_call_sites': len(reports['runtime']['native_call_binding']),
        'unified_43_object_gate_claimed': False, 'runtime_report': report_ids['runtime'],
        'runtime_guest32': image_id, 'selected_revision': selected.parent.name,
        'cohort_files': {name: {'files': len(members), 'bytes': sum(inventory[p]['bytes'] for p in members)}
                         for name, members in trees.items()},
        'limits': {'one_bsp': True, 'fixed_process_layout': True, 'root_bytes': [64, 24576, 32],
                   'published_entries': 12, 'bytewise_stores': True, 'caller_cr3_reload_required': True,
                   'all_alias_actors_excluded_through_publication_and_cr3_reload': True,
                   'atomic_live_pte_replacement_qualified': False, 'smp_tlb_shootdown_qualified': False,
                   'general_allocation_reclaim_and_fault_recovery_qualified': False,
                   'host_physical_provenance_qualified': False},
        'original_reports': {name: {'path': report_names[name], **record} for name, record in report_ids.items()},
        'older_development_runs_excluded': True, 'archive': archive_meta, 'archive_files': len(files),
        'uncompressed_bytes': uncompressed, 'unique_recorded_subcommands': len(command_map),
        'archival_replay_contributes_zero_new_native_calls_or_guest_boots': True}
    write('summary.json', summary)
    sidecars = ['artifact-index.json', 'manifest-checks.json', 'commands.json', 'runtime-selection.json',
                'source-binding.json', 'summary.json', 'independent-readback.json', 'independent_readback.py',
                'retain_evidence.py', 'verify_evidence.py', *report_names.values()]
    package = {'schema': 'heptakernel.native-disk-init-user-paging-package.v1',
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
        execution_tools_checked=len(tools), worktree_edits_after_freeze_excluded=True, original_checkout_read_only=True)
    write('readback.json', readback)
    package['sidecars']['readback.json'] = identity(HERE / 'readback.json')
    package['archive_readback_verified'] = True
    package['all_original_inputs_reread_after_archive'] = True
    write('package.json', package)
    print(json.dumps(verify(HERE), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
