#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package the frozen descriptor/ELF boot-owner campaign without modifying it.

Only this capsule directory is written. Source identity comes from the captured
freeze and each original test snapshot, never a subsequently edited worktree.
Raw original reports stay inside the archive; sidecars provide concise links.
"""
from __future__ import annotations
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import stat
import tarfile
from verify_evidence import digest, relative_name, require, verify
from independent_readback import descriptor_host, guest_roots

HERE = Path(__file__).resolve().parent
STAGE = HERE / '.retention-inputs'
PART_BYTES = 2 * 1024 * 1024


def identity(path):
    size, sha = digest(Path(path))
    return {'bytes': size, 'sha256': sha}


def write(name, value):
    (HERE / name).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def selected(source, keys):
    return {key: source[key] for key in keys}


def retained_elf_roots(root, report):
    content = {}
    for path in sorted((root / 'roots').glob('*.bin.gz')):
        raw = gzip.decompress(path.read_bytes())
        sha = hashlib.sha256(raw).hexdigest()
        require(path.name == sha + '.bin.gz', f'ELF root name {path.name}')
        require(sha not in content, f'duplicate ELF root {sha}')
        content[sha] = raw
    require(len(content) == report['retained_root_files'] == 1395, 'ELF unique root count')
    require(sum(map(len, content.values())) == report['retained_unique_root_bytes'] == 9554255,
            'ELF retained root bytes')
    count = referenced = 0
    with gzip.open(root / 'calls.jsonl.gz', 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            require(count < len(report['cases']), 'unexpected ELF call')
            for key in ('label', 'lengths', 'status', 'provider_control', 'input_sha256', 'output_sha256'):
                if key in report['cases'][count]:
                    require(row[key] == report['cases'][count][key], f'ELF call/report {count}/{key}')
            states = []
            for field, hashes in (('before', 'input_sha256'), ('after', 'output_sha256')):
                values = []
                declared_hashes = row.get(hashes, [item['sha256'] for item in row[field]])
                for item, sha in zip(row[field], declared_hashes, strict=True):
                    require(item['sha256'] == sha and item['path'] == 'roots/' + sha + '.bin.gz',
                            f'ELF root reference {count}')
                    require(len(content[sha]) == item['bytes'], f'ELF root length {count}')
                    values.append(content[sha]); referenced += 1
                require(len(values) == 3, f'ELF root count {count}')
                states.append(values)
            before, after = states
            require(before[0][40:] == after[0][40:], f'ELF payload changed {count}')
            if row['status'] in (64, 65):
                require(before == after, f'ELF prepublication refusal changed roots {count}')
            if 1 <= row['status'] <= 7:
                require(before[:2] == after[:2], f'ELF plan refusal changed envelope/pages {count}')
            count += 1
    require(count == report['native_calls'] == 831, 'ELF trace count')
    return {'status': 'PASS', 'records': count, 'root_references_checked': referenced,
            'unique_roots_decompressed': len(content), 'unique_root_bytes': sum(map(len, content.values())),
            'all_original_trace_hashes_and_labels_match_reports': True,
            'all_elf_payloads_unchanged': True, 'shape_busy_and_plan_refusal_boundaries_rechecked': True,
            'native_calls_added_by_archival_readback': 0}


def main():
    frozen = json.loads((STAGE / 'frozen-inputs.json').read_text())
    root = Path(frozen['repository'])
    roots = {name: Path(row['path']).parent for name, row in frozen['report_identities'].items()}
    reports = {name: json.loads((path / 'report.json').read_text()) for name, path in roots.items()}
    report_ids = {name: identity(path / 'report.json') for name, path in roots.items()}
    runtime = reports['runtime']; runtime_root = roots['runtime']
    require(str(runtime_root) == frozen['selected_runtime'], 'selected revision')
    for name, report in reports.items():
        require(report['status'] == ('BUILT' if name == 'runtime' else 'PASS'), f'incomplete report {name}')
        require(report.get('full_linux_acceptance', 'HOLD') == 'HOLD', f'scope {name}')
        require(report_ids[name]['sha256'] == frozen['report_identities'][name]['sha256'], f'changed report {name}')
        if name not in ('runtime', 'cache'):
            ref = report['runtime_report']
            require(Path(ref['path']) == runtime_root / 'report.json' and
                    selected(ref, ('bytes', 'sha256')) == report_ids['runtime'], f'runtime binding {name}')
    image = identity(runtime_root / 'guest32.elf')
    require(image['sha256'] == '7a2275a81d89aa3634ec1eb3384f4a87f86067b84242f9243fcc4625fb166ecd', 'runtime image')
    for name in ('runtime-guest', 'readonly-guest', 'process-guest', 'elf-pages-host'):
        require(selected(reports[name]['runtime_image'], ('bytes', 'sha256')) == image, f'image binding {name}')
    for name, graph in (('descriptors-host', 'boot_graph'), ('paging-host', 'boot_graph'), ('elf-pages-host', 'ordinary_graph')):
        require(reports[name]['native_graph'] == runtime['native'][graph], f'actual graph binding {name}')
    require(runtime['native_linked_object_count'] == 44 and runtime['closed_ordinary_graphs'] == [32, 7], 'object counts')
    ordinary = runtime['native']['ordinary_graph']['prelink']; boot = runtime['native']['boot_graph']['prelink']
    require([ordinary[k] for k in ('objects', 'records', 'relocations')] == [32, 70, 46], 'ordinary graph')
    require([boot[k] for k in ('objects', 'records', 'relocations')] == [7, 10, 3], 'boot graph')
    desc = reports['descriptors-host']; pages = reports['elf-pages-host']; paging = reports['paging-host']
    require([desc[k] for k in ('native_calls', 'accepted_calls', 'refusal_calls')] == [5409, 65, 5344], 'descriptor counts')
    require(desc['guards']['status'] == 'PASS' and desc['guards']['native_calls'] == 9 and
            len(desc['compiled_controls']) == 3 and all(x['detected'] for x in desc['compiled_controls']), 'descriptor controls')
    require([pages[k] for k in ('native_calls', 'accepted_calls', 'refusal_calls')] == [831, 199, 632], 'ELF counts')
    require(pages['protected_native_calls'] == 4 and pages['retained_provider_public_calls'] == 18 and
            {x['provider_control'] for x in pages['cases'] if x.get('provider_control') is not None} == set(range(5)), 'ELF controls')
    require([paging[k] for k in ('native_calls', 'accepted_calls', 'refusal_calls')] == [3422, 96, 3326], 'paging counts')
    for name, readonly in (('runtime-guest', False), ('readonly-guest', True)):
        r = reports[name]
        require([r[k] for k in ('boots', 'actual_syscalls', 'completed_returns', 'successful_programs')] == [12, 308, 308, 4], f'guest counts {name}')
        require(r['readonly_media'] is readonly and not r['development_filtered'], f'guest filter/media {name}')
    require([reports['process-guest'][k] for k in ('boots', 'actual_syscalls', 'completed_returns', 'fstat_calls')] == [6, 150, 144, 54], 'process counts')
    cache = reports['cache']
    require(Path(cache['selected_build_report']) == runtime_root / 'report.json' and
            cache['identities']['report.json'] == report_ids['runtime'] and cache['identities']['kernel-multiboot.elf'] == image, 'cache binding')
    require(all(cache[k] for k in ('complete_reports_and_images_unchanged', 'no_new_build_revision', 'selected_revision_unchanged')) and cache['qemu_boots'] == 0, 'cache result')
    independent = {'schema': 'heptakernel.boot-owners-archival-replay.v1',
                   'descriptors_host': descriptor_host(roots['descriptors-host'], desc),
                   'elf_host_root_readback': retained_elf_roots(roots['elf-pages-host'], pages),
                   'guest_roots': guest_roots(reports, runtime)}
    write('independent-readback.json', independent)
    files = {}; trees = {}
    def add(member, file):
        relative_name(member)
        require(member not in files and file.is_file() and not file.is_symlink(), f'invalid input {member}')
        files[member] = file
    for name, path in roots.items():
        members = []
        for file in sorted(path.rglob('*')):
            require(not file.is_symlink(), f'symlink in original evidence {file}')
            if file.is_dir():
                continue
            member = name + '/' + file.relative_to(path).as_posix()
            add(member, file); members.append(member)
        trees[name] = members
    for relative, sha in frozen['source_inputs'].items():
        relative_name(relative); file = STAGE / 'sources' / relative
        require(identity(file)['sha256'] == sha, f'frozen source changed {relative}')
        add('source-at-freeze/' + relative, file)
    add('source-at-freeze/frozen-inputs.json', STAGE / 'frozen-inputs.json')
    sources = {}; source_checks = {}
    for name, report in reports.items():
        source_checks[name] = {}
        for relative, row in report['source_inputs'].items():
            sha = row if isinstance(row, str) else row['sha256']
            require(frozen['source_inputs'][relative] == sha and
                    identity(roots[name] / 'inputs' / relative)['sha256'] == sha, f'original source snapshot {name}/{relative}')
            require(sources.get(relative, sha) == sha, f'conflicting source {relative}')
            sources[relative] = sha; source_checks[name][relative] = sha
    require(len(sources) == frozen['reported_source_count'] == 208, 'source count')
    log_names = ('boot-owners-build.log', 'owners-descriptors-host.log', 'owners-elf-pages-host.log',
                 'owners-paging-host.log', 'owners-runtime-guest.log', 'owners-runtime-readonly-guest.log',
                 'owners-process-guest.log', 'owners-cache.log')
    for name in log_names:
        add('logs/' + name, root.parent / name)
    tools = {}
    for report in reports.values():
        for group in ('tools', 'execution_tools'):
            for row in report.get(group, {}).values():
                if isinstance(row, dict) and 'path' in row and 'sha256' in row:
                    tools[row['path']] = row
    for profile, row in runtime['native']['compiler_identities'].items():
        path = Path(row['path']); tools[row['path']] = row
        add('toolchain/' + profile + '/' + path.name, path)
        for receipt in sorted(path.parent.glob('*report.json')):
            add('toolchain/' + profile + '/' + receipt.name, receipt)
    for name in ('qemu', 'debugfs', 'mke2fs', 'e2fsck'):
        path = Path(reports['process-guest']['tools'][name]['path'])
        add('toolchain/launchers/' + path.name, path)
    for path, row in tools.items():
        require(identity(path) == selected(row, ('bytes', 'sha256')), f'tool changed {path}')
    inventory = {member: {**identity(file), 'mode': stat.S_IMODE(file.stat().st_mode),
                         'original_path': str(file)} for member, file in sorted(files.items())}
    write('artifact-index.json', {'schema': 'heptakernel.boot-owners-artifact-index.v1', 'files': inventory})
    print(f'Inventoried {len(files)} files; checking original manifests.', flush=True)
    manifests = []; known = set(files.values())
    for member, file in files.items():
        if file.name != 'artifact-manifest.json':
            continue
        entries = json.loads(file.read_text())
        for relative, row in entries.items():
            relative_name(relative); target = file.parent / relative
            require(target in known and identity(target) == row, f'manifest mismatch {member}/{relative}')
        manifests.append({'artifact': member, 'entries': len(entries), 'all_reread': True})
    write('manifest-checks.json', {'schema': 'heptakernel.boot-owners-original-manifests.v1', 'manifests': manifests,
                                  'all_original_tree_files_retained': True})
    write('reports.json', {'schema': 'heptakernel.boot-owners-original-reports.v1', 'reports': {
        name: {'artifact': name + '/report.json', **report_ids[name], 'status': reports[name]['status']}
        for name in reports}, 'original_absolute_paths_preserved': True, 'reports_copied_as_duplicate_sidecars': False})
    write('commands.json', {'schema': 'heptakernel.boot-owners-command-provenance.v1',
        'top_level_build_recipe': 'logs/boot-owners-build.log', 'logs': ['logs/' + name for name in log_names],
        'command_artifact_paths': sorted(name for name in files if name.endswith('.command.json')),
        'complete_native_and_guest_command_records_preserved_in_original_reports': True,
        'unrecorded_top_level_shell_invocations_not_invented': True,
        'complete_inherited_shell_environment_not_recorded': True})
    write('source-binding.json', {'schema': 'heptakernel.boot-owners-source-binding.v1',
        'reported_source_count': len(sources), 'source_inputs': sources, 'per_report_snapshots': source_checks,
        'all_original_snapshots_matched_freeze': True, 'all_current_sources_matched_at_freeze': True,
        'later_worktree_changes_excluded': True, 'execution_tools': tools,
        'compiler_executables_and_qualification_reports_archived': True,
        'full_host_environment_and_emulator_binary_archived': False})
    write('runtime-selection.json', {'schema': 'heptakernel.boot-owners-runtime-selection.v1',
        'selected_revision': runtime_root.parent.name, 'selected_report': report_ids['runtime'],
        'selected_image': image, 'archive_prefix_mapping': {n: str(p) for n, p in roots.items()},
        'development_runs_excluded': True, 'excluded_runs_add_zero_formal_results': True})
    archive_temp = HERE / '.evidence.tar.xz.pending'
    print('Compressing complete native/host/30-boot evidence.', flush=True)
    with lzma.open(archive_temp, 'wb', preset=6) as compressed:
        with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as archive:
            for member, file in sorted(files.items()):
                entry = inventory[member]; info = tarfile.TarInfo(member)
                info.size = entry['bytes']; info.mode = entry['mode']; info.mtime = 0
                info.uid = info.gid = 0; info.uname = info.gname = ''
                with file.open('rb') as stream:
                    archive.addfile(info, stream)
    archive_id = identity(archive_temp); parts = []; offset = 0
    with archive_temp.open('rb') as stream:
        while data := stream.read(PART_BYTES):
            path = HERE / f'evidence.tar.xz.part-{len(parts):03d}'; path.write_bytes(data)
            parts.append({'path': path.name, 'archive_offset': offset, **identity(path),
                          'git_blob_sha1': hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()})
            offset += len(data)
    archive_temp.unlink()
    archive_meta = {**archive_id, 'format': 'tar.xz', 'part_limit_bytes': PART_BYTES, 'ordered_parts': parts}
    total = sum(row['bytes'] for row in inventory.values())
    summary = {'schema': 'heptakernel.native-disk-init-boot-owners-summary.v1', 'status': 'PASS',
        'qualification_scope': 'native fixed descriptor publication and five-page ELF coordination in default disk-init',
        'full_linux_acceptance': 'HOLD', 'source_count': len(sources),
        'sources': {name: sources[name] for name in ('src/disk_init_descriptor_tables.hepta', 'src/disk_init_elf_pages.hepta')},
        'descriptors_host': {**selected(desc, ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')),
                             'guard_calls': 9, 'compiled_controls_detected': 3},
        'elf_pages_host': {**selected(pages, ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared',
                            'protected_native_calls', 'retained_provider_public_calls', 'retained_root_files', 'retained_unique_root_bytes')),
                          'fill_controls_in_main_cases': 5},
        'paging_host': selected(paging, ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')),
        'guest_cohorts': {name: selected(reports[name], ('boots', 'actual_syscalls', 'completed_returns'))
                         for name in ('runtime-guest', 'readonly-guest', 'process-guest')},
        'total_guest_boots': 30, 'total_actual_syscalls': 766, 'total_completed_returns': 760,
        'process_fstat_calls': 54, 'cache_unchanged_revision': True,
        'native_linked_objects': 44, 'ordinary_graph': selected(ordinary, ('objects', 'records', 'relocations', 'object_capacity')),
        'boot_graph': selected(boot, ('objects', 'records', 'relocations', 'object_capacity')),
        'external_assembly_call_sites': len(runtime['native_call_binding']),
        'assembly_plan_fill_call_sites': 0, 'assembly_descriptor_construction': False,
        'descriptor_activation_in_assembly': True, 'unified_44_object_gate_claimed': False,
        'runtime_image': image, 'runtime_report': report_ids['runtime'], 'selected_revision': runtime_root.parent.name,
        'independent_archival_replay': {name: {k:v for k,v in row.items() if k != 'results'} for name,row in independent.items() if isinstance(row, dict)},
        'archival_replay_adds_zero_calls_or_boots': True,
        'limits': {'fixed_single_process_and_single_bsp': True, 'bytewise_exclusive_boot_publication': True,
                   'caller_alias_observer_exclusion_required': True, 'descriptor_live_atomic_replacement_qualified': False,
                   'elf_loader_transaction_atomic': False, 'provider_refusals_retain_partial_publication': True,
                   'general_interrupt_vm_scheduling_execve_smp_qualified': False},
        'cohort_files': {name: {'files': len(members), 'bytes': sum(inventory[p]['bytes'] for p in members)} for name,members in trees.items()},
        'archive_files': len(files), 'uncompressed_bytes': total, 'archive': archive_meta}
    write('summary.json', summary)
    sidecars = ('artifact-index.json', 'manifest-checks.json', 'reports.json', 'commands.json', 'source-binding.json',
                'runtime-selection.json', 'summary.json', 'independent-readback.json',
                'independent_readback.py', 'retain_evidence.py', 'verify_evidence.py')
    package = {'schema': 'heptakernel.native-disk-init-boot-owners-package.v1',
        'qualification_scope': summary['qualification_scope'], 'full_linux_acceptance': 'HOLD',
        'files': len(files), 'uncompressed_bytes': total, 'archive': archive_meta,
        'sidecars': {name: identity(HERE / name) for name in sidecars},
        'archive_readback_verified': False, 'all_original_inputs_reread_after_archive': False}
    write('package.json', package)
    print('Reading every archive member, then rereading all original artifacts and frozen sources.', flush=True)
    readback = verify(HERE)
    for member,file in files.items():
        require(identity(file) == selected(inventory[member], ('bytes', 'sha256')) and
                stat.S_IMODE(file.stat().st_mode) == inventory[member]['mode'], f'input changed during retention {member}')
    for name,path in roots.items():
        require(sorted(name+'/'+f.relative_to(path).as_posix() for f in path.rglob('*') if f.is_file()) == trees[name], f'original tree changed {name}')
    for path,row in tools.items():
        require(identity(path) == selected(row, ('bytes', 'sha256')), f'changed tool after archive {path}')
    readback.update(all_original_inputs_reread_after_archive=True, all_original_tree_memberships_unchanged=True,
                    source_inputs_checked=len(sources), execution_tools_checked=len(tools),
                    original_manifest_files_checked=sum(row['entries'] for row in manifests),
                    frozen_sources_only_later_worktree_edits_excluded=True)
    write('readback.json', readback)
    package['sidecars']['readback.json'] = identity(HERE / 'readback.json')
    package['archive_readback_verified'] = package['all_original_inputs_reread_after_archive'] = True
    write('package.json', package)
    print(json.dumps(verify(HERE), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
