#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the frozen activation/context campaign and distinct failure history.

Only this capsule directory is written. Reported source identities were captured
from the third-batch Git index; later worktree changes are never read as sources.
Original reports and large raw observations remain inside the archive.
"""
from __future__ import annotations
import hashlib
import json
import lzma
from pathlib import Path
import stat
import tarfile
from verify_evidence import digest, relative_name, require, verify
from native_binding_readback import replay_native

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
STAGE = HERE / '.retention-inputs'
PART_BYTES = 2 * 1024 * 1024


def identity(path):
    size, sha = digest(Path(path))
    return {'bytes': size, 'sha256': sha}


def write(name, value):
    (HERE / name).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def selected(source, keys):
    return {key: source[key] for key in keys}


def normalize_source(name):
    path = Path(name)
    return path.relative_to(ROOT).as_posix() if path.is_absolute() else relative_name(name)


def main():
    frozen = json.loads((STAGE / 'frozen-inputs.json').read_bytes())
    report_paths = {name: row['path'] for name, row in frozen['reports'].items()}
    reports = {name: json.loads((STAGE / 'reports' / (name + '.json')).read_bytes()) for name in report_paths}
    roots = {name: Path(path).parent for name, path in report_paths.items()}
    report_ids = {name: identity(path) for name, path in report_paths.items()}
    runtime = reports['runtime']; runtime_root = roots['runtime']
    require(runtime_root.parent.name == '20261212T040556Z-223466fd5c63', 'selected final revision')
    for name, report in reports.items():
        require(report['status'] == ('BUILT' if name == 'runtime' else 'PASS'), 'final report status ' + name)
        require(report.get('full_linux_acceptance', 'HOLD') == 'HOLD', 'qualification scope ' + name)
        require(report_ids[name] == selected(frozen['reports'][name], ('bytes', 'sha256')), 'original report changed ' + name)
        require((STAGE / 'reports' / (name + '.json')).read_bytes() == Path(report_paths[name]).read_bytes(), 'frozen report binding ' + name)
    image = identity(runtime_root / 'guest32.elf')
    require(image['sha256'] == '4ea3eac6e2ee920a8a78c08978fb5be941c6ca993d1659fbdd619fdc52da8101', 'selected runtime image')
    for name in ('context-host', 'runtime-guest', 'readonly-guest', 'process-guest'):
        require(reports[name]['runtime_report']['path'] == report_paths['runtime'] and
                selected(reports[name]['runtime_report'], ('bytes', 'sha256')) == report_ids['runtime'], 'exact final runtime report binding ' + name)
        require(selected(reports[name]['runtime_image'], ('bytes', 'sha256')) == image, 'final image binding ' + name)
    require(reports['context-host']['native_graph'] == runtime['native']['boot_graph'], 'actual context host graph')
    require(runtime['native_linked_object_count'] == 47 and runtime['closed_ordinary_graphs'] == [32, 8] and
            runtime['native']['standalone_object_count'] == 7 and len(runtime['native_call_binding']) == 17, 'native topology')
    ordinary = runtime['native']['ordinary_graph']['prelink']; boot = runtime['native']['boot_graph']['prelink']
    require([ordinary[k] for k in ('objects', 'records', 'relocations', 'object_capacity')] == [32, 70, 46, 32], 'ordinary gate')
    require([boot[k] for k in ('objects', 'records', 'relocations', 'object_capacity')] == [8, 11, 3, 24], 'boot gate')
    require(not runtime['unified_47_object_gate_claimed'] and not runtime['native']['mixed_profile_prelink_claimed'], 'gate scope')
    require(runtime['descriptor_activation_owned_by_hia'] and runtime['user_context_owned_by_hia'] and
            not runtime['descriptor_activation_in_assembly'] and not runtime['initial_gs_and_frame_publication_in_assembly'], 'new native ownership')
    host = reports['context-host']
    require([host[k] for k in ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')] == [1031, 259, 772, 337843], 'context host counts')
    require(host['protected_native_calls'] == 5 and host['compiled_control_calls'] == 2 and
            len(host['protected_cases']) == 5 and len(host['compiled_controls']) == 2 and
            all(row['status'] == 'REJECTED' for row in host['compiled_controls']), 'context guard/control counts')
    for name, readonly in (('runtime-guest', False), ('readonly-guest', True)):
        r = reports[name]
        require([r[k] for k in ('boots', 'actual_syscalls', 'completed_returns', 'successful_programs')] == [12, 308, 308, 4], 'final guest counts ' + name)
        require(r['readonly_media'] is readonly and not r['development_filtered'], 'guest selection/media ' + name)
    require([reports['process-guest'][k] for k in ('boots', 'actual_syscalls', 'completed_returns', 'fstat_calls')] == [6, 150, 144, 54], 'final process counts')
    cache = reports['cache']
    require(cache['selected_build_report'] == report_paths['runtime'] and cache['identities']['report.json'] == report_ids['runtime'] and
            cache['identities']['kernel-multiboot.elf'] == image, 'cache final revision binding')
    require(all(cache[k] for k in ('complete_reports_and_images_unchanged', 'no_new_build_revision', 'selected_revision_unchanged')) and
            cache['qemu_boots'] == 0, 'cache reuse result')
    require(reports['observer-regression']['exit_code'] == 0 and reports['observer-regression']['new_qemu_boots'] == 0 and
            reports['observer-regression']['new_native_calls'] == 0, 'observer regression result')
    parser = reports['parser-controls']
    require([parser[k] for k in ('raw_snapshots_checked', 'accepted_control_count', 'rejected_control_count', 'hardware_control_count', 'new_guest_executions')] ==
            [3, 15, 90, 24, 0], 'raw parser control counts')
    require(parser['parser_failure_retention_control']['status'] == 'PASS' and
            parser['parser_failure_retention_control']['QEMU_launch_mocked'] and
            not parser['parser_failure_retention_control']['actual_guest_execution'], 'parser failure retention scope')

    history_roots = {
        'history-runtime': ROOT / 'build/activation-context-runtime/revisions/20261212T040223Z-fe123cbfd43a/build',
        'history-context-host': ROOT / 'build/activation-context-host',
        'history-runtime-guest': ROOT / 'build/activation-context-guest',
        'history-readonly-guest': ROOT / 'build/activation-context-readonly-guest',
        'history-process-guest': ROOT / 'build/activation-context-process-guest'}
    history_reports = {name: json.loads((path / 'report.json').read_bytes()) for name, path in history_roots.items()}
    history_ids = {name: identity(path / 'report.json') for name, path in history_roots.items()}
    require(history_reports['history-runtime']['status'] == 'BUILT' and
            identity(history_roots['history-runtime'] / 'guest32.elf') == image, 'historical image unchanged')
    require(history_reports['history-context-host']['status'] == 'PASS' and
            history_reports['history-context-host']['native_calls'] == 1031, 'initial historical host result')
    for name in ('history-runtime-guest', 'history-readonly-guest', 'history-process-guest'):
        r = history_reports[name]
        require(r['status'] == 'FAIL' and r['results'] == [] and
                r['error'] == "AssertionError('missing or ambiguous CPU task register')", 'preserved original failure ' + name)
        require(selected(r['runtime_report'], ('bytes', 'sha256')) == history_ids['history-runtime'], 'failed cohort original runtime binding')

    files = {}; trees = {}
    def add(member, file):
        relative_name(member); file = Path(file)
        require(member not in files and file.is_file() and not file.is_symlink(), 'invalid retention input ' + member)
        files[member] = file
    all_roots = {**roots, **history_roots,
                 'cache-verification': ROOT / 'build/activation-context-runtime/verification'}
    for name, path in all_roots.items():
        members = []
        for file in sorted(path.rglob('*')):
            require(not file.is_symlink(), 'symlink in original evidence ' + str(file))
            if file.is_dir():
                continue
            member = name + '/' + file.relative_to(path).as_posix()
            add(member, file); members.append(member)
        trees[name] = members
    for name in ('runtime', 'history-runtime'):
        for file in sorted(all_roots[name].parent.iterdir()):
            if file.is_file():
                add(name + '-revision/' + file.name, file)
    add('runtime-cache/cache-format.json', ROOT / 'build/activation-context-runtime/cache-format.json')

    sources = frozen['source_inputs']; source_checks = {}; original_snapshot_counts = {}
    for relative, sha in sources.items():
        file = STAGE / 'sources' / relative
        require(identity(file)['sha256'] == sha, 'frozen source changed ' + relative)
        add('source-at-freeze/' + relative, file)
    add('source-at-freeze/frozen-inputs.json', STAGE / 'frozen-inputs.json')
    for name, report in reports.items():
        source_checks[name] = {}; original_snapshot_counts[name] = 0
        for label, row in report.get('source_inputs', {}).items():
            relative = normalize_source(label); sha = row if isinstance(row, str) else row['sha256']
            require(sources[relative] == sha and frozen['per_report_sources'][name][relative] == sha, 'final source agreement ' + name + '/' + relative)
            copy = roots[name] / 'inputs' / relative
            if copy.is_file():
                require(identity(copy)['sha256'] == sha, 'original final source snapshot ' + name + '/' + relative)
                original_snapshot_counts[name] += 1
            else:
                require(name == 'parser-controls', 'missing original input snapshot ' + name + '/' + relative)
            source_checks[name][relative] = sha
    require(len(sources) == frozen['reported_source_count'] == 212 and len(frozen['index_blob_shas']) == 211 and
            set(frozen['generated_sources']) == {'build/activation-parser-controls-v2/check.py'}, 'source freeze scope')
    historical_sources = {}; differences = {}
    for name, report in history_reports.items():
        historical_sources[name] = {}; differences[name] = {}
        for label, row in report.get('source_inputs', {}).items():
            relative = normalize_source(label); sha = row if isinstance(row, str) else row['sha256']
            copy = history_roots[name] / 'inputs' / relative
            require(copy.is_file() and identity(copy)['sha256'] == sha, 'historical source snapshot ' + name + '/' + relative)
            historical_sources[name][relative] = sha
            if relative in sources and sources[relative] != sha:
                differences[name][relative] = {'historical_sha256': sha, 'final_sha256': sources[relative]}

    log_names = ('activation-context-build.log', 'activation-context-build-v2.log',
                 'activation-context-host.log', 'activation-context-host-v2.log',
                 'activation-context-guest.log', 'activation-context-guest-v2.log',
                 'activation-context-readonly-guest.log', 'activation-context-readonly-guest-v2.log',
                 'activation-context-process-guest.log', 'activation-context-process-guest-v2.log',
                 'activation-context-cache.log')
    for name in log_names:
        add('logs/' + name, ROOT.parent / name)
    tools = {}
    for report in (*reports.values(), *history_reports.values()):
        for group in ('tools', 'execution_tools'):
            for row in report.get(group, {}).values():
                if isinstance(row, dict) and all(key in row for key in ('path', 'bytes', 'sha256')):
                    require(row['path'] not in tools or tools[row['path']] == row, 'tool identity conflict')
                    tools[row['path']] = row
    for profile, row in runtime['native']['compiler_identities'].items():
        path = Path(row['path']); tools[row['path']] = row
        add('toolchain/' + profile + '/' + path.name, path)
        for receipt in sorted(path.parent.glob('*report.json')):
            add('toolchain/' + profile + '/' + receipt.name, receipt)
    require(history_reports['history-runtime']['native']['compiler_identities'] == runtime['native']['compiler_identities'], 'old/final compilers identical')
    for name in ('qemu', 'debugfs', 'mke2fs', 'e2fsck'):
        path = Path(reports['process-guest']['tools'][name]['path'])
        add('toolchain/launchers/' + path.name, path)
    for path, row in tools.items():
        require(identity(path) == selected(row, ('bytes', 'sha256')), 'exact tool identity ' + path)

    inventory = {member: {**identity(file), 'mode': stat.S_IMODE(file.stat().st_mode),
                         'original_path': str(file)} for member, file in sorted(files.items())}
    write('artifact-index.json', {'schema': 'heptakernel.activation-context-artifact-index.v1', 'files': inventory})
    print(f'Inventoried {len(files)} artifacts; validating original manifests and replaying raw evidence.', flush=True)
    manifests = []; known = set(files.values())
    for member, file in files.items():
        if file.name != 'artifact-manifest.json':
            continue
        entries = json.loads(file.read_bytes())
        for relative, row in entries.items():
            relative_name(relative); target = file.parent / relative
            require(target in known and identity(target) == row, 'original artifact manifest ' + member + '/' + relative)
        manifests.append({'artifact': member, 'entries': len(entries), 'all_reread': True})
    write('manifest-checks.json', {'schema': 'heptakernel.activation-context-original-manifests.v1',
                                 'manifests': manifests, 'all_original_tree_files_retained': True})
    write('reports.json', {'schema': 'heptakernel.activation-context-original-reports.v1',
        'final_reports': {name: {'artifact': name + '/report.json', **report_ids[name], 'status': report['status']}
                          for name, report in reports.items()},
        'historical_reports': {name: {'artifact': name + '/report.json', **history_ids[name], 'status': report['status']}
                               for name, report in history_reports.items()},
        'original_absolute_paths_preserved': True, 'reports_copied_as_duplicate_sidecars': False})
    write('source-binding.json', {'schema': 'heptakernel.activation-context-source-binding.v1',
        'reported_source_count': len(sources), 'index_source_count': len(frozen['index_blob_shas']),
        'source_inputs': sources, 'per_report_snapshots': source_checks,
        'original_snapshot_counts': original_snapshot_counts,
        'historical_per_report_snapshots': historical_sources, 'historical_source_differences': differences,
        'all_original_snapshots_matched_their_own_reports': True, 'all_211_repository_sources_matched_index_at_freeze': True,
        'generated_control_script': frozen['generated_sources'], 'later_worktree_changes_excluded': True,
        'execution_tools': tools, 'compiler_executables_and_qualification_reports_archived': True,
        'full_host_environment_and_emulator_binary_archived': False})
    write('commands.json', {'schema': 'heptakernel.activation-context-command-provenance.v1',
        'logs': ['logs/' + name for name in log_names],
        'command_artifact_paths': sorted(name for name in files if name.endswith('.command.json')),
        'complete_native_and_guest_command_records_preserved_in_original_reports': True,
        'unrecorded_top_level_shell_invocations_not_invented': True,
        'complete_inherited_shell_environment_not_recorded': True})
    write('runtime-selection.json', {'schema': 'heptakernel.activation-context-runtime-selection.v1',
        'selected_revision': runtime_root.parent.name, 'selected_report': report_ids['runtime'], 'selected_image': image,
        'historical_revision': history_roots['history-runtime'].parent.name,
        'historical_report': history_ids['history-runtime'], 'same_runtime_image_bytes': True,
        'archive_prefix_mapping': {name: str(path) for name, path in all_roots.items()},
        'final_qualification_only_uses_corrected_reports': True, 'historical_failed_guest_attempts': 3,
        'historical_failed_qualified_results': 0, 'development_standalone_runs_not_selected': True})

    by_original = {}
    for member, row in inventory.items():
        by_original.setdefault(row['original_path'], member)
    inputs = {}
    def read_bytes(path):
        path = str(path)
        require(path in by_original, 'replay opened unretained path ' + path)
        member = by_original[path]; row = inventory[member]; data = Path(path).read_bytes()
        require(len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row['sha256'], 'replay input identity ' + path)
        inputs[path] = {'artifact': member, **selected(row, ('bytes', 'sha256'))}
        return data
    from independent_readback import replay
    independent = {'native_image_binding': replay_native(runtime, read_bytes),
                   'guest_and_context': replay(reports, read_bytes, report_paths)}
    write('independent-readback.json', independent)
    write('replay-inputs.json', {'schema': 'heptakernel.activation-context-replay-inputs.v1',
        'report_paths': report_paths, 'reports': {name: {'artifact': by_original[path], **report_ids[name]}
                                                for name, path in report_paths.items()},
        'inputs': inputs, 'original_files_opened_only_during_initial_retention': True,
        'standalone_verifier_reads_only_archive_bytes': True})

    archive_temp = HERE / '.evidence.tar.xz.pending'
    print('Compressing complete final campaign and separately labeled initial failure history.', flush=True)
    with lzma.open(archive_temp, 'wb', preset=6) as compressed:
        with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as archive:
            for member, file in sorted(files.items()):
                row = inventory[member]; info = tarfile.TarInfo(member)
                info.size = row['bytes']; info.mode = row['mode']; info.mtime = 0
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
    for stale in HERE.glob('evidence.tar.xz.part-*'):
        if stale.name not in {row['path'] for row in parts}:
            stale.unlink()
    archive = {**archive_id, 'format': 'tar.xz', 'part_limit_bytes': PART_BYTES, 'ordered_parts': parts}
    total = sum(row['bytes'] for row in inventory.values())
    summary = {'schema': 'heptakernel.native-disk-init-activation-context-summary.v1', 'status': 'PASS',
        'qualification_scope': 'native fixed IDTR/TR activation and initial GS/frame publication in default disk-init',
        'full_linux_acceptance': 'HOLD', 'reported_sources': len(sources), 'index_sources': 211, 'generated_control_sources': 1,
        'sources': {name: sources[name] for name in ('src/disk_init_user_context.hepta', 'src/x86_idt_activate.hepta', 'src/x86_tss_activate.hepta')},
        'context_host': {**selected(host, ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared',
                                        'protected_native_calls', 'compiled_control_calls')), 'controls_detected': 2},
        'guest_cohorts': {name: selected(reports[name], ('boots', 'actual_syscalls', 'completed_returns'))
                         for name in ('runtime-guest', 'readonly-guest', 'process-guest')},
        'total_guest_boots': 30, 'total_actual_syscalls': 766, 'total_completed_returns': 760,
        'process_fstat_calls': 54, 'activation_call_state_every_guest': [1, 0, 1, 0],
        'context_publications': 14, 'context_publications_suppressed': 16,
        'parser_controls': selected(parser, ('raw_snapshots_checked', 'accepted_control_count', 'rejected_control_count', 'hardware_control_count', 'new_guest_executions')),
        'cache_unchanged_revision': True, 'native_linked_objects': 47,
        'ordinary_graph': selected(ordinary, ('objects', 'records', 'relocations', 'object_capacity')),
        'boot_graph': selected(boot, ('objects', 'records', 'relocations', 'object_capacity')),
        'standalone_objects': 7, 'external_assembly_call_sites': 17,
        'descriptor_activation_in_assembly': False, 'initial_gs_and_frame_publication_in_assembly': False,
        'unified_47_object_gate_claimed': False,
        'runtime_image': image, 'runtime_report': report_ids['runtime'], 'selected_revision': runtime_root.parent.name,
        'historical_records': {'initial_runtime_status': 'BUILT', 'initial_context_host_status': 'PASS',
                               'initial_context_host_calls': 1031, 'failed_guest_cohorts': 3,
                               'failed_guest_attempts': 3, 'failed_qualified_results': 0,
                               'raw_failure_artifacts_and_original_inputs_retained': True,
                               'historical_results_added_to_final_totals': False},
        'archival_replay_adds_zero_calls_or_boots': True,
        'independent_native_binding': independent['native_image_binding'],
        'independent_guest_and_context_details': 'independent-readback.json',
        'limits': {'one_bsp_fixed_init': True, 'bytewise_exclusive_boot_publication': True,
                   'caller_authenticates_physical_pointer_provenance': True,
                   'atomic_live_context_update_qualified': False, 'interrupt_delivery_qualified': False,
                   'generic_process_vm_execve_scheduling_smp_qualified': False,
                   'compiled_control_hash_records_are_not_fresh_native_execution': True},
        'cohort_files': {name: {'files': len(members), 'bytes': sum(inventory[p]['bytes'] for p in members)}
                         for name, members in trees.items()},
        'archive_files': len(files), 'uncompressed_bytes': total, 'archive': archive}
    write('summary.json', summary)
    write_readme(summary)
    sidecars = ('README.md', 'artifact-index.json', 'manifest-checks.json', 'reports.json', 'commands.json',
                'source-binding.json', 'runtime-selection.json', 'summary.json', 'replay-inputs.json',
                'independent-readback.json', 'independent_readback.py', 'native_binding_readback.py',
                'retain_evidence.py', 'verify_evidence.py')
    package = {'schema': 'heptakernel.native-disk-init-activation-context-package.v1',
        'qualification_scope': summary['qualification_scope'], 'full_linux_acceptance': 'HOLD',
        'files': len(files), 'uncompressed_bytes': total, 'archive': archive,
        'sidecars': {name: identity(HERE / name) for name in sidecars},
        'archive_readback_verified': False, 'all_original_inputs_reread_after_archive': False}
    write('package.json', package)
    print('Reading every archive member and rerunning independent replay using archive bytes only.', flush=True)
    readback = verify(HERE)
    for member, file in files.items():
        require(identity(file) == selected(inventory[member], ('bytes', 'sha256')) and
                stat.S_IMODE(file.stat().st_mode) == inventory[member]['mode'], 'original changed during retention ' + member)
    for name, path in all_roots.items():
        require(sorted(name + '/' + f.relative_to(path).as_posix() for f in path.rglob('*') if f.is_file()) == trees[name],
                'original tree membership changed ' + name)
    for path, row in tools.items():
        require(identity(path) == selected(row, ('bytes', 'sha256')), 'tool changed during retention ' + path)
    readback.update(all_original_inputs_reread_after_archive=True, all_original_tree_memberships_unchanged=True,
                    source_inputs_checked=len(sources), execution_tools_checked=len(tools),
                    original_manifest_entries_checked=sum(row['entries'] for row in manifests),
                    frozen_sources_only_later_worktree_edits_excluded=True)
    write('readback.json', readback)
    package['sidecars']['readback.json'] = identity(HERE / 'readback.json')
    package['archive_readback_verified'] = package['all_original_inputs_reread_after_archive'] = True
    write('package.json', package)
    print(json.dumps(verify(HERE), sort_keys=True), flush=True)


def write_readme(s):
    text = f'''# Native disk-init activation and initial context evidence — 2026-12-11

This capsule retains the third batch's completed source-bound qualification of
native HIA IDTR/TR activation and initial GS descriptor/user-frame publication.
The selected campaign is PASS. **Full Linux acceptance remains HOLD.**

## Selected results

| Evidence | Verified result |
| --- | --- |
| Context host main trace | 1,031 calls: 259 accepted, 772 refused; 337,843 complete root bytes compared |
| Protected context calls | 5 additional calls, including read-only refusal roots and exact-end guards |
| Compiled incorrect publishers | 2 controls rejected; original control objects and reports retained |
| Normal-media guests | 12 PC/Q35 boots; 308 SYSCALLs and 308 completed returns |
| Read-only-media guests | 12 PC/Q35 boots; 308 SYSCALLs and 308 completed returns |
| Process guests | 6 PC/Q35 boots; 150 SYSCALLs, 144 completed returns, 54 fstat calls |
| Combined final guests | 30 boots, 766 SYSCALLs, 760 completed returns |
| Actual activation | Every guest retains call/status words `[1, 0, 1, 0]` and raw IDTR/GDTR/TR state |
| Initial context | 14 complete publications; 16 earlier-refusal paths suppress publication |
| Parser regression | 3 raw QMP examples, 15 accepted formats, 90 malformed controls, 24 wrong hardware states |
| Cache reuse | Exact selected report/image preserved; no new revision or guest boot |

The native image contains 47 objects: a 32-object ordinary graph (70 ABI records,
46 relocations; capacity 32), an eight-object boot graph (11 records, three
relocations; capacity 24), and seven independently bound standalone objects.
The runtime contains 17 external assembly call sites. The ordinary gates are
unchanged in capacity; this is not a unified 47-object or mixed-profile gate.
Assembly still owns the architecture entry adapter and early CPU transitions.

Selected revision: `{s['selected_revision']}`.
The ELF32 boot image SHA256 is
`{s['runtime_image']['sha256']}`; the exact report SHA256 is
`{s['runtime_report']['sha256']}`.

## What the independent replay checks

The replay imports no original kernel/test implementation and starts no native
function or emulator. It reads raw QMP JSONL responses by matching request IDs,
preserves the actual response line endings, and joins the chosen response to
the retained register snapshot and kernel-memory dump. It checks actual IDTR,
GDTR and TR fields separately from the bytes of the descriptor operands and
the GDT busy bit; cached TR flags are not interchangeable with GDT memory.

Expected runtime symbols come from retained ELF bytes. Expected program entry
and program-table geometry come from actual retained executable headers.
The replay compares the complete 64-byte context request, 88-byte startup root,
176-byte GS/frame context and 16-byte call state, including the earlier refusal
paths where generic metadata can exist before fixed-layout admission fails.
It also checks descriptor tables, ELF coordination and page-table publication
in the corrected guests. Exact replay coverage and counts are recorded in
`independent-readback.json`; diagnostic/protected/control readback is kept
distinct from new native execution.

An additional independent ELF projection checks all 47 retained object hashes
and every relocated native text byte in both linked ELF forms: 1,306,774 native
text bytes and 49 reconstructed relocations per image. Export addresses and
executable load-segment coverage are checked from the actual symbol and
program tables. Neither image is treated as an oracle for source correctness.

The standalone capsule verifier reruns both projections using only verified
archive member bytes. It does not fall back to the original absolute paths.
`replay-inputs.json` maps those original provenance paths to retained members.

## Original CRLF failure and corrected selection

The first runtime revision `20261212T040223Z-fe123cbfd43a`, initial 1,031-call
host campaign and three initial guest trees remain intact under `history-*`.
All three initial guest reports retain FAIL, their original task-register
parser error and zero qualified result records. Their QMP response strings
contain raw CRLF, which the old parser mishandled although a normalized text
file could make that same parser appear to work. The original helper and
observer source snapshots are retained separately from corrected final inputs.

The corrected runtime revision has the same image bytes and a different
source-bound report. Only the corrected `*-v2` cohorts contribute to the final
30-boot total. The initial historical host calls and failed guest attempts are
listed separately and are not added to final acceptance totals. The parser
failure-retention control mocks QEMU launch and adds zero guest executions.

## Retention and verification

The archive contains **{s['archive_files']:,} artifacts**, totaling
**{s['uncompressed_bytes']:,} uncompressed bytes**. Its
**{s['archive']['bytes']:,} compressed bytes** are split into
**{len(s['archive']['ordered_parts'])} parts**, each at most 2 MiB.
Combined archive SHA256:
`{s['archive']['sha256']}`.

Final source binding covers 212 source identities: 211 verified Git index
blobs and one hash-bound generated parser-control script. Frozen source bytes,
all available original `inputs/` snapshots, both runtime revisions, native
objects, compiler executables/qualification records, complete final guest
trees, initial failure trees, cache verification and raw logs are retained.
Original large reports occur inside the archive; sidecars provide concise
path/size/hash references. Host/emulator tool identities are verified, but
the entire host environment and emulator installation are not archived.

Run from any checkout containing this capsule:

```sh
python3 -B validation/native-disk-init-activation-context-20261211/verify_evidence.py
```

The verifier checks every sidecar, part offset/size/SHA256/Git blob SHA1, the
combined archive hash, every member's canonical name/mode/size/SHA256, exact
membership, XZ checksum, and archive-only independent replay. It neither
extracts nor executes archived programs. `readback.json` also records complete
rereading of original artifacts, source snapshots, manifests and tool files
after packaging. The archive and source snapshots are reproducible evidence;
their qualification remains limited to the recorded campaign.

## Scope limits

This is fixed, exclusive boot-time publication for one BSP and one init
process. The caller supplies authenticated physical provenance and excludes
aliases or concurrent observers. Publication is bytewise, without a claim
of atomic live context replacement. Captured descriptor activation does not
qualify interrupt delivery. Generic VM/process ownership, scheduling, SMP,
arbitrary execve and complete Linux syscall behavior remain outside this
campaign. Full Linux acceptance is HOLD.
'''
    (HERE / 'README.md').write_text(text)


if __name__ == '__main__':
    main()
