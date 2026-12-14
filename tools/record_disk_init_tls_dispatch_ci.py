#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread the released-producer and unresolved TLS caller's complete CI evidence."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS caller CI receipt requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_tlscall as producer
import disk_init_tls_dispatch_build_support as native
import check_disk_init_tls_caller_frames as frames

SCHEMA = 'heptakernel.disk-init-tls-dispatch-caller-ci.v1'
WORKFLOW = ROOT / '.github/workflows/native-hia-tls-dispatch-caller.yml'
DOC = ROOT / 'docs/native-disk-init-tls-dispatch-caller-ci.md'
sha, identity, write_json = native.sha, native.identity, native.write_json


def source_paths():
    return set(frames.source_paths()) | {Path(__file__).resolve(), WORKFLOW, DOC}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'native-report', 'frames-report', 'kernel-checkout',
                 'author-checkout', 'environment-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report_path = output / 'report.json'
    result = dict(schema=SCHEMA, status='FAIL', subject_calls=0, privileged_calls=0,
                  guest_boots=0, runtime_qualified=False, default158_qualified=False)
    commands = []
    def git(root, *arguments):
        command = ['git', '-C', str(root), *arguments]
        process = subprocess.run(command, capture_output=True, timeout=60)
        directory = output / 'git-commands'
        directory.mkdir(exist_ok=True)
        index = len(commands)
        stdout, stderr = directory / (str(index) + '.stdout'), directory / (str(index) + '.stderr')
        stdout.write_bytes(process.stdout)
        stderr.write_bytes(process.stderr)
        row = dict(argv=command, returncode=process.returncode,
                   stdout=identity(stdout), stderr=identity(stderr))
        commands.append(row)
        write_json(directory / 'commands.json', commands)
        assert process.returncode == 0, row
        return process.stdout
    try:
        release = producer.validate_compiler(args.compiler_dir)
        assert release['released'] is True
        assert release['compiler_sha256'] == '47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4'
        lock_raw = producer.LOCK.read_bytes()
        lock = json.loads(lock_raw)
        assert lock['compiler_bytes'] == 890814
        assert (args.compiler_dir / 'candidate-lock.json').read_bytes() == lock_raw
        production = json.loads((args.compiler_dir / 'report.json').read_bytes())
        compiled = json.loads(args.native_report.read_bytes())
        native.verify(compiled)
        assert compiled['compiler_directory'] == str(args.compiler_dir)
        assert compiled['compiler_qualification'] == release
        local = json.loads(args.frames_report.read_bytes())
        frames.verify(local)
        assert local['native_report'] == identity(args.native_report)
        assert local['object'] == identity(compiled['caller']['path'])
        assert local['native_metadata'] == compiled['caller']['contract']
        assert not local['complete_caller_transitive_bound_available']
        assert not local['external_import_stack_costs_assumed_zero']
        assert sorted(local['unresolved_external_imports']) == sorted(native.IMPORTS)
        frozen = producer.identities()
        assert frozen == production['source_inputs']
        assert producer.identity_digest(frozen) == lock['source_inputs_sha256']
        source = git(ROOT, 'rev-parse', 'HEAD').decode().strip()
        assert source == os.environ['GITHUB_SHA']
        assert (args.environment_dir / 'source-commit.txt').read_text().strip() == source
        assert (args.environment_dir / 'source-before.txt').read_bytes() == b''
        checkouts = {
            'project': (ROOT, source),
            'upstream-kernel': (args.kernel_checkout, '565ee9bb13c06e6aaf748611747617379b76c4c2'),
            'upstream-author': (args.author_checkout, 'f33d8da316de8fdf27b504371f1a5310997ff548')}
        paths = sorted(str(path.relative_to(ROOT)) for path in source_paths())
        assert set(frozen) <= set(paths)
        assert set(compiled['source_inputs']) <= set(paths)
        assert set(local['source_inputs']) <= set(paths)
        sources, repositories = {}, {}
        for repository, (checkout, expected) in checkouts.items():
            actual = git(checkout, 'rev-parse', 'HEAD').decode().strip()
            assert actual == expected
            tree = git(checkout, 'rev-parse', 'HEAD^{tree}').decode().strip()
            assert git(checkout, 'status', '--porcelain', '--untracked-files=all') == b''
            assert git(checkout, 'diff', '--exit-code') == b''
            entries = {}
            for row in git(checkout, 'ls-tree', '-r', '-z', 'HEAD').split(b'\0'):
                if row:
                    metadata, name = row.split(b'\t', 1)
                    mode, kind, blob = metadata.decode().split()
                    if kind == 'blob':
                        entries[name.decode()] = dict(mode=mode, git_blob=blob)
            names = paths if repository == 'project' else sorted(
                name for name in entries if (checkout / name).is_file())
            assert names
            for name in names:
                original = checkout / name
                raw = original.read_bytes()
                blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                assert entries[name]['git_blob'] == blob
                if repository == 'project':
                    if name in frozen:
                        assert sha(raw) == frozen[name]
                    if name in compiled['source_inputs']:
                        assert identity(original) == compiled['source_inputs'][name]
                    if name in local['source_inputs']:
                        assert identity(original) == local['source_inputs'][name]
                target = output / 'inputs' / repository / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                target.chmod(int(entries[name]['mode'], 8) & 0o777)
                assert target.read_bytes() == raw
                sources[repository + '/' + name] = dict(repository=repository,
                    relative=name, original=identity(original), saved=identity(target),
                    git_blob=blob, mode=entries[name]['mode'])
            repositories[repository] = dict(path=str(checkout), commit=actual, tree=tree,
                source_files=len(names), strict_git_status_empty=True)
        phases = {
            'environment': args.environment_dir,
            'original_kernel_bootstrap': Path(production['producer_directories']['kernel']),
            'original_disjoint_bootstrap': Path(production['producer_directories']['disjoint']),
            'released_tlscall_producer': args.compiler_dir,
            'original_tls_caller': args.native_report.parent,
            'caller_local_frame_inspection': args.frames_report.parent}
        assert len({str(path.resolve()) for path in phases.values()}) == len(phases)
        complete, counts = {}, {}
        for phase, directory in phases.items():
            assert directory.is_dir()
            rows = {str(path.relative_to(directory)): identity(path)
                for path in sorted(directory.rglob('*')) if path.is_file()}
            assert rows
            counts[phase] = len(rows)
            complete.update({phase + '/' + name: row for name, row in rows.items()})
        for row in sources.values():
            assert identity(row['original']['path']) == row['original']
            assert identity(row['saved']['path']) == row['saved']
            assert Path(row['saved']['path']).read_bytes() == Path(row['original']['path']).read_bytes()
        assert producer.validate_compiler(args.compiler_dir) == release
        native.verify(compiled)
        frames.verify(local)
        for repository, (checkout, expected) in checkouts.items():
            assert git(checkout, 'rev-parse', 'HEAD').decode().strip() == expected
            assert git(checkout, 'status', '--porcelain', '--untracked-files=all') == b''
        for phase, directory in phases.items():
            current = {str(path.relative_to(directory)): identity(path)
                for path in sorted(directory.rglob('*')) if path.is_file()}
            assert {phase + '/' + name: row for name, row in current.items()} == {
                name: row for name, row in complete.items() if name.startswith(phase + '/')}
        own = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
        complete.update({'receipt/' + name: row for name, row in own.items()})
        for row in complete.values():
            assert identity(row['path']) == row
        manifest = output / 'artifacts.json'
        write_json(manifest, complete)
        result = dict(schema=SCHEMA, status='PASS', source_commit=source,
            source_tree=repositories['project']['tree'], checkouts=repositories,
            source_inputs=sources, source_inputs_reread=len(sources),
            project_source_inputs=len(paths), frozen_producer_source_inputs=len(frozen),
            producer_released=True, producer_qualification=release,
            producer_report=identity(args.compiler_dir / 'report.json'),
            frozen_lock=identity(producer.LOCK), exact_generated_lock_equal=True,
            compiler=identity(args.compiler_dir / 'compiler-rebuilt-2'),
            native_report=identity(args.native_report), frames_report=identity(args.frames_report),
            caller=compiled['caller'], native_object_count=1, abi_records=10,
            unresolved_import_symbols=6, external_call_sites=7,
            actual_caller_compiler_invocations=2, caller_source_controls_executed=0,
            local_closed_function_entries=local['local_call_closure_entries_analyzed'],
            closed_function_stack=local['closed_entries'],
            unbounded_import_dependencies=local['open_function_import_dependencies'],
            canonical_checker=local['canonical_checker'], canonical_policy=local['canonical_policy'],
            complete_caller_transitive_bound_available=False,
            external_import_stack_costs_assumed_zero=False,
            original_producer_normal_transport=production['qualification']['transport'],
            producer_and_caller_execution_counts_kept_separate=True,
            caller_subject_calls=0, caller_privileged_calls=0, caller_guest_boots=0,
            new_original_privileged_provider_objects_loaded=0,
            linked_mixed_graph_created=False, mixed_prelink_gate_qualified=False,
            whole_image_stack_proof=False, physical_ownership_proved=False,
            current_task_authority_proved=False, runtime_qualified=False,
            default158_qualified=False, unknown_arch_prctl_options_compatibility='HOLD',
            full_hia_rewrite_complete=False, full_linux_acceptance='HOLD',
            receipt_compiler_invocations=0, receipt_subject_calls=0, receipt_guest_boots=0,
            invalid_or_protected_memory_probes=0, modified_machine_code_executions=0,
            complete_retained_inventories=complete, phase_directory_file_counts=counts,
            artifacts_reread=len(complete), collection_inventory=identity(manifest),
            all_inputs_and_outputs_reread=True, strict_git_status_empty=True,
            git_commands=commands)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error), git_commands=commands)
        raise
    finally:
        write_json(report_path, result)
    print('HIA_TLS_DISPATCH_CALLER_CI_RECEIPT_BEGIN')
    print(json.dumps(result, sort_keys=True))
    print('HIA_TLS_DISPATCH_CALLER_CI_RECEIPT_END')


if __name__ == '__main__':
    main()
