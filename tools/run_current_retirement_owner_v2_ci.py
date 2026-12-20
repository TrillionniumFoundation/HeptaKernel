#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the complete owner-v2 campaign with measured phase budgets."""
from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/current-retirement-owner-v2.yml'
DOC = ROOT / 'docs/current-retirement-owner-v2-ci.md'
CORE_COMMIT = 'f33d8da316de8fdf27b504371f1a5310997ff548'
KERNEL_COMMIT = '565ee9bb13c06e6aaf748611747617379b76c4c2'
SCHEMA = 'heptakernel.current-retirement-owner-v2-ci.v1'


def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
            size += len(block)
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest())


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def clean(directory, expected):
    assert subprocess.check_output(['git', '-C', str(directory), 'rev-parse', 'HEAD'], text=True).strip() == expected
    assert subprocess.check_output(['git', '-C', str(directory), 'status', '--porcelain', '--untracked-files=all']) == b''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-commit', required=True)
    parser.add_argument('--output', type=Path, default=Path('build/default-task-workspace-retirement-owner-v2-ci'))
    args = parser.parse_args()
    assert re.fullmatch('[0-9a-f]{40}', args.expected_commit)
    assert not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
    assert sys.platform == 'linux' and platform.machine() == 'x86_64'
    if 'GITHUB_SHA' in os.environ:
        assert args.expected_commit == os.environ['GITHUB_SHA']
    os.chdir(ROOT)
    output = args.output.resolve()
    assert output.is_relative_to(ROOT / 'build') and output != ROOT / 'build'
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    commands = output / 'commands'
    commands.mkdir()
    temporary = output / 'private-tmp'
    temporary.mkdir(mode=0o700)
    assert temporary.stat().st_uid == os.getuid() and temporary.stat().st_mode & 0o777 == 0o700
    os.environ['TMPDIR'] = str(temporary)
    assert tempfile.gettempdir() == str(temporary)
    probe = temporary / 'ordinary-storage-probe.bin'
    payload = bytes(range(256)) * 16
    with probe.open('xb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    assert probe.read_bytes() == payload
    probe.unlink()
    write(output / 'storage.json', dict(tmpdir=str(temporary), directory_mode=0o700,
        storage_probe_bytes=len(payload), storage_probe_removed=True,
        free_bytes_at_start=shutil.disk_usage(temporary).free,
        user_quota_limit='not inferred from filesystem free bytes', quota_policy_changed=False))
    records = []

    def run(label, arguments, timeout):
        command = [sys.executable, '-I', '-S', '-B', *map(str, arguments)]
        stdout, stderr = commands / (label + '.stdout'), commands / (label + '.stderr')
        record = commands / (label + '.json')
        row = dict(label=label, command=command, status='RUNNING', timeout_seconds=timeout,
            started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            tmpdir=str(temporary), source_commit=args.expected_commit)
        write(record, row)
        started = time.monotonic()
        try:
            with stdout.open('xb') as out, stderr.open('xb') as err:
                result = subprocess.run(command, cwd=ROOT, stdout=out, stderr=err, timeout=timeout)
            row.update(returncode=result.returncode, status='PASS' if result.returncode == 0 else 'FAIL', timed_out=False)
        except BaseException as error:
            row.update(status='FAIL', error=repr(error), timed_out=isinstance(error, subprocess.TimeoutExpired))
            raise
        finally:
            row.update(elapsed_seconds=time.monotonic() - started,
                finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
            for field, path in (('stdout', stdout), ('stderr', stderr)):
                if path.exists():
                    row[field] = identity(path)
            write(record, row)
            records.append(identity(record))
            print(json.dumps(row, sort_keys=True), flush=True)
        assert result.returncode == 0, row
        return row

    try:
        clean(ROOT, args.expected_commit)
        sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
        import author_current_retirement_runner as orchestration
        assert Path(__file__).read_bytes() == orchestration.render()
        import default_task_workspace_retirement_owner_v2_build_support as native
        import default_task_workspace_retirement_owner_v2_host_support as custody
        import test_default_task_workspace_retirement_owner_v2 as host
        import bootstrap_hia as core
        import bootstrap_hia_kernel as kernel
        import bootstrap_hia_link_views as views
        import bootstrap_hia_link_subviews as subviews
        import bootstrap_hia_link_disjoint as disjoint

        core_root, kernel_root = ROOT / '.toolchain/hepta-core', ROOT / '.toolchain/hepta-kernel'
        clean(core_root, CORE_COMMIT)
        clean(kernel_root, KERNEL_COMMIT)
        core_lock, kernel_lock = json.loads(core.LOCK.read_bytes()), json.loads(kernel.LOCK.read_bytes())
        assert core_lock['commit'] == CORE_COMMIT and kernel_lock['commit'] == KERNEL_COMMIT
        upstream = dict(core=core.source_identity(core_root, core_lock),
            kernel=kernel.source_identity(kernel_root, kernel_lock['commit']))
        binding = native.source_binding()
        derivation = custody.verify_variant_derivation()
        host.verify_model_inputs()
        native_inputs = {str(p.relative_to(ROOT)): identity(p) for p in native.source_paths()}
        host_inputs = {str(p.relative_to(ROOT)): identity(p) for p in host.source_paths()}
        ci_paths = [Path(__file__).resolve(), WORKFLOW, DOC, ROOT / '.gitignore',
            orchestration.ORIGINAL, Path(orchestration.__file__).resolve(),
            *(ROOT / 'tools' / name for name in ('bootstrap_hia.py', 'bootstrap_hia_kernel.py',
              'bootstrap_hia_link_views.py', 'bootstrap_hia_link_subviews.py', 'bootstrap_hia_link_disjoint.py'))]
        ci_inputs = {str(p.relative_to(ROOT)): identity(p) for p in ci_paths}
        inputs = {**native_inputs, **host_inputs, **ci_inputs}
        source_blobs = {}
        snapshots = output / 'source-inputs'
        for name, row in inputs.items():
            raw = (ROOT / name).read_bytes()
            assert subprocess.check_output(['git', 'show', args.expected_commit + ':' + name]) == raw, name
            assert identity(ROOT / name) == row
            if name.endswith('.py'):
                ast.parse(raw, filename=name)
            target = snapshots / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            assert target.read_bytes() == raw
            source_blobs[name] = dict(**row,
                git_blob_sha1=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())
        tools = {'python': identity(Path(sys.executable).resolve())}
        for name in ('git', 'gcc', 'as', 'ld', 'nm', 'objdump', 'readelf'):
            executable = shutil.which(name)
            assert executable, name
            tools[name] = identity(executable)
        write(output / 'preflight.json', dict(source_commit=args.expected_commit,
            orchestration_derivation=orchestration.describe(),
            native_inputs=native_inputs, host_inputs=host_inputs, ci_inputs=ci_inputs,
            source_blobs=source_blobs, binding=binding, host_derivation=derivation,
            upstream=upstream, tools=tools, subject_entry_calls=0, guest_executions=0))

        def reread():
            clean(ROOT, args.expected_commit)
            clean(core_root, CORE_COMMIT)
            clean(kernel_root, KERNEL_COMMIT)
            assert core.source_identity(core_root, core_lock) == upstream['core']
            assert kernel.source_identity(kernel_root, kernel_lock['commit']) == upstream['kernel']
            for name, row in inputs.items():
                assert identity(ROOT / name) == row
                assert (snapshots / name).read_bytes() == (ROOT / name).read_bytes()
                assert subprocess.check_output(['git', 'show', args.expected_commit + ':' + name]) == (ROOT / name).read_bytes()
            for row in tools.values():
                assert identity(row['path']) == row

        host_script = ROOT / 'tests/test_default_task_workspace_retirement_owner_v2.py'
        native_script = ROOT / 'tests/default_task_workspace_retirement_owner_v2_build_support.py'
        run('01-prepare', [host_script, '--output', output / 'prepared', '--prepare-only'], 5400)
        prepared = json.loads((output / 'prepared/report.json').read_bytes())
        assert prepared['schema'] == host.PREPARED_SCHEMA and prepared['status'] == 'PREPARED'
        assert prepared['source_inputs'] == host_inputs
        assert prepared['actual_subject_calls'] == prepared['compiler_executions'] == prepared['guest_executions'] == 0
        assert prepared['subject_library_loaded'] is prepared['host_qualified'] is prepared['runtime_qualified'] is False
        assert prepared['design']['designed_calls'] == 18849
        assert prepared['design']['designed_entries'] == dict(check=10135, prepare=1048, validate=7666)
        assert len(prepared['design']['designed_categories']) == 25
        assert prepared['design']['designed_root_reuses'] == 800 and prepared['design']['designed_allocations'] == 45612
        assert prepared['design']['designed_lifetimes'] == 18529
        assert prepared['design']['designed_argument_payload_bytes'] == 9723497224
        assert prepared['actual_completed_model_inventory_rows'] == 18849
        assert prepared['design_is_authored_descriptor_not_execution_receipt'] is True
        reread()

        producer_commands = [
            ('02-core', ['tools/bootstrap_hia.py', '--root', core_root, '--output', output / 'core-compiler']),
            ('03-kernel', ['tools/bootstrap_hia_kernel.py', '--root', kernel_root, '--output', output / 'kernel-compiler']),
            ('04-views', ['tools/bootstrap_hia_link_views.py', '--root', core_root,
                '--kernel-compiler-dir', output / 'kernel-compiler', '--output', output / 'link-views-compiler']),
            ('05-subviews', ['tools/bootstrap_hia_link_subviews.py', '--root', core_root,
                '--kernel-compiler-dir', output / 'kernel-compiler', '--output', output / 'link-subviews-compiler']),
            ('06-disjoint', ['tools/bootstrap_hia_link_disjoint.py', '--root', core_root,
                '--kernel-compiler-dir', output / 'kernel-compiler', '--output', output / 'link-disjoint-compiler']),
        ]
        for label, arguments in producer_commands:
            run(label, arguments, 1800)
            reread()
        core_report = json.loads((output / 'core-compiler/bootstrap-report.json').read_bytes())
        assert core_report['schema'] == 'heptakernel.hia-bootstrap.v1' and core_report['status'] == 'PASS'
        assert core_report['source'] == upstream['core']
        assert core_report['toolchain_lock_sha256'] == native.sha(core.LOCK.read_bytes())
        assert core_report['compiler_source_sha256'] == core_lock['compiler_source_sha256']
        assert core_report['native_compiler_sha256'] == core_lock['compiler_sha256']
        assert [row['generation'] for row in core_report['native_generations']] == ['B1', 'B2', 'B3']
        for row in core_report['native_generations']:
            raw = (output / 'core-compiler' / (row['generation'] + '.image.bin')).read_bytes()
            assert native.sha(raw) == row['image_sha256'] == core_lock['B1_B2_B3_sha256']
            assert len(raw) == row['image_bytes']
        assert [row['generation'] for row in core_report['standalone_rebuilds']] == [1, 2]
        for row in core_report['standalone_rebuilds']:
            assert row['environment'] == dict(PATH='') and row['exit_code'] == 0
            assert row['sha256'] == core_lock['compiler_sha256']
        for name in ('native-compiler', 'native-compiler-rebuilt-1', 'native-compiler-rebuilt-2'):
            assert identity(output / 'core-compiler' / name)['sha256'] == core_lock['compiler_sha256']
        qualifications = {'kernel': kernel.validate_compiler(output / 'kernel-compiler')}
        kernel_report = json.loads((output / 'kernel-compiler/kernel-bootstrap-report.json').read_bytes())
        assert kernel_report['schema'] == 'heptakernel.hia-kernel-bootstrap.v1' and kernel_report['status'] == 'PASS'
        assert kernel_report['source'] == upstream['kernel'] and kernel_report['returncode'] == 0
        assert kernel_report['compiler'] == qualifications['kernel']
        for label, module in (('views', views), ('subviews', subviews), ('disjoint', disjoint)):
            directory = output / ('link-' + label + '-compiler')
            qualifications[label] = module.validate_compiler(directory)
            report = json.loads((directory / 'report.json').read_bytes())
            assert report['schema'] == 'heptakernel.hia-link-' + label + '-bootstrap.v1' and report['status'] == 'PASS'
            assert report['upstream'] == module.validate_upstream(core_root)
            assert report['producer_sha256'] == kernel_lock['compiler_sha256']
            assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical'] is True
            assert report['source_and_producer_reread_unchanged'] is True
            for name, expected in report['source_inputs'].items():
                assert native.sha(Path(name).read_bytes()) == expected
        write(output / 'producer-validation.json', dict(status='PASS', producer_count=5,
            core_report=identity(output / 'core-compiler/bootstrap-report.json'), qualifications=qualifications))
        run('07-strict-native', [native_script, '--output', output / 'native',
            '--core-compiler', output / 'core-compiler/native-compiler',
            '--views-compiler-dir', output / 'link-views-compiler',
            '--disjoint-compiler-dir', output / 'link-disjoint-compiler'], 300)
        run('08-saved-native', [native_script, '--verify-report', output / 'native/report.json'], 300)
        reread()
        run('09-host', [host_script, '--output', output / 'host',
            '--native-report', output / 'native/report.json', '--prepared', output / 'prepared'], 10800)
        reread()
        run('10-independent-saved-replay', [host_script, '--output', output / 'host', '--replay-only'], 5400)
        reread()
        built = json.loads((output / 'native/report.json').read_bytes())
        result = json.loads((output / 'host/report.json').read_bytes())
        assert native.verify(built) == built
        assert built['source_inputs'] == native_inputs and built['binding'] == binding
        assert all(row == tools[name] for name, row in built['tools'].items())
        assert built['compilers']['core'] == identity(output / 'core-compiler/native-compiler')
        assert built['compilers']['views'] == identity(output / 'link-views-compiler/compiler-rebuilt-2')
        assert built['compilers']['disjoint'] == identity(output / 'link-disjoint-compiler/compiler-rebuilt-2')
        assert built['compiler_qualifications'] == {
            'views': qualifications['views'], 'disjoint': qualifications['disjoint']}
        assert built['total_subject_object_compiles'] == 44 and built['original_native_gate_calls_with_subject_inputs'] == 8
        assert (built['native_object_count'], built['ordinary_export_count'], built['preserved_original_export_signatures']) == (7, 14, 14)
        assert built['preserved_original_objects'] == 6 and built['new_versioned_provider_objects'] == 1
        assert built['reference_compile_breakdown'] == dict(mapping=28, owner_v2=2)
        assert built['reference_gate_breakdown'] == dict(mapping=6, owner_v2=1, combined=1)
        gate, bounds = built['graph']['prelink'], built['stack']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (7, 20, 7, 24, 0)
        assert gate['linux_memfd_seals'] == 15 and gate['output_bytes'] == 256
        assert built['native_text_binding']['metadata']['bytes'] == 6624
        assert (bounds['fixed_stack_bytes'], bounds['minimum_capacity_multiple'], bounds['additional_reserve_bytes'], bounds['external_call_return_bytes']) == (65536, 3, 4096, 8)
        assert bounds['complete_export_count'] == bounds['export_analysis_attempts'] == bounds['declared_export_count'] == 14
        assert bounds['all_declared_complete_export_graphs_analyzed'] is bounds['all_declared_export_analyses_attempted'] is True
        assert bounds['aggregate_rejection_after_all_export_attempts'] is True
        assert bounds['analysis_failures'] == bounds['policy_failures'] == {}
        assert set(bounds['exports']) == set(native.EXPORTS)
        for row in bounds['exports'].values():
            assert row['with_one_call_return_bytes'] == row['export_stack_bytes'] + 8
            assert row['required_stack_bytes'] == 3 * row['with_one_call_return_bytes'] + 4096 <= 65536
            assert row['status'] == 'PASS' and row['complete_graph_analyzed'] is row['policy_passed'] is True
        assert result['schema'] == host.SCHEMA and result['status'] == 'PASS' and result['host_qualified'] is True
        assert result['source_inputs'] == prepared['source_inputs'] == host_inputs
        assert result['actual_subject_calls'] == result['attempted_subject_calls'] == 18849
        assert result['execution']['actual_calls'] == 18849
        assert result['execution']['actual_by_entry'] == dict(check=10135, prepare=1048, validate=7666)
        assert result['execution']['actual_by_category'] == host.cases.EXPECTED_CATEGORIES
        assert result['execution']['actual_root_reuses'] == 800 and result['execution']['allocated_roots'] == 45612
        assert result['execution']['continuity'] == prepared['model_only_inventory']
        assert result['execution']['complete_payload_bytes'] == 2 * 9723497224
        assert result['execution']['complete_guard_bytes'] == 4 * 64 * 46412
        assert result['execution']['final_live_root_count'] == 0
        assert result['complete_readback']['status'] == 'PASS' and result['complete_readback']['complete_calls'] == 18849
        assert result['complete_readback']['additional_subject_calls'] == result['complete_readback']['additional_guest_executions'] == 0
        assert (commands / '09-host.stdout').read_bytes() == (commands / '10-independent-saved-replay.stdout').read_bytes()
        assert json.loads((commands / '10-independent-saved-replay.stdout').read_bytes()) == result
        assert all(result[name] == value for name, value in host.scope().items())
        assert result['fixed_object_pins'] == host.object_pins()
        assert result['object_sha256'] == built['graph']['object_sha256'] == [host.object_pins()[role] for role in native.LINK_ORDER]
        assert result['standalone_stack'] == bounds
        assert all(built[name] == 0 for name in native.ZERO_SCOPE)
        assert all(built[name] is False for name in native.FALSE_SCOPE)
        assert not list(temporary.iterdir())
        reread()
        files = {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob('*')) if p.is_file()}
        for row in files.values():
            assert identity(row['path']) == row
        write(output / 'all-output-files.json', files)
        receipt = dict(schema=SCHEMA, status='PASS', source_commit=args.expected_commit,
            orchestration_derivation=orchestration.describe(),
            native_source_count=len(native_inputs), host_source_count=len(host_inputs), ci_source_count=len(ci_inputs),
            source_closure_count=len(inputs), producer_count=5, command_records=records,
            native_report=identity(output / 'native/report.json'), host_report=identity(output / 'host/report.json'),
            prepared_report=identity(output / 'prepared/report.json'), source_preflight=identity(output / 'preflight.json'),
            output_inventory=identity(output / 'all-output-files.json'),
            total_subject_object_compiles=44, original_native_gate_calls_with_subject_inputs=8,
            ordinary_graph=dict(objects=7, records=20, relocations=7, exports=14, metadata_bytes=6624),
            actual_subject_calls=18849, actual_by_entry=result['execution']['actual_by_entry'],
            original_internal_complete_readback_calls=18849, independent_saved_replay_complete_calls=18849,
            saved_replay_additional_subject_calls=0, standalone_stack=bounds,
            original_owner_source_and_locks_preserved=True, original_other_six_objects_preserved=True,
            physical_ownership_qualified=False, alias_retirement_qualified=False, resident_fit_qualified=False,
            whole_image_stack_qualified=False, runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')
        write(output / 'report.json', receipt)
        print(json.dumps(receipt, sort_keys=True), flush=True)
    except BaseException as error:
        write(output / 'driver-failure.json', dict(schema=SCHEMA, status='FAIL', source_commit=args.expected_commit,
            error=repr(error), traceback=traceback.format_exc(), completed_command_records=records,
            partial_subject_reports_retained=True, full_campaign_qualified=False))
        raise


if __name__ == '__main__':
    main()
