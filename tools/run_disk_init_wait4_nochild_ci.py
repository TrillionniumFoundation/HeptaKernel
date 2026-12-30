#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce original compilers, runtime101, and the separate wait4 candidate.

Every kernel producer and saved verifier runs through its unchanged isolated
CLI. A successful run covers the specified 102-object candidate campaign; the
original complete default test matrix and default promotion remain separate.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 CI requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import run_disk_init_getcwd_owned_current_stat_ci as common

require, identity, read_json, save = common.require, common.identity, common.read_json, common.save
SCHEMA = 'heptakernel.disk-init-wait4-nochild-cold-ci.v1'
CLOSURE = ROOT / 'compatibility/disk-init-wait4-nochild-default101-source-closure.json'
CLOSURE_SHA = 'aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6'
FROZEN_COMPILER_PROFILES = ('views', 'subviews', 'disjoint')
# Current Make and Python import-discovery helpers can evolve independently
# of the original runtime101 producer domain. Each retained original is still
# checked against the unchanged 554-file closure, never a replacement pin.
FROZEN_SOURCE_FIXTURES = {
    'tools/disk_init_runtime.mk': 'tests/fixtures/disk_init_wait4_nochild_original_runtime.mk',
    'tests/disk_init_callback_finish_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_callback_finish_build_support.py.txt',
    'tests/disk_init_callback_observe_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_callback_observe_build_support.py.txt',
    'tests/disk_init_device_prepare_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_device_prepare_build_support.py.txt',
    'tests/disk_init_exit_publish_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_exit_publish_build_support.py.txt',
    'tests/disk_init_fault_publish_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_fault_publish_build_support.py.txt',
    'tests/disk_init_import_prepare_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_import_prepare_build_support.py.txt',
    'tests/disk_init_paging_start_build_support.py':
        'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_paging_start_build_support.py.txt',
}
# The original observer resolves this stimulus relative to the frozen root.
# It is an input to guest program authorship, not one of runtime101's 554
# producer inputs. Keep that domain and its closure digest unchanged.
GUEST_FIXTURE_COMMIT = '0956416dfd9789696ed1ccac06ba23f29cd96f2f'
GUEST_FIXTURES = {
    'tests/fixtures/x86_ext2_vfs_bridge.S': dict(
        bytes=19474,
        sha256='84fe5800c5a4f7f39bf0941c641848bfd12ff26df4be77501760b8a5c360ea0d',
        gitblob='e52a26f4cd89d33493965c9c0e0315ed1d7c9528'),
}
SOURCE_CHECKS = (
    'tools/author_disk_init_wait4_nochild_frame.py',
    'tests/test_disk_init_wait4_nochild_frame.py',
    'tests/test_disk_init_wait4_nochild_integration_sources.py',
    'tests/test_disk_init_wait4_nochild_guest_journal.py',
    'tests/test_disk_init_wait4_nochild_guest_sources.py',
    'tests/test_disk_init_wait4_nochild_guest_readback.py',
    'tests/test_disk_init_wait4_nochild_routing.py',
    'tests/test_disk_init_wait4_nochild_tool_environment.py',
    'tests/test_disk_init_wait4_nochild_tool_qualification.py',
)


def frozen_source_path(name):
    relative = Path(name)
    require(not relative.is_absolute() and '..' not in relative.parts and relative.as_posix() == name,
            'Baseline source path escaped')
    return ROOT / FROZEN_SOURCE_FIXTURES.get(name, name)


def frozen_baseline(destination):
    """Copy the byte-pinned 554-file domain before importing its original owner."""
    require(hashlib.sha256(CLOSURE.read_bytes()).hexdigest() == CLOSURE_SHA, 'Baseline closure changed')
    closure = read_json(CLOSURE)
    require(closure['source_count'] == len(closure['files']) == 554, 'Baseline source count differs')
    records = {}
    for name, row in closure['files'].items():
        current = identity(frozen_source_path(name))
        require({key: current[key] for key in ('bytes', 'sha256')} == row, 'Baseline source changed: ' + name)
        records[name] = current
    destination.mkdir(parents=True, exist_ok=False)
    for name, row in records.items():
        path = destination / name; path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(row['path'], path); path.chmod(Path(row['path']).stat().st_mode & 0o777)
        observed = identity(path)
        require({key: observed[key] for key in ('bytes', 'sha256')} == closure['files'][name],
                'Baseline copy changed: ' + name)
    return records


def materialize_guest_fixtures(destination):
    """Copy separately pinned observer data without enlarging runtime101's domain."""
    destination = Path(destination)
    require(destination.is_dir() and destination.resolve() == destination,
            'Guest fixture destination must be the existing canonical baseline')
    require(not set(GUEST_FIXTURES) & set(read_json(CLOSURE)['files']),
            'Guest fixture overlaps the original runtime source domain')
    sources, payloads = {}, {}
    for name, pin in GUEST_FIXTURES.items():
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts and relative.as_posix() == name,
                'Guest fixture path escaped')
        source = ROOT / relative; row = identity(source); data = source.read_bytes()
        require(len(data) == pin['bytes'] == row['bytes'] and
                hashlib.sha256(data).hexdigest() == pin['sha256'] == row['sha256'] and
                hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == pin['gitblob'],
                'Guest fixture source changed: ' + name)
        target = destination / relative
        require(not target.exists() and not target.is_symlink(), 'Guest fixture destination already exists: ' + name)
        sources[name] = row; payloads[name] = data
    copied = {}
    for name, data in payloads.items():
        target = destination / name; target.parent.mkdir(parents=True, exist_ok=True)
        require(target.resolve() == target, 'Guest fixture destination escaped')
        with target.open('xb') as stream:
            stream.write(data)
        target.chmod(Path(sources[name]['path']).stat().st_mode & 0o777)
        observed = identity(target)
        require({key: observed[key] for key in ('bytes', 'sha256')} ==
                {key: GUEST_FIXTURES[name][key] for key in ('bytes', 'sha256')},
                'Guest fixture copy changed: ' + name)
        copied[name] = observed
    common.unchanged(sources)
    return dict(source_commit=GUEST_FIXTURE_COMMIT, source_inputs=sources, materialized_files=copied,
                original_runtime_source_count=554, guest_executions=0)


def compiler_flags(output):
    directories = common.compiler_paths(output); arguments = []
    for name, flag in common.COMPILER_FLAGS.items():
        value = common.compiler_binary(name, directories[name]) if name == 'core' else directories[name]
        arguments.extend(('--' + flag, value))
    return arguments


def execution_plan(output, core_root, kernel_root):
    output = Path(output); rows = common.bootstrap_plan(ROOT, output, core_root, kernel_root)
    baseline = output / 'baseline-repository'
    # These original producers enumerate compatibility/*toolchain-lock.json.
    # Their source reports must be created in the same pinned domain that
    # validates them in runtime101, without adding newer locks to that domain.
    for row in rows:
        if row['profile'] in FROZEN_COMPILER_PROFILES:
            relative = Path(row['argv'][4]).relative_to(ROOT)
            row['argv'][4] = str(baseline / relative)
    def add(name, script, *arguments, timeout=3600):
        rows.append(dict(name=name, argv=common.command(ROOT / script, *arguments), timeout_seconds=timeout))
    add('compile-frame', 'tests/disk_init_wait4_nochild_frame_build_support.py',
        '--user-views-compiler-dir', common.compiler_paths(output)['user-views'], '--output', output / 'frame')
    add('verify-frame', 'tests/disk_init_wait4_nochild_frame_build_support.py',
        '--verify-report', output / 'frame/report.json')
    rows.append(dict(name='build-original101', timeout_seconds=9000,
        argv=common.command(baseline / 'tools/build_disk_init_runtime.py',
                            *compiler_flags(output), '--output', output / 'original101')))
    add('link-candidate102', 'tools/build_disk_init_wait4_nochild_runtime.py',
        '--baseline-repository', baseline, '--baseline-runtime-report', output / 'original101/report.json',
        '--candidate-report', output / 'frame/report.json', '--output', output / 'image', timeout=7200)
    add('verify-candidate102', 'tools/build_disk_init_wait4_nochild_runtime.py',
        '--verify-report', output / 'image/report.json', timeout=7200)
    add('host', 'tests/test_disk_init_wait4_nochild_native.py',
        '--image-report', output / 'image/report.json', '--output', output / 'host', timeout=7200)
    add('host-readback', 'tests/test_disk_init_wait4_nochild_native.py',
        '--verify-report', output / 'host/report.json', timeout=7200)
    add('guest', 'tests/test_disk_init_wait4_nochild_guest.py',
        '--image-report', output / 'image/report.json',
        '--qemu', output / 'qemu/runtime/run-qemu',
        '--qemu-binary', output / 'qemu/runtime/usr/bin/qemu-system-x86_64',
        '--tool-qualification', output / 'qualified-tools/report.json',
        '--output', output / 'guest', timeout=7200)
    add('guest-readback', 'tests/test_disk_init_wait4_nochild_guest.py',
        '--verify-report', output / 'guest/report.json', '--output', output / 'guest-readback', timeout=7200)
    return rows


def exact(document, key, value):
    actual = document[key]
    require(type(actual) is type(value) and actual == value, 'Result field differs: ' + key)


def result_counts(original, frame, image, host, host_replay, guest, guest_replay):
    exact(original, 'status', 'BUILT'); exact(original, 'native_linked_object_count', 101)
    require(len(original['source_inputs']) == 554, 'Original runtime source domain differs')
    exact(frame, 'status', 'COMPILED')
    for key, value in dict(status='LINKED', preserved_object_count=101, appended_object_count=1,
                           linked_object_count=102, default_runtime_integrated=False).items():
        exact(image, key, value)
    for key, value in dict(status='PASS', wait4_oracle_calls=2380, differential_pairs=484,
            native_calls_attempted=3348, native_calls_completed=3348, guest_executions=0,
            default_runtime_integrated=False, providers_replaced=False).items():
        exact(host, key, value)
    for key, value in dict(status='READBACK_PASS', observed_native_calls=3348,
            observed_wait4_calls=2380, observed_differential_pairs=484, new_native_calls=0,
            guest_executions=0).items():
        exact(host_replay, key, value)
    for key, value in dict(status='PASS', guest_boots_completed=41, actual_qemu_runs_completed=41,
            actual_wait4_syscalls=212, new_wait4_guest_boots=7, retained_regression_guest_boots=34,
            actual_component_host_calls=0, hia_compiler_invocations=0,
            default_runtime_integrated=False, original_main_test_matrix_executed=False,
            fork_child_scheduler_qualified=False, child_reaping_executed=False,
            all_observed_guests_bound_to_new_102_image=True).items():
        exact(guest, key, value)
    for key, value in dict(status='READBACK_PASS', observed_guest_boots=41,
            observed_actual_wait4_syscalls=212, new_guest_boots=0,
            new_component_calls=0, new_hia_compiles=0).items():
        exact(guest_replay, key, value)
    for observed, saved in (('observed_actual_syscalls', 'actual_syscalls'),
                             ('observed_completed_returns', 'completed_returns')):
        require(type(guest[saved]) is int and guest[saved] >= 212, 'Guest count differs')
        exact(guest_replay, observed, guest[saved])
    for document in (image, host, guest):
        exact(document, 'full_linux_acceptance', 'HOLD')
    return dict(native_calls=3348, wait4_oracle_calls=2380, actual_differential_pairs=484,
                actual_guest_boots=41, actual_guest_wait4_syscalls=212,
                actual_guest_syscalls=guest['actual_syscalls'],
                actual_guest_completed_returns=guest['completed_returns'],
                replay_added_native_calls=0, replay_added_guest_boots=0)


def run(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='RUNNING', output=str(output), commands=[],
                  all_attempts_exact_execution_totals=None, default_runtime_integrated=False,
                  original_main_test_matrix_executed=False, full_linux_acceptance='HOLD')
    old_tmp = os.environ.get('TMPDIR'); temporary = output / 'temporary'; temporary.mkdir()
    os.environ['TMPDIR'] = str(temporary)
    deadline = time.monotonic() + 330 * 60
    def stage(name, argv, timeout=3600):
        try:
            row = common.run_logged(name, argv, output / 'commands' / name, ROOT, timeout, deadline=deadline)
        except common.StageFailed as error:
            report['commands'].append(error.row); save(output / 'report.json', report); raise
        report['commands'].append(row); save(output / 'report.json', report)
        return row
    try:
        save(output / 'report.json', report)
        for root, expected in ((args.core_root.resolve(), common.CORE_COMMIT),
                                (args.kernel_root.resolve(), common.KERNEL_COMMIT)):
            actual = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
            require(actual == expected, 'Upstream compiler commit differs')
            subprocess.run(['git', '-C', str(root), 'diff', '--exit-code'], check=True)
            subprocess.run(['git', '-C', str(root), 'diff', '--cached', '--exit-code'], check=True)
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        require(commit == os.environ.get('GITHUB_SHA', commit), 'Workflow source commit differs')
        subprocess.run(['git', 'diff', '--exit-code'], cwd=ROOT, check=True)
        subprocess.run(['git', 'diff', '--cached', '--exit-code'], cwd=ROOT, check=True)
        plan = execution_plan(output, args.core_root.resolve(), args.kernel_root.resolve())
        source_paths = {Path(__file__).resolve(), Path(common.__file__).resolve(), CLOSURE,
            ROOT / '.github/workflows/disk-init-wait4-nochild-runtime.yml',
            ROOT / 'tools/runtime_build_processes.py', ROOT / 'tools/bootstrap_hia_kernel.py',
            ROOT / 'tools/archive_qualified_qemu.py', ROOT / 'tools/qualify_disk_init_wait4_nochild_tools.py',
            ROOT / 'tests/test_disk_init_wait4_nochild_ci.py',
            ROOT / 'tests/disk_init_wait4_nochild_guest_sources.py',
            ROOT / 'tests/disk_init_wait4_owned_caller_support.py',
            ROOT / 'tools/run_disk_init_wait4_owned_callers.py',
            *(ROOT / name for name in FROZEN_SOURCE_FIXTURES.values()),
            *(ROOT / name for name in GUEST_FIXTURES),
            *(ROOT / name for name in SOURCE_CHECKS),
            *(ROOT / 'compatibility' / name for name in common.LOCKS.values())}
        baseline = output / 'baseline-repository'
        for row in plan:
            if row['name'] == 'build-original101':
                continue
            path = Path(row['argv'][4])
            # Bind the repository original; the frozen copy is separately
            # verified against the unchanged 554-file closure below.
            source_paths.add(ROOT / path.relative_to(baseline)
                             if path.is_relative_to(baseline) else path)
        sources = {str(path): identity(path) for path in sorted(source_paths)}
        report.update(source_commit=commit, core_commit=common.CORE_COMMIT, kernel_commit=common.KERNEL_COMMIT,
                      source_inputs=sources, plan=plan)
        report['baseline_sources'] = frozen_baseline(output / 'baseline-repository')
        report['guest_fixture_materialization'] = materialize_guest_fixtures(baseline)
        for path in source_paths:
            target = output / 'ci-inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(path, target)
        save(output / 'report.json', report)
        for index, script in enumerate(SOURCE_CHECKS):
            stage('source-' + str(index), common.command(ROOT / script))
        stage('capture-qemu', common.command(ROOT / 'tools/archive_qualified_qemu.py', '--output', output / 'qemu'))
        stage('qualify-tools', common.command(ROOT / 'tools/qualify_disk_init_wait4_nochild_tools.py',
            '--qemu-runtime', output / 'qemu/runtime', '--qemu-receipt', output / 'qemu/receipt.json',
            '--output', output / 'qualified-tools'))
        for row in plan:
            stage(row['name'], row['argv'], row['timeout_seconds'])
        reports = {name: read_json(output / name / 'report.json')
                   for name in ('original101', 'frame', 'image', 'host', 'guest', 'guest-readback')}
        replay = common.last_json(output / 'commands/host-readback/stdout')
        counts = result_counts(reports['original101'], reports['frame'], reports['image'],
                               reports['host'], replay, reports['guest'], reports['guest-readback'])
        identities = {name: identity(output / name / 'report.json') for name in reports}
        require(reports['image']['inputs'] == dict(original=identities['original101'], candidate=identities['frame']),
                'Candidate inputs are not this run')
        require(reports['host']['image_report'] == reports['guest']['image_report'] == identities['image'],
                'Host or guest used another candidate image')
        require(replay['report'] == identities['host'] and
                reports['guest-readback']['report'] == identities['guest'], 'Readback used another run')
        common.unchanged(sources); common.unchanged(report['baseline_sources'])
        common.unchanged(report['guest_fixture_materialization']['materialized_files'])
        report.update(status='PASS_EXECUTED_AND_REPLAYED', reports=identities,
                      observed_counts=counts, complete_sources_reread=True,
                      original_compiler_profiles_reproduced=13)
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        save(output / 'report.json', report)
        if old_tmp is None:
            os.environ.pop('TMPDIR', None)
        else:
            os.environ['TMPDIR'] = old_tmp


def pack(output, archive):
    output, archive = Path(output).resolve(), Path(archive).resolve()
    require(output.is_dir() and not archive.exists() and not archive.is_relative_to(output),
            'Use a fresh archive outside the retained run')
    archive.parent.mkdir(parents=True, exist_ok=True)
    receipt_path = archive.with_suffix(archive.suffix + '.json')
    require(not receipt_path.exists(), 'Archive receipt already exists')
    result = dict(schema=SCHEMA + '.archive', status='FAIL', new_native_calls=0, new_guest_boots=0)
    try:
        observed = read_json(output / 'report.json'); rows = common.tree_entries(output)
        manifest = dict(schema=SCHEMA + '.manifest', original_run_status=observed.get('status'),
            canonical_output=str(output), members=rows, receipt_paths_rewritten=False,
            restore_note='Restore at the original canonical paths, including recorded repository/tool paths; '
                         'run the original saved verifiers. Archival does not qualify the run.')
        raw = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
        partial = archive.with_suffix(archive.suffix + '.partial')
        require(not partial.exists(), 'Archive partial already exists')
        with tarfile.open(partial, 'w:gz', compresslevel=6) as tar:
            item = tarfile.TarInfo('manifest.json'); item.mode = 0o644; item.size = len(raw)
            tar.addfile(item, io.BytesIO(raw))
            for row in rows:
                item = tarfile.TarInfo('payload/' + row['path']); item.mode = row['mode']
                if row['kind'] == 'file':
                    item.size = row['bytes']
                    with (output / row['path']).open('rb') as stream:
                        tar.addfile(item, stream)
                elif row['kind'] == 'directory':
                    item.type = tarfile.DIRTYPE; tar.addfile(item)
                else:
                    item.type = tarfile.SYMTYPE; item.linkname = row['target']; tar.addfile(item)
        expected = {'payload/' + row['path']: row for row in rows}; seen = set()
        with tarfile.open(partial, 'r|gz') as tar:
            for member in tar:
                path = PurePosixPath(member.name)
                require(not path.is_absolute() and '..' not in path.parts and member.name not in seen,
                        'Unsafe or duplicate archive member')
                seen.add(member.name)
                if member.name == 'manifest.json':
                    require(member.isfile() and tar.extractfile(member).read() == raw, 'Manifest differs'); continue
                require(member.name in expected, 'Unexpected archive member'); row = expected[member.name]
                require(member.mode == row['mode'], 'Archive mode differs')
                if row['kind'] == 'file':
                    require(member.isfile() and member.size == row['bytes'], 'Archive file differs')
                    digest = hashlib.sha256()
                    with tar.extractfile(member) as stream:
                        for block in iter(lambda: stream.read(1024 * 1024), b''):
                            digest.update(block)
                    require(digest.hexdigest() == row['sha256'], 'Archive bytes differ')
                elif row['kind'] == 'directory':
                    require(member.isdir(), 'Archive directory differs')
                else:
                    require(member.issym() and member.linkname == row['target'], 'Archive link differs')
        require(seen == set(expected) | {'manifest.json'}, 'Archive inventory differs')
        require(common.tree_entries(output) == rows, 'Run changed during archival')
        partial.replace(archive)
        result.update(status='PASS', original_run_status=observed.get('status'), archive=identity(archive),
                      manifest_sha256=hashlib.sha256(raw).hexdigest(), members=len(seen),
                      complete_hash_size_mode_and_link_readback=True)
        return result
    except BaseException as error:
        result['error'] = repr(error); raise
    finally:
        save(receipt_path, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    execute = sub.add_parser('run')
    execute.add_argument('--output', type=Path, required=True)
    execute.add_argument('--core-root', type=Path, required=True)
    execute.add_argument('--kernel-root', type=Path, required=True)
    retain = sub.add_parser('pack')
    retain.add_argument('--output', type=Path, required=True)
    retain.add_argument('--archive', type=Path, required=True)
    args = parser.parse_args()
    result = run(args) if args.action == 'run' else pack(args.output, args.archive)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
