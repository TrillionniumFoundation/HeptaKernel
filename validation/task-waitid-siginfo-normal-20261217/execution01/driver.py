"""Execute one published, ordinary-buffer formatter qualification.

This file is an execution input. Merely checking this file is not a native run.
"""
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import traceback

W = Path(__file__).resolve().parent
ROOT = W / 'source'
P = '/usr/bin/python3.12'
packet = json.loads((W / 'inputs.json').read_bytes())
BASE = Path(packet['original_component']['source_root'])
ORIGINAL_REPORT = Path(packet['original_component']['native_report']['path'])
EXPORT = 'native_task_waitid_siginfo_normal'


def identity(path):
    path = Path(path)
    details = path.lstat()
    assert stat.S_ISREG(details.st_mode) and not path.is_symlink(), str(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    with temporary.open('w') as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2) + '\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        details = path.lstat()
        assert not path.is_symlink(), str(path)
        if stat.S_ISDIR(details.st_mode):
            continue
        assert stat.S_ISREG(details.st_mode), str(path)
        result[str(path.relative_to(root))] = identity(path)
    return result


def matches(actual, expected):
    for name in ('bytes', 'sha256', 'git_blob'):
        if name in expected:
            assert actual[name] == expected[name], (actual['path'], name)


report = dict(
    schema='heptakernel.waitid-siginfo-normal-isolated-execution.v1', status='RUNNING',
    source_commit=packet['source_commit'], source_tree=packet['source_tree'],
    original_component_commit=packet['original_component']['commit'],
    source_kind='unchanged normal-component source copy plus six exact published formatter files',
    full_git_checkout=False, full_tree_executed=False, commands=[],
    actual_formatter_dependency_count=None, available_source_superset_count=196,
    available_superset_is_actual_dependency_count=False,
    runtime_qualified=False, default_waitid_qualified=False, default_x32_waitid_qualified=False,
    uid_authority_qualified=False, task_authority_qualified=False,
    usercopy_qualified=False, fault_behavior_qualified=False,
    optional_saved_linux_comparison_requested=False,
    original_step_entries_added=0, actual_wait_syscalls_added=0,
    actual_task_creations_added=0, actual_task_terminations_added=0,
    guest_executions=0, pinned_kernel_executed=False, full_linux_acceptance='HOLD')
save(W / 'summary.json', report)
started = time.monotonic()
before = None
base_before = None
original_before = None
dependencies = None


def run(name, argv, timeout):
    row = dict(name=name, argv=argv, timeout_seconds=timeout, status='STARTED')
    report['commands'].append(row)
    save(W / (name + '.command.json'), row)
    save(W / 'summary.json', report)
    print(json.dumps(dict(phase=name, event='start')), flush=True)
    tick = time.monotonic()
    try:
        with (W / (name + '.stdout')).open('xb') as out, (W / (name + '.stderr')).open('xb') as err:
            completed = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, timeout=timeout, check=False)
        row.update(status='RETURNED', exit_code=completed.returncode, timed_out=False)
    except BaseException as error:
        row.update(status='ERROR', error=repr(error), timed_out=isinstance(error, subprocess.TimeoutExpired))
        raise
    finally:
        row['duration_seconds'] = time.monotonic() - tick
        for stream in ('stdout', 'stderr'):
            path = W / (name + '.' + stream)
            if path.exists():
                row[stream] = identity(path)
        save(W / (name + '.status.json'), row)
        save(W / 'summary.json', report)
    print(json.dumps(dict(phase=name, event='complete', exit_code=row['exit_code'],
                         duration_seconds=row['duration_seconds'])), flush=True)
    assert row['exit_code'] == 0, (name, row)
    return row


def verify_source_rows(rows):
    assert set(rows) == set(dependencies)
    for name, row in rows.items():
        actual = identity(ROOT / name)
        assert Path(row['path']).resolve() == (ROOT / name).resolve(), name
        matches(actual, row)
        matches(actual, packet['available_source_superset'][name])
        assert actual['git_blob'] == packet['published_leaf_git'][name], name


try:
    assert sys.executable == P and sys.version_info[:2] == (3, 12) and __debug__
    assert not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site
    assert packet['publication_verified'] is True
    assert packet['optional_linux_comparison_report'] is None
    assert identity(P)['sha256'] == packet['python']['sha256']
    assert hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == packet['driver_sha256']
    before = inventory(ROOT)
    base_before = inventory(BASE)
    original_before = identity(ORIGINAL_REPORT)
    save(W / 'source-inputs-before.json', before)
    save(W / 'original-source-inputs-before.json', base_before)
    matches(original_before, packet['original_component']['native_report'])
    original_native = json.loads(ORIGINAL_REPORT.read_bytes())
    assert original_native['status'] == 'COMPILED'
    assert len(base_before) == packet['original_component']['file_count'] == 3050
    assert len(before) == 3056
    assert set(before) - set(base_before) == {row['path'] for row in packet['files']}
    assert set(base_before) - set(before) == set()
    for name, row in base_before.items():
        matches(before[name], row)
    for row in packet['files']:
        matches(identity(ROOT / row['path']), row)
    assert len(original_native['source_inputs']) == 190
    assert set(original_native['source_inputs']) == set(packet['original_component']['dependencies'])
    for name, row in original_native['source_inputs'].items():
        actual = identity(BASE / name)
        matches(actual, row)
        matches(actual, packet['original_component']['dependencies'][name])
        assert actual['git_blob'] == packet['published_leaf_git'][name], name
    for row in packet['compilers'].values():
        matches(identity(row['path']), row)

    # The real closure is discovered once for this preflight. Every frozen host
    # entry retains its own complete before-and-after source verification.
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
    native_module = importlib.import_module('task_waitid_siginfo_normal_build_support')
    assert Path(native_module.__file__).resolve() == (ROOT / 'tests/task_waitid_siginfo_normal_build_support.py').resolve()
    binding = native_module.source_binding()
    declared = native_module.source_paths()
    assert len(declared) == len(set(declared))
    dependencies = {}
    for path in declared:
        path = Path(path).resolve()
        assert path.is_relative_to(ROOT)
        name = str(path.relative_to(ROOT))
        assert name in packet['available_source_superset'], name
        actual = identity(path)
        matches(actual, packet['available_source_superset'][name])
        assert actual['git_blob'] == packet['published_leaf_git'][name], name
        dependencies[name] = actual
    assert {row['path'] for row in packet['files']} <= set(dependencies)
    save(W / 'actual-dependency-sources.json', dependencies)
    save(W / 'source-binding.json', binding)
    report.update(actual_formatter_dependency_count=len(dependencies),
                  actual_dependency_sources=identity(W / 'actual-dependency-sources.json'),
                  source_binding=identity(W / 'source-binding.json'),
                  all_discovered_dependency_sources_match_published_Git=True)
    save(W / 'summary.json', report)

    run('author-check', [P, '-I', '-S', '-B', str(ROOT / 'tools/author_task_waitid_siginfo_normal.py'),
                        '--check', str(ROOT / 'src/task_waitid_siginfo_normal.hepta')], 60)
    author = json.loads((W / 'author-check.stdout').read_bytes())
    assert author['status'] == 'SOURCE_REPRODUCTION_MATCH'
    assert author['compiler_executions'] == author['native_entries'] == author['linux_wait_syscalls'] == 0
    run('prepare', [P, '-I', '-S', '-B', str(ROOT / 'tests/test_task_waitid_siginfo_normal.py'),
                    '--prepare-only', '--output', str(W / 'prepare')], 600)
    prepared = json.loads((W / 'prepare/report.json').read_bytes())
    assert prepared['status'] == 'PREPARED' and prepared['source_binding'] == binding
    assert prepared['native_entry_attempts'] == prepared['native_entry_returns'] == prepared['compiler_invocations'] == 0
    assert prepared['planned_entries'] == 1400 and prepared['planned_categories'] == {'model': 1376, 'source-control': 24}
    assert prepared['planned_root_reuses'] == 480 and prepared['planned_control_compiler_invocations'] == 48
    assert prepared['external_saved_comparison'] is None
    verify_source_rows(prepared['source_inputs'])
    report['prepared_report'] = identity(W / 'prepare/report.json')
    save(W / 'summary.json', report)

    run('build', [P, '-I', '-S', '-B', str(ROOT / 'tests/task_waitid_siginfo_normal_build_support.py'),
                  '--core-compiler', packet['compilers']['core']['path'],
                  '--disjoint-compiler-dir', str(Path(packet['compilers']['disjoint']['path']).parent),
                  '--output', str(W / 'native')], 900)
    run('native-saved', [P, '-I', '-S', '-B', str(ROOT / 'tests/task_waitid_siginfo_normal_build_support.py'),
                         '--verify-only', str(W / 'native/report.json')], 600)
    native = json.loads((W / 'native/report.json').read_bytes())
    assert native['status'] == 'COMPILED' and native['binding'] == binding
    assert (native['native_object_count'], native['external_provider_count'], native['ordinary_export_count']) == (1, 0, 1)
    gate = native['graph']['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
    assert native['native_text_binding']['metadata']['bytes'] == 352
    assert native['caller']['empty_PATH_identical_compiles'] == 2
    assert set(native['stack']['exports']) == {EXPORT}
    measured = native['stack']['exports'][EXPORT]
    assert measured['with_one_call_return_bytes'] == measured['export_stack_bytes'] + 8
    assert measured['required_stack_bytes'] == 3 * measured['with_one_call_return_bytes'] + 4096
    assert native['stack']['required_stack_bytes'] == measured['required_stack_bytes']
    assert 0 < measured['required_stack_bytes'] <= native['stack']['fixed_stack_bytes'] == 65536
    assert native['compiler_qualification'] == original_native['compiler_qualification']
    for role, row in native['compilers'].items():
        matches(identity(row['path']), packet['compilers'][role])
    assert set(native['compilers']) == set(packet['compilers']) == {'core', 'disjoint'}
    verify_source_rows(native['source_inputs'])
    native_replay = json.loads((W / 'native-saved.stdout').read_bytes())
    assert native_replay['status'] == 'COMPILED'
    assert (native_replay['objects'], native_replay['records'], native_replay['relocations']) == (1, 1, 0)
    assert native_replay['required_stack_bytes'] == measured['required_stack_bytes']
    report.update(native_report=identity(W / 'native/report.json'),
                  measured_required_stack_bytes=measured['required_stack_bytes'],
                  measured_export_stack_bytes=measured['export_stack_bytes'],
                  object_sha256=native['caller']['object_sha256'],
                  text_sha256=native['caller']['text_sha256'], text_bytes=native['caller']['text_bytes'],
                  shared_library=native['shared_library'],
                  production_formatter_identical_compiler_invocations=2)
    save(W / 'summary.json', report)

    run('host', [P, '-I', '-S', '-B', str(ROOT / 'tests/test_task_waitid_siginfo_normal.py'),
                 '--native-report', str(W / 'native/report.json'), '--output', str(W / 'host')], 10800)
    run('saved', [P, '-I', '-S', '-B', str(ROOT / 'tests/test_task_waitid_siginfo_normal.py'),
                  '--verify-only', str(W / 'host/report.json')], 1800)
    host = json.loads((W / 'host/report.json').read_bytes())
    assert host['status'] == 'PASS'
    assert host['native_entry_attempts'] == host['native_entry_returns'] == host['verified_entries'] == 1400
    assert host['attempted_categories'] == host['returned_categories'] == host['verified_categories'] == {'model': 1376, 'source-control': 24}
    assert host['compiled_source_controls'] == host['rejected_source_controls'] == 24
    assert host['completed_control_compiler_invocations'] == 48
    assert host['actual_root_reuses'] == 480 and host['retained_root_allocations'] == 3720
    assert host['normal_linux_saved_comparison_qualified'] is False and host['external_saved_comparison'] is None
    assert host['source_binding'] == binding and host['original_native_stack'] == native['stack']
    assert host['original_native_text_binding'] == native['native_text_binding']
    verify_source_rows(host['source_inputs'])
    replay = json.loads((W / 'saved.stdout').read_bytes())
    assert replay == host['complete_readback']
    assert replay['status'] == 'SAVED_FORMATTER_OBSERVATIONS_VERIFIED'
    for name, expected in dict(complete_entries=1400, baseline_entries=1376, source_control_entries=24,
                               saved_linux_formatter_entries=0, actual_root_reuses=480,
                               destination_root_reuses_without_host_reset=160, explicit_read_input_refreshes=320,
                               distinct_allocations=3720, formatter_entries_added=0, compiler_invocations_added=0,
                               original_step_entries_added=0, linux_wait_syscalls_added=0, guest_executions=0).items():
        assert replay[name] == expected, name
    assert replay['normal_linux_saved_comparison_qualified'] is replay['pinned_kernel_executed'] is False
    assert replay['actual_linux_uname'] is None
    for result in (prepared, native, host):
        assert result['runtime_qualified'] is result['default_waitid_qualified'] is False
        assert result['usercopy_qualified'] is result['fault_behavior_qualified'] is result['uid_authority_qualified'] is False
        assert result['guest_executions'] == 0 and result['full_linux_acceptance'] == 'HOLD'
    for result in (prepared, host):
        assert result['original_step_entries_added'] == result['actual_wait_syscalls_added'] == result['actual_task_creations_added'] == 0
    report.update(status='NATIVE_FORMATTER_HOST_AND_SAVED_PASS', host_report=identity(W / 'host/report.json'),
                  actual_formatter_entry_attempts=1400, actual_formatter_entry_returns=1400,
                  verified_formatter_entries=1400, baseline_formatter_entries=1376,
                  compiled_control_formatter_entries=24, completed_control_formatter_compiler_invocations=48,
                  actual_root_reuses=480, destination_reuses_without_reset=160,
                  explicit_read_input_refreshes=320, retained_root_allocations=3720,
                  complete_readback=replay, native_objects=1, ordinary_exports=1,
                  abi_records=1, external_relocations=0, metadata_bytes=352,
                  all_consumed_sources_match_published_Git=True,
                  production_and_control_compiles_exclude_admission_tool_compilations=True)
except BaseException as error:
    report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    traceback.print_exc()
finally:
    launched = any(row['name'] == 'host' for row in report['commands'])
    if not launched:
        observed = dict(status='NOT_STARTED', attempts=0, returns=0, verified=0,
                        compiled_source_controls=0, completed_control_compiler_invocations=0)
    else:
        try:
            partial = json.loads((W / 'host/report.json').read_bytes())
            counts = [partial[name] for name in ('native_entry_attempts', 'native_entry_returns', 'verified_entries')]
            assert all(type(value) is int for value in counts) and 0 <= counts[2] <= counts[1] <= counts[0]
            observed = dict(status=partial['status'], attempts=counts[0], returns=counts[1], verified=counts[2],
                            compiled_source_controls=partial['compiled_source_controls'],
                            completed_control_compiler_invocations=partial['completed_control_compiler_invocations'],
                            report=identity(W / 'host/report.json'))
        except BaseException as error:
            observed = dict(status='UNOBSERVED', attempts=None, returns=None, verified=None, error=repr(error))
    report['actual_host_observation'] = observed
    finalization_errors = []
    for label, root, previous in (('source', ROOT, before), ('original-source', BASE, base_before)):
        try:
            current = inventory(root)
            save(W / (label + '-inputs-after.json'), current)
            same = previous is not None and current == previous
            report[label.replace('-', '_') + '_files_unchanged'] = same
            report[label.replace('-', '_') + '_file_count'] = len(current)
            if not same:
                finalization_errors.append(label + ' before/after identity mismatch or missing before snapshot')
        except BaseException as error:
            finalization_errors.append(label + ': ' + repr(error))
    try:
        current_original = identity(ORIGINAL_REPORT)
        report['original_native_report_unchanged'] = original_before is not None and current_original == original_before
        if not report['original_native_report_unchanged']:
            finalization_errors.append('original normal native report changed or missing before identity')
    except BaseException as error:
        finalization_errors.append('original normal native report: ' + repr(error))
    if finalization_errors:
        report['status'] = 'FAIL'
        report['finalization_errors'] = finalization_errors
    report['duration_seconds'] = time.monotonic() - started
    save(W / 'summary.json', report)
    print(json.dumps(report, sort_keys=True), flush=True)

raise SystemExit(0 if report['status'] == 'NATIVE_FORMATTER_HOST_AND_SAVED_PASS' else 1)
