#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded observer failure controls; never load/call HIA or a Linux oracle.

The two C programs include the full original/fixed transport and pinned original
Linux headers. Their selected pointer is an independently owned nonreturning
stub. Python controls execute exact AST-extracted run helpers with stdlib-only
child processes; terminal-count records are explicitly synthetic metadata.
"""
from __future__ import annotations
import argparse
import ast
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import sys
import textwrap
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Observer failure controls require assertions')

PINS = {
    'before_c': '68d12b341c9719455ace25a84065b183557a8853ece740058086776de2fdc2e1',
    'after_c': '1a67126d63b35c36166428c4295c0ac5e94174e3e5290835a5f64757065a630f',
    'before_python': 'd7177e241736823160ba585a268eaa1ea41ee795b65375eceabe5aad9cf18ffe',
    'after_python': 'd2a770a50be34790c9c1e7612809cb2554427561a350225d1dd64a31cf7f69c3',
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                git_sha1=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
                mode=stat.S_IMODE(path.stat().st_mode))

def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')

def literal(source, name):
    tree = ast.parse(source)
    matches = [node for node in tree.body if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == name
                       for target in node.targets)]
    assert len(matches) == 1, name
    return ast.literal_eval(matches[0].value)

def retain(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    before = identity(source)
    with destination.open('xb') as stream:
        stream.write(Path(source).read_bytes())
    os.chmod(destination, before['mode'])
    after = identity(destination)
    assert all(before[key] == after[key] for key in ('bytes', 'sha256', 'git_sha1', 'mode'))
    return dict(original=before, retained=after)

def helper_control(source, version, label, command, output):
    """Run the exact nested helper, not the full subject driver."""
    output.mkdir()
    source_tree = ast.parse(source)
    mains = [node for node in source_tree.body
             if isinstance(node, ast.FunctionDef) and node.name == 'main']
    assert len(mains) == 1
    runs = [node for node in mains[0].body
            if isinstance(node, ast.FunctionDef) and node.name == 'run']
    assert len(runs) == 1
    run_node = runs[0]
    helpers = [node for node in source_tree.body if isinstance(node, ast.FunctionDef)
               and node.name in ('sha', 'identity')]
    assert len(helpers) == 2
    extracted = '\n'.join(source.splitlines()[run_node.lineno - 1:run_node.end_lineno]) + '\n'
    (output / 'exact-run-helper.py.txt').write_text(extracted)
    report = dict(commands=[], native_call_count_known=True,
                  native_subject_calls=0, native_reference_calls=0,
                  reference_c_compiler_invocations=0)
    snapshots = []
    def snapshot():
        snapshots.append(copy.deepcopy(report))
        write_json(output / 'helper-report.json', report)
        write_json(output / 'snapshots.json', snapshots)
    namespace = dict(Path=Path, hashlib=hashlib, stat=stat, os=os, signal=signal,
                     subprocess=subprocess, time=time, ROOT=output, output=output,
                     report=report, snapshot=snapshot)
    module = ast.Module(body=copy.deepcopy(helpers + [run_node]), type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), '<exact-extracted-driver-helper>', 'exec'), namespace)
    error = None
    try:
        namespace['run']('native-worker', command, timeout=5, check=False)
    except FileNotFoundError as failure:
        error = dict(type=type(failure).__name__, errno=failure.errno)
    row = report['commands'][0]
    if label == 'launch-missing':
        assert error is not None and error['errno'] == errno.ENOENT
        assert row['started'] is False
        assert report['native_call_count_known'] is True
        assert report['native_subject_calls'] == report['native_reference_calls'] == 0
    else:
        assert error is None and row['started'] is True
        assert row['exit_code'] == (126 if label == 'terminal-missing-exit126' else 0)
        assert row['timed_out'] is False and row['process_group_stopped'] is True
        assert report['native_call_count_known'] is False
        assert not (output / 'worker-result.json').exists()
        if version == 'before':
            assert report['native_subject_calls'] == report['native_reference_calls'] == 0
        else:
            assert report['native_subject_calls'] is None and report['native_reference_calls'] is None
            assert report['native_execution_outcome'] == 'UNKNOWN_UNTIL_WORKER_TERMINAL_RECORD'
            started_snapshots = [item for item in snapshots if item['commands'][0]['started']]
            assert started_snapshots
            assert all(item['native_subject_calls'] is None and item['native_reference_calls'] is None
                       and item['native_call_count_known'] is False for item in started_snapshots)
    return dict(version=version, case=label, source_helper=identity(output / 'exact-run-helper.py.txt'),
                result=copy.deepcopy(report), expected_launch_error=error,
                actual_stdlib_child_started=row['started'], no_subject_driver_run=True)

def terminal_metadata_controls(source, output):
    marker = "            report['native_call_count_known'] = execution['native_call_count_known']"
    end_marker = "            report['behavioral_mismatch'] = execution['behavioral_mismatch']"
    assert source.count(marker) == source.count(end_marker) == 1
    start = source.index(marker)
    end = source.index(end_marker, start)
    exact = source[start:end]
    (output / 'exact-terminal-count-block.py.txt').write_text(exact)
    code = compile(textwrap.dedent(exact), '<exact-terminal-count-block>', 'exec')
    cases = [
        dict(label='known-pass-synthetic', execution=dict(native_call_count_known=True,
             native_subject_calls=7, native_reference_calls=11, status='PASS')),
        dict(label='known-fail-synthetic', execution=dict(native_call_count_known=True,
             native_subject_calls=2, native_reference_calls=2, status='FAIL')),
        dict(label='unknown-partial-synthetic', execution=dict(native_call_count_known=False,
             native_subject_calls=17, native_reference_calls=19, status='FAIL')),
    ]
    observations = []
    for case in cases:
        report = dict(native_call_count_known=False, native_subject_calls=None,
                      native_reference_calls=None,
                      native_execution_outcome='UNKNOWN_UNTIL_WORKER_TERMINAL_RECORD')
        execution = copy.deepcopy(case['execution'])
        exec(code, dict(report=report, execution=execution))
        if execution['native_call_count_known']:
            assert report['native_subject_calls'] == execution['native_subject_calls']
            assert report['native_reference_calls'] == execution['native_reference_calls']
            assert 'partial_completed_subject_returns' not in report
        else:
            assert report['native_subject_calls'] is None and report['native_reference_calls'] is None
            assert report['partial_completed_subject_returns'] == execution['native_subject_calls']
            assert report['partial_completed_reference_returns'] == execution['native_reference_calls']
        assert report['native_execution_outcome'] == execution['status']
        observations.append(dict(**case, actual_state=report, synthetic_metadata_only=True))
    write_json(output / 'terminal-metadata-controls.json', observations)
    return observations

def main():
    parser = argparse.ArgumentParser()
    for name in ('before-c', 'after-c', 'before-python', 'after-python',
                 'linux-reference', 'harness', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.atomic64-core-observer-failure-controls.v1',
                  status='RUNNING', host=dict(platform=platform.platform(), machine=platform.machine()),
                  observer_c_compilations=0, observer_program_executions=0,
                  stdlib_child_process_executions=0, hia_compiler_invocations=0,
                  hia_subject_calls=0, linux_oracle_calls=0, guest_executions=0,
                  new_linux_functional_qualification=False,
                  scope='Observer failure handling only; no HIA library or Linux oracle invocation',
                  commands=[], inputs={})
    def snapshot():
        write_json(output / 'report.json', report)
    def command(label, argv, timeout, kind):
        row = dict(label=label, argv=list(map(str, argv)), started=False,
                   timeout_seconds=timeout, exit_code=None, timed_out=False, cwd=str(output))
        report['commands'].append(row)
        snapshot()
        process = subprocess.Popen(row['argv'], cwd=output, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
        row['started'] = True
        report[kind] += 1
        snapshot()
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            row['timed_out'] = True
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=5)
        row['exit_code'] = process.returncode
        for name, raw in (('stdout', stdout), ('stderr', stderr)):
            path = output / (label + '.' + name)
            path.write_bytes(raw)
            row[name] = identity(path)
        snapshot()
        assert not row['timed_out'], row
        return row, stdout, stderr
    snapshot()
    try:
        report['runner'] = identity(__file__)
        for name, digest in PINS.items():
            path = getattr(args, name)
            assert identity(path)['sha256'] == digest, (name, identity(path))
            suffix = '.c' if name.endswith('_c') else '.py'
            report['inputs'][name] = retain(path, output / 'inputs' / (name + suffix))
        before_python = Path(report['inputs']['before_python']['retained']['path']).read_text()
        after_python = Path(report['inputs']['after_python']['retained']['path']).read_text()
        before_headers = literal(before_python, 'HEADERS')
        assert before_headers == literal(after_python, 'HEADERS')
        shims = literal(before_python, 'SHIMS')
        assert shims == literal(after_python, 'SHIMS')
        headers = output / 'inputs' / 'linux-reference'
        shim_root = output / 'inputs' / 'host-transport'
        report['original_linux_headers'] = {}
        for relative, (package, digest) in before_headers.items():
            path = args.linux_reference / relative
            assert identity(path)['sha256'] == digest, relative
            report['original_linux_headers'][relative] = retain(path, headers / relative)
            report['original_linux_headers'][relative]['original_package'] = package
        report['unchanged_host_transport'] = {}
        for relative, source in shims.items():
            path = shim_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
            report['unchanged_host_transport'][relative] = identity(path)
        report['harness'] = retain(args.harness, output / 'inputs' / 'pthread_join_fault.c')
        cc = shutil.which('cc')
        assert cc, 'host C compiler unavailable'
        report['host_c_compiler'] = identity(cc)
        report['fault_processes'] = []
        for version, expected_exit, expected_joins in (('before', 7, 8), ('after', 126, 1)):
            source = report['inputs'][version + '_c']['retained']['path']
            executable = output / ('observer-' + version)
            argv = [cc, '-std=gnu11', '-O2', '-fwrapv', '-fno-strict-aliasing',
                    '-fno-ipa-icf', '-pthread', '-Wall', '-Wextra', '-Werror',
                    '-I' + str(shim_root), '-I' + str(headers / 'arch/x86/include'),
                    '-I' + str(headers / 'include'), '-DHK_TRANSPORT_SOURCE="' + source + '"',
                    report['harness']['retained']['path'], '-Wl,--wrap=pthread_join',
                    '-o', str(executable)]
            compiled, _, _ = command('compile-' + version, argv, 30, 'observer_c_compilations')
            assert compiled['exit_code'] == 0, compiled
            report[version + '_observer_executable'] = identity(executable)
            launched, stdout, stderr = command('run-' + version, [str(executable)], 5,
                                               'observer_program_executions')
            assert launched['exit_code'] == expected_exit, launched
            expected_stderr = ''.join(
                'FAULT_INJECTED join_attempt=%d alive_stub_threads=8 returned_stub_calls=0 join_errno=%d\n'
                % (index, errno.EINVAL) for index in range(1, expected_joins + 1)).encode()
            assert stderr == expected_stderr, (stderr, expected_stderr)
            expected_stdout = (('RETURNED_WITH_LIVE_WORKERS result=%d alive_stub_threads=8 '
                                'join_attempts=8 returned_stub_calls=0\n') % errno.EINVAL).encode()
            assert stdout == (expected_stdout if version == 'before' else b''), stdout
            report['fault_processes'].append(dict(
                version=version, actual_exit_code=launched['exit_code'],
                real_pthread_workers_in_nonreturning_stub=8,
                selected_stub_calls_returned=0, injected_join_errors=expected_joins,
                returned_past_launch_with_live_threads=version == 'before',
                hia_subject_calls=0, linux_oracle_calls=0))
        python_root = output / 'python-controls'
        python_root.mkdir()
        report['python_helper_controls'] = []
        for version, source, label in (
            ('before', before_python, 'terminal-missing-exit126'),
            ('after', after_python, 'terminal-missing-exit126'),
            ('after', after_python, 'terminal-missing-exit0'),
            ('after', after_python, 'launch-missing'),
        ):
            folder = python_root / (version + '-' + label)
            child = ([str(output / 'absent-executable')] if label == 'launch-missing' else
                     [sys.executable, '-c', 'import os; os._exit(%d)' %
                      (126 if label == 'terminal-missing-exit126' else 0)])
            observation = helper_control(source, version, label, child, folder)
            report['stdlib_child_process_executions'] += int(observation['actual_stdlib_child_started'])
            report['python_helper_controls'].append(observation)
            snapshot()
        report['terminal_metadata_controls'] = terminal_metadata_controls(after_python, python_root)
        for name, item in report['inputs'].items():
            assert identity(item['original']['path']) == item['original']
            assert identity(item['retained']['path']) == item['retained']
        for item in report['original_linux_headers'].values():
            assert identity(item['original']['path']) == item['original']
            assert identity(item['retained']['path']) == item['retained']
        assert report['observer_c_compilations'] == report['observer_program_executions'] == 2
        assert report['stdlib_child_process_executions'] == 3
        report['final_input_readback_completed'] = True
        report['status'] = 'PASS'
    except BaseException as error:
        report['status'] = 'FAIL'
        report['error'] = dict(type=type(error).__name__, message=str(error),
                               traceback=traceback.format_exc())
        raise
    finally:
        snapshot()
    print(json.dumps(dict(status=report['status'],
          observer_c_compilations=report['observer_c_compilations'],
          observer_program_executions=report['observer_program_executions'],
          stdlib_child_process_executions=report['stdlib_child_process_executions'],
          hia_subject_calls=0, linux_oracle_calls=0, guest_executions=0,
          report=identity(output / 'report.json')), sort_keys=True))

if __name__ == '__main__':
    main()
