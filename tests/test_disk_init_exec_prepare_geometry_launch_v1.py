#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise geometry-builder launch accounting with real bounded processes.

Run one admitted Core compilation, one missing-executable launch, and one
started Python fixture that times out. The Python fixture tests process
accounting; it is not counted as a real HIA compilation in this test's summary.
No generated library or geometry native matrix is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Launch accounting regression requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain-root', required=True, type=Path)
    parser.add_argument('--admission-root', type=Path, default=ROOT)
    parser.add_argument('--source', type=Path, default=ROOT / 'src/disk_init_exec_prepare_geometry_v1.hepta')
    parser.add_argument('--reference-object', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.geometry-launch-accounting-regression.v1',
                  status='FAIL', scenarios={}, actual_hia_compiler_invocations=0,
                  python_fixture_processes_started=0, native_subject_calls=0,
                  guest_executions=0, builder_main_executed=False,
                  test_driver=identity(Path(__file__)))
    before = {}

    def case(name):
        directory = output / name
        directory.mkdir()
        counters = dict(commands=[], hia_compiler_calls=0, hia_compiler_launch_attempts=0)
        report['scenarios'][name] = counters
        return directory, counters

    try:
        builder_path = ROOT / 'tools/build_disk_init_exec_prepare_geometry_v1.py'
        spec = importlib.util.spec_from_file_location('geometry_launch_builder_under_test', builder_path)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        report['builder'] = identity(builder_path)
        admission = args.admission_root.resolve(strict=True)
        sys.path.insert(0, str(admission / 'tools'))
        import build_disk_init_exec_path_static_v1 as original

        assert Path(original.__file__).resolve() == admission / 'tools/build_disk_init_exec_path_static_v1.py'
        qualification, _, _ = original.qualify(args.toolchain_root.resolve(strict=True))
        compiler = Path(qualification['compilers']['core']['path'])
        source = args.source.resolve(strict=True)
        reference = args.reference_object.resolve(strict=True)
        report.update(compiler_qualification=qualification, compiler=identity(compiler),
                      source=identity(source), original_reference_object=identity(reference),
                      original_validator=identity(Path(original.__file__)))
        before = {str(path): identity(path) for path in
                  (builder_path, Path(__file__).resolve(), compiler, source, reference)}
        for name, path in (('builder.py', builder_path), ('test-driver.py', Path(__file__).resolve()),
                           ('compile-source.hepta', source), ('reference-object.o', reference)):
            (output / name).write_bytes(path.read_bytes())

        directory, counters = case('actual-core-success')
        source_bytes = source.read_bytes()
        (directory / 'compile.stdin.hepta').write_bytes(source_bytes)
        stdout = builder.run_retained(directory, counters, 'compile-success', [compiler],
                                      input_bytes=source_bytes, environment={'PATH': ''})
        row = counters['commands'][0]
        assert counters['hia_compiler_launch_attempts'] == counters['hia_compiler_calls'] == 1
        assert row['launch_attempted'] and row['started'] and row['pid'] > 0
        assert row['launch_error'] is None and row['exitcode'] == 0 and not row['timed_out']
        assert row['stdout_captured'] and row['stderr_captured']
        assert stdout.startswith(b'\x7fELF') and stdout == reference.read_bytes()
        counters['object_matches_original_reference'] = True

        directory, counters = case('missing-executable')
        missing = directory / 'does-not-exist'
        assert not missing.exists()
        try:
            builder.run_retained(directory, counters, 'compile-missing', [missing], timeout=2)
        except FileNotFoundError as error:
            counters['expected_exception'] = type(error).__name__
        else:
            raise AssertionError('Missing executable did not raise FileNotFoundError')
        row = counters['commands'][0]
        assert counters['hia_compiler_launch_attempts'] == 1 and counters['hia_compiler_calls'] == 0
        assert row['launch_attempted'] and not row['started'] and row['pid'] is None
        assert row['launch_error'] and row['exitcode'] is None and not row['timed_out']
        assert not row['stdout_captured'] and not row['stderr_captured']
        assert not (directory / 'compile-missing.stdout').exists()
        assert not (directory / 'compile-missing.stderr').exists()

        directory, counters = case('started-timeout-fixture')
        fixture = ('import sys,time;'
                   'print("timeout stdout marker",flush=True);'
                   'print("timeout stderr marker",file=sys.stderr,flush=True);'
                   'time.sleep(60)')
        argv = [str(Path(sys.executable).resolve()), '-I', '-S', '-B', '-u', '-c', fixture]
        counters['fixture_is_hia_compiler'] = False
        try:
            builder.run_retained(directory, counters, 'compile-timeout-fixture', argv, timeout=1)
        except subprocess.TimeoutExpired as error:
            counters['expected_exception'] = type(error).__name__
        else:
            raise AssertionError('Started timeout fixture did not raise TimeoutExpired')
        row = counters['commands'][0]
        assert counters['hia_compiler_launch_attempts'] == counters['hia_compiler_calls'] == 1
        assert row['launch_attempted'] and row['started'] and row['pid'] > 0
        assert row['launch_error'] is None and row['timed_out'] and row['exitcode'] == -9
        assert row['stdout_captured'] and row['stderr_captured']
        assert (directory / 'compile-timeout-fixture.stdout').read_bytes() == b'timeout stdout marker\n'
        assert (directory / 'compile-timeout-fixture.stderr').read_bytes() == b'timeout stderr marker\n'
        assert original.qualify(args.toolchain_root.resolve())[0] == qualification
        assert {path: identity(path) for path in before} == before
        report['status'] = 'PASS'
    except Exception as error:
        report['error'] = repr(error)
    finally:
        report['actual_hia_compiler_invocations'] = report['scenarios'].get(
            'actual-core-success', {}).get('hia_compiler_calls', 0)
        report['python_fixture_processes_started'] = report['scenarios'].get(
            'started-timeout-fixture', {}).get('hia_compiler_calls', 0)
        if before and {path: identity(path) for path in before} != before:
            report.update(status='FAIL', error='A regression input changed during execution')
        for name, counters in report['scenarios'].items():
            (output / name / 'command-report.json').write_text(
                json.dumps(counters, sort_keys=True, indent=2) + '\n')
        path = output / 'report.json'
        path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], report=str(path),
                          actual_hia_compiler_invocations=report['actual_hia_compiler_invocations'],
                          python_fixture_processes_started=report['python_fixture_processes_started'],
                          scenarios={name: {key: counters[key] for key in
                                     ('hia_compiler_launch_attempts', 'hia_compiler_calls')}
                                     for name, counters in report['scenarios'].items()}), sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
