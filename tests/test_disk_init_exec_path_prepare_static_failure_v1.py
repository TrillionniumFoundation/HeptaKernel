#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real builder failure finalization with inert Python exceptions.

No compiler, generated library, native subject, or guest is executed. Injected
TimeoutExpired instances model only already-captured diagnostic byte streams;
they are not evidence that a compiler ran or timed out.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.disk-init-exec-path-prepare-timeout-regression.v1'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    assert output == output.resolve() and not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True)
    blocked = []

    def forbid_execution(event, arguments):
        forbidden = event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.posix_spawnp')
        forbidden |= event == 'ctypes.dlopen' and arguments and arguments[0] is not None
        if forbidden:
            blocked.append(event)
            raise AssertionError('Diagnostic data regression must not execute a process or generated library')

    sys.addaudithook(forbid_execution)
    sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests'), str(ROOT)]
    import build_disk_init_exec_path_prepare_static_v1 as builder

    model_root = output / 'model-only-toolchain-directory'
    model_root.mkdir()
    cases = (
        ('binary-streams', bytes(range(256)) * 257 + b'\x00partial-out', b'\xff\x00partial-error\n'),
        ('captured-empty', b'', b''),
        ('stdout-unavailable', None, b'captured-error'),
        ('stderr-unavailable', b'captured-output', None),
        ('both-unavailable', None, None),
    )
    results = []
    for name, stdout, stderr in cases:
        case_root = output / name
        command = ['/inert-model/not-executed-hia-compiler']
        error = subprocess.TimeoutExpired(command, 60, output=stdout, stderr=stderr)
        try:
            with mock.patch.object(builder.capture, 'qualify', side_effect=error) as qualification:
                try:
                    builder.build(case_root, model_root)
                except subprocess.TimeoutExpired as actual:
                    assert actual is error, 'The original exception must propagate unchanged'
                else:
                    raise AssertionError('The failed build returned normally')
                qualification.assert_called_once_with(model_root)
            report = json.loads((case_root / 'report.json').read_bytes())
            assert report['status'] == 'FAIL'
            assert report['compiler_invocations'] is None and report['compiler_launch_requests'] == 0
            assert report['subject_calls'] == report['generated_library_loads'] == report['guest_executions'] == 0
            assert report['runtime_qualified'] is False and report['default_runtime_adopted'] is False
            assert report['completed_compiler_stdout'] == [], 'Partial timeout bytes are not completed compiles'
            timeout = report['timed_out_process']
            assert timeout['schema'] == 'heptakernel.static-build-timeout-evidence.v1'
            assert timeout['argv'] == command and timeout['timeout_seconds'] == 60
            assert timeout['returncode'] is None and timeout['command_completed'] is False
            assert timeout['available_captured_output_only'] is True
            assert json.loads((case_root / 'process-timeout.json').read_bytes()) == timeout
            for stream, raw in (('stdout', stdout), ('stderr', stderr)):
                row = timeout[stream]
                path = case_root / ('process-timeout.' + stream)
                if raw is None:
                    assert row == {'captured': False} and not path.exists()
                else:
                    assert row['captured'] is True and Path(row['path']) == path
                    assert path.read_bytes() == raw and row['bytes'] == len(raw)
                    assert row['sha256'] == hashlib.sha256(raw).hexdigest()
                    assert report['artifacts'][path.name] == {key: value for key, value in row.items() if key != 'captured'}
            results.append(dict(name=name, status='PASS', original_exception_propagated=True))
        except BaseException as error:
            results.append(dict(name=name, status='FAIL', error=repr(error)))

    name = 'non-timeout-control'
    case_root = output / name
    error = RuntimeError('Injected source-only qualification refusal')
    try:
        with mock.patch.object(builder.capture, 'qualify', side_effect=error):
            try:
                builder.build(case_root, model_root)
            except RuntimeError as actual:
                assert actual is error
            else:
                raise AssertionError('The failed build returned normally')
        report = json.loads((case_root / 'report.json').read_bytes())
        assert report['status'] == 'FAIL' and 'timed_out_process' not in report
        assert not list(case_root.glob('process-timeout.*'))
        results.append(dict(name=name, status='PASS', original_exception_propagated=True))
    except BaseException as error:
        results.append(dict(name=name, status='FAIL', error=repr(error)))
    result = dict(schema=SCHEMA, status='PASS' if all(row['status'] == 'PASS' for row in results) and not blocked else 'FAIL',
        scope='injected Python exception data and actual builder failure-finalization path only',
        compiler_calls=0, generated_library_loads=0, native_subject_calls=0, guest_executions=0,
        actual_compiler_timeouts_observed=0, cases=results, blocked_operations=blocked)
    (output / 'regression.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
