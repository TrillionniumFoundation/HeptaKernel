#!/usr/bin/env python3
"""Run the reviewed derived-helper native campaign; keep original failures."""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Derived campaign recording requires assertions')
sys.dont_write_bytecode = True
BASE = Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1')
ROOT = BASE / 'source'
OUT = BASE / 'campaign-r2'
COMPILER = Path('/tmp/heptakernel-a10c-kernel-seed-recovery-r4/retained/toolchains/profiles/kernel')
QUALIFICATION = Path('/tmp/heptakernel-a10c-kernel-seed-recovery-r4/retained/sources')
DRIVER = ROOT / 'tests/test_linux_atomic64_derived_v1.py'
DRIVER_SHA = 'f2980753afe8ee9e4ddd52120ff773c2afd856c38294351fa70287c56a04858b'
MAKE = ROOT / 'tools/linux_atomic64_derived_v1.mk'
MAKE_SHA = 'f06c12e153202195bc93f342ea4019d286204760433100913095ec803ea79157'
BUILDER = ROOT / 'tools/build_linux_atomic64_derived_v1.py'
BUILDER_SHA = '33b70aa430877c5338faa13f5a231bb263288cd7f72873be6d4ee5a80ca21329'
VARIANTS = [
    dict(name='correct', build=BASE / 'build-r1', source_sha='31449d35ffb3ef7b12341ce88ddd836b607015018ea37e673843b6ca05f5df40'),
    dict(name='inc-return-returns-old', source_sha='0735cdd506c0b651963284eacc0554570ee0e8f476551d5d4292a5c0b247aceb',
         expected_export='f0', expected_reason='RETURN_VALUE_MISMATCH', expected_returns=1),
    dict(name='andnot-missing-complement', source_sha='f42eab129acd04300f2f92f7dc946f9ffa1eb833a92b3bb5f780cdc2192fb482',
         expected_export='f5', expected_reason='COMPLETE_PAGE_MISMATCH', expected_returns=2),
]

def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def read(path):
    return json.loads(Path(path).read_text())

def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')

def main():
    assert Path(sys.executable).resolve() == Path('/usr/bin/python3').resolve()
    assert not OUT.exists()
    assert identity(DRIVER)['sha256'] == DRIVER_SHA
    assert identity(MAKE)['sha256'] == MAKE_SHA
    assert identity(BUILDER)['sha256'] == BUILDER_SHA
    assert identity(BASE / 'build-r1/report.json')['sha256'] == '5153a93e1d9c73142061fa63a82b73c4b1ba627a5c767d95caa1e0128449052b'
    OUT.mkdir(exist_ok=False)
    report = dict(schema='heptakernel.linux-atomic64-derived-native-campaign.v1',
        status='FAIL', commands=[], variants=[], new_hia_compiler_invocations=0,
        new_hia_compiler_invocations_known=True, recorded_hia_compiler_invocations=0,
        new_reference_c_compiler_invocations=0, new_reference_c_compiler_invocations_known=True,
        recorded_reference_c_compiler_invocations=0, native_call_count_known=True,
        native_subject_calls=0, native_reference_calls=0, guest_executions=0,
        correct_hia_build_reused_without_recompile=True,
        retained_original_failure_reports=True, full_linux_acceptance='HOLD')
    frozen = [identity(path) for path in (DRIVER, MAKE, BUILDER, __file__)]
    prior_build = identity(BASE / 'build-r1/report.json')
    frozen.append(prior_build)
    report['inputs'] = frozen
    report['python_interpreter'] = identity(sys.executable)
    report['python_version'] = sys.version
    report['prior_failed_attempt_report'] = identity(BASE / 'campaign-r1/report.json')
    report['prior_failed_attempt_included_in_this_campaign_totals'] = False
    report_path = OUT / 'report.json'
    def snapshot():
        save(report_path, report)
    def run(label, argv):
        row = dict(label=label, argv=list(map(str, argv)), started=False,
                   start_new_session=True, timeout_seconds=360,
                   exit_code=None, timed_out=False)
        report['commands'].append(row)
        snapshot()
        process = None
        started = time.monotonic_ns()
        try:
            process = subprocess.Popen(row['argv'], cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            row['started'] = True
            if label.startswith('build-'):
                report['new_hia_compiler_invocations'] = None
                report['new_hia_compiler_invocations_known'] = False
            if label.startswith('native-'):
                report['new_reference_c_compiler_invocations'] = None
                report['new_reference_c_compiler_invocations_known'] = False
                report['native_call_count_known'] = False
                report['native_subject_calls'] = None
                report['native_reference_calls'] = None
            snapshot()
            try:
                stdout, stderr = process.communicate(timeout=360)
            except subprocess.TimeoutExpired:
                row['timed_out'] = True
                os.killpg(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate()
            row['exit_code'] = process.returncode
            for name, raw in [('stdout', stdout), ('stderr', stderr)]:
                path = OUT / (label + '.' + name)
                path.write_bytes(raw)
                row[name] = identity(path)
        finally:
            if process is not None:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
                row['outer_command_terminated'] = process.returncode is not None
            row['duration_monotonic_ns'] = time.monotonic_ns() - started
            snapshot()
        assert row['outer_command_terminated'] and not row['timed_out'], row
        return row
    snapshot()
    try:
        spec = importlib.util.spec_from_file_location('checked_derived_native_driver', DRIVER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report['source_check'] = module.source_check()
        for variant in VARIANTS:
            name = variant['name']
            build = variant.get('build', BASE / ('build-control-' + name))
            if name != 'correct':
                source = ROOT / 'tests/linux_atomic64_derived_v1/controls' / (name + '.hepta')
                source_identity = identity(source)
                assert source_identity['sha256'] == variant['source_sha']
                frozen.append(source_identity)
                command = run('build-' + name, [sys.executable, '-I', '-S', '-B', BUILDER,
                    '--compiler-dir', COMPILER, '--qualification-root', QUALIFICATION,
                    '--source', source, '--output', build])
                built = read(build / 'report.json')
                actual_compiles = built['hia_compiler_invocations']
                assert type(actual_compiles) is int and actual_compiles >= 0
                report['recorded_hia_compiler_invocations'] += actual_compiles
                report['new_hia_compiler_invocations'] = report['recorded_hia_compiler_invocations']
                report['new_hia_compiler_invocations_known'] = True
                snapshot()
                assert command['exit_code'] == 0 and built['status'] == 'PASS'
                assert built['hia_compiler_invocations'] == 2
            else:
                built = read(build / 'report.json')
            assert built['source']['sha256'] == variant['source_sha']
            native = BASE / ('native-' + name + '-r2')
            command = run('native-' + name, ['make', '-f', MAKE,
                'native-linux-atomic64-derived-v1',
                'HIA_ATOMIC64_DERIVED_PYTHON=' + sys.executable,
                'HIA_ATOMIC64_DERIVED_BUILD_REPORT=' + str(build / 'report.json'),
                'HIA_ATOMIC64_DERIVED_LIBRARY=' + str(build / 'linux-atomic64-derived.so'),
                'HIA_ATOMIC64_DERIVED_NATIVE_OUTPUT=' + str(native)])
            actual = read(native / 'report.json')
            actual_compiles = actual['reference_c_compiler_invocations']
            assert type(actual_compiles) is int and actual_compiles >= 0
            report['recorded_reference_c_compiler_invocations'] += actual_compiles
            report['new_reference_c_compiler_invocations'] = report['recorded_reference_c_compiler_invocations']
            report['new_reference_c_compiler_invocations_known'] = True
            snapshot()
            execution, configuration = read(native / 'worker-result.json'), read(native / 'worker-config.json')
            readback = read(native / 'readback.json')
            assert actual['schema'] == 'heptakernel.linux-atomic64-derived-native.v1'
            assert actual['native_call_count_known'] is execution['native_call_count_known'] is True
            assert actual['execution'] == execution
            assert actual['worker_result'] == identity(native / 'worker-result.json')
            assert actual['worker_configuration'] == identity(native / 'worker-config.json')
            assert actual['build_report']['original'] == identity(build / 'report.json')
            assert actual['subject_source']['sha256'] == variant['source_sha']
            assert actual['hia_compiler_invocations'] == actual['guest_executions'] == 0
            assert actual['reference_c_compiler_invocations'] == 1
            assert actual['final_custody_readback_completed'] is True
            assert actual['independent_return_record_readback'] == identity(native / 'readback.json')
            assert actual['independent_return_counts'] == readback
            assert module.verify_execution(native, execution, configuration) == readback
            assert readback['status'] == 'PASS' and readback['new_native_calls'] == 0
            assert [row['label'] for row in actual['commands']] == [
                'compile-original-linux-reference', 'reference-exports', 'reference-disassembly', 'native-worker']
            assert all(row['started'] and not row['timed_out'] and row['process_group_stopped']
                       for row in actual['commands'])
            assert all(row['exit_code'] == 0 for row in actual['commands'][:-1])
            for side in ('subject', 'reference'):
                assert actual['native_' + side + '_calls'] == execution['native_' + side + '_calls']
                assert readback['native_' + side + '_calls'] == actual['native_' + side + '_calls']
            if name == 'correct':
                assert command['exit_code'] == actual['commands'][-1]['exit_code'] == 0
                assert actual['status'] == execution['status'] == readback['functional_status'] == 'PASS'
                assert execution['behavioral_mismatch'] is False and execution['first_failure'] is None
                assert execution['sequential_return_pairs'] == 1170 and execution['concurrent_trials'] == 20
                outcome = 'CORRECT_PASS'
            else:
                assert command['exit_code'] == 2 and actual['commands'][-1]['exit_code'] == 1
                assert actual['status'] == execution['status'] == readback['functional_status'] == 'FAIL'
                assert execution['behavioral_mismatch'] is True and actual['behavioral_mismatch'] is True
                assert execution['first_failure']['kind'] == 'sequential'
                assert execution['first_failure']['export'] == variant['expected_export']
                assert execution['first_failure']['reason'] == variant['expected_reason']
                assert execution['sequential_return_pairs'] == variant['expected_returns']
                assert execution['concurrent_trials'] == 0
                assert actual['native_subject_calls'] == actual['native_reference_calls'] == variant['expected_returns']
                outcome = 'CONTROL_REJECTED_PASS'
            report['variants'].append(dict(name=name, outcome=outcome,
                original_status=actual['status'], build_report=identity(build / 'report.json'),
                native_report=identity(native / 'report.json'),
                worker_result=identity(native / 'worker-result.json'),
                readback=identity(native / 'readback.json'),
                native_subject_calls=actual['native_subject_calls'],
                native_reference_calls=actual['native_reference_calls'],
                reference_c_compiler_invocations=actual['reference_c_compiler_invocations'],
                first_failure=execution['first_failure'],
                additional_readback_native_calls=0))
            assert report['new_reference_c_compiler_invocations'] == sum(
                row['reference_c_compiler_invocations'] for row in report['variants'])
            report['native_subject_calls'] = sum(row['native_subject_calls'] for row in report['variants'])
            report['native_reference_calls'] = sum(row['native_reference_calls'] for row in report['variants'])
            report['native_call_count_known'] = True
            snapshot()
        assert report['new_hia_compiler_invocations_known'] is True
        assert report['new_reference_c_compiler_invocations_known'] is True
        assert report['new_hia_compiler_invocations'] == 4
        assert report['new_reference_c_compiler_invocations'] == 3
        for row in frozen:
            assert identity(row['path']) == row
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            for row in frozen:
                assert identity(row['path']) == row
            report['final_input_readback_passed'] = True
        except BaseException as error:
            report['status'] = 'FAIL'
            report['final_input_readback_passed'] = False
            report['custody_error'] = repr(error)
        snapshot()
    print(json.dumps({key: report[key] for key in (
        'status', 'native_call_count_known', 'native_subject_calls',
        'native_reference_calls', 'new_hia_compiler_invocations',
        'new_hia_compiler_invocations_known', 'new_reference_c_compiler_invocations',
        'new_reference_c_compiler_invocations_known', 'guest_executions')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
