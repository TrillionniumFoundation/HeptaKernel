#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real compiler failure and timeout controls for dirent64 evidence records."""
from __future__ import annotations
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('dirent64 verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import linux_dirent64_batch_support as native
from test_linux_dirent64_batch import artifact_inventory

def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler_directory = args.views_compiler_dir.resolve()
    compiler = compiler_directory / 'compiler-rebuilt-2'
    report = dict(schema='heptakernel.native-linux-dirent64-batch-record-controls.v1',
                  status='RUNNING', output=str(output), argv=sys.argv, started_unix=time.time(),
                  actual_native_owner_calls=0, actual_guest_executions=0,
                  simulated_interrupt_controls=0, synthetic_missing_status_controls=0,
                  new_bootstraps=0)
    native.write_json(output / 'report.json', report)
    try:
        report['views_qualification'] = native.views.validate_compiler(compiler_directory)
        report['views_binary'] = native.identity(compiler)
        report['sources'] = {str(p): native.identity(p) for p in native.source_paths()}
        class Records(unittest.TestCase):
            def test_partial_real_compilation_is_counted(self):
                case = output / 'partial-compilation'
                directory = case / 'build/subject'
                directory.mkdir(parents=True)
                source = native.SOURCE.read_bytes()
                (directory / 'valid.hepta').write_bytes(source)
                raw = native.run_logged(directory, 'subject.compile-0', [compiler],
                                        stdin=source, env={'PATH': ''})
                self.assertTrue(raw.startswith(b'\x7fELF'))
                bad = b'not HIA\n'
                (directory / 'invalid.hepta').write_bytes(bad)
                with self.assertRaises(AssertionError):
                    native.run_logged(directory, 'subject.compile-1', [compiler],
                                      stdin=bad, env={'PATH': ''})
                counts = native.compilation_counts(case)
                self.assertEqual(counts['actual_subject_hia_compilations'], 2)
                self.assertEqual(counts['actual_control_hia_compilations'], 0)
                rows = counts['compilation_execution_records']['subject']
                self.assertEqual([r['process_started'] for r in rows], [True, True])
                self.assertEqual(rows[0]['exit_code'], 0)
                self.assertNotEqual(rows[1]['exit_code'], 0)
                native.write_json(case / 'count-readback.json', counts)

            def test_real_timeout_preserves_raw_partial_streams(self):
                directory = output / 'real-timeout'
                directory.mkdir()
                source = ("import os,time\n"
                          "os.write(1,b'partial\\0out\\xff\\n')\n"
                          "os.write(2,b'partial\\0err\\xfe\\n')\n"
                          "time.sleep(3)\n")
                (directory / 'child.py').write_text(source)
                with self.assertRaises(subprocess.TimeoutExpired):
                    native.run_logged(directory, 'child', [sys.executable, '-I', '-S', '-B',
                                      str(directory / 'child.py')], timeout=0.25)
                self.assertEqual((directory / 'child.stdout').read_bytes(), b'partial\0out\xff\n')
                self.assertEqual((directory / 'child.stderr').read_bytes(), b'partial\0err\xfe\n')
                status = json.loads((directory / 'child.status.json').read_bytes())
                self.assertEqual(status['status'], 'FAIL')
                self.assertTrue(status['process_started'])
                self.assertTrue(status['timed_out'])
                self.assertIsNone(status['exit_code'])
                self.assertFalse(status['output_capture_complete'])

            def test_missing_executable_is_not_counted_as_started(self):
                case = output / 'missing-executable'
                directory = case / 'build/subject'
                directory.mkdir(parents=True)
                absent = directory / 'does-not-exist'
                self.assertFalse(absent.exists())
                with self.assertRaises(FileNotFoundError):
                    native.run_logged(directory, 'subject.compile-0', [str(absent)])
                counts = native.compilation_counts(case)
                self.assertEqual(counts['actual_subject_hia_compilations'], 0)
                self.assertIs(counts['compilation_execution_records']['subject'][0]['process_started'], False)
                native.write_json(case / 'count-readback.json', counts)

            def test_unknown_interrupt_is_not_reported_as_zero(self):
                case = output / 'simulated-interrupt'
                directory = case / 'build/subject'
                directory.mkdir(parents=True)
                report['simulated_interrupt_controls'] += 1
                with patch.object(native.subprocess, 'run', side_effect=KeyboardInterrupt('simulated')):
                    with self.assertRaises(KeyboardInterrupt):
                        native.run_logged(directory, 'subject.compile-0', [compiler])
                counts = native.compilation_counts(case)
                self.assertIsNone(counts['actual_subject_hia_compilations'])
                self.assertIsNone(counts['compilation_execution_records']['subject'][0]['process_started'])
                native.write_json(case / 'count-readback.json', counts)

            def test_command_without_status_remains_unknown(self):
                case = output / 'synthetic-missing-status'
                directory = case / 'build/subject'
                directory.mkdir(parents=True)
                report['synthetic_missing_status_controls'] += 1
                native.write_json(directory / 'subject.compile-0.command.json',
                                  dict(argv=[str(compiler)], synthetic_test_fixture=True))
                counts = native.compilation_counts(case)
                self.assertIsNone(counts['actual_subject_hia_compilations'])
                self.assertIsNone(counts['compilation_execution_records']['subject'][0]['status'])
                native.write_json(case / 'count-readback.json', counts)

            def test_nested_reports_are_included(self):
                directory = output / 'inventory'
                (directory / 'nested').mkdir(parents=True)
                for name in ('report.json', 'report.json.new', 'nested/report.json', 'nested/report.json.new', 'payload'):
                    (directory / name).write_text(name + '\n')
                inventory = artifact_inventory(directory)
                self.assertEqual(set(inventory), {'nested/report.json', 'nested/report.json.new', 'payload'})
                native.write_json(output / 'inventory-readback.json', inventory)

        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(Records))
        raw = stream.getvalue()
        (output / 'unittest.stderr').write_text(raw)
        sys.stderr.write(raw)
        report.update(tests_run=result.testsRun, failures=len(result.failures),
                      errors=len(result.errors), skipped=len(result.skipped))
        assert result.wasSuccessful() and result.testsRun == 6 and not result.skipped
        assert native.views.validate_compiler(compiler_directory) == report['views_qualification']
        assert native.identity(compiler) == report['views_binary']
        assert {str(p): native.identity(p) for p in native.source_paths()} == report['sources']
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        executions = []
        for command_path in sorted(output.rglob('*.command.json')):
            status_path = command_path.with_name(command_path.name.removesuffix('.command.json') + '.status.json')
            if not status_path.is_file():
                continue
            status = json.loads(status_path.read_bytes())
            if status.get('process_started') is not True:
                continue
            command = json.loads(command_path.read_bytes())
            executions.append(dict(command=native.identity(command_path), status=native.identity(status_path),
                                   argv=command['argv'], exit_code=status.get('exit_code'),
                                   timed_out=status.get('timed_out')))
        report['actual_started_process_records'] = executions
        report['actual_hia_compiler_processes'] = sum(row['argv'][0] == str(compiler) for row in executions)
        report['actual_host_python_processes'] = sum(row['argv'][0] == sys.executable for row in executions)
        report['artifacts'] = artifact_inventory(output)
        report.update(finished_unix=time.time(), seconds=time.time() - report['started_unix'])
        native.write_json(output / 'report.json', report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--views-compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args)
    print(json.dumps(dict(status=report['status'], report=native.identity(args.output / 'report.json'),
                          tests_run=report['tests_run'],
                          actual_hia_compiler_processes=report['actual_hia_compiler_processes'],
                          actual_host_python_processes=report['actual_host_python_processes'],
                          actual_native_owner_calls=0, actual_guest_executions=0), sort_keys=True))

if __name__ == '__main__':
    main()
