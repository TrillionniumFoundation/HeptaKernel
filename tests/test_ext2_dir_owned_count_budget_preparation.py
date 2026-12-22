#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source preservation and real CLI refusal controls; no HIA compiler is run."""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT/'tools/prepare_ext2_dir_owned_count_budget_cpl3.py'
EVIDENCE = None
BASELINE_COMPILE_TERMINAL = "def compile_terminal(name,relative,profile,export):\n d=out/name;d.mkdir();source=(ROOT/relative).read_bytes()\n (d/'source.hepta').write_bytes(source)\n compiler=B/'qualified-tools'/profile/'compiler-rebuilt-2'\n results=[]\n for i in range(2):\n  results.append(common.run_logged(d,'compile-'+str(i),[compiler],stdin=source,env={'PATH':''},timeout=120))\n assert results[0]==results[1] and results[0].startswith(b'\\x7fELF')\n raw=d/'native.o';raw.write_bytes(results[0]);linked=d/(name+'.o')\n common.run_logged(d,'rename',[existing.fd_runner.executable('objcopy'),'--redefine-sym','f0='+export,raw,linked],timeout=60)\n binding=existing.fd_guest.original.original_guest.native_binding(raw.read_bytes(),linked.read_bytes(),export)\n return dict(source=common.identity(ROOT/relative),source_snapshot=common.identity(d/'source.hepta'),\n  compiler=common.identity(compiler),object=common.identity(raw),linked_object=common.identity(linked),\n  compile_outputs=[common.identity(d/('compile-'+str(i)+'.stdout')) for i in range(2)],binding=binding,export=export,actual_compiler_invocations=2)"


class PreparationControls(unittest.TestCase):
    def setUp(self):
        self.directory = EVIDENCE/self._testMethodName
        self.directory.mkdir(mode=0o700)
        self.run_number = 0

    def invoke(self, flags, output, kernel=None, capture=None):
        directory = self.directory/('run-%d' % self.run_number)
        self.run_number += 1
        directory.mkdir(mode=0o700)
        command = [sys.executable, *flags, str(CLI),
                   '--kernel-compiler-dir', str(kernel or self.directory/'missing-kernel'),
                   '--capture-compiler-dir', str(capture or self.directory/'missing-capture'),
                   '--output', str(output)]
        (directory/'command.json').write_text(json.dumps(command, indent=2)+'\n')
        try:
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=120)
        except subprocess.TimeoutExpired as error:
            (directory/'stdout').write_bytes(error.output or b'')
            (directory/'stderr').write_bytes(error.stderr or b'')
            (directory/'status.json').write_text(json.dumps(dict(status='TIMEOUT',timeout=120,
                 output_complete=False,new_hia_compilers=0))+'\n')
            raise
        (directory/'stdout').write_bytes(result.stdout)
        (directory/'stderr').write_bytes(result.stderr)
        (directory/'status.json').write_text(json.dumps(dict(returncode=result.returncode,
             timed_out=False,output_complete=True,new_hia_compilers=0),sort_keys=True)+'\n')
        self.assertNotEqual(result.returncode, 0)
        return result

    def test_original_terminal_function_has_only_path_parameterization(self):
        tree = ast.parse(CLI.read_text())
        factory = next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='make_terminal_compiler')
        observed = next(n for n in factory.body if isinstance(n,ast.FunctionDef) and n.name=='compile_terminal')
        expected = ast.parse(BASELINE_COMPILE_TERMINAL).body[0]
        changed = 0
        for statement in expected.body:
            if (isinstance(statement,ast.Assign) and len(statement.targets)==1
                    and isinstance(statement.targets[0],ast.Name) and statement.targets[0].id=='compiler'):
                self.assertEqual(ast.unparse(statement.value), "B / 'qualified-tools' / profile / 'compiler-rebuilt-2'")
                statement.value = ast.parse("compiler_dirs[profile]/'compiler-rebuilt-2'",mode='eval').body
                changed += 1
        self.assertEqual(changed, 1)
        self.assertEqual(ast.dump(observed,include_attributes=False),ast.dump(expected,include_attributes=False))

    def test_refuses_nonisolated_python_before_creating_output(self):
        output = self.directory/'build'
        result = self.invoke(['-S','-B'], output)
        self.assertIn(b'requires Python -I -S -B with assertions', result.stderr)
        self.assertFalse(output.exists())

    def test_refuses_optimized_python_before_creating_output(self):
        output = self.directory/'build'
        result = self.invoke(['-I','-S','-B','-O'], output)
        self.assertIn(b'requires Python -I -S -B with assertions', result.stderr)
        self.assertFalse(output.exists())

    def test_existing_output_is_not_overwritten(self):
        output = self.directory/'existing'
        output.mkdir()
        marker = output/'original-marker'
        marker.write_bytes(b'preserve-original-output\n')
        self.invoke(['-I','-S','-B'], output)
        self.assertEqual(marker.read_bytes(), b'preserve-original-output\n')
        self.assertEqual(sorted(p.name for p in output.iterdir()), ['original-marker'])

    def test_output_inside_compiler_directory_is_refused(self):
        kernel = self.directory/'kernel'
        kernel.mkdir()
        marker = kernel/'qualified-marker'
        marker.write_bytes(b'not-a-compiler-test-input\n')
        output = kernel/'new-build'
        result = self.invoke(['-I','-S','-B'], output, kernel=kernel)
        self.assertIn(b'output must be separate', result.stderr)
        self.assertFalse(output.exists())
        self.assertEqual(marker.read_bytes(), b'not-a-compiler-test-input\n')

    def test_original_capture_refusal_retains_complete_failure_artifacts(self):
        output = self.directory/'build'
        result = self.invoke(['-I','-S','-B'], output)
        report = json.loads((output/'report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['phase'], 'capture-qualification')
        self.assertEqual(report['actual_new_compiler_invocations'], 0)
        self.assertTrue(report['compiler_invocation_count_complete'])
        self.assertEqual(report['new_privileged_host_entries'], 0)
        self.assertEqual(report['new_native_gate_calls'], 0)
        self.assertEqual(report['new_guest_boots'], 0)
        self.assertEqual(report['retained_compiler_stdout_files'], [])
        self.assertEqual(report['error']['type'], 'FileNotFoundError')
        self.assertIn(b'FileNotFoundError', result.stderr)
        failure = output/'failure-traceback.txt'
        self.assertIn(b'FileNotFoundError', failure.read_bytes())
        self.assertEqual(stat.S_IMODE((output/'temporary').stat().st_mode), 0o700)
        for original, row in report['source_inputs'].items():
            source = Path(original)
            frozen = output/'source-inputs'/source.relative_to(ROOT)
            self.assertEqual(source.read_bytes(), frozen.read_bytes())
            self.assertEqual(hashlib.sha256(frozen.read_bytes()).hexdigest(), row['sha256'])
        self.assertIn('failure-traceback.txt', report['artifacts'])
        self.assertEqual(set(report['objects']), set())

    def test_partial_original_builder_count_remains_unknown(self):
        spec = importlib.util.spec_from_file_location('preparation_control_subject', CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        output = self.directory/'partial-metadata'
        output.mkdir()
        (output/'compile-0.stdout').write_bytes(b'metadata-only-control-not-a-compiled-object')
        report = dict(syscall_start_build_entered=True)
        module.command_records(output, report)
        self.assertIsNone(report['syscall_start_compile_invocations'])
        self.assertIsNone(report['actual_new_compiler_invocations'])
        self.assertFalse(report['compiler_invocation_count_complete'])
        self.assertEqual(report['logged_terminal_compiler_starts'], 0)


def main():
    global EVIDENCE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise SystemExit('controls require Python -I -S -B')
    EVIDENCE = args.output.resolve()
    EVIDENCE.mkdir(parents=True,mode=0o700,exist_ok=False)
    source_before = {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (CLI,Path(__file__).resolve())}
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PreparationControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    assert {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (CLI,Path(__file__).resolve())}==source_before
    report = dict(status='PASS' if result.wasSuccessful() else 'FAIL',
                  tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),
                  sources=source_before,actual_hia_compiler_invocations=0,
                  actual_native_calls=0,actual_guest_boots=0,
                  partial_count_control_is_metadata_only=True)
    (EVIDENCE/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True),flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(main())
