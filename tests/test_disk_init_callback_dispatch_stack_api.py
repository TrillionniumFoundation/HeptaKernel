#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise both published stack-proof APIs over unexecuted decoded fixtures."""
from __future__ import annotations
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_syscall_exit_stack as proof
import check_disk_init_callback_dispatch_stack as normal
from test_disk_init_callback_dispatch_stack import CallbackFixture


class DispatchApiCompatibilityTests(unittest.TestCase):
    def test_keyword_aliases_have_identical_complete_proofs(self):
        for index,mode in enumerate(proof.CALLBACK_MODES):
            fixture=CallbackFixture(native=bool(index))
            options=[dict(callback_kind=mode),dict(expected_dispatch_kind=proof.DISPATCH_KINDS[index]),
                dict(callback_kind=mode,expected_dispatch_kind=proof.DISPATCH_KINDS[index])]
            if index==0:options.append({})
            with self.subTest(mode=mode),fixture.proof_inputs() as (executable,physical):
                reports=[proof.prove(executable,physical,**keywords) for keywords in options]
            for result in reports[1:]:self.assertEqual(result,reports[0])
            if index:
                self.assertIn('low 32 bits',reports[0]['preconditions'][-1])
                self.assertIn('complete u64',reports[0]['preconditions'][-1])
                self.assertNotIn('current u32 status-16 branch',reports[0]['preconditions'][-1])

    def test_both_positional_and_keyword_transport_interfaces(self):
        for index,mode in enumerate(proof.CALLBACK_MODES):
            fixture=CallbackFixture(native=bool(index))
            args=(fixture.images,fixture.symbols,fixture.capture,fixture.instructions(),proof.CALLBACK_KINDS[1])
            expected=proof.bind_callback(*args,callback_kind=mode)
            for selection in (mode,proof.DISPATCH_KINDS[index]):
                with self.subTest(mode=mode,selection=selection):
                    self.assertEqual(proof.bind_callback(*args,selection),expected)
                    self.assertEqual(proof.bind_callback(*args,selection,callback_kind=mode,
                        expected_dispatch_kind=proof.DISPATCH_KINDS[index]),expected)
            self.assertEqual(proof.bind_callback(*args,
                expected_dispatch_kind=proof.DISPATCH_KINDS[index]),expected)

    def test_conflicting_explicit_choices_fail_before_input_access(self):
        for index,mode in enumerate(proof.CALLBACK_MODES):
            keywords=dict(callback_kind=mode,expected_dispatch_kind=proof.DISPATCH_KINDS[1-index])
            with self.subTest(mode=mode):
                for operation in (
                    lambda:proof.prove({}, {}, **keywords),
                    lambda:proof.qualify('/missing-runtime-report', **keywords),
                    lambda:proof.bind_callback([], {}, {}, {}, proof.CALLBACK_KINDS[1], **keywords)):
                    with self.assertRaisesRegex(proof.stack.ProofError,'conflicting explicit'):
                        operation()
                for selection in (mode,proof.DISPATCH_KINDS[index]):
                    with self.assertRaisesRegex(proof.stack.ProofError,'conflicting explicit'):
                        proof.bind_callback([], {}, {}, {}, proof.CALLBACK_KINDS[1],selection,
                            callback_kind=proof.CALLBACK_MODES[1-index])

    def test_unknown_modes_and_aliases_fail_before_input_access(self):
        variants=[dict(callback_kind=value) for value in (None,'automatic','hia-callback-dispatch-v1')]
        variants += [dict(expected_dispatch_kind=value) for value in (None,'automatic','native-dispatch')]
        for keywords in variants:
            with self.subTest(keywords=keywords):
                for operation in (
                    lambda:proof.prove({}, {}, **keywords),
                    lambda:proof.qualify('/missing-runtime-report', **keywords),
                    lambda:proof.bind_callback([], {}, {}, {}, proof.CALLBACK_KINDS[1], **keywords)):
                    with self.assertRaises(proof.stack.ProofError):operation()

    def test_qualify_forwards_the_same_canonical_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'runtime.json';path.write_text('{}\n')
            verified=dict(executable={},physical_binding={},source_inputs={},tools={})
            runtime=SimpleNamespace(verify_runtime=mock.Mock(return_value=verified))
            for index,mode in enumerate(proof.CALLBACK_MODES):
                for keywords in (dict(callback_kind=mode),
                                 dict(expected_dispatch_kind=proof.DISPATCH_KINDS[index]),
                                 dict(callback_kind=mode,expected_dispatch_kind=proof.DISPATCH_KINDS[index])):
                    with self.subTest(keywords=keywords),mock.patch.dict(sys.modules,{'build_disk_init_runtime':runtime}), \
                            mock.patch.object(proof,'prove',return_value=dict(status='PASS')) as checked:
                        result=proof.qualify(path,**keywords)
                    checked.assert_called_once_with({}, {},expected_exit_kind=proof.KINDS[1],
                        expected_callback_kind=proof.CALLBACK_KINDS[1],callback_kind=mode)
                    self.assertTrue(result['original_runtime_source_and_tool_receipts_reread'])
                    self.assertEqual(result['runtime_report'],proof.identity(path))

    def test_cli_accepts_both_spellings_and_rejects_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for index,mode in enumerate(proof.CALLBACK_MODES):
                for token in (mode,proof.DISPATCH_KINDS[index]):
                    output=root/(token+'.json')
                    argv=['check-stack','--runtime-report',str(root/'runtime.json'),
                        '--output',str(output),'--dispatch-kind',token]
                    result=dict(status='PASS',actual_exit_kind=proof.KINDS[1],
                        actual_callback_kind=proof.CALLBACK_KINDS[1],initial_stack_bytes=0,
                        maximum_stack_bytes=0,required_stack_bytes=0,configured_stack_bytes=262144,
                        guest_executions=0)
                    with self.subTest(token=token),mock.patch.object(sys,'argv',argv), \
                            mock.patch.object(proof,'qualify',return_value=result) as checked, \
                            redirect_stdout(io.StringIO()):
                        proof.main()
                    checked.assert_called_once_with(root/'runtime.json',expected_exit_kind=proof.KINDS[1],
                        expected_callback_kind=proof.CALLBACK_KINDS[1],callback_kind=mode)
                    self.assertEqual(json.loads(output.read_bytes()),result)
            output=root/'unknown.json'
            with mock.patch.object(sys,'argv',['check-stack','--runtime-report','missing',
                    '--output',str(output),'--dispatch-kind','automatic']), \
                    mock.patch.object(proof,'qualify') as checked,redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as failure:proof.main()
            self.assertEqual(failure.exception.code,2)
            checked.assert_not_called();self.assertFalse(output.exists())

    def test_deterministic_boot_author_remains_required(self):
        with mock.patch.object(normal.author,'check',side_effect=AssertionError('author check sentinel')) as checked:
            with self.assertRaisesRegex(AssertionError,'author check sentinel'):normal.load_policy()
        checked.assert_called_once_with()


if __name__=='__main__':unittest.main()
