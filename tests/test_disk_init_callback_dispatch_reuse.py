#!/usr/bin/env python3
"""Check exact provider reuse independently of native compiler availability."""
from __future__ import annotations
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_callback_dispatch_build_support as dispatch


class ProviderReuseTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.core=self.root/'core'
        self.core.write_bytes(b'qualified core fixture')
        self.compiler_dir=self.root/'disjoint'
        self.compiler_dir.mkdir()
        (self.compiler_dir/'compiler-rebuilt-2').write_bytes(b'qualified disjoint fixture')
        self.provider_dir=self.root/'original-finish'
        self.provider_dir.mkdir()
        self.report_path=self.provider_dir/'report.json'
        self.original=dict(output=str(self.provider_dir),
            compilers=dict(core=dispatch.identity(self.core),
                disjoint=dispatch.identity(self.compiler_dir/'compiler-rebuilt-2')),
            caller=dict(path=str(self.provider_dir/'original.o'),object_sha256='unchanged-fixture'))
        self.write_report()

    def write_report(self):
        self.report_path.write_text(json.dumps(self.original)+'\n')

    def reuse(self):
        return dispatch.provider_build(self.root/'dispatch',core_compiler=self.core,
            disjoint_compiler_dir=self.compiler_dir,original_provider_report=self.report_path)

    def test_reuses_original_row_without_recompiling(self):
        with patch.object(dispatch.finish,'build',side_effect=AssertionError('provider recompiled')) as build, \
                patch.object(dispatch.finish,'verify',return_value=self.original) as verify:
            original,receipt=self.reuse()
        build.assert_not_called()
        verify.assert_called_once_with(self.original)
        self.assertEqual(original,self.original)
        self.assertEqual(original['caller'],self.original['caller'])
        self.assertEqual(receipt,dispatch.identity(self.report_path))
        self.assertFalse((self.root/'dispatch').exists())

    def test_rejects_unqualified_provider(self):
        with patch.object(dispatch.finish,'verify',side_effect=AssertionError('invalid provider')):
            with self.assertRaisesRegex(AssertionError,'invalid provider'):
                self.reuse()

    def test_rejects_different_core_compiler(self):
        self.core.write_bytes(b'other core fixture')
        with patch.object(dispatch.finish,'verify',return_value=self.original):
            with self.assertRaises(AssertionError):
                self.reuse()

    def test_rejects_different_disjoint_compiler(self):
        (self.compiler_dir/'compiler-rebuilt-2').write_bytes(b'other disjoint fixture')
        with patch.object(dispatch.finish,'verify',return_value=self.original):
            with self.assertRaises(AssertionError):
                self.reuse()

    def test_rejects_report_at_a_different_output_location(self):
        self.original['output']=str(self.root/'different-provider')
        self.write_report()
        with patch.object(dispatch.finish,'verify') as verify:
            with self.assertRaises(AssertionError):
                self.reuse()
        verify.assert_not_called()

    def test_rejects_report_change_during_qualification(self):
        def changed_report(original):
            self.report_path.write_text(json.dumps(original)+'\n\n')
            return original
        with patch.object(dispatch.finish,'verify',side_effect=changed_report):
            with self.assertRaises(AssertionError):
                self.reuse()

    def test_default_build_still_creates_its_original_provider(self):
        output=self.root
        with patch.object(dispatch.finish,'build',return_value=self.original) as build:
            original,receipt=dispatch.provider_build(output,core_compiler=self.core,
                disjoint_compiler_dir=self.compiler_dir)
        build.assert_called_once_with(output/'original-finish',core_compiler=self.core,
            disjoint_compiler_dir=self.compiler_dir)
        self.assertEqual(original,self.original)
        self.assertEqual(receipt,dispatch.identity(self.report_path))


if __name__=='__main__':
    unittest.main()
