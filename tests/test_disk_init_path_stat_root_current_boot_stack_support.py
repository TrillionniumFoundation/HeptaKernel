#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admission and complete replay comparison tests; no HIA compilation or guests."""
from __future__ import annotations
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_path_stat_root_current_boot_stack as controls


class ReplayComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='root-stat-boot-control-test-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve()

    def fixture(self,name,binary=b'\x7fELF\x00fixture\xff'):
        root=self.root/name;root.mkdir()
        (root/'machine.o').write_bytes(binary)
        controls.write_json(root/'image-proof.json',dict(address=123,object=controls.identity(root/'machine.o')))
        controls.write_json(root/'report.json',dict(status='PASS',output=str(root),
            proof=controls.identity(root/'image-proof.json'),external_path='/source/frozen/input.o'))
        return root

    def refresh(self,root):
        proof=json.loads((root/'image-proof.json').read_bytes())
        proof['object']=controls.identity(root/'machine.o')
        controls.write_json(root/'image-proof.json',proof)
        report=json.loads((root/'report.json').read_bytes())
        report['proof']=controls.identity(root/'image-proof.json')
        controls.write_json(root/'report.json',report)

    def test_different_output_roots_preserve_complete_nested_receipt_comparison(self):
        a=self.fixture('a');b=self.fixture('b')
        self.assertNotEqual((a/'report.json').read_bytes(),(b/'report.json').read_bytes())
        self.assertEqual(controls.canonical_artifacts(a),controls.canonical_artifacts(b))

    def test_changed_binary_remains_visible_after_all_receipts_are_refreshed(self):
        a=self.fixture('a');b=self.fixture('b')
        raw=bytearray((b/'machine.o').read_bytes());raw[-1]^=1;(b/'machine.o').write_bytes(raw)
        self.refresh(b)
        self.assertNotEqual(controls.canonical_artifacts(a),controls.canonical_artifacts(b))

    def test_stale_internal_receipt_is_refused_before_normalization(self):
        root=self.fixture('a');(root/'machine.o').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'Stale internal artifact receipt'):
            controls.canonical_artifacts(root)

    def test_every_json_value_and_additional_artifact_remains_visible(self):
        a=self.fixture('a');b=self.fixture('b')
        proof=json.loads((b/'image-proof.json').read_bytes());proof['address']=124
        controls.write_json(b/'image-proof.json',proof);self.refresh(b)
        self.assertNotEqual(controls.canonical_artifacts(a),controls.canonical_artifacts(b))
        c=self.fixture('c');(c/'extra.bin').write_bytes(b'extra')
        self.assertNotEqual(controls.canonical_artifacts(a),controls.canonical_artifacts(c))

    def test_symlink_and_missing_receipt_target_are_refused(self):
        root=self.fixture('a');(root/'linked.o').symlink_to(root/'machine.o')
        with self.assertRaisesRegex(ValueError,'Symlink'):controls.canonical_artifacts(root)
        (root/'linked.o').unlink()
        controls.write_json(root/'report.json',dict(path=str(root/'missing.json'),bytes=0,sha256='0'*64))
        with self.assertRaisesRegex(ValueError,'Unlisted internal artifact'):controls.canonical_artifacts(root)

    def test_duplicate_json_key_is_not_hidden_by_normalization(self):
        root=self.fixture('a');(root/'report.json').write_bytes(b'{"status":"FAIL","status":"PASS"}')
        with self.assertRaises(ValueError):controls.canonical_artifacts(root)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='root-stat-boot-admission-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve()

    def test_complete_original_source_is_pinned(self):
        row=controls.check_original();self.assertEqual(row['sha256'],controls.ORIGINAL_SHA256)
        real=Path.read_bytes
        def changed(path):
            raw=real(path)
            return raw+b'\n# changed source\n' if path==controls.ORIGINAL else raw
        with mock.patch.object(Path,'read_bytes',changed),self.assertRaisesRegex(
                ValueError,'Complete original boot-stack control source differs'):
            controls.check_original()

    def test_legacy_image_is_rejected_before_any_control_runs(self):
        image=self.root/'image.json';controls.write_json(image,dict(schema='heptakernel.disk-init-runtime-build.v1',status='BUILT'))
        output=self.root/'out'
        with mock.patch.object(controls.original,'run_controls') as execute,self.assertRaisesRegex(
                ValueError,'Expected an explicit current103 image'):
            controls.build(image,self.root/'transport.json',output)
        execute.assert_not_called()
        failed=json.loads((output/'report.json').read_bytes())
        self.assertEqual(failed['status'],'FAIL')
        self.assertFalse(failed['complete_current_image_and_transport_verified'])
        self.assertEqual(failed['assembler_invocations'],0)
        self.assertEqual(failed['guest_executions'],0)

    def test_transport_rejection_is_never_substituted_with_a_structural_view(self):
        image=self.root/'image.json'
        controls.write_json(image,dict(schema=controls.view_owner.IMAGE_SCHEMA,status='LINKED'))
        transport=mock.Mock();transport.verify.side_effect=ValueError('original proof refused')
        with mock.patch.object(controls.view_owner,'_owners',return_value=(object(),transport)), \
             mock.patch.object(controls.view_owner,'observer_view') as view, \
             mock.patch.object(controls.original,'run_controls') as execute, \
             self.assertRaisesRegex(ValueError,'original proof refused'):
            controls.build(image,self.root/'transport.json',self.root/'out')
        view.assert_not_called();execute.assert_not_called()

    def test_scope_and_integer_counts_cannot_be_promoted(self):
        report=dict(schema=controls.SCHEMA,status='PASS',output=str(self.root),full_linux_acceptance='HOLD',
            complete_current_image_and_transport_verified=True,original_control_source_unchanged=True,
            original_control_started=True,
            all_inputs_reread=True,original_rejection_controls=48,assembler_invocations=42,
            **dict.fromkeys(controls.FALSE_FLAGS,False),**dict.fromkeys(controls.ZERO_COUNTS,0))
        controls.envelope(report,self.root/'report.json')
        for field in controls.ZERO_COUNTS:
            for value in (False,True,1):
                with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                    controls.envelope(dict(report,**{field:value}),self.root/'report.json')
        for field in controls.FALSE_FLAGS:
            with self.subTest(field=field),self.assertRaises(ValueError):
                controls.envelope(dict(report,**{field:True}),self.root/'report.json')
        for field in ('complete_current_image_and_transport_verified','original_control_started',
                      'original_control_source_unchanged','all_inputs_reread'):
            for value in (False,0,1):
                with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                    controls.envelope(dict(report,**{field:value}),self.root/'report.json')
        for field in ('original_rejection_controls','assembler_invocations'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                controls.envelope(dict(report,**{field:1}),self.root/'report.json')

    def test_saved_mode_cannot_select_a_different_image_or_execute(self):
        with mock.patch.object(controls,'verify') as verify, \
             mock.patch.object(controls,'build') as build, \
             contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as failure:
            controls.main(['--verify-only','saved.json','--image-report','other.json'])
        self.assertEqual(failure.exception.code,2);verify.assert_not_called();build.assert_not_called()


if __name__=='__main__':unittest.main()

