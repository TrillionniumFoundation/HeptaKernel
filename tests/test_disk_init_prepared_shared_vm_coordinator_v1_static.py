#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/ABI and frozen-input controls; no compiler or subject execution."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
if sys.flags.optimize or not __debug__:
    raise SystemExit('static reader controls require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_prepared_shared_vm_coordinator_v1_build_support as subject


class SourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source=subject.SOURCE.read_bytes()
        cls.abi=json.loads(subject.ABI.read_bytes())
        cls.wire=json.loads(subject.WIRE.read_bytes())

    def rejected(self,edit):
        abi=copy.deepcopy(self.abi);wire=copy.deepcopy(self.wire)
        edit(abi,wire)
        with self.assertRaises(AssertionError):
            subject.declaration_checks(self.source,abi,wire)

    def test_original_binding(self):
        row=subject.source_binding()
        self.assertEqual(row['declaration']['metadata']['records'],14)
        self.assertEqual(row['declaration']['metadata']['external_calls'],19)
        self.assertEqual(row['declaration']['machine_argument_words'],6)

    def test_full_width_prepare_return_is_required(self):
        self.rejected(lambda abi,wire:abi['metadata']['imports']['native_disk_init_brk_prepare_v1'].update(result=3))

    def test_mutable_capture_contract_is_required(self):
        self.rejected(lambda abi,wire:abi['metadata']['imports']['native_disk_init_brk_prepare_capture_v1'].update(parameters=[6]))

    def test_privileged_effect_cannot_be_erased(self):
        self.rejected(lambda abi,wire:abi['metadata']['imports']['native_disk_init_anon_publish'].update(effects=14))

    def test_metadata_record_count_is_exact(self):
        self.rejected(lambda abi,wire:abi['metadata'].update(records=13))

    def test_root_extent_is_exact(self):
        self.rejected(lambda abi,wire:abi.update(root_bytes=[12288,12288,40000]))

    def test_source_call_count_is_independently_checked(self):
        old=b'{"function":"native_disk_init_brk_prepare_v1"}'
        self.assertEqual(self.source.count(old),1)
        changed=self.source.replace(old,b'{"function":"native_disk_init_brk_finish"}')
        abi=copy.deepcopy(self.abi);wire=copy.deepcopy(self.wire)
        abi['source_sha256']=wire['source_sha256']=subject.sha(changed)
        with self.assertRaises(AssertionError):
            subject.declaration_checks(changed,abi,wire)

    def test_export_parameter_contract_is_exact(self):
        def edit(abi,wire):
            abi['metadata']['exports'][subject.EXPORTS['brk_syscall']]['parameters']=[6,7,6]
        self.rejected(edit)


class FrozenInputs(unittest.TestCase):
    def fixture(self,base):
        source=base/'source';source.mkdir()
        (source/'nested').mkdir()
        (source/'text').write_bytes(b'non-executable source bytes\n')
        (source/'text').chmod(0o640)
        (source/'nested'/'asset').write_bytes(b'opaque retained data\n')
        (source/'nested'/'asset').chmod(0o600)
        return source

    def test_snapshot_preserves_all_bytes_and_modes(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            base=Path(temporary);source=self.fixture(base)
            before=subject.tree_inventory(source);snapshot=base/'snapshot'
            subject.copy_tree(source,snapshot,before)
            self.assertEqual(subject.tree_inventory(source),before)
            self.assertEqual(subject.tree_inventory(snapshot),before)

    def test_changed_source_bytes_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            base=Path(temporary);source=self.fixture(base);before=subject.tree_inventory(source)
            (source/'text').write_bytes(b'changed\n')
            with self.assertRaises(AssertionError):subject.copy_tree(source,base/'snapshot',before)

    def test_changed_source_mode_is_refused(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            base=Path(temporary);source=self.fixture(base);before=subject.tree_inventory(source)
            (source/'text').chmod(0o600)
            with self.assertRaises(AssertionError):subject.copy_tree(source,base/'snapshot',before)

    def test_symlink_is_refused(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            source=self.fixture(Path(temporary))
            (source/'alias').symlink_to(source/'text')
            with self.assertRaises(AssertionError):subject.tree_inventory(source)

    def test_added_source_file_is_refused(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            base=Path(temporary);source=self.fixture(base);before=subject.tree_inventory(source)
            (source/'extra').write_bytes(b'not in frozen inventory')
            with self.assertRaises(AssertionError):subject.copy_tree(source,base/'snapshot',before)

    def test_snapshot_cannot_recurse_inside_source(self):
        with tempfile.TemporaryDirectory(prefix='prepared-vm-reader-') as temporary:
            source=self.fixture(Path(temporary));before=subject.tree_inventory(source)
            with self.assertRaises(AssertionError):subject.copy_tree(source,source/'snapshot',before)


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps(dict(status='PASS' if result.wasSuccessful() else 'FAIL',
        tests=result.testsRun,subject_compiler_invocations=0,subject_native_calls=0,
        privileged_executions=0,guest_executions=0)))
    if not result.wasSuccessful():raise SystemExit(1)
