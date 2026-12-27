#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact derived-output readback controls; no native calls or QEMU launches."""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_disk_init_wait4_nochild_guest as guest


class DerivedScratchReadback(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='wait4-derived-readback-');self.addCleanup(temp.cleanup)
        self.root=Path(temp.name);self.original=self.root/'original';self.review=self.root/'review'
        self.original.mkdir();self.review.mkdir()

    def pair(self,family='iovec'):
        filename='expected-'+family+'-scratch.bin';raw=bytes(range(256))*160
        for folder in (self.original,self.review):(folder/filename).write_bytes(raw)
        saved=dict(status='PASS',actual_syscalls=17,complete_vector_scratch_bytes_compared=len(raw),
                   registers=dict(raw_sha256='retained-register-observation'),
                   expected_vector_scratch=guest.identity(self.original/filename))
        observed=copy.deepcopy(saved);observed['expected_vector_scratch']=guest.identity(self.review/filename)
        case=dict(name='original-'+family,module='test_disk_init_owned_'+family+'_runtime')
        return case,observed,saved

    def compare(self,case,observed,saved):
        return guest.compare_saved_observation(case,observed,saved,self.original,self.review)

    def test_original_three_observers_preserve_complete_bytes_at_explicit_new_paths(self):
        for family in ('iovec','piov','piov2'):
            with self.subTest(family=family):
                case,observed,saved=self.pair(family);before=json.dumps([observed,saved],sort_keys=True)
                self.assertNotEqual(observed,saved)
                rows=self.compare(case,observed,saved)
                self.assertEqual(rows[0]['complete_bytes_compared'],40960)
                self.assertEqual(rows[0]['original'],saved['expected_vector_scratch'])
                self.assertEqual(rows[0]['replayed'],observed['expected_vector_scratch'])
                self.assertEqual(json.dumps([observed,saved],sort_keys=True),before)
                # File names are fixed by the unchanged original observer,
                # whose complete source is pinned by the guest cohort.
                tree=ast.parse((ROOT/'tests'/(case['module']+'.py')).read_bytes())
                declarations=[node.value.right.value for node in ast.walk(tree) if isinstance(node,ast.Assign)
                    and any(isinstance(t,ast.Name) and t.id=='scratch' for t in node.targets)
                    and isinstance(node.value,ast.BinOp) and isinstance(node.value.right,ast.Constant)]
                self.assertEqual(declarations,['expected-'+family+'-scratch.bin'])

    def test_changed_scratch_bytes_fail_even_with_an_updated_receipt(self):
        case,observed,saved=self.pair();path=self.review/'expected-iovec-scratch.bin';raw=path.read_bytes()
        path.write_bytes(bytes([raw[0]^1])+raw[1:]);observed['expected_vector_scratch']=guest.identity(path)
        with self.assertRaisesRegex(ValueError,'Complete replayed vector scratch'):
            self.compare(case,observed,saved)

    def test_misnamed_escaped_and_reused_original_paths_are_refused(self):
        case,observed,saved=self.pair()
        for path in (self.review/'other.bin',self.root/'expected-iovec-scratch.bin',self.original/'expected-iovec-scratch.bin'):
            changed=copy.deepcopy(observed);changed['expected_vector_scratch']['path']=str(path)
            with self.subTest(path=path),self.assertRaisesRegex(ValueError,'scratch path'):
                self.compare(case,changed,saved)
        with self.assertRaisesRegex(ValueError,'directories overlap'):
            guest.compare_saved_observation(case,saved,saved,self.original,self.original)

    def test_every_other_observation_field_remains_exact(self):
        case,observed,saved=self.pair()
        for changed in (dict(observed,actual_syscalls=18),dict(observed,registers={'raw_sha256':'changed'}),
                        dict(observed,new_unbound_claim=True)):
            with self.assertRaisesRegex(ValueError,'Saved full original guest observation'):
                self.compare(case,changed,saved)

    def test_receipt_fields_sizes_and_counter_types_are_bound(self):
        case,observed,saved=self.pair()
        variants=[]
        for value in (40959,40960.0,True):variants.append(dict(observed,complete_vector_scratch_bytes_compared=value))
        extra=copy.deepcopy(observed);extra['expected_vector_scratch']['extra']='unbound';variants.append(extra)
        missing=copy.deepcopy(observed);missing.pop('expected_vector_scratch');variants.append(missing)
        for changed in variants:
            with self.subTest(changed=changed.get('complete_vector_scratch_bytes_compared')),self.assertRaises(ValueError):
                self.compare(case,changed,saved)

    def test_unlisted_observers_have_no_path_comparison_exception(self):
        case,observed,saved=self.pair();case['module']='test_disk_init_owned_open_runtime'
        with self.assertRaisesRegex(ValueError,'Saved full original guest observation'):
            self.compare(case,observed,saved)
        self.assertEqual(self.compare(case,saved,saved),[])


if __name__=='__main__':unittest.main(verbosity=2)
