#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tampering checks for the fixed-candidate resource observer adapter."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_controls_resource_support as support


class ResourceControls(unittest.TestCase):
    def test_closed_source_inverse(self):
        raw=(ROOT/support.ORIGINAL).read_bytes()
        generated,edits=support.derive(raw);restored=generated.decode()
        for edit in reversed(edits):
            self.assertEqual(restored.count(edit['after']),edit['count'])
            restored=restored.replace(edit['after'],edit['before'])
        self.assertEqual(restored.encode(),raw)
        with self.assertRaises(ValueError):support.derive(raw+b'\n')

    def test_complete_recipe(self):
        self.assertEqual(support.recipe(ROOT)['prerequisites'],['disk-init-runtime'])
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'tools').mkdir()
            raw=(ROOT/'tools/disk_init_runtime.mk').read_text()
            (root/'tools/disk_init_runtime.mk').write_text(raw.replace(
                'test-disk-init-resource-layout: disk-init-runtime',
                'test-disk-init-resource-layout: unrelated',1))
            with self.assertRaises(ValueError):support.recipe(root)

    def test_catalog_and_scope(self):
        report=dict(schema=support.OBSERVER_SCHEMA,status='PASS',full_linux_acceptance='HOLD',
            runtime_qualified=False,privileged_host_executions=0,guest_executions=0,
            physical_runtime_execution_claimed=False,same_process_positive_readback=True,
            all_inputs_and_report_reread=True,
            literal_shape_controls=[dict(name=n,result='REJECTED') for n in support.LITERAL_NAMES],
            controls=[dict(name=n,result='REJECTED') for n in support.RECEIPT_NAMES])
        support.control_scope(report)
        for key,value in [('guest_executions',False),('full_linux_acceptance','PASS'),
                          ('runtime_qualified',True),('physical_runtime_execution_claimed',True)]:
            edited=copy.deepcopy(report);edited[key]=value
            with self.assertRaises(ValueError):support.control_scope(edited)
        edited=copy.deepcopy(report);edited['controls'][-1]=edited['controls'][0]
        with self.assertRaises(ValueError):support.control_scope(edited)
        edited=copy.deepcopy(report);edited['literal_shape_controls'].reverse()
        with self.assertRaises(ValueError):support.control_scope(edited)

    def test_strict_scalar_types(self):
        self.assertNotEqual(support.canonical({'x':1}),support.canonical({'x':True}))
        self.assertNotEqual(support.canonical({'x':1}),support.canonical({'x':1.0}))
        with self.assertRaises(ValueError):support.canonical({'x':float('nan')})

    def test_replay_compares_full_files(self):
        with tempfile.TemporaryDirectory() as temp:
            saved=Path(temp)/'saved';fresh=Path(temp)/'fresh'
            for root in (saved,fresh):
                root.mkdir();(root/'input.hepta').write_bytes(b'original\n')
                (root/'report.json').write_text(json.dumps({'output':str(root),'physical':102}))
            self.assertEqual(support.compare_replay(saved,fresh)['compared_files'],2)
            (fresh/'input.hepta').write_bytes(b'altered\n')
            with self.assertRaises(ValueError):support.compare_replay(saved,fresh)
            (fresh/'input.hepta').write_bytes(b'original\n')
            (fresh/'report.json').write_text(json.dumps({'output':str(fresh),'physical':102.0}))
            with self.assertRaises(ValueError):support.compare_replay(saved,fresh)


if __name__=='__main__':unittest.main()
