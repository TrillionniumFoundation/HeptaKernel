#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Controls for native component identity and honest candidate coverage."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_native_support as native
import test_host_disk_init_fault_controls_native as runner


class WorkflowControls(unittest.TestCase):
    def test_original_fifteen_native_recipes_have_exact_component_roles(self):
        inventory = native.workflow_inventory()
        self.assertEqual(inventory['target_count'], 83)
        self.assertEqual(len(inventory['selected_targets']), 15)
        self.assertEqual(len({row[1] for row in native.CONSUMERS}), 15)
        self.assertEqual(len({role for _, _, args in native.CONSUMERS for role in args.values()}), 9)
        self.assertTrue(all('--runtime-report' not in role for _, _, args in native.CONSUMERS for role in args))

    def test_modified_report_role_and_inserted_runtime_operand_refused(self):
        text = native.MAKEFILE.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'runtime.mk'
            for before, after in (
                ('callback_observe_report)', 'exit_publish_report)'),
                ('tests/test_disk_init_callback_observe.py', 'tests/test_disk_init_callback_observe.py --runtime-report /other/report.json')):
                path.write_text(text.replace(before, after, 1))
                with self.subTest(before=before), self.assertRaisesRegex(ValueError, 'recipe'):
                    native.workflow_inventory(makefile=path)

    def test_unknown_duplicate_and_empty_selections_refused(self):
        for selected in ([], ['missing'], [native.CONSUMERS[0][0]] * 2):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                native.targets(selected)
        chosen = [native.CONSUMERS[-1][0], native.CONSUMERS[0][0]]
        self.assertEqual(native.targets(chosen), [native.CONSUMERS[0], native.CONSUMERS[-1]])

    def test_driver_rejects_abbreviations_and_unbound_report_flags(self):
        for args in (['--runtime-r', '/candidate/report.json'], ['--native-report', '/foreign/report.json']):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)


class ObjectIdentityControls(unittest.TestCase):
    def test_whole_object_membership_requires_exact_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, other = Path(tmp) / 'original.o', Path(tmp) / 'unselected.o'
            path.write_bytes(b'not executed: selected object fixture')
            other.write_bytes(path.read_bytes())
            receipt = native.identity(path)
            object_row = dict(path=receipt['path'], object_sha256=receipt['sha256'])
            component = dict(native=object_row)
            whole = [dict(object_row, text_base=0x101000, text_bytes=37)]
            bound = native.bind_component(component, 'usercopy_frame_report', whole)
            self.assertEqual(bound[0]['object'], receipt)
            self.assertEqual(bound[0]['image_object'], receipt)
            self.assertEqual(bound[0]['object_relation'], 'same-path')
            self.assertEqual(bound[0]['complete_object_bytes_compared'], len(path.read_bytes()))
            self.assertIs(bound[0]['full_object_bytes_equal'], True)
            for replacement in ([], whole * 2,
                                [dict(whole[0], object_sha256='0' * 64)]):
                with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, 'candidate image'):
                    native.bind_component(component, 'usercopy_frame_report', replacement)
            path.write_bytes(path.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'digest changed'):
                native.bind_component(component, 'usercopy_frame_report', whole)

    def test_unique_complete_object_copy_retains_both_distinct_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, copied = Path(tmp) / 'component.o', Path(tmp) / 'image.o'
            path.write_bytes(bytes(range(256)) * 3)
            copied.write_bytes(path.read_bytes())
            receipt = native.identity(path)
            component = dict(native=dict(path=str(path), object_sha256=receipt['sha256']))
            row = dict(path=str(copied), object_sha256=receipt['sha256'], text_base=0x101000)
            result = native.bind_component(component, 'usercopy_frame_report', [row])[0]
            self.assertEqual(result['object'], receipt)
            self.assertEqual(result['image_object'], native.identity(copied))
            self.assertEqual(result['loaded'], row)
            self.assertEqual(result['object_relation'], 'identical-object-copy')
            self.assertEqual(result['complete_object_bytes_compared'], 768)
            self.assertIs(result['full_object_bytes_equal'], True)
            for offset in (0, 255, 767):
                changed = bytearray(path.read_bytes()); changed[offset] ^= 1
                copied.write_bytes(changed)
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, 'identity changed'):
                    native.bind_component(component, 'usercopy_frame_report', [row])
                copied.write_bytes(path.read_bytes())

    def test_ambiguous_copy_and_wrong_same_path_cannot_fall_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ('component.o', 'image.o', 'duplicate.o')]
            for path in paths:
                path.write_bytes(b'complete object copy fixture')
            receipt = native.identity(paths[0])['sha256']
            component = dict(native=dict(path=str(paths[0]), object_sha256=receipt))
            rows = [dict(path=str(path), object_sha256=receipt) for path in paths]
            for whole in (rows[1:], rows[1:2] * 2,
                          [dict(rows[0], object_sha256='0' * 64), rows[1]]):
                with self.subTest(whole=whole), self.assertRaisesRegex(ValueError, 'candidate image'):
                    native.bind_component(component, 'usercopy_frame_report', whole)
            bound = native.bind_component(component, 'usercopy_frame_report', rows)
            self.assertEqual(bound[0]['image_object']['path'], str(paths[0]))

    def test_two_graph_objects_cannot_claim_one_image_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ('a.o', 'b.o', 'image.o')]
            for path in paths:
                path.write_bytes(b'identical retained graph inputs')
            digest = native.identity(paths[0])['sha256']
            component = dict(object_paths=[str(path) for path in paths[:2]],
                             object_sha256=[digest, digest])
            whole = [dict(path=str(paths[2]), object_sha256=digest)]
            with self.assertRaisesRegex(ValueError, 'Repeated component mapping'):
                native.bind_component(component, 'usercopy_providers_report', whole)

    def test_primary_caller_and_complete_graph_are_required(self):
        a = dict(path='/fixed/a.o', object_sha256='a' * 64)
        part = dict(caller=a, graph=dict(object_paths=[a['path']], object_sha256=[a['object_sha256']]))
        self.assertEqual(native.object_records(part, 'exec_start_report'), [(a['path'], a['object_sha256'])])
        for changed in (dict(part, caller=dict(a, path='/different.o')),
                        dict(part, graph=dict(object_paths=[a['path']] * 2, object_sha256=[a['object_sha256']] * 2)),
                        dict(part, graph=dict(object_paths=[a['path']], object_sha256=[]))):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                native.object_records(changed, 'exec_start_report')
        self.assertEqual(native.object_records(dict(caller=a), 'anon_start_report'), [(a['path'], a['object_sha256'])])

    def test_component_receipt_must_still_match_actual_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            path.write_bytes(b'{"status":"COMPILED"}\n')
            row = native.identity(path)
            base = dict(native=dict(usercopy_providers=dict(fionread_report=row)))
            self.assertEqual(native.component_receipt(base, 'usercopy_providers.fionread_report'), row)
            path.write_bytes(b'{"status":"FAIL"}\n')
            with self.assertRaisesRegex(ValueError, 'changed'):
                native.component_receipt(base, 'usercopy_providers.fionread_report')

    def test_commands_use_original_wrapper_baseline_and_each_exact_component(self):
        selection = dict(original_root='/retained/original', runtime_selection=dict(baseline_report=dict(path='/retained/101.json')),
            components={role: dict(path='/retained/' + role + '.json')
                        for _, _, arguments in native.CONSUMERS for role in arguments.values()})
        for row in native.CONSUMERS:
            with self.subTest(target=row[0]):
                argv = native.command(row, selection, '/qualified/python', '/new/output')
                self.assertEqual(argv[:4], ['/qualified/python', '-I', '-S', '-B'])
                self.assertEqual(argv[4:9], ['/retained/original/' + native.ORIGINAL_WRAPPER,
                    '--profile', 'frozen-open', '--profile-report', '/retained/101.json'])
                self.assertEqual(argv[9:11], ['--', '/retained/original/tests/' + row[1]])
                self.assertEqual(argv[-2:], ['--output', '/new/output'])
                self.assertNotIn('--runtime-report', argv)
                for option, role in row[2].items():
                    self.assertEqual(argv[argv.index('--' + option) + 1], selection['components'][role]['path'])

    def test_complete_census_detects_added_changed_and_linked_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'trace').write_bytes(b'complete original bytes')
            before = native.census(root)
            (root / 'trace').write_bytes(b'complete altered bytes')
            self.assertNotEqual(native.census(root), before)
            (root / 'unlisted').write_bytes(b'new')
            self.assertEqual(set(native.census(root)), {'trace', 'unlisted'})
            (root / 'alias').symlink_to(root / 'trace')
            with self.assertRaisesRegex(ValueError, 'symbolic link'):
                native.census(root)


class ScopeControls(unittest.TestCase):
    def test_subset_does_not_acquire_full_consumer_or_guest_credit(self):
        target = native.CONSUMERS[0][0]
        report = dict(schema=runner.SCHEMA, status='PASS', failed_launch=None, full_linux_acceptance='HOLD',
            candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
            full_runtime_consumer_matrix_qualified=False, guest_credit_transferred=False,
            historical_reports_rewritten=False, validator_functions_replaced=False,
            full_semantic_replay_added_by_adapter=False, guest_executions=0, privileged_host_calls=0,
            selected_targets=[target], results=[dict(target=target)], completed_original_consumers=1,
            full_native15_consumers_completed=False)
        self.assertEqual(runner.scope(report), [native.CONSUMERS[0]])
        changes = dict(full_native15_consumers_completed=True, runtime_qualified=True,
            full_runtime_consumer_matrix_qualified=True, default_profile_changed=True,
            guest_credit_transferred=True, guest_executions=1, privileged_host_calls=1,
            full_semantic_replay_added_by_adapter=True, completed_original_consumers=True,
            failed_launch={'returncode': 1})
        for key, value in changes.items():
            changed = copy.deepcopy(report); changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.scope(changed)


if __name__ == '__main__':
    unittest.main(verbosity=2)
