#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admission and saved-model corruption controls; no native execution credit."""
from __future__ import annotations
from collections import Counter
import contextlib
import copy
import gzip
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_disk_init_owned_stat_metadata as original
import disk_init_fault_controls_stat_metadata_support as reader
import test_host_disk_init_fault_controls_stat_metadata as runner


class Admission(unittest.TestCase):
    def test_original_and_precisely_repaired_reference_recipes_keep_consumer_wrapper(self):
        result = reader.workflow_inventory()
        self.assertEqual(result['selected_target'], reader.TARGET)
        before = (ROOT / 'tools/disk_init_runtime.mk').read_text()
        old = '$(disk_init_runtime_consumer) tests/vfs_path_stat_support.py'
        new = '$(PYTHON) -B tests/vfs_path_stat_support.py'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'recipe.mk'
            for command, form in ((old, 'legacy-runtime-wrapper'), (new, 'direct-independent-producer')):
                path.write_text(before.replace(old, new).replace(new, command))
                self.assertEqual(reader.workflow_inventory(makefile=path)['reference_recipe_form'], form)
            for target, changed in ((new, '$(PYTHON) -O tests/vfs_path_stat_support.py'),
                    ('$(disk_init_runtime_consumer) tests/test_disk_init_owned_stat_metadata.py',
                     '$(PYTHON) -B tests/test_disk_init_owned_stat_metadata.py'),
                    ('--provider-report $(call disk_init_component_report,usercopy_providers_report)',
                     '--provider-report $(call disk_init_component_report,opening_report)'),
                    ('--original-path-report "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path/report.json"',
                     '--original-path-report /unrelated/report.json')):
                path.write_text(before.replace(old, new).replace(target, changed))
                with self.subTest(target=target), self.assertRaises(ValueError):
                    reader.workflow_inventory(makefile=path)

    def test_commands_keep_independent_builder_and_typed_candidate_roles(self):
        selection = dict(original_root='/original', provider_report=dict(path='/provider/report.json'),
            compilers=dict(core=dict(path='/core/compiler'), views=dict(path='/views/compiler-rebuilt-2')),
            native_selection=dict(runtime_selection=dict(baseline_report=dict(path='/original101/report.json'))))
        commands = reader.commands(selection, '/python', '/new')
        self.assertEqual([row[0] for row in commands], ['original-path-build', 'metadata-main'])
        self.assertEqual(commands[0][1][4], '/original/' + reader.BUILDER)
        self.assertNotIn('--profile-report', commands[0][1])
        self.assertIn('/original101/report.json', commands[1][1])
        self.assertIn('/new/original-path/report.json', commands[1][1])
        self.assertNotIn('/runtime102/report.json', commands[1][1])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            runner.parser().parse_args(['--runtime-r', '/candidate'])

    def test_recipe_rejects_added_commands_operands_and_prerequisites(self):
        before = (ROOT / 'tools/disk_init_runtime.mk').read_text()
        producer_end = '--output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path"'
        consumer_end = '--output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)"'
        changed = [before.replace(producer_end, producer_end + ' --core-compiler /unrelated/compiler'),
                   before.replace(consumer_end, consumer_end + ' --another-option ignored'),
                   before.replace(consumer_end, consumer_end + '\n\t$(PYTHON) required-additional-stage.py'),
                   before.replace(reader.TARGET + ': disk-init-runtime', reader.TARGET + ': disk-init-runtime extra')]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'makefile'
            for ordinal, text in enumerate(changed):
                path.write_text(text)
                with self.subTest(ordinal=ordinal), self.assertRaises(ValueError):
                    reader.workflow_inventory(makefile=path)

    def test_scope_preserves_host_normalization_and_original_target_identity(self):
        report = dict(schema=runner.SCHEMA, status='PASS', target=reader.TARGET, failed_launch=None,
            candidate_native_objects=102, full_linux_acceptance='HOLD', runtime_qualified=False,
            default_profile_changed=False, full_runtime_consumer_matrix_qualified=False,
            guest_credit_transferred=False, historical_reports_rewritten=False, validator_functions_replaced=False,
            original_make_invoked=False, actual_frame_normalization_qualified=False,
            guest_executions=0, privileged_host_calls=0, host_authored_normalization=True,
            original_path_object_host_only=True, both_original_mains_executed=True,
            full_original_metadata_consumer_completed=True, completed_original_consumers=1, actual_native_calls=15,
            original_metadata_native_calls=14, reference_prelink_gate_calls=1,
            actual_hia_compiler_executions=dict(views=2, core=1), ordinary_tool_invocations=dict(ld=2, nm=4),
            saved_verification_scope='complete saved metadata roots and original case/model/artifact readback')
        runner.scope(report)
        for key, value in dict(guest_executions=1, privileged_host_calls=1, runtime_qualified=True,
                original_make_invoked=True, actual_frame_normalization_qualified=True,
                host_authored_normalization=False, original_path_object_host_only=False,
                both_original_mains_executed=False, completed_original_consumers=True,
                original_metadata_native_calls=15, reference_prelink_gate_calls=True,
                actual_hia_compiler_executions=dict(views=2, core=True), ordinary_tool_invocations=dict(ld=1, nm=4),
                actual_native_calls=True, full_runtime_consumer_matrix_qualified=True).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.scope(dict(report, **{key: value}))

    def test_output_admission_preserves_original_sources_and_prior_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            selected = dict(original_root=str(base / 'original'), runtime_report=dict(path=str(base / 'candidate/report.json')),
                runtime_image=dict(path=str(base / 'candidate/guest32.elf')),
                native_selection=dict(runtime_selection=dict(baseline_report=dict(path=str(base / 'baseline/report.json')))),
                compilers={name: dict(path=str(base / name / 'compiler')) for name in ('core', 'views')},
                retained_artifact=dict(nested=[dict(path=str(base / 'retained/evidence.bin'))]))
            self.assertEqual(reader.admit_output(base / 'fresh', selected), base / 'fresh')
            for path in (base, base / 'original/new', base / 'candidate/new', base / 'baseline/new',
                         base / 'core/new', base / 'retained/new', ROOT / 'tools/new-metadata-evidence'):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    reader.admit_output(path, selected)
            (base / 'fresh').mkdir()
            with self.assertRaises(ValueError):
                reader.admit_output(base / 'fresh', selected)
            self.assertEqual(reader.admit_output(base / 'fresh', selected, existing=True), base / 'fresh')

    def test_source_snapshots_cannot_redirect_to_original_or_same_byte_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'source.py'; source.write_text('unchanged source\n')
            output = base / 'output'; (output / 'inputs').mkdir(parents=True)
            target = output / 'inputs/0000-source.py'; target.write_bytes(source.read_bytes())
            inputs = {str(source): reader.identity(source)}
            saved = {str(source): reader.identity(target)}
            reader.snapshot_inputs(inputs, saved, output)
            copy_path = output / 'same-byte-copy.py'; copy_path.write_bytes(source.read_bytes())
            for path in (source, copy_path):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    reader.snapshot_inputs(inputs, {str(source): reader.identity(path)}, output)
            for changed in ({}, dict(saved, extra=reader.identity(target))):
                with self.assertRaises(ValueError):
                    reader.snapshot_inputs(inputs, changed, output)

    def test_reference_artifact_roles_refuse_same_byte_redirects(self):
        directory = Path('/metadata/original-path')
        report = dict(output=str(directory), objects={'path_stat': dict(path=str(directory / 'objects/path-stat.o'),
            source=dict(path=str(directory / 'objects/path-stat.hepta')), empty_PATH_identical_compiles=2,
            compile_outputs=[dict(path=str(directory / f'objects/path-stat.compile-{i}.stdout')) for i in range(2)])},
            shared_library=dict(path=str(directory / 'admission/linked/native_vfs_path_stat.so')),
            gate_files={name: dict(path=str(directory / 'admission' / name))
                for name in ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')})
        reader.reference_roles(report, directory)
        mutations = [('objects', 'path_stat', 'path'), ('objects', 'path_stat', 'source', 'path'),
                     ('objects', 'path_stat', 'compile_outputs', 0, 'path'), ('shared_library', 'path'),
                     ('gate_files', 'bundle.bin', 'path'), ('gate_files', 'gate-output.bin', 'path')]
        for keys in mutations:
            altered = copy.deepcopy(report)
            row = altered
            for key in keys[:-1]:
                row = row[key]
            row[keys[-1]] = '/same-bytes-at-unrelated-path'
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                reader.reference_roles(altered, directory)


class SavedTraceControls(unittest.TestCase):
    """Small synthetic model records exercise refusal, never claim execution."""
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='metadata-trace-control-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.fixtures = []
        for family, module, case in (
                ('path', original.path_reference, original.path_reference.fixture('adapter-unit', 'stat', nr=4, output=0x40200ff9)),
                ('path', original.path_reference, original.path_reference.fixture('adapter-unit', 'lstat', nr=6, output=0)),
                ('at', original.at_reference, original.at_reference.fixture('adapter-unit', 'at', output=0x40006011))):
            packet, user, state = case.before
            reference = original.put(packet, 40 if family == 'at' else 32, original.BASE)
            self.fixtures.append((family, case.group, case.label, packet, user, state, reference,
                                  module.expected(reference, user, state)))
        self.observer = types.SimpleNamespace(**{name: getattr(original, name) for name in
            ('normalized', 'at_reference', 'path_reference', 'path_upgrade', 'put', 'word', 'MASK')},
            fixtures=lambda: iter(self.fixtures))
        self.rows, groups, statuses, upgrades = [], Counter(), Counter(), []
        compared = 0
        for family, group, label, packet, user, state, reference, prior in self.fixtures:
            request = original.normalized(packet)
            expected = original.at_reference.expected(request, user, state)
            upgrade = original.path_upgrade(family, group, label, packet, user, state, reference, prior, expected)
            if upgrade is not None:
                upgrades.append(upgrade)
            self.rows.append(dict(family=family, group=group, label=label, original_packet=packet.hex(),
                normalized_packet=request.hex(), original_reference_packet=reference.hex(),
                user_before=user.hex(), state_before=state.hex(), result=expected['status'],
                stage_after=expected['after'][1].hex(), state_after=expected['after'][2].hex(),
                native_original_path_compared=family == 'path', original_native_status=prior['status'] if family == 'path' else None,
                declared_semantic_upgrade=upgrade, all_requests_and_state_preserved=True))
            groups[family + ':' + group] += 1
            statuses[str(original.at_reference.signed(expected['status']))] += 1
            compared += 448 + 13344 + (13344 if family == 'path' else 0)
        self.report = dict(packet_calls=3, normalized_metadata_calls=3, original_path_native_calls=2,
            total_native_calls=14, complete_root_bytes_compared=compared + 6 * 13344,
            guard_bytes_checked=384 * 14, groups=dict(groups), signed_metadata_returns=dict(statuses),
            declared_path_semantic_upgrades=upgrades, incorrect_normalization_controls=reader.normalization_controls(self.observer))
        self.save()

    def save(self):
        path = self.directory / 'complete-calls.jsonl.gz'
        path.write_bytes(gzip.compress(b''.join((json.dumps(row, sort_keys=True) + '\n').encode() for row in self.rows), mtime=0))
        self.report['trace'] = reader.identity(path)

    def check(self):
        return reader.trace_readback(self.observer, self.report, self.directory)

    def test_complete_saved_model_readback_invokes_no_native_or_compiler(self):
        with mock.patch('ctypes.CDLL', side_effect=AssertionError('No library load')), \
             mock.patch('subprocess.run', side_effect=AssertionError('No tool invocation')), \
             mock.patch('subprocess.Popen', side_effect=AssertionError('No process launch')):
            result = self.check()
        self.assertEqual(result['ordered_fixtures'], 3)
        self.assertEqual(result['original_counts']['total_native_calls'], 14)
        self.assertEqual(result['additional_native_calls'], 0)
        self.assertEqual(result['saved_guard_bytes'], 0)
        self.assertEqual(result['saved_packet_call_outputs'], 0)

    def test_missing_duplicated_reordered_and_extra_rows_are_refused_after_rehash(self):
        before = copy.deepcopy(self.rows)
        mutations = (before[:-1], [*before[:-1], before[0]], list(reversed(before)), [*before, before[-1]])
        for rows in mutations:
            self.rows = copy.deepcopy(rows)
            self.save()
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                self.check()

    def test_full_input_output_roots_and_native_return_are_semantic_checks(self):
        before = copy.deepcopy(self.rows)
        for key in ('original_packet', 'normalized_packet', 'original_reference_packet', 'user_before',
                    'state_before', 'stage_after', 'state_after', 'result', 'original_native_status'):
            self.rows = copy.deepcopy(before)
            value = self.rows[0][key]
            self.rows[0][key] = value ^ 1 if isinstance(value, int) else ('ff' if value[:2] != 'ff' else '00') + value[2:]
            self.save()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()

    def test_scope_and_unlisted_upgrade_cannot_be_added_to_trace(self):
        before = copy.deepcopy(self.rows)
        for key, value in dict(result=False, native_original_path_compared=False,
                declared_semantic_upgrade={'unlisted': True}, all_requests_and_state_preserved=False).items():
            self.rows = copy.deepcopy(before)
            self.rows[0][key] = value
            self.save()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()

    def test_count_and_normalization_control_changes_are_refused(self):
        before = copy.deepcopy(self.report)
        for key in reader.COUNTERS:
            self.report = copy.deepcopy(before)
            self.report[key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()
        self.report = copy.deepcopy(before)
        self.report['incorrect_normalization_controls'][0]['native_result'] ^= 1
        with self.assertRaisesRegex(ValueError, 'six normalization controls'):
            self.check()


if __name__ == '__main__':
    unittest.main(verbosity=2)
