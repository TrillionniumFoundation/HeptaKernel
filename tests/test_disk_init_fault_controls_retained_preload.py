#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Import-order controls using original module bodies, without semantic replay.

Minimal report fixtures authenticate real observer source bytes. The census
fixture isolates the ambient-module portion of the original source inventory;
it does not claim validation of a candidate or archived Linux dependencies.
"""
from __future__ import annotations
import contextlib
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import test_saved_disk_init_fault_controls_native as runner


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + '\n')
    return runner.identity(path)


def fixture(directory):
    selection = dict(original_root=str(ROOT), source_roles={
        'tests/' + script: runner.identity(ROOT / 'tests' / script)
        for _, script, _ in runner.retained.CONSUMERS})
    indexed = []
    for number, (target, script, _) in enumerate(runner.retained.CONSUMERS):
        report = dict(status='PASS', source_inputs={
            'tests/' + script: selection['source_roles']['tests/' + script]})
        path = directory / (str(number) + '.json')
        indexed.append(dict(target=target, report=write(path, report)))
    return selection, dict(results=indexed)


def ambient_sources():
    paths = set()
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_file() and path.is_relative_to(ROOT):
                paths.add(path)
    return sorted(paths)


def probe(mode):
    """Fresh interpreter: real imports; no old main or saved reader is called."""
    with tempfile.TemporaryDirectory(prefix='retained-preload-order-') as tmp:
        directory = Path(tmp)
        selection, campaign = fixture(directory)
        matrix = types.SimpleNamespace(legacy=types.SimpleNamespace(source_paths=ambient_sources),
            __file__=str(ROOT / 'tests/test_guest_disk_init_device_prepare_string_v1.py'),
            qmp_binding=types.SimpleNamespace(__file__=str(ROOT / 'tools/runtime103_qmp_binding.py')))
        built = dict(source_inputs={})
        before = runner.sources(None, matrix, built, selection)
        if mode == 'inventory':
            preload = runner.preload_observers(campaign, selection)
            frozen = runner.sources(None, matrix, built, selection)
            assert runner.preload_observers(campaign, selection) == preload
            final = runner.sources(None, matrix, built, selection)
            added = sorted(set(frozen) - set(before))
            assert added and set(before) <= set(frozen) and frozen == final
            assert all(before[path] == frozen[path] for path in before)
            return dict(mode=mode, preloaded=len(preload), before=len(before), frozen=len(frozen),
                added=[str(Path(path).relative_to(ROOT)) for path in added],
                repeated_preload_census_identical=True, old_mains_called=0, semantic_readers_called=0)
        reference = write(directory / 'runtime.json', {'unit_fixture': 'not a runtime qualification'})
        image = directory / 'image.bin'
        image.write_bytes(b'unit fixture; never loaded')
        built.update(executable=dict(image=runner.identity(image)), image_frozen_monotonic_ns=0)
        selection['runtime_selection'] = dict(runtime_report=reference)
        campaign_file = write(directory / 'campaign.json', {'unit_fixture': 'index role only'})
        expected = {target: dict(original_report=row['report'], original_observer=selection['source_roles']['tests/' + script])
            for (target, script, _), row in zip(runner.retained.CONSUMERS, campaign['results'], strict=True)}
        candidate = types.SimpleNamespace(write_json=lambda path, value: write(Path(path), value))
        actual_sources, seen = runner.sources, []
        class CensusReached(Exception):
            pass
        def first_census(*args):
            names = ['_fault_controls_retained_' + Path(script).stem for _, script, _ in runner.retained.CONSUMERS]
            assert all(name in sys.modules for name in names), 'Source freeze preceded an original observer import'
            assert runner.preload_observers(campaign, selection) == expected
            current = actual_sources(*args)
            assert set(before) <= set(current) and len(current) > len(before)
            seen.append(len(current))
            raise CensusReached()
        saved = dict(schema=runner.SCHEMA, status='PASS', full_linux_acceptance='HOLD', candidate_native_objects=102,
            retained_original_consumers=8, results=[dict(target=row[0]) for row in runner.retained.CONSUMERS],
            runtime_qualified=False, default_profile_changed=False, full_runtime_consumer_matrix_qualified=False,
            guest_credit_transferred=False, historical_reports_rewritten=False, validator_functions_replaced=False,
            original_mains_reexecuted=False, original_failed_targets_promoted=False,
            new_native_calls=0, new_guest_executions=0, new_compiler_executions=0, new_host_faults=0,
            runtime_report=reference, runtime_image=built['executable']['image'], selection=selection,
            original_campaign=campaign_file, campaign_binding=campaign, observer_preload=expected)
        with mock.patch.object(runner.native, 'select', return_value=(candidate, matrix, built, selection)), \
                mock.patch.object(runner.retained, 'campaign_rows', return_value=campaign), \
                mock.patch.object(runner, 'sources', side_effect=first_census), \
                mock.patch.object(runner.retained, 'check_report', side_effect=AssertionError('No semantic replay')) as replay:
            try:
                if mode == 'main':
                    runner.main(['--runtime-report', reference['path'], '--campaign-report', campaign_file['path'],
                                 '--output', str(directory / 'output')])
                else:
                    assert mode == 'verify'
                    runner.verify(saved)
            except CensusReached:
                pass
            else:
                raise AssertionError('Source freeze probe was not reached')
            assert replay.call_count == 0 and len(seen) == 1
        return dict(mode=mode, preloaded=8, frozen_sources=seen[0], old_mains_called=0, semantic_readers_called=0)


class PreloadControls(unittest.TestCase):
    def fresh(self, mode):
        done = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--probe', mode],
            cwd=ROOT, capture_output=True, timeout=90)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stderr, b'')
        value = json.loads(done.stdout)
        self.assertEqual(value['preloaded'], 8)
        self.assertEqual(value['old_mains_called'], 0)
        self.assertEqual(value['semantic_readers_called'], 0)
        return value

    def test_original_imports_expand_then_stabilize_the_complete_ambient_census(self):
        result = self.fresh('inventory')
        self.assertTrue(result['repeated_preload_census_identical'])
        self.assertTrue(result['added'])
        self.assertGreater(result['frozen'], result['before'])

    def test_producer_loads_all_original_readers_before_its_first_source_freeze(self):
        self.fresh('main')

    def test_saved_verifier_loads_all_original_readers_before_its_first_source_census(self):
        self.fresh('verify')

    def test_missing_repeated_or_reordered_original_reports_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            selection, campaign = fixture(Path(tmp))
            for values in (campaign['results'][:-1], campaign['results'][:7] + [campaign['results'][0]],
                           list(reversed(campaign['results']))):
                with self.subTest(targets=[row['target'] for row in values]), self.assertRaisesRegex(ValueError, 'catalog'):
                    runner.preload_observers(dict(results=values), selection)

    def test_original_report_receipt_and_pass_status_are_required_before_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            selection, campaign = fixture(Path(tmp))
            row = campaign['results'][0]
            path = Path(row['report']['path'])
            value = json.loads(path.read_bytes())
            value['status'] = 'FAIL'
            write(path, value)
            with self.assertRaisesRegex(ValueError, 'receipt changed'):
                runner.preload_observers(campaign, selection)
            row['report'] = runner.identity(path)
            with self.assertRaisesRegex(ValueError, 'original pass'):
                runner.preload_observers(campaign, selection)

    def test_original_module_checks_its_published_source_before_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            selection, campaign = fixture(Path(tmp))
            row = campaign['results'][0]
            path = Path(row['report']['path'])
            value = json.loads(path.read_bytes())
            first = next(iter(value['source_inputs'].values()))
            first['sha256'] = '0' * 64
            row['report'] = write(path, value)
            with self.assertRaisesRegex(ValueError, 'source role'):
                runner.preload_observers(campaign, selection)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--probe':
        print(json.dumps(probe(sys.argv[2]), sort_keys=True))
    else:
        unittest.main(verbosity=2)
