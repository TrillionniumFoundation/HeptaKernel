#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic admission/archive controls, not native or guest qualification."""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import run_disk_init_wait4_nochild_ci as subject


def reports():
    """Deliberately synthetic documents exercise counter/scope admission only."""
    original = dict(status='BUILT', native_linked_object_count=101,
                    source_inputs={str(i): {} for i in range(554)})
    frame = dict(status='COMPILED')
    image = dict(status='LINKED', preserved_object_count=101, appended_object_count=1,
                 linked_object_count=102, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    host = dict(status='PASS', wait4_oracle_calls=2380, differential_pairs=484,
                native_calls_attempted=3348, native_calls_completed=3348, guest_executions=0,
                default_runtime_integrated=False, providers_replaced=False, full_linux_acceptance='HOLD')
    host_replay = dict(status='READBACK_PASS', observed_native_calls=3348, observed_wait4_calls=2380,
                       observed_differential_pairs=484, new_native_calls=0, guest_executions=0)
    guest = dict(status='PASS', guest_boots_completed=41, actual_qemu_runs_completed=41,
                 actual_wait4_syscalls=212, new_wait4_guest_boots=7, retained_regression_guest_boots=34,
                 actual_component_host_calls=0, hia_compiler_invocations=0, default_runtime_integrated=False,
                 original_main_test_matrix_executed=False, fork_child_scheduler_qualified=False,
                 child_reaping_executed=False, all_observed_guests_bound_to_new_102_image=True,
                 actual_syscalls=800, completed_returns=780, full_linux_acceptance='HOLD')
    guest_replay = dict(status='READBACK_PASS', observed_guest_boots=41, observed_actual_wait4_syscalls=212,
                        new_guest_boots=0, new_component_calls=0, new_hia_compiles=0,
                        observed_actual_syscalls=800, observed_completed_returns=780)
    return [original, frame, image, host, host_replay, guest, guest_replay]


class CandidateCiBoundaries(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-wait4-ci-control-')
        self.addCleanup(self.temporary.cleanup); self.root = Path(self.temporary.name)

    def test_plan_preserves_all_original_compiler_profiles(self):
        rows = subject.execution_plan(self.root, Path('/core'), Path('/kernel'))
        self.assertEqual([row['profile'] for row in rows[:13]], list(subject.common.LOCKS))
        self.assertEqual(len(rows), 22)
        self.assertEqual(len({row['name'] for row in rows}), len(rows))
        for row in rows:
            self.assertEqual(row['argv'][1:4], ['-I', '-S', '-B'])
        source = ast.parse((ROOT / 'tools/build_disk_init_runtime.py').read_text())
        compilers = next(ast.literal_eval(node.value) for node in source.body
                         if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'COMPILERS'
                                                                 for t in node.targets))
        flags = subject.compiler_flags(self.root)
        self.assertEqual({value[2:] for value in flags[::2]}, set(compilers))
        self.assertEqual(len(flags), 26)

    def test_original_builder_has_a_separate_frozen_source_domain(self):
        rows = {row['name']: row for row in subject.execution_plan(self.root, Path('/core'), Path('/kernel'))}
        self.assertEqual(rows['build-original101']['argv'][4],
                         str(self.root / 'baseline-repository/tools/build_disk_init_runtime.py'))
        image = rows['link-candidate102']['argv']
        self.assertEqual(image[image.index('--baseline-repository') + 1], str(self.root / 'baseline-repository'))
        self.assertEqual(image[image.index('--candidate-report') + 1], str(self.root / 'frame/report.json'))

    def test_saved_verifiers_run_as_distinct_unchanged_cli_stages(self):
        rows = {row['name']: row for row in subject.execution_plan(self.root, Path('/core'), Path('/kernel'))}
        for name, observer in (('host-readback', 'test_disk_init_wait4_nochild_native.py'),
                               ('guest-readback', 'test_disk_init_wait4_nochild_guest.py')):
            argv = rows[name]['argv']
            self.assertEqual(Path(argv[4]).name, observer)
            self.assertIn('--verify-report', argv)
            self.assertNotIn('--image-report', argv)
        self.assertNotIn('--output', rows['host-readback']['argv'])
        self.assertEqual(rows['guest-readback']['argv'][-2:], ['--output', str(self.root / 'guest-readback')])

    def test_globbed_producers_use_the_original_runtime_source_domain(self):
        rows = subject.execution_plan(self.root, Path('/core'), Path('/kernel'))
        baseline = self.root / 'baseline-repository'
        closure = subject.read_json(subject.CLOSURE)['files']
        self.assertEqual(subject.FROZEN_COMPILER_PROFILES, ('views', 'subviews', 'disjoint'))
        for row in rows[:13]:
            script = Path(row['argv'][4])
            with self.subTest(profile=row['profile']):
                if row['profile'] in subject.FROZEN_COMPILER_PROFILES:
                    relative = script.relative_to(baseline)
                    self.assertIn(relative.as_posix(), closure)
                    self.assertEqual(subject.identity(ROOT / relative)['sha256'],
                                     closure[relative.as_posix()]['sha256'])
                else:
                    self.assertTrue(script.is_relative_to(ROOT))
                    self.assertFalse(script.is_relative_to(baseline))
        # The later lock remains in current source, outside the frozen closure.
        self.assertTrue((ROOT / 'compatibility/hia-irq-switch-toolchain-lock.json').is_file())
        self.assertNotIn('compatibility/hia-irq-switch-toolchain-lock.json', closure)

    def test_frozen_producers_keep_original_tool_arguments_and_order(self):
        rows = subject.execution_plan(self.root, Path('/core'), Path('/kernel'))[:13]
        original = subject.common.bootstrap_plan(ROOT, self.root, Path('/core'), Path('/kernel'))
        for current, old in zip(rows, original, strict=True):
            with self.subTest(profile=current['profile']):
                self.assertEqual(current['argv'][:4], old['argv'][:4])
                self.assertEqual(current['argv'][5:], old['argv'][5:])
                self.assertEqual(current['name'], old['name'])
                self.assertEqual(current['timeout_seconds'], old['timeout_seconds'])

    def original_guest_source_binding(self, baseline):
        """Exercise the real failing import/source capture in an isolated process."""
        script = '''
import json, sys
from pathlib import Path
root, baseline = map(Path, sys.argv[1:])
sys.path[:0] = [str(root / 'tools'), str(root / 'tests')]
import test_disk_init_wait4_nochild_guest as guest
closure = guest.image_owner.configure(baseline)
modules = guest.import_observers()
original = {str(baseline / name): guest.identity(baseline / name) for name in closure['files']}
sources, derivations = guest.source_binding({'source_inputs': original}, modules)
template = guest.support.disk.USER_PROGRAM_TEMPLATE
print(json.dumps(dict(template=str(template), receipt=sources[str(template)],
                      observer_root=str(guest.support.ROOT), original_sources=len(original),
                      retained_observers=len(derivations), guest_executions=0)))
'''
        return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script, str(ROOT), str(baseline)],
                              capture_output=True, text=True, timeout=60)

    def test_original_guest_source_capture_needs_separately_pinned_fixture(self):
        baseline = self.root / 'baseline-repository'
        sources = subject.frozen_baseline(baseline)
        self.assertEqual(len(sources), 554)
        self.assertFalse(set(sources) & set(subject.GUEST_FIXTURES))
        before = self.original_guest_source_binding(baseline)
        self.assertNotEqual(before.returncode, 0)
        self.assertIn('FileNotFoundError', before.stderr)
        self.assertIn(str(baseline / 'tests/fixtures/x86_ext2_vfs_bridge.S'), before.stderr)

        receipt = subject.materialize_guest_fixtures(baseline)
        after = self.original_guest_source_binding(baseline)
        self.assertEqual(after.returncode, 0, after.stderr)
        captured = json.loads(after.stdout)
        name = 'tests/fixtures/x86_ext2_vfs_bridge.S'
        self.assertEqual(captured['template'], str(baseline / name))
        self.assertEqual(captured['observer_root'], str(baseline))
        self.assertEqual(captured['receipt'], receipt['materialized_files'][name])
        self.assertEqual(captured['original_sources'], 554)
        self.assertEqual(captured['retained_observers'], 15)
        self.assertEqual(captured['guest_executions'], 0)
        self.assertEqual(receipt['source_commit'], '0956416dfd9789696ed1ccac06ba23f29cd96f2f')
        self.assertEqual(receipt['source_inputs'][name], subject.identity(ROOT / name))
        self.assertEqual(receipt['original_runtime_source_count'], 554)
        self.assertEqual(receipt['guest_executions'], 0)
        for relative, row in sources.items():
            self.assertEqual((baseline / relative).read_bytes(), Path(row['path']).read_bytes(), relative)

    def test_eight_original_fixtures_are_the_only_remapped_producer_inputs(self):
        closure = subject.read_json(subject.CLOSURE)['files']
        self.assertEqual(subject.FROZEN_SOURCE_FIXTURES, {
            'tools/disk_init_runtime.mk': 'tests/fixtures/disk_init_wait4_nochild_original_runtime.mk',
            'tests/disk_init_callback_finish_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_callback_finish_build_support.py.txt',
            'tests/disk_init_callback_observe_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_callback_observe_build_support.py.txt',
            'tests/disk_init_device_prepare_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_device_prepare_build_support.py.txt',
            'tests/disk_init_exit_publish_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_exit_publish_build_support.py.txt',
            'tests/disk_init_fault_publish_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_fault_publish_build_support.py.txt',
            'tests/disk_init_import_prepare_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_import_prepare_build_support.py.txt',
            'tests/disk_init_paging_start_build_support.py':
                'tests/fixtures/disk_init_wait4_nochild_original_sources/disk_init_paging_start_build_support.py.txt'})
        for name, expected in closure.items():
            path = subject.frozen_source_path(name)
            self.assertEqual(path, ROOT / subject.FROZEN_SOURCE_FIXTURES.get(name, name))
            observed = subject.identity(path)
            self.assertEqual({key: observed[key] for key in ('bytes', 'sha256')}, expected, name)
        for escaped in ('../tools/disk_init_runtime.mk', '/tools/disk_init_runtime.mk'):
            with self.assertRaisesRegex(ValueError, 'source path escaped'):
                subject.frozen_source_path(escaped)

    def test_original_helper_fixture_provenance_matches_frozen_pins(self):
        manifest = subject.read_json(ROOT / 'tests/fixtures/disk_init_wait4_nochild_original_sources/manifest.json')
        closure = subject.read_json(subject.CLOSURE)['files']
        self.assertEqual(manifest['schema'], 'heptakernel.wait4-frozen-helper-fixtures.v1')
        self.assertEqual(manifest['repository'], 'TrillionniumFoundation/HeptaKernel')
        self.assertEqual(manifest['source_commit'], '0956416dfd9789696ed1ccac06ba23f29cd96f2f')
        self.assertEqual(manifest['original_runtime_source_count'], 554)
        self.assertEqual(manifest['original_runtime_source_closure_sha256'], subject.CLOSURE_SHA)
        self.assertEqual(set(manifest['files']), set(subject.FROZEN_SOURCE_FIXTURES) - {'tools/disk_init_runtime.mk'})
        for name, pin in manifest['files'].items():
            with self.subTest(source=name):
                self.assertEqual(pin['fixture'], subject.FROZEN_SOURCE_FIXTURES[name])
                raw = (ROOT / pin['fixture']).read_bytes()
                self.assertEqual({'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}, closure[name])
                self.assertEqual({key: pin[key] for key in ('bytes', 'sha256')}, closure[name])
                self.assertEqual(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
                                 pin['git_blob'])
                self.assertEqual(pin['source_url'], 'https://github.com/TrillionniumFoundation/HeptaKernel/blob/' +
                                 manifest['source_commit'] + '/' + name)

    def test_each_changed_original_fixture_is_refused_before_any_copy(self):
        source_root = self.root / 'source'
        subject.frozen_baseline(source_root)
        for name, relative in subject.FROZEN_SOURCE_FIXTURES.items():
            fixture = source_root / relative
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes((source_root / name).read_bytes())
        for index, (name, relative) in enumerate(subject.FROZEN_SOURCE_FIXTURES.items()):
            with self.subTest(source=name):
                fixture = source_root / relative
                original = fixture.read_bytes()
                position = len(original) // 2
                # Keep the original length: the complete content pin must reject it.
                fixture.write_bytes(original[:position] + bytes([original[position] ^ 1]) + original[position + 1:])
                target = self.root / ('rejected-baseline-' + str(index))
                try:
                    with patch.object(subject, 'ROOT', source_root), \
                            self.assertRaisesRegex(ValueError, 'Baseline source changed: ' + re.escape(name)):
                        subject.frozen_baseline(target)
                    self.assertFalse(target.exists())
                finally:
                    fixture.write_bytes(original)

    def test_changed_guest_fixture_is_rejected_before_materialization(self):
        baseline = self.root / 'baseline'; baseline.mkdir()
        source_root = self.root / 'source'
        name = 'tests/fixtures/x86_ext2_vfs_bridge.S'
        source = source_root / name; source.parent.mkdir(parents=True)
        original = (ROOT / name).read_bytes()
        source.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with patch.object(subject, 'ROOT', source_root), self.assertRaisesRegex(ValueError, 'Guest fixture source changed'):
            subject.materialize_guest_fixtures(baseline)
        self.assertFalse((baseline / name).exists())

    def test_existing_guest_fixture_is_never_overwritten(self):
        baseline = self.root / 'baseline'; baseline.mkdir()
        subject.materialize_guest_fixtures(baseline)
        target = baseline / 'tests/fixtures/x86_ext2_vfs_bridge.S'
        target.write_bytes(b'retained earlier attempt\n')
        with self.assertRaisesRegex(ValueError, 'Guest fixture destination already exists'):
            subject.materialize_guest_fixtures(baseline)
        self.assertEqual(target.read_bytes(), b'retained earlier attempt\n')

    def test_synthetic_count_admission_retains_scope(self):
        observed = subject.result_counts(*reports())
        self.assertEqual(observed['replay_added_guest_boots'], 0)
        self.assertEqual(observed['replay_added_native_calls'], 0)
        self.assertEqual(observed['actual_guest_completed_returns'], 780)

    def test_every_execution_counter_rejects_loss_or_inflation(self):
        originals = reports()
        checked = 0
        for index, document in enumerate(originals):
            for key, value in document.items():
                if type(value) is not int:
                    continue
                for delta in (-1, 1):
                    candidate = copy.deepcopy(originals); candidate[index][key] = value + delta
                    with self.subTest(document=index, counter=key, delta=delta), self.assertRaises(ValueError):
                        subject.result_counts(*candidate)
                    checked += 1
        self.assertGreaterEqual(checked, 50)

    def test_boolean_counter_coercion_is_refused(self):
        documents = reports(); documents[6]['new_guest_boots'] = False
        with self.assertRaisesRegex(ValueError, 'new_guest_boots'):
            subject.result_counts(*documents)

    def test_default_or_full_matrix_promotion_is_refused(self):
        for index, key, value in ((2, 'default_runtime_integrated', True),
                                  (5, 'original_main_test_matrix_executed', True),
                                  (5, 'fork_child_scheduler_qualified', True),
                                  (5, 'full_linux_acceptance', 'PASS')):
            documents = reports(); documents[index][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.result_counts(*documents)

    def test_missing_original_source_cannot_pass_by_object_count(self):
        documents = reports(); documents[0]['source_inputs'].pop('0')
        with self.assertRaisesRegex(ValueError, 'source domain'):
            subject.result_counts(*documents)

    def test_any_failed_producer_or_replay_is_refused(self):
        for index in range(7):
            documents = reports(); documents[index]['status'] = 'FAIL'
            with self.subTest(index=index), self.assertRaises(ValueError):
                subject.result_counts(*documents)

    def retained_failure(self):
        output = self.root / 'run'; output.mkdir()
        (output / 'report.json').write_text('{"status":"FAIL","actual_guest_boots":1}\n')
        (output / 'stdout').write_bytes(b'partial original execution\n')
        (output / 'stdout').chmod(0o640)
        (output / 'alias').symlink_to('stdout')
        return output

    def test_archive_preserves_failed_status_all_bytes_modes_and_links(self):
        output = self.retained_failure(); archive = self.root / 'evidence.tar.gz'
        result = subject.pack(output, archive)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['original_run_status'], 'FAIL')
        self.assertEqual(result['new_guest_boots'], 0)
        with tarfile.open(archive) as tar:
            manifest = json.load(tar.extractfile('manifest.json'))
            self.assertFalse(manifest['receipt_paths_rewritten'])
            self.assertEqual(manifest['canonical_output'], str(output))
            self.assertEqual(tar.extractfile('payload/stdout').read(), b'partial original execution\n')
            self.assertEqual(tar.getmember('payload/stdout').mode, 0o640)
            self.assertEqual(tar.getmember('payload/alias').linkname, 'stdout')
        self.assertEqual(json.loads((output / 'report.json').read_bytes())['status'], 'FAIL')

    def test_archive_escape_and_output_reuse_are_refused(self):
        output = self.retained_failure()
        with self.assertRaisesRegex(ValueError, 'outside'):
            subject.pack(output, output / 'recursive.tar.gz')
        archive = self.root / 'existing.tar.gz'; archive.write_bytes(b'existing')
        with self.assertRaisesRegex(ValueError, 'fresh'):
            subject.pack(output, archive)
        self.assertEqual(archive.read_bytes(), b'existing')
        (output / 'alias').unlink(); (output / 'alias').symlink_to('../outside')
        with self.assertRaisesRegex(ValueError, 'escapes'):
            subject.pack(output, self.root / 'refused.tar.gz')

    def test_failed_logged_process_retains_real_streams(self):
        directory = self.root / 'controlled-command'
        with self.assertRaises(subject.common.StageFailed):
            subject.common.run_logged('controlled-command',
                [sys.executable, '-I', '-S', '-B', '-c',
                 'import sys; print("partial"); print("failed",file=sys.stderr); sys.exit(3)'],
                directory, self.root, 10)
        record = json.loads((directory / 'status.json').read_bytes())
        self.assertEqual(record['exit_code'], 3)
        self.assertEqual((directory / 'stdout').read_bytes(), b'partial\n')
        self.assertEqual((directory / 'stderr').read_bytes(), b'failed\n')


if __name__ == '__main__':
    unittest.main()
