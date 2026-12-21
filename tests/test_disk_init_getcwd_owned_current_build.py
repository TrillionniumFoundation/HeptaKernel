#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-build boundary refusals only; synthetic inputs, no native build."""
from __future__ import annotations
import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_getcwd_owned_current as owner


class CurrentSourceBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='getcwd-source-build-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def children(self):
        output = self.root / 'output'
        output.mkdir()
        rows = {}
        for name, relative in owner.CHILDREN.items():
            path = output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            document = {'synthetic': name}
            if name != 'selection':
                document['output'] = str(path.parent)
            owner.write_json(path, document)
            rows[name] = owner.identity(path)
        return {'output': str(output), 'children': rows}

    def compilers(self):
        arguments, identities, irq = {}, {}, None
        for name, key in owner.COMPILER_KEYS.items():
            directory = self.root / name
            directory.mkdir()
            path = directory / ('native-compiler' if key == 'core' else 'compiler-rebuilt-2')
            path.write_bytes(('synthetic compiler bytes: ' + name).encode())
            arguments[name] = str(path if key == 'core' else directory)
            if key == 'irq':
                irq = owner.identity(path)
            else:
                identities[key] = owner.identity(path)
        return arguments, {'compiler_identities': identities,
                           'timer': {'compilers': {'irq': irq}}}

    def scope(self):
        return dict(schema=owner.SCHEMA, status='BUILT', stage='complete',
                    full_linux_acceptance='HOLD', built_from_source=True,
                    guest_executions=0, preserved_object_count=101,
                    appended_object_count=1, linked_object_count=102,
                    candidate_compile_runs=2, **dict.fromkeys(owner.FALSE_CLAIMS, False))

    def test_all_four_children_are_read_and_changed_bytes_are_refused(self):
        report = self.children()
        documents = owner.read_children(report)
        self.assertEqual({name: value['synthetic'] for name, value in documents.items()},
                         {name: name for name in owner.CHILDREN})
        path = Path(report['children']['candidate']['path'])
        path.write_bytes(path.read_bytes() + b' ')
        with self.assertRaises(ValueError):
            owner.read_children(report)

    def test_child_inventory_foreign_paths_and_symlinks_are_refused(self):
        report = self.children()
        missing = copy.deepcopy(report)
        del missing['children']['image']
        with self.assertRaises(ValueError):
            owner.read_children(missing)
        foreign = self.root / 'foreign.json'
        owner.write_json(foreign, {'synthetic': 'candidate'})
        changed = copy.deepcopy(report)
        changed['children']['candidate'] = owner.identity(foreign)
        with self.assertRaises(ValueError):
            owner.read_children(changed)
        expected = Path(report['children']['candidate']['path'])
        expected.unlink()
        expected.symlink_to(foreign)
        with self.assertRaises(ValueError):
            owner.read_children(report)

    def test_copied_child_reports_cannot_relabel_an_old_output_tree(self):
        report = self.children()
        for name in ('native', 'candidate', 'image'):
            path = Path(report['children'][name]['path'])
            saved = path.read_bytes()
            document = json.loads(saved)
            document['output'] = str(self.root / 'older-build' / name)
            owner.write_json(path, document)
            report['children'][name] = owner.identity(path)
            with self.subTest(name=name), self.assertRaises(ValueError):
                owner.read_children(report)
            path.write_bytes(saved)
            report['children'][name] = owner.identity(path)

    def test_duplicate_child_json_keys_are_refused(self):
        report = self.children()
        path = Path(report['children']['selection']['path'])
        path.write_bytes(b'{"synthetic":1,"synthetic":2}\n')
        report['children']['selection'] = owner.identity(path)
        with self.assertRaises(ValueError):
            owner.read_children(report)

    def test_compiler_arguments_bind_all_thirteen_actual_producers(self):
        arguments, original = self.compilers()
        result = owner.compiler_bindings(arguments, original)
        self.assertEqual(set(result), set(owner.COMPILERS))
        self.assertEqual(result['irq-compiler-dir'], original['timer']['compilers']['irq'])
        changed = dict(arguments)
        changed['user-frame-compiler-dir'] = arguments['capture-compiler-dir']
        with self.assertRaises(ValueError):
            owner.compiler_bindings(changed, original)
        core = Path(arguments['core-compiler'])
        core.write_bytes(core.read_bytes() + b'!')
        with self.assertRaises(ValueError):
            owner.compiler_bindings(arguments, original)

    def test_incomplete_compiler_arguments_are_refused(self):
        with self.assertRaises(ValueError):
            owner.compiler_arguments(argparse.Namespace())
        arguments, original = self.compilers()
        del arguments['irq-compiler-dir']
        with self.assertRaises(ValueError):
            owner.compiler_bindings(arguments, original)

    def test_source_and_snapshot_changes_and_extra_files_are_refused(self):
        source = self.root / 'source.py'
        source.write_bytes(b'original source\n')
        output = self.root / 'build'
        output.mkdir()
        with mock.patch.object(owner, 'ROOT', self.root), \
             mock.patch.object(owner, 'source_paths', return_value=[source]):
            records = owner.capture_sources(output)
            report = {'source_inputs': records, 'output': str(output)}
            self.assertEqual(owner.verify_sources(report), records)
            captured = output / 'inputs/source/source.py'
            captured.write_bytes(b'changed snapshot\n')
            with self.assertRaises(ValueError):
                owner.verify_sources(report)
            captured.write_bytes(source.read_bytes())
            source.write_bytes(b'changed original\n')
            with self.assertRaises(ValueError):
                owner.verify_sources(report)
            source.write_bytes(b'original source\n')
            (captured.parent / 'extra.py').write_bytes(b'extra\n')
            with self.assertRaises(ValueError):
                owner.verify_sources(report)

    def test_real_retained_observer_inputs_are_captured_before_the_build(self):
        # Regression for the five actual ROG source-build R1 omissions.
        expected = {'tests/fixtures/disk_init_getcwd_owned_boot.S',
                    'tests/fixtures/x86_ext2_vfs_bridge.S',
                    'tests/fixtures/x86_ext2_vfs_disk_exec.S',
                    'tests/fixtures/x86_ext2_vfs_syscall.S',
                    'tests/fixtures/x86_vfs_usercopy_syscall.ld'}
        paths = {str(path.relative_to(ROOT)) for path in owner.source_paths()}
        self.assertTrue(expected <= paths)
        output = self.root / 'full-source-capture'
        output.mkdir()
        # Snapshot these real omitted files after checking the complete live
        # inventory above; rebuilding that inventory for each byte control is
        # unnecessary. The actual source-build verifier still checks it all.
        with mock.patch.object(owner, 'source_paths', return_value=[ROOT / name for name in sorted(expected)]):
            records = owner.capture_sources(output)
            report = {'output': str(output), 'source_inputs': records}
            self.assertEqual(owner.verify_sources(report), records)
            for name in sorted(expected):
                captured = output / 'inputs/source' / name
                original = captured.read_bytes()
                self.assertEqual(original, (ROOT / name).read_bytes())
                captured.write_bytes(original + b'changed retained observer\n')
                with self.subTest(name=name), self.assertRaises(ValueError):
                    owner.verify_sources(report)
                captured.write_bytes(original)

    def test_execution_claims_boolean_counts_and_incomplete_status_are_refused(self):
        report = self.scope()
        for key in owner.FALSE_CLAIMS:
            for value in (True, 0, None):
                changed = dict(report, **{key: value})
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    owner.verify(changed)
        for key in ('guest_executions', 'preserved_object_count', 'appended_object_count',
                    'linked_object_count', 'candidate_compile_runs'):
            changed = dict(report, **{key: True})
            with self.subTest(key=key), self.assertRaises(ValueError):
                owner.verify(changed)
        for status in ('BUILDING', 'FAIL', 'LINKED'):
            with self.subTest(status=status), self.assertRaises(ValueError):
                owner.verify(dict(report, status=status))

    def test_failed_native_stage_keeps_failure_and_existing_output(self):
        arguments, _ = self.compilers()
        args = argparse.Namespace(**{k.replace('-', '_'): Path(v) for k, v in arguments.items()})
        output = self.root / 'failed-build'

        def failing_native(path, unused):
            path.mkdir()
            (path / 'partial.stdout').write_bytes(b'synthetic retained output\n')
            raise RuntimeError('synthetic native producer failure')

        with mock.patch.object(owner, 'capture_sources', return_value={}), \
             mock.patch.object(owner.native, 'build', side_effect=failing_native), \
             mock.patch.object(owner.candidate, 'build') as later:
            with self.assertRaisesRegex(RuntimeError, 'synthetic native producer failure'):
                owner.build(output, args)
            later.assert_not_called()
        raw = (output / 'report.json').read_bytes()
        report = json.loads(raw)
        self.assertEqual((report['status'], report['stage']), ('FAIL', 'native101'))
        self.assertEqual(report['stages'][0]['status'], 'FAIL')
        self.assertFalse(report['default_runtime_integrated'])
        self.assertEqual((output / 'native101/partial.stdout').read_bytes(),
                         b'synthetic retained output\n')
        with self.assertRaises(FileExistsError):
            owner.build(output, args)
        self.assertEqual((output / 'report.json').read_bytes(), raw)

    def test_verify_cli_rejects_build_options_and_changed_saved_report(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            owner.main(['--verify-only', str(self.root / 'report.json'),
                        '--core-compiler', str(self.root / 'compiler')])
        self.assertEqual(caught.exception.code, 2)
        path = self.root / 'report.json'
        owner.write_json(path, {'output': str(self.root), 'image': {'synthetic': True}})

        def change_during_verify(unused):
            path.write_bytes(path.read_bytes() + b' ')

        output = io.StringIO()
        with mock.patch.object(owner, 'verify', side_effect=change_during_verify), \
             contextlib.redirect_stdout(output), self.assertRaises(ValueError):
            owner.main(['--verify-only', str(path)])
        self.assertEqual(output.getvalue(), '')


if __name__ == '__main__':
    unittest.main()

