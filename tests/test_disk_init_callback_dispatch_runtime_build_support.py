"""Bounded receipt and inventory tests with no native or guest execution."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_callback_dispatch_runtime_build_support as support


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def set_field(value, path, replacement):
    for key in path[:-1]:
        value = value[key]
    value[path[-1]] = replacement


class RuntimeFixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='hepta-dispatch-runtime-unit-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / 'runtime101'
        self.previous_output = self.output / 'loader-alias-start-runtime'
        self.provider_output = self.previous_output / 'original-finish'
        self.provider_output.mkdir(parents=True)
        self.provider_path = self.provider_output / 'finish.fixture'
        self.provider_path.write_bytes(b'unchanged original finish fixture')
        self.core = self.root / 'core.fixture'
        self.core.write_bytes(b'qualified core fixture')
        self.disjoint = self.root / 'disjoint'
        self.disjoint.mkdir()
        (self.disjoint / 'compiler-rebuilt-2').write_bytes(b'qualified disjoint fixture')
        compilers = dict(core=support.identity(self.core),
                         disjoint=support.identity(self.disjoint / 'compiler-rebuilt-2'))
        self.provider = dict(
            path=str(self.provider_path),
            object_sha256=support.sha(self.provider_path.read_bytes()),
            source_sha256=support.sha(support.component.finish.SOURCE.read_bytes()),
        )
        self.finish = dict(
            schema=support.component.finish.SCHEMA, status='COMPILED',
            output=str(self.provider_output), caller=self.provider,
            binding=support.component.finish.source_binding(), compilers=compilers,
            compiler_qualification=dict(directory=str(self.disjoint)),
            runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        )
        self.finish_receipt = self.write_json(self.provider_output / 'report.json', self.finish)
        objects = self.previous_output / 'objects'
        objects.mkdir()
        paths, hashes = [], []
        for index in range(100):
            path = self.provider_path if index == 90 else objects / f'original-{index:03d}.fixture'
            if index != 90:
                path.write_bytes(f'original runtime object {index:03d}'.encode())
            paths.append(str(path))
            hashes.append(support.sha(path.read_bytes()))
        self.loader_extension = dict(
            schema=support.base.INVENTORY_SCHEMA, certified_prefix_count=99,
            current_inventory_count=100, exact_prefix_order_and_digests_preserved=True,
            runtime_qualified=False, guest_executions=0,
        )
        loader_receipt = self.write_json(self.previous_output / 'inventory-extension.json',
                                         self.loader_extension)
        self.original = dict(
            schema=support.base.SCHEMA, status='COMPILED', output=str(self.previous_output),
            linked_object_count=100, object_paths=paths, object_sha256=hashes,
            callback_finish=self.finish, callback_finish_report=self.finish_receipt,
            compiler_identities=copy.deepcopy(compilers),
            loader_alias_start_inventory_extension_file=loader_receipt,
            runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        )
        self.timer_inputs = support.timercall.make_inputs(paths[:99], hashes[:99],
            dict(path=paths[98], object_sha256=hashes[98]),
            dict(path=paths[17], object_sha256=hashes[17]))
        self.caller_output = self.output / 'callback-dispatch'
        self.caller_output.mkdir()
        self.caller_path = self.caller_output / 'dispatch.fixture'
        self.caller_bytes = b'ordinary callback dispatcher object fixture'
        self.caller_path.write_bytes(self.caller_bytes)
        self.abi = [
            dict(kind=2, name=support.EXPORT, parameters=[6, 7, 1, 1],
                 result=1, effects=14, register_words=6, calls=0, contract=1),
            dict(kind=1, name=support.PROVIDER, parameters=[6, 7, 1],
                 result=1, effects=14, register_words=5, calls=1, contract=1),
        ]
        self.caller = dict(path=str(self.caller_path), object_sha256=support.sha(self.caller_bytes),
                           source_sha256=support.sha(support.SOURCE.read_bytes()),
                           abi=copy.deepcopy(self.abi))
        self.part = dict(
            schema=support.component.SCHEMA, status='COMPILED', output=str(self.caller_output),
            binding=support.component.source_binding(), caller=self.caller,
            native_object_count=2, original_provider_count=1,
            original_provider_build=copy.deepcopy(self.finish),
            original_provider_report=copy.deepcopy(self.finish_receipt),
            providers={support.PROVIDER: copy.deepcopy(self.provider)},
            compilers=copy.deepcopy(compilers),
            compiler_qualification=copy.deepcopy(self.finish['compiler_qualification']),
            graph=dict(object_paths=[self.caller['path'], self.provider['path']],
                       object_sha256=[self.caller['object_sha256'], self.provider['object_sha256']],
                       prelink=dict(objects=2, records=3, relocations=1, object_capacity=24, code=0)),
            provider_object_shared_without_recompilation=True,
            stack=dict(required_stack_bytes=8192, fixed_stack_bytes=65536),
            runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        )
        self.built = dict(
            schema=support.SCHEMA, status='COMPILED', output=str(self.output),
            callback_dispatch_predecessor_storage='sha256-bound-json-report',
            callback_dispatch=self.part, linked_object_count=101,
            object_paths=paths + [self.caller['path']],
            object_sha256=hashes + [self.caller['object_sha256']],
            loader_alias_start_inventory_extension_file=copy.deepcopy(loader_receipt),
            runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        )
        self.write_original()
        sections = {
            name: dict(index=index, type=1, flags=0, alignment=1, size=0, data=b'')
            for index, name in enumerate(
                ('', '.text', '.hia.abi', '.rela.text', '.symtab', '.strtab',
                 '.shstrtab', '.note.GNU-stack'))
        }
        sections['.text'].update(size=5, flags=6, data=b'\xe8' + bytes(4))
        sections['.hia.abi'].update(size=16, alignment=8, data=bytes(16))
        sections['.rela.text'].update(type=4, size=24,
                                     data=struct.pack('<QQq', 1, (1 << 32) | 4, -4))
        self.parsed = dict(sections=sections,
            symbols={support.EXPORT: dict(info=18, section=1)},
            records=[dict(name=support.EXPORT, section=1), dict(name=support.PROVIDER, section=0)])
        self.finish_verify = self.patch(support.component.finish, 'verify', side_effect=self.verify_finish_stub)
        self.component_verify = self.patch(support.component, 'verify', side_effect=self.verify_component_stub)
        self.finish_build = self.patch(support.component.finish, 'build',
                                      side_effect=AssertionError('finish provider recompiled'))
        self.object_parser = self.patch(support, 'object_elf', side_effect=self.parse_object_stub)
        self.abi_reader = self.patch(support.component, 'abi_records',
                                    side_effect=lambda path: copy.deepcopy(self.abi))
        self.loader_verify = self.patch(support.base, 'inventory_extension',
                                        return_value=copy.deepcopy(self.loader_extension))
        self.timer_read = self.patch(support.base, 'timercall_inputs', return_value=self.timer_inputs)

    def patch(self, target, name, **options):
        patcher = mock.patch.object(target, name, **options)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
        return support.identity(path)

    def write_original(self):
        receipt = self.write_json(self.previous_output / 'report.json', self.original)
        self.built['preserved_loader_alias_start_runtime_report'] = receipt
        return receipt

    def write_finish(self):
        receipt = self.write_json(self.provider_output / 'report.json', self.original['callback_finish'])
        self.original['callback_finish_report'] = receipt
        return receipt

    def verify_finish_stub(self, part):
        self.assertEqual(part['schema'], support.component.finish.SCHEMA)
        self.assertEqual(part['status'], 'COMPILED')
        self.assertEqual(support.sha(Path(part['caller']['path']).read_bytes()), part['caller']['object_sha256'])
        return part

    def verify_component_stub(self, part):
        self.assertEqual(part['schema'], support.component.SCHEMA)
        self.assertEqual(part['status'], 'COMPILED')
        self.assertFalse(part['runtime_qualified'])
        self.assertEqual(part['guest_executions'], 0)
        self.assertEqual(part['full_linux_acceptance'], 'HOLD')
        return part

    def parse_object_stub(self, raw):
        self.assertEqual(raw, self.caller_bytes)
        return copy.deepcopy(self.parsed)


class OriginalProviderTests(RuntimeFixtureTests):
    def test_returns_exact_original_finish_row_and_receipt_without_writes(self):
        before = copy.deepcopy(self.original)
        receipt = support.identity(self.finish_receipt['path'])
        result = support.original_provider(self.original)
        self.assertIs(result, self.original['callback_finish'])
        self.assertEqual(result['caller'], self.provider)
        self.assertEqual(self.original, before)
        self.assertEqual(support.identity(self.finish_receipt['path']), receipt)
        self.finish_verify.assert_called_once_with(self.finish)
        self.finish_build.assert_not_called()
        self.assertEqual(self.original['object_paths'].index(result['caller']['path']), 90)

    def test_rejects_wrong_schema_declared_count_and_provider_slot(self):
        cases = [
            (('schema',), 'wrong-schema'),
            (('linked_object_count',), 99),
            (('object_sha256', 90), '0' * 64),
            (('object_paths', 90), self.original['object_paths'][89]),
            (('object_paths', 89), self.provider['path']),
        ]
        for path, value in cases:
            with self.subTest(path=path):
                original = copy.deepcopy(self.original)
                set_field(original, path, value)
                with self.assertRaises(AssertionError):
                    support.original_provider(original)
        original = copy.deepcopy(self.original)
        for key in ('object_paths', 'object_sha256'):
            original[key][89], original[key][90] = original[key][90], original[key][89]
        with self.assertRaises(AssertionError):
            support.original_provider(original)

    def test_rejects_inconsistent_original_inventory_lengths_and_duplicates(self):
        for change in ('short-paths', 'short-hashes', 'extra-object', 'duplicate-other-object'):
            with self.subTest(change=change):
                original = copy.deepcopy(self.original)
                if change == 'short-paths':
                    original['object_paths'].pop()
                elif change == 'short-hashes':
                    original['object_sha256'].pop()
                elif change == 'extra-object':
                    original['object_paths'].append(self.caller['path'])
                    original['object_sha256'].append(self.caller['object_sha256'])
                else:
                    original['object_paths'][1] = original['object_paths'][0]
                    original['object_sha256'][1] = original['object_sha256'][0]
                with self.assertRaises(AssertionError):
                    support.original_provider(original)

    def test_rejects_provider_receipt_hash_size_extra_fields_and_wrong_path(self):
        for field, value in (('sha256', '0' * 64), ('bytes', self.finish_receipt['bytes'] + 1),
                             ('unexpected', True)):
            with self.subTest(field=field):
                original = copy.deepcopy(self.original)
                original['callback_finish_report'][field] = value
                with self.assertRaises(AssertionError):
                    support.original_provider(original)
        alternate = self.root / 'relocated-finish-report.json'
        alternate.write_bytes(Path(self.finish_receipt['path']).read_bytes())
        original = copy.deepcopy(self.original)
        original['callback_finish_report'] = support.identity(alternate)
        with self.assertRaises(AssertionError):
            support.original_provider(original)

    def test_rejects_receipt_payload_output_source_binding_and_compiler_mismatches(self):
        original = copy.deepcopy(self.original)
        original['callback_finish']['output'] = str(self.root / 'other-finish')
        with self.assertRaises(AssertionError):
            support.original_provider(original)
        original = copy.deepcopy(self.original)
        original['callback_finish']['unexpected'] = True
        with self.assertRaises(AssertionError):
            support.original_provider(original)
        baseline = copy.deepcopy(self.original)
        changes = [
            (('callback_finish', 'caller', 'source_sha256'), '0' * 64),
            (('callback_finish', 'binding', 'contract', 'export'), 'other-provider'),
            (('compiler_identities', 'core', 'sha256'), '0' * 64),
            (('compiler_identities', 'disjoint', 'sha256'), '0' * 64),
        ]
        for path, value in changes:
            with self.subTest(path=path):
                self.original = copy.deepcopy(baseline)
                set_field(self.original, path, value)
                self.write_finish()
                with self.assertRaises(AssertionError):
                    support.original_provider(self.original)

    def test_propagates_original_finish_verification_failure(self):
        self.finish_verify.side_effect = AssertionError('original provider qualification refused')
        with self.assertRaisesRegex(AssertionError, 'original provider qualification refused'):
            support.original_provider(self.original)
        self.finish_build.assert_not_called()


class BuildComponentTests(RuntimeFixtureTests):
    def test_real_component_build_reuses_provider_and_submits_only_dispatcher_for_compilation(self):
        before = copy.deepcopy(self.original)
        original_bytes = {path: Path(path).read_bytes() for path in self.original['object_paths']}
        provider_report = Path(self.finish_receipt['path']).read_bytes()
        output = self.root / 'fresh-dispatch'

        def compile_stub(compiler, objects, stem, source):
            self.assertEqual(compiler, self.disjoint / 'compiler-rebuilt-2')
            self.assertEqual(stem, 'callback-dispatch')
            self.assertEqual(source, support.SOURCE.read_bytes())
            path = objects / 'callback-dispatch.fixture'
            path.write_bytes(self.caller_bytes)
            return dict(self.caller, path=str(path))

        def admit_stub(core, directory, paths, *, exported, expected_object_sha256):
            self.assertEqual(core, self.core)
            self.assertEqual(exported, support.EXPORT)
            self.assertEqual(paths, [output / 'objects/callback-dispatch.fixture', self.provider_path])
            self.assertEqual(expected_object_sha256,
                             [self.caller['object_sha256'], self.provider['object_sha256']])
            for name in ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin'):
                (directory / name).write_bytes(b'ordinary gate fixture')
            library = directory / 'linked.fixture'
            library.write_bytes(b'ordinary linked graph fixture')
            return dict(prelink=copy.deepcopy(self.part['graph']['prelink']),
                        linked=dict(path=str(library), shared_sha256=support.sha(library.read_bytes())))

        with mock.patch.object(support.component, 'source_paths', return_value=[support.SOURCE, support.ABI]), \
                mock.patch.object(support.component.unified.strict, 'compile_twice', side_effect=compile_stub) as compile_call, \
                mock.patch.object(support.component.unified, 'admit_and_link', side_effect=admit_stub) as admit, \
                mock.patch.object(support.component, 'text_bindings', return_value={}), \
                mock.patch.object(support.component, 'measure_stack', return_value=copy.deepcopy(self.part['stack'])), \
                mock.patch.object(support.component, 'provider_build', wraps=support.component.provider_build) as reuse:
            result = support.build_component(output, self.original)
        compile_call.assert_called_once()
        admit.assert_called_once()
        reuse.assert_called_once_with(output, core_compiler=str(self.core),
            disjoint_compiler_dir=str(self.disjoint), original_provider_report=self.finish_receipt['path'])
        self.finish_build.assert_not_called()
        self.assertFalse((output / 'original-finish').exists())
        self.assertEqual(result['original_provider_build'], self.finish)
        self.assertEqual(result['original_provider_report'], self.finish_receipt)
        self.assertEqual(result['providers'], {support.PROVIDER: self.provider})
        self.assertEqual(result['graph']['object_paths'][1], self.original['object_paths'][90])
        self.assertEqual(self.original, before)
        self.assertEqual(Path(self.finish_receipt['path']).read_bytes(), provider_report)
        self.assertTrue(all(Path(path).read_bytes() == raw for path, raw in original_bytes.items()))
        self.assertFalse(result['runtime_qualified'])
        self.assertEqual(result['guest_executions'], 0)
        self.assertEqual(result['full_linux_acceptance'], 'HOLD')

    def test_invalid_original_is_rejected_before_component_build(self):
        self.original['callback_finish_report']['sha256'] = '0' * 64
        with mock.patch.object(support.component, 'build') as build:
            with self.assertRaises(AssertionError):
                support.build_component(self.root / 'unused', self.original)
        build.assert_not_called()
        self.finish_build.assert_not_called()

    def test_component_result_is_verified_before_being_returned(self):
        part = copy.deepcopy(self.part)
        part['provider_object_shared_without_recompilation'] = False
        with mock.patch.object(support.component, 'build', return_value=part) as build:
            with self.assertRaises(AssertionError):
                support.build_component(self.root / 'unused', self.original)
        build.assert_called_once_with(self.root / 'unused',
            core_compiler=str(self.core), disjoint_compiler_dir=str(self.disjoint),
            original_provider_report=self.finish_receipt['path'])
        self.finish_build.assert_not_called()


class PreservedRuntimeTests(RuntimeFixtureTests):
    def test_reads_exact_hash_bound_runtime100_report(self):
        before = copy.deepcopy(self.built)
        original = support.read_preserved_runtime(self.built)
        self.assertEqual(original, self.original)
        self.assertEqual(self.built, before)
        self.assertEqual(len(original['object_paths']), 100)
        self.assertEqual(len(original['object_sha256']), 100)
        self.assertFalse(original['runtime_qualified'])
        self.assertEqual(original['guest_executions'], 0)

    def test_rejects_schema_storage_and_embedded_predecessor(self):
        changes = [
            (('schema',), support.base.SCHEMA),
            (('callback_dispatch_predecessor_storage',), 'inline'),
            (('preserved_loader_alias_start_runtime_native',), self.original),
            (('output',), str(self.root / 'different-output')),
        ]
        for path, value in changes:
            with self.subTest(path=path):
                built = copy.deepcopy(self.built)
                set_field(built, path, value)
                with self.assertRaises(AssertionError):
                    support.read_preserved_runtime(built)

    def test_rejects_receipt_hash_size_extra_fields_and_relocated_copy(self):
        receipt = self.built['preserved_loader_alias_start_runtime_report']
        for field, value in (('sha256', '0' * 64), ('bytes', receipt['bytes'] - 1), ('unexpected', True)):
            with self.subTest(field=field):
                built = copy.deepcopy(self.built)
                built['preserved_loader_alias_start_runtime_report'][field] = value
                with self.assertRaises(AssertionError):
                    support.read_preserved_runtime(built)
        copy_path = self.root / 'copied-original.json'
        copy_path.write_bytes(Path(receipt['path']).read_bytes())
        built = copy.deepcopy(self.built)
        built['preserved_loader_alias_start_runtime_report'] = support.identity(copy_path)
        with self.assertRaises(AssertionError):
            support.read_preserved_runtime(built)

    def test_rejects_changed_bytes_even_when_json_value_is_equal(self):
        path = Path(self.built['preserved_loader_alias_start_runtime_report']['path'])
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaises(AssertionError):
            support.read_preserved_runtime(self.built)
        self.built['preserved_loader_alias_start_runtime_report'] = support.identity(path)
        self.assertEqual(support.read_preserved_runtime(self.built), self.original)

    def test_rejects_invalid_inner_schema_status_output_and_counts_with_fresh_receipts(self):
        baseline = copy.deepcopy(self.original)
        changes = [
            (('schema',), support.SCHEMA), (('status',), 'FAIL'),
            (('output',), str(self.root / 'other-original-output')),
            (('linked_object_count',), 99),
            (('object_paths',), baseline['object_paths'][:-1]),
            (('object_sha256',), baseline['object_sha256'][:-1]),
            (('object_paths',), baseline['object_paths'] + [self.caller['path']]),
            (('object_sha256',), baseline['object_sha256'] + [self.caller['object_sha256']]),
        ]
        for path, value in changes:
            with self.subTest(path=path, length=len(value) if isinstance(value, list) else None):
                self.original = copy.deepcopy(baseline)
                set_field(self.original, path, value)
                self.write_original()
                with self.assertRaises(AssertionError):
                    support.read_preserved_runtime(self.built)


class VerifyComponentTests(RuntimeFixtureTests):
    def test_accepts_exact_two_object_graph_and_checks_actual_boot_author(self):
        before = copy.deepcopy(self.part)
        with mock.patch.object(support.boot_author, 'check', wraps=support.boot_author.check) as check:
            result = support.verify_component(self.part, self.original)
        self.assertIs(result, self.part)
        self.assertEqual(self.part, before)
        self.component_verify.assert_called_once_with(self.part)
        check.assert_called_once_with()
        self.finish_build.assert_not_called()

    def test_rejects_provider_replacement_duplicate_or_recompiled_claim(self):
        replacement_path = self.root / 'replacement-finish.fixture'
        replacement_path.write_bytes(self.provider_path.read_bytes())
        replacement = dict(self.provider, path=str(replacement_path))
        cases = [
            (('providers',), {support.PROVIDER: replacement}),
            (('providers',), {support.PROVIDER: self.provider, 'extra': self.provider}),
            (('original_provider_build', 'caller'), replacement),
            (('original_provider_report', 'sha256'), '0' * 64),
            (('compilers', 'core', 'sha256'), '0' * 64),
            (('compiler_qualification', 'directory'), str(self.root)),
            (('provider_object_shared_without_recompilation',), False),
        ]
        for path, value in cases:
            with self.subTest(path=path):
                part = copy.deepcopy(self.part)
                set_field(part, path, value)
                with self.assertRaises(AssertionError):
                    support.verify_component(part, self.original)

    def test_rejects_wrong_profile_counts_gate_shape_and_stack_margin(self):
        cases = [
            (('binding', 'contract', 'profile'), 'other-profile'),
            (('native_object_count',), 3), (('original_provider_count',), 2),
            (('graph', 'prelink', 'objects'), 3),
            (('graph', 'prelink', 'records'), 2),
            (('graph', 'prelink', 'relocations'), 2),
            (('graph', 'prelink', 'object_capacity'), 32),
            (('graph', 'prelink', 'code'), 1),
            (('stack', 'required_stack_bytes'), 65537),
            (('stack', 'fixed_stack_bytes'), 131072),
        ]
        for path, value in cases:
            with self.subTest(path=path):
                part = copy.deepcopy(self.part)
                set_field(part, path, value)
                with self.assertRaises(AssertionError):
                    support.verify_component(part, self.original)

    def test_rejects_reordered_missing_duplicate_and_wrong_hash_graph_rows(self):
        caller, provider = self.caller, self.provider
        cases = [
            (('graph', 'object_paths'), [provider['path'], caller['path']]),
            (('graph', 'object_paths'), [caller['path']]),
            (('graph', 'object_paths'), [caller['path'], provider['path'], provider['path']]),
            (('graph', 'object_paths'), [caller['path'], caller['path']]),
            (('graph', 'object_sha256'), [provider['object_sha256'], caller['object_sha256']]),
            (('graph', 'object_sha256'), [caller['object_sha256'], '0' * 64]),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                part = copy.deepcopy(self.part)
                set_field(part, path, value)
                with self.assertRaises(AssertionError):
                    support.verify_component(part, self.original)

    def test_rejects_caller_already_present_by_path_or_hash(self):
        for key, value in (('object_paths', self.caller['path']), ('object_sha256', self.caller['object_sha256'])):
            with self.subTest(key=key):
                original = copy.deepcopy(self.original)
                original[key][0] = value
                with self.assertRaises(AssertionError):
                    support.verify_component(self.part, original)

    def test_rejects_nonordinary_metadata_wrong_imports_and_relocations(self):
        baseline = copy.deepcopy(self.parsed)
        cases = [
            (('sections', '.hia.babi'), dict(type=1, size=1, data=b'x')),
            (('sections', '.hia.tabi'), dict(type=1, size=1, data=b'x')),
            (('sections', '.hia.abi', 'alignment'), 4),
            (('sections', '.hia.abi', 'flags'), 2),
            (('sections', '.hia.abi', 'type'), 8),
            (('sections', '.rela.text', 'size'), 48),
            (('sections', '.rela.text', 'data'), struct.pack('<QQq', 1, (1 << 32) | 4, 0)),
            (('sections', '.rela.text', 'data'), struct.pack('<QQq', 1, (1 << 32) | 2, -4)),
            (('sections', '.rela.text', 'data'), struct.pack('<QQq', 1, 4, -4)),
            (('sections', '.text', 'data'), bytes(5)),
            (('records', 1, 'name'), 'other-provider'),
            (('records',), baseline['records'] + [dict(name=support.PROVIDER, section=0)]),
            (('symbols',), {'other-export': dict(info=18, section=1)}),
        ]
        for path, value in cases:
            with self.subTest(path=path):
                self.parsed = copy.deepcopy(baseline)
                set_field(self.parsed, path, value)
                with self.assertRaises(AssertionError):
                    support.verify_component(self.part, self.original)

    def test_rejects_changed_ordinary_abi_and_stale_caller_hash(self):
        baseline = copy.deepcopy(self.abi)
        for path, value in (((0, 'parameters'), [6, 7, 1]),
                            ((1, 'name'), 'other-provider'), ((1, 'calls'), 2),
                            ((0, 'register_words'), 5), ((1, 'effects'), 2)):
            with self.subTest(path=path):
                self.abi = copy.deepcopy(baseline)
                set_field(self.abi, path, value)
                part = copy.deepcopy(self.part)
                part['caller']['abi'] = copy.deepcopy(self.abi)
                with self.assertRaises(AssertionError):
                    support.verify_component(part, self.original)
        self.abi = baseline
        self.caller_path.write_bytes(self.caller_bytes + b'changed')
        with self.assertRaises(AssertionError):
            support.verify_component(self.part, self.original)

    def test_propagates_component_and_author_verification_failures(self):
        with mock.patch.object(support.component, 'verify', side_effect=AssertionError('component refused')):
            with self.assertRaisesRegex(AssertionError, 'component refused'):
                support.verify_component(self.part, self.original)
        with mock.patch.object(support.boot_author, 'check', side_effect=AssertionError('boot author refused')):
            with self.assertRaisesRegex(AssertionError, 'boot author refused'):
                support.verify_component(self.part, self.original)


class InventoryExtensionTests(RuntimeFixtureTests):
    def test_preserves_exact_original100_and_single_provider_with_one_appended_caller(self):
        original_report = Path(self.built['preserved_loader_alias_start_runtime_report']['path']).read_bytes()
        before = copy.deepcopy(self.built)
        result = support.inventory_extension(self.built)
        self.assertEqual(self.built, before)
        self.assertEqual(Path(self.built['preserved_loader_alias_start_runtime_report']['path']).read_bytes(),
                         original_report)
        self.assertEqual(result['schema'], support.INVENTORY_SCHEMA)
        self.assertEqual((result['certified_prefix_count'], result['current_inventory_count'],
                          result['appended_object_index'], result['shared_provider_index']), (100, 101, 100, 90))
        self.assertEqual(result['appended_object'], support.identity(self.caller_path))
        self.assertEqual(result['shared_provider_object'], support.identity(self.provider_path))
        self.assertEqual(result['appended_export'], support.EXPORT)
        self.assertEqual(result['shared_provider_export'], support.PROVIDER)
        self.assertEqual(self.built['object_paths'].count(self.provider['path']), 1)
        self.assertEqual(result['prefix_inventory_sha256'],
                         fingerprint({key: self.original[key] for key in ('object_paths', 'object_sha256')}))
        self.assertEqual(result['current_inventory_sha256'],
                         fingerprint({key: self.built[key] for key in ('object_paths', 'object_sha256')}))
        self.assertEqual(result['timercall_input_sha256'], fingerprint(self.timer_inputs))
        self.assertEqual(result['timercall_inventory_scope'], 'authenticated-99-object-prefix')
        self.assertEqual(result['bootcall_inventory_scope'], 'current-101-object-inventory')
        self.assertEqual(result['preserved_loader_alias_start_inventory_extension_file'],
                         self.original['loader_alias_start_inventory_extension_file'])
        self.assertEqual(result['ordinary_graph_objects'], 2)
        self.assertEqual(result['appended_ordinary_abi_records'], 2)
        self.assertEqual(result['closed_graph_abi_records'], 3)
        self.assertEqual(result['appended_external_imports'], 1)
        self.assertEqual(result['appended_relocations'], 1)
        self.assertTrue(result['exact_prefix_order_and_digests_preserved'])
        self.assertTrue(result['shared_provider_reused_without_recompilation'])
        self.assertTrue(result['appended_bootcall_metadata_absent'])
        self.assertTrue(result['appended_timercall_metadata_absent'])
        self.assertFalse(result['mixed_native_prelink_gate_claimed'])
        self.assertFalse(result['runtime_qualified'])
        self.assertEqual(result['guest_executions'], 0)
        self.loader_verify.assert_called_once_with(self.original)
        self.timer_read.assert_called_once_with(self.original)

    def test_rejects_reordered_replaced_missing_and_duplicate_prefix_rows(self):
        for change in ('reordered', 'replaced-path', 'replaced-hash', 'missing',
                       'duplicate-provider', 'extra-object', 'wrong-count'):
            with self.subTest(change=change):
                built = copy.deepcopy(self.built)
                if change == 'reordered':
                    for key in ('object_paths', 'object_sha256'):
                        built[key][0], built[key][1] = built[key][1], built[key][0]
                elif change == 'replaced-path':
                    built['object_paths'][90] = self.caller['path']
                elif change == 'replaced-hash':
                    built['object_sha256'][90] = '0' * 64
                elif change == 'missing':
                    built['object_paths'].pop(0)
                    built['object_sha256'].pop(0)
                elif change == 'duplicate-provider':
                    built['callback_dispatch']['caller'] = copy.deepcopy(self.provider)
                    built['object_paths'][-1] = self.provider['path']
                    built['object_sha256'][-1] = self.provider['object_sha256']
                elif change == 'extra-object':
                    built['object_paths'].append(self.caller['path'])
                    built['object_sha256'].append(self.caller['object_sha256'])
                else:
                    built['linked_object_count'] = 100
                with self.assertRaises(AssertionError):
                    support.inventory_extension(built)

    def test_rejects_provider_replacement_and_duplicate_provider_map(self):
        replacement = dict(self.provider, path=str(self.root / 'replacement.fixture'))
        for providers in ({support.PROVIDER: replacement},
                          {support.PROVIDER: self.provider, 'duplicate': self.provider}):
            with self.subTest(providers=providers):
                built = copy.deepcopy(self.built)
                built['callback_dispatch']['providers'] = providers
                with self.assertRaises(AssertionError):
                    support.inventory_extension(built)

    def test_rereads_original_and_appended_object_hashes(self):
        for index in (0, 90, 99, 100):
            with self.subTest(index=index):
                path = Path(self.built['object_paths'][index])
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b'changed')
                    with self.assertRaises(AssertionError):
                        support.inventory_extension(self.built)
                finally:
                    path.write_bytes(original)

    def test_rejects_loader_extension_replacement_stale_receipt_and_changed_result(self):
        original_receipt = self.original['loader_alias_start_inventory_extension_file']
        copied = self.root / 'copied-loader-extension.json'
        copied.write_bytes(Path(original_receipt['path']).read_bytes())
        built = copy.deepcopy(self.built)
        built['loader_alias_start_inventory_extension_file'] = support.identity(copied)
        with self.assertRaises(AssertionError):
            support.inventory_extension(built)
        self.loader_verify.return_value = dict(self.loader_extension, current_inventory_count=99)
        with self.assertRaises(AssertionError):
            support.inventory_extension(self.built)
        self.loader_verify.return_value = self.loader_extension
        path = Path(original_receipt['path'])
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaises(AssertionError):
            support.inventory_extension(self.built)

    def test_rejects_changed_or_expanded_fixed99_timercall_inventory(self):
        for change in ('reordered', 'hash', 'expanded'):
            with self.subTest(change=change):
                paths = self.original['object_paths'][:99]
                hashes = self.original['object_sha256'][:99]
                if change == 'reordered':
                    paths[0], paths[1] = paths[1], paths[0]
                    hashes[0], hashes[1] = hashes[1], hashes[0]
                elif change == 'hash':
                    hashes[0] = '0' * 64
                inputs = support.timercall.make_inputs(paths, hashes,
                    self.timer_inputs['caller'], self.timer_inputs['provider'])
                if change == 'expanded':
                    inputs['object_paths'].append(self.original['object_paths'][99])
                    inputs['object_sha256'].append(self.original['object_sha256'][99])
                self.timer_read.return_value = inputs
                with self.assertRaises(AssertionError):
                    support.inventory_extension(self.built)


if __name__ == '__main__':
    unittest.main()
