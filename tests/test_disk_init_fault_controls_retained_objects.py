#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls for retained object readback; no subject is executed.

Small ELF fixtures are independently assembled and linked by binutils. Their
source/output receipts are synthetic unit inputs, never HIA compilation or
original campaign evidence. The production text/ABI readers are unmodified.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_retained_objects as reader
import disk_init_callback_observe_build_support as ordinary
import disk_init_anon_start_build_support as anon
import test_disk_init_callback_observe as callback


def command(argv):
    result = subprocess.run(list(map(str, argv)), capture_output=True, check=False, timeout=30)
    if result.returncode or result.stderr:
        raise AssertionError((argv, result.returncode, result.stderr.decode(errors='replace')))


def abi_record(name, kind, parameters, symbol, calls, contract, effects):
    return (f'.quad {kind},{len(name)},{len(parameters)},1,{effects}\n' +
        '.quad ' + ','.join(map(str, parameters + [0] * (16 - len(parameters)))) + '\n' +
        f'.ascii "{name}"\n.zero {128 - len(name)}\n.quad {symbol},{calls},{contract}\n')


@unittest.skipUnless(all(shutil.which(tool) for tool in ('as', 'ld', 'objcopy')),
                     'Independent ELF fixture controls require binutils')
class RetainedObjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = tempfile.TemporaryDirectory(prefix='retained-object-fixtures-')
        cls.fixture = Path(cls.saved.name)
        source = cls.fixture / 'ordinary.S'
        source.write_text('.text\n.global native_disk_init_callback_observe\n'
            '.type native_disk_init_callback_observe,@function\nnative_disk_init_callback_observe:\n'
            'movabs $0x123456789abcdef0,%rax\nret\n'
            '.size native_disk_init_callback_observe,.-native_disk_init_callback_observe\n'
            '.section .hia.abi,"",@progbits\n.balign 8\n.ascii "HIALVW01"\n.quad 1,1,320\n' +
            abi_record(ordinary.EXPORT, 2, [7, 7, 1, 1], 1, 0, 1, 14) +
            '.section .note.GNU-stack,"",@progbits\n')
        command(['as', '--64', '-o', cls.fixture / 'ordinary.o', source])
        command(['ld', '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                 '-o', cls.fixture / 'ordinary.so', cls.fixture / 'ordinary.o'])
        source = cls.fixture / 'anon.S'
        source.write_text('.text\n.local unit_anchor\nunit_anchor:\n'
            '.global native_disk_init_anon_start,native_disk_init_anon_init\n'
            '.type native_disk_init_anon_start,@function\n.type native_disk_init_anon_init,@function\n'
            'native_disk_init_anon_start:\ncall native_disk_init_anon_init\nret\n'
            '.size native_disk_init_anon_start,.-native_disk_init_anon_start\n'
            '.section .hia.aabi,"",@progbits\n.balign 8\n.ascii "HIAACW01"\n.quad 1,2,320\n' +
            abi_record(anon.EXPORT, 2, [7, 7], 2, 0, 5, 30) +
            abi_record(anon.PROVIDER, 1, [6, 6, 7], 3, 1, 5, 30) +
            '.section .note.GNU-stack,"",@progbits\n')
        command(['as', '--64', '-o', cls.fixture / 'anon-unstripped.o', source])
        command(['objcopy', '--remove-section=.data', '--remove-section=.bss',
                 cls.fixture / 'anon-unstripped.o', cls.fixture / 'anon.o'])
        provider = cls.fixture / 'provider.S'
        provider.write_text('.text\n.global native_disk_init_anon_init\n'
            '.type native_disk_init_anon_init,@function\nnative_disk_init_anon_init:\nret\n'
            '.size native_disk_init_anon_init,.-native_disk_init_anon_init\n'
            '.section .note.GNU-stack,"",@progbits\n')
        command(['as', '--64', '-o', cls.fixture / 'provider.o', provider])
        command(['ld', '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                 '-o', cls.fixture / 'anon.so', cls.fixture / 'anon.o', cls.fixture / 'provider.o'])

    @classmethod
    def tearDownClass(cls):
        cls.saved.cleanup()

    def setUp(self):
        self.saved_case = tempfile.TemporaryDirectory(prefix='retained-object-control-')
        self.addCleanup(self.saved_case.cleanup)
        self.directory = Path(self.saved_case.name)
        compiler = self.directory / 'compiler-identity-only'
        compiler.write_bytes(b'unit fixture; never executed as a compiler\n')
        self.compiler = reader.identity(compiler)

    def materialize(self, directory, *, source=b'unit source fixture\n', privileged=False):
        directory.mkdir(parents=True, exist_ok=True)
        native = anon if privileged else ordinary
        kind = 'anon' if privileged else 'ordinary'
        path, library = directory / 'control.o', directory / 'control.so'
        shutil.copyfile(self.fixture / (kind + '.o'), path)
        shutil.copyfile(self.fixture / (kind + '.so'), library)
        path.with_suffix('.hepta').write_bytes(source)
        raw = path.read_bytes()
        parsed = native.contract.elf(raw) if privileged else native.elf(raw)
        text = parsed['sections']['.text']['data']
        row = dict(path=str(path), object_sha256=reader.sha(raw), source_sha256=reader.sha(source),
            text_sha256=reader.sha(text), text_bytes=len(text), empty_PATH_identical_compiles=2)
        if privileged:
            row.update(source=reader.identity(path.with_suffix('.hepta')), compiler=self.compiler,
                actual_privileged_executions=0,
                contract=native.contract.inspect_object(raw, imports=native.IMPORTS, exports=native.EXPORTS))
            binding = native.contract.linked_binding(raw, library, imports=native.IMPORTS, exports=native.EXPORTS)
        else:
            row.update(compiler_sha256=self.compiler['sha256'], abi=native.abi_records(path))
            binding = native.text_bindings({native.EXPORT: row}, library)
        prefix = '' if privileged else 'control.'
        for generation in range(2):
            path.with_name(f'{prefix}compile-{generation}.stdout').write_bytes(raw)
            path.with_name(f'{prefix}compile-{generation}.stderr').write_bytes(b'')
        return row, dict(library=reader.identity(library), text_binding=binding)

    def test_real_elf_readback_and_linking_never_load_the_subject(self):
        for privileged in (False, True):
            with self.subTest(privileged=privileged):
                native = anon if privileged else ordinary
                row, linked = self.materialize(self.directory / str(privileged), privileged=privileged)
                observed = reader.object_readback(native, row, self.compiler, b'unit source fixture\n', anon=privileged)
                self.assertEqual(observed['object'], reader.identity(row['path']))
                self.assertEqual(len(observed['compile_outputs']), 2)
                self.assertEqual(reader.linked_readback(native, row, linked, anon=privileged), linked)

    def test_object_digest_and_source_are_independent_of_receipt_claims(self):
        for mutation in ('object', 'source', 'compiler', 'repetitions', 'text'):
            with self.subTest(mutation=mutation):
                row, _ = self.materialize(self.directory / mutation)
                path = Path(row['path'])
                if mutation == 'object':
                    path.write_bytes(path.read_bytes() + b'changed')
                elif mutation == 'source':
                    path.with_suffix('.hepta').write_bytes(b'changed\n')
                    row['source_sha256'] = reader.sha(b'changed\n')
                elif mutation == 'compiler':
                    row['compiler_sha256'] = '0' * 64
                elif mutation == 'repetitions':
                    row['empty_PATH_identical_compiles'] = True
                else:
                    row['text_sha256'] = '0' * 64
                with self.assertRaises((AssertionError, ValueError)):
                    reader.object_readback(ordinary, row, self.compiler, b'unit source fixture\n')

    def test_both_compiler_outputs_and_empty_diagnostics_are_required(self):
        for privileged in (False, True):
            for generation in range(2):
                for suffix in ('stdout', 'stderr'):
                    with self.subTest(privileged=privileged, generation=generation, suffix=suffix):
                        row, _ = self.materialize(self.directory / f'{privileged}-{generation}-{suffix}', privileged=privileged)
                        prefix = '' if privileged else 'control.'
                        Path(row['path']).with_name(f'{prefix}compile-{generation}.{suffix}').write_bytes(b'changed')
                        with self.assertRaises(ValueError):
                            reader.object_readback(anon if privileged else ordinary, row, self.compiler,
                                                   b'unit source fixture\n', anon=privileged)

    def test_reserved_ordinary_metadata_cannot_hide_behind_equal_parsed_abi(self):
        original, _ = self.materialize(self.directory / 'original')
        row, _ = self.materialize(self.directory / 'control')
        path = Path(row['path'])
        raw = bytearray(path.read_bytes())
        section = ordinary.elf(raw)['sections']['.hia.abi']
        raw[section['offset'] + 32 + 40 + 8 * 4] = 1
        path.write_bytes(raw)
        row['object_sha256'] = reader.sha(raw)
        self.assertEqual(ordinary.abi_records(path), original['abi'])
        for generation in range(2):
            path.with_name(f'control.compile-{generation}.stdout').write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'reserved metadata'):
            reader.object_readback(ordinary, row, self.compiler, b'unit source fixture\n', original=original)

    def test_changed_library_text_fails_even_with_a_fresh_library_receipt(self):
        for privileged in (False, True):
            with self.subTest(privileged=privileged):
                native = anon if privileged else ordinary
                row, linked = self.materialize(self.directory / str(privileged), privileged=privileged)
                path = Path(linked['library']['path'])
                raw = bytearray(path.read_bytes())
                parser = native.contract.elf if privileged else native.elf
                parsed = parser(raw)
                location = parsed['symbols'][native.EXPORT]['value'] - parsed['sections']['.text']['address']
                raw[parsed['sections']['.text']['offset'] + location] ^= 1
                path.write_bytes(raw)
                linked['library'] = reader.identity(path)
                with self.assertRaises((AssertionError, ValueError)):
                    reader.linked_readback(native, row, linked, anon=privileged)

    def test_anon_contract_and_privileged_scope_are_read_again(self):
        for mutation in ('metadata', 'compiler', 'scope', 'receipt'):
            with self.subTest(mutation=mutation):
                row, _ = self.materialize(self.directory / mutation, privileged=True)
                if mutation == 'metadata':
                    row['contract']['records'][0]['effects'] ^= 16
                elif mutation == 'compiler':
                    row['compiler'] = dict(self.compiler, sha256='0' * 64)
                elif mutation == 'scope':
                    row['actual_privileged_executions'] = 1
                else:
                    row['source']['sha256'] = '0' * 64
                with self.assertRaises((AssertionError, ValueError)):
                    reader.object_readback(anon, row, self.compiler, b'unit source fixture\n', anon=True)

    def catalog(self):
        caller, _ = self.materialize(self.directory / 'original')
        report = dict(output=str(self.directory), compiled_controls=[], compiled_order_controls=[])
        source = ordinary.SOURCE.read_bytes()
        for key, prefix, catalog in (('compiled_controls', 'control', callback.controls()),
                                    ('compiled_order_controls', 'order-control', callback.order_controls())):
            for index, (name, before, after, _) in enumerate(catalog):
                changed = source.replace(before.encode(), after.encode(), 1)
                row, linked = self.materialize(self.directory / f'{prefix}-{index}', source=changed)
                report[key].append(dict(name=name, native=row, linked=linked,
                                       source_change=dict(before=before, after=after)))
        return report, dict(caller=caller, compilers=dict(disjoint=self.compiler))

    def test_closed_original_catalog_binds_all_36_control_objects(self):
        report, part = self.catalog()
        result = reader.controls_readback(callback, report, part)
        self.assertEqual(len(result), 36)
        self.assertEqual([row['name'] for row in result],
                         [row[0] for row in callback.controls() + callback.order_controls()])

    def test_missing_repeated_reordered_relabelled_or_redirected_control_is_refused(self):
        report, part = self.catalog()
        for mutation in ('missing', 'duplicate', 'reorder', 'replacement', 'path'):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(report)
                rows = changed['compiled_controls']
                if mutation == 'missing':
                    rows.pop()
                elif mutation == 'duplicate':
                    rows[1] = copy.deepcopy(rows[0])
                elif mutation == 'reorder':
                    rows[0], rows[1] = rows[1], rows[0]
                elif mutation == 'replacement':
                    rows[0]['source_change']['after'] += '\n'
                else:
                    rows[0]['native']['path'] = rows[1]['native']['path']
                with self.assertRaises((AssertionError, ValueError)):
                    reader.controls_readback(callback, changed, part)

    def whole_fixture(self):
        report, part = self.catalog()
        caller, linked = self.materialize(self.directory / 'original', source=ordinary.SOURCE.read_bytes())
        gate = dict(objects=1, records=1, relocations=0, object_capacity=24, code=0,
                    admitted_object_sha256=[caller['object_sha256']])
        gate_files = {}
        for filename, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                                ('gate-workspace.bin', 'workspace_sha256')):
            path = self.directory / filename
            path.write_bytes(('synthetic unit gate receipt: ' + filename).encode())
            gate_files[filename] = reader.identity(path)
            gate[field] = gate_files[filename]['sha256']
        part.update(schema=ordinary.SCHEMA, status='COMPILED', binding=ordinary.source_binding(),
            caller=caller, shared_library=linked['library'], native_text_binding=linked['text_binding'],
            gate_files=gate_files, graph=dict(object_paths=[caller['path']],
                object_sha256=[caller['object_sha256']], prelink=gate,
                linked=dict(path=linked['library']['path'], shared_sha256=linked['library']['sha256'])))
        native_report = self.directory / 'native-fixture-report.json'
        native_report.write_text(json.dumps(part))
        report['native_report'] = reader.identity(native_report)
        return report, part

    def test_complete_reader_is_read_only_with_loader_and_subprocess_forbidden(self):
        report, _ = self.whole_fixture()
        before = {str(path): path.read_bytes() for path in self.directory.rglob('*') if path.is_file()}
        with mock.patch('ctypes.CDLL', side_effect=AssertionError('unexpected library load')), \
                mock.patch('subprocess.run', side_effect=AssertionError('unexpected child execution')):
            result = reader.check(callback, report)
        after = {str(path): path.read_bytes() for path in self.directory.rglob('*') if path.is_file()}
        self.assertEqual(after, before)
        self.assertEqual(result['compiled_control_objects_reread'], 36)
        self.assertFalse(result['live_loaded_memory_reread'])
        self.assertEqual(result['additional_native_executions'], 0)
        self.assertEqual(result['additional_compiler_executions'], 0)
        self.assertEqual(result['additional_dynamic_library_loads'], 0)

    def test_original_graph_selection_gate_and_linked_file_are_bound(self):
        _, part = self.whole_fixture()
        for mutation in ('objects', 'digest', 'gate', 'gate_file', 'library', 'binding'):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(part)
                if mutation == 'objects':
                    changed['graph']['object_paths'] = []
                elif mutation == 'digest':
                    changed['graph']['object_sha256'][0] = '0' * 64
                elif mutation == 'gate':
                    changed['graph']['prelink']['relocations'] = 1
                elif mutation == 'gate_file':
                    changed['graph']['prelink']['input_sha256'] = '0' * 64
                elif mutation == 'library':
                    changed['graph']['linked']['shared_sha256'] = '0' * 64
                else:
                    changed['native_text_binding'][ordinary.EXPORT]['text_bytes'] += 1
                with self.assertRaises((AssertionError, ValueError)):
                    reader.native_graph(callback, changed)


if __name__ == '__main__':
    unittest.main()
