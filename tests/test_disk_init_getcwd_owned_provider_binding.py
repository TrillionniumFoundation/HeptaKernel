"""Offline ELF encoding tests; fixtures are never qualified or executed providers."""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
import copy
import ctypes
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_provider_binding_support as support


ORDINARY_IMPORTS = {
    'native_vfs_write_commit': ('vfs_write_preflight', 'vfs_exec_io_syscalls'),
    'vfs_read_stage': ('vfs_read_preflight',),
    'vfs_read_commit': ('vfs_read_preflight', 'vfs_exec_io_syscalls'),
    'native_disk_init_usercopy_plan': ('native_disk_init_anon_ownership',),
    'vfs_pread_stage': ('vfs_pio_preflight',),
    'vfs_pio_commit': ('vfs_pio_preflight', 'vfs_exec_pio_syscalls'),
    'native_vfs_legacy_open': ('vfs_open_syscalls',),
}


def encoded_object(exports, imports, *, contract=1):
    """Encode metadata and INT3/call operands as parser input, without a provider body."""
    signatures = {**exports, **imports}
    symbol_names = list(signatures)
    string_table = bytearray(b'\0')
    string_offsets = {}
    for name in symbol_names:
        string_offsets[name] = len(string_table)
        string_table.extend(name.encode() + b'\0')
    text = bytearray(b'\xcc' * max(3, len(exports)))
    relocations = bytearray()
    symbol_indexes = {name: index + 2 for index, name in enumerate(symbol_names)}
    for name, signature in imports.items():
        for occurrence in range(signature[3]):
            text.append(0xe8)
            offset = len(text)
            text.extend(bytes(4))
            relocations.extend(struct.pack('<QQq', offset, (symbol_indexes[name] << 32) | 4, -4))
    symbol_table = bytearray(bytes(24))
    symbol_table.extend(struct.pack('<IBBHQQ', 0, 3, 0, 1, 0, 0))
    for name in symbol_names:
        exported = name in exports
        symbol_table.extend(struct.pack('<IBBHQQ', string_offsets[name], 18, 0,
                                        1 if exported else 0, 0, len(text) if exported else 0))
    metadata_names = {1: ('.hia.abi', b'HIALVW01'), 3: ('.hia.vabi', b'HIAVMW01'),
                      4: ('.hia.uabi', b'HIAUVW01')}
    section_names = ['', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text']
    payloads = [b'', bytes(text), bytes(symbol_table), bytes(string_table), b'', b'', bytes(relocations)]
    if contract is not None:
        section_name, magic = metadata_names[contract]
        metadata = bytearray(magic + struct.pack('<3Q', 1, len(signatures), 320))
        for name, signature in signatures.items():
            parameters, result, effects, calls = signature
            record = bytearray(320)
            struct.pack_into('<5Q', record, 0, 2 if name in exports else 1,
                             len(name), len(parameters), result, effects)
            struct.pack_into('<16Q', record, 40, *parameters, *([0] * (16 - len(parameters))))
            record[168:168 + len(name)] = name.encode()
            struct.pack_into('<3Q', record, 296, symbol_indexes[name], calls, contract)
            metadata.extend(record)
        section_names.append(section_name)
        payloads.append(bytes(metadata))
    section_strings = bytearray(b'\0')
    section_offsets = {'': 0}
    for name in section_names[1:]:
        section_offsets[name] = len(section_strings)
        section_strings.extend(name.encode() + b'\0')
    payloads[4] = bytes(section_strings)
    raw = bytearray(64)
    rows = []
    for index, (name, payload) in enumerate(zip(section_names, payloads, strict=True)):
        if index == 0:
            rows.append((0,) * 10)
            continue
        raw.extend(bytes((-len(raw)) % 8))
        offset = len(raw)
        raw.extend(payload)
        section_type = {'.symtab': 2, '.strtab': 3, '.shstrtab': 3, '.rela.text': 4}.get(name, 1)
        flags = 6 if name == '.text' else 0
        link = 3 if name == '.symtab' else 2 if name == '.rela.text' else 0
        information = 2 if name == '.symtab' else 1 if name == '.rela.text' else 0
        alignment = 8 if name in ('.symtab', '.rela.text') or name.startswith('.hia.') else 1
        stride = 24 if name in ('.symtab', '.rela.text') else 0
        rows.append((section_offsets[name], section_type, flags, 0, offset, len(payload),
                     link, information, alignment, stride))
    raw.extend(bytes((-len(raw)) % 8))
    section_table = len(raw)
    for row in rows:
        raw.extend(struct.pack('<IIQQQQIIQQ', *row))
    raw[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', raw, 16, 1, 62, 1, 0, 0, section_table, 0,
                     64, 0, 0, 64, len(rows), 4)
    return bytes(raw)


class OwnedProviderBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.transfer_binding = support.transfer_owner.binding()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='owned-provider-binding-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        for module, name in ((subprocess, 'Popen'), (ctypes, 'CDLL'), (ctypes, 'PyDLL')):
            self.guards.enter_context(mock.patch.object(module, name,
                side_effect=AssertionError('Offline binding cannot execute or load native code')))
        caller_raw = encoded_object(support.candidate_owner.EXPORTS,
                                    support.candidate_owner.IMPORTS, contract=4)
        caller_path = self.save('caller.o', caller_raw)
        self.candidate = dict(status='COMPILED', source_inputs={},
            compile=dict(object=support.identity(caller_path),
                         contract=support.candidate_owner.inspect_object(caller_raw)))
        ordinary_paths, ordinary_hashes = [], []
        for name in support.ordinary_owner.EXPORTS:
            exports = {name: (*support.ordinary_owner.EXPECTED[name], 0)}
            imports = {target: (*support.ordinary_owner.EXPECTED[target], 1)
                       for target in ORDINARY_IMPORTS.get(name, ())}
            raw = encoded_object(exports, imports)
            path = self.save(name + '.o', raw)
            ordinary_paths.append(str(path))
            ordinary_hashes.append(support.digest(raw))
        self.ordinary = dict(status='COMPILED', source_inputs={},
            graph=dict(object_paths=ordinary_paths, object_sha256=ordinary_hashes))
        vm_raw = encoded_object(support.vm_owner.EXPORTS, support.vm_owner.IMPORTS, contract=3)
        vm_path = self.save('vm-frame.o', vm_raw)
        self.vm_frame = dict(status='COMPILED', source_inputs={}, native=dict(path=str(vm_path),
            object_sha256=support.digest(vm_raw), contract=support.vm_owner.contract.inspect_object(
                vm_raw, imports=support.vm_owner.IMPORTS, exports=support.vm_owner.EXPORTS)))
        copy_raw = encoded_object({'f0': ([], 1, 30, 0)}, {}, contract=None)
        named_raw = encoded_object({support.transfer_owner.EXPORT: ([], 1, 30, 0)}, {}, contract=None)
        raw_path, named_path = self.save('copy-original.o', copy_raw), self.save('copy-named.o', named_raw)
        native_binding = support.transfer_owner.standalone.disk.native_binding(
            copy_raw, named_raw, support.transfer_owner.EXPORT)
        self.transfer = dict(status='COMPILED', source_inputs={}, binding=copy.deepcopy(self.transfer_binding),
            object_paths=[str(named_path)], object_sha256=[support.digest(named_raw)],
            standalone={'usercopy_transfer': dict(native=support.identity(raw_path),
                                                  native_binding=native_binding)})

    def save(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        return path

    def bind(self):
        return support._bind_objects(self.candidate, self.ordinary, self.vm_frame, self.transfer)

    def ordinary_path(self, name):
        return Path(self.ordinary['graph']['object_paths'][list(support.ordinary_owner.EXPORTS).index(name)])

    def replace_ordinary(self, name, raw):
        index = list(support.ordinary_owner.EXPORTS).index(name)
        self.ordinary_path(name).write_bytes(raw)
        self.ordinary['graph']['object_sha256'][index] = support.digest(raw)

    def mutate_word(self, raw, section, offset, value, format='<Q'):
        changed = bytearray(raw)
        start = support.elf(raw)['sections'][section]['offset']
        struct.pack_into(format, changed, start + offset, value)
        return bytes(changed)

    def current_newfstatat_leaf(self):
        source = support.ordinary_owner.PATH_METADATA['newfstatat']
        path = self.ordinary_path('native_vfs_newfstatat')
        self.save('newfstatat.hepta', source.read_bytes())
        self.ordinary['path_metadata'] = dict(output=str(self.root),
            original_sources={'newfstatat': support.identity(source)},
            objects={'newfstatat': dict(path=str(path), object_sha256=support.digest(path.read_bytes()),
                                       source_sha256=support.digest(source.read_bytes()))})
        return self.ordinary['path_metadata']

    def reports_on_disk(self):
        values = (self.candidate, self.ordinary, self.vm_frame, self.transfer)
        return [self.save(name + '.json', json.dumps(value).encode())
                for name, value in zip(support.REPORT_NAMES, values, strict=True)]

    def test_actual_candidate_source_and_abi_match_pins(self):
        self.assertEqual(support.identity(support.candidate_owner.SOURCE)['sha256'],
                         support.CANDIDATE_SHA256['source'])
        self.assertEqual(support.identity(support.candidate_owner.ABI)['sha256'],
                         support.CANDIDATE_SHA256['abi'])
        binding = support.candidate_owner.source_binding()
        self.assertEqual(binding['expected_external_relocations'], 37)

    def test_encoding_fixture_is_rejected_as_exact_candidate_object(self):
        with self.assertRaisesRegex(ValueError, 'Exact owned getcwd object identity'):
            support._candidate_identity(self.candidate)

    def test_source_pin_is_independent_of_supplied_report(self):
        changed = self.save('changed-source.hepta', b'changed source')
        with mock.patch.object(support.candidate_owner, 'SOURCE', changed):
            with self.assertRaisesRegex(ValueError, 'Exact owned getcwd source identity'):
                support._candidate_identity(self.candidate)

    def test_abi_pin_is_independent_of_supplied_report(self):
        changed = self.save('changed-abi.json', b'{}')
        with mock.patch.object(support.candidate_owner, 'ABI', changed):
            with self.assertRaisesRegex(ValueError, 'Exact owned getcwd abi identity'):
                support._candidate_identity(self.candidate)

    def test_real_parsers_and_existing_binders_resolve_all_direct_imports(self):
        with mock.patch.object(support.runtime_owner, '_ordinary_bindings',
                               wraps=support.runtime_owner._ordinary_bindings) as ordinary, \
                mock.patch.object(support.runtime_owner, '_privileged_bindings',
                                  wraps=support.runtime_owner._privileged_bindings) as privileged:
            result = self.bind()
        ordinary.assert_called_once()
        privileged.assert_called_once()
        self.assertEqual((result['direct_import_count'], result['ordinary_import_count'],
                          result['privileged_import_count']), (19, 17, 2))
        self.assertEqual({row['name'] for row in result['bindings']}, set(support.candidate_owner.IMPORTS))

    def test_actual_call_operands_are_bound_to_provider_symbols(self):
        result = self.bind()
        self.assertEqual(len(result['candidate_relocations']), 37)
        self.assertEqual(Counter(row['target'] for row in result['candidate_relocations']),
                         Counter({name: signature[3] for name, signature in support.candidate_owner.IMPORTS.items()}))
        for row in result['candidate_relocations']:
            self.assertEqual(row['relocation_type'], 4)
            self.assertEqual(row['addend'], -4)
            self.assertEqual(row['provider_symbol']['name'], row['target'])
            self.assertEqual(support.digest(Path(row['provider_path']).read_bytes()), row['provider_sha256'])

    def test_ordinary_transitive_closure_uses_actual_relocations(self):
        result = self.bind()
        self.assertEqual(len(result['ordinary_relocations']), 10)
        self.assertEqual((result['ordinary_closure']['objects'], result['ordinary_closure']['records']), (21, 31))
        for row in result['ordinary_relocations']:
            self.assertEqual(row['target'], row['provider_symbol']['name'])

    def test_whole_object_inputs_are_sealed_and_reread(self):
        result = self.bind()
        self.assertEqual((result['sealed_object_count'], result['selected_object_count']), (25, 24))
        self.assertEqual(result['seal_mask'], 15)
        self.assertTrue(result['complete_object_bytes_bound'])
        self.assertTrue(result['original_object_bytes_unchanged'])
        self.assertEqual(result['object_inputs'], [support.identity(row['path']) for row in result['object_inputs']])

    def test_vm_transitive_imports_are_not_claimed_closed(self):
        result = self.bind()
        self.assertEqual(set(result['vm_transitive_imports']), set(support.vm_owner.IMPORTS))
        self.assertFalse(result['vm_transitive_runtime_bound'])

    def test_missing_ordinary_object_is_rejected(self):
        self.ordinary['graph']['object_paths'].pop()
        self.ordinary['graph']['object_sha256'].pop()
        with self.assertRaisesRegex(ValueError, '21 ordinary objects'):
            self.bind()

    def test_duplicate_object_path_is_rejected(self):
        self.ordinary['graph']['object_paths'][1] = self.ordinary['graph']['object_paths'][0]
        self.ordinary['graph']['object_sha256'][1] = self.ordinary['graph']['object_sha256'][0]
        with self.assertRaisesRegex(ValueError, 'path uniqueness'):
            self.bind()

    def test_duplicate_export_in_different_objects_is_rejected(self):
        first, second = support.ordinary_owner.EXPORTS[:2]
        self.replace_ordinary(second, self.ordinary_path(first).read_bytes())
        with self.assertRaises((AssertionError, ValueError)):
            self.bind()

    def test_complete_object_change_without_identity_update_is_rejected(self):
        path = self.ordinary_path('native_vfs_fstat')
        path.write_bytes(path.read_bytes() + b'changed trailer')
        with self.assertRaisesRegex(RuntimeError, 'recorded compiler outputs'):
            self.bind()

    def test_candidate_metadata_receipt_cannot_replace_actual_metadata(self):
        self.candidate['compile']['contract']['records'][0]['effects'] = 0
        with self.assertRaisesRegex(ValueError, 'Candidate metadata receipt'):
            self.bind()

    def test_candidate_parameter_effect_contract_and_call_mutations_are_rejected(self):
        original = Path(self.candidate['compile']['object']['path']).read_bytes()
        path = Path(self.candidate['compile']['object']['path'])
        for label, offset, value in (('parameter', 40, 6), ('effect', 32, 14),
                                     ('contract', 312, 1), ('calls', 304, 1)):
            with self.subTest(mutation=label):
                changed = self.mutate_word(original, '.hia.uabi', 32 + offset, value)
                path.write_bytes(changed)
                self.candidate['compile']['object'] = support.identity(path)
                with self.assertRaises((AssertionError, ValueError)):
                    self.bind()

    def test_candidate_relocation_type_addend_and_operand_are_rejected(self):
        original = Path(self.candidate['compile']['object']['path']).read_bytes()
        path = Path(self.candidate['compile']['object']['path'])
        parsed = support.elf(original)
        offset, information, addend = struct.unpack_from('<QQq', parsed['sections']['.rela.text']['data'])
        changed_type = self.mutate_word(original, '.rela.text', 8, (information & ~0xffffffff) | 2)
        changed_addend = self.mutate_word(original, '.rela.text', 16, -8, '<q')
        changed_operand = self.mutate_word(original, '.text', offset, 1, '<I')
        for changed in (changed_type, changed_addend, changed_operand):
            path.write_bytes(changed)
            self.candidate['compile']['object'] = support.identity(path)
            with self.assertRaises((AssertionError, ValueError)):
                self.bind()

    def test_ordinary_parameter_effect_and_contract_mutations_are_rejected(self):
        name = 'native_vfs_fstat'
        original = self.ordinary_path(name).read_bytes()
        for label, offset, value in (('parameter', 40, 7), ('result', 24, 3),
                                     ('effect', 32, 30), ('contract', 312, 4)):
            with self.subTest(mutation=label):
                self.replace_ordinary(name, self.mutate_word(original, '.hia.abi', 32 + offset, value))
                with self.assertRaises((AssertionError, ValueError)):
                    self.bind()

    def test_ordinary_padding_mutation_is_rejected(self):
        name = 'native_vfs_fstat'
        original = self.ordinary_path(name).read_bytes()
        changed = self.mutate_word(original, '.hia.abi', 32 + 40 + 8 * 3, 1)
        self.replace_ordinary(name, changed)
        with self.assertRaisesRegex(ValueError, 'parameter padding'):
            self.bind()

    def test_ordinary_symbol_extent_mutation_is_rejected(self):
        name = 'native_vfs_fstat'
        raw = self.ordinary_path(name).read_bytes()
        self.replace_ordinary(name, self.mutate_word(raw, '.symtab', 2 * 24 + 16, 0))
        with self.assertRaisesRegex(ValueError, 'symbol extent'):
            self.bind()

    def test_ordinary_relocation_addend_mutation_is_rejected(self):
        name = 'native_vfs_write_commit'
        raw = self.ordinary_path(name).read_bytes()
        self.replace_ordinary(name, self.mutate_word(raw, '.rela.text', 16, -8, '<q'))
        with self.assertRaisesRegex(ValueError, 'relocation type or addend'):
            self.bind()

    def test_ordinary_relocation_operand_mutation_is_rejected(self):
        name = 'native_vfs_write_commit'
        raw = self.ordinary_path(name).read_bytes()
        offset = struct.unpack_from('<Q', support.elf(raw)['sections']['.rela.text']['data'])[0]
        self.replace_ordinary(name, self.mutate_word(raw, '.text', offset, 1, '<I'))
        with self.assertRaisesRegex(ValueError, 'call operand'):
            self.bind()

    def test_duplicate_ordinary_relocation_offset_is_rejected(self):
        name = 'native_vfs_write_commit'
        raw = self.ordinary_path(name).read_bytes()
        offset = struct.unpack_from('<Q', support.elf(raw)['sections']['.rela.text']['data'])[0]
        self.replace_ordinary(name, self.mutate_word(raw, '.rela.text', 24, offset))
        with self.assertRaisesRegex(ValueError, 'Duplicate ordinary relocation'):
            self.bind()

    def test_vm_metadata_receipt_cannot_replace_actual_metadata(self):
        self.vm_frame['native']['contract']['records'][0]['effects'] = 14
        with self.assertRaisesRegex(ValueError, 'VM-frame metadata receipt'):
            self.bind()

    def test_vm_parameter_effect_and_contract_mutations_are_rejected(self):
        path = Path(self.vm_frame['native']['path'])
        original = path.read_bytes()
        for offset, value in ((40, 7), (32, 14), (312, 4)):
            with self.subTest(offset=offset):
                changed = self.mutate_word(original, '.hia.vabi', 32 + offset, value)
                path.write_bytes(changed)
                self.vm_frame['native']['object_sha256'] = support.digest(changed)
                with self.assertRaises((AssertionError, ValueError)):
                    self.bind()

    def test_copy_root_type_effect_and_result_mutations_are_rejected(self):
        original = copy.deepcopy(self.transfer['binding']['contract'])
        mutations = {'root_bytes': [192, 65600, 8192], 'view_parameters': ['mutbuf', 'readbuf', 'mutbuf'],
                     'effect_mask': 14, 'result': 'u32', 'public_symbol_rename_only': False}
        for field, value in mutations.items():
            with self.subTest(field=field):
                self.transfer['binding']['contract'] = dict(original, **{field: value})
                with self.assertRaises((AssertionError, ValueError)):
                    self.bind()

    def test_copy_native_text_change_is_rejected(self):
        path = Path(self.transfer['object_paths'][0])
        changed = bytearray(path.read_bytes())
        start = support.elf(changed)['sections']['.text']['offset']
        changed[start] = 0x90
        path.write_bytes(changed)
        self.transfer['object_sha256'][0] = support.digest(changed)
        with self.assertRaises((AssertionError, ValueError)):
            self.bind()

    def test_copy_renamed_entry_change_is_rejected(self):
        path = Path(self.transfer['object_paths'][0])
        changed = self.mutate_word(path.read_bytes(), '.symtab', 2 * 24 + 8, 1)
        changed = self.mutate_word(changed, '.symtab', 2 * 24 + 16, 2)
        path.write_bytes(changed)
        self.transfer['object_sha256'][0] = support.digest(changed)
        self.transfer['standalone']['usercopy_transfer']['native_binding']['renamed_sha256'] = support.digest(changed)
        with self.assertRaisesRegex(ValueError, 'renamed entry'):
            self.bind()

    def test_copy_extra_external_symbol_is_rejected(self):
        path = Path(self.transfer['object_paths'][0])
        changed = encoded_object({support.transfer_owner.EXPORT: ([], 1, 30, 0)},
                                 {'unexpected_provider': ([], 1, 30, 1)}, contract=None)
        path.write_bytes(changed)
        self.transfer['object_sha256'][0] = support.digest(changed)
        with self.assertRaises((AssertionError, ValueError)):
            self.bind()

    def test_original_object_change_during_binding_is_rejected(self):
        original = support.runtime_owner._ordinary_bindings
        changed_path = self.ordinary_path('native_vfs_fstat')

        def mutate_after_snapshot(*args):
            result = original(*args)
            changed_path.write_bytes(changed_path.read_bytes() + b'changed after snapshot')
            return result

        with mock.patch.object(support.runtime_owner, '_ordinary_bindings', side_effect=mutate_after_snapshot):
            with self.assertRaisesRegex(RuntimeError, 'changed during admission'):
                self.bind()

    def test_current_newfstatat_source_and_snapshot_are_read(self):
        self.current_newfstatat_leaf()
        observed = support._newfstatat_identity(self.ordinary)
        self.assertEqual(observed['source'], support.identity(support.ordinary_owner.PATH_METADATA['newfstatat']))
        self.assertEqual(observed['source']['sha256'], observed['compiler_input']['sha256'])

    def test_old_newfstatat_source_identity_is_rejected(self):
        leaf = self.current_newfstatat_leaf()
        leaf['original_sources']['newfstatat']['sha256'] = '29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e'
        with self.assertRaisesRegex(ValueError, 'Stale newfstatat source identity'):
            support._newfstatat_identity(self.ordinary)

    def test_current_label_with_old_newfstatat_compile_source_is_rejected(self):
        leaf = self.current_newfstatat_leaf()
        leaf['objects']['newfstatat']['source_sha256'] = '29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e'
        with self.assertRaisesRegex(ValueError, 'Stale newfstatat source-to-object'):
            support._newfstatat_identity(self.ordinary)

    def test_newfstatat_snapshot_mutation_is_rejected(self):
        self.current_newfstatat_leaf()
        (self.root / 'newfstatat.hepta').write_bytes(b'old compiler input')
        with self.assertRaisesRegex(ValueError, 'Captured newfstatat compiler input'):
            support._newfstatat_identity(self.ordinary)

    def test_newfstatat_object_mutation_is_rejected(self):
        self.current_newfstatat_leaf()
        path = self.ordinary_path('native_vfs_newfstatat')
        path.write_bytes(path.read_bytes() + b'changed object')
        with self.assertRaisesRegex(ValueError, 'Newfstatat object bytes'):
            support._newfstatat_identity(self.ordinary)

    def test_incomplete_input_report_is_rejected_before_binding(self):
        self.transfer['status'] = 'COMPILING'
        with mock.patch.object(support, '_bind_objects') as binding:
            with self.assertRaisesRegex(ValueError, 'Incomplete input report: transfer'):
                support.inspect_reports(*self.reports_on_disk())
        binding.assert_not_called()

    def test_every_original_verifier_failure_remains_fatal(self):
        modules = (support.candidate_owner, support.ordinary_owner, support.vm_owner, support.transfer_owner)
        paths = self.reports_on_disk()
        for failure_index, failure_name in enumerate(support.REPORT_NAMES):
            with self.subTest(verifier=failure_name), ExitStack() as patches:
                patches.enter_context(mock.patch.object(support, '_candidate_identity', return_value={}))
                patches.enter_context(mock.patch.object(support, '_newfstatat_identity', return_value={}))
                binding = patches.enter_context(mock.patch.object(support, '_bind_objects'))
                verifiers = []
                for index, module in enumerate(modules):
                    effect = AssertionError('original verifier refused: ' + failure_name) if index == failure_index else None
                    verifiers.append(patches.enter_context(mock.patch.object(module, 'verify', side_effect=effect)))
                with self.assertRaisesRegex(AssertionError, 'original verifier refused: ' + failure_name):
                    support.inspect_reports(*paths)
                for index, verifier in enumerate(verifiers):
                    self.assertEqual(verifier.call_count, 1 if index <= failure_index else 0)
                binding.assert_not_called()

    def test_report_assembly_with_explicitly_mocked_provenance(self):
        self.current_newfstatat_leaf()
        paths = self.reports_on_disk()
        modules = (support.candidate_owner, support.ordinary_owner, support.vm_owner, support.transfer_owner)
        candidate_identity = dict(source=support.identity(support.candidate_owner.SOURCE),
                                  abi=support.identity(support.candidate_owner.ABI),
                                  object=self.candidate['compile']['object'])
        with ExitStack() as patches:
            patches.enter_context(mock.patch.object(support, '_candidate_identity', return_value=candidate_identity))
            verifiers = [patches.enter_context(mock.patch.object(module, 'verify')) for module in modules]
            observed = support.inspect_reports(*paths)
        for verifier, expected in zip(verifiers, (self.candidate, self.ordinary, self.vm_frame, self.transfer), strict=True):
            verifier.assert_called_once_with(expected)
        self.assertEqual(observed['status'], 'STRUCTURALLY_BOUND')
        self.assertEqual(observed['reports'], {name: support.identity(path) for name, path in
                                             zip(support.REPORT_NAMES, paths, strict=True)})
        self.assertEqual(len(observed['candidate_relocations']), 37)
        self.assertEqual(json.loads(json.dumps(observed)), observed)
        for name in support.FALSE_CLAIMS:
            self.assertIs(observed[name], False)
        for name in support.ZERO_COUNTS:
            self.assertEqual(observed[name], 0)
        self.assertEqual(observed['full_linux_acceptance'], 'HOLD')

    def test_original_report_byte_change_during_binding_is_rejected(self):
        self.current_newfstatat_leaf()
        paths = self.reports_on_disk()
        original = support._bind_objects

        def mutate_report_after_binding(*args):
            result = original(*args)
            paths[1].write_bytes(paths[1].read_bytes() + b'\n')
            return result

        with ExitStack() as patches:
            patches.enter_context(mock.patch.object(support, '_candidate_identity', return_value={}))
            for module in (support.candidate_owner, support.ordinary_owner, support.vm_owner, support.transfer_owner):
                patches.enter_context(mock.patch.object(module, 'verify'))
            patches.enter_context(mock.patch.object(support, '_bind_objects', side_effect=mutate_report_after_binding))
            with self.assertRaisesRegex(ValueError, 'Original provider report changed'):
                support.inspect_reports(*paths)

    def test_execution_claims_and_boolean_counts_are_rejected(self):
        report = dict(schema=support.SCHEMA, status='STRUCTURALLY_BOUND', full_linux_acceptance='HOLD',
                      **dict.fromkeys(support.FALSE_CLAIMS, False), **dict.fromkeys(support.ZERO_COUNTS, 0))
        for field in (*support.FALSE_CLAIMS, *support.ZERO_COUNTS):
            with self.subTest(field=field), mock.patch.object(support, 'inspect_reports') as inspect:
                changed = dict(report, **{field: True})
                with self.assertRaises(ValueError):
                    support.verify(changed)
                inspect.assert_not_called()

    def test_readback_requires_exact_recomputed_binding(self):
        report = dict(schema=support.SCHEMA, status='STRUCTURALLY_BOUND', full_linux_acceptance='HOLD',
            reports={name: {'path': name + '.json'} for name in support.REPORT_NAMES},
            **dict.fromkeys(support.FALSE_CLAIMS, False), **dict.fromkeys(support.ZERO_COUNTS, 0))
        with mock.patch.object(support, 'inspect_reports', return_value=report):
            self.assertIs(support.verify(report), report)
        changed = dict(report, direct_import_count=18)
        with mock.patch.object(support, 'inspect_reports', return_value=report):
            with self.assertRaisesRegex(ValueError, 'readback differs'):
                support.verify(changed)

    def test_cli_requires_all_four_reports(self):
        with mock.patch('sys.stderr', new_callable=io.StringIO), mock.patch.object(support, 'inspect_reports') as inspect:
            with self.assertRaises(SystemExit):
                support.main(['--candidate-report', 'candidate.json'])
        inspect.assert_not_called()

    def test_cli_rejects_mixed_readback_and_inspection_modes(self):
        with mock.patch('sys.stderr', new_callable=io.StringIO), mock.patch.object(support, 'verify') as verify:
            with self.assertRaises(SystemExit):
                support.main(['--verify-report', 'bound.json', '--candidate-report', 'candidate.json'])
        verify.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
