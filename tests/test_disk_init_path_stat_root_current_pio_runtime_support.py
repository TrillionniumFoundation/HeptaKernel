#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Current103 PIO boundaries and real stimulus shape; no HIA/native/guest runs.

The original user-program constructor assembles two ordinary input ELFs. Image
and execution fixtures remain synthetic and never receive qualification credit.
"""
from __future__ import annotations
import argparse
import ast
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_path_stat_root_current_pio_runtime_support as subject
import test_disk_init_getcwd_owned_current_runtime_support as ordinary_fixtures


TARGET = subject.DIRECT_PROVIDERS[0]
PROVIDER_INDICES = {name: 64 + index for index, name in enumerate(subject.PROVIDER_SPECS)}
PROVIDER_ADDRESSES = {name: 0x170000 + index * 0x1000 for index, name in enumerate(subject.PROVIDER_SPECS)}


def contract_row(name=TARGET, kind=1, contract=4, calls=None):
    parameters, result, effects = subject.PROVIDER_SPECS[name]
    return dict(name=name, kind=kind, contract=contract, parameters=list(parameters),
                result=result, effects=effects, register_words=2 * len(parameters),
                calls=(2 if kind == 1 else 0) if calls is None else calls)


def image_pair(root):
    """Explicit current103 structural specimen; never native qualification."""
    image, proof, image_path, proof_path = ordinary_fixtures.image_pair(root)
    image.update(schema=subject.root_runtime.IMAGE_SCHEMA, linked_object_count=103,
                 preserved_object_count=101, appended_object_count=2)
    for row in image['executable_binding']['images']:
        row['native'].append({})
    symbols = image['static_proofs']['physical_binding']['symbols']
    symbols[subject.root_runtime.EXPORT] = symbols.pop(subject.common.EXPORT)
    proof['schema'] = subject.root_runtime._owners()[1].SCHEMA
    bindings = proof['proof']['bindings']
    bindings['native_call_binding']['bridge']['target_symbol'] = subject.root_runtime.EXPORT
    bindings['native_callback_observe_binding']['next_native_export'] = subject.root_runtime.EXPORT
    bindings['native_anonymous_binding']['frame_export'] = subject.root_runtime.EXPORT
    subject.write_json(image_path, image)
    proof['image_report'] = subject.file_identity(image_path)
    subject.write_json(proof_path, proof)
    return image, proof, image_path, proof_path


def ancestor_fixture(root):
    """Plain-byte files and invented records, never native build evidence."""
    root = Path(root)
    image, proof, image_path, proof_path = image_pair(root)
    paths, hashes, rows, provider_records = [], [], [], {}
    for index in range(103):
        path = root / (str(index) + '.synthetic'); raw = ('not a native object ' + str(index)).encode()
        path.write_bytes(raw); paths.append(str(path)); hashes.append(subject.sha(raw))
        exports, relocations = {}, []
        if index in (75, 102):
            exports[subject.old_caller.EXPORT if index == 75 else subject.root_runtime.EXPORT] = 0x160000 if index == 75 else 0x180000
            relocations = [dict(offset=1 + 5 * (2 * n + occurrence), target=name,
                                address=PROVIDER_ADDRESSES[name], displacement=0)
                           for n, name in enumerate(subject.DIRECT_PROVIDERS) for occurrence in range(2)]
        for name, at in PROVIDER_INDICES.items():
            if index == at:
                exports[name] = PROVIDER_ADDRESSES[name]
                relocations = [dict(offset=1 + 5 * n, target=target, address=PROVIDER_ADDRESSES[target], displacement=0)
                               for n, target in enumerate(subject.PROVIDER_IMPORTS[name])]
                provider_records[str(path)] = [contract_row(name, 2, 1, 0)] + [
                    contract_row(target, 1, 1, 1) for target in subject.PROVIDER_IMPORTS[name]]
        rows.append(dict(path=str(path), object_sha256=hashes[-1], exports=exports, relocations=relocations))
    caller_contract = dict(records=[contract_row(name) for name in subject.DIRECT_PROVIDERS])
    ordinary = [dict(name=name, caller_contract=4, provider_contract=1,
                    parameters=list(subject.PROVIDER_SPECS[name][0]), result=subject.PROVIDER_SPECS[name][1],
                    effects=subject.PROVIDER_SPECS[name][2]) for name in subject.DIRECT_PROVIDERS]
    ancestor = dict(schema=subject.current.current.SCHEMA, status='COMPILED', linked_object_count=101,
        preserved_vm_runtime_native=dict(linked_object_count=64), object_paths=paths[:101], object_sha256=hashes[:101],
        usercopy_frame=dict(native=dict(path=paths[75], object_sha256=hashes[75], contract=caller_contract)),
        ordinary_usercopy_import_bindings=ordinary)
    path = root / 'original-native.json'; subject.write_json(path, ancestor)
    image.update(inputs=dict(original=subject.file_identity(path)), inventory=dict(object_paths=paths, object_sha256=hashes))
    image['executable_binding'].update(added_text=[dict(kind='ordinary'), dict(kind='owned', contract=caller_contract)],
        preserved_101_binding=dict(total_native_object_count=101),
        images=[dict(bits=bits, native=copy.deepcopy(rows)) for bits in (64, 32)])
    return image, ancestor, caller_contract, provider_records


def observation_fixture(case):
    """Counters for structural tests only, unrelated to any executed guest."""
    value = dict.fromkeys(subject.TOTAL_FIELDS, 0)
    plan = subject.oracle.plan(case['variant']); calls = [r for r in plan if (r['nr'] & 0xffffffff) in (17, 18)]
    owned = [r for r in calls if not subject.support.COPY <= r['rsi'] < subject.support.COPY + 4096]
    a = case['variant'] == 'a'
    value.update(status='PASS', full_linux_acceptance='HOLD', actual_syscalls=len(plan), completed_returns=len(plan),
        positional_syscalls=len(calls), owned_positional_syscalls=len(owned),
        pread_syscalls=sum((r['nr'] & 0xffffffff) == 17 for r in plan),
        pwrite_syscalls=sum((r['nr'] & 0xffffffff) == 18 for r in plan),
        full_page_transfers=0 if a else 3, noncontiguous_two_segment_transfers=2 if a else 0,
        complete_return_register_bytes_compared=len(plan) * 160, actual_supervisor_page_faults=0)
    for name in ('original_integer_registers_preserved', 'legacy_copy_window_retained',
                 'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
                 'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
                 'permission_failures_checked_before_data_access', 'positional_usercopy_qualified',
                 'explicit_64bit_offsets_preserved', 'shared_cursors_checked_by_seek_returns',
                 'canonical_state_compared_at_final_observation'):
        value[name] = True
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified'):
        value[name] = False
    return value


def journal_fixture(root, *, with_module=False):
    """Synthetic zero-filled parser specimen with independently supplied pages."""
    root = Path(root)
    _, machine, view, _ = ordinary_fixtures.journal_fixture(root)
    case = subject.case_matrix()[int(with_module)]
    symbols = view['physical_binding']['symbols']
    symbols.update(boot_request=0x5dd000, boot_work=0x5dd100)
    initial_pages = [0x1000000 + index * 4096 for index in range(6)]
    anonymous_pages = [0x1100000, 0x1102000]
    # Decode a synthetic loader through the original production parser so
    # the journal fixture cannot invent a competing module record schema.
    low = bytearray(1048576)
    flags = 64 | (8 if with_module else 0)
    struct.pack_into('<I', low, 0x1000, flags)
    struct.pack_into('<II', low, 0x1000 + 44, 24, 0x1100)
    struct.pack_into('<IQQI', low, 0x1100, 20, 0, 67108864, 1)
    if with_module:
        struct.pack_into('<II', low, 0x1000 + 20, 1, 0x1200)
        struct.pack_into('<4I', low, 0x1200, 0x1200000, 0x1200000 + case['module_bytes'], 0, 0)
    request = struct.pack('<4Q', 0x2badb002, 0x1000, 0x100000, 0x5de000)
    loader = subject.original.pmm_observer.parse_handoff(
        bytes(low), bytes(4096), request, request + bytes(16384 - 32), False)
    initial = dict(metadata=b'synthetic allocator metadata')
    claimed = dict(physical_pages=initial_pages)
    expected = dict(vm=SimpleNamespace(contents={p: bytes(4096) for p in anonymous_pages}))
    machine['dumps'].pop('snapshot-left-page')
    geometry = {'snapshot-reservation': (0x7ff000, 0x402000)}
    if with_module:
        first, last = loader['modules'][0]
        geometry['module-0'] = (first, last - first)
    geometry.update({'allocated-user-' + n: (p, 4096) for n, p in zip(subject.support.USER_FRAME_NAMES, initial_pages, strict=True)})
    geometry.update({f'owned-pio-anonymous-{p:08x}': (p, 4096) for p in anonymous_pages})
    for name, (address, size) in geometry.items():
        path = root / (name + '.bin'); path.write_bytes(bytes(size))
        machine['dumps'][name] = dict(address=address, bytes=size, file=subject.file_identity(path), monitor_response='')
    machine['user_memory_dump_prediction'] = dict(physical_pages=initial_pages, bytes=24576,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False)
    machine['owned_pio_page_prediction'] = dict(initial_frames=initial_pages, anonymous_frames=anonymous_pages,
        actual_loader_rows=loader['rows'], actual_loader_modules=loader['modules'], original_metadata_sha256=subject.sha(initial['metadata']),
        from_requests_and_independent_allocator=True, from_native_reply_or_page_tables=False,
        includes_freed_pages_with_retained_contents=True)
    early_dir = root / 'user-memory-prediction'; early_dir.mkdir(); roots = {}
    early_geometry = {'low-memory': (0, 1048576), 'extra-metadata': (0x5de000, 4096),
                      'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
    for name, (address, size) in early_geometry.items():
        path = early_dir / (name + '.bin'); path.write_bytes(bytes(size))
        roots[name] = dict(address=address, bytes=size, file=subject.file_identity(path), monitor_response='')
    subject.write_json(early_dir / 'prediction.json', dict(physical_pages=initial_pages, inputs=roots,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False,
        physical_frame_contents_used_for_prediction=False))
    records = [dict(kind='greeting', monotonic_ns=2, value={'QMP': {}})]
    commands = [('qmp_capabilities', None, {})]
    for row in roots.values():
        commands.append(('human-monitor-command', {'command-line':
            f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'}, ''))
    commands.extend([('stop', None, {}),
        ('human-monitor-command', {'command-line': 'info registers'}, subject.read_receipt(machine['cpu_registers_snapshot']).decode()),
        ('query-status', None, {'running': False}),
        ('human-monitor-command', {'command-line': 'info pic'}, subject.read_receipt(machine['pic_registers_snapshot']).decode())])
    for row in machine['dumps'].values():
        commands.append(('human-monitor-command', {'command-line':
            f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'}, ''))
    commands.append(('quit', None, {}))
    for index, (command, arguments, answer) in enumerate(commands, 1):
        request = dict(execute=command, id=index)
        if arguments is not None:
            request['arguments'] = arguments
        records.extend([dict(kind='request', monotonic_ns=2 * index + 1, value=request),
                        dict(kind='response', monotonic_ns=2 * index + 2, value={'id': index, 'return': answer})])
    (root / 'qmp.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in records))
    return case, machine, view, records, (loader, initial, claimed, expected)


class CurrentPioBoundaries(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_original_four_cases_and_oracles_are_exact(self):
        tree = ast.parse((subject.ROOT / 'tests/test_disk_init_owned_pio_runtime.py').read_bytes())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        assignments = [n for n in ast.walk(main) if isinstance(n, ast.Assign) and
                       isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'cases' and isinstance(n.value, ast.ListComp)]
        self.assertEqual(len(assignments), 1)
        namespace = {'__builtins__': {'dict': dict}}
        exec(compile(ast.fix_missing_locations(ast.Module(body=copy.deepcopy(assignments), type_ignores=[])),
                     '<pinned original pio cases>', 'exec'), namespace)
        self.assertEqual(subject.case_matrix(), namespace['cases'])
        binding = subject.oracle_binding()
        self.assertFalse(binding['original_globals_mutated'])
        self.assertEqual(binding['owned_getcwd_syscalls'], 0)
        self.assertEqual([len(subject.oracle.plan(v)) for v in ('a', 'b')], [38, 37])

    def test_both_isolated_entrypoints_start(self):
        for name in ('test_disk_init_path_stat_root_current_pio_runtime.py',
                     'test_disk_init_path_stat_root_current_pio_runtime_support.py'):
            result = subprocess.run([sys.executable, '-I', '-S', '-B', str(subject.ROOT / 'tests' / name), '--help'],
                                    capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_pio_contract_rejects_wrong_signature_privilege_and_duplicate(self):
        row = contract_row(); self.assertEqual(subject.pio_contract([row], TARGET, 1, 4, 2), row)
        for field, value in (('parameters', [6, 6, 7]), ('effects', 30), ('register_words', True),
                             ('result', True), ('contract', 1), ('calls', 1), ('kind', True)):
            changed = dict(row, **{field: value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.pio_contract([changed], TARGET, 1, 4, 2)
        with self.assertRaises(ValueError):
            subject.pio_contract([row, copy.deepcopy(row)], TARGET, 1, 4, 2)
        with self.assertRaises(ValueError):
            subject.pio_contract([dict(row, kind=2)], TARGET, 1, 4, 2)

    def test_provider_closure_requires_exact_dependency_records(self):
        for name, imports in subject.PROVIDER_IMPORTS.items():
            rows = [contract_row(name, 2, 1, 0)] + [contract_row(target, 1, 1, 1) for target in imports]
            bound = subject.provider_contract(rows, name)
            self.assertEqual(set(bound['imports']), set(imports))
            wrong = copy.deepcopy(rows); wrong[0]['contract'] = 4
            with self.subTest(provider=name), self.assertRaises(ValueError):
                subject.provider_contract(wrong, name)
            with self.assertRaises(ValueError):
                subject.provider_contract(rows + [contract_row(TARGET, 1, 1, 1)], name)
            if imports:
                with self.assertRaises(ValueError):
                    subject.provider_contract(rows[:-1], name)

    def ancestor_context(self, contract, provider):
        stack = mock.patch.multiple(subject.userviews_contract, inspect_object=mock.Mock(return_value=contract))
        self.addCleanup(stack.stop); stack.start()
        patch = mock.patch.object(subject, 'abi_records', side_effect=lambda path: copy.deepcopy(provider[str(path)]))
        patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(subject.current.current, 'image_elf', side_effect=lambda raw:
            dict(bits=64 if b'linked' in raw else 32, symbols={name: dict(value=value) for name, value in PROVIDER_ADDRESSES.items()}))
        patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(subject, 'bound_text', side_effect=lambda path, digest, final, saved: copy.deepcopy(saved))
        patch.start(); self.addCleanup(patch.stop)

    def test_real_ancestor_receipt_inventory_and_both_callers_are_required(self):
        image, ancestor, contract, provider = ancestor_fixture(self.root)
        self.ancestor_context(contract, provider)
        binding = subject.ancestor_binding(image)
        self.assertFalse(binding['legacy_runtime_report_created'])
        self.assertEqual(binding['provider_indices'], PROVIDER_INDICES)
        self.assertEqual([r['bits'] for r in binding['images']], [64, 32])
        controls = [
            lambda i: i['inventory']['object_paths'].__setitem__(75, i['inventory']['object_paths'][74]),
            lambda i: i['executable_binding']['images'][0]['native'][70]['exports'].update({TARGET: 0x170000}),
            lambda i: i['executable_binding']['images'][1]['native'][102]['relocations'][0].update(address=0x170001),
            lambda i: i['executable_binding']['images'][1]['native'][75]['relocations'].pop(),
            lambda i: i['executable_binding']['images'][1]['native'].pop(),
            lambda i: i['executable_binding']['added_text'][1].update(contract={'records': []}),
            lambda i: i['executable_binding']['images'][1]['native'][PROVIDER_INDICES['vfs_pio_commit']]['relocations'][1].update(address=0x170001),
        ]
        for index, mutate in enumerate(controls):
            changed = copy.deepcopy(image); mutate(changed)
            with self.subTest(control=index), self.assertRaises(ValueError):
                subject.ancestor_binding(changed)
        Path(image['inputs']['original']['path']).write_bytes(b'changed ancestor')
        with self.assertRaises(ValueError):
            subject.ancestor_binding(image)

    def test_complete_text_binding_reads_actual_relocation_operand(self):
        path = self.root / 'synthetic-object'; path.write_bytes(b'only a parser specimen')
        original = dict(sections={'.text': dict(index=1, type=1, size=6, data=b'\xe8\0\0\0\0\xc3'),
            '.rela.text': dict(type=4, size=24, data=struct.pack('<QQq', 1, 4, -4))},
            symbols={'caller': dict(info=18, other=0, section=1, value=0, size=6)}, records=[dict(name=TARGET)])
        final = dict(sections={'.text': dict(index=1)}, symbols={
            'caller': dict(info=18, other=0, section=1, value=0x1000, size=6),
            TARGET: dict(info=18, other=0, section=1, value=0x1100, size=1)})
        loaded = b'\xe8' + struct.pack('<i', 0x1100 - 0x1005) + b'\xc3'
        saved = dict(path=str(path), object_sha256=subject.sha(path.read_bytes()), text_base=0x1000,
            text_bytes=6, original_text_sha256=subject.sha(original['sections']['.text']['data']),
            loaded_text_sha256=subject.sha(loaded), exports={'caller': 0x1000},
            relocations=[dict(offset=1, target=TARGET, address=0x1100, displacement=0xfb)])
        with mock.patch.object(subject.current.current, 'object_elf', return_value=original), \
             mock.patch.object(subject.current.current.disk.block, 'section_bytes_at', return_value=loaded):
            self.assertEqual(subject.bound_text(path, saved['object_sha256'], final, saved), saved)
            changed = copy.deepcopy(saved); changed['relocations'][0]['address'] += 1
            with self.assertRaises(ValueError):
                subject.bound_text(path, saved['object_sha256'], final, changed)
        with mock.patch.object(subject.current.current, 'object_elf', return_value=original), \
             mock.patch.object(subject.current.current.disk.block, 'section_bytes_at', return_value=b'\x90' + loaded[1:]):
            with self.assertRaisesRegex(ValueError, 'Complete linked pio object text'):
                subject.bound_text(path, saved['object_sha256'], final, saved)

    def test_complete_transport_preflight_and_real_ancestor_are_not_optional(self):
        inputs = {'image': {'synthetic': True}}
        with mock.patch.object(subject.root_runtime, 'prerequisites', return_value=inputs) as complete, \
             mock.patch.object(subject, 'oracle_binding', return_value={'oracle': True}), \
             mock.patch.object(subject, 'ancestor_binding', return_value={'ancestor': True}) as ancestor:
            result = subject.prerequisites(self.root / 'image', self.root / 'transport')
        complete.assert_called_once_with(self.root / 'image', self.root / 'transport')
        ancestor.assert_called_once_with(inputs['image'])
        self.assertEqual(result['pio_ancestor_binding'], {'ancestor': True})
        with mock.patch.object(subject.root_runtime, 'prerequisites', side_effect=ValueError('native gate refused')), \
             mock.patch.object(subject, 'ancestor_binding') as ancestor, self.assertRaises(ValueError):
            subject.prerequisites(self.root / 'image', self.root / 'transport')
        ancestor.assert_not_called()

    def test_exact_four_pio_launches_require_original_timeout_and_media(self):
        for case in subject.case_matrix():
            machine, wrapper, image, fixture, module = ordinary_fixtures.launch_fixture(self.root, case, False)
            machine['timeout_seconds'] = 300
            self.assertTrue(subject.launch_binding(self.root, case, machine, wrapper, image, fixture, module)['complete_actual_argv_bound'])
            changes = [lambda m: m.update(timeout_seconds=180), lambda m: m.update(readonly_media=True),
                lambda m: m['command'].__setitem__(0, '/other/qemu'),
                lambda m: m['command'].__setitem__(m['command'].index('-kernel') + 1, '/other/kernel'),
                lambda m: m['command'].extend(['-device', 'isa-debug-exit']),
                lambda m: m.update(returncode=True)]
            for index, mutate in enumerate(changes):
                changed = copy.deepcopy(machine); mutate(changed)
                with self.subTest(case=case['name'], control=index), self.assertRaises(ValueError):
                    subject.launch_binding(self.root, case, changed, wrapper, image, fixture, module)

    def test_full_anonymous_page_dump_and_qmp_request_binding(self):
        case, machine, view, records, predicted = journal_fixture(self.root)
        with mock.patch.object(subject, '_predictions', return_value=predicted):
            binding = subject.journal_binding(self.root, case, machine, view, {})
            self.assertEqual(binding['anonymous_pages'], 2)
            self.assertEqual(binding['initial_pages'], 6)
            self.assertEqual(binding['dump_requests'], 18)
            self.assertEqual(binding['guest_memory_or_register_writes'], 0)
            changed = copy.deepcopy(machine)
            changed['owned_pio_page_prediction']['from_native_reply_or_page_tables'] = True
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, changed, view, {})
            changed = copy.deepcopy(machine)
            label = next(n for n in changed['dumps'] if n.startswith('owned-pio-anonymous-'))
            changed['dumps'][label]['address'] += 4096
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, changed, view, {})
            changed = copy.deepcopy(machine); changed['dumps'].pop(label)
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, changed, view, {})
            changed_records = copy.deepcopy(records)
            row = next(r for r in changed_records if r['kind'] == 'request' and r['value']['execute'] == 'human-monitor-command')
            row['value']['arguments']['command-line'] = 'set $rax=1'
            (self.root / 'qmp.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in changed_records))
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, machine, view, {})

    def test_module_journal_uses_original_parser_endpoints(self):
        case, machine, view, records, predicted = journal_fixture(self.root, with_module=True)
        self.assertEqual(predicted[0]['modules'], [(0x1200000, 0x1200400)])
        with mock.patch.object(subject, '_predictions', return_value=predicted):
            binding = subject.journal_binding(self.root, case, machine, view, {})
            self.assertEqual(binding['dump_requests'], 19)
            self.assertEqual(binding['guest_memory_or_register_writes'], 0)
            saved_machine = json.loads(json.dumps(machine))
            self.assertEqual(saved_machine['owned_pio_page_prediction']['actual_loader_modules'],
                             [[0x1200000, 0x1200400]])
            self.assertEqual(subject.journal_binding(self.root, case, saved_machine, view, {}), binding)
            for field, value in (('address', 0x1201000), ('bytes', 1023)):
                changed = copy.deepcopy(machine); changed['dumps']['module-0'][field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    subject.journal_binding(self.root, case, changed, view, {})

    def test_module_journal_rejects_changed_extent_and_record_schema(self):
        case, machine, view, records, predicted = journal_fixture(self.root, with_module=True)
        for module in ((0x1200000, 0x12003ff), [0x1200000, 0x1200400],
                       dict(start=0x1200000, end=0x1200400, bytes=1024)):
            changed_prediction = copy.deepcopy(predicted)
            changed_prediction[0]['modules'] = [module]
            changed = copy.deepcopy(machine)
            changed['owned_pio_page_prediction']['actual_loader_modules'] = [module]
            with self.subTest(module=module), mock.patch.object(subject, '_predictions', return_value=changed_prediction), self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, changed, view, {})

    def test_journal_rejects_reply_mismatch_and_changed_source_dump(self):
        case, machine, view, records, predicted = journal_fixture(self.root)
        with mock.patch.object(subject, '_predictions', return_value=predicted):
            changed = copy.deepcopy(records)
            changed[4]['value']['return'] = 'unexpected monitor response'
            (self.root / 'qmp.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in changed))
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, machine, view, {})
            (self.root / 'qmp.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in records))
            path = Path(machine['dumps']['allocated-user-stack']['file']['path'])
            path.write_bytes(b'X' + path.read_bytes()[1:])
            with self.assertRaises(ValueError):
                subject.journal_binding(self.root, case, machine, view, {})

    def test_source_snapshot_inventory_and_ancestor_binding_are_reread(self):
        image, proof, image_path, proof_path = image_pair(self.root)
        source = self.root / 'synthetic.py'; source.write_bytes(b'source')
        rows = {'synthetic.py': subject.file_identity(source)}
        output = self.root / 'result'; (output / 'inputs/source').mkdir(parents=True)
        (output / 'inputs/source/synthetic.py').write_bytes(b'source')
        (output / 'inputs/image-report.json').write_bytes(image_path.read_bytes())
        (output / 'inputs/transport-report.json').write_bytes(proof_path.read_bytes())
        report = dict(output=str(output), image_report=subject.file_identity(image_path), transport_report=subject.file_identity(proof_path),
            observer_view=subject.root_runtime.observer_view(image, proof), pio_oracle_binding={'fixture': 'oracle'},
            pio_ancestor_binding={'fixture': 'ancestor'}, source_inputs=rows)
        with mock.patch.object(subject, 'oracle_binding', return_value=report['pio_oracle_binding']), \
             mock.patch.object(subject, 'ancestor_binding', return_value=report['pio_ancestor_binding']), \
             mock.patch.object(subject, 'source_records', return_value=rows):
            subject.check_inputs(report)
            (output / 'inputs/source/synthetic.py').write_bytes(b'Source')
            with self.assertRaises(ValueError):
                subject.check_inputs(report)
            (output / 'inputs/source/synthetic.py').write_bytes(b'source')
            (output / 'inputs/source/unrecorded').write_bytes(b'extra')
            with self.assertRaises(ValueError):
                subject.check_inputs(report)

    def test_complete_fixed_totals_and_per_case_scope(self):
        rows = [dict(status='PASS', case=c, observations=observation_fixture(c)) for c in subject.case_matrix()]
        result = subject.totals(rows)
        self.assertEqual((result['boots'], result['actual_syscalls'], result['full_page_transfers'], result['owned_getcwd_syscalls']),
                         (4, 150, 6, 0))
        self.assertEqual(result['complete_return_register_bytes_compared'], 24000)
        changed = copy.deepcopy(rows); changed[0]['observations']['actual_syscalls'] -= 1; changed[1]['observations']['actual_syscalls'] += 1
        with self.assertRaises(ValueError):
            subject.totals(changed)
        changed = copy.deepcopy(rows); changed[0]['observations']['complete_per_call_kernel_state_observed'] = True
        with self.assertRaises(ValueError):
            subject.totals(changed)
        with self.assertRaises(ValueError):
            subject.totals(rows[:1])
        for row in rows:
            row['observations']['noncontiguous_two_segment_transfers'] = 0
        with self.assertRaises(ValueError):
            subject.totals(rows)

    def test_program_receipts_do_not_replace_original_binary_plan_or_argv(self):
        case = subject.case_matrix()[0]; output = self.root / case['name']
        directory = output / 'program'; directory.mkdir(parents=True)
        for name in ('init.elf', 'user.S', 'user.o', 'user-linked.elf'):
            (directory / name).write_bytes(('synthetic ' + name).encode())
        plan = subject.oracle.plan('a'); fields = ('nr', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9', 'action')
        plan_raw = b''.join(subject.support.words(*(r[n] for n in fields)) for r in plan)
        (directory / 'syscall-plan.bin').write_bytes(plan_raw)
        program = dict(subject.file_identity(directory / 'init.elf'), variant='a', entry=0x10000100,
            actual_syscall_goal=38, plan=plan, frozen_monotonic_ns=1, created_monotonic_ns=2,
            snapshot_record_bytes=128, bad_magic=False, elf_kind=2)
        for name, filename in (('source', 'user.S'), ('object', 'user.o'), ('linked', 'user-linked.elf'), ('syscall_plan', 'syscall-plan.bin')):
            program[name] = subject.file_identity(directory / filename)
        argv = [
            ['as', '--64', '-I', str(directory), '-o', str(directory / 'user.o'), str(directory / 'user.S')],
            ['ld', '-nostdlib', '-z', 'noexecstack', '-Ttext=0x10000100', '--entry=_start',
             '-o', str(directory / 'user-linked.elf'), str(directory / 'user.o')],
            ['objdump', '-dr', str(directory / 'user-linked.elf')],
        ]
        program['commands'] = []
        for label, args in zip(('assemble-user', 'link-user', 'disassemble-user'), argv, strict=True):
            row = dict(argv=args, exit=0)
            for stream in ('stdout', 'stderr'):
                path = directory / (label + '.' + stream); path.write_bytes(b'')
                row[stream] = str(path); row[stream + '_sha256'] = subject.sha(b'')
            program['commands'].append(row)
        subject.write_json(directory / 'commands.json', program['commands'])
        subject.write_json(directory / 'program.json', program)
        self.assertEqual(subject.program_binding(output, program, case, 1), b'synthetic init.elf')
        changed = bytearray(plan_raw); changed[0] ^= 1
        (directory / 'syscall-plan.bin').write_bytes(changed)
        program['syscall_plan'] = subject.file_identity(directory / 'syscall-plan.bin')
        subject.write_json(directory / 'program.json', program)
        with self.assertRaisesRegex(ValueError, 'binary syscall plan'):
            subject.program_binding(output, program, case, 1)
        (directory / 'syscall-plan.bin').write_bytes(plan_raw)
        program['syscall_plan'] = subject.file_identity(directory / 'syscall-plan.bin')
        program['commands'][1]['argv'][4] = '-Ttext=0x20000100'
        subject.write_json(directory / 'commands.json', program['commands'])
        subject.write_json(directory / 'program.json', program)
        with self.assertRaisesRegex(ValueError, 'actual argv'):
            subject.program_binding(output, program, case, 1)

    def test_production_program_and_independent_model_use_the_real_pio_shape(self):
        initial = subject.original.pmm_observer.reference.reference(
            [(0, 64 * 1024 * 1024, 1, 1)], [], kernel_start=0x100000, kernel_end=0x300000)
        claimed = subject.original.pmm_observer.claim_reference.reference(initial)
        for case in subject.case_matrix()[:2]:
            output = self.root / ('production-' + case['name']); output.mkdir()
            frozen = time.monotonic_ns()
            program = subject.oracle.user_program(output / 'program', frozen, case['variant'])
            raw = subject.program_binding(output, program, case, frozen)
            saved = json.loads(json.dumps(program))
            self.assertEqual(subject.program_binding(output, saved, case, frozen), raw)
            self.assertEqual(program['snapshot_record_bytes'], 128)
            self.assertEqual(program['actual_syscall_goal'], 38 if case['variant'] == 'a' else 37)
            files = {}
            for name, size, stride in (('alpha', 2399, 37), ('beta', 3073, 43)):
                path = output / (name + '.bin')
                payload = bytes((index * stride + 17) & 255 for index in range(size))
                path.write_bytes(payload)
                files['/vfs/' + name + '.bin'] = dict(payload_path=str(path), size=size,
                                                      sha256=subject.sha(payload))
            expected = subject.oracle.expected(dict(program=program, files=files), initial, claimed)
            self.assertEqual(len(expected['rows']), program['actual_syscall_goal'])
            self.assertEqual(sum(row['copied'] == 4096 for row in expected['rows']),
                             0 if case['variant'] == 'a' else 3)
            self.assertTrue(all(row['number'] != 79 for row in expected['rows']))
            self.assertFalse(any(expected['vm'].frames))

    def test_saved_oracle_replay_writes_only_disposable_outputs(self):
        case = subject.case_matrix()[0]; output = self.root / case['name']
        (output / 'program').mkdir(parents=True); (output / 'disk').mkdir()
        path = output / 'program/init.elf'; path.write_bytes(b'synthetic pio program')
        program = dict(subject.file_identity(path), created_monotonic_ns=2)
        disk = output / 'disk/ext2.img'; disk.write_bytes(b'synthetic pio disk')
        fixture = dict(program=program, image=str(disk), image_sha256=subject.sha(disk.read_bytes()), block_size=1024, missing_second=False)
        machine = dict(started_monotonic_ns=3, stopped_monotonic_ns=4, finished_monotonic_ns=5)
        observations = observation_fixture(case); image = dict(path='/synthetic/current103.elf', bytes=1, sha256='a' * 64)
        result = dict(status='PASS', case=case, runtime_image=image, program=program, fixture=fixture, machine=machine,
            observations=observations, module=None, program_created_after_runtime_and_observer_freeze=True,
            disk_unchanged=True, external_qmp_quit=True, guest_memory_or_register_mutation=False,
            disk_before_sha256=fixture['image_sha256'], disk_after_sha256=fixture['image_sha256'], backing_disk_bytes_compared=len(disk.read_bytes()))
        for name, value in (('disk/runtime-fixture.json', fixture), ('machine.json', machine), ('observations.json', observations)):
            subject.write_json(output / name, value)
        for name, raw in (('debug.log', b''), ('hardware.log', b'synthetic hardware'), ('expected-calls.json', b'calls'), ('expected-memory.json', b'memory')):
            (output / name).write_bytes(raw)
        before = subject.common.artifacts(output); destinations = []
        def observe(destination, actual_view, actual_fixture, actual_machine, module):
            destinations.append(destination)
            self.assertNotEqual(destination, output)
            self.assertEqual((destination / 'hardware.log').read_bytes(), b'synthetic hardware')
            for name in ('expected-calls.json', 'expected-memory.json'):
                (destination / name).write_bytes((output / name).read_bytes())
            return copy.deepcopy(observations)
        report = dict(all_inputs_frozen_monotonic_ns=1, tools={'qemu': {'path': '/not/executed'}})
        with mock.patch.object(subject, 'program_binding', return_value=path.read_bytes()), \
             mock.patch.object(subject, 'launch_binding', return_value={}), \
             mock.patch.object(subject, 'journal_binding', return_value={}), \
             mock.patch.object(subject, '_observe', side_effect=observe), \
             mock.patch.object(subject.root_runtime, 'active_context_tail', return_value={
                 'complete_active_context_tail_bytes_compared': 40960,
                 'complete_active_context_tail_sha256': subject.sha(bytes(40960))}) as tail:
            bound = subject.check_case(output, case, result, report, dict(executable={'image': image}), replay=True)
        self.assertTrue(bound['original_oracle_replayed'])
        tail.assert_called_once_with(machine, dict(executable={'image': image}))
        self.assertEqual(bound['complete_active_context_tail_bytes_compared'], 40960)
        self.assertEqual(subject.common.artifacts(output), before)
        self.assertEqual(len(destinations), 1)
        self.assertFalse(destinations[0].exists())

    def test_failure_preserved_before_case_preparation(self):
        output = self.root / 'failed'
        args = argparse.Namespace(output=output, image_report=self.root / 'image', transport_report=self.root / 'proof')
        with mock.patch.object(subject, 'prerequisites', side_effect=ValueError('synthetic preflight refusal')):
            with self.assertRaisesRegex(ValueError, 'synthetic preflight refusal'):
                subject.run(args)
        report = subject.read_json((output / 'report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        self.assertFalse(report['bounded_owned_pio_qualified'])
        self.assertEqual((report['case_attempts'], report['results']), (0, []))

    def test_saved_mode_refuses_old_schema_and_execution_arguments(self):
        path = self.root / 'report.json'
        subject.write_json(path, dict(schema='heptakernel.disk-init-owned-pio-runtime-qualification.v1', status='PASS'))
        with self.assertRaises(ValueError):
            subject.verify_saved(path)
        with self.assertRaises(ValueError):
            subject.main(['--verify-only', str(path), '--qemu', '/not/executed'])


class Current103PioSpecificBoundaries(unittest.TestCase):
    def test_all_derivation_inputs_are_captured_with_exact_identities(self):
        with mock.patch.object(subject.root_runtime, 'source_records', return_value={}):
            rows = subject.source_records({}, {})
        for name, digest in subject.authored.PINS.items():
            self.assertIn(name, rows)
            self.assertEqual(rows[name]['sha256'], digest)
        self.assertIn(subject.authored.CONTRACT, rows)

    def test_complete_source_inverse_and_original_module_are_preserved(self):
        import disk_init_getcwd_owned_current_pio_runtime_support as retained
        before = dict(vars(retained))
        binding = subject.authored.check()
        self.assertTrue(binding['full_original_source_inverse'])
        self.assertEqual(binding['retained_existing_tests'], 19)
        self.assertEqual(binding['planned_guest_cases'], 4)
        self.assertEqual(binding['planned_syscalls'], 150)
        self.assertFalse(binding['actual_guest_qualified'])
        self.assertEqual(dict(vars(retained)), before)
        self.assertEqual(retained.SCHEMA, 'heptakernel.disk-init-getcwd-owned-current-pio-qualification.v1')

    def test_current103_observer_rejects_old_schema_count_and_bridge(self):
        with tempfile.TemporaryDirectory() as directory:
            image, proof, _, _ = image_pair(Path(directory))
            self.assertEqual(subject.root_runtime.observer_view(image, proof)['native_object_count'], 103)
            changed = copy.deepcopy(image)
            changed['schema'] = subject.common.current.SCHEMA
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(changed, proof)
            changed = copy.deepcopy(image)
            changed['linked_object_count'] = 102
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(changed, proof)
            changed = copy.deepcopy(proof)
            changed['proof']['bindings']['native_call_binding']['bridge']['target_symbol'] = subject.common.EXPORT
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(image, changed)

    def test_full_tail_bytes_are_read_and_changed_last_byte_is_rejected(self):
        raw = bytes(122880)
        def reader(machine, symbols):
            def get(name, count):
                self.assertEqual((name, count), ('system_context', 122880))
                return raw
            return None, get
        view = dict(physical_binding={'symbols': {}})
        with mock.patch.object(subject.root_runtime.original, 'memory_reader', side_effect=reader):
            value = subject.root_runtime.active_context_tail({}, view)
            self.assertEqual(value['complete_active_context_tail_bytes_compared'], 40960)
            raw = bytes(122879) + b'X'
            with self.assertRaisesRegex(ValueError, 'tail'):
                subject.root_runtime.active_context_tail({}, view)


if __name__ == '__main__':
    unittest.main()
