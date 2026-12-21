"""Bounded offline regressions; fixtures are decoded but never executed."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import copy
from dataclasses import replace
import inspect
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_syscall_exit_stack as exit_proof
import check_disk_init_callback_dispatch_stack as dispatch_proof

stack = exit_proof.stack
BASE = 0x100000
DECODER = Path(shutil.which('objdump') or '/missing-objdump').resolve()
LEGACY_PROJECTION_FIELDS = (
    'schema', 'status', 'actual_exit_kind', 'actual_callback_kind',
    'configured_stack_bytes', 'initial_stack_bytes', 'captured_frame_bytes',
    'callback_entry_debt', 'callback_local_bytes', 'observer_transitive_bound_bytes',
    'bridge_transitive_bound_bytes', 'publisher_transitive_bound_bytes',
    'fatal_transitive_bound_bytes', 'component_bounds', 'maximum_stack_bytes',
    'required_stack_bytes', 'minimum_capacity_multiple', 'additional_reserve_bytes',
    'entry', 'callback', 'exit_binding', 'critical_original_providers', 'native_regions',
    'complete_native_text_binding', 'complete_raw_object_binding',
    'complete_loaded_text_sha256', 'functions', 'reachable_functions',
    'native_reachable_instructions', 'explicit_resolved_indirect_callbacks',
    'unresolved_indirect_calls', 'recursive_calls', 'unknown_instructions',
    'unknown_stack_mutations', 'inconsistent_stack_merges',
    'all_reachable_native_calls_analyzed', 'return_addresses_included',
)


class CallbackFixture:
    def __init__(self, *, native=True, observation=1, publication=1,
                 terminal_short=False, refusal_short=False, dispatch_local=16,
                 dispatch_wrapper=False, dispatch_wrapper_first=True):
        self.native, self.observation, self.publication = native, observation, publication
        self.symbols = {
            'syscall_callback': BASE, 'boot_flow_end': BASE,
            'fatal_status': BASE + 0x100, 'halt_forever': BASE + 0x140,
            'captured_frame': 0x200000, 'runtime_state': 0x200100,
            'exec_fetch_context': 0x200100, 'system_context': 0x210000,
            'syscall_stack': 0x300000, 'syscall_top': 0x340000,
        }
        exports = {
            exit_proof.BRIDGE_EXPORT: BASE + 0x1100,
            exit_proof.DISPATCH_PROVIDER: BASE + 0x1400,
            'native_vfs_syscall_gs': BASE + 0x1600,
            'native_syscall_setup': BASE + 0x1700,
            exit_proof.SYSCALL_START_EXPORT: BASE + 0x1800,
            'native_disk_init_stop_report': BASE + 0x1900,
        }
        if observation:
            exports[exit_proof.OBSERVER_EXPORT] = BASE + 0x1000
        if publication:
            exports[exit_proof.PUBLISHER_EXPORT] = BASE + 0x1200
        if native:
            exports[exit_proof.DISPATCH_EXPORT] = BASE + 0x1300 + (64 if dispatch_wrapper and not dispatch_wrapper_first else 0)
        self.symbols.update(exports)
        s = self.symbols
        code, fixups = bytearray(), []

        def mark(name):
            s[name] = BASE + len(code)

        def emit(raw):
            code.extend(raw)

        def relative(opcode, target, width=4):
            emit(opcode)
            fixups.append((len(code), target, width))
            emit(bytes(width))

        def rip(opcode, target):
            relative(bytes.fromhex(opcode), target)

        emit(bytes.fromhex('53 55 41 54 41 55 41 56 41 57 48 83 ec 08 fc'))
        if observation:
            mark('callback_observe_arguments_site')
            emit(bytes.fromhex('49 89 f8 49 89 e1'))
            rip('48 8d 3d', s['exec_fetch_context'])
            emit(bytes.fromhex('be 00 02 00 00'))
            rip('48 8d 15', s['captured_frame'])
            emit(bytes.fromhex('b9 08 00 00 00'))
            mark('callback_observe_call_site')
            relative(b'\xe8', exit_proof.OBSERVER_EXPORT)
            mark('callback_observe_call_return')
            emit(bytes.fromhex('48 85 c0'))
            relative(b'\x0f\x85', 'fatal_status')
            mark('callback_observe_guard_return')
        else:
            rip('48 89 3d', s['captured_frame'])
            rip('48 89 3d', s['runtime_state'] + 192)
            rip('48 89 25', s['runtime_state'] + 184)
            rip('48 ff 05', s['runtime_state'] + 32)
            emit(bytes.fromhex('48 c7 05'))
            emit(struct.pack('<i', s['runtime_state'] + 16 - (BASE + len(code) + 8)))
            emit(struct.pack('<I', 12))
        mark('bridge_arguments_site')
        rip('48 8b 3d', s['captured_frame'])
        emit(bytes.fromhex('be a0 00 00 00 ba 00 00 60 00 b9 00 10 00 00'))
        rip('4c 8d 05', s['system_context'])
        emit(bytes.fromhex('41 b9 00 e0 01 00'))
        mark('bridge_call_site')
        relative(b'\xe8', exit_proof.BRIDGE_EXPORT)
        mark('bridge_call_return')
        if native:
            mark('callback_dispatch_arguments_site')
            emit(bytes.fromhex('49 89 c1'))
        else:
            emit(bytes.fromhex('83 f8 10'))
            relative(b'\x0f\x84', 'process_exit')
            emit(bytes.fromhex('85 c0'))
            relative(b'\x0f\x85', 'fatal_status')
            mark('callback_finish_arguments_site')
        rip('48 8b 3d', s['captured_frame'])
        emit(bytes.fromhex('be a0 00 00 00'))
        rip('48 8d 15', s['exec_fetch_context'])
        emit(bytes.fromhex('b9 00 02 00 00 49 89 f8'))
        stem = 'callback_dispatch' if native else 'callback_finish'
        mark(stem + '_call_site')
        relative(b'\xe8', exit_proof.DISPATCH_EXPORT if native else exit_proof.DISPATCH_PROVIDER)
        mark(stem + '_call_return')
        if native:
            mark('callback_dispatch_action_site')
            emit(bytes.fromhex('48 83 f8 10'))
            relative(b'\x74' if terminal_short else b'\x0f\x84',
                     'process_exit', 1 if terminal_short else 4)
            mark('callback_dispatch_action_return')
        emit(bytes.fromhex('48 85 c0'))
        relative(b'\x75' if refusal_short else b'\x0f\x85',
                 'fatal_status', 1 if refusal_short else 4)
        mark(stem + '_guard_return')
        mark('callback_finish_restore_frame_site')
        rip('48 8b 05', s['captured_frame'])
        mark('callback_finish_restore_return')
        emit(bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3'))
        mark('callback_finish_return_end')
        mark('process_exit')
        s['process_halt'], s['trap_0'] = s['process_exit'] + 1, s['process_exit'] + 4
        for at, target, width in fixups:
            destination = s[target] if isinstance(target, str) else target
            code[at:at + width] = (destination - (BASE + at + width)).to_bytes(width, 'little', signed=True)
        assert len(code) < 0x100
        code.extend(b'\x90' * (0x100 - len(code)))
        emit(b'\xfa')
        mark('stop_report_arguments_site')
        emit(bytes.fromhex('41 54 49 89 e4 48 83 e4 f0'))
        mark('stop_report_call_site')
        emit(b'\xe8' + struct.pack('<i', s['native_disk_init_stop_report'] - (BASE + len(code) + 5)))
        emit(bytes.fromhex('4c 89 e4 41 5c'))
        mark('stop_report_restore_return')
        emit(b'\xe9' + struct.pack('<i', s['halt_forever'] - (BASE + len(code) + 5)))
        code.extend(b'\x90' * (0x140 - len(code)))
        emit(bytes.fromhex('fa f4 eb fc'))

        def routine(address, local, target=None):
            raw = bytes.fromhex('55 48 89 e5 48 81 ec') + struct.pack('<I', local)
            if target is not None:
                raw += b'\xe8' + struct.pack('<i', target - (address + len(raw) + 5))
            return raw + bytes.fromhex('c9 c3')

        self.rows = []
        for name, address in sorted(exports.items(), key=lambda pair: pair[1]):
            relocations = []
            object_address = address
            local = 64 if name == exit_proof.BRIDGE_EXPORT else 0
            if name in (exit_proof.PUBLISHER_EXPORT, 'native_disk_init_stop_report'):
                local = 16
            if name == exit_proof.DISPATCH_EXPORT:
                if dispatch_wrapper and not dispatch_wrapper_first:
                    object_address = address - 64
                    implementation = object_address
                    raw = routine(implementation, dispatch_local, s[exit_proof.DISPATCH_PROVIDER])
                    raw += b'\x90' * (64 - len(raw)) + routine(address, 32, implementation)
                else:
                    implementation = address + 32 if dispatch_wrapper else address
                    raw = routine(implementation, dispatch_local, s[exit_proof.DISPATCH_PROVIDER])
                    if dispatch_wrapper:
                        wrapper = routine(address, 32, implementation)
                        raw = wrapper + b'\x90' * (32 - len(wrapper)) + raw
                relocations = [dict(offset=implementation-object_address+12, target=exit_proof.DISPATCH_PROVIDER,
                                    address=s[exit_proof.DISPATCH_PROVIDER])]
            elif name == exit_proof.DISPATCH_PROVIDER:
                raw = routine(address, 32, address + 32)
                raw += b'\x90' * (32 - len(raw)) + routine(address + 32, 48)
            else:
                raw = routine(address, local)
            code.extend(b'\x90' * (object_address - BASE - len(code)))
            emit(raw)
            self.rows.append(dict(
                object=dict(path=name + '.snapshot'), path=name + '.snapshot',
                text_base=object_address, text_bytes=len(raw), exports={name: address},
                original_text_sha256=stack.sha(raw), loaded_text_sha256=stack.sha(raw),
                relocations=relocations,
            ))
        self.raw = bytes(code)
        assert len(self.raw) < 8192
        self.images = []
        for bits in (64, 32):
            metadata = {
                name: dict(value=address, section=1, info=18 if name in exports else 0, other=0)
                for name, address in s.items()
            }
            self.images.append(dict(bits=bits, symbols=metadata, sections={
                '.text': dict(index=1, type=1, address=BASE, size=len(code), data=self.raw),
            }))
        self.capture = dict(captured_frame_bytes=160, callback_entry_debt=168, maximum_before_callback=168)

    def instructions(self):
        return stack.decode(self.raw, BASE, DECODER)

    def callback(self, **options):
        options.setdefault('callback_kind', 'native-dispatch' if self.native else 'legacy')
        return exit_proof.bind_callback(self.images, self.symbols, self.capture,
            self.instructions(), exit_proof.CALLBACK_KINDS[self.observation], **options)

    def predecessor(self):
        return dict(actual_dispatch_kind=exit_proof.DISPATCH_KINDS[1], callback=self.callback(),
                    initial_stack_bytes=224, callback_entry_debt=168, captured_frame_bytes=160)

    def analyzer(self, instructions=None):
        spans = [(row['text_base'], row['text_base'] + row['text_bytes']) for row in self.rows]
        return stack.Analyzer(self.instructions() if instructions is None else instructions,
                              spans, self.symbols, -1, 262144 - 224)

    @contextmanager
    def proof_inputs(self, modules=(exit_proof,)):
        with tempfile.TemporaryDirectory(prefix='hepta-dispatch-unit-') as directory:
            directory = Path(directory)
            executable = {}
            for key in ('linked', 'image'):
                path = directory / (key + '.snapshot')
                path.write_bytes(self.raw)
                executable[key] = stack.identity(path)
            rows = copy.deepcopy(self.rows)
            for index, row in enumerate(rows):
                path = directory / (str(index) + '.snapshot')
                start = row['text_base'] - BASE
                path.write_bytes(self.raw[start:start + row['text_bytes']])
                row.update(object=stack.identity(path), path=str(path),
                           object_sha256=stack.sha(path.read_bytes()))
            physical = dict(symbols=self.symbols)
            with ExitStack() as patches:
                for module in modules:
                    replacements = {
                        'source_paths': {Path(module.__file__).resolve(), module.POLICY},
                        'bind_relevant_symbols': dict(self.symbols),
                        'bind_physical': dict(syscall_stack_bytes=262144),
                        'bind_original_objects': rows,
                        'bind_capture_lock': {},
                        'bind_setup': {},
                        'capture_entry': self.capture,
                        'bind_exit': dict(kind=module.KINDS[self.publication],
                                          call={} if self.publication else None),
                    }
                    for name, result in replacements.items():
                        patches.enter_context(mock.patch.object(module, name, return_value=result))
                    patches.enter_context(mock.patch.object(module.image_binding, 'bind_images',
                        return_value=(self.images, [self.raw, self.raw], rows)))
                yield executable, physical


class DispatchPolicyTests(unittest.TestCase):
    def test_policy_matches_checked_in_hia_contract(self):
        policy, binding = dispatch_proof.load_policy()
        self.assertEqual(policy['bridge_classification_bits'], 32)
        self.assertEqual(policy['terminal_action_bits'], 64)
        self.assertEqual(policy['terminal_action'], binding['contract']['terminal_action'])
        self.assertEqual(binding['contract']['terminal_bridge_low32'], 16)
        self.assertEqual(binding['contract']['normal_bridge_low32'], 0)
        self.assertTrue(binding['contract']['terminal_action_requires_exact_u64_match_in_caller'])
        self.assertEqual(binding['contract']['reserved_provider_result'], 16)
        self.assertEqual(binding['contract']['provider_protocol_refusal'], -71)
        self.assertFalse(policy['runtime_qualified'])
        self.assertEqual(policy['guest_executions'], 0)

    def test_policy_rejects_changed_contract_or_qualification_credit(self):
        original = json.loads(dispatch_proof.POLICY.read_bytes())
        changes = {
            'schema': 'unknown', 'syscall_stack_bytes': 524288,
            'minimum_capacity_multiple': 2, 'additional_reserve_bytes': 0,
            'expected_callback_debt': 216, 'required_dispatch_kind': exit_proof.DISPATCH_KINDS[0],
            'source_sha256': '0' * 64, 'provider_source_sha256': '0' * 64,
            'bridge_classification_bits': 64, 'terminal_action_bits': 32,
            'terminal_action': 0, 'machine_argument_words': 5, 'root_bytes': [160, 504],
            'epilogue_pop_order': list(exit_proof.SAVED),
            'full_u64_status_guard': False, 'original_finish_provider_shared': False,
            'ordinary_user_return_qualified': True, 'runtime_qualified': True,
            'guest_executions': 1, 'full_linux_acceptance': 'PASS',
        }
        for key, value in changes.items():
            with self.subTest(key=key):
                changed = dict(original, **{key: value})
                policy = SimpleNamespace(read_bytes=lambda: json.dumps(changed).encode())
                with mock.patch.object(dispatch_proof, 'POLICY', policy):
                    with self.assertRaises(stack.ProofError):
                        dispatch_proof.load_policy()

    def test_public_mode_defaults_and_source_inventory(self):
        for function in (exit_proof.prove, exit_proof.qualify, exit_proof.source_paths):
            self.assertEqual(inspect.signature(function).parameters['callback_kind'].default, 'legacy')
        legacy = exit_proof.source_paths()
        native = exit_proof.source_paths(callback_kind='native-dispatch')
        self.assertLess(legacy, native)
        self.assertNotIn(exit_proof.dispatch_component.SOURCE, legacy)
        self.assertIn(exit_proof.dispatch_component.SOURCE, native)
        self.assertTrue(all(path.is_file() for path in dispatch_proof.source_paths()))

    def test_unknown_modes_fail_before_image_access(self):
        for kind in ('automatic', 'hia-callback-dispatch-v1', None):
            with self.subTest(kind=kind), self.assertRaisesRegex(stack.ProofError, 'dispatch mode'):
                exit_proof.prove({}, {}, callback_kind=kind)


class DispatchTransportTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CallbackFixture()

    def test_supported_direct_branch_encodings_and_fullwidth_guards(self):
        for terminal_short in (False, True):
            for refusal_short in (False, True):
                with self.subTest(terminal_short=terminal_short, refusal_short=refusal_short):
                    fixture = CallbackFixture(terminal_short=terminal_short, refusal_short=refusal_short)
                    callback = fixture.callback()
                    transport = callback['dispatch_transport']
                    self.assertEqual(transport['bridge_status_bits'], 64)
                    self.assertEqual(transport['bridge_classification_bits'], 32)
                    self.assertEqual(transport['terminal_action_bits'], 64)
                    self.assertEqual(transport['refusal_status_bits'], 64)
                    self.assertEqual(transport['terminal_action'], 16)
                    self.assertEqual(transport['machine_argument_words'], 6)
                    self.assertEqual(transport['root_bytes'], [160, 512])
                    self.assertEqual(transport['parts']['terminal_comparison']['hex'], '4883f810')
                    self.assertEqual(transport['parts']['refusal_comparison']['hex'], '4885c0')
                    self.assertEqual(callback['derived_before_native_call_bytes'], 224)

    def test_dispatch_is_explicit_and_legacy_remains_default(self):
        with self.assertRaisesRegex(stack.ProofError, 'explicitly requested dispatch kind'):
            fixture = self.fixture
            exit_proof.bind_callback(fixture.images, fixture.symbols, fixture.capture,
                fixture.instructions(), exit_proof.CALLBACK_KINDS[1])
        legacy = CallbackFixture(native=False)
        with self.assertRaisesRegex(stack.ProofError, 'explicitly requested dispatch kind'):
            legacy.callback(callback_kind='native-dispatch')
        callback = legacy.callback()
        self.assertNotIn('dispatch_transport', callback)
        self.assertEqual(callback['terminal_compare']['hex'], '83f810')

    def test_missing_partial_and_hidden_dispatch_labels_are_rejected(self):
        for name in ('callback_dispatch_action_site', exit_proof.DISPATCH_EXPORT):
            with self.subTest(name=name):
                fixture = copy.deepcopy(self.fixture)
                del fixture.symbols[name]
                with self.assertRaisesRegex(stack.ProofError, 'partial callback dispatch symbols'):
                    fixture.callback()
        fixture = copy.deepcopy(self.fixture)
        del fixture.images[1]['symbols']['callback_dispatch_guard_return']
        with self.assertRaisesRegex(stack.ProofError, 'partial callback dispatch symbols'):
            fixture.callback()
        fixture = CallbackFixture(native=False)
        fixture.images[1]['symbols']['callback_dispatch_call_site'] = dict(value=BASE, section=1)
        with self.assertRaisesRegex(stack.ProofError, 'partial callback dispatch symbols'):
            fixture.callback()

    def test_both_elf_text_and_symbol_bindings_are_required(self):
        fixture = self.fixture
        for images in ([fixture.images[0]], [fixture.images[1], fixture.images[0]]):
            with self.subTest(bits=[row['bits'] for row in images]):
                with self.assertRaisesRegex(stack.ProofError, 'both ELF64 and ELF32'):
                    exit_proof.bind_dispatch_selection(images, fixture.symbols, fixture.instructions())
        for image_index in (0, 1):
            for field in ('value', 'section'):
                with self.subTest(image=image_index, field=field):
                    changed = copy.deepcopy(fixture.images)
                    changed[image_index]['symbols'][exit_proof.DISPATCH_PROVIDER][field] += 1
                    with self.assertRaisesRegex(stack.ProofError, 'symbol differs'):
                        exit_proof.bind_dispatch_selection(changed, fixture.symbols, fixture.instructions())
            with self.subTest(image=image_index, field='text'):
                changed = copy.deepcopy(fixture.images)
                raw = bytearray(fixture.raw)
                raw[fixture.symbols['callback_dispatch_arguments_site'] - BASE] = 0x48
                changed[image_index]['sections']['.text']['data'] = bytes(raw)
                with self.assertRaisesRegex(stack.ProofError, 'decision bytes changed'):
                    exit_proof.bind_dispatch_selection(changed, fixture.symbols, fixture.instructions())

    def test_unexpected_fullwidth_decision_shapes_are_rejected(self):
        fixture = self.fixture
        original = fixture.instructions()
        comparison = original[fixture.symbols['callback_dispatch_action_site']]
        terminal = original[comparison.following]
        check = original[terminal.following]
        refusal = original[check.following]
        changes = [
            (comparison.address, replace(comparison, raw=bytes.fromhex('83 f8 10'), operands='eax,0x10')),
            (comparison.address, replace(comparison, raw=bytes.fromhex('48 83 f8 11'), operands='rax,0x11')),
            (terminal.address, replace(terminal, operation='jne')),
            (terminal.address, replace(terminal, raw=b'\x0f\x85' + terminal.raw[2:])),
            (terminal.address, replace(terminal, operands=hex(fixture.symbols['fatal_status']))),
            (check.address, replace(check, raw=bytes.fromhex('85 c0'), operands='eax,eax')),
            (refusal.address, replace(refusal, operation='je')),
            (refusal.address, replace(refusal, raw=b'\x0f\x84' + refusal.raw[2:])),
            (refusal.address, None),
        ]
        for address, instruction in changes:
            with self.subTest(address=address, instruction=instruction):
                changed = dict(original)
                changed[address] = instruction
                with self.assertRaises(stack.ProofError):
                    exit_proof.bind_dispatch_selection(fixture.images, fixture.symbols, changed)

    def test_adapter_argument_boundaries_and_obsolete_finish_labels_are_rejected(self):
        fixture = self.fixture
        for name in ('bridge_call_return', 'callback_dispatch_call_site',
                     'callback_dispatch_call_return', 'callback_dispatch_action_return',
                     'callback_dispatch_guard_return', 'callback_finish_restore_frame_site'):
            with self.subTest(name=name):
                changed = copy.deepcopy(fixture)
                changed.symbols[name] += 1
                for image in changed.images:
                    image['symbols'][name]['value'] += 1
                with self.assertRaises(stack.ProofError):
                    exit_proof.bind_dispatch_selection(changed.images, changed.symbols, changed.instructions())
        for name in ('callback_finish_arguments_site', 'callback_finish_call_site',
                     'callback_finish_call_return', 'callback_finish_guard_return'):
            with self.subTest(obsolete=name):
                changed = copy.deepcopy(fixture)
                changed.images[1]['symbols'][name] = dict(value=BASE, section=1)
                with self.assertRaisesRegex(stack.ProofError, 'obsolete direct finish'):
                    exit_proof.bind_dispatch_selection(changed.images, changed.symbols, changed.instructions())

    def test_restore_binds_frame_reload_saved_registers_and_ret(self):
        fixture = self.fixture
        restore = dispatch_proof.bind_restore(fixture.images, fixture.symbols, fixture.predecessor())
        self.assertEqual(restore['stack_debt_after_ret'], 160)
        self.assertEqual(restore['callback_entry_debt_after_epilogue'], 168)
        self.assertEqual(restore['epilogue_pop_order'], list(reversed(exit_proof.SAVED)))
        self.assertEqual(restore['returned_frame_register'], 'rax')
        self.assertEqual(restore['end'], fixture.symbols['process_exit'])
        for part in ('restore_frame', 'restore_alignment', 'pop_r15', 'pop_rbx', 'callback_ret'):
            for index in (0, 1):
                with self.subTest(part=part, image=index):
                    images = copy.deepcopy(fixture.images)
                    raw = bytearray(fixture.raw)
                    raw[restore['parts'][part]['address'] - BASE] ^= 1
                    images[index]['sections']['.text']['data'] = bytes(raw)
                    with self.assertRaisesRegex(stack.ProofError, 'epilogue changed'):
                        dispatch_proof.bind_restore(images, fixture.symbols, fixture.predecessor())

    def test_restore_rejects_missing_bindings_boundary_gaps_and_wrong_debt(self):
        fixture = self.fixture
        previous = fixture.predecessor()
        with self.assertRaisesRegex(stack.ProofError, 'both ELF64 and ELF32'):
            dispatch_proof.bind_restore(fixture.images[:1], fixture.symbols, previous)
        for name in dispatch_proof.LABELS:
            with self.subTest(missing=name):
                symbols = dict(fixture.symbols)
                del symbols[name]
                with self.assertRaisesRegex(stack.ProofError, 'missing callback-dispatch'):
                    dispatch_proof.bind_restore(fixture.images, symbols, previous)
        for name in ('callback_finish_restore_return', 'callback_finish_return_end'):
            with self.subTest(boundary=name):
                changed = copy.deepcopy(fixture)
                changed.symbols[name] += 1
                for image in changed.images:
                    image['symbols'][name]['value'] += 1
                with self.assertRaises(stack.ProofError):
                    dispatch_proof.bind_restore(changed.images, changed.symbols, previous)
        for name in ('initial_stack_bytes', 'callback_entry_debt', 'captured_frame_bytes'):
            with self.subTest(debt=name):
                changed = dict(previous)
                changed[name] += 8
                with self.assertRaises(stack.ProofError):
                    dispatch_proof.bind_restore(fixture.images, fixture.symbols, changed)


class DispatchGraphTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CallbackFixture()

    def test_both_frames_and_both_call_return_addresses_are_counted(self):
        fixture = self.fixture
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        analyzer = fixture.analyzer()
        dispatch = exit_proof.analyze_dispatch(analyzer, fixture.symbols, owners)
        provider = analyzer.functions[(fixture.symbols[exit_proof.DISPATCH_PROVIDER], 'native')]
        self.assertEqual(provider['bytes'], 40 + 8 + 56)
        self.assertEqual(dispatch['bytes'], 24 + 8 + provider['bytes'])
        self.assertEqual(224 + 8 + dispatch['bytes'], 368)
        self.assertEqual(dispatch['calls'][0]['caller_debt'], 24)
        self.assertEqual(len(analyzer.functions), 3)
        self.assertFalse(analyzer.handoff_sites)

    def test_missing_and_duplicate_provider_bindings_are_rejected(self):
        for name in (exit_proof.DISPATCH_EXPORT, exit_proof.DISPATCH_PROVIDER):
            selected = next(row for row in self.fixture.rows if name in row['exports'])
            for rows in ([row for row in self.fixture.rows if row is not selected],
                         self.fixture.rows + [copy.deepcopy(selected)]):
                with self.subTest(name=name, count=len(rows)):
                    with self.assertRaisesRegex(stack.ProofError, 'not uniquely bound'):
                        exit_proof.bind_dispatch_objects(rows, self.fixture.symbols)

    def test_import_and_sharing_mismatches_are_rejected(self):
        for change in ('no-call', 'duplicate-call', 'wrong-target', 'wrong-address',
                       'provider-import', 'shared-object', 'extra-export'):
            with self.subTest(change=change):
                rows = copy.deepcopy(self.fixture.rows)
                caller = next(row for row in rows if exit_proof.DISPATCH_EXPORT in row['exports'])
                provider = next(row for row in rows if exit_proof.DISPATCH_PROVIDER in row['exports'])
                if change == 'no-call':
                    caller['relocations'] = []
                elif change == 'duplicate-call':
                    caller['relocations'] *= 2
                elif change == 'wrong-target':
                    caller['relocations'][0]['target'] = exit_proof.BRIDGE_EXPORT
                elif change == 'wrong-address':
                    caller['relocations'][0]['address'] += 1
                elif change == 'provider-import':
                    provider['relocations'] = copy.deepcopy(caller['relocations'])
                elif change == 'shared-object':
                    provider['object']['path'] = caller['object']['path']
                else:
                    caller['exports']['extra'] = caller['text_base'] + 1
                with self.assertRaises(stack.ProofError):
                    exit_proof.bind_dispatch_objects(rows, self.fixture.symbols)

    def test_unresolved_calls_recursion_and_unknown_stack_changes_fail_closed(self):
        fixture = self.fixture
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        original = fixture.instructions()
        call_address = fixture.symbols[exit_proof.DISPATCH_EXPORT] + 11
        call = original[call_address]
        target = fixture.symbols[exit_proof.DISPATCH_EXPORT]
        changes = [
            replace(call, raw=b'\xff\xd0', operands='rax'),
            replace(call, raw=b'\xe8' + struct.pack('<i', BASE - call.following), operands=hex(BASE)),
            replace(call, raw=b'\xe8' + struct.pack('<i', target - call.following), operands=hex(target)),
            replace(call, raw=bytes.fromhex('48 89 c4'), operation='mov', operands='rsp,rax'),
            replace(call, raw=bytes.fromhex('0f ff'), operation='unknown', operands=''),
        ]
        for changed_call in changes:
            with self.subTest(instruction=changed_call):
                changed = dict(original)
                changed[call_address] = changed_call
                with self.assertRaises(stack.ProofError):
                    exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)

    def test_original_provider_return_and_closed_graph_are_required(self):
        fixture = self.fixture
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        original = fixture.instructions()
        provider = fixture.symbols[exit_proof.DISPATCH_PROVIDER]
        changed = dict(original)
        instruction = changed[provider + 17]
        changed[instruction.address] = replace(instruction, raw=b'\x0f\x0b', operation='ud2', operands='')
        with self.assertRaisesRegex(stack.ProofError, 'ordinary return'):
            exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)
        changed = dict(original)
        instruction = changed[provider + 11]
        target = fixture.symbols[exit_proof.BRIDGE_EXPORT]
        changed[instruction.address] = replace(instruction,
            raw=b'\xe8' + struct.pack('<i', target - instruction.following), operands=hex(target))
        with self.assertRaisesRegex(stack.ProofError, 'leaves the original bound object'):
            exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)

    def test_analyzed_call_must_match_original_relocation(self):
        owners = exit_proof.bind_dispatch_objects(copy.deepcopy(self.fixture.rows), self.fixture.symbols)
        owners[exit_proof.DISPATCH_EXPORT]['relocations'][0]['offset'] += 1
        with self.assertRaisesRegex(stack.ProofError, 'original provider call'):
            exit_proof.analyze_dispatch(self.fixture.analyzer(), self.fixture.symbols, owners)

    def test_wrapper_provider_path_includes_every_frame_and_return_address(self):
        fixture = CallbackFixture(dispatch_wrapper=True)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        dispatch = exit_proof.analyze_dispatch(fixture.analyzer(), fixture.symbols, owners)
        entry = fixture.symbols[exit_proof.DISPATCH_EXPORT]
        self.assertEqual(dispatch['internal_functions'], [entry, entry + 32])
        self.assertEqual(dispatch['provider_call']['address'], entry + 43)
        self.assertEqual(dispatch['provider_call']['caller_debt'], 24)
        self.assertEqual(dispatch['provider_call']['bound'], 136)
        self.assertEqual(dispatch['provider_call_entry_debt'], 40 + 8 + 24)
        self.assertEqual(dispatch['provider_call_entry_bound'], dispatch['bytes'])
        self.assertEqual(dispatch['bytes'], 40 + 8 + 136)
        self.assertEqual([row['function'] for row in dispatch['provider_call_path']], [entry, entry + 32])
        with fixture.proof_inputs() as (executable, physical):
            terminal = exit_proof.prove(executable, physical, callback_kind='native-dispatch')
            normal = dispatch_proof.prove(executable, physical)
        self.assertEqual(terminal['dispatch_provider_call'], dispatch['provider_call'])
        self.assertEqual(normal['dispatch_provider_call_entry_debt'], 72)
        self.assertEqual(normal['finish_peak_stack_bytes'], 224 + 8 + 184)
        self.assertEqual(normal['finish_peak_stack_bytes'], normal['dispatch_peak_stack_bytes'])

    def test_wrapper_cannot_hide_a_foreign_or_wrong_relocation_call(self):
        fixture = CallbackFixture(dispatch_wrapper=True)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        original = fixture.instructions()
        entry = fixture.symbols[exit_proof.DISPATCH_EXPORT]
        provider = fixture.symbols[exit_proof.DISPATCH_PROVIDER]
        for address, target in ((entry + 11, fixture.symbols[exit_proof.BRIDGE_EXPORT]),
                                (entry + 11, provider), (entry + 43, provider + 32)):
            with self.subTest(address=address, target=target):
                changed = dict(original)
                call = changed[address]
                changed[address] = replace(call, raw=b'\xe8' + struct.pack('<i', target-call.following),
                                           operands=hex(target))
                with self.assertRaisesRegex(stack.ProofError, 'original provider call'):
                    exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)

    def test_wrapper_does_not_admit_recursion_missing_return_or_changed_relocation(self):
        fixture = CallbackFixture(dispatch_wrapper=True)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        original = fixture.instructions()
        entry = fixture.symbols[exit_proof.DISPATCH_EXPORT]
        changed = dict(original)
        call = changed[entry + 43]
        changed[call.address] = replace(call, raw=b'\xe8' + struct.pack('<i', entry-call.following),
                                       operands=hex(entry))
        with self.assertRaisesRegex(stack.ProofError, 'recursive call graph'):
            exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)
        changed = dict(original)
        ret = changed[entry + 48]
        changed[ret.address] = replace(ret, raw=b'\x0f\x0b', operation='ud2', operands='')
        with self.assertRaisesRegex(stack.ProofError, 'ordinary return'):
            exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)
        changed_owners = copy.deepcopy(owners)
        changed_owners[exit_proof.DISPATCH_EXPORT]['relocations'][0]['offset'] += 1
        with self.assertRaisesRegex(stack.ProofError, 'original provider call'):
            exit_proof.analyze_dispatch(fixture.analyzer(), fixture.symbols, changed_owners)

    def test_export_wrapper_and_internal_dispatch_frames_are_counted(self):
        fixture = CallbackFixture(dispatch_wrapper=True, dispatch_wrapper_first=False)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        analyzer = fixture.analyzer()
        dispatch = exit_proof.analyze_dispatch(analyzer, fixture.symbols, owners)
        caller = owners[exit_proof.DISPATCH_EXPORT]
        self.assertEqual(dispatch['calls'][0]['target'], caller['text_base'])
        self.assertNotEqual(dispatch['start'], caller['text_base'])
        self.assertEqual(dispatch['bytes'], 40 + 8 + 136)
        self.assertEqual(dispatch['provider_call']['address'], caller['text_base'] + 11)
        self.assertEqual(dispatch['provider_call']['target'], fixture.symbols[exit_proof.DISPATCH_PROVIDER])
        self.assertEqual(dispatch['provider_call']['caller_debt'], 24)
        self.assertEqual(len(analyzer.functions), 4)

    def test_export_wrapper_cannot_skip_or_escape_the_bound_dispatch_body(self):
        fixture = CallbackFixture(dispatch_wrapper=True, dispatch_wrapper_first=False)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        original = fixture.instructions()
        wrapper_call = original[fixture.symbols[exit_proof.DISPATCH_EXPORT] + 11]
        for name in (exit_proof.DISPATCH_PROVIDER, exit_proof.BRIDGE_EXPORT):
            with self.subTest(target=name):
                target = fixture.symbols[name]
                changed = dict(original)
                changed[wrapper_call.address] = replace(wrapper_call,
                    raw=b'\xe8' + struct.pack('<i', target - wrapper_call.following), operands=hex(target))
                with self.assertRaisesRegex(stack.ProofError, 'original provider call'):
                    exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)

    def test_internal_dispatch_requires_an_ordinary_return_and_original_import(self):
        fixture = CallbackFixture(dispatch_wrapper=True, dispatch_wrapper_first=False)
        owners = exit_proof.bind_dispatch_objects(fixture.rows, fixture.symbols)
        caller = owners[exit_proof.DISPATCH_EXPORT]
        original = fixture.instructions()
        changed = dict(original)
        returned = original[caller['text_base'] + 17]
        changed[returned.address] = replace(returned, raw=b'\x0f\x0b', operation='ud2', operands='')
        with self.assertRaisesRegex(stack.ProofError, 'ordinary return'):
            exit_proof.analyze_dispatch(fixture.analyzer(changed), fixture.symbols, owners)
        caller['relocations'][0]['offset'] += 1
        with self.assertRaisesRegex(stack.ProofError, 'original provider call'):
            exit_proof.analyze_dispatch(fixture.analyzer(), fixture.symbols, owners)


class DispatchReportTests(unittest.TestCase):
    def test_legacy_default_and_explicit_mode_have_identical_projections(self):
        for observation in (0, 1):
            for publication in (0, 1):
                with self.subTest(observation=observation, publication=publication):
                    fixture = CallbackFixture(native=False, observation=observation, publication=publication)
                    options = dict(expected_callback_kind=exit_proof.CALLBACK_KINDS[observation],
                                   expected_exit_kind=exit_proof.KINDS[publication])
                    with fixture.proof_inputs() as (executable, physical):
                        default = exit_proof.prove(executable, physical, **options)
                        explicit = exit_proof.prove(executable, physical, callback_kind='legacy', **options)
                    self.assertEqual(default, explicit)
                    self.assertTrue(set(LEGACY_PROJECTION_FIELDS) <= set(default))
                    self.assertEqual(default['schema'], 'heptakernel.disk-init-syscall-exit-stack-proof.v2')
                    self.assertEqual(default['initial_stack_bytes'], 224)
                    self.assertEqual(default['maximum_stack_bytes'], 304)
                    self.assertEqual(default['required_stack_bytes'], 5008)
                    self.assertNotIn('callback_kind', default)
                    self.assertFalse(any(key.startswith('dispatch_') for key in default))
                    self.assertEqual(default['component_bounds'], dict(
                        capture_and_guard=168, callback_prefix=224,
                        callback_observation=240 if observation else 224,
                        bridge_call=304, terminal_publication=256 if publication else 224,
                        same_stack_fail_stop=272,
                    ))

    def test_dispatch_exit_and_normal_return_reports_include_full_chain(self):
        fixture = CallbackFixture()
        with fixture.proof_inputs() as (executable, physical):
            terminal = exit_proof.prove(executable, physical, callback_kind='native-dispatch')
            with mock.patch.object(exit_proof, 'prove', wraps=exit_proof.prove) as prove:
                normal = dispatch_proof.prove(executable, physical)
                prove.assert_called_once_with(executable, physical,
                    expected_exit_kind='hia-exit-publish-v1',
                    expected_callback_kind='hia-callback-observe-v1', callback_kind='native-dispatch')
        self.assertEqual(terminal['schema'], 'heptakernel.disk-init-syscall-exit-stack-proof.v3')
        self.assertEqual(normal['schema'], 'heptakernel.disk-init-callback-dispatch-stack-proof.v1')
        self.assertEqual(terminal['dispatch_transitive_bound_bytes'], 136)
        self.assertEqual(terminal['dispatch_peak_stack_bytes'], 368)
        self.assertTrue(terminal['dispatch_complete_original_provider_chain_bound'])
        self.assertEqual(normal['finish_transitive_bound_bytes'], 104)
        self.assertEqual(normal['finish_peak_stack_bytes'], 368)
        self.assertEqual(normal['dispatch_call_return_bytes'], 8)
        self.assertEqual(normal['finish_provider_call_return_bytes'], 8)
        self.assertTrue(normal['return_addresses_included'])
        self.assertEqual(normal['component_bounds']['normal_callback_completion'], 368)
        self.assertEqual(normal['maximum_stack_bytes'], 368)
        self.assertEqual(normal['required_stack_bytes'], 5200)
        self.assertEqual(normal['transport']['stack_debt_after_ret'], 160)
        self.assertTrue(normal['ordinary_callback_ret_bound'])
        self.assertTrue(normal['original_finish_provider_shared'])
        self.assertEqual(set(normal['complete_original_objects']),
                         {exit_proof.DISPATCH_EXPORT, exit_proof.DISPATCH_PROVIDER})
        for report in (terminal, normal):
            self.assertFalse(report['ordinary_user_return_qualified'])
            self.assertFalse(report['runtime_qualified'])
            self.assertEqual(report['guest_executions'], 0)
            self.assertEqual(report['full_linux_acceptance'], 'HOLD')

    def test_explicit_dispatch_rejects_legacy_image_and_missing_provider(self):
        fixture = CallbackFixture(native=False)
        with fixture.proof_inputs() as (executable, physical):
            with self.assertRaisesRegex(stack.ProofError, 'not uniquely bound'):
                exit_proof.prove(executable, physical, callback_kind='native-dispatch')
            with self.assertRaisesRegex(stack.ProofError, 'not uniquely bound'):
                dispatch_proof.prove(executable, physical)
        fixture = CallbackFixture()
        with fixture.proof_inputs() as (executable, physical):
            exit_proof.bind_original_objects.return_value = [
                row for row in exit_proof.bind_original_objects.return_value
                if exit_proof.DISPATCH_PROVIDER not in row['exports']
            ]
            with self.assertRaisesRegex(stack.ProofError, 'not uniquely bound'):
                exit_proof.prove(executable, physical, callback_kind='native-dispatch')

    def test_dispatch_stack_margin_is_enforced(self):
        fixture = CallbackFixture(dispatch_local=87504)
        with fixture.proof_inputs() as (executable, physical):
            with self.assertRaisesRegex(stack.ProofError, 'unchanged transitive-bound margin'):
                exit_proof.prove(executable, physical, callback_kind='native-dispatch')

    def test_normal_report_rejects_inconsistent_predecessor_costs(self):
        fixture = CallbackFixture()
        with fixture.proof_inputs() as (executable, physical):
            baseline = exit_proof.prove(executable, physical, callback_kind='native-dispatch')
            for change in ('dispatch_peak', 'provider_bound', 'return_costs', 'provider_return'):
                with self.subTest(change=change):
                    previous = copy.deepcopy(baseline)
                    if change == 'dispatch_peak':
                        previous['dispatch_peak_stack_bytes'] -= 8
                    elif change == 'provider_bound':
                        previous['dispatch_provider_call']['bound'] -= 8
                    elif change == 'return_costs':
                        previous['return_addresses_included'] = False
                    else:
                        provider = next(row for row in previous['functions']
                                        if row['name'] == exit_proof.DISPATCH_PROVIDER)
                        provider['return_sites'] = 0
                    with mock.patch.object(exit_proof, 'prove', return_value=previous):
                        with self.assertRaises(stack.ProofError):
                            dispatch_proof.prove(executable, physical)

    def test_normal_report_binds_the_internal_import_instead_of_the_export_wrapper(self):
        fixture = CallbackFixture(dispatch_wrapper=True, dispatch_wrapper_first=False)
        with fixture.proof_inputs() as (executable, physical):
            previous = exit_proof.prove(executable, physical, callback_kind='native-dispatch')
            normal = dispatch_proof.prove(executable, physical)
        self.assertEqual(previous['dispatch_transitive_bound_bytes'], 184)
        self.assertEqual(previous['dispatch_provider_call']['bound'], 136)
        self.assertEqual(previous['dispatch_peak_stack_bytes'], 416)
        self.assertEqual(normal['component_bounds']['normal_callback_completion'], 416)


if __name__ == '__main__':
    unittest.main()
