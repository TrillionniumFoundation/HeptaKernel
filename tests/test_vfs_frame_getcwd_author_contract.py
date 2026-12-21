"""Offline candidate, inverse, routing and borrow checks; never apply the author."""
from __future__ import annotations

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_vfs_frame_getcwd as author

PROPOSED_SOURCE_SHA256 = '25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6'
PROPOSED_ABI_SHA256 = '6b9fda080743fe7d7410efcdcb519bdd368d5ba80388cc69ba7f6547641edef5'
PROPOSED_SHAPE = dict(bytes=165429, functions=75, blocks=405, operation_and_terminator_lines=2351)
SELECTED_BLOCKS = {'identity_one', 'identity_zero', 'exit_begin', 'metadata',
                   'path_stat_packet', 'dispatch', 'getcwd'}


def parameters(header):
    return [field.split(':')[0] for field in header.split('(', 1)[1].split(')', 1)[0].split(',') if field]


def jump_target(label, operands, values):
    return label, tuple(values[name] for name in operands.split(',') if name)


def route_from_source(source, number):
    """Evaluate only the retained scalar dispatch chain, stopping before any owner."""
    available = author.blocks(author.functions(source)[author.WRAPPER])
    context = bytearray(13712)
    struct.pack_into('<Q', context, 13536, number)
    raw, user = object(), object()
    label, incoming = 'process_number', (raw, user, context)
    visited = []
    for step in range(12):
        if label in SELECTED_BLOCKS:
            return label, incoming, visited, (raw, user, context)
        visited.append(label)
        lines = available[label].decode().splitlines()
        values = dict(zip(parameters(lines[0]), incoming))
        for line in lines[1:]:
            branch = re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
            if branch:
                condition, yes, yes_operands, no, no_operands = branch.groups()
                label, incoming = jump_target(yes, yes_operands, values) if values[condition] else jump_target(no, no_operands, values)
                break
            assignment = re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
            if assignment is None:
                raise ValueError(f'unsupported selector line: {line}')
            target, operation, operands, attributes = assignment.groups()
            supplied = tuple(values[name] for name in operands.split(',') if name)
            if operation == 'const':
                result = json.loads(attributes)['value']
            elif operation == 'call' and json.loads(attributes) == {'function': 'read_frame'}:
                result = int.from_bytes(supplied[0][supplied[1]:supplied[1] + 8], 'little')
            elif operation == 'bit.and':
                result = supplied[0] & supplied[1]
            elif operation == 'compare.eq':
                result = supplied[0] == supplied[1]
            elif operation == 'bool.or':
                result = supplied[0] or supplied[1]
            else:
                raise ValueError(f'unsupported selector operation: {operation}')
            values[target] = result
        else:
            raise ValueError('selector has no branch')
    raise ValueError('selector exceeded finite step bound')


def borrow_trace(source, result):
    """Observe the small candidate block with a Python owner stub and logical loan."""
    lines = author.blocks(author.functions(source)[author.WRAPPER])['getcwd'].decode().splitlines()
    raw, user = object(), bytearray(4096)
    context = bytes((index * 19 + 7) % 256 for index in range(13712))
    values = dict(zip(parameters(lines[0]), (raw, user, context)))
    loans, events = {}, []
    for line in lines[1:]:
        ended = re.fullmatch(r'  _ = loan.end\((\w+)\)', line)
        if ended:
            loan = ended[1]
            if loan not in loans:
                raise ValueError('ending an unavailable loan')
            del loans[loan]
            events.append(('loan.end', loan))
            continue
        jumped = re.fullmatch(r'  jump (\w+)\(([^)]*)\)', line)
        if jumped:
            if loans:
                raise ValueError('live saved loan at context publication')
            return jump_target(jumped[1], jumped[2], values), events, (raw, user, context)
        assignment = re.fullmatch(r'  (\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
        if assignment is None:
            raise ValueError(f'unsupported borrow line: {line}')
        target, kind, operation, operands, attributes = assignment.groups()
        supplied = tuple(values[name] for name in operands.split(',') if name)
        if operation == 'const':
            values[target] = json.loads(attributes)['value']
        elif operation == 'borrow.read_range':
            if kind != 'readbuf' or supplied[0] is not context or supplied[1:] != (13536, 128):
                raise ValueError('saved borrow binding differs')
            values[target] = memoryview(supplied[0])[supplied[1]:supplied[1] + supplied[2]]
            loans[target] = values[target]
            events.append(('borrow.read_range', supplied[1], supplied[2]))
        elif operation == 'call':
            if kind != 'u64' or json.loads(attributes) != {'function': 'native_vfs_getcwd'}:
                raise ValueError('component call or result type differs')
            if len(supplied) != 2 or supplied[1] is not user or not loans or supplied[0] is not values['getcwd_saved']:
                raise ValueError('component call roots differ')
            if not supplied[0].readonly or supplied[0].tobytes() != context[13536:13664]:
                raise ValueError('saved bytes/read-only mode differ')
            values[target] = result
            events.append(('call', 'native_vfs_getcwd', result))
        else:
            raise ValueError(f'unsupported borrow operation: {operation}')
    raise ValueError('borrow block has no result jump')


class VfsFrameGetcwdAuthorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.installed_inputs = author.read_inputs()
        cls.source, cls.contract = author.compose(**cls.installed_inputs)
        predecessor, predecessor_abi = author.inverse(cls.source, author.encoded(cls.contract),
            cls.installed_inputs['component_source'], cls.installed_inputs['component_abi'])
        cls.inputs = dict(cls.installed_inputs, current=predecessor, current_abi=predecessor_abi)
        cls.base_contract = json.loads(cls.inputs['current_abi'])
        cls.before_functions = author.functions(cls.inputs['current'])
        cls.after_functions = author.functions(cls.source)
        cls.before_blocks = author.blocks(cls.before_functions[author.WRAPPER])
        cls.after_blocks = author.blocks(cls.after_functions[author.WRAPPER])

    def test_candidate_identity_counts_and_input_pins(self):
        self.assertEqual(author.sha(self.inputs['current']), author.BASE_SOURCE_SHA256)
        self.assertEqual(len(self.inputs['current']), 160632)
        self.assertEqual(author.sha(self.inputs['current_abi']), author.BASE_ABI_SHA256)
        self.assertEqual(author.sha(self.inputs['component_source']), author.COMPONENT_SOURCE_SHA256)
        self.assertEqual(author.sha(self.inputs['component_abi']), author.COMPONENT_ABI_SHA256)
        self.assertEqual(author.sha(self.source), PROPOSED_SOURCE_SHA256)
        self.assertEqual(author.sha(author.encoded(self.contract)), PROPOSED_ABI_SHA256)
        self.assertEqual(len(author.encoded(self.contract)), 24962)
        self.assertEqual(self.contract['shape'], PROPOSED_SHAPE)
        self.assertEqual(self.contract['shape'], author.shape(self.source))
        self.assertEqual(self.contract['getcwd_authoring']['source_shape_delta'],
                         dict(bytes=4797, functions=2, blocks=15, operation_and_terminator_lines=73))

    def test_explicit_byte_composition_and_inverse_have_no_io_or_mutation(self):
        before = deepcopy(self.inputs)
        with mock.patch.object(Path, 'read_bytes', side_effect=AssertionError('read')), \
                mock.patch.object(Path, 'write_bytes', side_effect=AssertionError('write')), \
                mock.patch.object(subprocess, 'run', side_effect=AssertionError('subprocess')):
            source, contract = author.compose(**self.inputs)
            restored = author.inverse(source, author.encoded(contract),
                                      self.inputs['component_source'], self.inputs['component_abi'])
        self.assertEqual(restored, (self.inputs['current'], self.inputs['current_abi']))
        self.assertEqual(self.inputs, before)

    def test_exact_inverse_and_candidate_idempotence(self):
        candidate_abi = author.encoded(self.contract)
        restored = author.inverse(self.source, candidate_abi,
                                  self.inputs['component_source'], self.inputs['component_abi'])
        self.assertEqual(restored, (self.inputs['current'], self.inputs['current_abi']))
        recomposed = author.compose(self.source, candidate_abi,
                                    self.inputs['component_source'], self.inputs['component_abi'])
        self.assertEqual(recomposed, (self.source, self.contract))
        self.assertEqual(author.compose(*restored, self.inputs['component_source'], self.inputs['component_abi']),
                         recomposed)

    def test_all_existing_functions_and_component_bodies_are_preserved(self):
        retained = {name: body for name, body in self.before_functions.items() if name != author.WRAPPER}
        self.assertEqual(len(retained), 72)
        for name, body in retained.items():
            with self.subTest(function=name):
                self.assertEqual(self.after_functions[name], body)
        body = self.inputs['component_source'][len(author.COMPONENT_HEADER):]
        self.assertTrue(self.source.endswith(body))
        self.assertEqual({name: self.after_functions[name] for name in ('native_vfs_getcwd', 'getcwd_read_word')},
                         author.functions(body))
        self.assertEqual(list(self.after_functions), list(self.before_functions) + ['native_vfs_getcwd', 'getcwd_read_word'])

    def test_only_metadata_fallback_and_two_new_blocks_change_wrapper(self):
        self.assertEqual(set(self.after_blocks) - set(self.before_blocks), {'getcwd_number', 'getcwd'})
        for name, body in self.before_blocks.items():
            wanted = body.replace(author.OLD_SELECTOR, author.NEW_SELECTOR, 1) if name == 'path_stat_number' else body
            with self.subTest(block=name):
                self.assertEqual(self.after_blocks[name], wanted)
        rebuilt = self.after_functions[author.WRAPPER].replace(author.GETCWD_BLOCKS, b'', 1).replace(
            author.NEW_SELECTOR, author.OLD_SELECTOR, 1)
        self.assertEqual(rebuilt, self.before_functions[author.WRAPPER])

    def test_raw_validation_stopped_process_and_publication_bodies_are_unchanged(self):
        self.assertEqual(self.after_functions['frame_bridge_adapter'], self.before_functions['frame_bridge_adapter'])
        for name in ('start', 'process_state', 'initialize', 'capture', 'prepare_result', 'publish',
                     'returned', 'stopped', 'invalid', 'exit_begin', 'exit_cleanup', 'dispatch'):
            with self.subTest(block=name):
                self.assertEqual(self.after_blocks[name], self.before_blocks[name])
        self.assertIn(b'branch process_valid initialize(process_raw,process_user,process_context) stopped()',
                      self.after_blocks['process_state'])
        self.assertIn(b'branch capture_ok process_number(capture_raw,capture_user,capture_context) returned(capture_status)',
                      self.after_blocks['capture'])
        self.assertIn(b'result_value:u64', self.after_blocks['prepare_result'])
        self.assertIn(b'call(result_request,result_value_at,result_value) {"function":"write_word"}',
                      self.after_blocks['prepare_result'])
        adapter_result = author.blocks(self.after_functions['frame_bridge_adapter'])['result']
        self.assertIn(b'result__value:u64', adapter_result)
        self.assertIn(b'result__target:usize = const() {"value":112}', adapter_result)
        self.assertIn(b'call(result__rf,result__target,result__value)', adapter_result)

    def test_low32_routing_preserves_all_sampled_non79_destinations(self):
        low_words = tuple(range(513)) + (0x4000004f, 0x7fffffff, 0x8000004f, 0xffffffff)
        for high in (0, 1, 0x7fffffff, 0x80000000, 0xaabbccdd, 0xffffffff):
            for low in low_words:
                number = (high << 32) | low
                old_label, old_arguments, old_visited, old_roots = route_from_source(self.inputs['current'], number)
                label, arguments, visited, roots = route_from_source(self.source, number)
                with self.subTest(number=number):
                    self.assertEqual(label, 'getcwd' if low == 79 else old_label)
                    self.assertEqual(tuple(root is argument for root, argument in zip(roots, arguments)),
                                     tuple(root is argument for root, argument in zip(old_roots, old_arguments)))
                    if low == 79:
                        self.assertEqual(visited[-2:], ['path_stat_number', 'getcwd_number'])
                    elif old_label == 'dispatch':
                        self.assertEqual(visited, old_visited + ['getcwd_number'])
                    else:
                        self.assertEqual(visited, old_visited)

    def test_existing_path_metadata_branches_precede_getcwd(self):
        for number in (4, 6, 262, (0xffffffff << 32) | 262):
            label, arguments, visited, roots = route_from_source(self.source, number)
            self.assertEqual(label, 'path_stat_packet')
            self.assertNotIn('getcwd_number', visited)
            self.assertEqual(arguments, roots)
        self.assertEqual(self.after_functions['frame_path_metadata_select'], self.before_functions['frame_path_metadata_select'])
        for name in ('path_stat_packet', 'path_stat_dispatch', 'path_stat_packet_error', 'metadata'):
            self.assertEqual(self.after_blocks[name], self.before_blocks[name])

    def test_exact_saved_borrow_same_user_release_and_full_u64_result(self):
        for result in (0, 2, (1 << 32) + 2, 1 << 63, (1 << 64) - 34, (1 << 64) - 14, (1 << 64) - 1):
            destination, events, roots = borrow_trace(self.source, result)
            with self.subTest(result=result):
                self.assertEqual(destination, ('prepare_result', (roots[0], roots[2], result)))
                self.assertEqual(events, [('borrow.read_range', 13536, 128),
                                         ('call', 'native_vfs_getcwd', result), ('loan.end', 'getcwd_saved')])
        block = self.after_blocks['getcwd']
        self.assertNotIn(b'int.cast', block)
        self.assertNotIn(b'borrow.mut_range', block)
        self.assertNotIn(b'buffer.store', block)
        self.assertEqual(block.count(b'borrow.read_range('), 1)
        self.assertEqual(block.count(b'loan.end('), 1)

    def test_branch_and_borrow_negative_controls_are_detected(self):
        mutations = (
            (b'cwd_syscall:u64 = const() {"value":79}', b'cwd_syscall:u64 = const() {"value":80}'),
            (b'getcwd_saved_at:usize = const() {"value":13536}', b'getcwd_saved_at:usize = const() {"value":13535}'),
            (b'getcwd_saved_size:usize = const() {"value":128}', b'getcwd_saved_size:usize = const() {"value":224}'),
            (b'getcwd_saved:readbuf', b'getcwd_saved:mutbuf'),
            (b'call(getcwd_saved,getcwd_user)', b'call(getcwd_saved,getcwd_context)'),
            (b'getcwd_result:u64', b'getcwd_result:u32'),
            (b'  _ = loan.end(getcwd_saved)\n', b''),
            (b'jump prepare_result(getcwd_raw,getcwd_context,getcwd_result)',
             b'jump prepare_result(getcwd_raw,getcwd_context,getcwd_saved_size)'))
        for original, replacement in mutations:
            changed = self.source.replace(original, replacement, 1)
            with self.subTest(original=original), self.assertRaises(ValueError):
                author.compose(changed, author.encoded(self.contract),
                               self.inputs['component_source'], self.inputs['component_abi'])
            if original.startswith(b'cwd_syscall'):
                self.assertEqual(route_from_source(changed, 79)[0], 'dispatch')
            elif original.startswith(b'jump prepare_result'):
                self.assertEqual(borrow_trace(changed, 1 << 63)[0][1][-1], 128)
            else:
                with self.assertRaises(ValueError):
                    borrow_trace(changed, 2)

    def test_public_roots_exports_imports_abi_and_graph_counts_are_preserved(self):
        before, after = author.counts(self.inputs['current']), author.counts(self.source)
        for name in ('exports', 'imports', 'public_abi_records', 'external_call_sites'):
            self.assertEqual(before[name], after[name])
        self.assertEqual(after['exports'], ['native_vfs_resident_bridge', 'native_vfs_frame_bridge'])
        self.assertEqual(after['imports'], ['native_vfs_open_packet', 'native_vfs_user_stage_in',
                                            'native_linux_vfs_dispatch', 'native_vfs_user_stage_out'])
        self.assertEqual(after['public_abi_records'], 6)
        self.assertEqual(after['static_call_sites'] - before['static_call_sites'], 4)
        self.assertEqual(after['local_call_sites'] - before['local_call_sites'], 4)
        changed_fields = {'schema', 'source_sha256', 'shape'}
        for name, value in self.base_contract.items():
            if name not in changed_fields:
                with self.subTest(field=name):
                    self.assertEqual(self.contract[name], value)
        self.assertEqual(self.contract['exact_root_bytes'], [160, 4096, 13712])
        self.assertEqual(tuple(self.contract[name] for name in ('ordinary_graph_objects', 'ordinary_abi_records',
                                                               'ordinary_prelink_capacity', 'ordinary_rel32_calls')),
                         (32, 68, 32, 42))

    def test_predecessor_source_drift_is_rejected(self):
        raw = self.inputs['current']
        mutations = (b'', raw[:-1], raw + b'\n', raw.replace(b'"value":13712', b'"value":13713', 1),
                     raw.replace(author.OLD_SELECTOR, b'', 1), raw + self.before_functions['read_req'])
        for changed in mutations:
            with self.subTest(length=len(changed)), self.assertRaises(ValueError):
                author.compose(changed, self.inputs['current_abi'],
                               self.inputs['component_source'], self.inputs['component_abi'])

    def test_component_source_and_abi_drift_are_rejected(self):
        component = self.inputs['component_source']
        for changed in (b'', component[:-1], component + b'\n',
                        component.replace(b'"value":79', b'"value":80', 1),
                        component.replace(b'"value":47', b'"value":46', 1)):
            with self.subTest(source=changed[:40]), self.assertRaises(ValueError):
                author.compose(self.inputs['current'], self.inputs['current_abi'], changed, self.inputs['component_abi'])
        contract = json.loads(self.inputs['component_abi'])
        for field, value in (('root_bytes', [224, 4096]), ('result', 'u32'), ('expected_native_record', {}),
                             ('source_sha256', author.BASE_SOURCE_SHA256), ('runtime_qualified', True)):
            changed = deepcopy(contract)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                author.compose(self.inputs['current'], self.inputs['current_abi'], component, author.encoded(changed))

    def test_malformed_predecessor_abi_and_noncanonical_json_are_rejected(self):
        mutations = (b'', b'{', b'[]\n', self.inputs['current_abi'] + b' ',
                     json.dumps(self.base_contract).encode())
        for changed in mutations:
            with self.subTest(abi=changed[:30]), self.assertRaises((ValueError, KeyError, TypeError)):
                author.compose(self.inputs['current'], changed,
                               self.inputs['component_source'], self.inputs['component_abi'])
        for field, value in (('shape', {}), ('arguments', []), ('exact_root_bytes', [160, 4096, 13713]),
                             ('source_sha256', 'changed'), ('metadata_dispatch', {}), ('ordinary_rel32_calls', 43)):
            changed = deepcopy(self.base_contract)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                author.compose(self.inputs['current'], author.encoded(changed),
                               self.inputs['component_source'], self.inputs['component_abi'])

    def test_candidate_suffix_unrelated_function_and_inverse_drift_are_rejected(self):
        mutations = (self.source[:-1], self.source + b'\n', self.source + author.GETCWD_BLOCKS,
                     self.source.replace(b'const() {"value":2428887}', b'const() {"value":2428886}', 1),
                     self.source.replace(author.NEW_SELECTOR, author.OLD_SELECTOR, 1),
                     self.source.replace(b'fn getcwd_read_word(', b'fn renamed_getcwd_word(', 1))
        for changed in mutations:
            with self.subTest(source=changed[-60:]), self.assertRaises(ValueError):
                author.inverse(changed, author.encoded(self.contract),
                               self.inputs['component_source'], self.inputs['component_abi'])

    def test_candidate_abi_tamper_and_mixed_generations_are_rejected(self):
        for field in ('schema', 'source_sha256', 'shape', 'getcwd_owner', 'getcwd_authoring', 'runtime_qualified'):
            changed = deepcopy(self.contract)
            changed[field] = 'tampered'
            with self.subTest(field=field), self.assertRaises((ValueError, TypeError)):
                author.inverse(self.source, author.encoded(changed),
                               self.inputs['component_source'], self.inputs['component_abi'])
        changed = deepcopy(self.contract)
        changed['getcwd_owner']['saved_loan_ends_before_prepare_result'] = False
        with self.assertRaisesRegex(ValueError, 'deterministic author'):
            author.compose(self.source, author.encoded(changed),
                           self.inputs['component_source'], self.inputs['component_abi'])
        for source, raw_abi in ((self.inputs['current'], author.encoded(self.contract)),
                                (self.source, self.inputs['current_abi'])):
            with self.assertRaises(ValueError):
                author.compose(source, raw_abi, self.inputs['component_source'], self.inputs['component_abi'])

    def test_incomplete_pure_inputs_and_function_block_collisions_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'all four'):
            author.compose(self.inputs['current'])
        with self.assertRaisesRegex(ValueError, 'duplicate function'):
            author.functions(self.source + self.after_functions['getcwd_read_word'])
        with self.assertRaisesRegex(ValueError, 'text outside complete functions'):
            author.functions(self.source + b'unparsed\n')
        wrapper = self.after_functions[author.WRAPPER]
        with self.assertRaisesRegex(ValueError, 'duplicate block'):
            author.blocks(wrapper[:-4] + self.after_blocks['getcwd'] + b'end\n')

    def test_read_only_modes_never_apply_or_launch_subprocesses(self):
        with ExitStack() as patches, redirect_stdout(io.StringIO()):
            for target, name in ((author, 'apply_candidate'), (subprocess, 'run'), (Path, 'write_bytes'),
                                 (Path, 'write_text'), (Path, 'mkdir')):
                patches.enter_context(mock.patch.object(target, name, side_effect=AssertionError(name)))
            patches.enter_context(mock.patch.object(author, 'read_inputs', return_value=self.inputs))
            preview = author.main(['--preview'])
            self.assertFalse(preview['candidate_installed'])
            self.assertFalse(preview['generated_files_written'])
            with self.assertRaisesRegex(ValueError, 'not applied'):
                author.main(['--check'])
        self.assertEqual(author.read_inputs(), self.installed_inputs)

    def test_check_accepts_only_complete_in_memory_candidate(self):
        candidate_inputs = dict(self.inputs, current=self.source, current_abi=author.encoded(self.contract))
        with mock.patch.object(author, 'read_inputs', return_value=candidate_inputs), \
                mock.patch.object(author, 'apply_candidate', side_effect=AssertionError('apply')), \
                redirect_stdout(io.StringIO()):
            checked = author.main(['--check'])
        self.assertTrue(checked['candidate_installed'])
        self.assertEqual(checked['mode'], 'check')
        self.assertFalse(checked['generated_files_written'])

    def test_read_only_recheck_detects_concurrent_input_drift(self):
        changed = dict(self.inputs, component_source=self.inputs['component_source'] + b'changed')
        with mock.patch.object(author, 'read_inputs', side_effect=[self.inputs, changed]), \
                mock.patch.object(author, 'apply_candidate', side_effect=AssertionError('apply')):
            with self.assertRaisesRegex(ValueError, 'inputs changed'):
                author.main(['--preview'])

    def test_previous_author_is_pinned_without_importing_its_assertion_guard(self):
        original = Path.read_bytes

        def altered(path):
            return b'changed pattern' if path == author.PREVIOUS_AUTHOR else original(path)

        with mock.patch.object(Path, 'read_bytes', altered), self.assertRaisesRegex(ValueError, 'pattern pin'):
            author.read_inputs()
        with mock.patch('builtins.__import__', side_effect=AssertionError('unexpected import')):
            self.assertEqual(author.read_inputs(), self.installed_inputs)

    def test_patch_description_is_pure_and_targets_only_generated_pair(self):
        with mock.patch.object(subprocess, 'run', side_effect=AssertionError('apply')):
            patch = author.patch_text(self.inputs, self.source, self.contract)
        self.assertEqual(re.findall(r'^\*\*\* Update File: (.+)$', patch, re.M),
                         ['src/x86_vfs_frame_bridge.hepta', 'compatibility/x86-vfs-frame-bridge-abi.json'])
        self.assertNotIn('*** Add File:', patch)
        self.assertNotIn('*** Delete File:', patch)
        candidate_inputs = dict(self.inputs, current=self.source, current_abi=author.encoded(self.contract))
        self.assertEqual(author.patch_text(candidate_inputs, self.source, self.contract), '')
        with self.assertRaises(ValueError):
            author.patch_text(self.inputs, self.source + b'changed', self.contract)

    def test_isolated_preview_and_optimized_installed_check_from_outside_repo(self):
        for optimize in ([], ['-O'], ['-OO']):
            command = [sys.executable, '-I', '-S', '-B', *optimize, str(Path(author.__file__))]
            preview = subprocess.run(command + ['--preview'], cwd='/', capture_output=True, text=True, timeout=30)
            with self.subTest(optimize=optimize):
                self.assertEqual(preview.returncode, 0, preview.stderr)
                report = json.loads(preview.stdout)
                self.assertEqual(report['proposed_source_sha256'], PROPOSED_SOURCE_SHA256)
                self.assertEqual(report['proposed_abi_sha256'], PROPOSED_ABI_SHA256)
                self.assertTrue(report['candidate_installed'])
                self.assertFalse(report['generated_files_written'])
                checked = subprocess.run(command + ['--check'], cwd='/', capture_output=True, text=True, timeout=30)
                self.assertEqual(checked.returncode, 0, checked.stderr)
                self.assertTrue(json.loads(checked.stdout)['candidate_installed'])
                self.assertFalse(json.loads(checked.stdout)['generated_files_written'])
        self.assertEqual(author.read_inputs(), self.installed_inputs)

    def test_isolated_optimized_check_validates_in_memory_candidate_and_drift(self):
        program = '''import sys
sys.path.insert(0, sys.argv[1])
from unittest import mock
import author_vfs_frame_getcwd as author
inputs = author.read_inputs()
source, contract = author.compose(**inputs)
inputs.update(current=source, current_abi=author.encoded(contract))
if sys.argv[2] == 'previous':
    predecessor, predecessor_abi = author.inverse(source, author.encoded(contract))
    inputs.update(current=predecessor, current_abi=predecessor_abi)
elif sys.argv[2] == 'changed':
    inputs['current_abi'] = inputs['current_abi'].replace(b'"runtime_qualified": false', b'"runtime_qualified": true')
with mock.patch.object(author, 'read_inputs', return_value=inputs), mock.patch.object(author, 'apply_candidate', side_effect=RuntimeError('apply forbidden')):
    author.main(['--check'])
'''
        for optimize in ([], ['-O'], ['-OO']):
            for state in ('exact', 'changed', 'previous'):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', *optimize, '-c', program,
                    str(ROOT / 'tools'), state], cwd='/', capture_output=True, text=True, timeout=30)
                with self.subTest(optimize=optimize, state=state):
                    if state == 'exact':
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(json.loads(result.stdout)['candidate_installed'])
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        message = 'not applied' if state == 'previous' else 'differs from deterministic author'
                        self.assertIn(message, result.stderr)

    def test_isolated_contract_test_entrypoint_from_outside_repo(self):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
            'VfsFrameGetcwdAuthorTests.test_candidate_identity_counts_and_input_pins', '-v'],
            cwd='/', capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Ran 1 test', result.stderr)

    def test_contract_records_caller_precondition_and_no_execution_credit(self):
        owner = self.contract['getcwd_owner']
        self.assertEqual(owner['caller_preconditions']['fixed_cwd'], '/')
        self.assertTrue(owner['caller_preconditions']['cwd_is_existing_immutable_resident_root'])
        for field in ('runtime_integrated', 'usercopy_integrated', 'chdir', 'mounts'):
            self.assertFalse(owner[field])
        lineage = self.contract['getcwd_authoring']
        self.assertEqual((lineage['native_compilations'], lineage['native_calls'], lineage['guest_boots']), (0, 0, 0))
        self.assertFalse(lineage['execution_qualified'])
        self.assertFalse(self.contract['runtime_qualified'])
        self.assertEqual(self.contract['full_linux_acceptance'], 'HOLD')


if __name__ == '__main__':
    unittest.main()
