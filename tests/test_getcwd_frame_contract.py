"""Offline frame/getcwd contracts over independent bytes and actual canonical HIA.

No compiler, native owner, host syscall reference or guest is executed here.
The restricted source walk and dynamic logical loans are finite regression
checks, not formal verification or evidence about generated machine code.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import random
import re
import sys
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Getcwd frame contracts require Python assertions')

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_support as support
import disk_init_newfstatat_support as retained
import test_x86_vfs_getcwd as component
import vfs_getcwd_support as standalone

EXPECTED_GROUPS = {
    'all-output-offsets': 30, 'full-width-capacities': 96, 'invalid-output': 52,
    'small-size-precedence': 102, 'supported-number-high-words': 18,
    'ignored-registers': 40, 'output-existing-bytes': 32, 'outer-shapes': 30,
    'actual-root-shapes': 18, 'capture-selectors': 16, 'capture-geometry': 24,
    'capture-boundaries': 8, 'capture-flag-bits': 128, 'capture-binding': 12,
    'stopped-process': 128, 'outer-precedence': 12, 'opaque-context': 9,
    'retained-byte-state': 6,
}
EXPECTED_STATUSES = {'0': 415, '1': 50, '17': 130, '3': 20, '4': 26, '5': 108, '6': 12}
EXPECTED_VALUES = {'2': 241, '-34': 112, '-14': 62}
FIXTURE_SHA256 = 'b5e5c0955e699890aa5baff9adf2cd761bfb4a94ac34c84493014af36e84f397'


def word(payload, offset):
    return int.from_bytes(payload[offset:offset + 8], 'little')


def source_blocks(body):
    return {match[1].decode(): match[0] for match in re.finditer(
        rb'^block (\w+)\([^\n]*\)\n.*?(?=^block |^end$)', body, re.M | re.S)}


class FrameGetcwdOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = tuple(support.frame_cases())

    def test_finite_fixture_counts_known_results_and_independent_binding(self):
        report = support.preview()
        self.assertEqual(report['bridge_calls'], 761)
        self.assertEqual(report['groups'], EXPECTED_GROUPS)
        self.assertEqual(report['bridge_status_counts'], EXPECTED_STATUSES)
        self.assertEqual(report['signed_getcwd_returns'], EXPECTED_VALUES)
        self.assertEqual((report['getcwd_requests'], report['cwd_publications'],
                          report['errno_returns'], report['outer_refusals']), (415, 241, 174, 346))
        self.assertEqual(report['fixture_expected_root_sha256'], FIXTURE_SHA256)
        self.assertEqual(report['expected_complete_root_bytes'], 13637712)
        self.assertEqual(report['complete_root_bytes_compared'], 0)
        self.assertEqual(len({(case['group'], case['label']) for case in self.cases}), 761)
        self.assertEqual(report['component_oracle']['sha256'], support.ORACLE_SHA256)
        self.assertTrue(report['component_oracle']['native_outputs_not_used'])
        self.assertEqual((report['native_calls'], report['guest_boots'], report['actual_syscalls']), (0, 0, 0))
        self.assertFalse(report['runtime_qualified'])

    def test_every_fixture_matches_full_root_layout_and_retained_admission(self):
        for case in self.cases:
            with self.subTest(label=case['label']):
                before = case['before']
                wanted = support.expected_frame_getcwd(*before, case['lengths'])
                support._check_known(case, wanted)
                self.assertFalse(wanted['packet_published'])
                self.assertEqual(tuple(map(len, wanted['after'])), tuple(map(len, before)))
                if wanted['component_invoked']:
                    code, saved = retained.capture(before[0])
                    self.assertEqual(code, 0)
                    self.assertEqual(wanted['after'][0], before[0][:112] + support.words(wanted['value']) + before[0][120:])
                    self.assertEqual(wanted['after'][2], before[2][:support.SAVED_AT] + saved
                                     + support.words(1, wanted['value']) + before[2][support.PROCESS_AT:])
                    if wanted['cwd_published']:
                        offset = word(saved, 24) - component.BASE
                        self.assertEqual(wanted['value'], 2)
                        self.assertEqual(wanted['after'][1], before[1][:offset] + b'/\0' + before[1][offset + 2:])
                    else:
                        self.assertEqual(wanted['after'][1], before[1])
                        self.assertIn(wanted['signed_value'], (-34, -14))
                        self.assertGreater(wanted['value'], 1 << 63)
                else:
                    old = retained.expected_frame_newfstatat(*before, case['lengths'])
                    self.assertEqual((wanted['status'], wanted['after'], wanted['phase']),
                                     (old['status'], old['after'], old['phase']))

    def test_all_4095_offsets_are_available_with_full_capacity_and_tail_retention(self):
        offsets = []
        for case in support.frame_cases(all_offsets=True):
            if case['group'] != 'all-output-offsets':
                continue
            before = case['before']
            offset = word(before[0], 72) - component.BASE
            wanted = support.expected_frame_getcwd(*before, case['lengths'])
            self.assertEqual((wanted['status'], wanted['value']), (0, 2))
            self.assertEqual(wanted['after'][1], before[1][:offset] + b'/\0' + before[1][offset + 2:])
            self.assertEqual(wanted['after'][2][:support.SAVED_AT], before[2][:support.SAVED_AT])
            self.assertEqual(wanted['after'][2][support.PROCESS_AT:], before[2][support.PROCESS_AT:])
            offsets.append(offset)
        self.assertEqual(offsets, list(range(4095)))

    def test_full64_sizes_pointers_low32_numbers_and_errno_are_not_truncated(self):
        for high in component.HIGH_WORDS:
            for size in component.LARGE_SIZES:
                case = support.fixture(number=(high << 32) | 79, size=size, output=component.BASE + 4094)
                wanted = support.expected_frame_getcwd(*case['before'])
                self.assertEqual((wanted['status'], wanted['value']), (0, 2))
                self.assertEqual(word(wanted['saved'], 0), (high << 32) | 79)
                self.assertEqual(word(wanted['saved'], 32), size)
        for pointer in component.INVALID_OUTPUTS:
            for size, value in ((0, -34), (1, -34), (2, -14), (support.MASK, -14)):
                case = support.fixture(output=pointer, size=size)
                wanted = support.expected_frame_getcwd(*case['before'])
                self.assertEqual((wanted['status'], wanted['signed_value']), (0, value))
                self.assertEqual(word(wanted['after'][0], 112), value & support.MASK)
                self.assertEqual(word(wanted['after'][2], support.ADAPTER_AT + 8), value & support.MASK)
                self.assertEqual(word(wanted['saved'], 24), pointer)

    def test_oracle_scope_is_after_shape_process_and_capture(self):
        frame, user, context = support.fixture(number=80)['before']
        with self.assertRaisesRegex(ValueError, 'low32 nr79'):
            support.expected_frame_getcwd(frame, user, context)
        self.assertEqual(support.expected_frame_getcwd(frame, user, context, (159, 4096, 13712))['status'], 1)
        self.assertEqual(support.expected_frame_getcwd(frame, user, support.with_word(context, support.PROCESS_AT, 1))['status'], 17)
        self.assertEqual(support.expected_frame_getcwd(support.with_word(frame, 128, 0), user, context)['status'], 3)
        with self.assertRaisesRegex(ValueError, 'complete logical roots'):
            support.expected_frame_getcwd(frame[:-1], user, context, support.ROOT_BYTES)

    def test_mutable_input_roots_and_retained_publications_are_unchanged(self):
        for size in (0, 1, 2, support.MASK):
            case = support.fixture(size=size)
            mutable = tuple(bytearray(root) for root in case['before'])
            support.expected_frame_getcwd(*mutable)
            self.assertEqual(tuple(map(bytes, mutable)), case['before'])
        cases = [case for case in self.cases if case['group'] == 'retained-byte-state']
        after = [support.expected_frame_getcwd(*case['before'])['after'] for case in cases]
        for index in range(1, len(cases)):
            self.assertEqual(cases[index]['before'][1:], after[index - 1][1:])
        self.assertEqual(after[0][1], after[1][1])
        self.assertEqual(after[1][1], after[2][1])
        self.assertEqual(after[2][1], after[3][1])

    def test_host_qualifier_callback_interface_and_report_counts(self):
        calls = []

        def execute(label, frame, user, context, expected_status, expected_roots, lengths):
            wanted = support.expected_frame_getcwd(frame, user, context, lengths)
            self.assertTrue(label.startswith('getcwd-'))
            self.assertEqual((expected_status, expected_roots), (wanted['status'], wanted['after']))
            self.assertEqual(len(expected_roots), 3)
            calls.append(label)
            return expected_roots

        report = {'existing': 17}
        result = support.qualify_frame_getcwd(execute, random.Random(support.SEED), report, support.captured_frame)
        self.assertEqual(report['existing'], 17)
        self.assertIs(result, report['getcwd'])
        self.assertEqual((len(calls), len(set(calls)), report['getcwd_calls']), (761, 761, 415))
        self.assertEqual(result['complete_root_bytes_compared'], 13637712)
        self.assertEqual(result['bridge_status_counts'], EXPECTED_STATUSES)
        self.assertEqual(result['signed_getcwd_returns'], EXPECTED_VALUES)
        self.assertEqual(result['fixture_expected_root_sha256'], FIXTURE_SHA256)

    def test_qualifier_rejects_a_callback_that_changes_complete_root_bytes(self):
        def execute(label, frame, user, context, expected_status, expected_roots, lengths):
            return expected_roots[:2] + (expected_roots[2][:-1] + b'\xff',)

        with self.assertRaisesRegex(ValueError, 'complete frame roots differ'):
            support.qualify_frame_getcwd(execute, random.Random(support.SEED), {}, support.captured_frame)


class FrameGetcwdSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = support.SOURCE.read_bytes()
        cls.walker = support.FrameGetcwdSourceWalk()
        cls.cases = tuple(support.frame_cases())

    def changed_source(self, function, old, new):
        old, new = old.encode(), new.encode()
        body = self.walker.bodies[function]
        self.assertEqual(body.count(old), 1)
        source = self.source.replace(body, body.replace(old, new, 1), 1)
        self.assertNotEqual(source, self.source)
        return support.FrameGetcwdSourceWalk(source)

    def assert_differs(self, walker, case):
        wanted = support.expected_frame_getcwd(*case['before'], case['lengths'])
        actual = walker.run(case['before'], case['lengths'])
        self.assertNotEqual((actual['status'], actual['after']), (wanted['status'], wanted['after']))
        return actual

    def test_75_functions_include_exact_standalone_owner_and_preserve_complete_73_function_base(self):
        available = self.walker.bodies
        standalone_functions = support.source_functions(standalone.SOURCE.read_bytes())
        self.assertEqual(len(available), 75)
        self.assertEqual(set(standalone_functions), {'native_vfs_getcwd', 'getcwd_read_word'})
        for name, body in standalone_functions.items():
            self.assertEqual(available[name], body)
        restored = self.source
        for body in standalone_functions.values():
            self.assertEqual(restored.count(body), 1)
            restored = restored.replace(body, b'', 1)
        blocks = source_blocks(available[support.EXPORT])
        for name in ('getcwd_number', 'getcwd'):
            restored = restored.replace(blocks[name], b'', 1)
        old_edge = b'  branch path_selected path_stat_packet(path_raw,path_user,path_context) dispatch(path_raw,path_user,path_context)\n'
        new_edge = b'  branch path_selected path_stat_packet(path_raw,path_user,path_context) getcwd_number(path_raw,path_user,path_context,path_number)\n'
        self.assertEqual(restored.count(new_edge), 1)
        restored = restored.replace(new_edge, old_edge, 1)
        self.assertEqual(hashlib.sha256(restored).hexdigest(), support.BASE_SOURCE_SHA256)
        old_functions = support.source_functions(restored)
        self.assertEqual(len(old_functions), 73)
        unchanged = {name for name, body in old_functions.items() if available[name] == body}
        self.assertEqual(unchanged, old_functions.keys() - {support.EXPORT})
        self.assertEqual(len(unchanged), 72)
        self.assertEqual(re.findall(rb'^import .*$', restored, re.M), re.findall(rb'^import .*$', self.source, re.M))
        self.assertEqual(re.findall(rb'^exports\(.*$', restored, re.M), re.findall(rb'^exports\(.*$', self.source, re.M))

    def test_exact_route_shape_and_only_readonly_saved_loan(self):
        self.assertEqual(tuple(self.walker.functions), support.WALK_FUNCTIONS)
        signature = self.walker.signatures[support.EXPORT]
        self.assertEqual(signature, ((('raw', 'mutbuf'), ('user', 'mutbuf'), ('context', 'mutbuf')), 'u32'))
        blocks = self.walker.functions[support.EXPORT]
        names = tuple(blocks)
        at = names.index('getcwd_number')
        self.assertEqual(names[at:at + 3], ('getcwd_number', 'getcwd', 'exit_begin'))
        path_at = names.index('path_stat_number')
        self.assertEqual(names[path_at:path_at + 2], ('path_stat_number', 'path_stat_packet'))
        self.assertEqual(blocks['getcwd_number'][0],
                         (('cwd_raw', 'mutbuf'), ('cwd_user', 'mutbuf'), ('cwd_context', 'mutbuf'), ('cwd_number', 'u64')))
        self.assertEqual(blocks['getcwd_number'][1], (
            ('operation', 'cwd_syscall', 'u64', 'const', (), {'value': 79}),
            ('operation', 'cwd_selected', 'bool', 'compare.eq', ('cwd_number', 'cwd_syscall'), {}),
            ('branch', 'cwd_selected', 'getcwd', ('cwd_raw', 'cwd_user', 'cwd_context'),
             'dispatch', ('cwd_raw', 'cwd_user', 'cwd_context'))))
        self.assertEqual(blocks['getcwd'][1], (
            ('operation', 'getcwd_saved_at', 'usize', 'const', (), {'value': 13536}),
            ('operation', 'getcwd_saved_size', 'usize', 'const', (), {'value': 128}),
            ('operation', 'getcwd_saved', 'readbuf', 'borrow.read_range',
             ('getcwd_context', 'getcwd_saved_at', 'getcwd_saved_size'), {}),
            ('operation', 'getcwd_result', 'u64', 'call', ('getcwd_saved', 'getcwd_user'), {'function': 'native_vfs_getcwd'}),
            ('operation', '_', None, 'loan.end', ('getcwd_saved',), {}),
            ('jump', 'prepare_result', ('getcwd_raw', 'getcwd_context', 'getcwd_result'))))

    def test_actual_canonical_walk_matches_all_761_complete_three_root_fixtures(self):
        predictions = [(case, support.expected_frame_getcwd(*case['before'], case['lengths'])) for case in self.cases]
        groups, statuses, values, called = Counter(), Counter(), Counter(), set()
        total_bytes = 0
        with mock.patch.object(component, 'expected', side_effect=AssertionError('walker used component oracle')):
            with mock.patch.object(support, 'expected_frame_getcwd', side_effect=AssertionError('walker used frame oracle')):
                for case, wanted in predictions:
                    with self.subTest(label=case['label']):
                        actual = self.walker.run(case['before'], case['lengths'])
                        self.assertEqual((actual['status'], actual['after']), (wanted['status'], wanted['after']))
                        self.assertIs(type(actual['status']), int)
                        self.assertTrue(0 <= actual['status'] < 1 << 32)
                        self.assertEqual(actual['source_sha256'], hashlib.sha256(self.source).hexdigest())
                        self.assertTrue(actual['canaries_unchanged'])
                        self.assertEqual((actual['active_loans'], actual['external_calls'], actual['native_owner_calls'], actual['guest_boots']), (0, 0, 0, 0))
                        self.assertFalse(actual['runtime_qualified'])
                        self.assertEqual(actual['terminal'], 'return')
                        self.assertLessEqual(actual['steps'], 20000)
                        self.assertEqual(actual['calls'].count('native_vfs_getcwd'), int(wanted['component_invoked']))
                        self.assertFalse(any(root == 'context' and offset < support.SAVED_AT
                                             for op, root, offset, value in actual['events']))
                        self.assertFalse(any(op == 'read' and root == 'user'
                                             for op, root, offset, value in actual['events']))
                        user_writes = [event for event in actual['events'] if event[:2] == ('write', 'user')]
                        self.assertEqual(len(user_writes), 2 if wanted['cwd_published'] else 0)
                        if wanted['component_invoked']:
                            self.assertEqual(word(actual['after'][0], 112), wanted['value'])
                            self.assertEqual(word(actual['after'][2], support.ADAPTER_AT + 8), wanted['value'])
                            values[str(wanted['signed_value'])] += 1
                        elif wanted['status'] == 1:
                            self.assertEqual(actual['events'], ())
                        called.update(actual['calls'])
                        groups[case['group']] += 1
                        statuses[str(actual['status'])] += 1
                        total_bytes += sum(map(len, actual['after']))
        self.assertEqual(groups, EXPECTED_GROUPS)
        self.assertEqual(statuses, EXPECTED_STATUSES)
        self.assertEqual(values, EXPECTED_VALUES)
        self.assertEqual(called, set(support.WALK_FUNCTIONS))
        self.assertEqual(total_bytes, 13637712)

    def test_saved_loan_ends_before_adapter_publication_and_errno_keeps_u64(self):
        for size, pointer, value in ((2, component.BASE + 4094, 2), (0, support.MASK, -34),
                                     (1, support.MASK, -34), (support.MASK, support.MASK, -14)):
            case = support.fixture(number=0xffffffff0000004f, size=size, output=pointer)
            actual = self.walker.run(case['before'])
            self.assertEqual(actual['status'], 0)
            self.assertEqual(actual['after'][0][112:120], support.words(value))
            self.assertEqual(actual['after'][2][support.ADAPTER_AT:support.PROCESS_AT], support.words(1, value))
            saved_loan = ('context', support.SAVED_AT, 128, True)
            self.assertEqual(actual['loan_events'][6:10],
                             (('borrow', *saved_loan), ('end', *saved_loan),
                              ('borrow', 'context', support.ADAPTER_AT, 16, False),
                              ('end', 'context', support.ADAPTER_AT, 16, False)))
            self.assertEqual(len(actual['loan_events']), 14)
            if size < 2:
                self.assertFalse(any(op == 'read' and root == 'context'
                                     and support.SAVED_AT + 24 <= offset < support.SAVED_AT + 32
                                     for op, root, offset, byte in actual['events']))

    def test_route_boundary_walk_preserves_low32_and_all_earlier_owner_precedence(self):
        routes = {39: 'identity_one', 186: 'identity_one', 110: 'identity_zero',
                  102: 'identity_zero', 104: 'identity_zero', 107: 'identity_zero', 108: 'identity_zero',
                  60: 'exit_begin', 231: 'exit_begin', 5: 'metadata', 4: 'path_stat_packet',
                  6: 'path_stat_packet', 262: 'path_stat_packet', 79: 'getcwd',
                  0: 'dispatch', 1: 'dispatch', 78: 'dispatch', 80: 'dispatch',
                  0x4000004f: 'dispatch', 0xffffffff: 'dispatch'}
        for high in (0, 0xffffffff):
            for number, route in routes.items():
                with self.subTest(high=high, number=number):
                    before = support.fixture(number=(high << 32) | number)['before']
                    actual = self.walker.run(before, stop_at=support.ROUTE_BOUNDARIES)
                    self.assertEqual((actual['status'], actual['terminal']), (None, route))
                    code, saved = support.capture(before[0])
                    self.assertEqual(code, 0)
                    self.assertEqual(actual['after'], (before[0], before[1], before[2][:support.SAVED_AT]
                                     + saved + bytes(16) + before[2][support.PROCESS_AT:]))
                    self.assertEqual((support.EXPORT, 'getcwd_number') in actual['blocks'],
                                     route in ('getcwd', 'dispatch'))
                    self.assertNotIn('native_vfs_getcwd', actual['calls'])

    def test_complete_walk_rejects_out_of_scope_owners_and_imports(self):
        for number, target in ((80, 'native_vfs_resident_bridge'), (5, 'native_vfs_fstat'),
                               (4, 'native_vfs_open_packet'), (60, 'native_linux_vfs_dispatch')):
            with self.subTest(number=number), self.assertRaisesRegex(ValueError, 'call outside seven-function walk: ' + target):
                self.walker.run(support.fixture(number=number)['before'])

    def test_wrong_getcwd_number_negative_control_reaches_original_dispatch(self):
        walker = self.changed_source(support.EXPORT, 'cwd_syscall:u64 = const() {"value":79}',
                                     'cwd_syscall:u64 = const() {"value":80}')
        before = support.fixture()['before']
        with self.assertRaisesRegex(ValueError, 'call outside seven-function walk: native_vfs_resident_bridge'):
            walker.run(before)
        self.assertEqual(walker.run(before, stop_at=support.ROUTE_BOUNDARIES)['terminal'], 'dispatch')

    def test_unended_getcwd_loan_negative_control_blocks_mutable_saved_reborrow(self):
        walker = self.changed_source(support.EXPORT, '  _ = loan.end(getcwd_saved)\n', '')
        for size in (0, 2):
            with self.assertRaisesRegex(ValueError, 'overlapping live loan'):
                walker.run(support.fixture(size=size)['before'])

    def test_wrong_result_stores_are_detected_in_adapter_and_raw_roots(self):
        request = self.changed_source(support.EXPORT, 'result_value_at:usize = const() {"value":8}',
                                      'result_value_at:usize = const() {"value":0}')
        raw = self.changed_source('frame_bridge_adapter', 'result__target:usize = const() {"value":112}',
                                  'result__target:usize = const() {"value":104}')
        for size in (0, 2):
            case = support.fixture(size=size)
            self.assertEqual(self.assert_differs(request, case)['status'], 2)
            actual = self.assert_differs(raw, case)
            self.assertEqual(actual['status'], 0)
            self.assertEqual(word(actual['after'][0], 112), 79)

    def test_result_truncation_negative_control_preserves_outer_success_but_loses_errno(self):
        old = '  getcwd_result:u64 = call(getcwd_saved,getcwd_user) {"function":"native_vfs_getcwd"}'
        new = ('  cwd_full:u64 = call(getcwd_saved,getcwd_user) {"function":"native_vfs_getcwd"}\n'
               '  cwd_low:u32 = int.cast(cwd_full) {"mode":"wrap"}\n'
               '  getcwd_result:u64 = int.cast(cwd_low) {"mode":"wrap"}')
        walker = self.changed_source(support.EXPORT, old, new)
        for size, output in ((0, component.BASE), (support.MASK, support.MASK)):
            actual = self.assert_differs(walker, support.fixture(size=size, output=output))
            self.assertEqual(actual['status'], 0)
            self.assertLess(word(actual['after'][0], 112), 1 << 32)

    def test_full_word_number_comparison_negative_control(self):
        walker = self.changed_source(support.EXPORT, 'number_mask:u64 = const() {"value":4294967295}',
                                     'number_mask:u64 = const() {"value":18446744073709551615}')
        with self.assertRaisesRegex(ValueError, 'call outside seven-function walk'):
            walker.run(support.fixture(number=0xffffffff0000004f)['before'])

    def test_capacity_pointer_and_copy_payload_negative_controls_in_actual_component(self):
        size = self.changed_source('native_vfs_getcwd', '  size_sufficient:bool = compare.ge(size_raw,size_minimum)',
            '  size_mask:u64 = const() {"value":4294967295}\n'
            '  size_low:u64 = bit.and(size_raw,size_mask)\n'
            '  size_sufficient:bool = compare.ge(size_low,size_minimum)')
        self.assert_differs(size, support.fixture(size=1 << 32))
        pointer = self.changed_source('native_vfs_getcwd',
            '  output_raw:u64 = call(address_saved,output_offset) {"function":"getcwd_read_word"}',
            '  output_full:u64 = call(address_saved,output_offset) {"function":"getcwd_read_word"}\n'
            '  output_mask:u64 = const() {"value":4294967295}\n'
            '  output_raw:u64 = bit.and(output_full,output_mask)')
        self.assert_differs(pointer, support.fixture(output=(1 << 32) | component.BASE))
        for old, new in (('slash:u8 = const() {"value":47}', 'slash:u8 = const() {"value":92}'),
                         ('nul:u8 = const() {"value":0}', 'nul:u8 = const() {"value":1}'),
                         ('result:u64 = const() {"value":2}', 'result:u64 = const() {"value":1}')):
            self.assert_differs(self.changed_source('native_vfs_getcwd', old, new), support.fixture())

    def test_saved_view_extent_and_user_end_negative_controls(self):
        size = self.changed_source(support.EXPORT, 'getcwd_saved_size:usize = const() {"value":128}',
                                   'getcwd_saved_size:usize = const() {"value":129}')
        self.assert_differs(size, support.fixture())
        address = self.changed_source(support.EXPORT, 'getcwd_saved_at:usize = const() {"value":13536}',
                                      'getcwd_saved_at:usize = const() {"value":13712}')
        with self.assertRaisesRegex(ValueError, 'borrow outside logical view'):
            address.run(support.fixture()['before'])
        user = self.changed_source('native_vfs_getcwd', 'output_last:u64 = const() {"value":6295550}',
                                   'output_last:u64 = const() {"value":6295551}')
        with self.assertRaisesRegex(ValueError, 'write outside logical view'):
            user.run(support.fixture(output=component.BASE + 4095)['before'])

    def test_declared_integer_view_call_and_return_types_are_enforced(self):
        for function, old, new, error in (
                (support.EXPORT, 'cwd_syscall:u64 = const() {"value":79}',
                 'cwd_syscall:u64 = const() {"value":18446744073709551616}', 'scalar outside'),
                (support.EXPORT, 'raw_size:usize = const() {"value":160}',
                 'raw_size:u32 = const() {"value":160}', 'compare type mismatch'),
                (support.EXPORT, 'getcwd_saved:readbuf = borrow.read_range',
                 'getcwd_saved:mutbuf = borrow.mut_range', 'call argument type mismatch'),
                (support.EXPORT, 'getcwd_result:u64 = call', 'getcwd_result:u32 = call', 'call result type mismatch'),
                (support.EXPORT, '  ret(publish_status)', '  ret(publish_at)', 'return type mismatch'),
                ('read_frame', 'read_frame__byte__eight:u64 = const() {"value":8}',
                 'read_frame__byte__eight:u64 = const() {"value":64}', 'shift outside word')):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self.changed_source(function, old, new).run(support.fixture()['before'])

    def test_finite_step_budget_counts_callees_and_loops(self):
        before = support.fixture()['before']
        steps = self.walker.run(before)['steps']
        self.assertEqual(self.walker.run(before, step_budget=steps)['status'], 0)
        for budget in (0, 100, steps - 1):
            with self.assertRaisesRegex(ValueError, 'finite step budget'):
                self.walker.run(before, step_budget=budget)
        loop = self.changed_source('getcwd_read_word', 'byte_one:u64 = const() {"value":1}',
                                   'byte_one:u64 = const() {"value":0}')
        with self.assertRaisesRegex(ValueError, 'finite step budget'):
            loop.run(before)

    def test_parser_and_call_allowlist_fail_closed(self):
        missing = self.source.replace(self.walker.bodies['getcwd_read_word'], b'', 1)
        with self.assertRaisesRegex(ValueError, 'missing seven-function'):
            support.FrameGetcwdSourceWalk(missing)
        with self.assertRaisesRegex(ValueError, 'changed imports'):
            support.FrameGetcwdSourceWalk(self.source.replace(b'import native_vfs_open_packet', b'import other_packet', 1))
        with self.assertRaisesRegex(ValueError, 'duplicate function'):
            support.FrameGetcwdSourceWalk(self.source + self.walker.bodies['getcwd_read_word'])
        with self.assertRaisesRegex(ValueError, 'final terminator'):
            self.changed_source(support.EXPORT, '  ret(publish_status)\n',
                                 '  ret(publish_status)\n  unused:u32 = const() {"value":0}\n')
        forbidden = self.changed_source(support.EXPORT, '"function":"native_vfs_getcwd"',
                                        '"function":"native_vfs_user_stage_out"')
        with self.assertRaisesRegex(ValueError, 'call outside seven-function walk: native_vfs_user_stage_out'):
            forbidden.run(support.fixture()['before'])

    def test_default_oracle_and_source_walk_do_not_compile_write_load_native_or_start_guest(self):
        failure = AssertionError('offline test attempted external execution or a file write')
        with mock.patch('ctypes.CDLL', side_effect=failure), \
                mock.patch('subprocess.run', side_effect=failure), \
                mock.patch('subprocess.Popen', side_effect=failure), \
                mock.patch.object(standalone, 'compile_source', side_effect=failure), \
                mock.patch.object(Path, 'write_bytes', side_effect=failure), \
                mock.patch.object(Path, 'write_text', side_effect=failure):
            self.assertEqual(support.preview()['status'], 'PASS')
            self.assertEqual(support.FrameGetcwdSourceWalk().run(support.fixture()['before'])['status'], 0)


class FrameGetcwdLogicalMemoryTests(unittest.TestCase):
    def test_root_view_and_backing_bounds_preserve_canaries(self):
        root = support.ByteRoot('test', b'abcdef')
        view = root.view()
        for offset in (-1, 6):
            with self.assertRaisesRegex(ValueError, 'read outside logical view'):
                view.load(offset)
            with self.assertRaisesRegex(ValueError, 'write outside logical view'):
                view.store(offset, 47)
        oversized = root.view(7)
        with self.assertRaisesRegex(ValueError, 'read outside logical root'):
            oversized.load(6)
        with self.assertRaisesRegex(ValueError, 'write outside logical root'):
            oversized.store(6, 47)
        with self.assertRaisesRegex(ValueError, 'borrow outside logical root'):
            oversized.borrow(6, 1, True)
        for offset, length in ((-1, 1), (0, -1), (6, 1), (5, 2)):
            with self.assertRaisesRegex(ValueError, 'borrow outside logical view'):
                view.borrow(offset, length, True)
        loan = view.borrow(2, 2, True)
        self.assertEqual((loan.load(0), loan.load(1)), (ord('c'), ord('d')))
        with self.assertRaisesRegex(ValueError, 'read outside logical view'):
            loan.load(2)
        loan.end()
        self.assertEqual(root.payload(), b'abcdef')
        self.assertEqual(root.loans, [])
        root.image[0] ^= 1
        with self.assertRaisesRegex(ValueError, 'canary changed'):
            root.payload()

    def test_readonly_roots_loans_and_byte_types(self):
        readonly = support.ByteRoot('saved', b'abc', readonly=True).view()
        with self.assertRaisesRegex(ValueError, 'read-only'):
            readonly.store(0, 47)
        with self.assertRaisesRegex(ValueError, 'read-only'):
            readonly.borrow(0, 1, False)
        root = support.ByteRoot('context', b'abcdef')
        view = root.view()
        loan = view.borrow(1, 2, True)
        with self.assertRaisesRegex(ValueError, 'read-only'):
            loan.store(0, 47)
        for value in (-1, 256):
            with self.assertRaisesRegex(ValueError, 'not a byte'):
                view.store(5, value)
        loan.end()
        with self.assertRaisesRegex(ValueError, 'use after loan.end'):
            loan.load(0)
        with self.assertRaisesRegex(ValueError, 'use after loan.end'):
            loan.end()
        with self.assertRaisesRegex(ValueError, 'borrowed view'):
            view.end()
        self.assertEqual(root.payload(), b'abcdef')

    def test_shared_reads_exclusive_writes_and_disjoint_mutable_loans(self):
        root = support.ByteRoot('context', bytes(range(32)))
        view = root.view()
        first = view.borrow(0, 8, True)
        second = view.borrow(4, 8, True)
        self.assertEqual(second.load(0), 4)
        with self.assertRaisesRegex(ValueError, 'overlapping live loan'):
            view.borrow(7, 1, False)
        with self.assertRaisesRegex(ValueError, 'overlapping live loan'):
            view.store(0, 47)
        third = view.borrow(12, 8, False)
        fourth = view.borrow(20, 12, False)
        third.store(0, 47)
        fourth.store(11, 0)
        with self.assertRaisesRegex(ValueError, 'overlapping live loan'):
            view.load(12)
        for loan in (fourth, third, second, first):
            loan.end()
        self.assertEqual(root.payload(), bytes(range(12)) + b'/' + bytes(range(13, 31)) + b'\0')
        self.assertEqual(root.loans, [])

    def test_nested_subview_offsets_and_parent_lifetime(self):
        root = support.ByteRoot('context', bytes(range(32)))
        view = root.view()
        parent = view.borrow(8, 16, False)
        child = parent.borrow(4, 4, True)
        self.assertEqual((child.start, child.load(0), child.load(3)), (12, 12, 15))
        self.assertEqual(parent.load(4), 12)
        with self.assertRaisesRegex(ValueError, 'overlapping live loan'):
            parent.store(4, 47)
        with self.assertRaisesRegex(ValueError, 'live child loan'):
            parent.end()
        child.end()
        parent.store(4, 47)
        parent.end()
        empty = view.borrow(32, 0, False)
        with self.assertRaisesRegex(ValueError, 'outside logical view'):
            empty.load(0)
        empty.end()
        self.assertEqual(root.payload(), bytes(range(12)) + b'/' + bytes(range(13, 32)))
        self.assertEqual(root.loans, [])


if __name__ == '__main__':
    unittest.main()
