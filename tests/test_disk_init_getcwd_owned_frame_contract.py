"""Exact candidate binding and offline source contracts; no native or guest evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_frame_support as support

author = support.author
BASE = support.BASE
MASK = support.MASK
COMPARED_BYTES = 0


def mutate_block(source, function, label, old, new):
    function_match = re.search(rb'^fn ' + re.escape(function.encode()) + rb'\([^\n]*\n.*?^end\n',
                               source, re.M | re.S)
    support.require(function_match is not None, 'Mutation function missing')
    matched = re.search(rb'^block ' + re.escape(label.encode()) + rb'\([^\n]*\n.*?(?=^block |^end\n)',
                        function_match[0], re.M | re.S)
    support.require(matched is not None and matched[0].count(old) == 1, 'Mutation block site is not unique')
    return support.mutate_function(source, function, matched[0], matched[0].replace(old, new, 1))


class OwnedGetcwdContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = author.check()
        cls.source = author.SOURCE.read_bytes()
        cls.walker = support.SourceWalk(cls.source)

    def assert_roots(self, observed, expected):
        global COMPARED_BYTES
        self.assertEqual(len(observed), 3)
        for name, actual, wanted in zip(support.ROOT_NAMES, observed, expected, strict=True):
            self.assertEqual(actual, bytes(wanted), name + ' complete root differs')
            COMPARED_BYTES += len(actual)

    def test_deterministic_source_and_complete_contract(self):
        first = author.compose()
        second = author.compose()
        self.assertEqual(first, second)
        self.assertEqual(first, (self.source, self.contract))
        self.assertEqual(author.encoded(self.contract), author.ABI.read_bytes())
        self.assertEqual(self.contract['root_bytes'], [160, 4096, 122880])
        self.assertEqual(self.contract['export'], 'native_disk_init_getcwd_owned_frame')
        self.assertEqual(self.contract['predecessor']['all_contract_fields_retained'],
                         json.loads(BASE.ABI.read_bytes()))
        self.assertEqual(self.contract['regions'], json.loads(BASE.ABI.read_bytes())['regions'])
        self.assertEqual(self.contract['scope']['added_external_imports'], 0)
        for name in ('default_runtime_integrated', 'runtime_qualified', 'native_compile_qualified',
                     'native_prelink_gate', 'host_python_runtime'):
            self.assertFalse(self.contract['scope'][name], name)
        self.assertEqual(self.contract['scope']['full_linux_acceptance'], 'HOLD')

    def test_complete_predecessor_inverse_is_byte_identical(self):
        header = ('hia-asm.v1 ' + author.PROFILE + ' selfhost_elf\nexports(' + author.EXPORT + ')\n').encode()
        length = self.contract['predecessor']['retained_bytes']
        retained = self.source[len(header):len(header) + length]
        old_header = ('hia-asm.v1 ' + BASE.PROFILE + ' selfhost_elf\nexports(' + BASE.EXPORT + ')\n').encode()
        restored = retained.replace(('fn ' + author.RETAINED + '(').encode(),
                                    ('fn ' + BASE.EXPORT + '(').encode(), 1)
        self.assertEqual(old_header + restored, BASE.SOURCE.read_bytes())
        self.assertEqual(author.sha(retained), self.contract['predecessor']['retained_sha256'])
        self.assertEqual(re.findall(rb'^import [^\n]+', self.source, re.M),
                         re.findall(rb'^import [^\n]+', BASE.SOURCE.read_bytes(), re.M))
        self.assertEqual(re.findall(rb'^exports\(([^)]+)\)', self.source, re.M), [author.EXPORT.encode()])
        self.assertEqual(len(re.findall(rb'^fn ', self.source, re.M)), 31)

    def test_exact_standalone_component_and_checked_provider_inputs(self):
        component = author.getcwd.SOURCE.read_bytes().split(b'\n', 2)[2]
        self.assertEqual(self.source.count(component), 1)
        self.assertEqual(author.sha(component), self.contract['component']['body_sha256'])
        self.assertTrue(self.contract['component']['all_function_bodies_byte_identical'])
        self.assertEqual(component.count(b'buffer.store('), 2)
        identities = {row['path']: row for row in self.contract['inputs']}
        for relative, digest in author.PINS.items():
            self.assertEqual(identities[relative]['sha256'], digest)
        self.assertNotIn('tools/author_vfs_frame_getcwd.py', identities)
        self.assertNotIn('src/x86_vfs_frame_bridge.hepta', identities)
        self.assertEqual(self.contract['getcwd']['planner_root_bytes'], [64, 65600, 192])
        self.assertEqual(self.contract['getcwd']['transfer_root_bytes'], [192, 65600, 4096])
        self.assertFalse(any(token in author.wrapper_body() for token in
                             (b'x86.', b'buffer.address', b'borrow.address', b'buffer.copy', b'buffer.fill')))

    def test_shapes_precede_every_read_and_write(self):
        valid = support.roots(capacity=0, address=MASK, changes={'cs': 0}, process=(1, 1, 1, 1))
        for selected, expected in enumerate((160, 4096, BASE.CONTEXT_BYTES)):
            for extent in (0, expected - 1, expected + 1):
                with self.subTest(root=selected, extent=extent):
                    before = list(valid)
                    before[selected] = before[selected][:extent].ljust(extent, b'\xa5')
                    outcome = self.walker.run(before)
                    self.assertEqual(outcome['status'], 1)
                    self.assertIsNone(outcome['boundary'])
                    self.assertEqual(outcome['events'], ())
                    self.assert_roots(outcome['after'], before)

    def test_all_process_words_precede_capture_and_capacity(self):
        for selected in range(4):
            for value in (1, 1 << 32, 1 << 63, MASK):
                with self.subTest(word=selected, value=value):
                    process = [0, 0, 0, 0]
                    process[selected] = value
                    before = support.roots(number=(1 << 63) | 79, address=MASK, capacity=0,
                                           changes={'cs': 0}, process=process)
                    outcome = self.walker.run(before)
                    self.assertEqual(outcome['status'], 17)
                    self.assertIsNone(outcome['boundary'])
                    self.assertNotIn('uc_frame_adapter_apply', [name for name, arguments in outcome['calls']])
                    self.assertFalse(any(event[0] == 'write' for event in outcome['events']))
                    self.assert_roots(outcome['after'], before)

    def test_original_adapter_refusals_only_reset_adapter_request(self):
        for register, value, status in (('cs', 0x18, 3), ('ss', 0x10, 3), ('rip', 0, 4),
                                        ('rsp', 0, 4), ('flags', 2, 5), ('rcx', 0, 6), ('r11', 0, 6)):
            with self.subTest(register=register):
                before = support.roots(address=MASK, capacity=0, changes={register: value})
                expected = [bytearray(payload) for payload in before]
                expected[2][BASE.ADAPTER_AT:BASE.ADAPTER_AT + 16] = bytes(16)
                outcome = self.walker.run(before)
                self.assertEqual(outcome['status'], status)
                self.assertIsNone(outcome['boundary'])
                self.assertNotIn((author.EXPORT, 'capacity'), outcome['visits'])
                self.assertNotIn(author.getcwd.EXPORT, [name for name, arguments in outcome['calls']])
                self.assert_roots(outcome['after'], expected)

    def test_legacy_success_preserves_every_other_root_byte(self):
        offsets = (0, 1, 2, 7, 15, 17, 31, 63, 127, 128, 255, 1023, 2047, 2048, 4093, 4094)
        capacities = (2, 3, 4096, 4097, 1 << 32, (1 << 32) + 1, 1 << 63, MASK)
        for index, offset in enumerate(offsets):
            for capacity in capacities:
                with self.subTest(offset=offset, capacity=capacity):
                    number = ((0, 1, 0x80000000, 0xffffffff)[index % 4] << 32) | 79
                    before = support.roots(number, 0x600000 + offset, capacity)
                    result, expected = support.legacy_expected(before)
                    outcome = self.walker.run(before)
                    self.assertEqual((outcome['status'], result), (0, 2))
                    self.assertIsNone(outcome['boundary'])
                    self.assert_roots(outcome['after'], expected)
                    stores = [(event[4], event[5]) for event in outcome['events']
                              if event[0] == 'write' and event[3] == 'user']
                    self.assertEqual(stores, [(offset, 47), (offset + 1, 0)])
                    self.assertEqual(outcome['live_loans'], ())
                    self.assertEqual(support.word(outcome['after'][2], BASE.REQUEST_AT + 32), capacity)
                    self.assertEqual(support.word(outcome['after'][2], BASE.SAVED_AT), number)

    def test_small_capacity_precedes_pointer_classification(self):
        addresses = (0, 1, 0x5fffff, 0x600000, 0x600ffe, 0x600fff, 0x601000,
                     0x40000000, 0x40007fff, 0x40200fff, 0x40240000,
                     0x100600011, 1 << 47, 1 << 63, MASK)
        for capacity in (0, 1):
            for address in addresses:
                for high in (0, 0xffffffff):
                    with self.subTest(address=address, capacity=capacity, high=high):
                        before = support.roots((high << 32) | 79, address, capacity)
                        result, expected = support.legacy_expected(before)
                        outcome = self.walker.run(before)
                        self.assertEqual((outcome['status'], result), (0, -34))
                        self.assertIsNone(outcome['boundary'])
                        self.assertNotIn((author.EXPORT, 'destination'), outcome['visits'])
                        self.assertNotIn(author.getcwd.EXPORT, [name for name, arguments in outcome['calls']])
                        pointer_reads = [arguments for name, arguments in outcome['calls']
                                         if name == 'uc_frame_read_frame' and arguments[-1] == BASE.REQUEST_AT + 24]
                        self.assertEqual(pointer_reads, [])
                        self.assert_roots(outcome['after'], expected)

    def test_incomplete_legacy_interval_has_no_partial_write(self):
        for capacity in (2, (1 << 32) + 1, MASK):
            before = support.roots(address=0x600fff, capacity=capacity)
            result, expected = support.legacy_expected(before)
            outcome = self.walker.run(before)
            self.assertEqual((outcome['status'], result), (0, -14))
            self.assertIsNone(outcome['boundary'])
            self.assert_roots(outcome['after'], expected)

    def test_owned_requests_are_two_bytes_with_full_width_addresses(self):
        addresses = (0x40002000, 0x40002fff, 0x40007fff, 0x40200000, 0x40200fff, 0x4023ffff,
                     0x40000000, 0x40001000, 0x40008000, 0x40240000, 0, 0x5fffff, 0x601000,
                     0x100600011, 0x140200080, 1 << 47, 1 << 63, MASK)
        for index, address in enumerate(addresses):
            for capacity in (2, 1 << 32, 1 << 63, MASK):
                with self.subTest(address=address, capacity=capacity):
                    number = ((0, 0x12345678, 0xffffffff)[index % 3] << 32) | 79
                    before = support.roots(number, address, capacity)
                    expected = support.planner_boundary_expected(before)
                    outcome = self.walker.run(before)
                    self.assertIsNone(outcome['status'])
                    self.assertEqual(outcome['boundary'], dict(function='native_disk_init_usercopy_plan', arguments=(
                        ('context', BASE.PLAN_REQUEST_AT, 64, True), ('context', 0, 65600, True),
                        ('context', BASE.PLAN_AT, 192, False))))
                    self.assert_roots(outcome['after'], expected)
                    self.assertEqual(support.word(outcome['after'][2], BASE.PLAN_REQUEST_AT + 24), address)
                    self.assertEqual(support.word(outcome['after'][2], BASE.PLAN_REQUEST_AT + 32), 2)
                    self.assertEqual(support.word(outcome['after'][2], BASE.REQUEST_AT + 24), address)
                    self.assertEqual(support.word(outcome['after'][2], BASE.REQUEST_AT + 32), capacity)
                    self.assertFalse(any(event[0] == 'write' and event[3] == 'user' for event in outcome['events']))
                    self.assertEqual(len(outcome['live_loans']), 3)

    def test_owned_normalization_is_restored_after_loan_closure(self):
        address = 0x40200fff
        before = support.roots(number=0xffffffff0000004f, address=address, capacity=MASK)
        outcome = self.walker.run(before)
        stores = [arguments[-1] for name, arguments in outcome['calls']
                  if name == 'uc_frame_write_word' and arguments[1] == BASE.REQUEST_AT + 24]
        self.assertEqual(stores, [address, 0x600000, address])
        owner_calls = [arguments for name, arguments in outcome['calls'] if name == author.getcwd.EXPORT]
        self.assertEqual(owner_calls, [(('context', BASE.REQUEST_AT, 128, True),
                                       ('context', BASE.STAGE_AT, 4096, False))])
        self.assert_roots(outcome['after'], support.planner_boundary_expected(before))

    def test_every_other_syscall_reaches_unchanged_predecessor_roots(self):
        numbers = (0, 1, 2, 4, 5, 6, 9, 10, 11, 16, 17, 18, 19, 20, 60, 72, 78, 80,
                   231, 257, 262, 295, 296, 327, 328, 0x4000004f, 0xffffffff)
        for number in numbers:
            for high in (0, 0x12345678, 0xffffffff):
                with self.subTest(number=number, high=high):
                    before = support.roots((high << 32) | number, MASK, 0,
                                           changes={'cs': 0}, process=(1, 2, 3, 4))
                    outcome = self.walker.run(before)
                    self.assertEqual(outcome['boundary'], dict(function=author.RETAINED, arguments=(
                        ('raw', 0, 160, False), ('user', 0, 4096, False),
                        ('context', 0, BASE.CONTEXT_BYTES, False))))
                    self.assert_roots(outcome['after'], before)
                    self.assertEqual(outcome['live_loans'], ())

    def test_planner_error_source_block_preserves_known_full_width_errno(self):
        before = support.planner_boundary_expected(support.roots(address=0x40200017, capacity=MASK))
        for error in (-22, -5, -14, -34, -16, -38, 0, 1, 2, 1 << 63, MASK):
            with self.subTest(error=error):
                outcome = self.walker.run(before, block='plan_error', incoming=('raw', 'context', error & MASK))
                expected = error if error in (-22, -5, -14) else -5
                self.assertEqual(outcome['status'], 0)
                self.assertIsNone(outcome['boundary'])
                self.assert_roots(outcome['after'], support.published(before, expected))

    def test_plan_prefix_source_blocks_require_exactly_two_before_transfer(self):
        initial = support.planner_boundary_expected(support.roots(address=0x40200fff, capacity=MASK))
        for prefix in (0, 1, 2, 3, 4, 4096, 1 << 32, 1 << 63, MASK):
            with self.subTest(prefix=prefix):
                before = [bytearray(payload) for payload in initial]
                before[2][BASE.PLAN_AT + 40:BASE.PLAN_AT + 48] = support.words(prefix)
                outcome = self.walker.run(before, block='complete_plan', incoming=('raw', 'context'))
                if prefix == 2:
                    self.assertIsNone(outcome['status'])
                    self.assertEqual(outcome['boundary'], dict(function='native_disk_init_usercopy', arguments=(
                        ('context', BASE.PLAN_AT, 192, True), ('context', 0, 65600, True),
                        ('context', BASE.STAGE_AT, 4096, False))))
                    self.assert_roots(outcome['after'], before)
                else:
                    self.assertEqual(outcome['status'], 0)
                    self.assertIsNone(outcome['boundary'])
                    self.assert_roots(outcome['after'], support.published(before, -14 if prefix < 2 else -5))

    def test_copy_result_source_block_requires_two_and_preserves_full_roots(self):
        before = support.planner_boundary_expected(support.roots(address=0x40002fff, capacity=MASK))
        for copied in (2, 0, 1, 3, 4096, 1 << 32, 1 << 63, MASK, -5, -14, -16, -22):
            with self.subTest(copied=copied):
                outcome = self.walker.run(before, block='copied', incoming=('raw', 'context', copied & MASK))
                self.assertEqual(outcome['status'], 0)
                self.assertIsNone(outcome['boundary'])
                self.assert_roots(outcome['after'], support.published(before, 2 if copied == 2 else -5))

    def test_binding_rejects_source_mutations(self):
        mutations = [
            mutate_block(self.source, author.EXPORT, 'capacity', b'{"value":2}', b'{"value":1}'),
            mutate_block(self.source, author.EXPORT, 'select', b'{"value":79}', b'{"value":80}'),
            mutate_block(self.source, author.EXPORT, 'plan_request', b'{"value":2}', b'{"value":4096}'),
            support.mutate_function(self.source, author.getcwd.EXPORT,
                                    b'nul:u8 = const() {"value":0}', b'nul:u8 = const() {"value":1}'),
            self.source.replace(b'import native_disk_init_usercopy(readbuf,readbuf,mutbuf)',
                                b'import native_disk_init_usercopy(readbuf,readbuf,readbuf)', 1),
            support.mutate_function(self.source, author.RETAINED,
                                    b'block stopped()\n', b'block stopped_changed()\n'),
        ]
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, self.source)
                with self.assertRaisesRegex(ValueError, 'Candidate source differs'):
                    author.validate(mutated, self.contract)

    def test_binding_rejects_abi_region_and_evidence_mutations(self):
        changes = (('scope', 'runtime_qualified', True), ('scope', 'default_runtime_integrated', True),
                   ('getcwd', 'capacity_less_than_two_errno', -14), ('getcwd', 'result_bytes', 4096),
                   ('getcwd', 'destination_and_capacity_full_width', False))
        for section, field, value in changes:
            mutated = copy.deepcopy(self.contract)
            mutated[section][field] = value
            with self.subTest(section=section, field=field):
                with self.assertRaisesRegex(ValueError, 'Candidate ABI differs'):
                    author.validate(self.source, mutated)
        mutated = copy.deepcopy(self.contract)
        mutated['regions']['stage']['offset'] += 8
        with self.assertRaisesRegex(ValueError, 'Candidate ABI differs'):
            author.validate(self.source, mutated)

    def test_source_oracle_detects_wrong_capacity_and_number_mask(self):
        mutated = mutate_block(self.source, author.EXPORT, 'capacity', b'compare.ge(', b'compare.le(')
        before = support.roots(capacity=MASK)
        observed = support.SourceWalk(mutated).run(before)
        self.assertNotEqual(observed['after'], support.legacy_expected(before)[1])
        mutated = mutate_block(self.source, author.EXPORT, 'select',
                               b'{"value":4294967295}', b'{"value":18446744073709551615}')
        before = support.roots(number=0xffffffff0000004f)
        observed = support.SourceWalk(mutated).run(before)
        self.assertEqual(observed['boundary']['function'], author.RETAINED)
        self.assertNotEqual(observed['after'], support.legacy_expected(before)[1])

    def test_source_oracle_detects_wrong_planner_count_and_unrestored_pointer(self):
        before = support.roots(address=0x40200fff, capacity=MASK)
        expected = support.planner_boundary_expected(before)
        mutated = mutate_block(self.source, author.EXPORT, 'plan_request', b'{"value":2}', b'{"value":4096}')
        observed = support.SourceWalk(mutated).run(before)
        self.assertEqual(support.word(observed['after'][2], BASE.PLAN_REQUEST_AT + 32), 4096)
        self.assertNotEqual(observed['after'], expected)
        wrapper = author.wrapper_body()
        restoration = re.search(rb'^  [^\n]+ = call\(ucb_owned_stage_context,[^,]+,ucb_owned_stage_address\) '
                                 rb'\{"function":"uc_frame_write_word"\}\n', wrapper, re.M)
        self.assertIsNotNone(restoration)
        mutated = support.mutate_function(self.source, author.EXPORT, restoration[0], b'')
        observed = support.SourceWalk(mutated).run(before)
        self.assertEqual(support.word(observed['after'][2], BASE.REQUEST_AT + 24), 0x600000)
        self.assertNotEqual(observed['after'], expected)

    def test_source_oracle_detects_wrong_nul(self):
        mutated = support.mutate_function(self.source, author.getcwd.EXPORT,
                                          b'nul:u8 = const() {"value":0}', b'nul:u8 = const() {"value":1}')
        before = support.roots(address=0x600ffe, capacity=MASK)
        observed = support.SourceWalk(mutated).run(before)
        self.assertEqual(observed['after'][1][-2:], b'/\x01')
        self.assertNotEqual(observed['after'], support.legacy_expected(before)[1])

    def test_missing_and_reordered_loan_end_are_rejected(self):
        wrapper = author.wrapper_body()
        for label in ('legacy', 'owned_stage', 'plan_request', 'transfer'):
            matched = re.search(rb'^block ' + label.encode() + rb'\([^\n]*\n.*?(?=^block |^end\n)',
                                wrapper, re.M | re.S)
            endings = re.findall(rb'^  _ = loan.end\([^\n]+\n', matched[0], re.M)
            self.assertTrue(endings)
            removed = matched[0].replace(endings[0], b'', 1)
            mutated = support.mutate_function(self.source, author.EXPORT, matched[0], removed)
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'loan'):
                support.SourceWalk(mutated)
            if len(endings) > 1:
                reordered = matched[0].replace(b''.join(endings), b''.join(reversed(endings)), 1)
                mutated = support.mutate_function(self.source, author.EXPORT, matched[0], reordered)
                with self.subTest(label=label, order='reversed'), self.assertRaisesRegex(ValueError, 'loan'):
                    support.SourceWalk(mutated)

    def test_overlapping_owned_stage_borrow_is_rejected(self):
        mutated = mutate_block(self.source, author.EXPORT, 'owned_stage',
                               b'{"value":66016}', b'{"value":79312}')
        with self.assertRaisesRegex(ValueError, 'live loan'):
            support.SourceWalk(mutated).run(support.roots(address=0x40200017))

    def test_cli_check_is_read_only_and_optimization_cannot_bypass_checks(self):
        identities = {path: author.sha(path.read_bytes()) for path in (author.SOURCE, author.ABI)}
        completed = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(author.__file__)), '--check'],
                                   cwd=author.ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report['source_sha256'], author.sha(self.source))
        optimized = subprocess.run([sys.executable, '-I', '-S', '-B', '-O', str(Path(author.__file__)), '--check'],
                                   cwd=author.ROOT, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(optimized.returncode, 0)
        self.assertIn('require Python assertions', optimized.stdout + optimized.stderr)
        self.assertEqual(identities, {path: author.sha(path.read_bytes()) for path in identities})


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OwnedGetcwdContractTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(status='PASS' if result.wasSuccessful() else 'FAIL', tests=result.testsRun,
                  failures=len(result.failures), errors=len(result.errors),
                  source_sha256=author.sha(author.SOURCE.read_bytes()),
                  abi_sha256=author.sha(author.ABI.read_bytes()), **support.STATS,
                  complete_root_bytes_compared=COMPARED_BYTES, native_calls=0, privileged_calls=0,
                  guest_executions=0, default_runtime_integrated=False, runtime_qualified=False,
                  external_provider_results_supplied=0,
                  post_provider_block_fixtures_are_offline_only=True)
    print(json.dumps(report, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
