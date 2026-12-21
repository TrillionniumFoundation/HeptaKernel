"""Offline checks of the actual getcwd HIA text, ABI and independent fixtures."""
from __future__ import annotations

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_vfs_getcwd as oracle
import vfs_getcwd_support as support

author = support.author


class GetcwdContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = author.SOURCE.read_bytes()
        cls.contract = json.loads(author.ABI.read_bytes())
        cls.walker = support.GetcwdSourceWalk(cls.source)

    def changed_source(self, old, new):
        old, new = old.encode(), new.encode()
        self.assertEqual(self.source.count(old), 1)
        return support.GetcwdSourceWalk(self.source.replace(old, new, 1))

    def assert_differs(self, walker, before):
        observed = walker.run(before)
        expected = oracle.expected(*before)
        self.assertNotEqual((observed['status'], observed['after']), (expected.status, expected.after))

    def test_deterministic_source_and_abi(self):
        source, contract = author.compose()
        self.assertEqual(source, self.source)
        self.assertEqual(author.ABI.read_bytes(), author.encoded(contract))
        self.assertEqual(author.compose(), (source, contract))
        self.assertEqual(contract['source_sha256'], author.sha(source))
        self.assertEqual(contract['shape'], dict(functions=2, blocks=13,
                         operation_and_terminator_lines=64, source_bytes=4137))
        self.assertTrue(support.binding()['complete_recomposition_byte_identical'])

    def test_isolated_entrypoint_works_outside_repository(self):
        result = subprocess.run(
            [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
             'GetcwdContractTests.test_deterministic_source_and_abi'],
            cwd='/', capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Ran 1 test', result.stderr)

    def test_exact_machine_abi_and_roots(self):
        self.assertEqual(self.contract['arguments'], ['saved:readbuf', 'user:mutbuf'])
        self.assertEqual(self.contract['root_bytes'], [128, 4096])
        self.assertEqual(self.contract['machine_arguments'],
                         ['rdi=saved.address', 'rsi=saved.length', 'rdx=user.address', 'rcx=user.length'])
        self.assertEqual(self.contract['register_offsets'], dict(number=0, output=24, size=32))
        self.assertEqual((self.contract['result'], self.contract['effect_mask'],
                          self.contract['scalar_register_words']), ('u64', 14, 4))
        self.assertEqual(self.contract['expected_native_record'],
                         dict(kind=2, parameters=[6, 7], result=1, effects=14,
                              register_words=4, calls=0, contract=1))
        self.assertTrue(self.contract['roots']['saved']['readonly'])
        self.assertFalse(self.contract['roots']['user']['readonly'])
        self.assertEqual(self.contract['roots']['user']['virtual_window'], [0x600000, 0x601000])
        self.assertEqual(self.contract['output']['last_valid_address'], 0x600ffe)
        self.assertEqual(self.contract['size']['bits'], 64)
        self.assertFalse(self.contract['size']['truncated_to_low32'])

    def test_fixed_scope_and_outstanding_integration(self):
        scope = self.contract['scope']
        self.assertEqual(scope['fixed_cwd'], '/')
        self.assertTrue(scope['existing_resident_root'])
        for field in ('process_specific_cwd', 'chdir', 'mounts', 'directory_traversal',
                      'namespace_table', 'inode_slot_storage', 'canonical_vfs_state_argument',
                      'host_pointers_in_hia', 'actual_user_memory_transport',
                      'runtime_integrated', 'kernel_entry', 'privileged_instructions'):
            self.assertFalse(scope[field], field)
        self.assertTrue(self.contract['caller_preconditions']['nonaliasing_roots'])
        self.assertTrue(self.contract['overlap']['no_pathname_input'])
        self.assertEqual(len(self.contract['outstanding_integration']), 5)
        self.assertFalse(self.contract['runtime_qualified'])
        self.assertEqual(self.contract['full_linux_acceptance'], 'HOLD')

    def test_all_fixtures_match_source_and_exact_memory_events(self):
        statuses = Counter()
        groups = Counter()
        maximum_steps = 0
        for case in oracle.cases():
            with self.subTest(group=case.group, label=case.label):
                expected = oracle.expected(*case.before)
                observed = self.walker.run(case.before)
                self.assertEqual(observed['status'], expected.status)
                self.assertEqual(observed['after'], expected.after)
                offsets = []
                if expected.phase != 'roots':
                    offsets.extend(range(8))
                if expected.phase not in ('roots', 'number'):
                    offsets.extend(range(32, 40))
                if expected.phase in ('output', 'publish'):
                    offsets.extend(range(24, 32))
                events = [('read', 'saved', offset, case.before[0][offset]) for offset in offsets]
                if expected.phase == 'publish':
                    output = int.from_bytes(case.before[0][24:32], 'little') - oracle.BASE
                    events.extend((('write', 'user', output, 47), ('write', 'user', output + 1, 0)))
                else:
                    self.assertEqual(observed['after'], case.before)
                self.assertEqual(observed['events'], tuple(events))
                self.assertTrue(observed['canaries_unchanged'])
                self.assertEqual(observed['native_owner_calls'], 0)
                maximum_steps = max(maximum_steps, observed['steps'])
                groups[case.group] += 1
                statuses[str(expected.signed_status)] += 1
        self.assertEqual(dict(groups), oracle.EXPECTED_GROUPS)
        self.assertEqual(dict(statuses), oracle.EXPECTED_STATUSES)
        self.assertEqual(maximum_steps, 395)

    def test_repeated_output_overwrites_only_user_bytes(self):
        for offset in (0, 1, 24, 32, 40, 127, 128, 4094):
            before = (oracle.request(output=oracle.BASE + offset), oracle.DIRTY)
            first = self.walker.run(before)
            second = self.walker.run(first['after'])
            self.assertEqual((first['status'], second['status']), (2, 2))
            self.assertEqual(first['after'], second['after'])
            self.assertEqual(second['after'][0], before[0])
            self.assertEqual(second['events'][-2:],
                             (('write', 'user', offset, 47), ('write', 'user', offset + 1, 0)))

    def test_full_word_syscall_comparison_regression_is_detected(self):
        walker = self.changed_source('number_mask:u64 = const() {"value":4294967295}',
                                     'number_mask:u64 = const() {"value":18446744073709551615}')
        self.assert_differs(walker, (oracle.request(number=0xffffffff0000004f), oracle.DIRTY))

    def test_size_truncation_regression_is_detected(self):
        walker = self.changed_source(
            '  size_sufficient:bool = compare.ge(size_raw,size_minimum)',
            '  size_mask:u64 = const() {"value":4294967295}\n'
            '  size_low:u64 = bit.and(size_raw,size_mask)\n'
            '  size_sufficient:bool = compare.ge(size_low,size_minimum)')
        for size in (1 << 32, (1 << 32) + 1, 1 << 63):
            self.assert_differs(walker, (oracle.request(size=size), oracle.DIRTY))

    def test_pointer_truncation_regression_is_detected(self):
        walker = self.changed_source(
            '  output_raw:u64 = call(address_saved,output_offset) {"function":"getcwd_read_word"}',
            '  output_word:u64 = call(address_saved,output_offset) {"function":"getcwd_read_word"}\n'
            '  output_mask:u64 = const() {"value":4294967295}\n'
            '  output_raw:u64 = bit.and(output_word,output_mask)')
        self.assert_differs(walker, (oracle.request(output=(1 << 32) | oracle.BASE), oracle.DIRTY))

    def test_output_interval_regression_hits_logical_canary_guard(self):
        walker = self.changed_source('output_last:u64 = const() {"value":6295550}',
                                     'output_last:u64 = const() {"value":6295551}')
        with self.assertRaisesRegex(ValueError, 'write outside logical root'):
            walker.run((oracle.request(output=oracle.BASE + 4095), oracle.DIRTY))

    def test_small_size_precedence_regression_is_detected(self):
        walker = self.changed_source('size_minimum:u64 = const() {"value":2}',
                                     'size_minimum:u64 = const() {"value":1}')
        self.assert_differs(walker, (oracle.request(size=1, output=oracle.WORD_MASK), oracle.DIRTY))

    def test_length_and_payload_regressions_are_detected(self):
        for old, new in (
                ('result:u64 = const() {"value":2}', 'result:u64 = const() {"value":1}'),
                ('slash:u8 = const() {"value":47}', 'slash:u8 = const() {"value":92}'),
                ('nul:u8 = const() {"value":0}', 'nul:u8 = const() {"value":1}')):
            self.assert_differs(self.changed_source(old, new), (oracle.request(), oracle.DIRTY))

    def test_root_extent_regressions_are_detected(self):
        saved_walker = self.changed_source('saved_extent:usize = const() {"value":128}',
                                           'saved_extent:usize = const() {"value":129}')
        self.assert_differs(saved_walker, (oracle.request() + b'\x55', oracle.DIRTY))
        user_walker = self.changed_source('user_extent:usize = const() {"value":4096}',
                                          'user_extent:usize = const() {"value":4097}')
        self.assert_differs(user_walker, (oracle.request(), oracle.DIRTY + b'\x55'))

    def test_walker_readonly_range_and_loop_guards(self):
        root = support.ByteRoot('saved', b'\x12\x34', readonly=True)
        with self.assertRaisesRegex(ValueError, 'read-only'):
            root.store(0, 47)
        for offset in (-1, 2):
            with self.assertRaisesRegex(ValueError, 'read outside'):
                root.load(offset)
        self.assertEqual(root.payload(), b'\x12\x34')
        walker = self.changed_source('byte_one:u64 = const() {"value":1}',
                                     'byte_one:u64 = const() {"value":0}')
        with self.assertRaisesRegex(ValueError, 'finite step budget'):
            walker.run((oracle.request(), oracle.DIRTY))

    def test_default_support_and_author_check_do_not_compile_or_write(self):
        with mock.patch.object(support, 'compile_source', side_effect=AssertionError('compile invoked')):
            with mock.patch.object(author, 'write_with_patch', side_effect=AssertionError('write invoked')):
                with redirect_stdout(io.StringIO()) as output:
                    support.main([])
                    author.main(['--check'])
        reports = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([report['status'] for report in reports], ['PASS', 'PASS'])
        self.assertEqual(reports[0]['mode'], 'offline-source-binding')

    def test_author_check_rejects_drift_without_writes(self):
        with mock.patch.object(Path, 'read_bytes', return_value=b'changed'):
            with mock.patch.object(author, 'write_with_patch', side_effect=AssertionError('write invoked')):
                with self.assertRaisesRegex(ValueError, 'differs from deterministic author'):
                    author.main(['--check'])

    def test_compiler_options_require_explicit_complete_mode(self):
        for arguments in (['--views-compiler-dir', '/unused'], ['--output', '/unused'],
                          ['--compile'], ['--compile', '--views-compiler-dir', '/unused']):
            with self.subTest(arguments=arguments):
                with mock.patch.object(support, 'compile_source', side_effect=AssertionError('compile invoked')):
                    with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as rejected:
                        support.main(arguments)
                self.assertEqual(rejected.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
