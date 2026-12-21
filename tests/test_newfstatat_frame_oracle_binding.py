"""Offline binding and fixture-scope checks for the ordinary newfstatat frame."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
import hashlib
from pathlib import Path
import random
import struct
import sys
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frame oracle binding tests require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_newfstatat_support as frames
import test_x86_vfs_newfstatat as component

REVIEWED_ORACLE_SHA256 = '6cb42036a3770d1c3beba25fffb1574b633cce6f7a24fed30fea50b843469ae9'
RAW_NAMES = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8', 'rbp',
             'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax', 'rip', 'cs', 'flags', 'rsp', 'ss')
SAVED_NAMES = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
ADDED_SHAPE_GROUPS = ('cwd-exact-root-shapes', 'root-exact-shapes')
ADDED_NUMBER_CASES = (
    ('cwd-error-precedence', 'number-before-graph'),
    ('root-error-precedence', 'number-before-graph'),
)
SEED = 0x4652414d45


def captured(registers):
    values = dict(registers, rip=0x40000180, rcx=0x40000180,
                  r11=0x202, flags=0x202, rsp=0x40002f80, cs=0x43, ss=0x3b)
    return (struct.pack('<20Q', *(values[name] for name in RAW_NAMES)),
            struct.pack('<16Q', *(values[name] for name in SAVED_NAMES)))


def root_stat_bytes():
    output = bytearray(144)
    for offset, value in ((0, 1), (8, 3), (16, 2), (48, 96), (56, 4096)):
        struct.pack_into('<Q', output, offset, value)
    struct.pack_into('<I', output, 24, 0o40755)
    return bytes(output)


def replace_number(case, number):
    packet = bytearray(case.before[0])
    struct.pack_into('<Q', packet, 0, number)
    return replace(case, before=(bytes(packet), *case.before[1:]))


class FrameOracleBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.selection = {}
        cls.mapped = []
        cls.target = None
        for case in frames.selected_component_cases(cls.selection):
            cls.mapped.append((case.group, case.label, tuple(map(len, case.before)),
                               struct.unpack_from('<Q', case.before[0])[0] & 0xffffffff))
            if (case.group, case.label) == ('dirfd-path-form-order', '-100-2f00'):
                cls.target = case
        cls.added_component_only = [
            case for case in component.cases()
            if case.group in ADDED_SHAPE_GROUPS or (case.group, case.label) in ADDED_NUMBER_CASES
        ]
        cls.oracle_bytes = Path(component.__file__).read_bytes()

    def selected(self, *cases):
        with mock.patch.object(component, 'cases', return_value=iter(cases)):
            return list(frames.selected_component_cases())

    def expected_transport(self, before, value, user):
        registers = dict(zip(RAW_NAMES, struct.unpack('<20Q', before[0])))
        saved = struct.pack('<16Q', *(registers[name] for name in SAVED_NAMES))
        context = bytearray(before[2])
        context[96:320] = saved + before[2][:96]
        context[13536:13664] = saved
        context[13664:13680] = struct.pack('<QQ', 1, value & ((1 << 64) - 1))
        raw = before[0][:112] + struct.pack('<Q', value & ((1 << 64) - 1)) + before[0][120:]
        return raw, user, bytes(context)

    def test_reviewed_oracle_bytes_and_strict_pin_match(self):
        self.assertEqual(hashlib.sha256(self.oracle_bytes).hexdigest(), REVIEWED_ORACLE_SHA256)
        self.assertEqual(frames.ORACLE_SHA256, REVIEWED_ORACLE_SHA256)
        binding = frames._oracle_binding()
        self.assertEqual((binding['bytes'], binding['sha256']), (67080, REVIEWED_ORACLE_SHA256))
        self.assertTrue(binding['native_outputs_not_used'])

    def test_changed_oracle_bytes_are_rejected(self):
        variants = (self.oracle_bytes + b'\n', self.oracle_bytes[:-1],
                    bytes([self.oracle_bytes[0] ^ 1]) + self.oracle_bytes[1:])
        for changed in variants:
            with self.subTest(digest=hashlib.sha256(changed).hexdigest()):
                with mock.patch.object(frames.Path, 'read_bytes', return_value=changed):
                    with self.assertRaises(AssertionError):
                        frames._oracle_binding()

    def test_preview_and_qualifier_reject_tampering_before_cases_or_callback(self):
        execute = mock.Mock()
        with mock.patch.object(frames.Path, 'read_bytes', return_value=self.oracle_bytes + b'\n'):
            with mock.patch.object(component, 'cases') as cases:
                with self.assertRaises(AssertionError):
                    frames.preview(random.Random(SEED), captured)
                with self.assertRaises(AssertionError):
                    frames.qualify_frame_newfstatat(execute, random.Random(SEED), {}, captured)
                cases.assert_not_called()
        execute.assert_not_called()

    def test_added_fourteen_component_only_cases_are_explicit(self):
        self.assertEqual(Counter(case.group for case in self.added_component_only), {
            'cwd-exact-root-shapes': 6,
            'root-exact-shapes': 6,
            'cwd-error-precedence': 1,
            'root-error-precedence': 1,
        })
        mapped_ids = {(group, label) for group, label, _lengths, _number in self.mapped}
        for case in self.added_component_only:
            with self.subTest(group=case.group, label=case.label):
                self.assertNotIn((case.group, case.label), mapped_ids)
                self.assertEqual(self.selected(case), [])
                if case.group in ADDED_SHAPE_GROUPS:
                    self.assertNotEqual(tuple(map(len, case.before)), (224, 4096, 9024))
                    self.assertEqual(case.known_status, -22)
                else:
                    self.assertEqual(struct.unpack_from('<Q', case.before[0])[0] & 0xffffffff, 4)
                    self.assertEqual(case.known_status, -38)

    def test_selection_accounts_for_every_component_case(self):
        selection = self.selection
        self.assertTrue(selection['all_component_cases_classified'])
        self.assertEqual(selection['component_cases_seen'], 14715)
        self.assertEqual(selection['mapped_component_cases'], len(self.mapped))
        self.assertEqual(selection['mapped_component_cases'], sum(selection['mapped_group_counts'].values()))
        self.assertEqual(selection['component_cases_seen'],
                         selection['mapped_component_cases'] + selection['excluded_component_cases'])
        self.assertEqual(selection['excluded_component_cases'],
                         sum(row['count'] for row in selection['exclusions']))
        rows = {row['group']: row for row in selection['exclusions']}
        for group in ADDED_SHAPE_GROUPS:
            self.assertEqual((rows[group]['count'], rows[group]['reason']),
                             (6, 'component-root-shape'))
            self.assertEqual(set(rows[group]['labels']),
                             {'0-223', '0-225', '1-4095', '1-4097', '2-9023', '2-9025'})
        for group, label in ADDED_NUMBER_CASES:
            self.assertEqual((rows[group]['count'], rows[group]['reason'], rows[group]['labels']),
                             (1, 'component-syscall-number', [label]))
        self.assertTrue(all(row['explanation'] for row in rows.values()))

    def test_every_mapped_case_has_exact_shapes_and_nr262(self):
        self.assertGreater(len(self.mapped), 1217)
        for group, label, lengths, number in self.mapped:
            with self.subTest(group=group, label=label):
                self.assertEqual(lengths, (224, 4096, 9024))
                self.assertEqual(number, 262)

    def test_preexisting_component_entry_refusals_remain_classified(self):
        rows = {row['group']: row for row in self.selection['exclusions']}
        shapes = rows['exact-root-shapes']
        self.assertEqual((shapes['count'], shapes['reason']), (15, 'component-root-shape'))
        self.assertEqual(set(shapes['labels']), {
            '0-0', '0-1', '0-127', '0-128', '0-223', '0-225',
            '1-0', '1-1', '1-4095', '1-4097',
            '2-0', '2-1', '2-8992', '2-9023', '2-9025',
        })
        numbers = rows['unsupported-low-number']
        self.assertEqual((numbers['count'], numbers['reason']), (10, 'component-syscall-number'))

    def test_unknown_bad_shapes_fail_before_sampling(self):
        for root in range(3):
            before = list(self.target.before)
            before[root] = before[root][:-1]
            for group, label in (('unreviewed-root-case', str(root)),
                                 ('every-fd-occupancy-and-slot', '2-unreviewed')):
                case = replace(self.target, group=group, label=label, before=tuple(before))
                with self.subTest(root=root, group=group):
                    with self.assertRaisesRegex(AssertionError, 'unclassified component root shape'):
                        self.selected(case)

    def test_unknown_bad_numbers_fail_before_sampling(self):
        for number in (4, 9999, (1 << 32) | 4):
            bad = replace_number(self.target, number)
            for group, label in (('unreviewed-number-case', str(number)),
                                 ('pure-file-histories', 'history-1-unreviewed')):
                case = replace(bad, group=group, label=label, known_status=-38)
                with self.subTest(number=number, group=group):
                    with self.assertRaisesRegex(AssertionError, 'unclassified component syscall number'):
                        self.selected(case)

    def test_unknown_compatible_case_is_retained(self):
        case = replace(self.target, group='new-compatible-group', label='valid-root')
        self.assertEqual(self.selected(case), [case])

    def test_shape_exclusion_requires_exact_label_geometry_and_status(self):
        shape = next(case for case in self.added_component_only
                     if case.group == 'cwd-exact-root-shapes' and case.label == '0-223')
        variants = (
            replace(shape, before=self.target.before),
            replace(shape, label='0-222'),
            replace(shape, known_status=0),
        )
        for case in variants:
            with self.subTest(label=case.label, lengths=tuple(map(len, case.before)),
                              status=case.known_status):
                with self.assertRaises(AssertionError):
                    self.selected(case)

    def test_number_exclusion_requires_reviewed_identity_number_and_status(self):
        number = next(case for case in self.added_component_only
                      if (case.group, case.label) == ADDED_NUMBER_CASES[0])
        variants = (
            replace_number(number, 262),
            replace_number(number, 5),
            replace(number, label='unreviewed-number-before-graph'),
            replace(number, known_status=0),
        )
        for case in variants:
            with self.subTest(label=case.label, status=case.known_status,
                              number=struct.unpack_from('<Q', case.before[0])[0]):
                with self.assertRaises(AssertionError):
                    self.selected(case)

    def test_direct_component_mapping_retains_shape_guard(self):
        shape = next(case for case in self.added_component_only
                     if case.group == 'cwd-exact-root-shapes')
        with self.assertRaises(AssertionError):
            frames._from_component(random.Random(SEED), captured, shape)

    def test_frame_expectation_retains_nr262_guard(self):
        case = frames._from_component(random.Random(SEED), captured, self.target)
        raw = bytearray(case['before'][0])
        struct.pack_into('<Q', raw, 112, 4)
        with self.assertRaisesRegex(AssertionError, 'helper scope is the nr262 attachment'):
            frames.expected_frame_newfstatat(bytes(raw), *case['before'][1:])

    def test_root_fixture_has_independent_stat_fields_and_complete_roots(self):
        self.assertIsNotNone(self.target)
        self.assertEqual((self.target.known_status, self.target.known_inode), (0, 3))
        case = frames._from_component(random.Random(SEED), captured, self.target)
        before = case['before']
        wanted = frames.expected_frame_newfstatat(*before)
        record = root_stat_bytes()
        self.assertEqual(len(record), 144)
        self.assertEqual(struct.unpack_from('<QQQIIIIQqqq', record),
                         (1, 3, 2, 0o40755, 0, 0, 0, 0, 96, 4096, 0))
        self.assertEqual(record[72:], bytes(72))
        expected_user = before[1][:17] + record + before[1][161:]
        self.assertEqual(wanted['after'], self.expected_transport(before, 0, expected_user))
        self.assertEqual((wanted['status'], wanted['signed_value'], wanted['inode'], wanted['size']),
                         (0, 0, 3, 96))
        self.assertTrue(wanted['metadata_published'])
        self.assertEqual(before[1][256:258], b'/\0')
        self.assertEqual(wanted['after'][2][4512:13536], before[2][4512:13536])
        frames._check_known(case, wanted)

    def test_root_output_refusal_preserves_user_and_publishes_full_errno(self):
        packet = bytearray(self.target.before[0])
        struct.pack_into('<Q', packet, 40, 0x600000 + 3953)
        fixture = replace(self.target, before=(bytes(packet), *self.target.before[1:]),
                          known_status=-14, known_inode=None)
        case = frames._from_component(random.Random(SEED), captured, fixture)
        wanted = frames.expected_frame_newfstatat(*case['before'])
        self.assertEqual((wanted['status'], wanted['signed_value']), (0, -14))
        self.assertFalse(wanted['metadata_published'])
        self.assertEqual(wanted['after'],
                         self.expected_transport(case['before'], -14, case['before'][1]))
        frames._check_known(case, wanted)

    def test_known_status_value_and_inode_guards_are_retained(self):
        case = frames._from_component(random.Random(SEED), captured, self.target)
        wanted = frames.expected_frame_newfstatat(*case['before'])
        for field, value in (('known_status', 1), ('known_value', (1 << 64) - 95),
                             ('known_inode', 1)):
            with self.subTest(field=field):
                with self.assertRaises(AssertionError):
                    frames._check_known(dict(case, **{field: value}), wanted)

    def test_preview_binds_and_accounts_without_native_credit(self):
        report = frames.preview(random.Random(SEED), captured)
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual(report['component_oracle']['sha256'], REVIEWED_ORACLE_SHA256)
        self.assertEqual(report['component_selection'], self.selection)
        self.assertEqual(report['planned_frame_cases'], len(self.mapped) + 96)
        self.assertEqual(report['planned_frame_cases'], sum(report['groups'].values()))
        self.assertEqual(report['planned_frame_cases'], sum(report['bridge_status_counts'].values()))
        self.assertEqual(report['expected_complete_root_bytes'],
                         report['planned_frame_cases'] * (160 + 4096 + 13712))
        self.assertEqual(report['metadata_requests'],
                         report['planned_publications'] + report['planned_errno_returns'])
        self.assertTrue({'cwd-flag-forms', 'root-length-dirfd', 'dirfd-path-form-order'}
                        <= report['groups'].keys())
        for name in ('native_calls', 'guest_boots', 'actual_syscalls'):
            self.assertEqual(report[name], 0)
        self.assertFalse(report['runtime_integrated'])


if __name__ == '__main__':
    unittest.main()

