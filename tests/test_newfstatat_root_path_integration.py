"""Offline all-slash root publication across the frame and guest plan."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path integration requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_newfstatat_support as frames
import test_disk_init_newfstatat_runtime as guest
import test_newfstatat_resident_cwd_integration as cwd
import test_x86_vfs_newfstatat as component


def root_frame(**options):
    arguments = dict(name=b'/\0', pointer=0x600000 + 256, flags=0, dirfd=-1)
    arguments.update(options)
    return cwd.frame_fixture(**arguments)


class RootPathFrameIntegrationTests(unittest.TestCase):
    expected_transport = cwd.ResidentCwdFrameIntegrationTests.expected_transport
    assert_root_publication = cwd.ResidentCwdFrameIntegrationTests.assert_root_publication

    def test_every_captured_all_slash_length_ignores_signed_dirfd(self):
        for length in range(1, 64):
            for descriptor in (-100, -1, 0, 7, 8, 0x7fffffff, component.HIGH | 0x80000000):
                with self.subTest(length=length, descriptor=descriptor):
                    before, registers = root_frame(name=b'/' * length + b'\0', dirfd=descriptor)
                    self.assert_root_publication(before, registers)

    def test_overlap_last_byte_and_high_register_bits_preserve_transport(self):
        cases = (
            dict(output=0x600000 + 256),
            dict(name=b'///\0', offset=4092, pointer=0x600000 + 4092, output=0x600000 + 3952),
            dict(nr=component.HIGH | 262, dirfd=component.HIGH | 0xffffffff,
                 flags=component.HIGH | component.ALLOWED),
        )
        for options in cases:
            with self.subTest(options=options):
                before, registers = root_frame(**options)
                self.assert_root_publication(before, registers)

    def test_full_regular_file_descriptors_and_sizes_do_not_alias_root_inode(self):
        for shared in (False, True):
            for first_size, second_size in ((0, 4096), (4096, 0), (513, 3073)):
                model = component.occupied(255, shared)
                model.inodes[0][1], model.inodes[1][1] = first_size, second_size
                state = component.state_of(model, epoch=(1 << 40) + 9)
                self.assertTrue(component.graph_valid(state) and component.pin_valid(state))
                before, registers = root_frame(state=state, dirfd=0)
                self.assert_root_publication(before, registers)

    def test_refusals_leave_user_and_canonical_state_unchanged(self):
        cases = (
            (dict(flags=1, pointer=0, output=0), -22),
            (dict(output=0x600000 + 3953), -14),
            (dict(output=component.HIGH | (0x600000 + 512)), -14),
            (dict(name=b'/' * 64 + b'\0'), -36),
            (dict(name=b'./\0', dirfd=-100), -95),
            (dict(name=b'/../\0'), -95),
            (dict(name=b'/alpha/\0'), -95),
        )
        for options, value in cases:
            with self.subTest(options=options):
                before, registers = root_frame(**options)
                wanted = frames.expected_frame_newfstatat(*before)
                self.assertEqual((wanted['status'], wanted['signed_value']), (0, value))
                self.assertTrue(wanted['packet_published'])
                self.assertFalse(wanted['metadata_published'])
                self.assertEqual(wanted['after'], self.expected_transport(before, registers, value, before[1]))

    def test_namespace_and_pin_validation_precede_root_publication(self):
        valid = component.state_of(component.occupied(0, False))
        cases = (
            dict(namespace=component.catalog(((3, b'alpha'), (2, b'beta')))),
            dict(state=component.with_word(valid, 8992, 0)),
        )
        for options in cases:
            before, registers = root_frame(output=0, **options)
            wanted = frames.expected_frame_newfstatat(*before)
            self.assertEqual(wanted['signed_value'], -5)
            self.assertFalse(wanted['metadata_published'])
            self.assertEqual(wanted['after'], self.expected_transport(before, registers, -5, before[1]))


class RootPathGuestPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.preflight = guest.pure_preflight(root_paths=True)

    def test_default_plan_bytes_remain_the_published_cwd_plan(self):
        expected = {'a': '3e87be7f78b4128ef8f2cfcb39d56eabcd257c3b92246a5ae4d5f9b7a0c9e339',
                    'b': '7c819e5de2a60598619362dee6e8565bb00ed01766d71061b3634a7930ceeee8'}
        for variant, digest in expected.items():
            encoded = json.dumps(guest.plan(variant), sort_keys=True, separators=(',', ':')).encode()
            self.assertEqual(hashlib.sha256(encoded).hexdigest(), digest)

    def test_root_plan_replaces_only_two_identity_slots_per_variant(self):
        for variant in ('a', 'b'):
            old, selected = guest.plan(variant), guest.plan(variant, root_paths=True)
            self.assertEqual((len(old), len(selected)), (47, 47))
            changed = [(left, right) for left, right in zip(old, selected) if left != right]
            self.assertEqual(len(changed), 2)
            self.assertEqual({left['label'] for left, _right in changed},
                             {'getpid', 'gettid'} if variant == 'a' else {'getpid', 'getpid-high'})
            self.assertTrue(all(right['label'] in guest.ROOT_PATH_LABELS for _left, right in changed))

    def test_root_fill_word_supplies_owned_nul_terminated_slashes(self):
        for variant in ('a', 'b'):
            for call in guest.plan(variant, root_paths=True):
                if call['label'] not in guest.ROOT_PATH_LABELS:
                    continue
                page = call['fill_word'].to_bytes(8, 'little') * 512
                pathname = page[call['rsi'] - 0x600000:]
                length = pathname.index(0)
                self.assertIn(length, (1, 2, 7))
                self.assertEqual(pathname[:length], b'/' * length)

    def test_root_and_cwd_records_have_exact_independent_field_widths(self):
        record = cwd.root_stat_bytes()
        self.assertEqual(guest.resident_cwd_stat(), record)
        self.assertEqual(struct.unpack_from('<I', record, 24)[0], 0o40755)
        for row in self.preflight['variants']:
            self.assertEqual(row['absolute_root_path_requests'], 2)
            self.assertEqual(row['fixed_resident_cwd_requests'], 1)
            self.assertEqual(row['fixed_resident_cwd_stat_hex'], record.hex())

    def test_planned_counts_are_not_execution_credit(self):
        self.assertEqual(guest.planned_totals(self.preflight), dict(
            planned_boots=4, planned_captures=188, planned_returns=186,
            planned_newfstatat_requests=114, planned_metadata_requests=140,
            planned_fixed_resident_cwd_requests=4, planned_absolute_root_path_requests=8,
            planned_stat_records=96, planned_complete_stat_bytes=13824))
        for field in ('native_calls', 'guest_boots', 'generated_programs',
                      'assembler_commands', 'actual_syscalls'):
            self.assertEqual(self.preflight[field], 0)


if __name__ == '__main__':
    unittest.main()
