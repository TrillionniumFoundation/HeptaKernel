"""Offline fixed-resident-cwd frame and guest-plan integration checks."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Resident cwd integration requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_newfstatat_support as frames
import test_disk_init_newfstatat_runtime as guest
import test_x86_vfs_newfstatat as component

RAW_NAMES = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8', 'rbp',
             'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax', 'rip', 'cs', 'rflags', 'rsp', 'ss')
SAVED_NAMES = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')


def root_stat_bytes():
    result = bytearray(144)
    for offset, value in ((0, 1), (8, 3), (16, 2), (48, 96), (56, 4096)):
        struct.pack_into('<Q', result, offset, value)
    struct.pack_into('<I', result, 24, 0o40755)
    return bytes(result)


def frame_fixture(**options):
    arguments = dict(name=b'\0', dirfd=-100, flags=0x1000,
                     pointer=0, output=0x600000 + 512)
    arguments.update(options)
    fixture = component.fixture('cwd-frame', 'offline', **arguments)
    packet, user, state = fixture.before
    registers = dict(zip(SAVED_NAMES, struct.unpack('<16Q', packet[:128])))
    registers.update(rip=0x400400, rcx=0x400400, r11=0x202, rflags=0x202,
                     rsp=0x700000, cs=0x43, ss=0x3b)
    raw = struct.pack('<20Q', *(registers[name] for name in RAW_NAMES))
    context = bytearray(b'\xa7' * 13712)
    context[:96] = packet[128:]
    context[4512:13536] = state
    context[13680:] = bytes(32)
    return (raw, user, bytes(context)), registers


class ResidentCwdFrameIntegrationTests(unittest.TestCase):
    def expected_transport(self, before, registers, value, user):
        saved = struct.pack('<16Q', *(registers[name] for name in SAVED_NAMES))
        context = bytearray(before[2])
        context[96:320] = saved + before[2][:96]
        context[13536:13664] = saved
        context[13664:13680] = struct.pack('<QQ', 1, value & component.MASK)
        raw = before[0][:112] + struct.pack('<Q', value & component.MASK) + before[0][120:]
        return raw, user, bytes(context)

    def assert_root_publication(self, before, registers):
        wanted = frames.expected_frame_newfstatat(*before)
        self.assertEqual((wanted['status'], wanted['signed_value']), (0, 0))
        self.assertTrue(wanted['component_invoked'])
        self.assertTrue(wanted['metadata_published'])
        self.assertTrue(wanted['packet_published'])
        self.assertEqual((wanted['inode'], wanted['size']), (3, 96))
        offset = registers['rdx'] - 0x600000
        user = before[1][:offset] + root_stat_bytes() + before[1][offset + 144:]
        self.assertEqual(wanted['after'], self.expected_transport(before, registers, 0, user))
        return wanted

    def test_null_nul_overlap_and_last_output_publish_exact_roots(self):
        cases = (
            dict(pointer=0, output=0x600000),
            dict(pointer=0x600000 + 256, output=0x600000 + 256),
            dict(pointer=0x600000 + 4095, offset=4095, output=0x600000 + 3952),
            dict(dirfd=component.HIGH | 0xffffff9c, nr=component.HIGH | 262,
                 flags=component.HIGH | component.ALLOWED, pointer=0),
        )
        for options in cases:
            with self.subTest(options=options):
                before, registers = frame_fixture(**options)
                self.assert_root_publication(before, registers)

    def test_root_metadata_is_independent_of_file_sizes_fd_capacity_and_pin_epoch(self):
        for mask, shared in ((0, False), (255, False), (255, True)):
            for epoch in (1, 27, (1 << 40) + 3):
                for sizes in ((0, 4096), (4096, 0), (513, 3073)):
                    with self.subTest(mask=mask, shared=shared, epoch=epoch, sizes=sizes):
                        model = component.occupied(mask, shared)
                        for inode, size in zip(model.inodes, sizes):
                            inode[1] = size
                        state = component.state_of(model, epoch=epoch)
                        self.assertTrue(component.graph_valid(state))
                        self.assertTrue(component.pin_valid(state))
                        before, registers = frame_fixture(state=state)
                        self.assert_root_publication(before, registers)

    def test_refusals_publish_errno_without_metadata_or_state_changes(self):
        cases = (
            (dict(flags=0x1001, output=0), -22),
            (dict(flags=0, pointer=0), -14),
            (dict(flags=0, pointer=0x600000 + 256), -2),
            (dict(output=0x600000 + 3953), -14),
            (dict(output=component.HIGH | (0x600000 + 512)), -14),
            (dict(dirfd=-1), -9),
        )
        for options, value in cases:
            with self.subTest(options=options, value=value):
                before, registers = frame_fixture(**options)
                wanted = frames.expected_frame_newfstatat(*before)
                self.assertEqual((wanted['status'], wanted['signed_value']), (0, value))
                self.assertFalse(wanted['metadata_published'])
                self.assertTrue(wanted['packet_published'])
                self.assertEqual(wanted['after'], self.expected_transport(
                    before, registers, value, before[1]))

    def test_cwd_identity_is_not_a_canonical_namespace_inode(self):
        before, registers = frame_fixture(namespace=component.catalog(((3, b'alpha'), (2, b'beta'))))
        wanted = frames.expected_frame_newfstatat(*before)
        self.assertEqual(wanted['signed_value'], -5)
        self.assertFalse(wanted['metadata_published'])
        self.assertEqual(wanted['after'], self.expected_transport(before, registers, -5, before[1]))

    def test_stopped_process_does_not_invoke_the_metadata_component(self):
        before, _registers = frame_fixture()
        stopped = component.with_word(before[2], 13680, 1)
        inputs = before[0], before[1], stopped
        wanted = frames.expected_frame_newfstatat(*inputs)
        self.assertEqual(wanted['status'], 17)
        self.assertFalse(wanted['component_invoked'])
        self.assertFalse(wanted['packet_published'])
        self.assertEqual(wanted['after'], inputs)

    def test_capture_refusal_only_clears_the_adapter_record(self):
        before, _registers = frame_fixture()
        raw = component.with_word(before[0], 128, 0x18)
        wanted = frames.expected_frame_newfstatat(raw, before[1], before[2])
        self.assertEqual(wanted['status'], 3)
        self.assertFalse(wanted['component_invoked'])
        context = before[2][:13664] + bytes(16) + before[2][13680:]
        self.assertEqual(wanted['after'], (raw, before[1], context))

    def test_existing_empty_path_descriptor_route_remains_regular_file(self):
        state = component.state_of(component.occupied(255, True))
        before, registers = frame_fixture(state=state, dirfd=0, flags=component.MASK)
        wanted = frames.expected_frame_newfstatat(*before)
        self.assertEqual(wanted['signed_value'], 0)
        self.assertEqual(wanted['inode'], 1)
        offset = registers['rdx'] - 0x600000
        record = wanted['after'][1][offset:offset + 144]
        self.assertEqual(struct.unpack_from('<I', record, 24)[0], 0o100600)
        self.assertNotEqual(record, root_stat_bytes())
        self.assertEqual(wanted['after'][2][4512:13536], state)


class ResidentCwdGuestPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.preflight = guest.pure_preflight()

    def test_guest_root_record_has_independent_field_widths(self):
        self.assertEqual(guest.resident_cwd_stat(), root_stat_bytes())
        self.assertEqual(len(root_stat_bytes()), 144)

    def test_both_existing_plan_slots_become_bounded_directory_successes(self):
        self.assertEqual(len(self.preflight['variants']), 2)
        for row in self.preflight['variants']:
            with self.subTest(variant=row['variant']):
                self.assertEqual(len(row['plan']), 47)
                self.assertEqual(row['fixed_resident_cwd_requests'], 1)
                self.assertEqual(row['fixed_resident_cwd_stat_hex'], root_stat_bytes().hex())
                self.assertEqual(len({call['label'] for call in row['plan']}), 47)
        self.assertEqual(guest.planned_totals(self.preflight), dict(
            planned_boots=4, planned_captures=188, planned_returns=186,
            planned_newfstatat_requests=106, planned_metadata_requests=132,
            planned_fixed_resident_cwd_requests=4, planned_stat_records=88,
            planned_complete_stat_bytes=12672))

    def test_offline_preflight_does_not_claim_native_or_guest_execution(self):
        self.assertEqual(self.preflight['status'], 'PASS')
        for field in ('native_calls', 'guest_boots', 'generated_programs',
                      'assembler_commands', 'actual_syscalls'):
            self.assertEqual(self.preflight[field], 0)


if __name__ == '__main__':
    unittest.main()
