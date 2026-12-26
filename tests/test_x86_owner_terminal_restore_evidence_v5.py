#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native restore controls; synthetic rows and byte mutations add no guest credit."""
from __future__ import annotations
import copy
from pathlib import Path
import struct
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import x86_owner_terminal_restore_evidence_v5 as e
import x86_owner_terminal_restore_source_v5 as source
from test_x86_owner_terminal_teardown_evidence_v4 import fixture as previous_fixture
from test_x86_owner_current_frame_guest_evidence import render


def fixture():
    rows, points, symbols, final, layout = previous_fixture()
    extra = e.RESTORE_POINTS | {'restore-call', 'restore-unexpected-return'}
    points.update({name: 0x160000 + index * 32 for index, name in enumerate(sorted(extra))})
    symbols.update(task0_stack=symbols['task0_stack_top'] - 16384,
        owner_terminal_v5_restore_frame=0x170010, owner_terminal_control_entry=points['terminal-control'])
    layout['restore'] = dict(caller_call={'return_address': points['restore-unexpected-return']},
                            private_return=points['restore-private-return'])
    idtr = ('IDT=     %016x 00000fff\n' % symbols['idt'] +
            'CCS=0000000000000000 CCD=0000000000000000 CCO=EFLAGS')
    def group(public, frame, flags):
        reserved = public['rsp'] + 8
        public['qemu_lazy_flags'] = idtr
        new = []
        for name, changes in (
            ('restore-body-enter', dict(rsp=reserved - 104, rbp=reserved - 16,
                                        rdi=reserved - 96, rsi=reserved - 80)),
            ('restore-flags-check', dict(rsp=reserved - 720, rbp=reserved - 112,
                rdi=reserved - 96, rsi=reserved - 80, rax=frame, rdx=0, rfl=0x46)),
            ('restore-pivot', dict(rsp=reserved - 720, rbp=reserved - 112,
                rdi=reserved - 96, rsi=reserved - 80, rax=frame, rdx=flags, rfl=2))):
            cpu = dict(public, rip=points[name]); cpu.update(changes)
            new.append(dict(kind='trace', name=name, cpu=cpu))
        return new
    at = next(i for i, row in enumerate(rows) if row.get('name') == 'restore-enter')
    public = rows[at]['cpu']
    public['rsp'] -= 8
    rows[at + 1:at + 1] = group(public, symbols['task0_stack_top'] - 160, 0x202)
    at = next(i for i, row in enumerate(rows) if row.get('name') == 'terminal-control')
    old = rows[at - 1]['cpu']
    reserved, frame = symbols['task0_stack_top'] - 512, symbols['owner_terminal_v5_restore_frame']
    public = dict(old, rip=points['restore-enter'], rsp=reserved - 8, rdi=frame, qemu_lazy_flags=idtr)
    call = dict(public, rip=points['restore-call'], rsp=reserved)
    rows[at:at] = [dict(kind='trace', name='restore-call', cpu=call),
                  dict(kind='trace', name='restore-enter', cpu=public)] + group(public, frame, 2)
    control = next(row['cpu'] for row in rows if row.get('name') == 'terminal-control')
    control.update(e.CANARIES, qemu_lazy_flags=idtr)
    return rows, points, symbols, final, layout


class NativeRestoreReaderControls(unittest.TestCase):
    def setUp(self):
        self.rows, self.points, self.symbols, self.final, self.layout = fixture()

    def observe(self, rows=None):
        return e.execution(render(self.rows if rows is None else rows).encode(),
                           self.points, self.symbols, self.final, self.layout)

    def changed(self, name, field, value, occurrence=0):
        rows = copy.deepcopy(self.rows)
        [row for row in rows if row.get('name') == name][occurrence]['cpu'][field] = value
        return rows

    def reject(self, rows, message):
        with self.assertRaisesRegex(ValueError, message):
            self.observe(rows)

    def test_complete_handoff_preserves_all_frozen_irq_and_terminal_observations(self):
        result = self.observe()
        self.assertEqual(result['irq']['actual_hardware_irqs'], 8)
        self.assertEqual(result['actual_native_sidt_stores'], 4)
        self.assertEqual(result['actual_native_quiet_body_calls'], 9)
        self.assertEqual(result['actual_terminal_native_restore_handoffs'], 1)
        self.assertEqual(result['actual_native_restore_exports'], 2)
        self.assertEqual(result['native_restore_handoff']['retained_call_return_records'], 2)
        self.assertFalse(result['physical_reclamation_claimed'])

    def test_restore_public_argument_and_old_stack_are_exact(self):
        self.reject(self.changed('restore-enter', 'rdi', self.symbols['owner_terminal_v5_restore_frame'] + (1 << 32), 1),
                    'public frame argument')
        self.reject(self.changed('restore-call', 'rsp', self.symbols['owner_terminal_control_stack_top']), 'reservation')
        self.reject(self.changed('restore-enter', 'rsp', self.symbols['task0_stack_top'] - 8, 1), 'private banks')

    def test_private_banks_and_every_native_stack_boundary_are_checked(self):
        for name, field in (('restore-body-enter', 'rdi'), ('restore-body-enter', 'rsi'),
                            ('restore-flags-check', 'rsp'), ('restore-pivot', 'rbp'), ('restore-pivot', 'rax')):
            self.reject(self.changed(name, field, 0, 1), 'banks|private frame')

    def test_every_restored_gpr_is_full_width(self):
        for name, value in e.CANARIES.items():
            self.reject(self.changed('terminal-control', name, value + (1 << 32)), 'complete independent')

    def test_restored_flags_stack_and_instruction_target_are_bound(self):
        self.reject(self.changed('terminal-control', 'rfl', 0x202), 'live IF/DF')
        self.reject(self.changed('terminal-control', 'rsp', self.symbols['task0_stack_top']), 'complete independent')
        self.reject(self.changed('restore-pivot', 'rdx', 0x202, 1), 'checked flags')
        self.reject(self.changed('restore-pivot', 'rdx', 2), 'checked flags')

    def test_live_if_and_paging_checks_cover_native_restore(self):
        self.reject(self.changed('restore-flags-check', 'rfl', 0x246, 1), 'live IF/DF')
        self.reject(self.changed('restore-body-enter', 'cr4', 0x30, 1), 'paging/control')
        self.reject(self.changed('restore-enter', 'qemu_lazy_flags', 'IDT=     0000000000170000 00000fff\n', 1),
                    'loaded IDTR')

    def test_old_pushfq_record_is_observed_before_native_push(self):
        self.reject(self.changed('restore-flags-check', 'rfl', 2, 1), 'PUSHFQ observation')
        self.reject(self.changed('restore-flags-check', 'rdx', 1, 1), 'PUSHFQ observation')

    def test_native_restore_cannot_return_to_either_old_continuation(self):
        for name in ('restore-unexpected-return', 'restore-private-return'):
            rows = copy.deepcopy(self.rows)
            at = next(i for i, row in enumerate(rows) if row.get('name') == 'terminal-control')
            new = copy.deepcopy(rows[at]); new['name'] = name; new['cpu']['rip'] = self.points[name]
            rows.insert(at, new)
            self.reject(rows, 'returned')

    def test_missing_native_or_original_boundaries_are_refused(self):
        for name in ('restore-body-enter', 'restore-flags-check', 'restore-pivot', 'irq-enter', 'idtr-store'):
            rows = copy.deepcopy(self.rows)
            rows.remove(next(row for row in rows if row.get('name') == name))
            with self.assertRaises(ValueError):
                self.observe(rows)

    def test_stopped_native_notifications_receive_zero_execution_credit(self):
        rows = copy.deepcopy(self.rows)
        for name, occurrence in (('restore-body-enter', 0), ('restore-call', 0), ('restore-pivot', 1)):
            row = [row for row in rows if row.get('name') == name][occurrence]
            at = rows.index(row); stopped = copy.deepcopy(row); stopped['stopped_before'] = True
            rows.insert(at, stopped)
        result = self.observe(rows)
        self.assertEqual(result['actual_native_restore_exports'], 2)
        self.assertEqual(result['actual_terminal_native_restore_handoffs'], 1)
        self.assertEqual(len(result['native_restore_unexecuted_notifications']), 3)

    def test_complete_old_stack_accepts_only_eight_exact_native_write_words(self):
        result = self.observe()['native_restore_handoff']
        writes, base = result['expected_old_stack_writes'], self.symbols['task0_stack']
        before = bytes((index * 17 + 3) % 256 for index in range(16392))
        after = bytearray(before)
        for row in writes:
            struct.pack_into('<Q', after, row['address'] - base, row['value'])
        receipt = e.stack_effects(before, bytes(after), base, writes)
        self.assertFalse(receipt['allocation_released'])
        for row in writes:
            changed = bytearray(after); changed[row['address'] - base + 7] ^= 0x80
            with self.assertRaisesRegex(ValueError, 'exact native'):
                e.stack_effects(before, bytes(changed), base, writes)
        for offset in (0, 8, 16384 - 160, 16383, 16384, 16391):
            changed = bytearray(after); changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'exact native'):
                e.stack_effects(before, bytes(changed), base, writes)

    def test_old_return_addresses_are_permanent_full_width_records(self):
        result = self.observe()['native_restore_handoff']
        words = result['expected_old_stack_writes']
        self.assertEqual(words[0]['value'], self.points['restore-unexpected-return'])
        self.assertEqual(words[3]['value'], self.points['restore-private-return'])
        self.assertEqual(words[0]['address'], self.symbols['task0_stack_top'] - 520)
        self.assertEqual(words[3]['address'], self.symbols['task0_stack_top'] - 616)
        changed = copy.deepcopy(words); changed[0]['address'] = self.symbols['task0_stack_top'] - 8
        with self.assertRaisesRegex(ValueError, 'admitted old-stack'):
            e.stack_effects(bytes(16392), bytes(16392), self.symbols['task0_stack'], changed)

    def test_independent_frame_has_complete_160_byte_integer_and_architectural_state(self):
        values = struct.unpack('<20Q', e.restore_frame(self.symbols))
        self.assertEqual(values[:15], tuple(e.CANARIES[name] for name in e.REGISTERS))
        self.assertEqual(values[15:], (self.points['terminal-control'], 24, 2,
                                     self.symbols['owner_terminal_control_stack_top'], 16))

    def test_source_derivation_preserves_complete_frozen_v4(self):
        receipt = source.check(ROOT)
        self.assertTrue(receipt['complete_parent_inverse'])
        self.assertEqual(len(receipt['edits']), 2)
        self.assertEqual(receipt['call_reservation_bytes'], 512)
        self.assertEqual(receipt['retained_call_return_records'], 2)
        with self.assertRaisesRegex(ValueError, 'Qualified v4'):
            source.derive((ROOT / source.PARENT).read_bytes() + b'\n')


if __name__ == '__main__':
    unittest.main()
