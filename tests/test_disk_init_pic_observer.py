#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regress actual PC/Q35 PIC record shapes and exact independent IMR checks."""
from __future__ import annotations

from hashlib import sha256
import unittest

from disk_init_pic_observer import observe_pic


# Exact legacy records and IOAPIC excerpts from two live QMP/HMP responses.
# PC emitted IOAPIC, pic1, pic0; Q35 emitted pic0, pic1, IOAPIC. Keep CRLF
# because text-mode file reads would normalize the actual response bytes.
PIC0 = b'pic0: irr=01 imr=ff isr=00 hprio=0 irq_base=08 rr_sel=0 elcr=00 fnm=0\r\n'
PIC1 = b'pic1: irr=00 imr=ff isr=00 hprio=0 irq_base=70 rr_sel=0 elcr=0c fnm=0\r\n'
IOAPIC = (b'ioapic0: ver=0x20 id=0x00 sel=0x00\r\n'
          b'  pin 0  0x0000000000010000 dest=0 vec=0   active-hi edge  masked fixed  physical\r\n'
          b'  IRR      (none)\r\n'
          b'  Remote IRR (none)\r\n')
PC = IOAPIC + PIC1 + PIC0
Q35 = PIC0 + PIC1 + IOAPIC
TIMER0 = PIC0.replace(b'imr=ff', b'imr=fe').replace(b'irq_base=08', b'irq_base=20')
TIMER1 = PIC1.replace(b'irq_base=70', b'irq_base=28')


class PICObserverTests(unittest.TestCase):
    def test_actual_pc_q35_order_and_complete_raw_identity(self):
        for board, raw in (('pc', PC), ('q35', Q35)):
            with self.subTest(board=board):
                observed = observe_pic(raw.decode('ascii'))
                self.assertEqual((observed['master_imr'], observed['slave_imr']), (255, 255))
                self.assertEqual(observed['raw_snapshot'].encode('ascii'), raw)
                self.assertEqual(observed['raw_snapshot_bytes'], len(raw))
                self.assertEqual(observed['raw_snapshot_sha256'], sha256(raw).hexdigest())
                self.assertEqual(observed['records']['pic0']['irr'], 1)
                self.assertEqual(observed['records']['pic1']['irq_base'], 0x70)
                self.assertEqual(observed['records']['pic1']['elcr'], 12)
                self.assertFalse(observed['native_result_used'])
                self.assertFalse(observed['pending_irq_state_frozen_or_compared'])

    def test_line_endings_horizontal_whitespace_and_hex_case(self):
        for newline in (b'\n', b'\r\n', b'\r'):
            for sample in (PC, Q35):
                raw = sample.replace(b'\r\n', newline)
                for terminated in (True, False):
                    candidate = raw if terminated else raw[:-len(newline)]
                    with self.subTest(newline=newline, terminated=terminated):
                        observed = observe_pic(candidate.decode('ascii'))
                        self.assertEqual(observed['master_imr'], 255)
                        self.assertEqual(observed['raw_snapshot'].encode('ascii'), candidate)
        padded = (PIC0 + PIC1).decode('ascii').replace(' ', '\t').replace('ff', 'FF')
        padded = '\n'.join(' \t' + line + '\t ' for line in padded.splitlines())
        self.assertEqual(observe_pic(padded)['slave_imr'], 255)

    def test_missing_duplicate_and_unsupported_controller_records(self):
        for raw in (b'', IOAPIC, PIC0, PIC1, PC + PIC0, Q35 + PIC1,
                    PC + PIC0.replace(b'\r\n', b'\n'),
                    Q35 + PIC1.upper().replace(b'\r\n', b'\r'),
                    PC + PIC0.replace(b'pic0:', b'pic2:')):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    observe_pic(raw.decode('ascii'))

    def test_malformed_record_and_imr_never_hidden(self):
        for line in (PIC0, PIC1):
            variants = [
                line.replace(b'imr=ff', b'imr='),
                line.replace(b'imr=ff', b'imr=f'),
                line.replace(b'imr=ff', b'imr=fff'),
                line.replace(b'imr=ff', b'imr=0xff'),
                line.replace(b'imr=ff', b'imr=gg'),
                line.replace(b'imr=ff', b'imr=-1'),
                line.replace(b'imr=ff', b'imr=ffx'),
                line.replace(b'imr=ff', b'imr=ff imr=ff'),
                line.replace(b'imr=ff', b'imr=\r\nff'),
                line.replace(b':', b'', 1),
                line.replace(b'fnm=0', b''),
                line.replace(b'fnm=0', b'fnm=2'),
                line.replace(b'hprio=0', b'hprio=8'),
                line.replace(b'rr_sel=0', b'rr_sel=2'),
                line.replace(b'\r\n', b' unknown=0\r\n'),
            ]
            for malformed in variants:
                for candidate in (PC.replace(line, malformed), PC + malformed):
                    with self.subTest(malformed=malformed, extra=candidate.startswith(PC)):
                        with self.assertRaises(ValueError):
                            observe_pic(candidate.decode('ascii'))

    def test_every_other_imr_value_is_rejected(self):
        for line in (PIC0, PIC1):
            for value in range(255):
                candidate = PC.replace(line, line.replace(b'imr=ff', f'imr={value:02x}'.encode()))
                with self.subTest(controller=line[:4], imr=value):
                    with self.assertRaises(ValueError):
                        observe_pic(candidate.decode('ascii'))

    def test_active_timer_requires_irq0_only_and_both_remapped_vectors(self):
        for raw in (IOAPIC + TIMER1 + TIMER0, TIMER0 + TIMER1 + IOAPIC):
            observed = observe_pic(raw.decode('ascii'), timer_started=True)
            self.assertEqual((observed['master_imr'], observed['slave_imr']), (254, 255))
            self.assertEqual(observed['required_masks'], {'pic0': 254, 'pic1': 255})
            self.assertTrue(observed['timer_vector_bases_compared'])
            self.assertEqual(observed['raw_snapshot_sha256'], sha256(raw).hexdigest())
            with self.assertRaises(ValueError):
                observe_pic(raw.decode('ascii'))
        with self.assertRaises(ValueError):
            observe_pic(PC.decode('ascii'), timer_started=True)
        active = TIMER0 + TIMER1
        for line, correct in ((TIMER0, 254), (TIMER1, 255)):
            for value in range(256):
                if value == correct:
                    continue
                candidate = active.replace(line, line.replace(f'imr={correct:02x}'.encode(), f'imr={value:02x}'.encode()))
                with self.subTest(controller=line[:4], imr=value):
                    with self.assertRaises(ValueError):
                        observe_pic(candidate.decode('ascii'), timer_started=True)
        for line, correct in ((TIMER0, 32), (TIMER1, 40)):
            for value in range(256):
                if value == correct:
                    continue
                candidate = active.replace(line, line.replace(f'irq_base={correct:02x}'.encode(), f'irq_base={value:02x}'.encode()))
                with self.subTest(controller=line[:4], irq_base=value):
                    with self.assertRaises(ValueError):
                        observe_pic(candidate.decode('ascii'), timer_started=True)

    def test_active_profile_preserves_strict_record_and_pending_state_rules(self):
        active = TIMER0 + TIMER1
        for candidate in (TIMER0, TIMER1, active + TIMER0,
                          active + TIMER1.replace(b'pic1:', b'pic2:'),
                          active.replace(b'imr=fe', b'imr=0xfe')):
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    observe_pic(candidate.decode('ascii'), timer_started=True)
        pending = active.replace(b'irr=01', b'irr=81').replace(b'isr=00', b'isr=a5')
        observed = observe_pic(pending.decode('ascii'), timer_started=True)
        self.assertEqual(observed['records']['pic0']['irr'], 0x81)
        self.assertEqual(observed['records']['pic1']['isr'], 0xa5)
        self.assertFalse(observed['pending_irq_state_frozen_or_compared'])
        self.assertFalse(observed['irq_delivery_qualified'])

    def test_other_hardware_state_is_observed_without_frozen_expectations(self):
        candidate = (PIC0 + PIC1).decode('ascii').replace('irr=01', 'irr=a5').replace('isr=00', 'isr=81')
        candidate = candidate.replace('hprio=0', 'hprio=7').replace('rr_sel=0', 'rr_sel=1').replace('fnm=0', 'fnm=1')
        observed = observe_pic(candidate)
        self.assertEqual(observed['records']['pic0']['irr'], 0xa5)
        self.assertEqual(observed['records']['pic1']['isr'], 0x81)
        self.assertEqual(observed['records']['pic0']['hprio'], 7)
        self.assertEqual(observed['records']['pic1']['rr_sel'], 1)
        self.assertEqual(observed['records']['pic0']['fnm'], 1)

    def test_ioapic_or_embedded_text_cannot_supply_missing_legacy_record(self):
        for candidate in (IOAPIC + PIC1, PIC0 + IOAPIC,
                          PIC1 + b'prefix ' + PIC0, PIC0 + b'prefix ' + PIC1):
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    observe_pic(candidate.decode('ascii'))

    def test_raw_string_input_required(self):
        for invalid in (None, b'', {}, 0):
            with self.subTest(value=invalid):
                with self.assertRaises(TypeError):
                    observe_pic(invalid)
        for invalid in (None, 0, 1, 'true', {}):
            with self.subTest(timer_started=invalid):
                with self.assertRaises(TypeError):
                    observe_pic(PC.decode('ascii'), timer_started=invalid)


if __name__ == '__main__':
    unittest.main()
