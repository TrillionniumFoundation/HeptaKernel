#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cheap regressions for actual HMP descriptor records and strict readback."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_activation_support as activation

# Exact records from a real default-runtime QMP response. Keep the original
# CRLF bytes: read_text() would hide the wire-format failure this test guards.
# These addresses belong to that captured example, not the current build.
RAW_HMP_RECORDS = (
    b'TR =0020 000000000024c000 00000067 00008900 DPL=0 TSS64-avl\r\n'
    b'GDT=     0000000000241000 00000047\r\n'
    b'IDT=     000000000024b000 00000fff\r\n'
)
EXPECTED = dict(idtr_base=0x24b000, idtr_limit=0xfff,
                gdtr_base=0x241000, gdtr_limit=0x47,
                tr_selector=0x20, tr_base=0x24c000,
                tr_limit=0x67, tr_flags=0x8900)
SYMBOLS = dict(idt=0x24b000, gdt=0x241000, tss=0x24c000)


class DescriptorObserverTests(unittest.TestCase):
    def test_exact_raw_qmp_crlf(self):
        self.assertEqual(RAW_HMP_RECORDS.count(b'\r\n'), 3)
        actual = activation.cpu_descriptor_state(RAW_HMP_RECORDS.decode('ascii'))
        self.assertEqual(actual, EXPECTED)
        observed = activation.observe_cpu_tables(actual, SYMBOLS)
        self.assertEqual(observed['actual_cpu_state'], EXPECTED)
        self.assertTrue(observed['idtr_and_tr_observed'])

    def test_line_endings_and_unterminated_last_record(self):
        for newline in (b'\r\n', b'\n', b'\r'):
            raw = RAW_HMP_RECORDS.replace(b'\r\n', newline)
            for final_newline in (True, False):
                candidate = raw if final_newline else raw[:-len(newline)]
                with self.subTest(newline=newline, final_newline=final_newline):
                    self.assertEqual(activation.cpu_descriptor_state(candidate.decode('ascii')), EXPECTED)

    def test_missing_duplicate_and_malformed_records(self):
        for newline in ('\r\n', '\n', '\r'):
            text = RAW_HMP_RECORDS.decode('ascii').replace('\r\n', newline)
            lines = text.splitlines(keepends=True)
            for name in ('IDT', 'GDT', 'TR'):
                line, = [row for row in lines if row.startswith(name)]
                prefix, body = line.rstrip('\r\n').split('=', 1)
                fields = body.split()
                variants = {
                    'missing': ''.join(row for row in lines if row != line),
                    'duplicate': text + line,
                    'split-fields': text.replace(line, prefix + '= ' + fields[0] + newline
                                                 + ' '.join(fields[1:]) + newline),
                    'nonhex-field': text.replace(line, prefix + '= z' + fields[0][1:] + ' '
                                                 + ' '.join(fields[1:]) + newline),
                    'missing-field': text.replace(line, prefix + '= ' + ' '.join(fields[1:]) + newline),
                }
                for mutation, candidate in variants.items():
                    with self.subTest(newline=newline, record=name, mutation=mutation):
                        with self.assertRaises(AssertionError):
                            activation.cpu_descriptor_state(candidate)

    def test_mixed_line_endings_do_not_hide_duplicate(self):
        text = RAW_HMP_RECORDS.decode('ascii')
        for name in ('IDT', 'GDT', 'TR'):
            duplicate, = [line for line in text.splitlines() if line.startswith(name)]
            with self.subTest(record=name):
                with self.assertRaises(AssertionError):
                    activation.cpu_descriptor_state(text + duplicate + '\n')

    def test_every_hardware_field_is_required_to_match(self):
        for name in EXPECTED:
            actual = dict(EXPECTED)
            actual[name] ^= 1
            with self.subTest(field=name):
                with self.assertRaises(AssertionError):
                    activation.observe_cpu_tables(actual, SYMBOLS)

    def test_tr_cache_is_distinct_from_busy_gdt_memory(self):
        actual = dict(EXPECTED, tr_flags=0x8b00)
        with self.assertRaises(AssertionError):
            activation.observe_cpu_tables(actual, SYMBOLS)


if __name__ == '__main__':
    unittest.main()
