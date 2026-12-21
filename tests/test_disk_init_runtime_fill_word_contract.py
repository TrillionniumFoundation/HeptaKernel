"""Offline contracts for disk-init user-page fills and six-word syscall plans."""
from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
with mock.patch('subprocess.Popen', side_effect=AssertionError('offline import attempted a process')):
    import disk_init_runtime_support as support

MASK = (1 << 64) - 1
FIELDS = ('nr', 'rdi', 'rsi', 'rdx', 'r10')
CALL = dict(nr=262, rdi=-100, rsi=0x600000, rdx=0x600080, r10=0)


class FillWordContractTests(unittest.TestCase):
    def setUp(self):
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(mock.patch(
            'subprocess.Popen', side_effect=AssertionError('offline test attempted a process')))
        for target, name in ((support, 'user_program'), (support, 'run_machine'),
                             (support.fixtures, 'command'), (support.runtime, 'build'),
                             (Path, 'write_bytes'), (Path, 'write_text')):
            guard = patches.enter_context(mock.patch.object(
                target, name, side_effect=AssertionError('offline test attempted ' + name)))
            self.addCleanup(guard.assert_not_called)

    def test_legacy_fills_preserve_every_byte(self):
        for fill in (0, 47, 81, 255):
            with self.subTest(fill=fill):
                row = dict(CALL, fill=fill)
                pattern = bytes([fill]) * 8
                word = support.call_fill_word(row)
                self.assertIs(type(word), int)
                self.assertEqual(word.to_bytes(8, 'little'), pattern)
                self.assertEqual(word.to_bytes(8, 'little') * 512, bytes([fill]) * 4096)
                expected = struct.pack('<5Q', *(row[name] & MASK for name in FIELDS)) + pattern
                self.assertEqual(support.syscall_plan_bytes([row]), expected)

    def test_default_stimulus_plans_remain_byte_for_byte_unchanged(self):
        for variant in ('a', 'b'):
            with self.subTest(variant=variant):
                rows = support.stimulus(variant)
                expected = b''.join(
                    struct.pack('<5Q', *(row[name] & MASK for name in FIELDS))
                    + bytes([row['fill']]) * 8 for row in rows)
                self.assertEqual(support.syscall_plan_bytes(rows), expected)
                self.assertEqual(len(expected), len(rows) * 48)

    def test_explicit_unsigned_word_boundaries_without_legacy_fill(self):
        for value, pattern in ((0, b'\0' * 8), (1 << 63, b'\0' * 7 + b'\x80'),
                               (MASK, b'\xff' * 8)):
            with self.subTest(value=value):
                row = dict(CALL, fill_word=value)
                self.assertEqual(support.call_fill_word(row), value)
                encoded = support.syscall_plan_bytes([row])
                self.assertEqual(len(encoded), 48)
                self.assertEqual(encoded[40:], pattern)

    def test_slash_nul_patterns_match_independent_page_bytes(self):
        for value, pattern in ((0x002f2f2f2f2f2f2f, b'///////\0'),
                               (0x000000002f2f2f2f, b'////\0\0\0\0'),
                               (0x2f, b'/\0\0\0\0\0\0\0')):
            with self.subTest(value=value):
                row = dict(CALL, fill_word=value)
                self.assertEqual(support.syscall_plan_bytes([row])[40:], pattern)
                page = support.call_fill_word(row).to_bytes(8, 'little') * 512
                self.assertEqual(page, pattern * 512)
                self.assertEqual(len(page), 4096)
                self.assertEqual(page.split(b'\0', 1)[0], pattern.rstrip(b'\0'))

    def test_explicit_word_overrides_legacy_fill_even_when_zero(self):
        for fill in (0, 47, 81, 255, None, object()):
            for value in (0, MASK, 0x002f2f2f2f2f2f2f):
                with self.subTest(fill=fill, value=value):
                    row = dict(CALL, fill=fill, fill_word=value)
                    self.assertEqual(support.call_fill_word(row), value)
                    self.assertEqual(support.syscall_plan_bytes([row])[40:],
                                     value.to_bytes(8, 'little'))

    def test_rejects_bool_and_non_int_words_without_falling_back(self):
        for value in (True, False, None, 0.0, 47.0, float('inf'), float('nan'),
                      '47', b'/', bytearray(b'/'), [], (), {}, object()):
            with self.subTest(value=repr(value)):
                row = dict(CALL, fill=47, fill_word=value)
                with self.assertRaisesRegex(TypeError, 'fill_word'):
                    support.call_fill_word(row)
                with self.assertRaisesRegex(TypeError, 'fill_word'):
                    support.syscall_plan_bytes([row])

    def test_rejects_integer_coercion_and_int_subclasses(self):
        class Indexable:
            def __index__(self):
                return 47

        class IntegerSubclass(int):
            pass

        for value in (Indexable(), IntegerSubclass(47)):
            with self.subTest(value=type(value).__name__):
                row = dict(CALL, fill=47, fill_word=value)
                with self.assertRaisesRegex(TypeError, 'fill_word'):
                    support.call_fill_word(row)
                with self.assertRaisesRegex(TypeError, 'fill_word'):
                    support.syscall_plan_bytes([row])

    def test_rejects_negative_and_out_of_range_words_without_wrapping(self):
        for value in (-1, -(1 << 64), 1 << 64, (1 << 64) + 47, 1 << 128):
            with self.subTest(value=value):
                row = dict(CALL, fill=47, fill_word=value)
                with self.assertRaisesRegex(ValueError, 'fill_word'):
                    support.call_fill_word(row)
                with self.assertRaisesRegex(ValueError, 'fill_word'):
                    support.syscall_plan_bytes([row])

    def test_mixed_plan_keeps_six_word_order_width_and_argument_wrapping(self):
        rows = [dict(CALL, fill=81), dict(CALL, fill_word=0x002f2f2f2f2f2f2f),
                dict(nr=(1 << 80) + 262, rdi=-100, rsi=0x123456789abcdef0,
                     rdx=0xfedcba9876543210, r10=-1, fill_word=MASK)]
        patterns = (b'Q' * 8, b'///////\0', b'\xff' * 8)
        encoded = support.syscall_plan_bytes(rows)
        self.assertEqual(len(encoded), 3 * 48)
        for index, (row, pattern) in enumerate(zip(rows, patterns)):
            with self.subTest(index=index):
                actual = encoded[index * 48:(index + 1) * 48]
                prefix = struct.pack('<5Q', *(row[name] & MASK for name in FIELDS))
                self.assertEqual(actual, prefix + pattern)
                self.assertEqual(struct.unpack('<6Q', actual),
                                 tuple(row[name] & MASK for name in FIELDS)
                                 + (int.from_bytes(pattern, 'little'),))

    def test_encoding_does_not_mutate_rows_and_accepts_an_iterator(self):
        rows = [dict(CALL, fill=47), dict(CALL, fill_word=0)]
        before = [dict(row) for row in rows]
        self.assertEqual(support.syscall_plan_bytes(iter(rows)), support.syscall_plan_bytes(rows))
        self.assertEqual(rows, before)

    def test_empty_plan_encoding_is_empty(self):
        self.assertEqual(support.syscall_plan_bytes([]), b'')

    def test_absent_fill_fields_keep_the_legacy_key_error(self):
        with self.assertRaises(KeyError):
            support.call_fill_word(dict(CALL))
        with self.assertRaises(KeyError):
            support.syscall_plan_bytes([dict(CALL)])


if __name__ == '__main__':
    unittest.main()
