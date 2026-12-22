#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only examples for the independent byte model, with hand-built packets.

These tests do not execute, compile, import, or qualify the proposed HIA source.
They deliberately compare complete roots, including nonzero guard suffixes.
"""

from __future__ import annotations

import struct
import unittest
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Source-only oracle controls require assertions")
sys.path.insert(0, str(Path(__file__).resolve().parent))

from task_wait4_mapped_copyout_oracle import canonical_predecessor, prediction

U64 = (1 << 64) - 1
BASE = 0x40000
MAX_BASE = (1 << 47) - 4096
INPUT_READY = int.from_bytes(b"HIAW4R01", "little")
OUTPUT_READY = int.from_bytes(b"HIAW4C01", "little")
SNAPSHOT = bytes((i * 19 + 7) % 256 for i in range(144))
GUARDS = (b"request-tail-guard", b"work-tail-guard", b"page-tail-guard")


def fixture(disposition=3, *, status_address=BASE + 5, rusage_address=BASE + 101,
            page_base=BASE, header_changes=None):
    normal = disposition == 3
    header = [
        INPUT_READY, 1, 272, disposition, int(disposition != 0),
        29 if normal else ((-10) & U64 if disposition == 2 else 0),
        int(normal), 0x5A00 if normal else 0, 29 if normal else 0,
        int(normal), 11, 9 if normal else 0, int(normal),
        0x8000000000000001 if normal else 0, int(normal), 0,
    ]
    for index, value in (header_changes or {}).items():
        header[index] = value
    packet = struct.pack("<16Q", *header) + (SNAPSHOT if normal else bytes(144))
    request = struct.pack("<4Q", 1, status_address, rusage_address, page_base)
    page = bytes((i * 37 + 11) % 256 for i in range(4096))
    return (
        request + GUARDS[0],
        packet + bytes([0xD3]) * 64 + GUARDS[1],
        page + GUARDS[2],
    )


def changed_word(roots, root_index, byte_offset, value):
    output = list(roots)
    body = bytearray(output[root_index])
    struct.pack_into("<Q", body, byte_offset, value)
    output[root_index] = bytes(body)
    return tuple(output)


class MappedCopyoutByteOracleTests(unittest.TestCase):
    def assert_refused(self, before, lengths=(32, 336, 4096)):
        code, after, info = prediction(before, lengths)
        self.assertEqual(code, (1 << 64) - 22)
        self.assertEqual(after, before)
        self.assertFalse(info["published"])

    def assert_published(self, before, expected_page, *, linux_result=29,
                         disposition=3, present=1, status_written=0, rusage_written=0):
        code, after, info = prediction(before)
        expected_reply = struct.pack(
            "<8Q", OUTPUT_READY, 1, 64, present, linux_result, disposition,
            status_written, rusage_written,
        )
        self.assertEqual(code, 0)
        self.assertEqual(after, (
            before[0], before[1][:272] + expected_reply + before[1][336:], bytes(expected_page)
        ))
        self.assertTrue(info["published"])
        self.assertEqual(info["return_result_present"], bool(present))
        self.assertEqual(info["linux_result_u64"], linux_result)
        self.assertEqual(info["disposition"], disposition)
        self.assertEqual(info["status_written"], bool(status_written))
        self.assertEqual(info["rusage_written"], bool(rusage_written))
        self.assertIsNone(info["private_refusal"])

    def test_two_unaligned_outputs_preserve_every_other_byte(self):
        before = fixture()
        expected = bytearray(before[2])
        expected[5:9] = b"\x00\x5a\x00\x00"
        expected[101:245] = SNAPSHOT
        self.assert_published(before, expected, status_written=1, rusage_written=1)

    def test_null_outputs_are_skipped_and_both_null_ignores_bad_mapping(self):
        for status_address, rusage_address, page_base in (
            (0, 0, U64), (BASE + 1, 0, BASE), (0, BASE + 3, BASE),
        ):
            with self.subTest(status=status_address, rusage=rusage_address):
                before = fixture(status_address=status_address, rusage_address=rusage_address,
                                 page_base=page_base)
                expected = bytearray(before[2])
                if status_address:
                    expected[1:5] = b"\x00\x5a\x00\x00"
                if rusage_address:
                    expected[3:147] = SNAPSHOT
                self.assert_published(before, expected, status_written=int(bool(status_address)),
                                      rusage_written=int(bool(rusage_address)))

    def test_nonchild_ignores_all_numeric_mapping_fields(self):
        for disposition, present, linux_result in ((0, 0, 0), (1, 1, 0), (2, 1, U64 - 9)):
            with self.subTest(disposition=disposition):
                before = fixture(disposition, status_address=U64, rusage_address=1, page_base=U64)
                self.assert_published(before, before[2], linux_result=linux_result,
                                      disposition=disposition, present=present)

    def test_status_range_failure_suppresses_rusage_copy(self):
        for address in (BASE - 1, BASE + 4093, U64):
            with self.subTest(address=address):
                before = fixture(status_address=address, rusage_address=BASE + 32)
                self.assert_published(before, before[2], linux_result=U64 - 13)

    def test_later_rusage_range_failure_retains_completed_status(self):
        for address in (BASE - 1, BASE + 3953, U64):
            for status_address in (0, BASE + 4092):
                with self.subTest(address=address, status=status_address):
                    before = fixture(status_address=status_address, rusage_address=address)
                    expected = bytearray(before[2])
                    if status_address:
                        expected[4092:4096] = b"\x00\x5a\x00\x00"
                    self.assert_published(before, expected, linux_result=U64 - 13,
                                          status_written=int(bool(status_address)))

    def test_overlapping_outputs_keep_rusage_last_and_record_status_stage(self):
        for status_offset, rusage_offset in ((48, 48), (52, 48), (46, 48), (190, 48), (48, 46)):
            with self.subTest(status=status_offset, rusage=rusage_offset):
                before = fixture(status_address=BASE + status_offset,
                                 rusage_address=BASE + rusage_offset)
                expected = bytearray(before[2])
                expected[status_offset:status_offset + 4] = b"\x00\x5a\x00\x00"
                expected[rusage_offset:rusage_offset + 144] = SNAPSHOT
                self.assert_published(before, expected, status_written=1, rusage_written=1)

    def test_whole_ranges_fit_at_last_byte_and_highest_page_base(self):
        for base in (4096, MAX_BASE):
            with self.subTest(base=base):
                before = fixture(status_address=base + 4092, rusage_address=base + 3952, page_base=base)
                expected = bytearray(before[2])
                expected[3952:4096] = SNAPSHOT
                self.assert_published(before, expected, status_written=1, rusage_written=1)

    def test_bad_page_descriptor_is_private_refusal_before_any_store(self):
        for base in (0, 1, BASE + 1, MAX_BASE + 4096, U64):
            for status_address, rusage_address in ((1, 1), (0, 1), (1, 0)):
                with self.subTest(base=base, status=status_address, rusage=rusage_address):
                    before = fixture(status_address=status_address, rusage_address=rusage_address,
                                     page_base=base)
                    self.assert_refused(before)

    def test_request_version_and_full_width_shape_refusals_preserve_roots(self):
        before = fixture()
        for version in (0, 2, (1 << 32) + 1, U64):
            with self.subTest(version=version):
                self.assert_refused(changed_word(before, 0, 0, version))
        for index, size in enumerate((32, 336, 4096)):
            for invalid in (0, 1, size - 1, size + 1, size + (1 << 32), U64):
                with self.subTest(root=index, length=invalid):
                    lengths = [32, 336, 4096]
                    lengths[index] = invalid
                    self.assert_refused(before, lengths)

    def test_complete_normal_header_validation_precedes_status_store(self):
        invalid_words = {
            0: (INPUT_READY ^ 1,), 1: (0, (1 << 32) + 1), 2: (271, (1 << 32) + 272),
            3: (4, (1 << 32) + 3), 4: (0, 2, (1 << 32) + 1), 5: (0, 30, U64),
            6: (0, 2), 7: (1, 0x10000, 1 << 32), 8: (0, 30, 1 << 31),
            9: (0, 2), 10: (0, 9), 11: (0, 11, U64), 12: (0, 2),
            13: (0,), 14: (0, 2), 15: (1, 1 << 32),
        }
        for index, values in invalid_words.items():
            for value in values:
                with self.subTest(word=index, value=value):
                    self.assert_refused(fixture(header_changes={index: value}))
        # Unused destinations must not make the public header optional.
        self.assert_refused(fixture(status_address=0, rusage_address=0, page_base=0,
                                    header_changes={15: 1}))

    def test_nonchild_absent_fields_and_entire_snapshot_must_be_zero(self):
        absent_indices = (6, 7, 8, 9, 11, 12, 13, 14)
        for disposition in (0, 1, 2):
            for index in absent_indices:
                with self.subTest(disposition=disposition, word=index):
                    self.assert_refused(fixture(disposition, header_changes={index: 1}))
            for index, value in ((4, 1 if disposition == 0 else 0), (5, 29), (10, 0), (15, 1)):
                with self.subTest(disposition=disposition, word=index):
                    self.assert_refused(fixture(disposition, header_changes={index: value}))
            for offset in range(128, 272):
                with self.subTest(disposition=disposition, snapshot_offset=offset):
                    before = fixture(disposition)
                    work = bytearray(before[1])
                    work[offset] = 1
                    self.assert_refused((before[0], bytes(work), before[2]))

    def test_valid_extremes_and_nonadjacent_event_epochs_are_accepted(self):
        for pid, status, incarnation, after, event in (
            (1, 0, 1, 2, 1),
            (0x7FFFFFFF, 0xFF00, U64, U64, U64 - 1),
            (29, 0x0100, 1 << 63, U64, 1),
            (29, 0x5A00, 0x8000000000000001, 11, 9),
        ):
            with self.subTest(pid=pid, after=after, event=event):
                before = fixture(status_address=0, rusage_address=0, page_base=0,
                                 header_changes={5: pid, 7: status, 8: pid, 10: after,
                                                 11: event, 13: incarnation})
                self.assertTrue(canonical_predecessor(before[1][:272]))
                self.assert_published(before, before[2], linux_result=pid)
        for disposition in (0, 1, 2):
            for epoch in (1, U64):
                self.assertTrue(canonical_predecessor(fixture(disposition, header_changes={10: epoch})[1][:272]))

    def test_repeated_finalization_keeps_the_predecessor_and_guards_immutable(self):
        before = fixture(status_address=BASE + 48, rusage_address=BASE + 48)
        first_status, first, first_info = prediction(before)
        second_status, second, second_info = prediction(first)
        self.assertEqual((first_status, second_status), (0, 0))
        self.assertEqual(second, first)
        self.assertEqual(first[1][:272], before[1][:272])
        self.assertEqual(first_info, second_info)


if __name__ == "__main__":
    unittest.main()
