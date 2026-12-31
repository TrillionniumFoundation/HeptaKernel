#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite source contracts for the new nr78 owner reference.

These are future pure-Python tests, not native observations or original-C
syscall comparisons. Only the focused reference and the selected-image
coordinator fixtures are project imports. Literal LP64 records, complete
authority bytes and complete 4096-byte output owners are the expectations.
Model calls are not counted by this module; the method count is not a call
count. No old owner/stat module, ctypes chain, HIA VM or native harness is
imported. Source preparation does not execute these methods.
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
import unittest
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("nr78 source contracts require unoptimized assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import ext2_dir_fd_stat_owner_legacy_v1_reference as subject
import ext2_dir_legacy_emit_batch_v1_cases as fixtures

MASK = (1 << 64) - 1
CONTEXT_BYTES = 1336192
OUTPUT_BYTES = 4096
AUTHORITY_START, AUTHORITY_END = 128, 18688
STAGE, COORD = 19200, 23296
FILL = b"\xa5" * OUTPUT_BYTES

SOURCE_PINS = {
    "tests/ext2_dir_fd_stat_owner_legacy_v1_reference.py": (
        15395,
        "9f4e4e118d675b86e64e1c9f75936698fc5264d84ad5223312d26421bac1d6c6",
        "8f8246e74cc7e7334033f95df8bad9005f794e51"),
    "tests/ext2_dir_legacy_emit_batch_v1_cases.py": (
        28470,
        "eb439d1bf6384ceac126092ca55bbb9fc92ecf42af79b504408617621481b3f5",
        "cc6ea398c129f07403d1096426e9dfc4e9f9f815"),
}
# Full-function pins were independently compared to the original text before
# this contract was written. The original provider files are NOT imported or
# read at test time, and do not extend the two-module runtime dependency set.
# Eleven owner helpers came from e6d979245b28dafd9730225ac271fe975c337966;
# poison came from 03b8b4d1aec6e6e880d55166cbaa2e36548a13af.
PRESERVED_HELPER_PINS = {
    "poison": (150, "85b19c825c78743c4ce9685bb71cd1ccf7cb18e4fd0662732dacfa2c50af71f4"),
    "get": (69, "9d7594b98135932e46d6a7c94df03164074deede2601a7fc6d7b6ed1afe145ec"),
    "put": (112, "6a28393c034a82f57fb351dd3ec7cdd1f5992b6e3f2f0ffce516c88d3de400e3"),
    "decode": (483, "3fc0116e70a2b245a54047aa381472e7845366524f718476aacc63bd0720ce9f"),
    "encode": (451, "4e0c0fbacbc7b2fd4ec5083c2539ed70c9d730d6a3aab354b5850ebe0efd5882"),
    "valid_state": (1196, "56f7efe5a190fbaabb4b1fc0e37f9e8028c362d9991ce1df065cdedf153d8d5d"),
    "canonical": (1070, "b6bb4902bc3ad325a4a61a24f69b656de2a37067770fb5e34f163ca8f3208c37"),
    "context": (297, "dce5a1aa436866d70c354b66c26d030572d1d20a037c31c039e858a32da7f9c8"),
    "request": (170, "5903e650e9deca0d003e4a6117cf9f89281a9eb43bbf353de455528d884f6bd9"),
    "refresh": (348, "9fdeab9d598f1880d10190664f3b6f2fbe29fb5f52a7f6e79867ecf37fed00e3"),
    "bound": (1011, "2d0b0f3a56192b7e6dab66caf7fddca435672c4c06bc2c4f8f0aa44139dc1b8e"),
    "cursor_commit": (269, "80b246c914d7abb91f691db2d85ebf63ee4b3a0dd434a5f15ae0303cbb17efdb"),
}


def qword(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def patched_qword(raw, offset, value):
    changed = bytearray(raw)
    struct.pack_into("<Q", changed, offset, value)
    return bytes(changed)


def flip_byte(raw, offset):
    changed = bytearray(raw)
    changed[offset] ^= 1
    return bytes(changed)


def literal_record24(inode, cookie, name, dtype):
    """Encode a chosen 24-byte expectation; never calculate record length."""
    if not (type(inode) is int and type(cookie) is int
            and type(name) is bytes and 0 < len(name) <= 4
            and type(dtype) is int and 0 <= dtype <= 255):
        raise ValueError("literal short-record fixture")
    raw = bytearray(b"\xa5" * 24)
    struct.pack_into("<QQH", raw, 0, inode, cookie, 24)
    raw[18:18 + len(name)] = name
    raw[18 + len(name)] = 0
    raw[23] = dtype
    return bytes(raw)


A24 = literal_record24(11, 36, b"a", 8)
B24 = literal_record24(12, 1024, b"b", 4)
A_OUTPUT = A24 + b"\xa5" * 4072
B_OUTPUT = B24 + b"\xa5" * 4072
AB_OUTPUT = A24 + B24 + b"\xa5" * 4048


def literal_authority(before, generation, cursor):
    """The five chosen OFD-zero cells; every other authority byte is literal."""
    expected = bytearray(before[128:18688])
    for absolute, value in (
        (200, generation),
        (1088, generation), (1104, cursor),
        (10080, generation), (10096, cursor),
    ):
        struct.pack_into("<Q", expected, absolute - 128, value)
    return bytes(expected)


def denied(*args, **kwargs):
    raise AssertionError("forbidden reconstruction or provider call")


class LegacyOwnerNr78SourceContracts(unittest.TestCase):
    maxDiff = 1600

    def make(self, identifier, *, directory=None, image=None, owner=None,
             count=24, fd=0, number=78, argument=0, output=FILL):
        if image is None:
            if directory is None:
                directory = fixtures.base_directory()
            image = fixtures.image(directory)
        return subject.case(
            identifier, image, before_context=owner, before_output=output,
            number=number, fd=fd, argument=argument, count=count)

    def call(self, row):
        before = dict(row)
        actual = subject.model(row)
        self.assertEqual(row, before, "the supplied input mapping changed")
        self.assertEqual(set(actual), {
            "return_u64", "image_after", "context_after", "output_after", "facts"})
        self.assertIs(type(actual["return_u64"]), int)
        self.assertGreaterEqual(actual["return_u64"], 0)
        self.assertLessEqual(actual["return_u64"], MASK)
        for name in ("image_after", "context_after", "output_after"):
            self.assertIs(type(actual[name]), bytes)
        self.assertEqual(actual["image_after"], before["image"])
        self.assertEqual(len(actual["context_after"]), len(before["context"]))
        self.assertEqual(len(actual["output_after"]), len(before["output"]))
        return actual

    def outcome(self, row, value, cursor, generation, expected_output, *,
                stage="committed", provider=True):
        actual = self.call(row)
        self.assertEqual(actual["return_u64"], value & MASK)
        self.assertEqual(actual["output_after"], expected_output)
        after = actual["context_after"]
        self.assertEqual(after[:128], row["context"][:128])
        self.assertEqual(after[128:18688],
                         literal_authority(row["context"], generation, cursor))
        self.assertEqual(after[18688:19200], row["context"][18688:19200])
        self.assertEqual(qword(after, 200), generation)
        self.assertEqual(qword(after, 1088), generation)
        self.assertEqual(qword(after, 1104), cursor)
        self.assertEqual(qword(after, 10080), generation)
        self.assertEqual(qword(after, 10096), cursor)
        self.assertEqual(actual["facts"]["stage"], stage)
        self.assertIs(actual["facts"]["provider_called"], provider)
        return actual

    def unchanged(self, row, value, stage):
        actual = self.call(row)
        self.assertEqual(actual["return_u64"], value & MASK)
        self.assertEqual(actual["context_after"], row["context"])
        self.assertEqual(actual["output_after"], row["output"])
        self.assertEqual(actual["facts"]["stage"], stage)
        self.assertIs(actual["facts"]["provider_called"], False)
        return actual

    def test_01_frozen_reference_and_whole_pure_helper_sources(self):
        for path, expected in SOURCE_PINS.items():
            with self.subTest(path=path):
                raw = (ROOT / path).read_bytes()
                actual = (
                    len(raw), hashlib.sha256(raw).hexdigest(),
                    hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                 + b"\0" + raw).hexdigest())
                self.assertEqual(actual, expected)
        raw = (ROOT / "tests/ext2_dir_fd_stat_owner_legacy_v1_reference.py").read_bytes()
        for name, (length, digest) in PRESERVED_HELPER_PINS.items():
            with self.subTest(helper=name):
                marker = ("def " + name + "(").encode("ascii")
                self.assertEqual(raw.count(marker), 1)
                start = raw.index(marker)
                whole = raw[start:start + length]
                self.assertTrue(whole.endswith(b"\n\n"))
                self.assertEqual(hashlib.sha256(whole).hexdigest(), digest)
        text = raw.decode("utf-8")
        project_imports = re.findall(r"^import (ext2_[A-Za-z0-9_]+)(?: as \w+)?$",
                                     text, re.MULTILINE)
        self.assertEqual(project_imports, ["ext2_dir_legacy_emit_batch_v1_cases"])

    def test_02_initial_alias_owner_has_literal_shared_binding(self):
        raw = subject.initial_owner(aliases=(0, 1))
        self.assertEqual(len(raw), 1336192)
        self.assertEqual(raw[128:144], b"DIROFD01" + struct.pack("<Q", 1))
        self.assertEqual(raw[144:192], bytes(48))
        self.assertEqual(struct.unpack_from("<8Q", raw, 192),
                         (2, 101, 1, 2, 1024, 0, 0, 0))
        self.assertEqual(struct.unpack_from("<4Q", raw, 704), (11, 1, 1, 0))
        self.assertEqual(struct.unpack_from("<4Q", raw, 736), (21, 1, 1, 0))
        self.assertEqual(struct.unpack_from("<6Q", raw, 1088),
                         (101, 1, 0, 1, 0, 2))
        self.assertEqual(raw[704:9696], raw[9696:18688])
        self.assertTrue(subject.bound(raw))

    def test_03_capacity_table_uses_literal_lp64_records_and_full_output(self):
        expected = (
            (0, -22, 12, FILL), (23, -22, 12, FILL),
            (24, 24, 36, A_OUTPUT), (47, 24, 36, A_OUTPUT),
            (48, 48, 1024, AB_OUTPUT), (4096, 48, 1024, AB_OUTPUT),
        )
        for count, value, cursor, output in expected:
            with self.subTest(count=count):
                row = self.make("capacity-" + str(count), count=count)
                actual = self.outcome(row, value, cursor, 102, output)
                self.assertEqual(actual["facts"]["generation_before"], 101)
                self.assertEqual(actual["facts"]["generation_after"], 102)
        self.assertEqual(A24, b"\x0b" + bytes(7) + b"\x24" + bytes(7)
                         + b"\x18\x00a\x00\xa5\xa5\xa5\x08")
        self.assertEqual(B24[18:24], b"b\x00\xa5\xa5\xa5\x04")

    def test_04_generation_max_rejects_commit_but_retains_provider_scratch(self):
        for count, provider_return, provider_cursor, staged in (
            (24, 24, 36, A_OUTPUT), (0, -22, 12, FILL),
        ):
            with self.subTest(count=count):
                owner = subject.initial_owner(generation=MASK)
                row = self.make("overflow-" + str(count), owner=owner, count=count)
                actual = self.outcome(row, -75, 0, MASK, FILL,
                                      stage="generation-refusal")
                self.assertEqual(actual["context_after"][128:18688],
                                 row["context"][128:18688])
                self.assertEqual(actual["facts"]["provider_return_u64"],
                                 provider_return & MASK)
                self.assertEqual(actual["facts"]["provider_cursor"], provider_cursor)
                self.assertEqual(actual["context_after"][19200:23296], staged)
                self.assertEqual(qword(actual["context_after"], 23304), provider_cursor)
                self.assertNotEqual(actual["context_after"][19200:],
                                    row["context"][19200:])

    def test_05_generation_max_allows_a_truly_unchanged_cursor(self):
        row = self.make("same-cursor-at-max",
                        owner=subject.initial_owner(cursor=12, generation=MASK),
                        count=0)
        actual = self.outcome(row, -22, 12, MASK, FILL)
        self.assertEqual(actual["facts"]["provider_return_u64"], MASK - 21)
        self.assertEqual(actual["facts"]["generation_before"], MASK)
        self.assertEqual(actual["facts"]["generation_after"], MASK)

    def test_06_all_deleted_eof_commits_exactly_once_at_three_boundaries(self):
        directory = fixtures.directory_block([
            (0, b"/", 255, 12), (0, b"", 0, 1012)])
        for cursor, generation in ((0, 102), (12, 102), (1024, 101)):
            with self.subTest(cursor=cursor):
                row = self.make("deleted-" + str(cursor), directory=directory,
                                owner=subject.initial_owner(cursor=cursor), count=0)
                self.outcome(row, 0, 1024, generation, FILL)
        # EOF must obey the same generation transaction as a positive prefix.
        for cursor, start_generation, value, next_cursor, final_generation, stage in (
            (0, MASK, -75, 0, MASK, "generation-refusal"),
            (1024, MASK, 0, 1024, MASK, "committed"),
            (0, MASK - 1, 0, 1024, MASK, "committed"),
        ):
            with self.subTest(eof_cursor=cursor, generation=start_generation):
                row = self.make(
                    "deleted-eof-generation", directory=directory, count=0,
                    owner=subject.initial_owner(cursor=cursor, generation=start_generation))
                actual = self.outcome(row, value, next_cursor, final_generation,
                                      FILL, stage=stage)
                self.assertEqual(actual["facts"]["provider_return_u64"], 0)
                self.assertEqual(actual["facts"]["provider_cursor"], 1024)
                if value == -75:
                    self.assertEqual(actual["context_after"][128:18688],
                                     row["context"][128:18688])
                    self.assertNotEqual(actual["context_after"][19200:],
                                        row["context"][19200:])

    def test_07_bad_names_precede_capacity_and_preserve_first_live_cookie(self):
        for name in (b"", b"/", b"a\0/b"):
            directory = fixtures.directory_block([
                (0, b"", 0), (11, name, 1), (0, b"tail", 0)])
            for count in (0, 48):
                with self.subTest(name=name, count=count):
                    row = self.make("bad-name", directory=directory, count=count)
                    actual = self.outcome(row, -5, 12, 102, FILL)
                    self.assertEqual(actual["facts"]["provider_cursor"], 12)
                    self.assertEqual(actual["facts"]["provider_return_u64"], MASK - 4)

    def test_08_later_bad_name_returns_only_the_literal_good_prefix(self):
        expected = literal_record24(11, 12, b"ok", 8) + b"\xa5" * 4072
        for name in (b"", b"/", b"a\0/b"):
            with self.subTest(name=name):
                directory = fixtures.directory_block([
                    (11, b"ok", 1), (12, name, 2), (0, b"tail", 0)])
                row = self.make("prefix-then-bad-name", directory=directory, count=4096)
                actual = self.outcome(row, 24, 12, 102, expected)
                self.assertEqual(actual["facts"]["provider_return_u64"], 24)
                self.assertEqual(actual["context_after"][19200:23296], expected)

    def test_09_raw_name_bytes_and_terminal_type_do_not_use_dirent64_layout(self):
        for name in (b"a\0b", b"\xff\xfe"):
            with self.subTest(name=name):
                directory = fixtures.directory_block([
                    (11, name, 1, 12), (0, b"", 0, 1012)])
                expected = literal_record24(11, 1024, name, 8) + b"\xa5" * 4072
                row = self.make("raw-name", directory=directory, count=24)
                self.outcome(row, 24, 1024, 102, expected)
        directory = fixtures.directory_block([(11, b"a", 1, 1024)])
        row = self.make("feature-disabled",
                        image=fixtures.image(directory, feature=0), count=24)
        expected = literal_record24(11, 1024, b"a", 0) + b"\xa5" * 4072
        self.outcome(row, 24, 1024, 102, expected)

    def test_10_number_is_full_width_but_descriptor_and_count_use_low32(self):
        owner = subject.initial_owner(aliases=(0, 1))
        for fd, count, value, cursor, output in (
            (0, 24, 24, 36, A_OUTPUT),
            (0x1234567800000000, 0xffffffff00000018, 24, 36, A_OUTPUT),
            (0xffffffff00000001, 0xfedcba9800000030, 48, 1024, AB_OUTPUT),
        ):
            with self.subTest(fd=fd, count=count):
                row = self.make("widths", owner=owner, fd=fd, count=count,
                                argument=MASK)
                self.outcome(row, value, cursor, 102, output)
                self.assertEqual(qword(row["context"], 24), fd)
                self.assertEqual(qword(row["context"], 40), count)
        row = self.make("not-low32-number", owner=owner,
                        number=0x10000004e, fd=MASK, count=MASK, image=b"")
        self.unchanged(row, -38, "number")
        row = self.make("low32-fd-eight", owner=owner,
                        fd=0x100000008, count=24, image=b"")
        self.unchanged(row, -9, "fd")

    def test_11_shape_and_common_guards_precede_number_without_provider(self):
        owner = subject.initial_owner()
        broken = flip_byte(owner, 128)
        original = fixtures.model
        fixtures.model = denied
        try:
            for row in (
                self.make("short-context", image=b"", owner=owner[:-1],
                          number=79, fd=MASK, count=MASK),
                self.make("short-output", image=b"", owner=broken,
                          output=FILL[:-1], number=79, fd=MASK, count=MASK),
            ):
                with self.subTest(identifier=row["id"]):
                    self.unchanged(row, -22, "shape")
            for number in (78, 79, 217):
                row = self.make("broken-common", image=b"", owner=broken,
                                number=number, fd=MASK, count=MASK)
                self.unchanged(row, -5, "common")
            row = self.make("unknown-before-fd", image=b"", number=79,
                            fd=MASK, count=MASK)
            self.unchanged(row, -38, "number")
        finally:
            fixtures.model = original

    def test_12_descriptor_kind_and_capacity_precede_image_access(self):
        original = fixtures.model
        fixtures.model = denied
        try:
            row = self.make("closed-before-capacity", image=b"",
                            fd=7, count=4097)
            self.unchanged(row, -9, "fd")
            row = self.make("regular-before-capacity", image=b"",
                            owner=subject.initial_owner(kind="regular"), count=4097)
            self.unchanged(row, -20, "kind")
            row = self.make("capacity-before-image", image=b"", count=4097)
            self.unchanged(row, -22, "capacity")
        finally:
            fixtures.model = original
        row = self.make("image-after-admission", image=b"", count=24)
        self.outcome(row, -5, 0, 101, FILL)

    def test_13_late_raw_directory_corruption_precedes_every_possible_prefix(self):
        first = fixtures.base_directory()
        second = fixtures.directory_block([(12, b"z", 2, 1024)])
        broken = bytearray(first + second)
        struct.pack_into("<H", broken, 1028, 0)
        image = fixtures.image(bytes(broken))
        # A malformed second block wins over an in-range nonboundary cursor.
        # A cursor beyond the complete directory length is rejected first.
        for cursor, value in ((0, -5), (1, -5), (2048, -5), (2049, -22)):
            with self.subTest(cursor=cursor):
                owner = subject.initial_owner(cursor=cursor, directory_bytes=2048)
                row = self.make("late-raw-corruption", image=image, owner=owner, count=24)
                actual = self.outcome(row, value, cursor, 101, FILL)
                self.assertEqual(actual["facts"]["provider_return_u64"], value & MASK)
                self.assertEqual(actual["context_after"][19200:23296], FILL)

    def test_14_valid_directory_cursor_boundaries_are_not_rounded(self):
        for cursor, count, value, next_cursor, generation, output in (
            (1, 48, -22, 1, 101, FILL),
            (1023, 48, -22, 1023, 101, FILL),
            (1025, 48, -22, 1025, 101, FILL),
            (24, 0, -22, 36, 102, FILL),
            (24, 24, 24, 1024, 102, B_OUTPUT),
            (1024, 0, 0, 1024, 101, FILL),
        ):
            with self.subTest(cursor=cursor, count=count):
                row = self.make("cursor-boundary",
                                owner=subject.initial_owner(cursor=cursor), count=count)
                self.outcome(row, value, next_cursor, generation, output)

    def test_15_sixty_four_slots_preserve_the_next_live_cookie_and_alias(self):
        rows = [(11, b"x", 1, 12) for _ in range(64)]
        rows += [(0, b"", 0, 12), (11, b"x", 1, 12), (0, b"", 0, 232)]
        directory = fixtures.directory_block(rows)
        cookies = (
            12, 24, 36, 48, 60, 72, 84, 96, 108, 120, 132, 144, 156, 168, 180, 192,
            204, 216, 228, 240, 252, 264, 276, 288, 300, 312, 324, 336, 348, 360,
            372, 384, 396, 408, 420, 432, 444, 456, 468, 480, 492, 504, 516, 528,
            540, 552, 564, 576, 588, 600, 612, 624, 636, 648, 660, 672, 684, 696,
            708, 720, 732, 744, 756, 780,
        )
        expected = b"".join(literal_record24(11, cookie, b"x", 8)
                            for cookie in cookies) + b"\xa5" * 2560
        row = self.make("sixty-four-first", directory=directory,
                        owner=subject.initial_owner(aliases=(0, 1)), count=4096)
        actual = self.outcome(row, 1536, 780, 102, expected)
        self.assertEqual(qword(actual["output_after"], 63 * 24 + 8), 780)
        following = subject.continue_case(
            row, actual["context_after"], actual["output_after"],
            identifier="sixty-fifth-through-alias", count=24, fd=1)
        self.assertTrue(subject.verify_retained_input(
            row, actual, following, count=24, fd=1))
        expected_last = literal_record24(11, 1024, b"x", 8) + expected[24:]
        last = self.outcome(following, 24, 1024, 103, expected_last)
        for offset, value in ((704, 11), (736, 21), (1128, 2)):
            self.assertEqual(qword(last["context_after"], offset), value)

    def test_16_five_calls_carry_the_actual_model_returned_owners(self):
        expected = (
            (0, -22, 12, 102, FILL),
            (24, 24, 36, 103, A_OUTPUT),
            (0, -22, 36, 103, A_OUTPUT),
            (24, 24, 1024, 104, B_OUTPUT),
            (0, 0, 1024, 104, B_OUTPUT),
        )
        row = self.make("carry-0", count=0)
        for index, (count, value, cursor, generation, output) in enumerate(expected):
            with self.subTest(step=index):
                actual = self.outcome(row, value, cursor, generation, output)
                if index + 1 < len(expected):
                    next_count = expected[index + 1][0]
                    following = subject.continue_case(
                        row, actual["context_after"], actual["output_after"],
                        identifier="carry-" + str(index + 1), count=next_count)
                    manual_context = patched_qword(actual["context_after"], 40, next_count)
                    self.assertEqual(following["context"], manual_context)
                    self.assertIs(following["output"], actual["output_after"])
                    self.assertIs(following["image"], row["image"])
                    self.assertTrue(subject.verify_retained_input(
                        row, actual, following, count=next_count))
                    row = following

    def test_17_max_minus_one_history_does_not_reset_authority_or_output(self):
        expected = (
            (0, -22), (24, -75), (0, -22), (24, -75), (0, -22),
        )
        row = self.make("max-carry-0",
                        owner=subject.initial_owner(generation=MASK - 1), count=0)
        first_authority = None
        for index, (count, value) in enumerate(expected):
            with self.subTest(step=index):
                actual = self.outcome(
                    row, value, 12, MASK, FILL,
                    stage="generation-refusal" if value == -75 else "committed")
                if first_authority is None:
                    first_authority = actual["context_after"][128:18688]
                self.assertEqual(actual["context_after"][128:18688], first_authority)
                if value == -75:
                    self.assertEqual(actual["context_after"][19200:23296], A_OUTPUT)
                    self.assertEqual(qword(actual["context_after"], 23304), 36)
                if index + 1 < len(expected):
                    next_count = expected[index + 1][0]
                    following = subject.continue_case(
                        row, actual["context_after"], actual["output_after"],
                        identifier="max-carry-" + str(index + 1), count=next_count)
                    self.assertTrue(subject.verify_retained_input(
                        row, actual, following, count=next_count))
                    row = following

    def test_18_continuation_never_reconstructs_state_or_invokes_a_model(self):
        row = self.make("explicit-carry", owner=subject.initial_owner(aliases=(0, 1)),
                        count=24)
        actual = self.outcome(row, 24, 36, 102, A_OUTPUT)
        names = ("model", "initial_owner", "refresh")
        saved = {name: getattr(subject, name) for name in names}
        saved_provider = fixtures.model
        try:
            for name in names:
                setattr(subject, name, denied)
            fixtures.model = denied
            following = subject.continue_case(
                row, actual["context_after"], actual["output_after"],
                identifier="explicit-carry-next", count=0, fd=1)
            manual_context = patched_qword(
                patched_qword(actual["context_after"], 40, 0), 24, 1)
            self.assertEqual(following["context"], manual_context)
            self.assertIs(following["output"], actual["output_after"])
            self.assertIs(following["image"], row["image"])
            self.assertTrue(subject.verify_retained_input(
                row, actual, following, count=0, fd=1))
        finally:
            fixtures.model = saved_provider
            for name, original in saved.items():
                setattr(subject, name, original)

    def test_19_retained_verifier_rejects_reset_authority_scratch_output_and_image(self):
        row = self.make("retain-proof", count=24)
        actual = self.outcome(row, 24, 36, 102, A_OUTPUT)
        following = subject.continue_case(
            row, actual["context_after"], actual["output_after"],
            identifier="retain-proof-next", count=0)
        replacements = []
        changed = bytearray(following["context"])
        changed[128:18688] = row["context"][128:18688]
        replacements.append(("authority-reset", "context", bytes(changed)))
        changed = bytearray(following["context"])
        changed[19200:] = row["context"][19200:]
        replacements.append(("scratch-reset", "context", bytes(changed)))
        replacements.extend((
            ("output-reset", "output", FILL),
            ("image-change", "image", flip_byte(row["image"], 0)),
            ("header-change", "context", flip_byte(following["context"], 8)),
            ("state-change", "context", flip_byte(following["context"], 1104)),
            ("scratch-byte-change", "context", flip_byte(following["context"], 23424)),
        ))
        for label, key, value in replacements:
            with self.subTest(change=label):
                bad = dict(following)
                bad[key] = value
                self.assertNotEqual(bad, following)
                with self.assertRaisesRegex(ValueError, "actual returned owners"):
                    subject.verify_retained_input(row, actual, bad, count=0)
        bad_result = dict(actual, image_after=flip_byte(row["image"], 1))
        with self.assertRaisesRegex(ValueError, "immutable image"):
            subject.verify_retained_input(row, bad_result, following, count=0)
        self.assertTrue(subject.verify_retained_input(row, actual, following, count=0))

    def test_20_preserved_recognized_syscalls_are_explicitly_outside_this_model(self):
        recognized = (0, 1, 3, 5, 8, 17, 18, 19, 20, 32, 33, 72, 77, 217, 292)
        self.assertEqual(subject.PRESERVED_NUMBERS, frozenset(recognized))
        original = fixtures.model
        fixtures.model = denied
        try:
            for number in recognized:
                with self.subTest(number=number):
                    row = self.make("recognized-out-of-domain", number=number,
                                    image=b"", fd=MASK, count=MASK)
                    before = dict(row)
                    with self.assertRaisesRegex(ValueError, "outside this focused model"):
                        subject.model(row)
                    self.assertEqual(row, before)
            for number in (2, 79, MASK):
                row = self.make("unknown-number", number=number,
                                image=b"", fd=MASK, count=MASK)
                self.unchanged(row, -38, "number")
        finally:
            fixtures.model = original

    def test_21_other_selected_image_geometries_are_not_labeled_kernel_errors(self):
        base = fixtures.image(fixtures.base_directory())
        variants = (
            ("inode-geometry", patched_qword(base, 1024, (64 << 32) | 64)),
            ("two-kib-block", fixtures.patch_word(base, 1048, 1)),
            ("different-group", fixtures.patch_word(base, 2048, 6)),
            ("extra-image-byte", base + b"\0"),
            ("indirect-directory", fixtures.patch_word(base, 5252, 13312)),
        )
        for name, image in variants:
            with self.subTest(geometry=name):
                owner = subject.initial_owner(
                    directory_bytes=13312 if name == "indirect-directory" else 1024)
                row = self.make(name, image=image, owner=owner, count=24)
                before = dict(row)
                with self.assertRaises(ValueError):
                    subject.model(row)
                self.assertEqual(row, before)
        # These are selected corruptions with defined errno expectations,
        # unlike the otherwise unmodeled geometry variants above.
        for name, image, value in (
            ("truncated-volume", base[:-1], -5),
            ("unsupported-feature", fixtures.patch_word(base, 1120, 4), -95),
        ):
            with self.subTest(corruption=name):
                self.outcome(self.make(name, image=image), value, 0, 101, FILL)

    def test_22_exact_input_types_and_retained_extents_are_enforced(self):
        image = fixtures.image(fixtures.base_directory())
        row = self.make("typed-input", image=image, count=24)
        invalid_unsigned = (True, False, 1.0, -1, 1 << 64)
        for field in ("number", "fd", "argument", "count"):
            for value in invalid_unsigned:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        subject.case("bad-control", image, before_output=FILL,
                                     **{field: value})
        for key in ("image", "context", "output"):
            bad = dict(row)
            bad[key] = bytearray(row[key])
            with self.subTest(mutable_owner=key):
                with self.assertRaises(ValueError):
                    subject.model(bad)
        for aliases in ([0], (), (0, 0), (True,), (8,)):
            with self.subTest(aliases=aliases):
                with self.assertRaises(ValueError):
                    subject.initial_owner(aliases=aliases)
        for returned_context, returned_output in (
            (row["context"][:-1], FILL),
            (row["context"], FILL[:-1]),
            (bytearray(row["context"]), FILL),
            (row["context"], bytearray(FILL)),
        ):
            with self.subTest(context_type=type(returned_context).__name__,
                              output_length=len(returned_output)):
                with self.assertRaises(ValueError):
                    subject.continue_case(
                        row, returned_context, returned_output,
                        identifier="bad-returned-extent", count=0)
        for field in ("count", "fd"):
            for value in invalid_unsigned:
                arguments = {"identifier": "bad-retained-control", "count": 0}
                arguments[field] = value
                with self.subTest(retained_field=field, value=value):
                    with self.assertRaises(ValueError):
                        subject.continue_case(
                            row, row["context"], FILL, **arguments)
        self.assertEqual(row["output"], FILL)
        self.assertEqual(qword(row["context"], 40), 24)


if __name__ == "__main__":
    unittest.main(verbosity=2)
