#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused pure-source contracts for the new resident legacy coordinator.

These tests compute model results only. They do not execute HIA, compile,
decode, load a library, run a subprocess, mount a filesystem or reuse an old
qualification. Hand vectors come from a separately authored literal document.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import ext2_dir_legacy_emit_batch_v1_cases as catalog

HAND_PATH = ROOT / "tests/ext2_dir_legacy_emit_batch_v1_hand_vectors.json"
HAND_IDENTITY = (
    35385,
    "38532cd193fcfc496dfcc789ba21f34bad6bb5f4614ffd443ff8fdfbc3d8d7d1",
    "bcb9f3491a2f1fe1953156261c97ed0afa93e2fd",
)


def read_hand_vectors():
    raw = HAND_PATH.read_bytes()
    actual = (
        len(raw), hashlib.sha256(raw).hexdigest(),
        hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    )
    if actual != HAND_IDENTITY:
        raise ValueError("independent literal hand-vector file changed")
    document = json.loads(raw)
    if document["declared_vector_count"] != 16 or len(document["vectors"]) != 16:
        raise ValueError("independent vector count")
    return document


def literal_directory(spec):
    """Pack supplied fixed fields without walking or computing cookies."""
    raw = bytearray(bytes.fromhex(spec["fill_hex"]) * spec["bytes"])
    rows = list(spec.get("records", []))
    repeated = spec.get("literal_repeated_records")
    if repeated is not None:
        rows += [
            {**{key: value for key, value in repeated.items() if key != "offsets"},
             "offset": offset}
            for offset in repeated["offsets"]
        ]
    for row in rows:
        struct.pack_into("<IHBB", raw, row["offset"], row["inode"],
                         row["rec_len"], row["name_len"], row["file_type"])
        name = bytes.fromhex(row["name_hex"])
        if len(name) != row["name_len"]:
            raise ValueError("literal input name length")
        raw[row["offset"] + 8:row["offset"] + 8 + len(name)] = name
    return bytes(raw)


def literal_image(directory):
    """Independent one-block input packing; no catalog image helper used."""
    if type(directory) is not bytes or len(directory) != 1024:
        raise ValueError("literal image directory extent")
    raw = bytearray(65536)
    for offset, value in (
        (1024, 32), (1028, 64), (1036, 53), (1040, 21),
        (1044, 1), (1048, 0), (1052, 0), (1056, 8192),
        (1060, 8192), (1064, 32), (1096, 0), (1100, 1),
        (1108, 11), (1116, 0), (1120, 2), (1124, 0),
    ):
        struct.pack_into("<I", raw, offset, value)
    for offset, value in ((1080, 0xEF53), (1082, 1), (1112, 128)):
        struct.pack_into("<H", raw, offset, value)
    struct.pack_into("<IIIHHH", raw, 2048, 3, 4, 5, 53, 21, 1)
    raw[12288:13312] = directory
    struct.pack_into("<H", raw, 5248, 0o40755)
    struct.pack_into("<I", raw, 5252, 1024)
    struct.pack_into("<H", raw, 5274, 2)
    struct.pack_into("<I", raw, 5276, 2)
    struct.pack_into("<I", raw, 5288, 12)
    struct.pack_into("<H", raw, 6400, 0o100644)
    struct.pack_into("<I", raw, 6404, 4)
    struct.pack_into("<H", raw, 6426, 1)
    struct.pack_into("<I", raw, 6428, 2)
    struct.pack_into("<I", raw, 6440, 22)
    raw[22528:22532] = b"data"
    for block in (1, 2, 3, 4, 5, 6, 7, 8, 12, 22):
        bit = block - 1
        raw[3072 + bit // 8] |= 1 << (bit % 8)
    raw[4096:4098] = b"\xff\x07"
    return bytes(raw)


def literal_context(cursor, capacity):
    raw = bytearray(b"\xa7" * 1312896)
    struct.pack_into("<3Q", raw, 0, 2, cursor, capacity)
    return bytes(raw)


def literal_expected_output(document, vector, before):
    expected = bytearray(before)
    spec = vector["expected_output"]
    if spec.get("unchanged") is True:
        return before
    if "prefix_record_ids" in spec:
        prefix = b"".join(bytes.fromhex(document["literal_record_hex"][name])
                          for name in spec["prefix_record_ids"])
        expected[:len(prefix)] = prefix
    else:
        fixed = spec["literal_repeated_records"]
        if len(fixed["cookie_u64_values"]) != fixed["record_count"]:
            raise ValueError("literal output row count")
        for index, cookie in enumerate(fixed["cookie_u64_values"]):
            offset = index * fixed["record_stride"]
            struct.pack_into("<QQH", expected, offset, fixed["inode_u64"],
                             cookie, fixed["reclen_u16"])
            name = bytes.fromhex(fixed["name_hex"])
            expected[offset + fixed["name_offset"]:offset + fixed["name_offset"] + len(name)] = name
            expected[offset + fixed["nul_offset"]] = 0
            expected[offset + fixed["dtype_offset"]] = fixed["dtype_u8"]
    for byte_fact in spec.get("decisive_bytes", []):
        value = bytes.fromhex(byte_fact["hex"])
        at = byte_fact["offset"]
        if expected[at:at + len(value)] != value:
            raise ValueError("literal output facts disagree internally")
    return bytes(expected)


class LegacyExt2CoordinatorSourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hand = read_hand_vectors()

    def manual_row(self, vector):
        payload = literal_directory(self.hand["directories"][vector["directory"]])
        return catalog.case(
            vector["id"], raw_image=literal_image(payload),
            before_context=literal_context(vector["initial_cursor"], vector["capacity"]),
            before_output=b"\xa5" * vector["output_bytes"],
        )

    def assert_hand(self, vector, before, observed):
        self.assertIs(type(observed["return_u64"]), int)
        self.assertEqual(observed["return_u64"], int(vector["expected_return_u64"]))
        self.assertEqual(catalog.word(observed["context_after"], 8, 8),
                         vector["expected_public_cursor"])
        self.assertEqual(observed["image_after"], before["image"])
        self.assertEqual(observed["context_after"][:8], before["context"][:8])
        self.assertEqual(observed["context_after"][16:32], before["context"][16:32])
        self.assertEqual(observed["context_after"][120:128], before["context"][120:128])
        self.assertEqual(observed["output_after"],
                         literal_expected_output(self.hand, vector, before["output"]))
        snapshot = vector["expected_snapshot"]
        self.assertEqual(catalog.word(observed["context_after"], 48, 8), snapshot["cursor"])
        self.assertEqual(catalog.word(observed["context_after"], 80, 8), snapshot["count"])
        if "request_words_after" in snapshot:
            self.assertEqual(list(struct.unpack_from("<6Q", observed["context_after"], 40)),
                             snapshot["request_words_after"])
        cookies = snapshot["next_cookies"]
        if cookies is None or not cookies:
            self.assertEqual(observed["context_after"][catalog.SLOTS_OFFSET:],
                             before["context"][catalog.SLOTS_OFFSET:])
        else:
            for index, cookie in enumerate(cookies):
                self.assertEqual(catalog.word(observed["context_after"],
                                              catalog.SLOTS_OFFSET + index * 4128 + 8, 8),
                                 cookie)
            end = catalog.SLOTS_OFFSET + snapshot["count"] * 4128
            self.assertEqual(observed["context_after"][end:], before["context"][end:])
        emitter = vector["expected_emitter_request_words"]
        if emitter is None:
            self.assertEqual(observed["context_after"][88:120], before["context"][88:120])
        else:
            self.assertEqual(list(struct.unpack_from("<4Q", observed["context_after"], 88)),
                             emitter)
        self.assertEqual(observed["facts"]["emitted"],
                         vector["expected_emitted_live_records"])

    def test_pinned_sources(self):
        report = catalog.verify_sources(ROOT)
        self.assertEqual(report["status"], "SOURCE_IDENTITIES_MATCH")
        self.assertEqual(len(report["sources"]), 7)
        self.assertFalse(report["native_or_default_runtime_qualified"])

    def test_manual_vectors_ordinary(self):
        ordinary = [row for row in self.hand["vectors"] if "retained_group" not in row]
        self.assertEqual(len(ordinary), 14)
        for vector in ordinary:
            with self.subTest(id=vector["id"]):
                before = self.manual_row(vector)
                self.assert_hand(vector, before, catalog.model(before))

    def test_manual_retained_two_steps(self):
        vectors = [row for row in self.hand["vectors"] if "retained_group" in row]
        self.assertEqual(len(vectors), 2)
        first = self.manual_row(vectors[0])
        result0 = catalog.model(first)
        self.assert_hand(vectors[0], first, result0)
        next_row = catalog.continue_case(
            first, result0["context_after"], result0["output_after"],
            capacity=vectors[1]["capacity"], identifier=vectors[1]["id"])
        self.assertTrue(catalog.verify_retained_input(first, result0, next_row, 48))
        result1 = catalog.model(next_row)
        self.assert_hand(vectors[1], next_row, result1)
        second_slot = catalog.SLOTS_OFFSET + 4128
        self.assertEqual(result1["context_after"][second_slot:second_slot + 4128],
                         result0["context_after"][second_slot:second_slot + 4128])
        self.assertNotEqual(result1["context_after"][second_slot:second_slot + 32],
                            b"\xa7" * 32)
        self.assertEqual(next_row["output"], result0["output_after"])
        self.assertEqual(next_row["context"][:16], result0["context_after"][:16])
        self.assertEqual(next_row["context"][24:], result0["context_after"][24:])

    def test_image_pack_matches_independent_literal(self):
        payload = literal_directory(self.hand["directories"]["two_live_with_gaps"])
        self.assertEqual(catalog.image(payload), literal_image(payload))
        self.assertEqual(catalog.DATA_BLOCKS[:3], (12, 17, 10))
        two = payload + payload
        packed = catalog.image(two)
        self.assertEqual(packed[12 * 1024:13 * 1024], payload)
        self.assertEqual(packed[17 * 1024:18 * 1024], payload)
        self.assertEqual(catalog.word(packed, 5252, 4), 2048)
        self.assertEqual(catalog.word(packed, 5288, 4), 12)
        self.assertEqual(catalog.word(packed, 5292, 4), 17)

    def test_ordinary_catalog_count_and_unique_ids(self):
        identifiers = []
        for row in catalog.cases():
            identifiers.append(row["id"])
            self.assertEqual(row["entry"], catalog.ENTRY)
            self.assertIsNone(row["original_c"])
        self.assertEqual(len(identifiers), 57)
        self.assertEqual(len(set(identifiers)), 57)

    def test_catalog_model_full_owners_and_limits(self):
        count = 0
        for before in catalog.cases():
            with self.subTest(id=before["id"]):
                result = catalog.model(before)
                self.assertIs(type(result["return_u64"]), int)
                self.assertGreaterEqual(result["return_u64"], 0)
                self.assertLess(result["return_u64"], 1 << 64)
                self.assertEqual(result["image_after"], before["image"])
                self.assertEqual(len(result["context_after"]), len(before["context"]))
                self.assertEqual(len(result["output_after"]), len(before["output"]))
                if len(before["context"]) == 1312896:
                    self.assertEqual(result["context_after"][:8], before["context"][:8])
                    self.assertEqual(result["context_after"][16:32], before["context"][16:32])
                    self.assertEqual(result["context_after"][120:128], before["context"][120:128])
                value = result["return_u64"]
                if value == 0 or value >= (1 << 63):
                    self.assertEqual(result["output_after"], before["output"])
                else:
                    self.assertLessEqual(value, catalog.word(before["context"], 16, 8))
                    self.assertEqual(result["output_after"][value:], before["output"][value:])
                count += 1
        self.assertEqual(count, 57)

    def test_record_lengths_and_raw_type_values(self):
        for length, expected in ((0, 24), (1, 24), (4, 24), (5, 32),
                                 (7, 32), (255, 280)):
            with self.subTest(length=length):
                self.assertEqual(catalog.legacy_record_length(length), expected)
        self.assertEqual(catalog.DTYPES, (0, 8, 4, 2, 6, 1, 12, 10))
        with self.assertRaises(ValueError):
            catalog.directory_block([(True, b"a", 1)])
        with self.assertRaises(ValueError):
            catalog.directory_block([(1, b"a", 1, 0)])

    def test_shape_refuses_before_image(self):
        for length in (0, 31, 1312895, 1312897):
            before = catalog.case(
                "shape", raw_image=b"", before_context=catalog.poison(length),
                before_output=b"do-not-change")
            result = catalog.model(before)
            self.assertEqual(result["return_u64"], 18446744073709551594)
            self.assertEqual(result["context_after"], before["context"])
            self.assertEqual(result["output_after"], before["output"])
            self.assertEqual(result["facts"]["stage"], "shape")
            self.assertIsNone(result["facts"]["linear_bytes"])

    def test_capacity_refusal_before_image(self):
        for capacity in (33, 2147483648, 18446744073709551615):
            before = catalog.case("capacity", raw_image=b"", capacity=capacity,
                                  before_output=b"q" * 32)
            result = catalog.model(before)
            self.assertEqual(result["return_u64"], 18446744073709551594)
            self.assertEqual(result["context_after"], before["context"])
            self.assertEqual(result["facts"]["stage"], "capacity")

    def test_zero_capacity_still_checks_image(self):
        before = catalog.case("empty-image-zero-capacity", raw_image=b"",
                              capacity=0, before_output=b"keep")
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 18446744073709551611)
        self.assertEqual(result["facts"]["stage"], "linear")
        self.assertEqual(result["context_after"][32:40], b"\x02\0\0\0\0\0\0\0")
        self.assertEqual(result["output_after"], b"keep")

    def test_linear_failure_mutates_only_request_word(self):
        before = catalog.case("empty-image", raw_image=b"", capacity=24)
        result = catalog.model(before)
        expected = bytearray(before["context"])
        expected[32:40] = b"\x02\0\0\0\0\0\0\0"
        self.assertEqual(result["return_u64"], 18446744073709551611)
        self.assertEqual(result["context_after"], bytes(expected))
        self.assertEqual(result["output_after"], before["output"])

    def test_complete_preflight_precedes_inrange_cursor(self):
        payload = catalog.base_directory() * 2
        malformed = catalog.patch_word(payload, 1028, 0, 2)
        before = catalog.case("late-bad-then-cursor", malformed, cursor=1, capacity=24)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 18446744073709551611)
        self.assertEqual(catalog.word(result["context_after"], 8, 8), 1)
        self.assertEqual(result["context_after"][128:2176], malformed)
        self.assertEqual(result["context_after"][catalog.SLOTS_OFFSET:],
                         before["context"][catalog.SLOTS_OFFSET:])
        self.assertEqual(result["output_after"], before["output"])

    def test_out_of_range_cursor_precedes_structural_error(self):
        payload = catalog.patch_word(catalog.base_directory(), 4, 0, 2)
        before = catalog.case("outside-before-bad", payload, cursor=1025, capacity=24)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 18446744073709551594)
        self.assertEqual(catalog.word(result["context_after"], 8, 8), 1025)
        self.assertEqual(result["output_after"], before["output"])

    def test_first_negative_commits_first_live(self):
        for capacity in (0, 23):
            before = catalog.case("first-live", catalog.base_directory(), capacity=capacity)
            result = catalog.model(before)
            self.assertEqual(result["return_u64"], 18446744073709551594)
            self.assertEqual(catalog.word(result["context_after"], 8, 8), 12)
            self.assertEqual(catalog.word(result["context_after"], 48, 8), 1024)
            self.assertEqual(list(struct.unpack_from("<4Q", result["context_after"], 88)),
                             [2, 0, 12, capacity])
            self.assertEqual(result["output_after"], before["output"])

    def test_positive_prefix_is_not_snapshot_end(self):
        before = catalog.case("prefix", catalog.base_directory(), capacity=24)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 24)
        self.assertEqual(catalog.word(result["context_after"], 8, 8), 36)
        self.assertEqual(catalog.word(result["context_after"], 48, 8), 1024)
        self.assertEqual(catalog.word(result["output_after"], 8, 8), 36)
        self.assertEqual(result["output_after"][24:], before["output"][24:])


    def test_eof_skips_emitter_and_preserves_unused_slots(self):
        before = catalog.case("eof", catalog.base_directory(), cursor=1024, capacity=0)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 0)
        self.assertEqual(result["facts"]["stage"], "eof")
        self.assertFalse(result["facts"]["legacy_emitter_expected"])
        self.assertEqual(result["context_after"][88:120], before["context"][88:120])
        self.assertEqual(result["context_after"][catalog.SLOTS_OFFSET:],
                         before["context"][catalog.SLOTS_OFFSET:])
        self.assertEqual(result["output_after"], before["output"])

    def test_dtype_feature_and_unknown_value(self):
        directory = catalog.directory_block(
            [(11, bytes([65 + kind]), kind) for kind in range(8)]
            + [(12, b"unknown", 255), (0, b"", 0)])
        for feature in (0, 1):
            before = catalog.case("types", directory, feature=feature)
            result = catalog.model(before)
            self.assertEqual(result["return_u64"], 224)
            for index, dtype in enumerate((0, 8, 4, 2, 6, 1, 12, 10)):
                with self.subTest(feature=feature, record=index):
                    self.assertEqual(result["output_after"][index * 24 + 23],
                                     dtype if feature else 0)
                    self.assertEqual(catalog.word(
                        result["context_after"], catalog.SLOTS_OFFSET + index * 4128 + 20, 4),
                        dtype if feature else 0)
            self.assertEqual(catalog.word(result["output_after"], 192 + 16, 2), 32)
            self.assertEqual(result["output_after"][223], 0)
            self.assertEqual(result["output_after"][224:], before["output"][224:])

    def test_long_raw_name_preserves_padding_and_suffix(self):
        directory = catalog.directory_block(
            [(0, b"", 0), (11, b"L" * 255, 1), (0, b"tail", 0)])
        before = catalog.case("long", directory, capacity=280)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 280)
        self.assertEqual(catalog.word(result["output_after"], 16, 2), 280)
        self.assertEqual(result["output_after"][18:273], b"L" * 255)
        self.assertEqual(result["output_after"][273], 0)
        self.assertEqual(result["output_after"][274:279], before["output"][274:279])
        self.assertEqual(result["output_after"][279], 8)
        self.assertEqual(result["output_after"][280:], before["output"][280:])

    def test_snapshot_limit_uses_next_live_across_deleted_record(self):
        vector = next(row for row in self.hand["vectors"]
                      if row["expected_snapshot"]["count"] == 64)
        before = self.manual_row(vector)
        first = catalog.model(before)
        self.assert_hand(vector, before, first)
        self.assertEqual(first["return_u64"], 1536)
        self.assertEqual(catalog.word(first["context_after"], 8, 8), 780)
        self.assertEqual(catalog.word(first["output_after"], 63 * 24 + 8, 8), 780)
        following = catalog.continue_case(
            before, first["context_after"], first["output_after"],
            capacity=24, identifier="after-sixty-four")
        self.assertTrue(catalog.verify_retained_input(before, first, following, 24))
        second = catalog.model(following)
        self.assertEqual(second["return_u64"], 24)
        self.assertEqual(catalog.word(second["context_after"], 8, 8), 1024)
        self.assertEqual(second["facts"]["snapshot_count"], 1)
        self.assertEqual(second["output_after"][18:20], b"y\0")
        self.assertEqual(second["output_after"][24:], first["output_after"][24:])
        self.assertEqual(second["context_after"][catalog.SLOTS_OFFSET + 4128:],
                         first["context_after"][catalog.SLOTS_OFFSET + 4128:])

    def test_cross_block_cookie_is_next_live_position(self):
        first_block = catalog.directory_block([
            (0, b"", 0, 12), (11, b"a", 1, 12), (0, b"tail", 0, 1000)])
        second_block = catalog.directory_block([
            (0, b"", 0, 12), (12, b"b", 2, 12), (0, b"tail", 0, 1000)])
        before = catalog.case("cross-block", first_block + second_block, capacity=24)
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 24)
        self.assertEqual(catalog.word(result["context_after"], 8, 8), 1036)
        self.assertEqual(catalog.word(result["context_after"], 48, 8), 2048)
        self.assertEqual(catalog.word(result["output_after"], 8, 8), 1036)
        self.assertEqual(result["context_after"][128:2176], first_block + second_block)

    def test_full_width_controls_do_not_alias_low_words(self):
        image = catalog.image(catalog.base_directory())
        inode_row = catalog.case("wide-inode", raw_image=image, inode=(1 << 32) + 2, capacity=24)
        inode_result = catalog.model(inode_row)
        self.assertEqual(inode_result["return_u64"], 18446744073709551611)
        self.assertEqual(catalog.word(inode_result["context_after"], 32, 8), (1 << 32) + 2)
        self.assertEqual(inode_result["output_after"], inode_row["output"])
        cursor_row = catalog.case("wide-cursor", raw_image=image,
                                  cursor=18446744073709551615, capacity=24)
        cursor_result = catalog.model(cursor_row)
        self.assertEqual(cursor_result["return_u64"], 18446744073709551594)
        self.assertEqual(catalog.word(cursor_result["context_after"], 8, 8),
                         18446744073709551615)
        capacity_row = catalog.case("wide-capacity", raw_image=image,
                                    capacity=1 << 32, before_output=b"q" * 32)
        capacity_result = catalog.model(capacity_row)
        self.assertEqual(capacity_result["return_u64"], 18446744073709551594)
        self.assertEqual(capacity_result["context_after"], capacity_row["context"])

    def test_five_step_retained_capacity_retry(self):
        session = catalog.retained_session()
        self.assertEqual(len(session["steps"]), 5)
        self.assertIsNone(session["native_observations"])
        before = session["initial"]
        previous_input = previous_result = None
        for index, step in enumerate(session["steps"]):
            if index:
                before = catalog.continue_case(
                    previous_input, previous_result["context_after"],
                    previous_result["output_after"], capacity=step["capacity"],
                    identifier=step["id"])
                self.assertTrue(catalog.verify_retained_input(
                    previous_input, previous_result, before, step["capacity"]))
                self.assertEqual(before["context"][:16], previous_result["context_after"][:16])
                self.assertEqual(before["context"][24:], previous_result["context_after"][24:])
                self.assertEqual(before["output"], previous_result["output_after"])
                self.assertEqual(step["caller_update"], [16, 8])
            else:
                self.assertIsNone(step["caller_update"])
            result = catalog.model(before)
            with self.subTest(step=index):
                self.assertEqual(result["return_u64"], [18446744073709551594, 24,
                                 18446744073709551594, 24, 0][index])
                self.assertEqual(catalog.word(result["context_after"], 8, 8),
                                 [12, 36, 36, 1024, 1024][index])
                self.assertEqual(result["image_after"], session["initial"]["image"])
            previous_input, previous_result = before, result
        self.assertEqual(previous_result["context_after"][88:120],
                         previous_input["context"][88:120])

    def retained_pair(self):
        before = catalog.case("history-first", catalog.base_directory(), capacity=24,
                              before_output=catalog.poison(113, 0xD3))
        result = catalog.model(before)
        following = catalog.continue_case(
            before, result["context_after"], result["output_after"],
            capacity=48, identifier="history-second")
        return before, result, following

    def test_retained_rejects_cursor_reset(self):
        before, result, following = self.retained_pair()
        changed = dict(following)
        changed["context"] = catalog.patch_word(following["context"], 8, 0, 8)
        with self.assertRaisesRegex(ValueError, "retained input"):
            catalog.verify_retained_input(before, result, changed, 48)

    def test_retained_rejects_scratch_reset(self):
        before, result, following = self.retained_pair()
        changed = dict(following)
        owner = bytearray(following["context"])
        owner[128] ^= 1
        changed["context"] = bytes(owner)
        with self.assertRaisesRegex(ValueError, "retained input"):
            catalog.verify_retained_input(before, result, changed, 48)

    def test_retained_rejects_output_reset(self):
        before, result, following = self.retained_pair()
        changed = dict(following)
        changed["output"] = before["output"]
        self.assertNotEqual(changed["output"], result["output_after"])
        with self.assertRaisesRegex(ValueError, "retained input"):
            catalog.verify_retained_input(before, result, changed, 48)

    def test_retained_rejects_inode_or_image_replacement(self):
        before, result, following = self.retained_pair()
        changed = dict(following)
        changed["context"] = catalog.patch_word(following["context"], 0, 11, 8)
        with self.assertRaisesRegex(ValueError, "retained input"):
            catalog.verify_retained_input(before, result, changed, 48)
        changed = dict(following)
        changed["image"] = b"x" + following["image"][1:]
        with self.assertRaisesRegex(ValueError, "retained input"):
            catalog.verify_retained_input(before, result, changed, 48)
        changed_after = dict(result)
        changed_after["image_after"] = b"x" + result["image_after"][1:]
        with self.assertRaisesRegex(ValueError, "immutable image"):
            catalog.verify_retained_input(before, changed_after, following, 48)

    def test_continuation_never_recomputes_model(self):
        before, result, following = self.retained_pair()
        actual_model = catalog.model

        def forbidden_model(*args, **kwargs):
            raise AssertionError("continuation consulted model")

        catalog.model = forbidden_model
        try:
            rebuilt = catalog.continue_case(
                before, result["context_after"], result["output_after"],
                capacity=48, identifier="history-second")
            self.assertEqual(rebuilt, following)
            self.assertTrue(catalog.verify_retained_input(before, result, rebuilt, 48))
        finally:
            catalog.model = actual_model

    def test_exact_types_and_selected_model_domain(self):
        valid = catalog.case("typed", catalog.base_directory(), capacity=24)
        for role in ("image", "context", "output"):
            changed = dict(valid)
            changed[role] = bytearray(changed[role])
            with self.subTest(role=role), self.assertRaises(ValueError):
                catalog.model(changed)
        for value in (True, -1, 1 << 64, 1.0, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                catalog.context(capacity=value)
        other_geometry = dict(valid)
        other_geometry["image"] = catalog.patch_word(valid["image"], 1056, 4096)
        with self.assertRaisesRegex(ValueError, "outside the independent selected direct profile"):
            catalog.model(other_geometry)

    def test_retained_wide_capacity_is_preserved_on_refusal(self):
        before, result, following = self.retained_pair()
        changed = catalog.continue_case(
            before, result["context_after"], result["output_after"],
            capacity=1 << 32, identifier="wide-retained")
        self.assertTrue(catalog.verify_retained_input(before, result, changed, 1 << 32))
        refused = catalog.model(changed)
        self.assertEqual(refused["return_u64"], 18446744073709551594)
        self.assertEqual(refused["facts"]["stage"], "capacity")
        self.assertEqual(refused["context_after"], changed["context"])
        self.assertEqual(refused["output_after"], result["output_after"])
        self.assertEqual(catalog.word(refused["context_after"], 16, 8), 1 << 32)
        self.assertEqual(catalog.word(refused["context_after"], 8, 8), 36)

    def test_manifest_summary_is_prepared_data_without_model_calls(self):
        actual_model = catalog.model

        def forbidden_model(*args, **kwargs):
            raise AssertionError("prepared inventory consulted model")

        catalog.model = forbidden_model
        try:
            summary = catalog.manifest_summary()
        finally:
            catalog.model = actual_model
        self.assertEqual(summary["status"], "PREPARED_CORPUS")
        self.assertEqual(summary["ordinary_count"], 57)
        self.assertEqual(len(summary["ordinary_case_definitions"]), 57)
        self.assertEqual(summary["retained_steps"], 5)
        self.assertEqual(summary["retained_transitions"], 4)
        self.assertIsNone(summary["actual_model_calls"])
        self.assertEqual(summary["actual_model_calls_status"], "NOT_COUNTED")
        self.assertEqual(summary["native_calls"], 0)
        self.assertEqual(summary["source_VM_calls"], 0)

    def test_model_leaves_input_mapping_and_byte_owners_unchanged(self):
        before = catalog.case("immutable-input", catalog.base_directory(), capacity=48)
        mapping = dict(before)
        owners = {role: before[role] for role in ("image", "context", "output")}
        result = catalog.model(before)
        self.assertEqual(result["return_u64"], 48)
        self.assertEqual(before, mapping)
        for role, owner in owners.items():
            self.assertIs(before[role], owner)
        self.assertNotEqual(result["context_after"], before["context"])
        self.assertNotEqual(result["output_after"], before["output"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
