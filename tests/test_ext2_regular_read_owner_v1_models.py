#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only checks for independent typed regular read/pread64 models.

No HIA compiler, native library, gate, privileged operation or guest is used.
Mocked model seams and deliberately incorrect observations are labeled controls.
"""
from __future__ import annotations

import collections
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

if not __debug__ or sys.flags.optimize:
    raise SystemExit("regular read model checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_regular_read_owner_v1_reference as reference
import ext2_regular_read_owner_v1_cases as cases

SUMMARY = {}
MASK = reference.MASK
owner = reference.owner


class ModelTests(unittest.TestCase):
    def test_block_address_boundaries(self):
        checked = 0
        for size in (1024, 2048, 4096):
            n = size // 4
            double, triple = 12 + n, 12 + n + n * n
            table = ((0, (0, ())), (11, (11, ())), (12, (12, (0,))),
                     (double - 1, (12, (n - 1,))),
                     (double, (13, (0, 0))), (double + n, (13, (1, 0))),
                     (triple - 1, (13, (n - 1, n - 1))),
                     (triple, (14, (0, 0, 0))),
                     (triple + n, (14, (0, 1, 0))),
                     (triple + n * n, (14, (1, 0, 0))),
                     (triple + n ** 3 - 1, (14, (n - 1, n - 1, n - 1))))
            for logical, expected in table:
                self.assertEqual(reference.block_path(logical, size), expected)
                checked += 1
            with self.assertRaises(reference.AdmissionError) as raised:
                reference.block_path(triple + n ** 3, size)
            self.assertEqual(raised.exception.errno, 95)
        SUMMARY["address_boundary_vectors"] = checked + 3

    def test_fixture_authoring_matches_independent_mapping(self):
        totals = {}
        for size in (1024, 2048, 4096):
            fix = cases.fixture(size)
            sb, at, _, logical_size = reference.regular.regular_inode(
                fix["image"], fix["inode"], type_errno=5)
            self.assertEqual(logical_size, fix["logical_size"])
            self.assertEqual(len(fix["image"]), (int(size == 1024) + 256) * size)
            tiers = set()
            groups = set()
            for logical, physical in fix["physical"].items():
                mapped = reference.mapped_block(fix["image"], sb, at, logical)
                self.assertEqual(mapped, physical)
                self.assertEqual(fix["image"][physical * size:(physical + 1) * size],
                                 fix["authored"][logical])
                tiers.add(len(fix["pointer_sites"][logical]) - 1)
                groups.add((physical - sb["first"]) // 128)
            self.assertEqual(tiers, {0, 1, 2, 3})
            self.assertEqual(groups, {0, 1})
            self.assertNotEqual(list(fix["physical"].values()), sorted(fix["physical"].values()))
            self.assertEqual(len(set(fix["physical"].values()) | set(fix["pointer_blocks"])),
                             len(fix["physical"]) + len(fix["pointer_blocks"]))
            totals[str(size)] = dict(image_bytes=len(fix["image"]), logical_size=logical_size,
                data_blocks=len(fix["physical"]), pointer_blocks=len(fix["pointer_blocks"]),
                image_sha256=hashlib.sha256(fix["image"]).hexdigest())
        SUMMARY["synthetic_images"] = totals

    def test_complete_golden_matrix(self):
        names = set()
        categories = collections.Counter()
        results = collections.Counter()
        transcript = hashlib.sha256()
        for row in cases.selected_cases():
            self.assertNotIn(row["name"], names)
            names.add(row["name"])
            actual = cases.check_case(row)
            categories[row["category"]] += 1
            results[str(actual[0])] += 1
            transcript.update(row["name"].encode() + b"\0" + struct.pack("<Q", actual[0]))
            for value in (row["image"], row["context"], row["output"], actual[1], actual[2]):
                transcript.update(hashlib.sha256(value).digest())
        self.assertEqual(sum(categories.values()), len(names))
        for required in ("cross-block", "complete-preflight-no-prefix-leak",
                         "sparse-triple-middle", "sparse-triple-top",
                         "capacity-before-pointers", "requested-count-overflow",
                         "kind-before-count", "full-width-count", "generation",
                         "empty-without-image-admission", "metadata-admission",
                         "complete-bound", "error-priority", "fd-low32"):
            self.assertGreater(categories[required], 0, required)
        SUMMARY["golden_matrix"] = dict(cases=len(names), categories=dict(sorted(categories.items())),
            results=dict(sorted(results.items())), full_buffer_transcript_sha256=transcript.hexdigest())

    def test_lifecycle_shared_and_independent_offsets(self):
        traces = []
        for trace in cases.lifecycle_traces():
            total = cases.check_trace(trace)
            reads = [row for row in trace["steps"] if row["exported"] == reference.EXPORT]
            for row in reads:
                if owner.get(row["context"]) == 17:
                    self.assertEqual(row["expected_context"], row["context"])
            traces.append(dict(name=trace["name"], steps=total, read_pread_steps=len(reads),
                retained_model_steps=total - len(reads),
                final_context_sha256=hashlib.sha256(trace["final_context"]).hexdigest(),
                final_output_sha256=hashlib.sha256(trace["final_output"]).hexdigest()))
        self.assertEqual(len(traces), 2)
        self.assertGreaterEqual(sum(row["read_pread_steps"] for row in traces), 20)
        SUMMARY["pure_model_lifecycles"] = traces

    def test_empty_and_eof_never_admit_image(self):
        # Construct all rows before the deliberately failing model seam is installed.
        rows = [row for row in cases.selected_cases()
                if row["category"] in ("empty-without-image-admission", "empty-file")]
        self.assertGreaterEqual(len(rows), 18)
        with mock.patch.object(reference.regular, "regular_inode",
                               side_effect=AssertionError("unexpected metadata admission")) as seam:
            for row in rows:
                cases.check_case(row)
            self.assertEqual(seam.call_count, 0)
        SUMMARY["mocked_no_image_admission_controls"] = len(rows)

    def test_complete_preflight_beats_terminal_generation(self):
        fix = cases.fixture(1024)
        bad = cases.replace_word(fix["image"], fix["pointer_sites"][1][-1],
                                 len(fix["image"]) // 1024, 4)
        row = cases.read_case(fix, "two-block-terminal", position=1007, count=34,
            image=bad, generation=MASK, errno=5, category="preflight-before-generation")
        actual = cases.check_case(row)
        self.assertEqual(actual, (-5 & MASK, row["context"], row["output"]))
        clean = cases.read_case(fix, "two-block-terminal-clean", position=1007, count=34,
                               generation=MASK, errno=75, category="generation")
        self.assertEqual(cases.check_case(clean)[0], -75 & MASK)
        SUMMARY["mapping_before_generation_controls"] = 2

    def test_read_publication_is_exactly_the_expected_words(self):
        fix = cases.fixture(2048)
        row = cases.read_case(fix, "publication", position=2029, count=101, category="publication")
        result, after, output = cases.check_case(row)
        self.assertEqual(result, 101)
        index = owner.get(row["context"], owner.STATE + 8) - 1
        allowed = set()
        for at in (owner.STATE + 384 + 48 * index, owner.STATE + 400 + 48 * index,
                   owner.MIRROR + 384 + 48 * index, owner.MIRROR + 400 + 48 * index,
                   owner.ROWS + 8 + 64 * index):
            allowed.update(range(at, at + 8))
        changed = {i for i, (before, later) in enumerate(zip(row["context"], after))
                   if before != later}
        self.assertTrue(changed)
        self.assertLessEqual(changed, allowed)
        self.assertEqual(output[result:], row["output"][result:])
        self.assertTrue(reference.bound(after))
        SUMMARY["publication_word_regions"] = 5

    def test_synthetic_observation_rejections(self):
        fix = cases.fixture(1024)
        success = cases.read_case(fix, "control-success", position=0, count=31,
                                  category="synthetic-control")
        pread = cases.read_case(fix, "control-pread", position=7, count=31, nr=17,
                                category="synthetic-control")
        bad_image = cases.replace_word(fix["image"], fix["pointer_sites"][1][-1],
                                      len(fix["image"]) // 1024, 4)
        failure = cases.read_case(fix, "control-failure", position=1007, count=34,
            image=bad_image, errno=5, category="synthetic-control")
        good = reference.expected(success)
        pread_good = reference.expected(pread)
        refused = reference.expected(failure)
        changed_suffix = good[2][:31] + bytes([good[2][31] ^ 1]) + good[2][32:]
        changed_generation = cases.replace_word(good[1], owner.ROWS + 8,
                                                owner.get(success["context"], owner.ROWS + 8))
        changed_pread = cases.replace_word(pread_good[1], owner.STATE + 400, 88)
        leaked_prefix = cases.data(fix, 1007, 17) + refused[2][17:]
        wrong = (
            (success, (good[0], good[1], changed_suffix), "suffix-write"),
            (success, (good[0], changed_generation, good[2]), "missing-generation"),
            (pread, (pread_good[0], changed_pread, pread_good[2]), "pread-cursor-write"),
            (failure, (refused[0], refused[1], leaked_prefix), "failed-prefix-leak"),
            (success, (good[0], good[1], success["output"]), "missing-copy"),
        )
        for row, outcome, label in wrong:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                cases.assert_result(row, outcome)
        SUMMARY["synthetic_wrong_observation_controls"] = [item[2] for item in wrong]

    def test_authored_payload_detects_valid_mapping_wrong_bytes(self):
        fix = cases.fixture(4096)
        row = cases.read_case(fix, "payload-control", position=0, count=31,
                              category="synthetic-control")
        physical = fix["physical"][0] * 4096
        changed = bytearray(row["image"])
        changed[physical + 9] ^= 1
        changed_row = dict(row, image=bytes(changed))
        actual = reference.expected(changed_row)
        self.assertEqual(actual[0], 31)
        self.assertNotEqual(actual[2], row["expected_output"])
        with self.assertRaises(AssertionError):
            cases.assert_result(changed_row, actual)
        SUMMARY["authored_payload_negative_controls"] = 1

    def test_sparse_root_stops_before_indirect_access(self):
        class NoRead:
            def __getitem__(self, _):
                raise AssertionError("zero block must not access image")
        self.assertEqual(reference.allocated_block(NoRead(), {}, 0), 0)
        fix = cases.fixture(4096)
        sb, at, _, _ = reference.regular.regular_inode(fix["image"], fix["inode"], type_errno=5)
        for word, logical in ((12, 12), (13, fix["double"]), (14, fix["triple"])):
            changed = cases.replace_word(fix["image"], at + 40 + word * 4, 0, 4)
            self.assertEqual(reference.mapped_block(changed, sb, at, logical), 0)
        SUMMARY["zero_pointer_controls"] = 4


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ModelTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    SUMMARY.update(schema="heptakernel.typed-regular-read-model-checks.v1",
                   status="PASS" if result.wasSuccessful() else "FAIL",
                   source_tests=result.testsRun, failures=len(result.failures),
                   errors=len(result.errors), new_hia_compilers=0, new_gate_calls=0,
                   new_native_subject_calls=0, new_guests=0,
                   credit_scope="Pure Python models, synthetic bytes and labeled synthetic controls only.")
    print(json.dumps(SUMMARY, sort_keys=True))
    if not result.wasSuccessful():
        raise AssertionError("typed regular read model checks failed")


if __name__ == "__main__":
    main()
