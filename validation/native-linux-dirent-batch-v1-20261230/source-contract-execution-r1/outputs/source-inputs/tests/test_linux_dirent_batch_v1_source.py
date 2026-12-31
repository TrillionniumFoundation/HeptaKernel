#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-file/text/model contracts for the new LP64 getdents batch leaf.

These tests do not execute HIA, native code, a compiler, a decoder, a syscall
reference or an old test suite. Whole-owner model observations are compared
with separately specified hand fixtures. Native qualification is absent.
Authored source only; first execution is owned by the operator.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_dirent_batch_v1 as author
import linux_dirent_batch_v1_cases as catalog

class LegacyDirentSourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author_report = author.check(ROOT)
        cls.source = (ROOT / author.SOURCE).read_text(encoding="utf-8")
        cls.provider = (ROOT / author.PROVIDER).read_text(encoding="utf-8")
        cls.abi = json.loads((ROOT / author.ABI).read_bytes())
        cls.lock = json.loads((ROOT / author.LOCK).read_bytes())
        cls.rows = catalog.cases()
        cls.by_label = {row["label"]: row for row in cls.rows}

    def view(self, row, role, *, after=False):
        root = bytes.fromhex(row["expected_roots_after_hex" if after else "roots_hex"][role])
        view = row["views"][role]
        return root[view["offset"]:view["offset"] + view["length"]]

    def compare(self, row, *, before=None):
        observed = catalog.model(row, before_roots_hex=before)
        self.assertIs(type(observed["return_u64"]), int)
        self.assertEqual(observed["return_u64"], row["expected_return_u64"])
        self.assertEqual(observed["roots_after_hex"], row["expected_roots_after_hex"])
        self.assertIsNone(observed["original_c"])
        return observed

    def test_01_fixed_complete_file_inputs(self):
        self.assertEqual(self.author_report["status"], "SOURCE_CONTRACT_PASS")
        self.assertEqual(len(self.author_report["fixed_inputs"]), 16)
        self.assertEqual(len(self.author_report["all_source_inputs"]), 19)
        self.assertEqual(self.author_report["original_source_regions"], 11)
        self.assertIs(self.author_report["native_or_source_vm_execution"], False)

    def test_02_complete_provider_inverse(self):
        self.assertEqual(author.inverse(self.source), self.provider)
        self.assertEqual(author.generate(ROOT), self.source)
        self.assertEqual(author.identity(self.source.encode())["git_blob"],
                         "69c1b10148a538135c0caf4e2d0c80e302393250")
        self.assertEqual(author.identity(self.provider.encode())["git_blob"],
                         "7766cedb71ca87e49752e8d6c36b0c55ddcb9731")

    def test_03_only_two_record_layout_changes(self):
        renamed = self.provider.replace("native_linux_dirent64_batch",
                                        "native_linux_dirent_batch_v1").replace("dirent64_", "ldent_v1_")
        self.assertEqual(renamed.count(author.OLD_TYPE), 1)
        self.assertEqual(renamed.count(author.OLD_NAME), 1)
        expected = renamed.replace(author.OLD_TYPE, author.NEW_TYPE).replace(author.OLD_NAME, author.NEW_NAME)
        self.assertEqual(expected, self.source)
        self.assertEqual(self.source.count("\nfn "), 6)
        self.assertEqual(self.source.count("\nexports("), 1)
        self.assertNotIn("\nimport ", self.source)
        self.assertEqual(self.source.splitlines()[0],
                         "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf")

    def test_04_exact_physical_and_record_abi(self):
        self.assertEqual(self.abi["parameters"],
                         ["snapshot:readbuf", "request:mutbuf", "output:mutbuf"])
        self.assertIs(type(self.abi["scalar_register_words"]), int)
        self.assertEqual(self.abi["scalar_register_words"], 6)
        self.assertEqual(self.abi["effect_mask"], 14)
        self.assertEqual(struct.calcsize("<QQH"), 18)
        self.assertEqual(self.abi["output"]["offsets"],
                         dict(d_ino=0, d_off=8, d_reclen=16, d_name=18, d_type="record_length - 1"))
        self.assertIs(self.abi["default_runtime_integrated"], False)
        self.assertIs(self.abi["qualification"]["original_c_oracle"], False)

    def test_05_complete_linux_originals_and_lp64_evidence(self):
        self.assertEqual(len(self.lock["source_files"]), 9)
        self.assertEqual(sum(row["new_retained_path"] is True for row in self.lock["source_files"]), 2)
        self.assertEqual(len(self.lock["regions"]), 11)
        self.assertEqual(self.lock["lp64_evidence"]["condition"], "__x86_64__ && !__ILP32__")
        self.assertEqual(self.lock["lp64_evidence"]["bits_per_long"], 64)
        self.assertEqual(self.lock["lp64_evidence"]["d_name_offset"], 18)
        maps = {row["name"]: row for row in self.lock["regions"]}
        self.assertIn("namlen + 2", maps["filldir"]["source"])
        self.assertIn("reclen - 1", maps["filldir"]["source"])
        self.assertIn("unsigned long", maps["linux_dirent"]["source"])
        self.assertIn("memchr(name, '/', len)", maps["verify_dirent_name"]["source"])

    def test_06_hand_inventory_is_fresh_and_complete(self):
        self.assertEqual(len(self.rows), 48)
        self.assertEqual([row["id"] for row in self.rows], list(range(48)))
        self.assertEqual(len(self.by_label), 48)
        fresh = catalog.cases()
        self.assertEqual(fresh, self.rows)
        fresh[0]["roots_hex"][0] = ""
        self.assertNotEqual(fresh, self.rows)
        self.assertTrue(all(row["entry"] == catalog.ENTRY and row["original_c"] is None
                            for row in self.rows))

    def test_07_every_hand_fixture_matches_independent_model(self):
        for row in self.rows:
            with self.subTest(label=row["label"]):
                self.compare(row)

    def test_08_literal_golden_is_legacy_not_dirent64(self):
        row = self.by_label["single-a"]
        actual = self.view(row, 2, after=True)
        legacy = bytes.fromhex("0100000000000000090000000000000018006100a5a5a508")
        dirent64 = bytes.fromhex("010000000000000009000000000000001800086100a5a5a5")
        self.assertEqual(actual[:24], legacy)
        self.assertNotEqual(actual[:24], dirent64)
        self.assertEqual(actual[24:], bytes([0xA5]) * 8)
        self.assertEqual(self.view(row, 1, after=True),
                         struct.pack("<QQQQ", 1, 1, 9, 24))

    def test_09_padding_and_terminal_type_never_overlap_name(self):
        for label, name, reclen, dtype in (
            ("single-a", b"a", 24, 8),
            ("name4-no-padding", b"ABCD", 24, 8),
            ("name5-rounds-to32", b"12345", 32, 10),
            ("name12-no-padding", b"abcdefghijkl", 32, 8),
            ("name13-rounds-to40", b"abcdefghijklm", 40, 8),
        ):
            row = self.by_label[label]
            after = self.view(row, 2, after=True)
            before = self.view(row, 2)
            terminator = 18 + len(name)
            self.assertEqual(after[18:terminator], name)
            self.assertEqual(after[terminator], 0)
            self.assertEqual(after[reclen - 1], dtype)
            self.assertEqual(after[terminator + 1:reclen - 1],
                             before[terminator + 1:reclen - 1])
            self.assertEqual(after[reclen:], before[reclen:])

    def test_10_exact_alignment_boundaries(self):
        for label, length in (("single-a", 24), ("name4-no-padding", 24),
                              ("name5-rounds-to32", 32), ("name12-no-padding", 32),
                              ("name13-rounds-to40", 40), ("maximum-name4095", 4120)):
            row = self.by_label[label]
            self.assertEqual(row["expected_return_u64"], length)
            self.assertEqual(struct.unpack_from("<H", self.view(row, 2, after=True), 16)[0], length)
        self.assertEqual(self.by_label["valid-first-record-one-byte-short"]["expected_return_u64"],
                         catalog.EINVAL)
        self.assertEqual(self.by_label["maximum-name-one-byte-short"]["expected_return_u64"],
                         catalog.EINVAL)

    def test_11_full_width_inode_and_opaque_cookies(self):
        row = self.by_label["inode-cookie-all64"]
        output = self.view(row, 2, after=True)
        self.assertEqual(struct.unpack_from("<QQ", output), (catalog.U64, 1 << 63))
        request = self.view(row, 1, after=True)
        self.assertEqual(struct.unpack_from("<Q", request, 16)[0], 1 << 63)
        row = self.by_label["nonmonotonic-full64-cookies"]
        output = self.view(row, 2, after=True)
        self.assertEqual([struct.unpack_from("<Q", output, at)[0] for at in (8, 32, 56)],
                         [10, 5, catalog.U64])
        self.assertEqual(row["expected_return_u64"], 72)

    def test_12_type_flags_and_zero_values(self):
        for label, expected in (("type-high32-mask", 15),
                                ("type-nointr-highbit-mask", 8),
                                ("zero-inode-cookie-and-type", 0)):
            row = self.by_label[label]
            self.assertEqual(self.view(row, 2, after=True)[23], expected)
        row = self.by_label["zero-inode-cookie-and-type"]
        self.assertEqual(self.view(row, 2, after=True)[:16], bytes(16))
        row = self.by_label["dot-and-dotdot"]
        self.assertEqual([self.view(row, 2, after=True)[at] for at in (23, 47)], [4, 4])

    def test_13_embedded_nul_nonutf8_and_slash(self):
        self.assertEqual(self.view(self.by_label["embedded-nul-is-data"], 2, after=True)[18:22],
                         b"a\0b\0")
        self.assertEqual(self.view(self.by_label["non-utf8-is-data"], 2, after=True)[18:21],
                         b"\xff\x80\0")
        for label in ("first-name-slash", "slash-beyond-nul-before-zero-capacity"):
            row = self.by_label[label]
            self.assertEqual(row["expected_return_u64"], catalog.EIO)
            self.assertEqual(row["expected_roots_after_hex"], row["roots_hex"])

    def test_14_name_length_uses_all32_bits(self):
        for label, length in (("empty-name-before-zero-capacity", 0),
                              ("name-length4096-before-capacity", 4096),
                              ("name-length-highbit-before-capacity", 0x80000000),
                              ("name-length-all32-before-capacity", 0xFFFFFFFF)):
            row = self.by_label[label]
            self.assertEqual(struct.unpack_from("<I", self.view(row, 0), 16)[0], length)
            self.assertEqual(row["expected_return_u64"], catalog.EIO)
            self.assertEqual(row["expected_roots_after_hex"], row["roots_hex"])

    def test_15_request_shape_before_any_logical_payload_read(self):
        for label in ("request31-before-any-payload", "request33-before-any-payload",
                      "request-shape-precedes-invalid-name"):
            observed = self.compare(self.by_label[label])
            self.assertEqual(observed["semantic_reads"], [])
            self.assertEqual(observed["semantic_writes"], [])
            self.assertEqual(observed["return_u64"], catalog.EINVAL)

    def test_16_count_cursor_and_capacity_precede_snapshot(self):
        labels = (
            "count65-before-snapshot", "count-all64-before-multiplication",
            "cursor-exceeds-count-before-extents", "cursor-all64-before-extents",
            "capacity-intmax-plus-one-before-extents", "capacity-all64-before-extents",
            "snapshot-one-byte-short", "snapshot-one-byte-long",
            "capacity-exceeds-output-before-name", "empty-count-requires-empty-snapshot",
        )
        for label in labels:
            observed = self.compare(self.by_label[label])
            self.assertEqual(observed["semantic_reads"], [[1, 0, 32]])
            self.assertEqual(observed["semantic_writes"], [])
            self.assertEqual(observed["return_u64"], catalog.EINVAL)

    def test_17_exhaustion_has_no_snapshot_or_output_access(self):
        for label in ("empty-zero-views", "empty-preserves-output-and-cookie",
                      "exhausted-does-not-inspect-invalid-slot"):
            row = self.by_label[label]
            observed = self.compare(row)
            self.assertEqual(observed["semantic_reads"], [[1, 0, 32]])
            self.assertEqual(observed["semantic_writes"], [])
            self.assertEqual(observed["return_u64"], 0)
            self.assertEqual(observed["roots_after_hex"], row["roots_hex"])

    def test_18_name_validation_precedes_capacity_but_shape_is_first(self):
        for label in ("slash-beyond-nul-before-zero-capacity",
                      "empty-name-before-zero-capacity", "name-length4096-before-capacity"):
            row = self.by_label[label]
            self.assertEqual(struct.unpack_from("<Q", self.view(row, 1), 24)[0], 0)
            self.assertEqual(self.compare(row)["return_u64"], catalog.EIO)
        good = self.by_label["valid-name-zero-capacity"]
        self.assertEqual(self.compare(good)["return_u64"], catalog.EINVAL)
        shape_first = self.by_label["capacity-exceeds-output-before-name"]
        self.assertEqual(self.compare(shape_first)["semantic_reads"], [[1, 0, 32]])

    def test_19_completed_prefix_is_committed_on_later_refusal(self):
        for label in ("complete-prefix-before-capacity-refusal",
                      "complete-prefix-before-later-slash",
                      "complete-prefix-before-later-empty-name"):
            row = self.by_label[label]
            observed = self.compare(row)
            self.assertEqual(observed["return_u64"], 24)
            self.assertEqual(struct.unpack_from("<QQ", self.view(row, 1, after=True), 8), (1, 9))
            self.assertEqual(self.view(row, 2, after=True)[24:], self.view(row, 2)[24:])
        row = self.by_label["cursor-skips-invalid-first-slot"]
        self.assertEqual(self.compare(row)["return_u64"], 24)
        self.assertEqual(struct.unpack_from("<QQ", self.view(row, 1, after=True), 8), (2, 5))

    def test_20_both_maximum_entry_count_and_maximum_name_length(self):
        short = self.by_label["maximum64-short-records"]
        longest = self.by_label["maximum64-maximum-names"]
        self.assertEqual(short["expected_return_u64"], 1536)
        self.assertEqual(longest["expected_return_u64"], 263680)
        self.assertEqual(longest["lengths"][0], 264192)
        output = self.view(longest, 2, after=True)
        for i in range(64):
            at = i * 4120
            self.assertEqual(struct.unpack_from("<QQH", output, at), (catalog.U64, catalog.U64, 4120))
            self.assertEqual(output[at + 18:at + 4113], b"M" * 4095)
            self.assertEqual(output[at + 4113], 0)
            self.assertEqual(output[at + 4114:at + 4119], bytes([0xA5]) * 5)
            self.assertEqual(output[at + 4119], 14)
        self.assertEqual(output[263680:], bytes([0xA5]) * 8)
        self.assertEqual(struct.unpack_from("<QQ", self.view(longest, 1, after=True), 8),
                         (64, catalog.U64))

    def test_21_whole_owners_canaries_and_readonly_snapshot(self):
        for row in self.rows:
            before = [bytes.fromhex(value) for value in row["roots_hex"]]
            after = [bytes.fromhex(value) for value in row["expected_roots_after_hex"]]
            self.assertEqual(before[0], after[0])
            allowed = [set(), set(), set()]
            for role, at, count in row["expected_write_spans"]:
                base = row["views"][role]["offset"] + at
                allowed[role].update(range(base, base + count))
            for role, view in enumerate(row["views"]):
                self.assertEqual(len(before[role]), len(after[role]))
                self.assertEqual(before[role][:view["offset"]], after[role][:view["offset"]])
                end = view["offset"] + view["length"]
                self.assertEqual(before[role][end:], after[role][end:])
                changed = {i for i, (old, new) in enumerate(zip(before[role], after[role])) if old != new}
                self.assertLessEqual(changed, allowed[role])
            self.assertEqual(self.view(row, 1)[:8], self.view(row, 1, after=True)[:8])
            self.assertEqual(self.view(row, 1)[24:], self.view(row, 1, after=True)[24:])

    def test_22_five_retained_steps_carry_observed_model_owners(self):
        groups = catalog.persistent_cases()
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(len(group["steps"]), 5)
        current = list(group["initial_roots_hex"])
        returns = []
        caller_updates = []
        for row in group["steps"]:
            before = [bytearray.fromhex(value) for value in current]
            for update in row["caller_updates"]:
                role, at = update["root"], update["offset"]
                data = bytes.fromhex(update["data_hex"])
                before[role][at:at + len(data)] = data
                caller_updates.append(update)
            current = [bytes(value).hex() for value in before]
            self.assertEqual(current, row["roots_hex"])
            observed = self.compare(row, before=current)
            returns.append(observed["return_u64"])
            # Carry the model observation, never row["expected_roots_after_hex"].
            current = observed["roots_after_hex"]
        self.assertEqual(returns, [24, 24, catalog.EINVAL, 32, 0])
        self.assertEqual(caller_updates, [{
            "root": 1, "offset": group["views"][1]["offset"] + 24,
            "data_hex": "2000000000000000",
        }])
        self.assertEqual(group["steps"][2]["expected_roots_after_hex"], group["steps"][2]["roots_hex"])
        self.assertEqual(group["steps"][4]["expected_roots_after_hex"], group["steps"][4]["roots_hex"])

    def test_23_model_does_not_consume_hand_expected_fields(self):
        row = copy.deepcopy(self.by_label["single-a"])
        original = catalog.model(row)
        row["expected_return_u64"] = catalog.EIO
        row["expected_roots_after_hex"] = ["", "", ""]
        row["expected_write_spans"] = []
        row["expected_no_payload_read_views"] = [0, 1, 2]
        self.assertEqual(catalog.model(row), original)
        self.assertEqual(original["return_u64"], 24)
        self.assertNotEqual(original["roots_after_hex"], row["expected_roots_after_hex"])

    def test_24_exact_types_and_scope(self):
        for value in (True, False, 1.0, -1, 1 << 64, "1", None):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    catalog.uint(value)
        for key in ("root", "offset", "length"):
            row = copy.deepcopy(self.by_label["single-a"])
            row["views"][0][key] = True
            with self.assertRaises(ValueError):
                catalog.model(row)
        broken = self.source.replace(author.NEW_NAME,
                                     '  output_name_member:u64 = const() {"value":19}\n')
        with self.assertRaises(ValueError):
            author.inverse(broken)
        plan = catalog.plan()
        self.assertEqual(plan["status"], "DECLARED_NOT_EXECUTED")
        self.assertEqual((plan["ordinary_cases"], plan["retained_groups"], plan["retained_steps"]),
                         (48, 1, 5))
        self.assertEqual(plan["source_model_comparisons"], 53)
        self.assertIs(plan["default_runtime_integrated"], False)
        self.assertEqual([plan[key] for key in ("native_calls", "compiler_processes",
                         "original_c_calls", "guest_executions", "source_vm_calls")], [0, 0, 0, 0, 0])

if __name__ == "__main__":
    unittest.main(verbosity=2)
