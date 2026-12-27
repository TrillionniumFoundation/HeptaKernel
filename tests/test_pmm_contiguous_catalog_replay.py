#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved-catalog refusal controls; these tests use synthetic observations."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pmm_contiguous_catalog_replay as saved


class Recorder:
    def __init__(self):
        self.rows = []

    def check(self, name, request, state, reply=bytes([0x5A]) * 24):
        row = saved.expected_record(len(self.rows), name, request, reply, state)
        self.rows.append(row)
        return bytes.fromhex(row["reply_after"]), bytes.fromhex(row["state_after"])


class CatalogControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        recorder = Recorder()
        saved.legacy.campaign(recorder)
        cls.rows = recorder.rows
        assert len(cls.rows) == 30418

    def replay(self, rows):
        return saved.replay_records(json.dumps(row) for row in rows)

    def test_complete_original_catalog_and_state_continuity(self):
        result = self.replay(self.rows)
        self.assertEqual(result["native_calls"], 30418)
        self.assertEqual(result["whole_root_bytes"], 3943319)
        self.assertEqual(result["guard_bytes"], 30418 * 192)
        self.assertEqual(result["statuses"],
            {"0":5095,"1":8,"2":9,"3":4,"4":22,"5":83,"6":14287,"7":10910})

    def test_reordered_valid_outcomes_are_rejected(self):
        rows = copy.deepcopy(self.rows[:3])
        rows[0], rows[1] = rows[1], rows[0]
        for index, row in enumerate(rows):
            row["index"] = index
        with self.assertRaisesRegex(AssertionError, "catalog or outcome differs"):
            self.replay(rows)

    def test_duplicate_valid_outcome_cannot_replace_case(self):
        rows = copy.deepcopy(self.rows[:3])
        rows[1] = copy.deepcopy(rows[0])
        rows[1]["index"] = 1
        with self.assertRaisesRegex(AssertionError, "catalog or outcome differs"):
            self.replay(rows)

    def test_truncation_and_extra_records_are_rejected(self):
        with self.assertRaisesRegex(AssertionError, "Missing PMM catalog call"):
            self.replay(self.rows[:3])
        with self.assertRaisesRegex(AssertionError, "Unexpected extra"):
            self.replay(self.rows + [self.rows[0]])

    def test_sequence_cannot_restart_from_valid_foreign_state(self):
        index = next(i for i, row in enumerate(self.rows)
                     if row["name"] == "sequence-0-claim-1")
        original = self.rows[index]
        state = saved.legacy.state_for([True] * 3 + [False] * 126, 3, 0x701000)
        self.assertNotEqual(original["state_before"], state.hex())
        replacement = saved.expected_record(index, original["name"],
            bytes.fromhex(original["request"]), bytes.fromhex(original["reply_before"]), state)
        with self.assertRaisesRegex(AssertionError, "catalog or outcome differs"):
            self.replay(self.rows[:index] + [replacement])

    def test_changed_actual_guard_is_rejected(self):
        rows = copy.deepcopy(self.rows[:1])
        rows[0]["guards_after"][0] = "00" * 64
        with self.assertRaisesRegex(AssertionError, "catalog or outcome differs"):
            self.replay(rows)


if __name__ == "__main__":
    unittest.main()
