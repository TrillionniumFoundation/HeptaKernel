#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure saved-tree accounting controls; no Git/host/target subprocess is run."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


FAMILY = module("family_inventory", ROOT / "tools/linux_source_family_inventory.py")
CLOSURE = module("family_closure", ROOT / "tools/check_closure.py")


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.no_process = patch.object(FAMILY.SPARSE.subprocess, "run",
                                      side_effect=AssertionError("subprocess forbidden"))
        cls.no_process.start()
        cls.original = ROOT / "validation/linux-source-inventory-20261207"
        cls.leaves, cls.directories = FAMILY.load_original(cls.original)
        cls.inventory = FAMILY.derive(cls.leaves, cls.directories, FAMILY.LINUX_ROOT)
        cls.current_raw = (ROOT / "compatibility/coverage.json").read_bytes()
        cls.current = json.loads(cls.current_raw)
        cls.legacy = copy.deepcopy(cls.current)
        cls.legacy["source_family_obligations"] = {
            family: [copy.deepcopy(row) for row in cls.current["source_family_obligations"][family]
                     if row["path"].startswith(family + "/")]
            for family in FAMILY.LEGACY_FAMILY_IDENTITIES
        }
        cls.legacy_raw = json.dumps(cls.legacy, ensure_ascii=True, indent=2).encode("ascii") + b"\n"
        cls.extended_raw, cls.edits = FAMILY.extend_coverage(cls.legacy_raw, cls.inventory)
        cls.extended = json.loads(cls.extended_raw)

    @classmethod
    def tearDownClass(cls):
        cls.no_process.stop()

    def test_01_complete_original_counts(self):
        self.assertEqual(len(self.leaves), 96081)
        self.assertEqual(len(self.directories), 6284)
        self.assertEqual(self.inventory["counts"]["tree_positions_including_root"], 6285)
        self.assertEqual(self.inventory["counts"]["obligations"], 659)
        self.assertEqual(self.inventory["counts"]["subtree_families"], 635)
        self.assertEqual(self.inventory["counts"]["direct_leaf_buckets"], 24)

    def test_02_exact_derived_data_file(self):
        expected = json.dumps(self.inventory, ensure_ascii=True, indent=2).encode("ascii") + b"\n"
        self.assertEqual((ROOT / "compatibility/linux-source-families.json").read_bytes(), expected)

    def test_03_direct_leaf_buckets_and_symlinks(self):
        rows = [row for group in self.inventory["families"].values() for row in group]
        direct = {row["path"]: row for row in rows if row["selection_kind"] == "DIRECT_CHILD_LEAVES"}
        self.assertEqual(len(direct), 24)
        self.assertEqual(direct["."]["tracked_leaf_count"], 17)
        self.assertEqual(direct["lib"]["tracked_leaf_count"], 248)
        self.assertEqual(direct["kernel"]["tracked_leaf_count"], 124)
        self.assertNotIn("LICENSES", direct)
        self.assertTrue(all(row["tree_position_count"] == 0 for row in direct.values()))
        self.assertEqual(self.inventory["counts"]["leaf_modes"]["120000"], 102)

    def test_04_every_leaf_is_assigned_once(self):
        assigned = {}
        descriptors = self.inventory["families"]
        for path, record in self.leaves:
            parts = path.split(b"/")
            group = "@root" if len(parts) == 1 else parts[0].decode("utf-8")
            selected = "." if len(parts) == 1 else (
                parts[0].decode("utf-8") if len(parts) == 2
                else b"/".join(parts[:2]).decode("utf-8"))
            matches = [row for row in descriptors[group] if row["path"] == selected]
            self.assertEqual(len(matches), 1)
            assigned.setdefault((group, selected), []).append((path, record))
        self.assertEqual(sum(len(rows) for rows in assigned.values()), 96081)
        for group, rows in descriptors.items():
            for row in rows:
                selected = assigned.get((group, row["path"]), [])
                self.assertEqual(len(selected), row["tracked_leaf_count"])
                self.assertEqual(FAMILY.selected_identity(selected), row["leaf_identity_sha256"])

    def test_05_all_original_347_rows_and_other_fields_unchanged(self):
        self.assertEqual(sum(len(rows) for rows in self.legacy["source_family_obligations"].values()), 347)
        for family, rows in self.legacy["source_family_obligations"].items():
            self.assertEqual(self.extended["source_family_obligations"][family][:len(rows)], rows)
        for key, value in self.legacy.items():
            if key != "source_family_obligations":
                self.assertEqual(self.extended[key], value)

    def test_06_original_integer_and_text_bytes_are_retained(self):
        original = self.legacy_raw.replace(
            b'"schema":', b'"wide_control": 18446744073709551615,\n  "schema":', 1)
        result, edits = FAMILY.extend_coverage(original, self.inventory)
        text = result.decode("utf-8")
        shift = 0
        inverse = []
        for edit in edits:
            inverse.append((edit["position"] + shift, edit["new"]))
            shift += len(edit["new"])
        for position, added in reversed(inverse):
            self.assertEqual(text[position:position + len(added)], added)
            text = text[:position] + text[position + len(added):]
        self.assertEqual(text.encode("utf-8"), original)
        self.assertIn(b"18446744073709551615", result)

    def test_07_idempotent_existing_inventory_preserves_all_statuses(self):
        result, edits = FAMILY.extend_coverage(self.current_raw, self.inventory)
        self.assertEqual(result, self.current_raw)
        self.assertEqual(edits, [])

    def test_08_new_obligations_are_not_implementation_credit(self):
        added = FAMILY.additional_rows(self.legacy, self.inventory)
        rows = [row for group in added.values() for row in group]
        self.assertEqual(len(rows), 312)
        self.assertTrue(all(row["status"] == "NOT_IMPLEMENTED"
                            and row["implementation_paths"] == []
                            and row["evidence"] == [] for row in rows))

    def test_09_original_identity_removal_or_mutation_refused(self):
        for mutation in ("remove", "change"):
            changed = copy.deepcopy(self.legacy)
            rows = changed["source_family_obligations"]["arch"]
            if mutation == "remove":
                rows.pop()
            else:
                rows[0]["upstream_tree_sha"] = "0" * 40
            with self.assertRaises(ValueError):
                FAMILY.additional_rows(changed, self.inventory)

    def test_10_existing_added_selection_cannot_change_or_be_bool(self):
        for field, value in (("tracked_leaf_count", True),
                             ("tree_position_count", False),
                             ("selection_kind", "SUBTREE"),
                             ("leaf_identity_sha256", "0" * 64)):
            changed = copy.deepcopy(self.extended)
            changed["source_family_obligations"]["@root"][0][field] = value
            with self.assertRaises(ValueError):
                FAMILY.additional_rows(changed, self.inventory)

    def test_11_coupled_closure_accepts_all_fixed_identities(self):
        CLOSURE.check_source_family_identities(self.extended["source_family_obligations"])
        self.assertEqual(CLOSURE.FAMILY_IDENTITIES, FAMILY.LEGACY_FAMILY_IDENTITIES)

    def test_12_coupled_closure_refuses_missing_new_root_or_bucket(self):
        for mutation in ("root", "direct"):
            changed = copy.deepcopy(self.extended["source_family_obligations"])
            if mutation == "root":
                del changed["lib"]
            else:
                changed["kernel"] = [row for row in changed["kernel"] if row["path"] != "kernel"]
            with self.assertRaises(CLOSURE.ManifestError):
                CLOSURE.check_source_family_identities(changed)

    def test_13_coupled_closure_refuses_selection_and_legacy_rescoping(self):
        for field, value in (("selection_kind", "SUBTREE"),
                             ("tracked_leaf_count", 16),
                             ("tree_position_count", False),
                             ("leaf_identity_sha256", "0" * 64)):
            changed = copy.deepcopy(self.extended["source_family_obligations"])
            changed["@root"][0][field] = value
            with self.assertRaises(CLOSURE.ManifestError):
                CLOSURE.check_source_family_identities(changed)
        changed = copy.deepcopy(self.extended["source_family_obligations"])
        changed["arch"][0]["selection_kind"] = "DIRECT_CHILD_LEAVES"
        with self.assertRaises(CLOSURE.ManifestError):
            CLOSURE.check_source_family_identities(changed)

    def test_14_no_omitted_tree_or_leaf_can_pass_original_root(self):
        with self.assertRaises(ValueError):
            FAMILY.TREE.verify_tree_rows(self.leaves[:-1], self.directories, FAMILY.LINUX_ROOT)
        with self.assertRaises(ValueError):
            FAMILY.TREE.verify_tree_rows(self.leaves, self.directories[:-1], FAMILY.LINUX_ROOT)

    def test_15_original_archive_identity_is_mandatory(self):
        report = (self.original / "inventory-report.json").read_bytes()
        commit = (self.original / "pinned-commit.raw").read_bytes()
        compressed = (self.original / "tracked-tree.ls-tree.z.xz").read_bytes()
        for values in ((report + b" ", commit, compressed),
                       (report, commit + b" ", compressed),
                       (report, commit, compressed[:-1])):
            with self.assertRaises(ValueError):
                FAMILY.decode_original(*values)

    def test_16_all_semantic_completion_flags_stay_false(self):
        for field in ("semantic_kconfig_closure", "all_architecture_abi_complete",
                      "all_blob_contents_read", "inventory_complete", "full_rewrite_complete"):
            self.assertIs(self.inventory[field], False)
        self.assertIs(self.extended["inventory_complete"], False)
        self.assertIs(self.extended["full_rewrite_complete"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
