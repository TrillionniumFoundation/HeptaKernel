#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retention controls for already-bound bootcall aggregate metadata.

The current function is compiled unchanged from the composer AST. The fixtures
model three callers and five rel32 sites, including a shared provider, using
real byte-level displacement arithmetic. They are not ELF or guest evidence;
the composition must still run the original full-image binders separately.
"""
from __future__ import annotations
import ast
import copy
import hashlib
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/build_disk_init_user_entry_runtime_v1.py"
TREE = ast.parse(SOURCE.read_bytes(), filename=str(SOURCE))
FUNCTION = next(node for node in TREE.body if isinstance(node, ast.FunctionDef)
                and node.name == "retained_bootcall_aggregate")
NAMESPACE = {}
exec(compile(ast.Module(body=[FUNCTION], type_ignores=[]), str(SOURCE), "exec"), NAMESPACE)
retain = NAMESPACE["retained_bootcall_aggregate"]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def object_text(row):
    text = bytearray([0x90] * row["text_bytes"])
    for relocation in row["relocations"]:
        at = relocation["offset"]
        text[at - 1] = 0xe8
        text[at:at + 4] = bytes(4)
    return text


def bind_displacements(row, providers):
    text = object_text(row)
    for relocation in row["relocations"]:
        relocation["address"] = providers[relocation["target"]]
        relocation["displacement"] = relocation["address"] - row["text_base"] - relocation["offset"] - 4
        struct.pack_into("<i", text, relocation["offset"], relocation["displacement"])
    row["loaded_text_sha256"] = sha(text)


def aggregate():
    providers = {"fixture_stop": 0x180000, "fixture_reload": 0x181000,
                 "fixture_activate": 0x182000, "fixture_pic": 0x183000}
    callers, blocks = [], []
    metadata_offset = 0
    for index, targets in enumerate((("fixture_stop",), ("fixture_reload", "fixture_activate"),
                                    ("fixture_reload", "fixture_pic"))):
        name = "fixture_caller_" + str(index)
        path = "/fixture-only/" + name + ".o"
        records = len(targets) + 1
        metadata = bytes([index + 1]) * (32 + 320 * records)
        base = 0x140000 + index * 0x1000
        row = dict(path=path, object_sha256=sha(("fixture object " + name).encode()),
                   text_base=base, text_bytes=256, exports={name: base + 8},
                   relocations=[dict(offset=16 + call * 64, target=target, address=0, displacement=0)
                                for call, target in enumerate(targets)],
                   metadata_section=".hia.bootcall", metadata_offset=metadata_offset,
                   metadata_bytes=len(metadata), metadata_sha256=sha(metadata),
                   metadata_magic="fixture-only", contract=6,
                   abi_records=[dict(name=name, kind=2, contract=6)] +
                               [dict(name=target, kind=1, contract=6) for target in targets])
        row["original_text_sha256"] = sha(object_text(row))
        bind_displacements(row, providers)
        callers.append(row)
        blocks.append(dict(object_index=90 + index, path=path, object_sha256=row["object_sha256"],
                           offset=metadata_offset, end=metadata_offset + len(metadata),
                           bytes=len(metadata), sha256=sha(metadata), records=records,
                           exports=[name], imports=list(targets), external_call_sites=len(targets)))
        metadata_offset += len(metadata)
    return dict(schema="heptakernel.disk-init-bootcall-runtime-aggregate.v1",
                input_sha256=sha(b"fixture inventory104"), metadata_section=".hia.bootcall",
                metadata_magic="fixture-only", contract=6, metadata_bytes=metadata_offset,
                metadata_sha256=sha(b"fixture complete metadata"), metadata_blocks=blocks,
                callers=callers, object_inventory_count=104, contributing_objects=3,
                metadata_records=8, external_call_sites=5, exact_input_inventory_order_bound=True,
                metadata_contributor_link_order_bound=True, complete_metadata_section_bound=True,
                all_metadata_ranges_contiguous=True, no_unaccounted_metadata_bytes=True,
                complete_caller_texts_bound=True, only_declared_calls_relocated=True,
                original_metadata_headers_preserved=True, every_original_object_reread=True,
                ordinary_abi_not_substituted=True, mixed_profile_native_prelink_gate_claimed=False,
                runtime_qualified=False, guest_executions=0, privileged_host_executions=0)


def moved(before, *, deltas=(2992, 2992, 2992), provider_delta=2992):
    after = copy.deepcopy(before)
    after["object_inventory_count"] = 105
    after["input_sha256"] = sha(b"fixture inventory105")
    providers = {relocation["target"]: relocation["address"] + provider_delta
                 for row in before["callers"] for relocation in row["relocations"]}
    for row, delta in zip(after["callers"], deltas, strict=True):
        row["text_base"] += delta
        row["exports"] = {name: address + delta for name, address in row["exports"].items()}
        bind_displacements(row, providers)
    return after


class RetainedBootcallTests(unittest.TestCase):
    def setUp(self):
        self.before = aggregate()
        self.after = moved(self.before)

    def test_2992_byte_observer_growth_preserves_all_original_objects(self):
        original = copy.deepcopy((self.before, self.after))
        result = retain(self.before, self.after)
        self.assertEqual(result["status"], "BOUND")
        self.assertEqual(result["retained_callers"], 3)
        self.assertEqual(result["retained_external_call_sites"], 5)
        self.assertTrue(result["original_export_offsets_preserved"])
        self.assertTrue(result["original_call_sites_and_targets_preserved"])
        self.assertEqual([row["address_delta"] for row in result["caller_addresses"]], [2992] * 3)
        self.assertTrue(all(row["current"] - row["previous"] == 2992
                            for row in result["provider_addresses"].values()))
        # This reproduces why the old whole-dictionary equality was wrong.
        self.assertNotEqual(self.before["callers"], self.after["callers"])
        for old, new in zip(self.before["callers"], self.after["callers"], strict=True):
            self.assertEqual(old["object_sha256"], new["object_sha256"])
            self.assertEqual(old["loaded_text_sha256"], new["loaded_text_sha256"])
        self.assertEqual((self.before, self.after), original)

    def test_unchanged_positions_and_rebound_nonuniform_positions_are_valid(self):
        for deltas, provider_delta in (((0, 0, 0), 0), ((16, 32, 48), 128), ((-16, -32, -48), -128)):
            with self.subTest(deltas=deltas):
                after = moved(self.before, deltas=deltas, provider_delta=provider_delta)
                result = retain(self.before, after)
                self.assertEqual([row["address_delta"] for row in result["caller_addresses"]], list(deltas))
                if len(set(deltas)) > 1:
                    self.assertTrue(any(old["loaded_text_sha256"] != new["loaded_text_sha256"]
                                        for old, new in zip(self.before["callers"], after["callers"], strict=True)))

    def test_aggregate_contract_and_inventory_changes_are_rejected(self):
        mutations = {
            "metadata bytes": ("metadata_bytes", 2657),
            "metadata hash": ("metadata_sha256", "f" * 64),
            "metadata records": ("metadata_records", 9),
            "contributor count": ("contributing_objects", 4),
            "call count": ("external_call_sites", 6),
            "contract": ("contract", 7),
            "partial text binding": ("complete_caller_texts_bound", False),
            "unread objects": ("every_original_object_reread", False),
            "wrong object count": ("object_inventory_count", 106),
            "extra field": ("unrecognized", True),
        }
        for name, (field, value) in mutations.items():
            bad = copy.deepcopy(self.after)
            bad[field] = value
            with self.subTest(name=name), self.assertRaises(AssertionError):
                retain(self.before, bad)
        bad = copy.deepcopy(self.before)
        bad["object_inventory_count"] = 103
        with self.assertRaises(AssertionError):
            retain(bad, self.after)

    def test_immutable_caller_identity_text_and_metadata_cannot_change(self):
        mutations = {"path": "/different.o", "object_sha256": "f" * 64,
                     "original_text_sha256": "f" * 64, "text_bytes": 257,
                     "metadata_section": ".hia.other", "metadata_offset": 8,
                     "metadata_bytes": 673, "metadata_sha256": "f" * 64,
                     "metadata_magic": "changed", "contract": 7,
                     "abi_records": [], "unrecognized": True}
        for field, value in mutations.items():
            bad = copy.deepcopy(self.after)
            bad["callers"][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                retain(self.before, bad)

    def test_exports_cannot_be_added_removed_or_moved_inside_original_text(self):
        for action in ("added", "removed", "moved"):
            bad = copy.deepcopy(self.after)
            exports = bad["callers"][0]["exports"]
            if action == "added": exports["unrecognized_export"] = bad["callers"][0]["text_base"]
            elif action == "removed": exports.clear()
            else: exports["fixture_caller_0"] += 1
            with self.subTest(action=action), self.assertRaises(AssertionError):
                retain(self.before, bad)

    def test_call_sites_target_names_and_record_shapes_are_immutable(self):
        mutations = (("offset", 17), ("target", "unrecognized_provider"), ("unrecognized", 0))
        for field, value in mutations:
            bad = copy.deepcopy(self.after)
            bad["callers"][0]["relocations"][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                retain(self.before, bad)
        bad = copy.deepcopy(self.after)
        bad["callers"][0]["relocations"].clear()
        with self.assertRaises(AssertionError):
            retain(self.before, bad)

    def test_incorrect_rel32_resolution_is_rejected_on_both_sides(self):
        for side in (0, 1):
            for field in ("address", "displacement"):
                pair = copy.deepcopy([self.before, self.after])
                pair[side]["callers"][0]["relocations"][0][field] += 1
                with self.subTest(side=side, field=field), self.assertRaises(AssertionError):
                    retain(*pair)

    def test_out_of_text_call_offsets_and_rel32_overflow_are_rejected(self):
        for offset in (0, 253):
            pair = copy.deepcopy([self.before, self.after])
            for value in pair:
                row = value["callers"][0]
                relocation = row["relocations"][0]
                relocation["offset"] = offset
                relocation["displacement"] = relocation["address"] - row["text_base"] - offset - 4
            with self.subTest(offset=offset), self.assertRaises(AssertionError):
                retain(*pair)
        for displacement in (-(1 << 31) - 1, 1 << 31):
            bad = copy.deepcopy(self.after)
            row = bad["callers"][0]
            relocation = row["relocations"][0]
            relocation["displacement"] = displacement
            relocation["address"] = row["text_base"] + relocation["offset"] + 4 + displacement
            with self.subTest(displacement=displacement), self.assertRaises(AssertionError):
                retain(self.before, bad)

    def test_shared_provider_must_resolve_to_one_address_per_image(self):
        for side in (0, 1):
            pair = copy.deepcopy([self.before, self.after])
            row = pair[side]["callers"][2]
            relocation = row["relocations"][0]
            self.assertEqual(relocation["target"], "fixture_reload")
            relocation["address"] += 16
            relocation["displacement"] += 16
            with self.subTest(side=side), self.assertRaises(AssertionError):
                retain(*pair)

    def test_caller_order_and_original_unique_paths_are_preserved(self):
        bad = copy.deepcopy(self.after)
        bad["callers"][0], bad["callers"][1] = bad["callers"][1], bad["callers"][0]
        with self.assertRaises(AssertionError):
            retain(self.before, bad)
        pair = copy.deepcopy([self.before, self.after])
        for value in pair:
            value["callers"][1]["path"] = value["callers"][0]["path"]
        with self.assertRaises(AssertionError):
            retain(*pair)


if __name__ == "__main__":
    unittest.main()
