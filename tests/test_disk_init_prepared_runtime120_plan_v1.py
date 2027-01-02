#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure data regressions for fresh120 source recipes and complete byte binding."""
from __future__ import annotations
from collections import Counter
import copy
import ctypes
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]


def forbidden(*args, **kwargs):
    raise AssertionError("Pure source/image tests may not launch a process or load native code")


# Even module imports and class setup remain under the no-execution contract.
with patch.object(subprocess, "run", forbidden), patch.object(subprocess, "Popen", forbidden), \
     patch.object(ctypes, "CDLL", forbidden):
    import disk_init_prepared_runtime120_plan_v1 as plan
    import disk_init_prepared_runtime120_admission_v1 as admission
    import disk_init_prepared_runtime120_image_v1 as image


class PureCase(unittest.TestCase):
    def setUp(self):
        for owner, name in ((subprocess, "run"), (subprocess, "Popen"), (ctypes, "CDLL")):
            guard = patch.object(owner, name, forbidden)
            guard.start(); self.addCleanup(guard.stop)


class SourceGraph(PureCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(subprocess, "run", forbidden), patch.object(subprocess, "Popen", forbidden), \
             patch.object(ctypes, "CDLL", forbidden):
            cls.reviewed = plan.build_plan()

    def rows(self):
        return copy.deepcopy(self.reviewed["objects"])

    def test_complete_reviewed_graph(self):
        graph = plan.graph(self.rows())
        self.assertEqual((graph["object_count"], graph["public_export_count"],
                          graph["external_call_sites"]), (120, 127, 183))
        self.assertEqual((graph["ordinary_objects"], graph["terminal_objects"],
                          graph["special_objects"]), (93, 19, 8))

    def test_each_original_gate_group_is_closed_and_bounded(self):
        rows = self.rows(); graph = self.reviewed["graph"]
        ordinary = {row["index"] for row in rows if row["metadata_section"] == ".hia.abi"}
        groups = graph["ordinary_admission_groups"]
        self.assertEqual(set().union(*map(set, groups)), ordinary)
        for group in groups:
            self.assertLessEqual(len(group), 32)
            self.assertEqual(len(group), len(set(group)))
            for edge in graph["import_edges"]:
                if edge["caller"] in group: self.assertIn(edge["provider"], group)

    def test_typed_provider_edges_cover_every_call(self):
        edges = admission.provider_plan(self.rows())
        self.assertEqual(len(edges), 130)
        self.assertEqual(sum(row["calls"] for row in edges), 183)
        self.assertEqual({row["transport"] for row in edges}, {
            "ordinary-contract-one", "original-profile-terminal-scalar-lowering",
            "explicit-profile-terminal-to-complete-vmview-owner"})

    def test_prepared_cold_uses_new_contract_eleven(self):
        row = self.rows()[111]
        self.assertEqual((row["compiler_profile"], row["metadata_section"], row["contract"]),
                         ("panoncall", ".hia.pabi", 11))
        self.assertEqual({r["name"] for r in row["records"] if r["kind"] == 1},
                         {"native_disk_init_brk_boot_prepare_v1",
                          "native_disk_init_prepared_shared_anon_init_v1"})

    def test_prepared_frame_retains_all_four_public_entries(self):
        row = self.rows()[112]
        self.assertEqual(row["metadata_section"], ".hia.vabi")
        self.assertEqual(set(row["exports"]), {
            "native_disk_init_vm_frame", "native_disk_init_prepared_shared_anon_init_v1",
            "native_disk_init_prepared_shared_anon_syscall_v1", "native_disk_init_prepared_brk_syscall_v1"})

    def test_u16_is_exact_original_abi_code_ten(self):
        row = self.rows()[87]
        imported = next(r for r in row["records"] if r["name"] == "native_disk_init_tss_activate")
        self.assertEqual(imported["parameters"], [10])

    def test_brk_scalar_uses_original_header_only_adapter(self):
        row = self.rows()[106]
        self.assertEqual(row["recipe"], {"method": "brk-scalar"})
        raw, rename, _ = plan.source_for(row["recipe"])
        owner = plan.module("disk_init_brk_prepare_v1_build_support")
        original = (owner.ROOT / owner.FILES["scalar"]).read_bytes()
        self.assertEqual(raw.split(b"\n", 1)[1], original.split(b"\n", 1)[1])
        self.assertEqual(row["compiler_profile"], "disjoint")
        self.assertIsNone(rename)

    def test_wrong_body_identity_is_rejected(self):
        reviewed = copy.deepcopy(self.reviewed)
        reviewed["objects"][0]["source_sha256"] = "0" * 64
        with patch.object(plan, "read_json", return_value=reviewed):
            with self.assertRaisesRegex(ValueError, "identity changed"):
                plan.build_plan()

    def test_duplicate_public_owner_is_rejected(self):
        rows = self.rows(); rows[1]["exports"] = rows[0]["exports"][:]
        with self.assertRaisesRegex(ValueError, "Multiple native owners"):
            plan.graph(rows)

    def test_missing_object_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing, reordered"):
            plan.graph(self.rows()[:-1])

    def test_reordered_object_is_rejected(self):
        rows = self.rows(); rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaisesRegex(ValueError, "Missing, reordered"):
            plan.graph(rows)

    def test_missing_provider_is_rejected(self):
        rows = self.rows()
        next(r for r in rows[0]["records"] if r["kind"] == 1)["name"] = "missing_provider"
        with self.assertRaisesRegex(ValueError, "Absent native provider"):
            plan.graph(rows)

    def test_ordinary_to_privileged_edge_is_rejected(self):
        rows = self.rows()
        next(r for r in rows[0]["records"] if r["kind"] == 1)["name"] = rows[110]["exports"][0]
        with self.assertRaisesRegex(ValueError, "privileged provider"):
            plan.graph(rows)

    def test_ordinary_self_cycle_is_rejected(self):
        rows = self.rows()
        next(r for r in rows[0]["records"] if r["kind"] == 1)["name"] = rows[0]["exports"][0]
        with self.assertRaisesRegex(ValueError, "Cycle"):
            plan.graph(rows)

    def test_provider_parameter_corruption_is_rejected(self):
        rows = self.rows()
        next(r for r in rows[0]["records"] if r["kind"] == 1)["parameters"] = [1]
        with self.assertRaisesRegex(ValueError, "parameters differ"):
            admission.provider_plan(rows)

    def test_provider_effect_corruption_is_rejected(self):
        rows = self.rows()
        next(r for r in rows[0]["records"] if r["kind"] == 1)["effects"] ^= 4
        with self.assertRaisesRegex(ValueError, "effect ABI mismatch"):
            admission.provider_plan(rows)

    def test_terminal_lowering_corruption_is_rejected(self):
        rows = self.rows()
        rows[115]["records"][0]["parameters"][0] = 3
        with self.assertRaisesRegex(ValueError, "scalar transport differs"):
            admission.provider_plan(rows)

    def test_json_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_text('{"count":120,"count":119}')
            with self.assertRaisesRegex(ValueError, "Duplicate JSON key"): plan.read_json(path)

    def test_json_nonfinite_number_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"; path.write_text('{"count":NaN}')
            with self.assertRaisesRegex(ValueError, "Nonfinite JSON number"): plan.read_json(path)

    def test_noncanonical_source_path_is_rejected(self):
        for name in ("../source.hepta", "/tmp/source.hepta", "src/../src/source.hepta", "./src/source.hepta"):
            with self.subTest(name=name), self.assertRaises(ValueError): plan.relative_path(name)

    def test_linker_custody_is_per_object_before_wildcards(self):
        rows = self.rows(); paths = [Path("/proc/self/fd") / str(i + 3) for i in range(120)]
        raw = image.linker_source(paths, rows).decode()
        self.assertEqual(raw.count(" :NONE"), 14)
        for index, name in plan.RENAMED_METADATA.items():
            literal = name + ' 0 : { "' + str(paths[index]) + '"(' + rows[index]["metadata_section"] + ') } :NONE'
            self.assertIn(literal, raw)
            wildcard = rows[index]["metadata_section"] + " 0 : { *("
            self.assertLess(raw.index(literal), raw.index(wildcard))

    def test_mutable_linker_path_is_rejected(self):
        paths = [Path("/proc/self/fd") / str(i + 3) for i in range(120)]
        paths[17] = Path("/tmp/mutable.o")
        with self.assertRaisesRegex(ValueError, "Unsealed linker"):
            image.linker_source(paths, self.rows())

    def test_duplicate_linker_descriptor_is_rejected(self):
        paths = [Path("/proc/self/fd") / str(i + 3) for i in range(120)]
        paths[17] = paths[0]
        with self.assertRaisesRegex(ValueError, "distinct sealed"):
            image.linker_source(paths, self.rows())


class CompleteBytes(PureCase):
    @staticmethod
    def load_image():
        return dict(segments=[dict(type=1, flags=5, address=4096, physical=4096,
            offset=0, file_bytes=16, memory_bytes=32)])

    @staticmethod
    def object_and_image():
        text = b"\xe8" + bytes(4) + b"\xc3"
        export = dict(name="caller", info=18, other=0, section=1, value=0, size=len(text))
        imported = dict(name="provider", info=18, other=0, section=0, value=0, size=0)
        rel = struct.pack("<QQq", 1, (2 << 32) | 4, -4)
        obj = dict(sections={".text":dict(index=1, data=text, size=len(text), type=1, flags=6),
            ".rela.text":dict(type=4, size=len(rel), data=rel)}, symbols={"caller":export},
            records=[dict(), export, imported])
        linked = dict(sections={".text":dict(index=7)}, symbols={
            "caller":dict(info=18, other=0, section=7, value=4096),
            "provider":dict(info=18, other=0, section=7, value=4352)})
        return obj, linked

    @staticmethod
    def metadata():
        rows = [dict(index=0, metadata_section=".hia.abi", image_metadata_section=".hia.abi"),
                dict(index=1, metadata_section=".hia.abi", image_metadata_section=".hia.abi")]
        objects = [dict(sections={".hia.abi":dict(type=1, flags=0, alignment=8, data=b"A"*8)}),
                   dict(sections={".hia.abi":dict(type=1, flags=0, alignment=8, data=b"B"*8)})]
        images = [dict(sections={".hia.abi":dict(type=1, flags=0, alignment=8, address=0,
                                                data=b"A"*8+b"B"*8)}) for _ in range(2)]
        return rows, objects, images

    def test_actual_file_backed_load_bytes(self):
        self.assertEqual(image.loaded_bytes(self.load_image(), bytes(range(16)), 4100, 8),
                         bytes(range(4, 12)))

    def test_bss_cannot_stand_in_for_native_file_bytes(self):
        with self.assertRaisesRegex(ValueError, "No unique complete"):
            image.loaded_bytes(self.load_image(), bytes(range(16)), 4108, 8)

    def test_truncated_pt_load_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Truncated PT_LOAD"):
            image.loaded_bytes(self.load_image(), bytes(15), 4096, 8)

    def test_ambiguous_loaded_extent_is_rejected(self):
        parsed = self.load_image(); parsed["segments"] *= 2
        with self.assertRaisesRegex(ValueError, "No unique complete"):
            image.loaded_bytes(parsed, bytes(16), 4096, 8)

    def test_physical_alias_is_rejected(self):
        parsed = self.load_image(); parsed["segments"][0]["physical"] += 4096
        with self.assertRaisesRegex(ValueError, "physical image alias"):
            image.loaded_bytes(parsed, bytes(16), 4096, 8)

    def test_writeable_nonexecuting_segment_is_not_code(self):
        parsed = self.load_image(); parsed["segments"][0]["flags"] = 6
        with self.assertRaisesRegex(ValueError, "No unique complete"):
            image.loaded_bytes(parsed, bytes(16), 4096, 8)

    def test_address_overflow_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid image extent"):
            image.loaded_bytes(self.load_image(), bytes(16), (1 << 64)-4, 8)

    def test_complete_rel32_bytes_and_receipt(self):
        obj, linked = self.object_and_image()
        base, wanted, exports, relocations = image.relocate_text(obj, linked, ["caller"])
        self.assertEqual(base, 4096)
        self.assertEqual(wanted, b"\xe8"+struct.pack("<i", 251)+b"\xc3")
        self.assertEqual(exports, {"caller":4096})
        self.assertEqual(relocations, [dict(offset=1,target="provider",address=4352,displacement=251)])

    def test_negative_rel32_is_signed(self):
        obj, linked = self.object_and_image(); linked["symbols"]["provider"]["value"] = 2048
        self.assertEqual(image.relocate_text(obj, linked, ["caller"])[1],
                         b"\xe8"+struct.pack("<i", -2053)+b"\xc3")

    def test_relocated_high32_overflow_is_rejected(self):
        obj, linked = self.object_and_image(); linked["symbols"]["provider"]["value"] += 1 << 32
        with self.assertRaisesRegex(ValueError, "rel32 overflow"):
            image.relocate_text(obj, linked, ["caller"])

    def test_wrong_relocation_type_is_rejected(self):
        obj, linked = self.object_and_image()
        obj["sections"][".rela.text"]["data"] = struct.pack("<QQq", 1, (2 << 32)|2, -4)
        with self.assertRaisesRegex(ValueError, "Unsupported native relocation"):
            image.relocate_text(obj, linked, ["caller"])

    def test_wrong_relocation_addend_is_rejected(self):
        obj, linked = self.object_and_image()
        obj["sections"][".rela.text"]["data"] = struct.pack("<QQq", 1, (2 << 32)|4, 0)
        with self.assertRaisesRegex(ValueError, "Unsupported native relocation"):
            image.relocate_text(obj, linked, ["caller"])

    def test_relocation_over_existing_operand_is_rejected(self):
        obj, linked = self.object_and_image()
        obj["sections"][".text"]["data"] = b"\xe8\x01" + bytes(3) + b"\xc3"
        with self.assertRaisesRegex(ValueError, "unresolved direct call"):
            image.relocate_text(obj, linked, ["caller"])

    def test_undeclared_extra_export_is_rejected(self):
        obj, linked = self.object_and_image()
        extra = copy.deepcopy(obj["symbols"]["caller"]); extra["name"] = "unlisted"
        obj["symbols"]["unlisted"] = extra
        with self.assertRaisesRegex(ValueError, "public exports"):
            image.relocate_text(obj, linked, ["caller"])

    def test_import_target_must_be_public_code(self):
        obj, linked = self.object_and_image(); linked["symbols"]["provider"]["info"] = 17
        with self.assertRaisesRegex(ValueError, "public code symbol"):
            image.relocate_text(obj, linked, ["caller"])

    def test_duplicate_relocation_is_rejected(self):
        obj, linked = self.object_and_image()
        obj["sections"][".rela.text"]["data"] *= 2; obj["sections"][".rela.text"]["size"] *= 2
        with self.assertRaisesRegex(ValueError, "Unsupported native relocation"):
            image.relocate_text(obj, linked, ["caller"])

    def test_relocations_outside_text_are_rejected(self):
        obj, linked = self.object_and_image()
        obj["sections"][".rela.data"] = dict(type=4,size=24,data=bytes(24))
        with self.assertRaisesRegex(ValueError, "Unexpected native relocation"):
            image.relocate_text(obj, linked, ["caller"])

    def test_metadata_preserves_full_chunks_and_order(self):
        rows, objects, images = self.metadata()
        bound = image.metadata_binding(rows, objects, images)
        self.assertEqual(bound[0]["bytes"], 16)
        self.assertEqual(bound[0]["sha256"], plan.sha(b"A"*8+b"B"*8))
        self.assertEqual([r["offset"] for r in bound[0]["chunks"]], [0, 8])

    def test_metadata_tail_corruption_is_rejected(self):
        rows, objects, images = self.metadata()
        images[1]["sections"][".hia.abi"]["data"] = b"A"*8+b"B"*7+b"C"
        with self.assertRaisesRegex(ValueError, "Complete metadata differs"):
            image.metadata_binding(rows, objects, images)

    def test_metadata_reordering_is_rejected(self):
        rows, objects, images = self.metadata()
        for parsed in images: parsed["sections"][".hia.abi"]["data"] = b"B"*8+b"A"*8
        with self.assertRaisesRegex(ValueError, "Complete metadata differs"):
            image.metadata_binding(rows, objects, images)

    def test_metadata_may_not_be_made_allocated(self):
        rows, objects, images = self.metadata()
        images[0]["sections"][".hia.abi"]["flags"] = 2
        with self.assertRaisesRegex(ValueError, "Complete metadata differs"):
            image.metadata_binding(rows, objects, images)

    def test_metadata_cannot_skip_second_image(self):
        rows, objects, images = self.metadata()
        with self.assertRaisesRegex(ValueError, "both final images"):
            image.metadata_binding(rows, objects, images[:1])

    def test_metadata_extra_output_marker_is_rejected(self):
        rows, objects, images = self.metadata()
        images[0]["sections"][".hia.extra"] = copy.deepcopy(images[0]["sections"][".hia.abi"])
        with self.assertRaisesRegex(ValueError, "Final metadata section inventory"):
            image.metadata_binding(rows, objects, images)

    def test_metadata_extra_input_marker_is_rejected(self):
        rows, objects, images = self.metadata()
        objects[0]["sections"][".hia.extra"] = copy.deepcopy(objects[0]["sections"][".hia.abi"])
        with self.assertRaisesRegex(ValueError, "Native metadata section inventory"):
            image.metadata_binding(rows, objects, images)

    def test_input_metadata_alignment_is_bound(self):
        rows, objects, images = self.metadata()
        objects[0]["sections"][".hia.abi"]["alignment"] = 4
        with self.assertRaisesRegex(ValueError, "Input metadata permissions"):
            image.metadata_binding(rows, objects, images)


if __name__ == "__main__":
    unittest.main(verbosity=2)
