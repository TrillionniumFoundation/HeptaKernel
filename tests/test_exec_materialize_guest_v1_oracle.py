#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic dump regressions; no HIA, compiled subject or guest executes."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "materializer_saved_oracle", Path(__file__).with_name("exec_materialize_guest_v1_oracle.py"))
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)
MASK = (1 << 64) - 1
put = lambda raw, offset, value: struct.pack_into("<Q", raw, offset, value)


class SavedMemoryOracleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="materializer-oracle-unit-")
        self.root = Path(self.temporary.name)
        self.inputs, self.guest = self.root / "image", self.root / "guest"
        self.inputs.mkdir()
        self.guest.mkdir()
        self.prepare()

    def tearDown(self):
        self.temporary.cleanup()

    def prepare(self, *, name="whole-eight-pages-bank1", expected=0, registers=None, no_payload=False):
        self.plan = dict(name=name, expected=expected,
                         args=[0, 0, oracle.CBASE, oracle.CONTEXT_BYTES, oracle.WBASE, oracle.WORK_BYTES],
                         registers=registers or {}, no_payload=no_payload)
        bases = dict(context=oracle.CBASE, work=oracle.WBASE, root=oracle.RBASE)
        bases.update({"old" + str(i): 0xC01000 + i * 4096 for i in range(6)})
        bases.update({"new" + str(i): 0xC07000 + i * 4096 for i in range(8)})
        self.layout = []
        offset = 0
        for name in oracle.NAMES:
            self.layout.append(dict(name=name, base=bases[name], bytes=oracle.SIZES[name],
                                    snapshot_offset=offset))
            offset += oracle.SIZES[name]
        original = {name: bytearray(oracle.SIZES[name]) for name in oracle.NAMES}
        context, work, root = (original[name] for name in ("context", "work", "root"))
        for i in range(6):
            put(context, 53440 + 8 * i, bases["old" + str(i)])
            original["old" + str(i)][:] = bytes([0x50 + i]) * 4096
        for i in range(8):
            put(work, 128 + 8 * i, bases["new" + str(i)])
            at = 24576 + 4096 * i if i < 6 else 86080 + 4096 * (i - 6)
            work[at:at + 4096] = bytes((i * 17 + j * 13 + 29) & 255 for j in range(4096))
            original["new" + str(i)][:] = bytes([0xE0 + i]) * 4096
        put(root, 0, oracle.RBASE + 4096 | 7)
        put(root, 4096, oracle.RBASE + 8192 | 7)
        put(root, 4104, oracle.RBASE + 16384 | 7)
        for i in range(512):
            put(root, 8192 + 8 * i, i * 0x200000 | 0x83)
        put(root, 16384, oracle.RBASE + 20480 | 7)
        put(root, 20480, bases["old0"] | 7)
        if no_payload:
            put(root, 8192 + 16, 0)
        self.original = {name: bytes(raw) for name, raw in original.items()}
        symbols = dict(native_disk_init_exec_materialize_v1=0x110000,
                       materialize_call=0x100200, materialize_return=0x100205,
                       stack_base=0x300000, stack_top=0x310000,
                       observation=0x200000, bootstrap_root=0x210000)
        self.binding = dict(input_directory=str(self.inputs), symbols=symbols,
                            inputs={name: dict(bytes=len(raw), sha256=oracle.digest(raw))
                                    for name, raw in self.original.items()})
        for name, raw in self.original.items():
            (self.inputs / (name + ".input")).write_bytes(raw)
        (self.guest / "before.bin").write_bytes(b"".join(self.original[name] for name in oracle.NAMES))
        for name, raw in self.original.items():
            after = raw
            if expected == 0 and name.startswith("new"):
                i = int(name[3:])
                at = 24576 + 4096 * i if i < 6 else 86080 + 4096 * (i - 6)
                after = self.original["work"][at:at + 4096]
            if name == "root":
                after = bytearray(after)
                for at, flags in ((0, 0x20), (8192 + 24, 0x60), (20480, 0x60)):
                    put(after, at, oracle.word(after, at) | flags)
            (self.guest / (name + ".after")).write_bytes(after)
        obs = bytearray(256)
        for at, value in ((0, oracle.MAGIC), (8, 4), (16, oracle.MULTIBOOT_MAGIC),
                          (24, 1), (32, 1), (40, expected),
                          (48, self.plan["registers"].get("cr0", 0x80010011)),
                          (56, 0x210000 if self.plan["name"] == "actual-cr3" else oracle.RBASE),
                          (64, self.plan["registers"].get("cr4", 0x20)),
                          (72, self.plan["registers"].get("efer", 0xD00)),
                          (80, self.plan["registers"].get("rflags", 2)),
                          (88, symbols["stack_top"]), (96, symbols["stack_top"]),
                          (104, symbols["materialize_call"]), (112, symbols["materialize_return"]),
                          (120, symbols["native_disk_init_exec_materialize_v1"])):
            put(obs, at, value)
        for i, value in enumerate(self.plan["args"]):
            put(obs, 128 + 8 * i, value)
        (self.guest / "observation.bin").write_bytes(obs)

    def verify(self):
        return oracle.verify_case(self.guest, self.plan, self.layout, self.binding)

    def modify_word(self, name, offset, value):
        path = self.guest / name
        raw = bytearray(path.read_bytes())
        put(raw, offset, value)
        path.write_bytes(raw)

    def flip(self, name, offset):
        path = self.guest / name
        raw = bytearray(path.read_bytes())
        raw[offset] ^= 1
        path.write_bytes(raw)

    def test_complete_success_and_hardware_updates(self):
        result = self.verify()
        self.assertEqual(result["verified_destination_pages"], 8)
        self.assertEqual(result["verified_destination_bytes"], 32768)
        self.assertEqual(result["complete_after_bytes"], 727600)
        self.assertEqual(len(result["region_reports"]), 17)
        self.assertEqual(len(result["root_ad_changes"]["before_to_after"]), 3)
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertFalse(result["actual_provider_composition_qualified"])
        self.assertEqual(self.verify(), result)

    def test_last_word_in_eighth_page_corruption(self):
        self.flip("new7.after", 4095)
        with self.assertRaisesRegex(ValueError, "Complete saved output differs: new7"):
            self.verify()

    def test_eighth_page_copy_omission(self):
        (self.guest / "new7.after").write_bytes(self.original["new7"])
        with self.assertRaisesRegex(ValueError, "Complete saved output differs: new7"):
            self.verify()

    def test_guest_input_copy_corruptions(self):
        for at, name in ((0, "context"), (727599, "new7")):
            with self.subTest(name=name):
                self.prepare()
                self.flip("before.bin", at)
                with self.assertRaisesRegex(ValueError, "Guest before-copy differs from frozen input: " + name):
                    self.verify()

    def test_invalid_root_changes_are_rejected(self):
        rows = ((8192 + 24, 4, "permission"), (0, 0x40, "nonleaf dirty"),
                (20480 + 8 * 500, 0x20, "absent PTE"), (12288, 0x20, "unused page"))
        for at, mask, name in rows:
            with self.subTest(name=name):
                self.prepare()
                raw = (self.guest / "root.after").read_bytes()
                self.modify_word("root.after", at, oracle.word(raw, at) | mask)
                with self.assertRaisesRegex(ValueError, "Unexpected root bits"):
                    self.verify()

    def test_hardware_bits_cannot_be_cleared(self):
        at = self.layout[2]["snapshot_offset"]
        self.modify_word("before.bin", at, oracle.word(self.original["root"]) | 0x20)
        self.modify_word("root.after", 0, oracle.word(self.original["root"]))
        with self.assertRaisesRegex(ValueError, "cleared A/D"):
            self.verify()

    def test_short_dump_or_region_cannot_hide_last_word(self):
        path = self.guest / "new3.after"
        path.write_bytes(path.read_bytes()[:-8])
        with self.assertRaisesRegex(ValueError, "Wrong complete file extent"):
            self.verify()
        self.prepare()
        self.layout[-1]["bytes"] -= 8
        with self.assertRaisesRegex(ValueError, "Wrong complete region extent"):
            self.verify()

    def test_register_record_corruptions(self):
        rows = ((160, oracle.WBASE + 8, "six-word native arguments differ"),
                (40, 1, "u64 return status differs"),
                (112, 0x100206, "Observed linked call address differs"),
                (32, 2, "attempt/return counts differ"),
                (96, 0x30FFF8, "complete stack pointer"),
                (56, 0x210000, "active CR3 differs"),
                (16, 0, "Multiboot entry magic differs"),
                (248, 1, "Fault or unexpected reserved"))
        for at, value, message in rows:
            with self.subTest(offset=at):
                self.prepare()
                self.modify_word("observation.bin", at, value)
                with self.assertRaisesRegex(ValueError, message):
                    self.verify()

    def test_fault_and_truncated_observation_are_rejected(self):
        self.modify_word("observation.bin", 8, 255)
        self.modify_word("observation.bin", 192, 14)
        with self.assertRaisesRegex(ValueError, "did not complete"):
            self.verify()
        self.prepare()
        path = self.guest / "observation.bin"
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "Wrong complete file extent"):
            self.verify()

    def test_wrong_machine_mode_is_rejected(self):
        for at, value, name in ((48, 0x80000011, "cr0"), (64, 0x21020, "cr4"),
                                (72, 0x500, "efer"), (80, 0x402, "rflags")):
            with self.subTest(name=name):
                self.prepare()
                self.modify_word("observation.bin", at, value)
                with self.assertRaisesRegex(ValueError, "machine-mode bits differ: " + name):
                    self.verify()

    def test_valid_alternate_cr3_refusal(self):
        self.prepare(name="actual-cr3", expected=(-5) & MASK,
                     registers={"cr3": oracle.RBASE + 4096})
        result = self.verify()
        self.assertEqual(result["machine_mode"]["cr3"]["observed"], 0x210000)
        self.assertEqual(result["verified_destination_pages"], 0)

    def test_full_width_status_refusal(self):
        self.prepare(name="full-status-1-4294967296", expected=1 << 32, no_payload=True)
        self.plan["args"][1] = 1 << 32
        self.modify_word("observation.bin", 136, 1 << 32)
        self.assertEqual(self.verify()["observed_status"], 1 << 32)
        self.modify_word("observation.bin", 40, 0)
        with self.assertRaisesRegex(ValueError, "u64 return status differs"):
            self.verify()

    def test_unmapped_payload_is_required_for_no_payload_claim(self):
        self.prepare(name="extent-3-122879", expected=(-22) & MASK)
        self.plan["no_payload"] = True
        with self.assertRaisesRegex(ValueError, "lacks the unmapped payload"):
            self.verify()

    def test_if_refusal_preserves_all_memory(self):
        self.prepare(name="mode-if", expected=(-16) & MASK, registers={"rflags": 514}, no_payload=True)
        self.assertEqual(self.verify()["verified_destination_pages"], 0)
        self.flip("old5.after", 4095)
        with self.assertRaisesRegex(ValueError, "Complete saved output differs: old5"):
            self.verify()

    def test_pge_allowed_case_must_really_enable_pge(self):
        self.prepare(name="mode-pge-allowed", registers={"cr4": 160})
        self.assertEqual(self.verify()["verified_destination_pages"], 8)
        self.modify_word("observation.bin", 64, 32)
        with self.assertRaisesRegex(ValueError, "did not enable CR4.PGE"):
            self.verify()

    def test_input_and_dump_common_mode_corruption_is_rejected(self):
        path = self.inputs / "work.input"
        raw = bytearray(path.read_bytes())
        raw[24576] ^= 1
        path.write_bytes(raw)
        self.flip("before.bin", self.layout[1]["snapshot_offset"] + 24576)
        self.flip("new0.after", 0)
        with self.assertRaisesRegex(ValueError, "Frozen input identity differs: work"):
            self.verify()

    def test_overlapping_layout_is_rejected(self):
        self.layout[-1]["base"] = self.layout[-2]["base"]
        with self.assertRaisesRegex(ValueError, "Physical fixture regions overlap"):
            self.verify()

    def test_missing_input_pin_is_rejected(self):
        del self.binding["inputs"]["new7"]
        with self.assertRaisesRegex(ValueError, "complete frozen input identities"):
            self.verify()

    def test_pcid_model_case_is_not_given_guest_credit(self):
        self.plan["name"] = "mode-pcid"
        with self.assertRaisesRegex(ValueError, "no qemu64 guest qualification"):
            self.verify()

    def replace_frozen_input(self, name, value):
        self.original[name] = bytes(value)
        (self.inputs / (name + ".input")).write_bytes(value)
        self.binding["inputs"][name] = dict(bytes=len(value), sha256=oracle.digest(value))
        (self.guest / "before.bin").write_bytes(b"".join(self.original[n] for n in oracle.NAMES))
        (self.guest / (name + ".after")).write_bytes(value)

    def prepare_defect(self, control):
        self.control = control
        if control == "skip-last-pt-word":
            self.prepare(name="late-pt-word", expected=(-5) & MASK)
            work = bytearray(self.original["work"])
            put(work, 53248 + 4088, 1)
            put(work, 90176 + 4088, 1)
            self.replace_frozen_input("work", work)
        elif control == "truncate-handoff-status":
            self.prepare(name="full-status-1-4294967296", expected=1 << 32, no_payload=True)
            self.plan["args"][1] = 1 << 32
            self.modify_word("observation.bin", 136, 1 << 32)
        else:
            self.prepare()
        self.binding.update(native_text_address=0x110000, complete_native_text_bytes=0x1000)
        if control == "truncate-handoff-status":
            for at, value in ((8, 255), (32, 0), (40, 0), (96, 0),
                              (192, 14), (200, 0), (208, 0x110080), (216, oracle.WBASE)):
                self.modify_word("observation.bin", at, value)
        else:
            self.modify_word("observation.bin", 40, 0)
            for i in range(8):
                name = "new" + str(i)
                at = 24576 + 4096 * i if i < 6 else 86080 + 4096 * (i - 6)
                value = self.original["work"][at:at + 4096]
                if control == "skip-last-word":
                    value = value[:-4] + self.original[name][-4:]
                elif control == "skip-eighth-page" and i == 7:
                    value = self.original[name]
                (self.guest / (name + ".after")).write_bytes(value)

    def verify_defect(self):
        return oracle.verify_wrong_native_case(
            self.guest, self.plan, self.layout, self.binding, self.control)

    def test_four_exact_compiled_defects_are_recognized(self):
        for control in ("skip-last-pt-word", "skip-last-word", "skip-eighth-page", "truncate-handoff-status"):
            with self.subTest(control=control):
                self.prepare_defect(control)
                result = self.verify_defect()
                self.assertEqual(result["status"], "WRONG_NATIVE_REJECTED")
                self.assertEqual(result["recognized_defect"], control)
                self.assertEqual(result["complete_after_bytes"], 727600)
                self.assertEqual(len(result["region_reports"]), 17)
                self.assertEqual(result["observed_returns"], int(control != "truncate-handoff-status"))
                self.assertEqual(result["new_guest_executions"], 0)
                self.assertFalse(result["actual_provider_composition_qualified"])
                self.assertEqual(self.verify_defect(), result)

    def test_copy_defect_cannot_claim_an_arbitrary_fault(self):
        for control in ("skip-last-pt-word", "skip-last-word", "skip-eighth-page"):
            with self.subTest(control=control):
                self.prepare_defect(control)
                self.modify_word("observation.bin", 8, 255)
                self.modify_word("observation.bin", 192, 14)
                with self.assertRaisesRegex(ValueError, "unrelated reason"):
                    self.verify_defect()

    def test_handoff_fault_has_exact_native_input_fault_provenance(self):
        for at, value in ((192, 13), (200, 2), (208, 0x100100),
                          (216, 0x100000), (216, 0x420000), (32, 1),
                          (96, 0x310000), (40, 1), (248, 1), (136, 0)):
            with self.subTest(offset=at, value=value):
                self.prepare_defect("truncate-handoff-status")
                self.modify_word("observation.bin", at, value)
                with self.assertRaises(ValueError):
                    self.verify_defect()

    def test_compiled_defects_reject_unrelated_owned_memory_effects(self):
        for control in ("skip-last-pt-word", "skip-last-word", "skip-eighth-page", "truncate-handoff-status"):
            for filename, offset in (("before.bin", 0), ("old5.after", 4095), ("work.after", 522799)):
                with self.subTest(control=control, filename=filename):
                    self.prepare_defect(control)
                    self.flip(filename, offset)
                    with self.assertRaises(ValueError):
                        self.verify_defect()
        self.prepare_defect("skip-last-word")
        self.flip("new7.after", 4094)
        with self.assertRaisesRegex(ValueError, "unrelated memory effects: new7"):
            self.verify_defect()

    def test_eighth_page_control_rejects_a_different_omitted_page(self):
        self.prepare_defect("skip-eighth-page")
        (self.guest / "new6.after").write_bytes(self.original["new6"])
        (self.guest / "new7.after").write_bytes(self.original["work"][90176:94272])
        with self.assertRaisesRegex(ValueError, "unrelated reason"):
            self.verify_defect()

    def test_last_pt_word_control_requires_its_exact_bad_input_and_full_copy(self):
        self.prepare_defect("skip-last-pt-word")
        self.flip("new7.after", 4095)
        with self.assertRaisesRegex(ValueError, "unrelated memory effects: new7"):
            self.verify_defect()
        self.prepare_defect("skip-last-pt-word")
        work = bytearray(self.original["work"])
        put(work, 53248 + 4088, 0)
        self.replace_frozen_input("work", work)
        with self.assertRaisesRegex(ValueError, "exact malformed final page-table word"):
            self.verify_defect()

    def test_defect_root_changes_still_use_hardware_ad_rules(self):
        self.prepare_defect("skip-last-pt-word")
        raw = (self.guest / "root.after").read_bytes()
        self.modify_word("root.after", 8192 + 24, oracle.word(raw, 8192 + 24) | 4)
        with self.assertRaisesRegex(ValueError, "Unexpected root bits"):
            self.verify_defect()

    def test_unknown_or_normally_passing_code_gets_no_defect_credit(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, "Unknown compiled defect"):
            oracle.verify_wrong_native_case(self.guest, self.plan, self.layout, self.binding, "unlisted-mutant")
        with self.assertRaisesRegex(ValueError, "passed the unchanged normal oracle"):
            oracle.verify_wrong_native_case(self.guest, self.plan, self.layout, self.binding, "skip-last-word")


if __name__ == "__main__":
    unittest.main()
