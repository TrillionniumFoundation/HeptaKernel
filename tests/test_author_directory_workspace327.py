#!/usr/bin/env python3
"""Source/inverse refusal controls; no HIA compiler or native/guest execution."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("directory_workspace327_author", ROOT / "tools/author_directory_workspace327.py")
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)

class SourceInverseControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = {role: (ROOT / item["source"]).read_bytes() for role, item in author.SPECS.items()}
        cls.candidates = {role: author.derive(role, raw) for role, raw in cls.originals.items()}

    def rejected(self, role, candidate):
        with self.assertRaises(ValueError):
            author.verify_inverse(role, self.originals[role], candidate)

    def change(self, role, original_function, before, after):
        prefix, blocks = author.split_source(self.candidates[role])
        target = author.SPECS[role]["renames"].get(original_function, original_function)
        changed, matches = [], 0
        for name, block in blocks:
            if name == target:
                self.assertEqual(block.splitlines().count(before), 1)
                block = block.replace(before + "\n", after + "\n", 1)
                matches += 1
            changed.append(block)
        self.assertEqual(matches, 1)
        return (prefix + "".join(changed)).encode()

    def constant(self, role, function, name):
        blocks = dict(author.split_source(self.candidates[role])[1])
        target = author.SPECS[role]["renames"].get(function, function)
        found = re.findall(r"(?m)^  " + re.escape(name) + r':(?:u64|usize) = const\(\) \{"value":([0-9]+)\}$', blocks[target])
        self.assertEqual(len(found), 1)
        return int(found[0])

    def bad_constant(self, role, function, name, kind, good, bad):
        return self.change(role, function, f'  {name}:{kind} = const() {{"value":{good}}}',
                           f'  {name}:{kind} = const() {{"value":{bad}}}')

    def test_complete_four_source_and_73_function_inverse(self):
        report = author.check()
        self.assertEqual(report["original_function_count"], 73)
        self.assertEqual(report["literal_edit_count"], 22)
        self.assertEqual(sum(len(item["edited_functions"]) for item in author.SPECS.values()), 14)
        for role, candidate in self.candidates.items():
            with self.subTest(role=role):
                proof = author.verify_inverse(role, self.originals[role], candidate)
                self.assertTrue(proof["complete_source_inverse_equal"])
                self.assertTrue(all(row["complete_inverse_equal"] for row in proof["functions"]))
                self.assertEqual(candidate, (ROOT / author.SPECS[role]["target"]).read_bytes())

    def test_complete_original_byte_pin_refuses_a_changed_buffer(self):
        for role, original in self.originals.items():
            with self.subTest(role=role):
                with self.assertRaisesRegex(ValueError, "Pinned complete bytes differ"):
                    author.derive(role, original + b"\n")

    def test_missing_extra_and_reordered_functions_are_refused(self):
        prefix, blocks = author.split_source(self.candidates["activation"])
        variants = {
            "missing": prefix + "".join(text for _, text in blocks[:-1]),
            "extra": self.candidates["activation"].decode() +
                     "fn added_unreachable() -> (u64) effects() entry(start)\nblock start()\n"
                     '  v:u64 = const() {"value":0}\n  ret(v)\nend\n',
            "reordered": prefix + "".join(text for _, text in (blocks[1:2] + blocks[:1] + blocks[2:])),
        }
        for name, value in variants.items():
            with self.subTest(name=name):
                self.rejected("activation", value.encode())

    def test_old_import_or_helper_symbol_is_refused(self):
        for role, new, old in [
            ("claim", "native_directory_workspace327_admit", "native_default_task_workspace_admit"),
            ("mapping", "native_directory_workspace327_check", "native_default_task_workspace_check"),
            ("memory", "dwm327_build", "wm_build"),
        ]:
            with self.subTest(role=role):
                self.assertIn(new.encode(), self.candidates[role])
                self.rejected(role, self.candidates[role].replace(new.encode(), old.encode()))

    def test_old_provider_success_page_reply_is_refused(self):
        self.rejected("memory", self.bad_constant("memory", "wm_protocol_result", "pages", "u64", 329, 258))

    def test_logical_owner_length_cannot_replace_rounded_zero_or_claim(self):
        for function, name, kind in [
            ("native_disk_init_workspace_claim", "want_payload", "usize"),
            ("native_disk_init_workspace_claim", "zeroed_bytes", "u64"),
            ("native_disk_init_workspace_claim", "length", "u64"),
            ("workspace_claim_zero", "payload_bytes", "usize"),
        ]:
            with self.subTest(function=function, local=name):
                self.rejected("claim", self.bad_constant("claim", function, name, kind, 1339392, 1336192))

    def test_mapping_old_count_tail_and_guard_are_refused(self):
        for function, name, good, bad in [
            ("wp_header_word", "result7", 327, 256), ("wp_header_word", "result9", 7761920, 7471104),
            ("wp_header_word", "result23", 359, 288), ("wp_expected", "last", 1895, 1824),
        ]:
            with self.subTest(local=name):
                self.rejected("mapping", self.bad_constant("mapping", function, name, "u64", good, bad))

    def test_activation_complete_span_and_upper_guard_are_required(self):
        for function, name in [("wa_fixed_absent", "guard_high"), ("wa_tables", "after"), ("wa_install", "after")]:
            with self.subTest(function=function):
                self.rejected("activation", self.bad_constant("activation", function, name, "u64", 1895, 1824))

    def test_unrelated_256_parent_and_record_offsets_cannot_change(self):
        for role, function, local in [("activation", "wa_parents", "i0"), ("mapping", "wp_header_word", "result13")]:
            with self.subTest(role=role):
                self.assertEqual(self.constant(role, function, local), 256)
                self.rejected(role, self.bad_constant(role, function, local, "u64", 256, 327))

    def test_original_complete_boot_one_mib_values_remain_unchanged(self):
        old = dict(author.split_source(self.originals["memory"])[1])["wm_boot_valid"]
        new = dict(author.split_source(self.candidates["memory"])[1])["dwm327_boot_valid"]
        inverse = {value: key for key, value in author.SPECS["memory"]["renames"].items()}
        self.assertEqual(author.rename(new, inverse), old)
        self.assertEqual(old.count('{"value":1048576}'), 5)
        self.rejected("memory", self.candidates["memory"].replace(
            new.encode(), new.replace('{"value":1048576}', '{"value":1339392}', 1).encode(), 1))

    def test_new_memory_and_mapping_record_formats_refuse_old_magic(self):
        for role, function, local, ascii_magic, old_value in [
            ("memory", "wm_publish", "magic", b"HKD327M1", 3544417922787330888),
            ("memory", "wm_record_header", "v2", b"HKD327M1", 3544417922787330888),
            ("mapping", "wp_header_word", "result0", b"HKD327P1", 3544421199847377736),
            ("mapping", "wp_materialize", "magic", b"HKD327P1", 3544421199847377736),
        ]:
            value = int.from_bytes(ascii_magic, "little")
            with self.subTest(role=role, function=function):
                self.assertEqual(self.constant(role, function, local), value)
                self.rejected(role, self.bad_constant(role, function, local, "u64", value, old_value))

    def test_undeclared_body_instruction_and_effect_changes_are_refused(self):
        original = self.candidates["activation"]
        self.assertIn(b"x86.fence.mfence()", original)
        self.rejected("activation", original.replace(b"x86.fence.mfence()", b"x86.fence.lfence()", 1))
        self.rejected("activation", original.replace(
            b"effects(privilege,atomic,read,write,trap)", b"effects(privilege,read,write,trap)", 1))

    def test_independent_geometry_and_all_327_leaf_addresses(self):
        logical, base = 1_336_192, 0x620000
        pages = (logical + 4095) // 4096
        end = base + pages * 4096
        self.assertEqual((pages, end, end - base - logical), (327, 0x767000, 3200))
        self.assertEqual((base - 4096, end + 4096, pages + 2), (0x61F000, 0x768000, 329))
        self.assertLess(end + 4096, 0x7FF000)
        first, after = self.constant("mapping", "wp_expected", "first"), self.constant("mapping", "wp_expected", "last")
        self.assertEqual((first, after), (1568, 1895))
        self.assertEqual(self.constant("activation", "wa_tables", "first"), first)
        self.assertEqual(self.constant("activation", "wa_tables", "after"), after)
        self.assertEqual(self.constant("activation", "wa_fixed_absent", "guard_low"), first - 1)
        self.assertEqual(self.constant("activation", "wa_fixed_absent", "guard_high"), after)
        leaves = {index: (base + (index - first) * 4096) | 0x8000000000000003 for index in range(first, after)}
        self.assertEqual(len(leaves), 327)
        self.assertEqual(leaves[first] & 0x000FFFFFFFFFF000, base)
        self.assertEqual(leaves[after - 1] & 0x000FFFFFFFFFF000, end - 4096)
        self.assertNotIn(first - 1, leaves)
        self.assertNotIn(after, leaves)
        self.assertEqual((first - 3 * 512, after - 3 * 512), (32, 359))
        self.assertEqual(self.constant("memory", "wm_header", "v13"), end + 4096)
        for function in ["wm_e820_prepare", "wm_reservation_prepare", "wm_protocol_result"]:
            self.assertEqual(self.constant("memory", function, "pages"), 329)
        self.assertEqual(self.constant("claim", "workspace_claim_zero", "payload_bytes"), pages * 4096)

    def test_real_generated_abi_mutation_is_refused(self):
        outputs, _ = author.build()
        with tempfile.TemporaryDirectory(prefix="inverse-abi-control-", dir=ROOT.parent) as tmp:
            root = Path(tmp)
            inputs = {item["source"] for item in author.SPECS.values()} | {item["path"] for item in author.ABI_PINS.values()}
            for path in inputs:
                destination = root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((ROOT / path).read_bytes())
            for path, raw in outputs.items():
                destination = root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
            self.assertEqual(author.check(root)["status"], "PASS")
            target = root / "compatibility/directory-workspace327-claim-abi.json"
            payload = json.loads(target.read_text())
            payload["exports"]["native_disk_init_directory_workspace327_claim"]["exact_root_bytes"][2] = 1336192
            target.write_text(json.dumps(payload))
            with self.assertRaisesRegex(ValueError, "Generated source/ABI differs"):
                author.check(root)

    def test_contracts_keep_phase_gap_and_no_execution_claims(self):
        outputs, _ = author.build()
        for path, raw in outputs.items():
            if not path.endswith(".json"):
                continue
            with self.subTest(path=path):
                abi = json.loads(raw)
                self.assertEqual(abi["status"], "SOURCE_ONLY")
                self.assertEqual([abi["qualification"][key] for key in (
                    "actual_hia_compiler_processes", "actual_native_calls", "actual_guest_executions")], [0, 0, 0])
                self.assertFalse(abi["qualification"]["default_runtime_integrated"])
                self.assertTrue(any("cannot be directly chained" in text for text in abi["remaining_obligations"]))
        mapping = json.loads(outputs["compatibility/directory-workspace327-mapping-abi.json"])
        self.assertTrue(mapping["mapping_relation"]["original_loader_aliases_preserved"])
        self.assertTrue(mapping["input"]["initial_stage_only"])
        self.assertEqual(mapping["original_domain_checker"]["symbol"], "native_default_task_domain_paging_check")
        self.assertEqual(mapping["original_domain_checker"]["static_call_sites"], ["dwp327_paging0", "dwp327_paging1"])

    def test_original_profiles_and_privileged_public_abi_are_retained(self):
        for role in ("memory", "claim", "mapping"):
            self.assertEqual(self.candidates[role].splitlines()[0], b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf")
        self.assertEqual(self.candidates["activation"].splitlines()[:3], [
            b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf", b"exports(f0)",
            b"fn f0(root:u64,before:u64,candidate:u64,resident_end:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)",
        ])
        self.assertEqual(self.constant("activation", "wa_geometry", "ceiling"), 6152192)

if __name__ == "__main__":
    unittest.main(verbosity=2)
