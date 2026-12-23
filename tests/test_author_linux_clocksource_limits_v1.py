#!/usr/bin/env python3
"""Exact source, derivation, profile and retained-refusal controls; no compiler."""
import hashlib
import json
import os
from pathlib import Path
import stat
import unittest
import author_linux_clocksource_limits_v1 as author
import linux_clocksource_limits_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REFUSALS = []


class ClocksourceLimitsAuthorControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / author.SOURCE_REL).read_bytes()
        cls.program = vm.parse(cls.raw.decode("ascii"))

    def isolated_root(self, label):
        parent = Path(os.environ["HEPTA_CLOCK_LIMITS_CONTROL_WORK"]).resolve()
        self.assertTrue(parent.is_dir())
        target = parent / label
        target.mkdir()
        for relative in author.source_paths():
            source, destination = ROOT / relative, target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(source.read_bytes())
            destination.chmod(stat.S_IMODE(source.stat().st_mode))
        return target

    def test_01_exact_original_hia_and_canonical_documents(self):
        checked = author.check(ROOT)
        self.assertEqual(checked["status"], "PASS_SOURCE_IDENTITY")
        self.assertEqual(checked["functions"], 4)
        self.assertEqual(checked["source_counts"], {"functions": 4, "blocks": 14, "instructions": 150})
        self.assertEqual(len(checked["pinned_inputs"]), 16)
        self.assertEqual(author.generated_source(), self.raw)
        self.assertEqual(author.generated_source(), author.generated_source())
        self.assertEqual((ROOT / author.ABI_REL).read_bytes(), author.abi_bytes())
        self.assertEqual((ROOT / author.SOURCE_LOCK).read_bytes(), author.source_lock_bytes())
        self.assertEqual(author.identity(self.raw), {
            "bytes": 9449, "sha256": "bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f",
            "git_blob": "ae58e8cb1be90044fba17f7ab44b910e8e2701b5"})

    def test_02_fifteen_divider_edits_restore_complete_parent(self):
        parent = (ROOT / author.PARENT_HIA).read_bytes()
        prefix, functions = author.whole_functions(parent)
        _, new = author.whole_functions(self.raw)
        original = functions["lktime_units_div_1000_v1"]
        actual = new[vm.DIVIDER]
        self.assertEqual(len(author.DIVIDER_EDITS), 15)
        self.assertEqual(author.apply_edits(original, author.DIVIDER_EDITS), actual)
        restored = author.apply_edits(actual, author.DIVIDER_EDITS, inverse=True)
        self.assertEqual(restored, original)
        all_parent = prefix + "".join(restored if name == "lktime_units_div_1000_v1" else text
                                     for name, text in functions.items())
        self.assertEqual(all_parent.encode(), parent)
        self.assertEqual(author.identity(parent)["git_blob"], "6596b3f8b21e83a563569c7aa0aee4a995cccbdd")
        proof = author.derivation_report(ROOT)
        self.assertTrue(proof["complete_parent_restored"])
        self.assertEqual(proof["unchanged_parent_functions"], 3)

    def test_03_complete_author_and_interpreter_parent_inverse(self):
        baseline = (ROOT / author.BASELINE_AUTHOR).read_text()
        current = (ROOT / "tools/author_linux_clocksource_limits_v1.py").read_text()
        marker = "\n# The original candidate author is retained as a complete immutable data fixture.\n"
        self.assertEqual(current.count(marker), 1)
        first = current.index(marker)
        last = current.index("def main():\n", first)
        restored = current[:first] + current[last:]
        self.assertEqual(restored.count("def candidate_check(root):"), 1)
        restored = restored.replace("def candidate_check(root):", "def check(root):")
        self.assertEqual(restored, baseline)
        self.assertEqual(author.identity(baseline.encode())["git_blob"], "4a94dd7054a2fb6e7af21501eb31a174ff84ea8b")
        old_vm = (ROOT / author.INTERPRETER_PARENT).read_text()
        new_vm = (ROOT / author.INTERPRETER_PATH).read_text()
        self.assertEqual(len(author.INTERPRETER_EDITS), 10)
        self.assertEqual(author.apply_edits(old_vm, author.INTERPRETER_EDITS), new_vm)
        self.assertEqual(author.apply_edits(new_vm, author.INTERPRETER_EDITS, inverse=True), old_vm)
        self.assertEqual(author.identity(old_vm.encode())["git_blob"], "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77")

    def test_04_exact_three_signatures_and_six_word_boundary(self):
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual([row["name"] for row in abi["exports"]], list(vm.EXPORTS))
        for row, codes, effects, words in zip(abi["exports"], ([1], [1], [1,1,1,1,7]), (8,8,12), (1,1,6)):
            self.assertEqual(row["parameter_codes"], codes)
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["effect_mask"], effects)
            self.assertEqual(row["metadata_contract"], 1)
            self.assertEqual(row["scalar_register_words"], words)
            self.assertEqual(sum(2 if code in (6,7) else 1 for code in codes), words)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["output"]["bytes"], 16)
        self.assertEqual(abi["output"]["layout"], [
            {"name":"max_nsecs","offset":0,"bytes":8}, {"name":"max_cycles","offset":8,"bytes":8}])
        self.assertEqual(abi["output"]["failure_return_u64"], str((1 << 64) - 22))

    def test_05_all_locked_linux_definitions_and_integer_types(self):
        lock = json.loads((ROOT / author.SOURCE_LOCK).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 11)
        originals = {}
        for row in lock["files"]:
            raw = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(author.identity(raw), {key:row[key] for key in ("bytes","sha256","git_blob")})
            self.assertEqual(row["path"], row["local_path"])
            originals[row["origin_path"]] = raw.decode()
        self.assertEqual(set(lock["definitions"]), {
            "clocksource_max_adjustment", "clocksource_update_max_deferment",
            "clocks_calc_max_nsecs", "clocksource_cyc2ns"})
        for definition in lock["definitions"].values():
            self.assertEqual(originals[definition["origin_path"]].count(definition["text"]), 1)
        maxn = lock["definitions"]["clocks_calc_max_nsecs"]["text"]
        self.assertIn("do_div(max_cycles, mult+maxadj);", maxn)
        self.assertIn("max_cycles = min(max_cycles, mask);", maxn)
        self.assertIn("clocksource_cyc2ns(max_cycles, mult - maxadj, shift)", maxn)
        self.assertIn("max_nsecs >>= 1;", maxn)
        self.assertIn("(cs->mask >> 1) + (cs->mask >> 2) + (cs->mask >> 3)",
                      lock["definitions"]["clocksource_update_max_deferment"]["text"])
        generic = originals["include/asm-generic/div64.h"]
        self.assertIn("#if BITS_PER_LONG == 64", generic)
        self.assertIn("uint32_t __base = (base);", generic)
        self.assertIn("(n) = ((uint64_t)(n)) / __base;", generic)
        self.assertIn("typedef unsigned int __u32;", originals["include/uapi/asm-generic/int-ll64.h"])
        self.assertIn("typedef unsigned long long __u64;", originals["include/uapi/asm-generic/int-ll64.h"])

    def test_06_original_toolchain_capacity_and_no_expansion(self):
        lock = json.loads((ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json").read_bytes())
        self.assertEqual(lock["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(lock["link_payload_limits"], {"blocks":1536,"functions":128,"instructions":8192})
        self.assertEqual(lock["metadata_contract"], 1)
        self.assertFalse(lock["capacity_extension"])
        self.assertFalse(lock["alloc_allowed_in_link_profile"])
        self.assertEqual(lock["compiler_sha256"], "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07")
        self.assertEqual(tuple(self.program), (*vm.EXPORTS, vm.DIVIDER))
        self.assertNotIn("alloc", self.raw.decode())
        self.assertNotIn("int.div", self.raw.decode())

    def test_07_store_dominance_local_calls_and_loop_types(self):
        stores, calls = [], []
        for function, body in self.program.items():
            for label, block in body["blocks"].items():
                for instruction in block["instructions"]:
                    if instruction[0] == "store":
                        stores.append((function, label))
                    if instruction[0] == "assign" and instruction[3] == "call":
                        calls.append((function, label, instruction[-1]))
        self.assertEqual(stores, [(vm.MAX_NSECS, "calculate")] * 16)
        self.assertEqual(calls, [(vm.ADJUST, "start", vm.DIVIDER), (vm.MAX_NSECS, "bound", vm.DIVIDER)])
        self.assertNotIn("buffer.load", self.raw.decode())
        for name in ("loop", "next_bit", "subtract", "keep"):
            self.assertEqual(tuple(t for _,t in self.program[vm.DIVIDER]["blocks"][name]["parameters"]), ("u64",)*5)
        self.assertEqual(vm.INSTRUCTION_FUEL, {
            vm.ADJUST:1103, vm.RAW_DELTA:9, vm.MAX_NSECS:1205, vm.DIVIDER:1096})
        self.assertEqual(4 + 65*3 + 64*10 + 64*4 + 1, 1096)
        self.assertEqual(4 + 7 + 8 + 4 + 86 + 1096, 1205)
        self.assertEqual(vm.BLOCK_FUEL, {vm.ADJUST:196, vm.RAW_DELTA:1, vm.MAX_NSECS:200, vm.DIVIDER:195})
        self.assertEqual(self.program[vm.MAX_NSECS]["blocks"]["invalid"]["instructions"][-1], ("return","errno_einval"))

    def test_08_complete_generated_documents_refuse_any_extra_bytes(self):
        for index, relative in enumerate((author.SOURCE_REL, author.ABI_REL, author.SOURCE_LOCK)):
            root = self.isolated_root("own-tamper-%d" % index)
            path = root / relative
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(AssertionError) as caught:
                author.check(root)
            SOURCE_REFUSALS.append({"path":relative, "error":str(caught.exception),
                                    "kind":"complete-document-byte-change"})

    def test_09_parent_and_linux_bytes_and_original_mode_are_bound(self):
        paths = (author.PARENT_HIA,
                 "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c",
                 "compatibility/hia-link-disjoint-toolchain-lock.json")
        for index, relative in enumerate(paths):
            root = self.isolated_root("pin-tamper-%d" % index)
            path = root / relative
            if index == 2:
                path.chmod(0o600)
            else:
                path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(AssertionError) as caught:
                author.check(root)
            SOURCE_REFUSALS.append({"path":relative,"error":str(caught.exception),
                "kind":"mode-change" if index == 2 else "parent-bytes-change"})

    def test_10_exact_explicit_source_closure_and_full_reads(self):
        declared = author.source_paths()
        self.assertEqual(len(declared), 28)
        self.assertEqual(tuple(sorted(set(declared))), declared)
        for name in declared:
            self.assertFalse(Path(name).is_absolute())
            self.assertNotIn("..", Path(name).parts)
            path = ROOT / name
            self.assertTrue(path.is_file() and not path.is_symlink())
            self.assertTrue(path.read_bytes())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertFalse(any("__pycache__" in name for name in declared))


if __name__ == "__main__":
    unittest.main()
