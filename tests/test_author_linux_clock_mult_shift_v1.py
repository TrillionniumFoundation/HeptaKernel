#!/usr/bin/env python3
"""Source identity, full derivation and exact profile controls; no compiler."""
import hashlib
import json
import os
from pathlib import Path
import stat
import unittest
import author_linux_clock_mult_shift_v1 as author
import linux_clock_mult_shift_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REFUSALS = []


class ClockMultShiftAuthorControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / author.SOURCE_REL).read_bytes()
        cls.fixture = (ROOT / author.FIXTURE_REL).read_text("ascii")
        cls.program = vm.parse(cls.raw.decode("ascii"))

    def isolated_root(self, label):
        parent = Path(os.environ["HEPTA_CLOCK_MULT_CONTROL_WORK"]).resolve()
        self.assertTrue(parent.is_dir())
        target = parent / label
        target.mkdir()
        for relative in author.source_paths():
            source = ROOT / relative
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(source.read_bytes())
            destination.chmod(stat.S_IMODE(source.stat().st_mode))
        return target

    def test_01_authored_source_and_exact_canonical_documents(self):
        result = author.check(ROOT)
        self.assertEqual(result["status"], "PASS_SOURCE_IDENTITY")
        self.assertEqual(result["source_counts"], {"functions": 2, "blocks": 16, "instructions": 106})
        self.assertEqual(len(result["pins"]), 14)
        self.assertEqual(author.derive_source(self.fixture), self.raw)
        self.assertEqual(author.derive_source(self.fixture), author.derive_source(self.fixture))
        self.assertEqual((ROOT / author.ABI_REL).read_bytes(), author.abi_bytes(self.raw))
        self.assertEqual((ROOT / author.LOCK_REL).read_bytes(), author.encoded(author.SOURCE_LOCK))

    def test_02_all_fifteen_divider_edits_restore_complete_parent(self):
        self.assertEqual(len(author.DIVIDER_EDITS), 15)
        private = author.functions(self.raw.decode("ascii"))[author.DIVIDER]
        original = author.functions(self.fixture)["lktime_units_div_1000_v1"]
        self.assertEqual(author.apply_edits(original, author.DIVIDER_EDITS), private)
        self.assertEqual(author.apply_edits(private, [(new, old) for old, new in reversed(author.DIVIDER_EDITS)]), original)
        self.assertEqual(author.restore_parent(self.raw, self.fixture), self.fixture)
        report = author.inverse_report(self.raw, self.fixture)
        self.assertTrue(report["complete_parent_restored"])
        self.assertEqual(report["complete_parent_functions"], 4)
        self.assertEqual(report["unchanged_parent_functions"], 3)
        self.assertEqual(hashlib.sha1(b"blob 5278\0" + self.fixture.encode()).hexdigest(),
                         "6596b3f8b21e83a563569c7aa0aee4a995cccbdd")

    def test_03_identical_published_three_scalar_mutbuf_abi_shape(self):
        new = json.loads((ROOT / author.ABI_REL).read_bytes())
        old = json.loads((ROOT / "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json").read_bytes())
        for field in ("parameter_codes", "result_code", "effect_mask", "metadata_contract", "scalar_register_words"):
            self.assertEqual(new["exports"][0][field], old["exports"][0][field])
        self.assertEqual(new["exports"][0]["parameter_codes"], [1, 1, 1, 7])
        self.assertEqual(new["exports"][0]["scalar_register_words"], 5)
        self.assertEqual(new["imports"], [])
        self.assertEqual(new["output_fields"], [
            {"name": "mult", "offset": 0, "bytes": 4, "encoding": "little-endian u32"},
            {"name": "shift", "offset": 4, "bytes": 4, "encoding": "little-endian u32"}])
        self.assertEqual(new["invalid_return"], str((1 << 64) - 22))

    def test_04_full_linux_definition_division_branch_and_type_pins(self):
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 11)
        for row in lock["files"]:
            self.assertEqual(author.identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
        c = (ROOT / "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c").read_text()
        self.assertEqual(c.count(author.LINUX_DEFINITION), 1)
        self.assertIn("for (sft = 32; sft > 0; sft--)", author.LINUX_DEFINITION)
        self.assertIn("do_div(tmp, from);", author.LINUX_DEFINITION)
        self.assertIn("*mult = tmp;\n\t*shift = sft;", author.LINUX_DEFINITION)
        generic = (ROOT / "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h").read_text()
        self.assertIn("#if BITS_PER_LONG == 64", generic)
        self.assertIn("(n) = ((uint64_t)(n)) / __base;", generic)
        self.assertIn("uint32_t __base = (base);", generic)
        header = (ROOT / "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h").read_text()
        self.assertIn("typedef unsigned int __u32;", header)
        self.assertIn("typedef unsigned long long __u64;", header)

    def test_05_published_capacity_and_no_profile_expansion(self):
        lock = json.loads((ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json").read_bytes())
        self.assertEqual(lock["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(lock["link_payload_limits"], {"blocks": 1536, "functions": 128, "instructions": 8192})
        self.assertEqual(lock["metadata_contract"], 1)
        self.assertFalse(lock["capacity_extension"])
        self.assertFalse(lock["alloc_allowed_in_link_profile"])
        self.assertEqual(lock["compiler_sha256"], "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07")
        self.assertEqual(tuple(self.program), (vm.ENTRY, vm.DIVIDER))

    def test_06_only_publish_stores_and_no_input_or_output_loads(self):
        public = self.program[vm.ENTRY]
        stores = []
        calls = []
        for label, block in public["blocks"].items():
            for instruction in block["instructions"]:
                if instruction[0] == "store":
                    stores.append(label)
                if instruction[0] == "assign" and instruction[3] == "call":
                    calls.append((label, instruction[-1]))
        self.assertEqual(stores, ["publish"] * 8)
        self.assertEqual(calls, [("trial", vm.DIVIDER)])
        self.assertNotIn("buffer.load", self.raw.decode())
        self.assertNotIn("int.div", self.raw.decode())
        self.assertEqual(public["blocks"]["start"]["instructions"][-1][0], "branch")
        self.assertEqual(public["blocks"]["invalid"]["instructions"][-1], ("return", "invalid_errno"))

    def test_07_every_loop_carried_signature_and_bounded_cost(self):
        expected = {
            (vm.ENTRY, "range_loop"): ("u64", "u64", "u64", "u64", "mutbuf"),
            (vm.ENTRY, "trial"): ("u64", "u64", "u64", "u64", "mutbuf"),
            (vm.ENTRY, "decrement"): ("u64", "u64", "u64", "u64", "u64", "mutbuf"),
            (vm.DIVIDER, "loop"): ("u64",) * 5,
            (vm.DIVIDER, "next_bit"): ("u64",) * 5,
            (vm.DIVIDER, "subtract"): ("u64",) * 5,
            (vm.DIVIDER, "keep"): ("u64",) * 5,
        }
        for (function, block), types in expected.items():
            self.assertEqual(tuple(t for _, t in self.program[function]["blocks"][block]["parameters"]), types)
        self.assertEqual(4 + 65*3 + 64*10 + 64*4 + 1, 1096)
        self.assertEqual(63 + 7*32 + 9*32 + 5*32 + 32*1096, 35807)
        self.assertEqual(6 + 2*32 + 32 + 32 + 32*195, 6374)
        self.assertEqual(author.ABI_BASE["bounded_text_execution"]["transitive_instructions_max"], vm.INSTRUCTION_FUEL[vm.ENTRY])

    def test_08_complete_generated_source_abi_and_lock_tamper_refused(self):
        for index, relative in enumerate((author.SOURCE_REL, author.ABI_REL, author.LOCK_REL)):
            root = self.isolated_root("own-tamper-%d" % index)
            path = root / relative
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(ValueError) as caught:
                author.check(root)
            SOURCE_REFUSALS.append({"path": relative, "error": str(caught.exception), "kind": "complete-document-byte-change"})

    def test_09_parent_fixture_linux_source_and_mode_tamper_refused(self):
        paths = (author.FIXTURE_REL,
                 "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c",
                 "compatibility/hia-link-disjoint-toolchain-lock.json")
        for index, relative in enumerate(paths):
            root = self.isolated_root("pin-tamper-%d" % index)
            path = root / relative
            if index == 2:
                path.chmod(0o600)
            else:
                path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(ValueError) as caught:
                author.check(root)
            SOURCE_REFUSALS.append({"path": relative, "error": str(caught.exception),
                                    "kind": "mode-change" if index == 2 else "parent-bytes-change"})

    def test_10_exact_complete_local_source_closure(self):
        declared = author.source_paths()
        actual = sorted(relative for relative in declared if (ROOT / relative).is_file())
        self.assertEqual(actual, declared)
        self.assertEqual(len(declared), 24)
        self.assertEqual(len(set(declared)), 24)
        self.assertTrue(all(not Path(path).is_absolute() and ".." not in Path(path).parts for path in declared))
        self.assertFalse(any("__pycache__" in path for path in declared))


if __name__ == "__main__":
    unittest.main()
