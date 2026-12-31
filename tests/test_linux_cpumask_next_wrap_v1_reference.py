#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/provenance contracts only; no compiler, decoder, library or target."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_cpumask_next_wrap_v1_reference as reference


class ReferenceSourceTests(unittest.TestCase):
    def copied_inputs(self, root):
        lock = reference.checked_lock()
        names = [reference.LOCK, reference.UNIT, *(row["local_path"] for row in lock["files"])]
        for name in names:
            source, destination = ROOT / name, root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
            destination.chmod(source.stat().st_mode & 0o777)
        return lock

    def test_complete_original_identity_binding(self):
        evidence = reference.original_sources()
        self.assertEqual(evidence["original_file_count"], 20)
        self.assertEqual(evidence["original_file_bytes"], 225155)
        self.assertEqual(evidence["unique_regions"], 61)
        self.assertEqual(evidence["unique_region_bytes"], 8213)
        self.assertTrue(all(row["mode"] == 0o644 for row in evidence["files"].values()))

    def test_exact_regions_and_critical_original_fallback(self):
        unit, regions = reference.original_definitions()
        self.assertEqual(unit, (ROOT / reference.UNIT).read_bytes())
        self.assertEqual(len(regions), 61)
        self.assertIn(b"bit = find_first_bit(addr, offset);", unit)
        self.assertEqual(unit.count(b"return find_next_bit_wrap(cpumask_bits(src), small_cpumask_bits, n + 1);"), 2)
        self.assertEqual(sum(row["occurrences"] for row in regions), 69)
        self.assertEqual(sum(row["occurrences"] * row["bytes"] for row in regions), 9400)

    def test_recursive_shared_originals_are_not_omitted(self):
        found = set(reference.source_paths())
        self.assertTrue(set(reference.common.source_paths()).issubset(found))
        old = reference.common.original_sources()
        self.assertEqual(len(old["files"]), 23)
        self.assertTrue({ROOT / name for name in old["files"]}.issubset(found))
        self.assertIn(ROOT / reference.LOCK, found)
        self.assertIn(ROOT / reference.UNIT, found)
        self.assertIn(Path(reference.__file__).resolve(), found)
        self.assertIn(Path(__file__).resolve(), found)

    def test_real_int_unsigned_and_struct_abi(self):
        signatures = reference.c_signatures()
        self.assertEqual(set(signatures), set(reference.EXPORTS))
        for name, extent in zip(reference.EXPORTS, (8, 16), strict=True):
            self.assertEqual(signatures[name], dict(result="unsigned-int32",
                parameters=["signed-int32", "const-cpumask-pointer"],
                original_struct_bytes=extent, original_struct_alignment=8))
        unit, _ = reference.original_definitions()
        self.assertIn(b"unsigned int (*)(int, const struct cpumask *)", unit)
        self.assertIn(b"sizeof(unsigned int) == 4", unit)
        self.assertIn(b"sizeof(int) == 4", unit)
        self.assertNotIn("-fwrapv", reference.FLAGS)
        self.assertNotIn("-fno-strict-overflow", reference.FLAGS)

    def test_modified_complete_original_refused(self):
        with tempfile.TemporaryDirectory(prefix="cpumask-original-negative-") as temporary:
            root = Path(temporary)
            lock = self.copied_inputs(root)
            path = root / lock["files"][0]["local_path"]
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes((raw[-1] ^ 1,)))
            with self.assertRaises(ValueError):
                reference.original_sources(root)

    def test_modified_generated_tu_refused(self):
        with tempfile.TemporaryDirectory(prefix="cpumask-tu-negative-") as temporary:
            root = Path(temporary)
            self.copied_inputs(root)
            path = root / reference.UNIT
            raw = path.read_bytes()
            changed = raw.replace(b"bit = find_first_bit(addr, offset);",
                                  b"bit = find_first_bit(addr, size);", 1)
            self.assertNotEqual(changed, raw)
            path.write_bytes(changed)
            with self.assertRaises(ValueError):
                reference.original_definitions(root)

    def test_original_symlink_refused_even_with_identical_bytes(self):
        with tempfile.TemporaryDirectory(prefix="cpumask-link-negative-") as temporary:
            root = Path(temporary)
            lock = self.copied_inputs(root)
            path = root / lock["files"][0]["local_path"]
            target = root / "identical-original"
            path.rename(target)
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                reference.original_sources(root)

    def test_duplicate_and_noninteger_json_refused(self):
        for raw in (b'{"count":1,"count":2}', b'{"count":1.0}', b'{"count":1e0}',
                    b'{"count":NaN}', b'{"count":Infinity}', b'{"count":-Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reference.strict(raw)

    def test_boolean_float_numeric_equalities_do_not_pass(self):
        expected = {"started": True, "exit": 0, "attempts": 2,
                    "file": {"bytes": 0, "mode": 420}, "rows": [1, 0]}
        changes = [
            (("started",), 1), (("exit",), False), (("exit",), 0.0),
            (("attempts",), 2.0), (("file", "bytes"), False),
            (("file", "mode"), 420.0), (("rows", 0), True),
        ]
        for path, value in changes:
            observed = copy.deepcopy(expected)
            target = observed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path, value=value):
                self.assertFalse(reference.equal(observed, expected))
                with self.assertRaises(ValueError):
                    reference.same(observed, expected, "typed mismatch")
        self.assertTrue(reference.equal(copy.deepcopy(expected), expected))

    def test_compile_argv_preserves_single_paths_and_two_outputs(self):
        compiler = Path("/qualified compiler/gcc")
        output = Path("/fresh external/reference output")
        first = reference.compile_argv(compiler, output, 1)
        second = reference.compile_argv(compiler, output, 2)
        self.assertEqual(first[0], str(compiler))
        self.assertEqual(first[-1], str(output / "cpumask-next-wrap-reference.c"))
        self.assertEqual(first[first.index("-o") + 1], str(output / "reference-1.so"))
        self.assertEqual(second[second.index("-o") + 1], str(output / "reference-2.so"))
        self.assertEqual(first[1:1 + len(reference.FLAGS)], list(reference.FLAGS))
        self.assertIn("-nostdinc", first)
        self.assertIn("-nostdlib", first)


if __name__ == "__main__":
    unittest.main()
