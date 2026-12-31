# SPDX-License-Identifier: GPL-2.0-only
"""File-only controls for original itimerspec64_valid provenance; no C build or call."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_itimerspec64_valid_v1_reference as reference


class ItimerspecReferenceSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = json.loads((ROOT / reference.LOCK).read_text(encoding="utf-8"))
        cls.translation_unit = (ROOT / reference.SOURCE).read_bytes()
        cls.report = reference.verify_sources()
        cls.regions = {row["name"]: row for row in cls.lock["regions"]}

    def copy_source_root(self, directory):
        selected = Path(directory)
        names = [reference.LOCK, reference.SOURCE]
        names.extend(row["local_path"] for row in self.lock["files"])
        for name in names:
            output = selected / name
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, output)
        return selected

    def test_complete_original_inventory_and_recipe(self):
        self.assertEqual(self.report["status"], "SOURCE_PASS")
        self.assertEqual((self.report["whole_files"], self.report["whole_bytes"]), (6, 22362))
        self.assertEqual((self.report["exact_regions"], self.report["exact_region_bytes"]), (9, 799))
        self.assertEqual(self.report["translation_unit_bytes"], 3572)
        self.assertEqual(hashlib.sha256(self.translation_unit).hexdigest(),
                         "f9d586dc79c36406f2079803ffd208c9352bb2873d9637afe9be0602a3f3cf80")
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")

    def test_original_normal_validator_is_complete_and_not_strict(self):
        region = self.regions["timespec64_valid"]
        raw = (ROOT / region["local_path"]).read_bytes()[region["start_byte"]:region["end_byte"]]
        self.assertEqual(len(raw), 269)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "1bc49c922a4435c794423626cc3263519674c8fc8ef58c1b7c239ef9554c83c3")
        self.assertTrue(raw.startswith(b"static inline bool timespec64_valid("))
        self.assertIn(b"if (ts->tv_sec < 0)", raw)
        self.assertIn(b"if ((unsigned long)ts->tv_nsec >= NSEC_PER_SEC)", raw)
        self.assertNotIn(b"KTIME_SEC_MAX", raw)
        self.assertNotIn(b"TIME_SETTOD_SEC_MAX", raw)

    def test_original_pair_validator_keeps_both_calls_and_short_circuit(self):
        region = self.regions["itimerspec64_valid"]
        raw = (ROOT / region["local_path"]).read_bytes()[region["start_byte"]:region["end_byte"]]
        self.assertEqual(len(raw), 191)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "d94623c872c237e7ebcfb3d1e338c6c2fe2eaf72b637207d4dc5bf57f789b5c8")
        self.assertIn(b"!timespec64_valid(&(its->it_interval)) ||", raw)
        self.assertIn(b"!timespec64_valid(&(its->it_value))", raw)
        self.assertEqual(raw.count(b"timespec64_valid(&("), 2)
        self.assertTrue(raw.endswith(b"\treturn true;\n}\n"))
        self.assertEqual(self.translation_unit[region["tu_start"]:region["tu_end"]], raw)

    def test_original_boolean_type_constants_and_direct_wrapper(self):
        self.assertEqual(self.regions["bool"]["text"], "typedef _Bool\t\t\tbool;\n")
        self.assertEqual(self.regions["false_true"]["text"],
                         "enum {\n\tfalse\t= 0,\n\ttrue\t= 1\n};\n")
        self.assertIn(b"bool oracle_itimerspec64_valid(const struct itimerspec64 *its)",
                      self.translation_unit)
        self.assertIn(b"\treturn itimerspec64_valid(its);\n", self.translation_unit)
        self.assertIn(b"bool (*)(const struct itimerspec64 *)", self.translation_unit)
        self.assertEqual(self.lock["bridge_scope"]["result"], "bool")
        self.assertEqual(self.lock["bridge_scope"]["ctypes_result"], "c_bool")
        self.assertEqual(self.lock["bridge_scope"]["c_writes"], 0)

    def test_original_lp64_struct_layout_is_explicit(self):
        profile = self.lock["profile"]
        self.assertEqual((profile["timespec64_size"], profile["timespec64_alignment"]), (16, 8))
        self.assertEqual((profile["itimerspec64_size"], profile["itimerspec64_alignment"]), (32, 8))
        self.assertEqual(profile["padding"], [])
        self.assertIn("long\t\ttv_nsec;", self.regions["struct_timespec64"]["text"])
        for structure, field, offset in (
            ("timespec64", "tv_sec", 0), ("timespec64", "tv_nsec", 8),
            ("itimerspec64", "it_interval", 0), ("itimerspec64", "it_value", 16),
        ):
            token = ("__builtin_offsetof(struct %s, %s) == %d" %
                     (structure, field, offset)).encode()
            self.assertIn(token, self.translation_unit)
        self.assertEqual(profile["long_bits"], 64)
        self.assertEqual(profile["unsigned_long_bits"], 64)
        self.assertIn(b"(unsigned long)-1L == 18446744073709551615UL", self.translation_unit)

    def test_every_source_and_tu_region_binds_actual_complete_bytes(self):
        names = []
        for region in self.lock["regions"]:
            self.assertNotIn(region["name"], names)
            names.append(region["name"])
            original = (ROOT / region["local_path"]).read_bytes()
            start, end = region["start_byte"], region["end_byte"]
            selected = original[start:end]
            self.assertEqual(selected, region["text"].encode("ascii"))
            self.assertEqual(hashlib.sha256(selected).hexdigest(), region["sha256"])
            self.assertEqual(len(selected), region["bytes"])
            self.assertEqual(original[:start].count(b"\n") + 1, region["start_line"])
            self.assertEqual(original[:end].count(b"\n"), region["end_line"])
            self.assertEqual(self.translation_unit[region["tu_start"]:region["tu_end"]], selected)
        self.assertEqual(names, ["__s64", "time64_t", "bool", "false_true", "NSEC_PER_SEC",
                                 "struct_timespec64", "struct_itimerspec64",
                                 "timespec64_valid", "itimerspec64_valid"])

    def test_complete_notices_and_isolated_definition_scope(self):
        self.assertTrue(self.translation_unit.startswith(b"/* SPDX-License-Identifier: GPL-2.0-only */"))
        self.assertNotIn(b"#include", self.translation_unit)
        for row in self.lock["files"]:
            raw = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(len(raw), row["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row["sha256"])
            self.assertEqual(raw.splitlines()[0].decode("ascii"), row["notice"])
            self.assertIn("SPDX-License-Identifier:", row["notice"])
        scope = self.lock["bridge_scope"]
        self.assertFalse(scope["whole_linux_header_compilation"])
        self.assertFalse(scope["transitive_kernel_include_closure"])
        self.assertTrue(scope["isolated_active_definition_closure_complete"])

    def test_real_boolean_signature_and_required_future_flags(self):
        self.assertEqual(reference.EXPORTS, ("oracle_itimerspec64_valid",))
        self.assertEqual(reference.c_signatures(), {
            "oracle_itimerspec64_valid": {
                "parameters": ["readonly-itimerspec64-pointer"], "result": "bool",
            },
        })
        self.assertEqual(self.lock["bridge_scope"]["ctypes_parameters"], ["c_void_p"])
        self.assertEqual(self.lock["required_future_flags"], list(reference.REQUIRED_FLAGS))
        for flag in ("-fvisibility=hidden", "-fno-strict-aliasing",
                     "-nostdinc", "-nostdlib", "-Wl,--no-undefined"):
            self.assertIn(flag, reference.REQUIRED_FLAGS)
        self.assertIn(b'__attribute__((visibility("default")))', self.translation_unit)
        domain = self.lock["integer_domain"]
        self.assertTrue(domain["all_zero_valid"])
        self.assertTrue(domain["int64_max_seconds_valid"])
        self.assertTrue(domain["normal_validation_only"])
        self.assertFalse(domain["strict_or_settod_limit_applied"])

    def test_public_file_apis_bind_the_same_complete_closure(self):
        expected = {ROOT / reference.LOCK, ROOT / reference.SOURCE,
                    ROOT / reference.CHECKER, ROOT / reference.TESTS,
                    *(ROOT / row["local_path"] for row in self.lock["files"])}
        paths = reference.source_paths()
        self.assertEqual(set(paths), expected)
        self.assertEqual(len(paths), 10)
        self.assertEqual(paths, sorted(paths))
        for path in paths:
            self.assertTrue(path.is_file(), str(path))
        self.assertEqual(reference.reference_source(), self.translation_unit)
        self.assertEqual(reference.reference_source(ROOT), self.translation_unit)

    def test_duplicate_json_keys_fail_closed(self):
        for raw in (b'{"a":1,"a":2}', b'{"outer":{"a":1,"a":2}}'):
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                reference._strict(raw)
        self.assertEqual(reference._strict(b'{"a":1,"b":2}'), {"a": 1, "b": 2})

    def test_file_identity_rejects_corruption_mode_and_symlink(self):
        with tempfile.TemporaryDirectory(prefix="itimerspec-original-file-") as directory:
            path = Path(directory) / "original.c"
            raw = b"exact original source bytes\n"
            path.write_bytes(raw)
            path.chmod(0o644)
            wanted = {"bytes": len(raw), "sha256": reference._sha(raw),
                      "git_blob": reference._git(raw), "mode": 0o644}
            self.assertEqual(reference._file(path, wanted), raw)
            for changed in (raw + b"x", raw[:-1], raw[:4] + b"X" + raw[5:]):
                path.write_bytes(changed)
                with self.assertRaises(ValueError):
                    reference._file(path, wanted)
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                reference._file(path, wanted)
            path.chmod(0o644)
            alias = Path(directory) / "alias.c"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                reference._file(alias, wanted)

    def test_each_complete_original_and_tu_byte_change_is_rejected(self):
        targets = [row["local_path"] for row in self.lock["files"]] + [reference.SOURCE]
        for target in targets:
            with self.subTest(target=target), tempfile.TemporaryDirectory(
                    prefix="itimerspec-original-corrupt-") as directory:
                selected = self.copy_source_root(directory)
                path = selected / target
                raw = bytearray(path.read_bytes())
                raw[len(raw) // 2] ^= 1
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    reference.verify_sources(selected)

    def test_lock_byte_and_mode_changes_are_rejected(self):
        for change in ("bytes", "mode"):
            with self.subTest(change=change), tempfile.TemporaryDirectory(
                    prefix="itimerspec-lock-corrupt-") as directory:
                selected = self.copy_source_root(directory)
                path = selected / reference.LOCK
                if change == "bytes":
                    path.write_bytes(path.read_bytes() + b"\n")
                else:
                    path.chmod(0o600)
                with self.assertRaises(ValueError):
                    reference.verify_sources(selected)

    def test_unchanged_original_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="itimerspec-original-alias-") as directory:
            selected = self.copy_source_root(directory)
            original = selected / reference.PREFIX / "include/linux"
            retained = selected / "retained-linux"
            original.rename(retained)
            original.symlink_to(retained, target_is_directory=True)
            with self.assertRaises(ValueError):
                reference.verify_sources(selected)

    def test_synthetic_rebound_lock_metadata_is_still_rejected(self):
        variants = []
        changed = copy.deepcopy(self.lock)
        changed["files"][0]["bytes"] += 1
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["regions"][0]["tu_start"] += 1
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["regions"][0]["local_path"] = changed["files"][0]["local_path"]
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["profile"]["long_bits"] = 32
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["bridge_scope"]["result"] = "unsigned-char"
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["integer_domain"]["strict_or_settod_limit_applied"] = True
        variants.append(changed)
        changed = copy.deepcopy(self.lock)
        changed["declarations_only"]["C_target_calls"] = 1
        variants.append(changed)
        # Synthetic temporary-copy controls only. The frozen source lock is never changed.
        for index, changed in enumerate(variants):
            with self.subTest(index=index), tempfile.TemporaryDirectory(
                    prefix="itimerspec-lock-shape-") as directory:
                selected = self.copy_source_root(directory)
                raw = (json.dumps(changed, sort_keys=True, indent=2) + "\n").encode()
                (selected / reference.LOCK).write_bytes(raw)
                with patch.object(reference, "LOCK_SHA256", hashlib.sha256(raw).hexdigest()):
                    with self.assertRaises(ValueError):
                        reference.verify_sources(selected)

    def test_source_checker_has_no_execution_api_or_native_claim(self):
        for name in ("build", "command", "invoke", "CDLL", "Popen", "subprocess",
                     "ctypes", "ast", "HiaText"):
            self.assertFalse(hasattr(reference, name), name)
        for name in ("C_compilations", "C_target_calls", "HIA_compilations",
                     "HIA_target_calls", "source_VM_calls", "library_loads",
                     "decoder_processes", "guest_executions"):
            self.assertEqual(self.report[name], 0)
        self.assertFalse(self.report["default_runtime_integrated"])
        self.assertEqual(self.report["full_linux_acceptance"], "HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ItimerspecReferenceSourceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {
        "schema": "heptakernel.native-linux-itimerspec64-valid-v1-reference-source-tests.v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "scope": "EXACT_ORIGINAL_SOURCE_AND_FILE_ONLY_NEGATIVE_CONTROLS",
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "compiler_processes": 0, "C_target_calls": 0, "HIA_native_calls": 0,
        "source_VM_calls": 0, "library_loads": 0, "decoder_processes": 0, "guest_executions": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
