# SPDX-License-Identifier: GPL-2.0-only
"""New file-only checks for original time64_to_tm provenance; no C build or call."""
from __future__ import annotations

import argparse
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
import linux_timeconv_v1_reference as reference


class TimeconvReferenceSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = json.loads((ROOT / reference.LOCK).read_text())
        cls.translation_unit = (ROOT / reference.SOURCE).read_bytes()
        cls.report = reference.check()

    def test_complete_original_inventory_and_selected_profile(self):
        self.assertEqual(self.report["status"], "SOURCE_PASS")
        self.assertEqual((self.report["whole_files"], self.report["whole_bytes"]), (18, 50184))
        self.assertEqual((self.report["exact_regions"], self.report["exact_region_bytes"]), (21, 4365))
        self.assertEqual(self.report["translation_unit_bytes"], 8094)
        self.assertEqual(self.report["original_notice_bytes"], 1238)
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")

    def test_original_function_is_complete_unchanged_and_void(self):
        region = next(row for row in self.lock["regions"] if row["name"] == "time64_to_tm")
        raw = (ROOT / region["local_path"]).read_bytes()
        exact = raw[region["start_byte"]:region["end_byte"]]
        self.assertEqual(len(exact), 2892)
        self.assertEqual(hashlib.sha256(exact).hexdigest(),
                         "2a6bcb50f8a27cafef3e65adc706d3fe3b657883108a445d2a7d5c1510e5cfee")
        self.assertEqual(self.translation_unit[region["tu_start"]:region["tu_end"]], exact)
        self.assertTrue(exact.startswith(b"void time64_to_tm("))
        self.assertIn(b"time64_to_tm(seconds, offset, result);", self.translation_unit)

    def test_original_struct_and_all_field_offsets_remain_explicit(self):
        region = next(row for row in self.lock["regions"] if row["name"] == "struct_tm")
        self.assertIn("long tm_year;", region["text"])
        self.assertEqual(self.lock["profile"]["tm_size"], 40)
        self.assertEqual(self.lock["profile"]["tm_alignment"], 8)
        self.assertEqual(self.lock["profile"]["tm_padding"], [[20, 24]])
        for field, offset in (
            ("tm_sec", 0), ("tm_min", 4), ("tm_hour", 8), ("tm_mday", 12),
            ("tm_mon", 16), ("tm_year", 24), ("tm_wday", 32), ("tm_yday", 36),
        ):
            token = ("__builtin_offsetof(struct tm, %s) == %d" % (field, offset)).encode()
            self.assertIn(token, self.translation_unit)

    def test_every_region_has_exact_unique_source_and_tu_binding(self):
        names = set()
        for region in self.lock["regions"]:
            self.assertNotIn(region["name"], names)
            names.add(region["name"])
            original = (ROOT / region["local_path"]).read_bytes()
            selected = original[region["start_byte"]:region["end_byte"]]
            self.assertEqual(selected, region["text"].encode())
            self.assertEqual(hashlib.sha256(selected).hexdigest(), region["sha256"])
            self.assertEqual(self.translation_unit[region["tu_start"]:region["tu_end"]], selected)
        self.assertTrue({"div_s64_rem", "div64_u64_rem", "upper_32_bits",
                         "lower_32_bits", "time64_t", "struct_tm"} <= names)


    def test_original_notice_is_retained_and_no_system_header_is_substituted(self):
        notice = self.lock["notice"]["text"].encode()
        self.assertEqual(len(notice), 1238)
        self.assertTrue(self.translation_unit.startswith(notice))
        self.assertIn(b"GNU Library General Public License", notice)
        self.assertNotIn(b"#include", self.translation_unit)
        license_text = (ROOT / "src/linux_timeconv_v1.hepta.LICENSE").read_text()
        self.assertIn("SPDX-License-Identifier: LGPL-2.0-or-later", license_text)

    def test_true_c_signature_and_required_visibility_flags(self):
        self.assertEqual(reference.EXPORTS, ("oracle_time64_to_tm",))
        self.assertEqual(reference.c_signatures(), {
            "oracle_time64_to_tm": {
                "parameters": ["signed-long-long64", "signed-int32", "mutable-void-pointer"],
                "result": "void",
            },
        })
        for flag in ("-fvisibility=hidden", "-fno-strict-aliasing",
                     "-fno-strict-overflow", "-nostdinc", "-nostdlib", "-Wl,--no-undefined"):
            self.assertIn(flag, reference.REQUIRED_FLAGS)
        self.assertIn(b'__attribute__((visibility("default")))', self.translation_unit)

    def test_reference_closure_includes_exact_originals_and_own_checks(self):
        paths = reference.source_paths()
        expected = {
            ROOT / reference.LOCK, ROOT / reference.SOURCE,
            ROOT / "tests/linux_timeconv_v1_reference.py",
            ROOT / "tests/test_linux_timeconv_v1_reference.py",
            ROOT / "src/linux_timeconv_v1.hepta.LICENSE",
            *(ROOT / row["local_path"] for row in self.lock["files"]),
        }
        self.assertEqual(set(paths), expected)
        self.assertEqual(len(paths), 23)
        for path in paths:
            self.assertTrue(path.is_file(), str(path))

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            reference._strict(b'{"a":1,"a":2}')
        self.assertEqual(reference._strict(b'{"a":1,"b":2}'), {"a": 1, "b": 2})

    def test_file_identity_rejects_changed_bytes_mode_and_symlink(self):
        with tempfile.TemporaryDirectory(prefix="timeconv-source-identity-") as directory:
            path = Path(directory) / "original.c"
            raw = b"original source bytes\n"
            path.write_bytes(raw)
            path.chmod(0o644)
            wanted = {"bytes": len(raw), "sha256": reference._sha(raw),
                      "git_blob": reference._git(raw), "mode": 0o644}
            self.assertEqual(reference._file(path, wanted), raw)
            path.write_bytes(raw[:-2] + b"X\n")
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

    def test_check_rejects_real_original_and_translation_unit_byte_changes(self):
        targets = (self.lock["files"][-1]["local_path"], reference.SOURCE)
        for target in targets:
            with tempfile.TemporaryDirectory(prefix="timeconv-source-corruption-") as directory:
                copied_root = Path(directory)
                names = [reference.LOCK, reference.SOURCE] + [row["local_path"] for row in self.lock["files"]]
                for name in names:
                    output = copied_root / name
                    output.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / name, output)
                altered = copied_root / target
                raw = bytearray(altered.read_bytes())
                raw[len(raw) // 2] ^= 1
                altered.write_bytes(raw)
                with patch.object(reference, "ROOT", copied_root):
                    with self.assertRaises(ValueError):
                        reference.check()

    def test_source_checker_exposes_no_compiler_or_target_entry(self):
        for name in ("build", "command", "invoke", "CDLL", "Popen", "subprocess", "ctypes"):
            self.assertFalse(hasattr(reference, name), name)

    def test_source_receipt_does_not_claim_native_or_kernel_integration(self):
        for name in ("C_compilations", "C_target_calls", "HIA_compilations",
                     "HIA_target_calls", "guest_executions"):
            self.assertEqual(self.report[name], 0)
        self.assertFalse(self.report["default_runtime_integrated"])
        self.assertEqual(self.report["full_linux_acceptance"], "HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TimeconvReferenceSourceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {
        "schema": "heptakernel.native-linux-timeconv-v1-reference-source-tests.v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "scope": "EXACT_ORIGINAL_SOURCE_AND_FILE_ONLY_NEGATIVE_CONTROLS",
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "compiler_processes": 0, "C_target_calls": 0, "HIA_native_calls": 0,
        "source_VM_calls": 0, "decoder_processes": 0, "guest_executions": 0,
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
