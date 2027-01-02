#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for retained native verifiers imported from another root.

These use deliberately small source/metadata fixtures, not a kernel, compiled
HIA subject or guest.  The first test reproduces the real absolute source-path
assertion before exercising the corrected isolated import boundary.  Complete
runtime109 build and guest qualification remains the existing CI's obligation.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "original_binding_under_test", ROOT / "tools/disk_init_original_native_binding_v1.py")
binding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binding)

# The admission expression is the original failure in
# tests/disk_init_memory_build_support.py::verify_build.  Every fixture source
# is identical in both roots; only __file__ and the resulting ROOT differ.
LAYOUT = '''from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def source_paths():return [ROOT/'src/retained.hepta']
'''
VERIFIER = '''import hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_resource_layout as resource_layout
def linked_binding(built,linked,image):
    assert {str(path) for path in resource_layout.source_paths()}<=set(built['source_inputs'])
    for path,row in built['source_inputs'].items():
        raw=Path(path).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    assert not built.get('refuse'), 'original recursive verifier refusal'
    observed=[hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (linked,image)]
    assert observed==built['expected_images'], 'original complete image binding refusal'
    if built.get('mutate_input'):built['unexpected_change']=True
    if built.get('mutate_image'):Path(image).write_bytes(b'changed by bad fixture')
    return dict(total_native_object_count=101,original_source_root=str(ROOT),
                images=[dict(bits=b,native=[dict(fixture_index=i) for i in range(101)]) for b in (64,32)])
'''


class OriginalNativeBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-original-binding-test-")
        self.root = Path(self.temporary.name)
        self.original, self.current = self.root / "original", self.root / "current"
        for root in (self.original, self.current):
            for subdir in ("tools", "tests", "src"):
                (root / subdir).mkdir(parents=True)
            (root / "tools/disk_init_resource_layout.py").write_text(LAYOUT)
            (root / binding.RELATIVE).write_text(VERIFIER)
            (root / "src/retained.hepta").write_bytes(b"explicit synthetic retained source\n")
        self.linked, self.image = self.root / "guest.elf", self.root / "guest32.elf"
        self.linked.write_bytes(b"synthetic ELF64 binding bytes")
        self.image.write_bytes(b"synthetic ELF32 binding bytes")
        self.baseline = dict(source_inputs={
            name: binding.identity(self.original / name)
            for name in (binding.RELATIVE, "tools/disk_init_resource_layout.py", "src/retained.hepta")},
            tools=dict(python=binding.identity(sys.executable)))
        source = self.baseline["source_inputs"]["src/retained.hepta"]
        self.native = dict(source_inputs={source["path"]: source},
                           expected_images=[binding.identity(p)["sha256"] for p in (self.linked, self.image)])

    def tearDown(self):
        self.temporary.cleanup()

    def invoke(self, current=None):
        return binding.linked_binding(self.baseline, self.native, self.linked, self.image,
                                      (current or self.current) / binding.RELATIVE)

    def test_original_failure_reproduced_then_cross_root_binding_passes(self):
        code = '''import importlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]);sys.path[:0]=[str(root/'tools'),str(root/'tests')]
module=importlib.import_module('disk_init_callback_dispatch_runtime_build_support')
module.linked_binding(json.loads(sys.stdin.buffer.read()),sys.argv[2],sys.argv[3])
'''
        raw = binding.encoded(self.native)
        failed = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code,
                                 str(self.current), str(self.linked), str(self.image)],
                                input=raw, capture_output=True, check=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn(b"AssertionError", failed.stderr)
        self.assertIn(b"resource_layout.source_paths()", failed.stderr)
        result, receipt = self.invoke()
        self.assertEqual(result["original_source_root"], str(self.original))
        self.assertEqual(receipt["original_source_root"], str(self.original))
        self.assertEqual(receipt["exit_code"], 0)
        self.assertTrue(receipt["complete_original_recursive_verifier"])
        self.assertFalse(receipt["original_reports_rewritten"])
        self.assertEqual(binding.encoded(self.native), raw)
        # Repeating a saved binding has identical semantic output and receipt.
        self.assertEqual(self.invoke(), (result, receipt))

    def test_same_root_has_same_complete_binding(self):
        result, receipt = self.invoke(self.original)
        self.assertEqual(result["total_native_object_count"], 101)
        self.assertEqual([len(row["native"]) for row in result["images"]], [101, 101])
        self.assertEqual(receipt["original_verifier"], receipt["current_verifier"])

    def test_foreign_source_root_is_rejected_even_for_identical_bytes(self):
        self.baseline["source_inputs"]["src/retained.hepta"] = binding.identity(self.current / "src/retained.hepta")
        with self.assertRaisesRegex(ValueError, "another root"):
            self.invoke()

    def test_missing_native_source_receipt_is_rejected(self):
        del self.baseline["source_inputs"]["src/retained.hepta"]
        with self.assertRaisesRegex(ValueError, "absent from original baseline"):
            self.invoke()

    def test_changed_original_source_is_rejected(self):
        (self.original / "src/retained.hepta").write_bytes(b"different original source")
        with self.assertRaisesRegex(ValueError, "Original source identity changed"):
            self.invoke()

    def test_changed_current_verifier_is_rejected(self):
        (self.current / binding.RELATIVE).write_text(VERIFIER + "\n# changed\n")
        with self.assertRaisesRegex(ValueError, "verifier bytes differ"):
            self.invoke()

    def test_different_python_identity_is_rejected(self):
        self.baseline["tools"]["python"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "interpreter identity differs"):
            self.invoke()

    def test_original_recursive_refusal_is_not_ignored(self):
        self.native["refuse"] = True
        with self.assertRaisesRegex(ValueError, "original recursive verifier refusal"):
            self.invoke()

    def test_changed_image_still_fails_original_binding(self):
        self.image.write_bytes(b"damaged image")
        with self.assertRaisesRegex(ValueError, "original complete image binding refusal"):
            self.invoke()

    def test_original_report_mutation_is_rejected(self):
        self.native["mutate_input"] = True
        with self.assertRaisesRegex(ValueError, "Original native report mutated"):
            self.invoke()

    def test_image_mutation_during_binding_is_rejected(self):
        self.native["mutate_image"] = True
        with self.assertRaisesRegex(ValueError, "Linked image changed"):
            self.invoke()


if __name__ == "__main__":
    unittest.main()
