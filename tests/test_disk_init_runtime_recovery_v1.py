#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Custody, source-inverse and publication controls; no native/guest credit."""
from __future__ import annotations
import ast
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import recover_disk_init_runtime_v1 as recovery
import disk_init_runtime_recovery_worker_v1 as worker


class SourceTests(unittest.TestCase):
    def test_full_tail_and_two_original_verifications(self):
        result = worker.recipe((ROOT / worker.BUILDER).read_bytes()); receipt = result["receipt"]
        self.assertEqual(len(receipt["original_field_names"]), 40)
        self.assertEqual(receipt["original_verification_calls"], 2)
        self.assertEqual(tuple(result["stacks"]), worker.STACK_FIELDS)
        self.assertEqual(receipt["log_directory_substitutions"], dict(command=3, link_native=1))
        self.assertTrue(receipt["assembly_and_link_inverse"])
        source = "\n".join(ast.unparse(n) for n in result["assembly"])
        self.assertEqual(source.count("command(assembly_output,"), 3)
        self.assertIn("check_assembly_disassembly(dis, observer)", source)
        self.assertIn("for target in CALLS.values():", source)
        self.assertIn("native.link_native(link_output, observer, LINKER, built)", ast.unparse(result["link"][0]))
        self.assertEqual(worker.STAGES[-3:], ("verify-one", "manifest", "verify-two"))

    def test_changed_original_builder_is_refused(self):
        raw = (ROOT / worker.BUILDER).read_bytes()
        for changed in (raw+b"\n", raw.replace(b"65536", b"65535", 1), raw.replace(b"verify_runtime(report)", b"pass", 1)):
            with self.subTest(size=len(changed)), self.assertRaises(AssertionError): worker.recipe(changed)

    def test_real_worker_cli_accepts_both_verification_stages(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(worker.__file__).resolve()), "--help"],
                                capture_output=True, text=True, check=True)
        self.assertIn("verify-one", result.stdout); self.assertIn("verify-two", result.stdout)


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime-recovery-protocol-")
        self.base = Path(self.temporary.name)
        self.source = self.base / "source"; self.source.mkdir()
        builder = self.source / worker.BUILDER; builder.parent.mkdir(parents=True)
        builder.write_bytes((ROOT / worker.BUILDER).read_bytes())
        payload = self.source / "src/fixture.hepta"; payload.parent.mkdir(); payload.write_text("protocol fixture only\n")
        self.old = self.base / "interrupted"; (self.old / "native").mkdir(parents=True)
        sources = {name: worker.identity(self.source / name) for name in (worker.BUILDER, "src/fixture.hepta")}
        for name in sources:
            target = self.old / "inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((self.source / name).read_bytes())
        paths = []
        for index in range(101):
            target = self.old / "native" / (str(index) + ".fixture"); target.write_bytes(str(index).encode()); paths.append(str(target))
        self.native = dict(schema="heptakernel.disk-init-callback-dispatch-runtime-native-build.v1", status="COMPILED",
            output=str(self.old / "native"), linked_object_count=101, object_paths=paths,
            object_sha256=[worker.identity(path)["sha256"] for path in paths])
        worker.save(self.old / "native/report.json", self.native)
        for name in ("runtime.o", "guest.elf", "guest32.elf", "linker.fixture"): (self.old / name).write_text(name)
        linked = dict(observer=worker.identity(self.old / "runtime.o"), linked=worker.identity(self.old / "guest.elf"),
            image=worker.identity(self.old / "guest32.elf"), linker=worker.identity(self.old / "linker.fixture"),
            sealed_inputs=dict(objects=101, object_sha256=self.native["object_sha256"]))
        worker.save(self.old / "link-report.json", linked)
        worker.save(self.old / "callback_finish_stack_proof.json", dict(status="PASS", fixture_only=True))
        tool = self.base / "tool.fixture"; tool.write_bytes(b"not executable; metadata fixture only")
        tools = {name: worker.identity(tool) for name in ("cc", "ld", "nm", "objcopy", "objdump")}
        tools["python"] = worker.identity(sys.executable)
        self.partial = dict(schema="heptakernel.disk-init-runtime-build.v1", status="BUILDING", output=str(self.old),
            native_linked_object_count=101, runtime_qualified=False, full_linux_acceptance="HOLD", source_inputs=sources, tools=tools)
        worker.save(self.old / "report.json", self.partial)
        self.root_patch = patch.object(recovery, "ROOT", self.source); self.root_patch.start()

    def tearDown(self):
        self.root_patch.stop(); self.temporary.cleanup()

    def admit(self): return recovery.admit(self.old / "report.json", self.base / "new")

    def test_metadata_admission_reads_without_rewriting_interrupted_tree(self):
        before = recovery.tree_rows(self.old)
        partial, native = self.admit()
        self.assertEqual(partial, self.partial)
        self.assertEqual(native, worker.identity(self.old / "native/report.json"))
        self.assertEqual(recovery.tree_rows(self.old), before)
        self.assertFalse((self.base / "new").exists())

    def test_bad_scope_and_incomplete_native_inventory_are_refused(self):
        for key, value in (("status", "BUILT"), ("runtime_qualified", True), ("native_linked_object_count", 104)):
            bad = copy.deepcopy(self.partial); bad[key] = value; worker.save(self.old / "report.json", bad)
            with self.subTest(key=key), self.assertRaises(AssertionError): self.admit()
        worker.save(self.old / "report.json", self.partial)
        for kind in ("duplicate", "missing", "not-compiled"):
            bad = copy.deepcopy(self.native)
            if kind == "duplicate": bad["object_paths"][-1] = bad["object_paths"][0]
            elif kind == "missing": bad["object_paths"].pop()
            else: bad["status"] = "FAIL"
            worker.save(self.old / "native/report.json", bad)
            with self.subTest(kind=kind), self.assertRaises(AssertionError): self.admit()

    def test_changed_source_object_and_linked_image_are_refused(self):
        for path in (self.source / "src/fixture.hepta", self.old / "native/0.fixture", self.old / "guest.elf"):
            raw = path.read_bytes(); path.write_bytes(raw+b" changed")
            with self.subTest(path=path.name), self.assertRaises(AssertionError): self.admit()
            path.write_bytes(raw)

    def test_output_overlap_existing_output_and_special_custody_member_are_refused(self):
        for output in (self.old / "recovery", self.source / "recovery", self.base):
            with self.subTest(path=str(output)), self.assertRaises(AssertionError):
                recovery.admit(self.old / "report.json", output)
        (self.old / "alias").symlink_to(self.old / "guest.elf")
        with self.assertRaises(AssertionError): recovery.tree_rows(self.old)

    def test_byte_identical_rewrite_is_detected_by_custody_timestamp(self):
        before = recovery.tree_rows(self.old); target = self.old / "guest.elf"; metadata = target.stat()
        os.utime(target, ns=(metadata.st_atime_ns, metadata.st_mtime_ns+1000000))
        self.assertNotEqual(before, recovery.tree_rows(self.old))


class ManifestTests(unittest.TestCase):
    def test_candidate_readback_does_not_publish_and_rejects_changed_inventory(self):
        with tempfile.TemporaryDirectory(prefix="runtime-recovery-manifest-") as directory:
            root = Path(directory); payload = root / "image.fixture"; payload.write_bytes(b"metadata only")
            building = root / "report.json"; worker.save(building, dict(status="BUILDING"))
            rows = {payload.name: dict(bytes=payload.stat().st_size, sha256=worker.sha(payload.read_bytes()))}
            manifest = root / "artifact-manifest.json"; worker.save(manifest, rows)
            candidate = root / "candidate-report.json"
            worker.save(candidate, dict(status="BUILT", artifact_manifest=dict(path=str(manifest),
                sha256=worker.sha(manifest.read_bytes()), files=1)))
            before = building.read_bytes()
            self.assertEqual(recovery.manifest_readback(root, candidate), worker.identity(candidate))
            self.assertEqual(building.read_bytes(), before)
            extra = root / "unlisted.fixture"; extra.write_bytes(b"extra")
            with self.assertRaises(AssertionError): recovery.manifest_readback(root, candidate)
            extra.unlink(); nested = root / "unlisted/report.json"; nested.parent.mkdir(); nested.write_bytes(b"extra")
            with self.assertRaises(AssertionError): recovery.manifest_readback(root, candidate)
            nested.unlink(); payload.write_bytes(b"changed")
            with self.assertRaises(AssertionError): recovery.manifest_readback(root, candidate)
            self.assertEqual(building.read_bytes(), before)


if __name__ == "__main__": unittest.main()
