#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Default-adoption metadata controls; no HIA compilation or guest execution."""
from __future__ import annotations
import copy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prepare_hia_production_boot_v3_default as prepare

V1 = (b"SHELL := /bin/sh\n.DEFAULT_GOAL := all\n"
      b"include tools/hia_production_boot_v1.mk\nall: production-kernel\n"
      b"unrelated: retained-target\n")
V2 = V1.replace(b"include tools/hia_production_boot_v1.mk\n",
                b"include tools/hia_production_boot_v1.mk\ninclude tools/hia_production_boot_v2.mk\n").replace(
                    b"all: production-kernel\n", b"all: production-kernel-v2\n")


class MakeRouteTests(unittest.TestCase):
    def test_repository_makefile_round_trip_is_read_only(self):
        path = ROOT / "Makefile"
        before_identity = prepare.identity(path)
        before = path.read_bytes()
        after, result = prepare.transform_makefile(before)
        self.assertIn(result["previous_default_target"], ("production-kernel", "production-kernel-v2"))
        self.assertEqual(result["selected_default_target"], "production-kernel-v3")
        self.assertEqual(result["root_make_changes"], 2)
        old_goal = ("all: " + result["previous_default_target"] + "\n").encode()
        restored = after.replace(prepare.NEW_INCLUDE, b"", 1).replace(prepare.NEW_GOAL, old_goal, 1)
        self.assertEqual(restored, before)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(prepare.identity(path), before_identity)

    def test_both_qualified_ancestor_routes_have_only_two_reversible_edits(self):
        for before, target in ((V1, "production-kernel"), (V2, "production-kernel-v2")):
            with self.subTest(target=target):
                after, result = prepare.transform_makefile(before)
                self.assertEqual(result, dict(previous_default_target=target,
                    selected_default_target="production-kernel-v3", root_make_changes=2,
                    complete_source_inverse=True))
                self.assertEqual(after.count(prepare.NEW_INCLUDE), 1)
                self.assertEqual(after.count(prepare.NEW_GOAL), 1)
                self.assertIn(b"unrelated: retained-target\n", after)
                old_goal = ("all: " + target + "\n").encode()
                self.assertEqual(after.replace(prepare.NEW_INCLUDE, b"", 1).replace(prepare.NEW_GOAL, old_goal, 1), before)
                if before == V2:
                    self.assertIn(b"include tools/hia_production_boot_v2.mk\n" + prepare.NEW_INCLUDE, after)

    def test_already_prepared_and_ambiguous_routes_are_rejected(self):
        after, _ = prepare.transform_makefile(V2)
        variants = {
            "already prepared": after,
            "duplicate all": V2 + b"all: production-kernel-v2\n",
            "two supported goals": V2 + b"all: production-kernel\n",
            "extra prerequisite": V2.replace(b"all: production-kernel-v2\n", b"all: production-kernel-v2 extra\n"),
            "unknown goal": V2.replace(b"all: production-kernel-v2\n", b"all: unchecked-kernel\n"),
            "wrong default": V2.replace(b".DEFAULT_GOAL := all\n", b".DEFAULT_GOAL := unrelated\n"),
            "duplicate default": V2 + b".DEFAULT_GOAL := all\n",
            "override default": V2 + b"override .DEFAULT_GOAL := unchecked-kernel\n",
            "export default": V2 + b"export .DEFAULT_GOAL := unchecked-kernel\n",
            "define default": V2 + b"define .DEFAULT_GOAL\nunchecked-kernel\nendef\n",
            "undefine default": V2 + b"undefine .DEFAULT_GOAL\n",
            "missing default": V2.replace(b".DEFAULT_GOAL := all\n", b""),
            "missing v2 include": V2.replace(b"include tools/hia_production_boot_v2.mk\n", b""),
            "duplicate v2 include": V2 + b"include tools/hia_production_boot_v2.mk\n",
            "duplicate legacy include": V2 + b"include tools/hia_production_boot_v1.mk\n",
            "optional duplicate include": V2 + b"-include tools/hia_production_boot_v2.mk\n",
            "preexisting v3 include": V2 + prepare.NEW_INCLUDE,
            "optional v3 include": V2 + b"-include tools/hia_production_boot_v3.mk\n",
            "double colon": V2 + b"all:: unchecked-kernel\n",
            "grouped rule": V2 + b"all &: unchecked-kernel\n",
            "multiple targets": V2 + b"extra all: unchecked-kernel\n",
        }
        for name, before in variants.items():
            with self.subTest(name=name), self.assertRaises(AssertionError):
                prepare.transform_makefile(before)


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-default105-control-")
        self.base = Path(self.temporary.name)
        self.checkout = self.base / "source with spaces"
        self.root = self.base / "run with spaces"
        self.original = self.root / "entry"
        for name, data in (("Makefile", V2), ("README.md", b"fixture README\n"),
                           ("docs/build.md", b"fixture build guide\n"),
                           ("src/ancestor.hepta", b"metadata fixture, never compiled\n"),
                           (prepare.WORKFLOW, b"metadata fixture workflow\n")):
            path = self.checkout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.original.mkdir(parents=True)
        self.images = {}
        for key, name in (("linked", "guest.elf"), ("image", "guest32.elf")):
            path = self.original / name
            path.write_bytes(("metadata fixture, not executable: " + name).encode())
            self.images[key] = prepare.identity(path)
        self.compositions = {}
        self.build_paths = {}
        baseline = None
        for count, stem in ((102, "anon-config"), (103, "paging-config"), (104, "memory-commit"), (105, "user-entry")):
            path = self.original / ("runtime" + str(count)) / "report.json"
            path.parent.mkdir()
            value = dict(schema="heptakernel.disk-init-" + stem + "-runtime-build.v1",
                         status="BUILT", native_linked_object_count=count,
                         source_inputs={"src/ancestor.hepta": prepare.identity(self.checkout / "src/ancestor.hepta")})
            if baseline:
                value["baseline_report"] = prepare.identity(baseline)
            if count == 105:
                value["executable"] = self.images
            prepare.save(path, value)
            self.compositions[count], self.build_paths[count] = value, path
            baseline = path
        self.entry_path = self.original / "report.json"
        self.entry = dict(schema="heptakernel.production-kernel-entry.v3", status="BUILT", native_objects=105,
                          mode="fresh", source_inputs={"Makefile": prepare.identity(self.checkout / "Makefile")},
                          composition_report=prepare.identity(self.build_paths[105]), kernel=self.images)
        prepare.save(self.entry_path, self.entry)
        results = [dict(suite=suite, case=dict(name=suite + "-" + str(i)))
                   for suite, count in (("runtime", 12), ("anon", 4), ("mprotect", 4), ("usercopy", 4))
                   for i in range(count)]
        common = dict(status="PASS", build_report=self.entry["composition_report"], runtime_image=self.images["image"],
                      native_linked_object_count=105, runtime_qualified=True, complete_production_matrix_qualified=True,
                      counts=dict(boots=24, complete_24_case_matrix=True), results=results,
                      all_captured_cases_semantically_replayed=True, default_runtime_installed=False,
                      full_linux_acceptance="HOLD")
        self.execution = dict(common, schema="heptakernel.disk-init-user-entry-runtime-qualification.v1",
                              new_guest_executions=24, development_filtered=False,
                              selected_suites=["runtime", "anon", "mprotect", "usercopy"])
        self.execution_path = self.original / "execution/report.json"
        self.execution_path.parent.mkdir()
        prepare.save(self.execution_path, self.execution)
        self.aggregate = dict(common, schema="heptakernel.disk-init-user-entry-runtime-qualification.v1.aggregate",
                              new_guest_executions=0, qualified_observed_guest_boots=24,
                              execution_reports=[prepare.identity(self.execution_path)])
        self.aggregate_path = self.original / "aggregate/report.json"
        self.aggregate_path.parent.mkdir()
        prepare.save(self.aggregate_path, self.aggregate)

    def tearDown(self):
        self.temporary.cleanup()

    def refuse(self, exception=AssertionError):
        before = (self.checkout / "Makefile").read_bytes()
        with self.assertRaises(exception):
            prepare.prepare(self.root, self.checkout)
        self.assertEqual((self.checkout / "Makefile").read_bytes(), before)
        self.assertFalse((self.root / "default-check").exists())

    def test_current_v2_route_preserves_every_original_report_and_image(self):
        original_bytes = {p: p.read_bytes() for p in self.original.rglob("*") if p.is_file()}
        result = prepare.prepare(self.root, self.checkout)
        self.assertEqual(result["status"], "READY_FOR_ADOPTION")
        self.assertEqual(result["make_transformation"]["previous_default_target"], "production-kernel-v2")
        self.assertEqual(result["composition_report"], self.entry["composition_report"])
        self.assertEqual(result["kernel"], self.images)
        self.assertEqual(set(result["source_closures"]), {"102", "103", "104", "105"})
        for path, raw in original_bytes.items():
            self.assertEqual(path.read_bytes(), raw, str(path))
        self.assertEqual(prepare.read(self.root / "default-check/report.json"), result)
        self.assertEqual(result["preparation_tool"], prepare.identity(prepare.__file__))
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertFalse(result["default_runtime_installed"])
        self.assertFalse(result["main_default_changed"])

    def test_legacy_v1_route_is_still_supported(self):
        (self.checkout / "Makefile").write_bytes(V1)
        self.entry["source_inputs"]["Makefile"] = prepare.identity(self.checkout / "Makefile")
        prepare.save(self.entry_path, self.entry)
        result = prepare.prepare(self.root, self.checkout)
        self.assertEqual(result["make_transformation"]["previous_default_target"], "production-kernel")

    def test_changed_images_are_rejected_before_any_make_change(self):
        for key in ("linked", "image"):
            path = Path(self.images[key]["path"])
            raw = path.read_bytes()
            path.write_bytes(raw + b"changed")
            with self.subTest(image=key):
                self.refuse()
            path.write_bytes(raw)

    def test_changed_makefile_binding_is_rejected(self):
        (self.checkout / "Makefile").write_bytes(V2 + b"# post-build edit\n")
        self.refuse()

    def test_guest_and_saved_aggregate_scope_cannot_be_downgraded(self):
        for path, original in ((self.execution_path, self.execution), (self.aggregate_path, self.aggregate)):
            variants = {
                "unfinished": dict(status="RUNNING"),
                "build only": dict(runtime_qualified=False),
                "partial matrix": dict(complete_production_matrix_qualified=False),
                "wrong image": dict(runtime_image=self.images["linked"]),
                "wrong runtime": dict(native_linked_object_count=104),
                "no semantic replay": dict(all_captured_cases_semantically_replayed=False),
                "invented full acceptance": dict(full_linux_acceptance="PASS"),
                "missing case": dict(results=original["results"][:-1]),
                "duplicate case": dict(results=original["results"][:-1] + [original["results"][0]]),
                "wrong boot count": dict(counts=dict(boots=23, complete_24_case_matrix=True)),
            }
            for name, mutation in variants.items():
                bad = copy.deepcopy(original)
                bad.update(mutation)
                prepare.save(path, bad)
                with self.subTest(path=path.name, name=name):
                    self.refuse()
            prepare.save(path, original)

    def test_aggregate_must_bind_the_exact_execution_report(self):
        bad = copy.deepcopy(self.aggregate)
        bad["execution_reports"] = [prepare.identity(self.entry_path)]
        prepare.save(self.aggregate_path, bad)
        self.refuse()

    def test_changed_ancestor_report_and_source_are_rejected(self):
        for count, path in self.build_paths.items():
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            with self.subTest(ancestor=count):
                self.refuse()
            path.write_bytes(raw)
        (self.checkout / "src/ancestor.hepta").write_bytes(b"changed retained source\n")
        self.refuse()

    def test_duplicate_json_key_is_rejected(self):
        raw = self.entry_path.read_bytes()
        self.entry_path.write_bytes(raw.replace(b'{', b'{"status":"BUILT",', 1))
        self.refuse()

    def test_malformed_make_route_is_rejected_after_its_binding_matches(self):
        (self.checkout / "Makefile").write_bytes(V2 + b"all: unexpected-prerequisite\n")
        self.entry["source_inputs"]["Makefile"] = prepare.identity(self.checkout / "Makefile")
        prepare.save(self.entry_path, self.entry)
        self.refuse()

    def test_existing_output_is_preserved(self):
        output = self.root / "default-check"
        output.mkdir()
        sentinel = output / "old-diagnostic"
        sentinel.write_bytes(b"retained failure\n")
        before = (self.checkout / "Makefile").read_bytes()
        with self.assertRaises(FileExistsError):
            prepare.prepare(self.root, self.checkout)
        self.assertEqual(sentinel.read_bytes(), b"retained failure\n")
        self.assertEqual((self.checkout / "Makefile").read_bytes(), before)

    def test_actual_cli_handles_paths_with_spaces(self):
        process = subprocess.run([sys.executable, "-I", "-S", "-B", prepare.__file__,
                                  "--root", str(self.root), "--checkout", str(self.checkout)],
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        self.assertEqual(process.stderr, "")
        self.assertEqual(prepare.read(self.root / "default-check/report.json")["status"], "READY_FOR_ADOPTION")


if __name__ == "__main__":
    unittest.main()
