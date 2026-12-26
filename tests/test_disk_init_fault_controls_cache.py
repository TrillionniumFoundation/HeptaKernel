#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cache publication controls with simulated builders, never guest evidence."""
from __future__ import annotations
import argparse
import contextlib
import copy
import io
import json
import multiprocessing
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ensure_disk_init_fault_controls_runtime as cache


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        baseline = self.root / "original-report.json"
        baseline.write_text('{"simulated_baseline":true}\n')
        self.args = argparse.Namespace(output=self.root / "cache", baseline_report=baseline,
            compiler_dir=self.root / "compiler", force_rebuild=False)
        self.request_value = dict(schema=cache.SCHEMA,
            baseline_report=cache.identity(baseline), compiler_directory=str(self.args.compiler_dir),
            simulated_source_identity="frozen")
        self.build_status = 0
        self.verify_statuses = []
        self.after_verify = None
        self.events = self.root / "events.jsonl"
        self.calls = []
        self.patchers = (
            mock.patch.object(cache, "request", side_effect=lambda args: copy.deepcopy(self.request_value)),
            mock.patch.object(cache.original_cache, "run_logged", side_effect=self.run_logged),
            mock.patch.object(cache.original_cache, "report_failed_command"),
        )
        for patcher in self.patchers:
            patcher.start()
        self.addCleanup(self.temporary.cleanup)
        for patcher in self.patchers:
            self.addCleanup(patcher.stop)

    def simulated_report(self, output):
        output.mkdir(parents=True, exist_ok=False)
        for name in ("guest.elf", "guest32.elf"):
            (output / name).write_bytes(("SIMULATED CACHE CONTROL: " + name).encode())
        report = dict(schema=cache.REPORT_SCHEMA, status="BUILT", output=str(output),
            runtime_qualified=False, default_profile_changed=False, guest_executions=0,
            privileged_host_calls=0, full_linux_acceptance="HOLD", original101_verifier_completed=True,
            native_linked_object_count=102, baseline=dict(report=self.request_value["baseline_report"]),
            executable=dict(linked=cache.identity(output / "guest.elf"),
                            image=cache.identity(output / "guest32.elf")))
        cache.original_cache.write_json(output / "report.json", report)
        return output / "report.json"

    def run_logged(self, argv, directory, stem, *, timeout):
        self.calls.append((list(argv), Path(directory), stem, timeout))
        with self.events.open("a") as stream:
            stream.write(json.dumps(dict(stem=stem, directory=str(directory))) + "\n")
        cache.original_cache.write_json(directory / (stem + ".command.json"), argv)
        (directory / (stem + ".stdout")).write_bytes(b"")
        (directory / (stem + ".stderr")).write_bytes(b"")
        if stem == "build":
            self.simulated_report(Path(argv[argv.index("--output") + 1]))
            status = self.build_status
        else:
            self.assertEqual(stem, "verify")
            self.assertIn("--verify-report", argv)
            self.assertEqual(argv[:4], [sys.executable, "-I", "-S", "-B"])
            if self.after_verify:
                self.after_verify(Path(argv[-1]))
            status = self.verify_statuses.pop(0) if self.verify_statuses else 0
        cache.original_cache.write_json(directory / (stem + ".status.json"), dict(exit_code=status))
        return status

    def ensure(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return cache.ensure(self.args)

    def test_new_revision_and_hit_require_complete_readback(self):
        first = self.ensure()
        second = self.ensure()
        self.assertEqual(first, second)
        self.assertEqual([row[2] for row in self.calls], ["build", "verify", "verify"])
        self.assertEqual((self.args.output / "current").resolve(), first.parent)
        self.assertEqual((self.args.output / "kernel-multiboot.elf").read_bytes(),
                         (first.parent / "guest32.elf").read_bytes())
        self.assertEqual(len(list((self.args.output / "revisions").iterdir())), 1)

    def test_failed_build_or_verifier_preserves_previous_selection(self):
        first = self.ensure()
        for stage in ("build", "verify"):
            with self.subTest(stage=stage):
                self.args.force_rebuild = True
                self.build_status = 1 if stage == "build" else 0
                self.verify_statuses = [1] if stage == "verify" else []
                with self.assertRaisesRegex(ValueError, "failed"):
                    self.ensure()
                self.assertEqual((self.args.output / "current").resolve(), first.parent)
                self.assertEqual((self.args.output / "report.json").resolve(), first)
        self.assertEqual(len(list((self.args.output / "revisions").iterdir())), 3)

    def test_failed_cache_hit_is_retained_and_fresh_candidate_is_reverified(self):
        first = self.ensure()
        self.verify_statuses = [1, 0]
        second = self.ensure()
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_file())
        self.assertEqual([row[2] for row in self.calls], ["build", "verify", "verify", "build", "verify"])
        records = list((self.args.output / "verification").glob("*/verify.status.json"))
        self.assertEqual([json.loads(path.read_bytes())["exit_code"] for path in records], [1])

    def test_zero_exit_cannot_authorize_report_replacement(self):
        def change(path):
            path.write_bytes(path.read_bytes() + b"\n")
        self.after_verify = change
        with self.assertRaisesRegex(ValueError, "report changed"):
            self.ensure()
        self.assertFalse((self.args.output / "current").exists())
        self.assertFalse((self.args.output / "report.json").exists())

    def test_changed_request_cannot_publish_or_reuse_a_revision(self):
        self.after_verify = lambda path: self.request_value.update(simulated_source_identity="changed")
        with self.assertRaisesRegex(ValueError, "inputs changed"):
            self.ensure()
        self.assertFalse((self.args.output / "current").is_symlink())

    def test_unmanaged_output_and_wrong_profile_are_refused(self):
        self.args.output.mkdir()
        sentinel = self.args.output / "unrelated.txt"
        sentinel.write_text("retain this file")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            self.ensure()
        self.assertEqual(sentinel.read_text(), "retain this file")
        sentinel.unlink()
        cache.original_cache.write_json(self.args.output / "cache-format.json", dict(schema="another-profile"))
        with self.assertRaisesRegex(ValueError, "another runtime profile"):
            self.ensure()
        self.assertEqual(self.calls, [])

    def test_outside_current_and_changed_stable_links_are_refused(self):
        first = self.ensure()
        current = self.args.output / "current"
        current.unlink()
        current.symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "revision layout"):
            self.ensure()
        current.unlink()
        current.symlink_to(first.parent)
        link = self.args.output / "kernel.elf"
        link.unlink()
        link.symlink_to("current/guest32.elf")
        with self.assertRaisesRegex(ValueError, "image link changed"):
            self.ensure()
        self.assertEqual([row[2] for row in self.calls], ["build", "verify"])
        self.assertEqual(current.resolve(), first.parent)

    def test_scope_baseline_and_stable_image_paths_are_bound(self):
        path = self.simulated_report(self.root / "candidate")
        original = json.loads(path.read_bytes())
        changes = dict(runtime_qualified=True, default_profile_changed=True,
                       guest_executions=1, native_linked_object_count=101,
                       full_linux_acceptance="PASS", original101_verifier_completed=False)
        for key, value in changes.items():
            with self.subTest(field=key):
                changed = copy.deepcopy(original)
                changed[key] = value
                cache.original_cache.write_json(path, changed)
                with self.assertRaisesRegex(ValueError, "scope differs"):
                    cache.require_report(path)
        cache.original_cache.write_json(path, original)
        with self.assertRaisesRegex(ValueError, "another original baseline"):
            cache.require_report(path, {"wrong": "baseline"})
        altered = copy.deepcopy(original)
        altered["executable"]["image"] = altered["executable"]["linked"]
        cache.original_cache.write_json(path, altered)
        with self.assertRaisesRegex(ValueError, "pathname or bytes differ"):
            cache.require_report(path)

    def test_saved_readback_is_immutable_and_never_creates_a_cache(self):
        path = self.simulated_report(self.root / "saved")
        def saved(argv, *, timeout):
            self.assertEqual(argv[-2:], ["--verify-report", str(path)])
            path.write_bytes(path.read_bytes() + b"\n")
            return 0
        with mock.patch.object(cache.original_cache, "run_saved_verifier", side_effect=saved):
            with self.assertRaisesRegex(ValueError, "report changed"):
                cache.verify_saved(path)
        self.assertFalse(self.args.output.exists())

    def test_concurrent_requests_publish_one_revision_and_verify_each_use(self):
        context = multiprocessing.get_context("fork")
        ready = context.Event()
        def worker():
            ready.wait(5)
            with contextlib.redirect_stdout(io.StringIO()):
                cache.ensure(self.args)
        processes = [context.Process(target=worker) for _ in range(2)]
        for process in processes:
            process.start()
        ready.set()
        for process in processes:
            process.join(10)
            if process.is_alive():
                process.terminate()
                process.join(5)
            self.assertEqual(process.exitcode, 0)
        rows = [json.loads(line) for line in self.events.read_text().splitlines()]
        self.assertEqual([row["stem"] for row in rows], ["build", "verify", "verify"])
        self.assertEqual(len(list((self.args.output / "revisions").iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
