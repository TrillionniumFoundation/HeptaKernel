#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Orchestration-only tests: tiny Python children and explicit report fixtures.

No HIA compiler, native kernel object, current-image verifier or QEMU is invoked.
Fabricated reports below test rejection boundaries; they are never execution evidence.
"""
from __future__ import annotations
import ast
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("current102_ci_driver",
    ROOT / "tools/run_disk_init_getcwd_owned_current_stat_ci.py")
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


class CurrentStatCITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="current102-ci-unit-")
        self.base = Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def run_fixture(self, name, code, timeout=5, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return driver.run_logged(name, [sys.executable, "-I", "-S", "-B", "-c", code],
                                     self.base / name, self.base, timeout, **kwargs)

    def test_all_thirteen_commands_match_actual_original_parser_interfaces(self):
        rows = driver.bootstrap_plan(ROOT, self.base / "output", self.base / "core", self.base / "kernel")
        self.assertEqual([row["profile"] for row in rows], list(driver.LOCKS))
        for row in rows:
            with self.subTest(profile=row["profile"]):
                argv = row["argv"]
                self.assertEqual(argv[1:4], ["-I", "-S", "-B"])
                module = ast.parse(Path(argv[4]).read_text())
                main = next(node for node in module.body if isinstance(node, ast.FunctionDef)
                            and node.name == "main")
                accepted, required = set(), set()
                for node in ast.walk(main):
                    if isinstance(node, ast.Assign):
                        if any(isinstance(target, ast.Name) and target.id == "names" for target in node.targets):
                            names = ast.literal_eval(node.value)
                            accepted.update("--" + name for name in names)
                            required.update("--" + name for name in names)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
                        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                            flag = node.args[0].value
                            accepted.add(flag)
                            if any(keyword.arg == "required" and isinstance(keyword.value, ast.Constant)
                                   and keyword.value.value is True for keyword in node.keywords):
                                required.add(flag)
                actual = set(argv[5::2])
                self.assertEqual(len(argv[5:]) % 2, 0)
                self.assertTrue(required <= actual, (required, actual))
                self.assertTrue(actual <= accepted, (actual, accepted))
                self.assertFalse({"--candidate", "--qualification-only"} & actual)
                settings = dict(zip(argv[5::2], argv[6::2], strict=True))
                upstream = "kernel" if row["profile"] in ("kernel", "capture", "user-frame", "irq") else "core"
                self.assertEqual(settings["--root"], str(self.base / upstream))
                self.assertEqual(settings["--output"], str(self.base / "output/toolchains" / row["profile"]))
                locked = driver.read_json(ROOT / "compatibility" / driver.LOCKS[row["profile"]])
                self.assertEqual(len(locked["compiler_sha256"]), 64)
        directories = driver.compiler_paths(self.base / "output")
        produced = {str(driver.compiler_binary(name, path)) for name, path in directories.items()}
        for row in rows:
            flags = dict(zip(row["argv"][5::2], row["argv"][6::2], strict=True))
            if "--core-compiler" in flags:
                self.assertIn(flags["--core-compiler"], produced)
                self.assertTrue(flags["--core-compiler"].endswith("/native-compiler-rebuilt-2"))

    def test_native_source_commits_and_qemu_pin_are_original_released_inputs(self):
        core = driver.read_json(ROOT / "compatibility/hia-toolchain-lock.json")
        kernel = driver.read_json(ROOT / "compatibility/hia-kernel-toolchain-lock.json")
        self.assertEqual(driver.CORE_COMMIT, core["commit"])
        self.assertEqual(driver.KERNEL_COMMIT, kernel["commit"])
        self.assertEqual(driver.qemu_pin(ROOT),
            "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067")

    def test_real_nonzero_exit_and_both_raw_streams_are_retained(self):
        code = "import os;os.write(1,b'fixture stdout\\n');os.write(2,b'fixture stderr\\n');raise SystemExit(7)"
        with self.assertRaises(driver.StageFailed) as caught:
            self.run_fixture("failed-child", code)
        row = caught.exception.row
        self.assertEqual((row["status"], row["exit_code"], row["child_exit_code"]), ("FAIL", 7, 7))
        self.assertEqual(driver.read_receipt(row["stdout"]).read_bytes(), b"fixture stdout\n")
        self.assertEqual(driver.read_receipt(row["stderr"]).read_bytes(), b"fixture stderr\n")
        self.assertEqual(driver.read_json(self.base / "failed-child/status.json"), row)

    def test_real_timeout_requests_graceful_owner_cleanup_and_remains_fail(self):
        marker = self.base / "interrupted"
        code = (
            "import signal,time,sys\n"
            "from pathlib import Path\n"
            "def stop(number,frame):\n"
            " Path(" + repr(str(marker)) + ").write_bytes(b'owner interrupted')\n"
            " raise SystemExit(19)\n"
            "signal.signal(signal.SIGINT,stop)\n"
            "print('ready',flush=True)\n"
            "time.sleep(60)\n"
        )
        with self.assertRaises(driver.StageFailed) as caught:
            self.run_fixture("timeout-child", code, timeout=1)
        row = caught.exception.row
        self.assertEqual((row["status"], row["exit_code"]), ("FAIL", 124))
        self.assertTrue(row["timeout_expired"])
        self.assertEqual(row["child_exit_code"], 19)
        self.assertEqual(marker.read_bytes(), b"owner interrupted")
        self.assertEqual(driver.read_receipt(row["stdout"]).read_bytes(), b"ready\n")

    def test_finished_leader_retains_its_real_exit_and_stops_background_writer(self):
        code = (
            "import subprocess,sys\n"
            "p=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import time;time.sleep(60)'])\n"
            "print(p.pid,flush=True)\n"
        )
        row = self.run_fixture("background-child", code)
        self.assertEqual((row["status"], row["exit_code"], row["child_exit_code"]), ("PASS", 0, 0))
        pid = int(driver.read_receipt(row["stdout"]).read_text())
        end = time.monotonic() + 2
        while time.monotonic() < end:
            path = Path("/proc") / str(pid) / "stat"
            try:
                state = path.read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            time.sleep(0.01)
        else:
            self.fail("The owned background child is still running")

    def test_exhausted_global_budget_launches_no_child(self):
        with patch.object(driver.subprocess, "Popen", side_effect=AssertionError("must not spawn")):
            with self.assertRaises(driver.StageFailed) as caught:
                self.run_fixture("expired-before-launch", "raise SystemExit(0)", deadline=time.monotonic() - 1)
        self.assertEqual(caught.exception.row["exit_code"], 124)
        self.assertIsNone(caught.exception.row["child_exit_code"])
        self.assertNotIn("pid", caught.exception.row)

    def fixture_profile(self):
        # Unit fixtures deliberately contain no executable image or guest.
        pair = {"image_report": {"fixture": "image"}, "transport_report": {"fixture": "transport"}}
        report = dict(schema=driver.CONSUMER_SCHEMA, status="PASS", profile="metadata",
            image_report=pair["image_report"], transport_report=pair["transport_report"],
            case_attempts=4, boots=4, guest_executions=4, native_object_count=102,
            privileged_host_executions=0, actual_syscalls=146, completed_returns=146, metadata_calls=90,
            bounded_owned_stat_qualified=True, bounded_owned_pathname_qualified=False,
            complete_current_and_transport_verified=True, all_sources_tools_images_and_disks_reread=True,
            full_linux_acceptance="HOLD", results=[{"status": "PASS"} for _ in range(4)])
        path = self.base / "fixture-profile.json"
        driver.save(path, report)
        return path, report, pair

    def fixture_cache(self):
        # A small structural fixture, never passed to an original kernel verifier.
        cache = self.base / "cache"
        revision = cache / "revisions/unit-fixture-only"
        image_directory = revision / "build/image"
        image_directory.mkdir(parents=True)
        (revision / "transport").mkdir()
        linked = image_directory / "guest.elf"
        image_file = image_directory / "guest32.elf"
        linked.write_bytes(b"not an executable: ELF fixture64")
        image_file.write_bytes(b"not an executable: ELF fixture32")
        image_path = image_directory / "link-report.json"
        driver.save(image_path, dict(schema=driver.IMAGE_SCHEMA, status="LINKED", linked_object_count=102,
            linked=driver.identity(linked), image=driver.identity(image_file)))
        proof_path = revision / "transport/report.json"
        driver.save(proof_path, dict(schema=driver.TRANSPORT_SCHEMA, status="PASS",
                                    image_report=driver.identity(image_path)))
        source = revision / "build/report.json"
        driver.save(source, {"fixture_only": True})
        stages = []
        for name in ("build-source", "verify-source", "build-transport", "verify-transport"):
            out, err = revision / (name + ".stdout"), revision / (name + ".stderr")
            out.write_text("unit fixture for " + name + "\n"); err.write_bytes(b"")
            row = dict(status="PASS", exit_code=0, argv=["unit-fixture-" + name],
                       stdout=driver.identity(out), stderr=driver.identity(err))
            driver.save(revision / (name + ".status.json"), row)
            stages.append(row)
        report = dict(schema=driver.CACHE_SCHEMA, status="BUILT", output=str(revision),
            four_independent_cli_stages=True, stages=stages,
            children=dict(source_build=driver.identity(source), image_report=driver.identity(image_path),
                          transport=driver.identity(proof_path), linked=driver.identity(linked),
                          image=driver.identity(image_file)))
        path = revision / "report.json"
        driver.save(path, report)
        (cache / "current").symlink_to("revisions/unit-fixture-only")
        printed = dict(status="VERIFIED", guest_executions=0, report=driver.identity(path))
        return cache, path, report, printed

    def test_cache_requires_four_complete_matching_original_stage_records(self):
        cache, path, report, printed = self.fixture_cache()
        observed = driver.cache_pair(cache, printed)
        self.assertEqual(observed["revision"], driver.identity(path))
        self.assertEqual(observed["image_report"], report["children"]["image_report"])
        report["stages"].pop()
        driver.save(path, report); printed["report"] = driver.identity(path)
        with self.assertRaisesRegex(ValueError, "Four CLI"):
            driver.cache_pair(cache, printed)

    def test_cache_refuses_changed_actual_elf_and_wrong_transport_binding(self):
        cache, path, report, printed = self.fixture_cache()
        elf = Path(report["children"]["linked"]["path"])
        raw = elf.read_bytes(); elf.write_bytes(raw + b"changed")
        with self.assertRaisesRegex(ValueError, "Receipt changed"):
            driver.cache_pair(cache, printed)
        elf.write_bytes(raw)
        proof_path = Path(report["children"]["transport"]["path"])
        proof = driver.read_json(proof_path)
        proof["image_report"] = dict(proof["image_report"], sha256="0" * 64)
        driver.save(proof_path, proof)
        report["children"]["transport"] = driver.identity(proof_path)
        driver.save(path, report); printed["report"] = driver.identity(path)
        with self.assertRaisesRegex(ValueError, "Transport does not bind"):
            driver.cache_pair(cache, printed)

    def test_cache_refuses_more_than_one_revision_for_a_cold_invocation(self):
        cache, path, report, printed = self.fixture_cache()
        (cache / "revisions/preexisting-fixture").mkdir()
        with self.assertRaisesRegex(ValueError, "exactly one fresh revision"):
            driver.cache_pair(cache, printed)

    def test_profile_requires_exact_counts_and_matching_complete_pair(self):
        path, report, pair = self.fixture_profile()
        self.assertEqual(driver.completed_profile(path, "metadata", pair)["actual_syscalls"], 146)
        mutations = [
            {"case_attempts": 3}, {"boots": True}, {"completed_returns": 145}, {"metadata_calls": 89},
            {"status": "FAIL"}, {"profile": "owned-paths"},
            {"image_report": {"fixture": "different image"}},
            {"all_sources_tools_images_and_disks_reread": False},
            {"results": [{"status": "PASS"}] * 3 + [{"status": "FAIL"}]},
        ]
        for change in mutations:
            with self.subTest(change=change):
                candidate = dict(report, **change); driver.save(path, candidate)
                with self.assertRaises(ValueError):
                    driver.completed_profile(path, "metadata", pair)

    def test_saved_replay_requires_same_report_and_zero_new_execution(self):
        path, _, _ = self.fixture_profile()
        receipt = driver.identity(path)
        result = dict(schema=driver.CONSUMER_SCHEMA + ".replay", status="PASS", profile="metadata",
            report=receipt, saved_guest_executions=4, new_guest_executions=0,
            new_compiler_invocations=0, unchanged_full_oracle_replays=4,
            bounded_owned_stat_qualified=True, bounded_owned_pathname_qualified=False,
            default_runtime_integrated=False, full_linux_acceptance="HOLD")
        driver.check_replay(result, "metadata", receipt)
        for change in ({"new_guest_executions": 1}, {"new_compiler_invocations": 1},
                       {"unchanged_full_oracle_replays": 3}, {"profile": "owned-paths"},
                       {"report": {"fixture": "another report"}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                driver.check_replay(dict(result, **change), "metadata", receipt)

    def test_partial_failure_does_not_convert_attempt_count_into_guest_count(self):
        directory = self.base / "guests/metadata"
        directory.mkdir(parents=True)
        driver.save(directory / "report.json", dict(status="FAIL", case_attempts=2,
                                                   results=[{"status": "PASS"}]))
        observed = driver.partial_observations(self.base)["metadata"]
        self.assertEqual(observed["case_attempts"], 2)
        self.assertEqual(observed["completed_case_results"], 1)
        self.assertIsNone(observed["reported_guest_executions"])
        for raw in (b'[1,2]', b'{"status":"FAIL","results":null}', b'{"truncated":'):
            (directory / "report.json").write_bytes(raw)
            self.assertIn("error", driver.partial_observations(self.base)["metadata"])

    def test_source_receipt_rejects_post_execution_changes(self):
        path = self.base / "source.py"; path.write_bytes(b"original\n")
        records = {"source": driver.identity(path)}
        driver.unchanged(records)
        path.write_bytes(b"changed\n")
        with self.assertRaises(ValueError):
            driver.unchanged(records)

    def test_duplicate_json_keys_are_refused(self):
        path = self.base / "duplicate.json"; path.write_bytes(b'{"status":"FAIL","status":"PASS"}')
        with self.assertRaises(ValueError):
            driver.read_json(path)

    def test_failure_archive_preserves_status_modes_links_and_all_bytes(self):
        output = self.base / "failed-run"; output.mkdir()
        original = b'{"schema":"unit-fixture","status":"FAIL","actual_guest_executions":null}\n'
        (output / "report.json").write_bytes(original)
        (output / "empty-directory").mkdir()
        (output / "executable").write_bytes(b"unit bytes\x00\xff\n")
        (output / "executable").chmod(0o751)
        (output / "alias").symlink_to("executable")
        archive = self.base / "evidence.tar.gz"
        result = driver.pack(output, archive)
        self.assertEqual((result["status"], result["original_run_status"]), ("PASS", "FAIL"))
        self.assertEqual((output / "report.json").read_bytes(), original)
        with tarfile.open(archive) as tar:
            manifest = json.load(tar.extractfile("manifest.json"))
            self.assertEqual(manifest["original_run_status"], "FAIL")
            self.assertFalse(manifest["receipt_paths_rewritten"])
            self.assertEqual(tar.getmember("payload/executable").mode, 0o751)
            self.assertTrue(tar.getmember("payload/empty-directory").isdir())
            self.assertTrue(tar.getmember("payload/alias").issym())
            self.assertEqual(tar.extractfile("payload/executable").read(), b"unit bytes\x00\xff\n")
        self.assertEqual(result["new_guest_executions"], 0)

    def test_archive_refuses_symlink_escape_and_retains_original_failure(self):
        output = self.base / "failed-run"; output.mkdir()
        driver.save(output / "report.json", {"status": "FAIL"})
        (self.base / "outside").write_bytes(b"outside")
        (output / "escape").symlink_to("../outside")
        archive = self.base / "unsafe.tar.gz"
        with self.assertRaisesRegex(ValueError, "escapes"):
            driver.pack(output, archive)
        self.assertFalse(archive.exists())
        receipt = driver.read_json(archive.with_suffix(".gz.json"))
        self.assertEqual(receipt["status"], "FAIL")
        self.assertEqual(driver.read_json(output / "report.json")["status"], "FAIL")

    def test_optimized_cli_is_rejected_before_pipeline_execution(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-O",
            str(ROOT / "tools/run_disk_init_getcwd_owned_current_stat_ci.py"), "--help"],
            capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires assertions", result.stderr)


if __name__ == "__main__":
    program = unittest.main(verbosity=2, exit=False)
    print(json.dumps(dict(schema="heptakernel.current102-stat-ci-orchestration-tests.v1",
        status="PASS" if program.result.wasSuccessful() else "FAIL",
        tests=program.result.testsRun, real_hia_compiler_invocations=0, native_kernel_calls=0,
        current_image_verifier_runs=0, guest_executions=0, report_data_are_unit_fixtures=True),
        sort_keys=True))
    raise SystemExit(0 if program.result.wasSuccessful() else 1)
