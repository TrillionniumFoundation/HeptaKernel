#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic recovery protocol tests: zero kernel compilation or execution.

The fake worker is private to these tests. Plain labeled artifacts are not ELF
providers. Modeled verify-pass fields test the receipt protocol only; they are
not observations of an original kernel verifier. Production has no test backend.
"""
from __future__ import annotations
import ast
from contextlib import ExitStack, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("runtime_recovery_tested", ROOT / "tools/recover_disk_init_runtime_build.py")
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)
SYNTHETIC_BUILDER = b'''from pathlib import Path
def build(output):
    report = dict(schema="heptakernel.disk-init-runtime-build.v1", status="BUILDING",
                  output=str(output), native_linked_object_count=101,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        physical = physical_binding(linked["linked"]["path"])
        calls = call_binding(linked["linked"]["path"], physical["symbols"])
        assert len(built["object_paths"]) == 101 and len(calls) == 25
        report.update(fault_stack_proof={"synthetic": True},
                      syscall_exit_stack_proof={"synthetic": True},
                      callback_finish_stack_proof={"synthetic": True},
                      assembly_commands=commands, image_frozen_monotonic_ns=123)
        proof_file = output / "callback_finish_stack_proof.json"
        write_json(proof_file, report['callback_finish_stack_proof'])
        report["callback_finish_stack_proof_file"] = identity(proof_file)
        verify_runtime(report)
        report.update(status="BUILT", all_sources_and_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
        verify_runtime(report)
    except BaseException:
        raise
'''

def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path

def write_json(path, value):
    return write(path, recovery.encoded(value))

class Fixture:
    def __init__(self):
        self.context = ExitStack()
        self.base = Path(self.context.enter_context(tempfile.TemporaryDirectory(prefix="recovery-protocol-")))
        self.root, self.output, self.directory = self.base / "repository", self.base / "failed-run/build", self.base / "recovery"
        self.root.mkdir()
        self.output.mkdir(parents=True)
        self.driver = write(self.base / "driver.py", recovery.DRIVER.read_bytes())
        builder = write(self.root / recovery.BUILDER, SYNTHETIC_BUILDER)
        linker = write(self.root / "arch/x86_64/disk_init_boot.ld", b"synthetic linker source; not executable\n")
        rows = {}
        for source in (builder, linker):
            relative = source.relative_to(self.root).as_posix()
            write(self.output / "inputs" / relative, source.read_bytes())
            row = recovery.identity(source)
            rows[relative] = {k: row[k] for k in ("bytes", "sha256")}
        self.closure = write_json(self.base / "closure.json", dict(source_count=2, files=rows))
        for name, value in (("BUILDER_SHA256", recovery.sha(SYNTHETIC_BUILDER)),
                            ("CLOSURE", self.closure), ("CLOSURE_SHA256", recovery.sha(self.closure.read_bytes())),
                            ("SOURCE_COUNT", 2), ("DRIVER", self.driver)):
            self.context.enter_context(mock.patch.object(recovery, name, value))
        tools = {}
        for name in ("cc", "ld", "nm", "objcopy", "objdump"):
            path = write(self.base / "tool-files" / name, ("synthetic " + name + "\n").encode())
            tools[name] = recovery.identity(path)
        tools["python"] = recovery.identity(Path(sys.executable).resolve())
        self.tool = Path(tools["cc"]["path"])
        objects = [write(self.output / "native" / f"object-{i:03d}.o", f"synthetic object {i}; not machine code\n".encode()) for i in range(101)]
        self.object = objects[0]
        digests = [recovery.identity(path)["sha256"] for path in objects]
        native = dict(schema="heptakernel.disk-init-callback-dispatch-runtime-native-build.v1", status="COMPILED",
                      output=str(self.output / "native"), linked_object_count=101, object_paths=list(map(str, objects)),
                      object_sha256=digests, compiler=tools["cc"])
        write_json(self.output / "native/report.json", native)
        images = {name: recovery.identity(write(self.output / filename, ("synthetic " + filename).encode()))
                  for name, filename in (("linked", "guest.elf"), ("image", "guest32.elf"), ("observer", "runtime.o"))}
        write_json(self.output / "link-report.json", dict(**images, linker=recovery.identity(linker),
                   sealed_inputs=dict(objects=101, object_sha256=digests)))
        write_json(self.output / "commands.json", [dict(exit=0)] * 3)
        write_json(self.output / "callback_finish_stack_proof.json", dict(synthetic=True))
        report = dict(schema="heptakernel.disk-init-runtime-build.v1", status="BUILDING", output=str(self.output),
                      native_linked_object_count=101, runtime_qualified=False, full_linux_acceptance="HOLD", tools=tools,
                      source_inputs={n: dict(path=str(self.root / n), **r) for n, r in rows.items()})
        write_json(self.output / "report.json", report)
        (self.output / "report.json").chmod(0o640)
        write_json(self.output.parent / "execution.json", dict(status="FAIL", exit_code=-9, cwd=str(self.root),
                   command=[tools["python"]["path"], "-I", "-S", "-B", str(builder), "--output", str(self.output)]))
        write(self.output.parent / "stdout.log", b"original failed execution output\n")
        write(self.output.parent / "stderr.log", b"original failure diagnostics\n")
        self.original = (self.output / "report.json").read_bytes()
        self.original_execution = (self.output.parent / "execution.json").read_bytes()
        self.session = None

    def close(self):
        self.context.close()

    def initialize(self):
        self.session = recovery.initialize(self.root, self.output, self.directory)
        return self.session

    def run(self, launcher=None, *, publish=True):
        if self.session is None:
            self.initialize()
        launcher = launcher or FakeLauncher(self)
        with ExitStack() as context:
            context.enter_context(redirect_stdout(io.StringIO()))
            if not publish:
                context.enter_context(mock.patch.object(recovery.Session, "publish", return_value={"held_for_test": True}))
            build_lock = context.enter_context(recovery.locked(self.output))
            recovery_lock = context.enter_context(recovery.locked(self.directory))
            result = recovery.run_stages(self.session, (recovery_lock, build_lock), launcher=launcher)
        return result, launcher

class InjectedStop(Exception):
    pass

class FakeLauncher:
    """Test-only receipt producer; never imports or executes a kernel module."""
    def __init__(self, fixture, *, fail_stage=None, stop_after_expression=None, after=None, repeated_verify_pid=False):
        self.fixture, self.fail_stage = fixture, fail_stage
        self.stop_after_expression, self.after = stop_after_expression, after
        self.repeated_verify_pid = repeated_verify_pid
        self.calls, self.evaluated = [], []

    def __call__(self, argv, **kwargs):
        session = self.fixture.session
        stage, attempt = argv[argv.index("--worker") + 1], Path(argv[argv.index("--attempt") + 1])
        self.calls.append(stage)
        kwargs["stdout"].write(b"Synthetic protocol worker; no native or guest execution.\n")
        if stage == self.fail_stage:
            kwargs["stderr"].write(b"Injected protocol failure.\n")
            return subprocess.CompletedProcess(argv, -9)
        plans, extra = recovery.recipe(SYNTHETIC_BUILDER), {}
        if stage in ("reconstruct", "manifest"):
            report = session.original() if stage == "reconstruct" else recovery.load(session.directory / "report-reconstructed.json")
            env = {"report": report}
            def evaluate(step, local):
                if self.stop_after_expression is not None and len(self.evaluated) == self.stop_after_expression:
                    raise InjectedStop()
                self.evaluated.append((stage, step["kind"], step["name"]))
                if step["kind"] == "assert":
                    return True
                if step["kind"] == "proof-copy":
                    return recovery.identity(write(attempt / "proof.json", (session.output / "callback_finish_stack_proof.json").read_bytes()))
                if step["name"] == "physical":
                    return {"symbols": {"synthetic": True}}
                if step["name"] == "calls":
                    return ["synthetic"] * 25
                if step["name"] == "proof_file":
                    return str(session.output / "callback_finish_stack_proof.json")
                if step["name"] == "callback_finish_stack_proof_file":
                    return recovery.identity(session.output / "callback_finish_stack_proof.json")
                if step["name"] == "artifact_manifest":
                    records = {p.relative_to(session.output).as_posix(): recovery.identity(p)
                               for p in sorted(session.output.rglob("*")) if p.is_file()
                               and p.name not in ("report.json", "artifact-manifest.json")}
                    path = write_json(session.output / "artifact-manifest.json", records)
                    return dict(path=str(path), sha256=recovery.sha(path.read_bytes()), files=len(records), all_artifacts_reread=True)
                if step["name"] == "assembly_commands":
                    return [{"synthetic": True}]
                return eval(compile(ast.Expression(step["node"]), "synthetic-fixture", "eval"), {})
            try:
                tip = recovery.Checkpoints(session, stage, plans[stage]).apply(env, evaluate)
            except InjectedStop:
                kwargs["stderr"].write(b"Injected crash after committed expression checkpoint.\n")
                return subprocess.CompletedProcess(argv, -9)
            path = session.directory / ("report-reconstructed.json" if stage == "reconstruct" else "report-candidate.json")
            recovery.once(path, report, staging_directory=session.pending)
            extra["checkpoint_tip"] = tip
        else:
            path = session.directory / ("report-reconstructed.json" if stage == "verify-one" else "report-candidate.json")
            extra["original_verify_runtime_passes"] = 1  # Modeled protocol field, not kernel evidence.
        worker_pid = 79999 if self.repeated_verify_pid and stage.startswith("verify-") else 80000 + int(attempt.name)
        result = dict(schema=recovery.SCHEMA, stage=stage, status="PASS", control=session.control_identity,
                      driver=session.control["driver"], builder=session.control["builder"], worker_pid=worker_pid,
                      parent_pid=os.getpid(), report=recovery.identity(path), synthetic_protocol_fixture=True,
                      **extra, **recovery.ZERO_CREDIT)
        recovery.once(attempt / "result.json", result, staging_directory=session.pending)
        if self.after:
            self.after(stage, attempt)
        return subprocess.CompletedProcess(argv, 0)


class RecoveryProtocolTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def unchanged(self):
        self.assertEqual((self.fixture.output / "report.json").read_bytes(), self.fixture.original)
        self.assertEqual((self.fixture.output.parent / "execution.json").read_bytes(), self.fixture.original_execution)

    def test_four_stages_then_one_atomic_publication(self):
        replaced, original = [], recovery.os.replace
        def observe(source, target):
            self.assertEqual(len(self.fixture.session.stages()), 4)
            replaced.append(str(target))
            return original(source, target)
        with mock.patch.object(recovery.os, "replace", side_effect=observe):
            result, launcher = self.fixture.run()
        self.assertEqual(launcher.calls, list(recovery.STAGES))
        self.assertEqual(replaced, [str(self.fixture.output / "report.json")])
        self.assertEqual(result["committed_original_verify_runtime_passes"], 2)
        self.assertIsNone(result["all_attempt_verify_passes_exact"])
        self.assertTrue(all(result[k] == v for k, v in recovery.ZERO_CREDIT.items()))
        self.assertEqual((self.fixture.directory / "snapshots/report.json").read_bytes(), self.fixture.original)
        self.assertEqual((self.fixture.output.parent / "execution.json").read_bytes(), self.fixture.original_execution)
        self.assertEqual((self.fixture.output / "report.json").stat().st_mode & 0o777, 0o640)

    def test_first_verify_failure_never_creates_manifest_or_candidate(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, fail_stage="verify-one"))
        self.unchanged()
        self.assertFalse((self.fixture.output / "artifact-manifest.json").exists())
        self.assertFalse((self.fixture.directory / "report-candidate.json").exists())
        self.assertEqual(len(self.fixture.session.stages()), 1)
        self.assertEqual(recovery.load(self.fixture.directory / "attempts/000002/execution.json")["exit_code"], -9)

    def test_second_verify_failure_keeps_built_candidate_external(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, fail_stage="verify-two"))
        self.unchanged()
        self.assertEqual(recovery.load(self.fixture.directory / "report-candidate.json")["status"], "BUILT")
        self.assertEqual(len(self.fixture.session.stages()), 3)
        self.assertFalse((self.fixture.directory / "published.json").exists())

    def test_resume_only_runs_uncommitted_verify_stage(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, fail_stage="verify-two"))
        failed = recovery.tree_binding(self.fixture.directory / "attempts/000004")
        self.fixture.session = recovery.Session(self.fixture.directory)
        _, launcher = self.fixture.run()
        self.assertEqual(launcher.calls, ["verify-two"])
        self.assertEqual(recovery.tree_binding(self.fixture.directory / "attempts/000004"), failed)

    def test_expression_crash_resumes_successful_prefix_without_recomputing(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, stop_after_expression=2))
        self.unchanged()
        prefix = recovery.tree_binding(self.fixture.directory / "steps/reconstruct")
        self.assertEqual(len(prefix["files"]), 2)
        _, launcher = self.fixture.run()
        evaluated = [name for stage, kind, name in launcher.evaluated if stage == "reconstruct"]
        self.assertNotIn("physical", evaluated)
        self.assertNotIn("calls", evaluated)
        for name, row in prefix["files"].items():
            self.assertEqual(recovery.bound_file(self.fixture.directory / "steps/reconstruct" / name), row)

    def test_killed_atomic_writer_retains_untrusted_pending_bytes(self):
        self.fixture.initialize()
        pending = self.fixture.session.pending
        destination = self.fixture.directory / "never-published.json"
        code = ("import importlib.util,os,signal\n"
                f"s=importlib.util.spec_from_file_location('r',{str(ROOT / 'tools/recover_disk_init_runtime_build.py')!r})\n"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n"
                "def kill_before_link(*a,**k): os.kill(os.getpid(),signal.SIGKILL)\n"
                "m.os.link=kill_before_link\n"
                f"m.atomic_bytes({str(destination)!r},b'uncommitted test bytes',staging_directory={str(pending)!r})\n")
        process = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B", "-c", code], capture_output=True)
        self.assertEqual(process.returncode, -9)
        self.assertFalse(destination.exists())
        orphans = list(pending.glob(".recovery-pending-*"))
        self.assertEqual(len(orphans), 1)
        before = orphans[0].read_bytes()
        self.fixture.run()
        self.assertEqual(orphans[0].read_bytes(), before)

    def test_report_rename_before_publication_receipt_resumes_idempotently(self):
        self.fixture.run(publish=False)
        real_once = recovery.once
        def crash(path, value, **kwargs):
            if Path(path).name == "published.json":
                raise InjectedStop()
            return real_once(path, value, **kwargs)
        with mock.patch.object(recovery, "once", side_effect=crash):
            with self.assertRaises(InjectedStop):
                self.fixture.session.publish()
        self.assertEqual(recovery.load(self.fixture.output / "report.json")["status"], "BUILT")
        self.assertFalse((self.fixture.directory / "published.json").exists())
        self.fixture.session = recovery.Session(self.fixture.directory)
        with mock.patch.object(recovery.os, "replace", side_effect=AssertionError("must not publish twice")):
            result, launcher = self.fixture.run()
        self.assertEqual(launcher.calls, [])
        self.assertEqual(result["status"], "RECOVERED_VERIFIED")

    def test_lost_stage_receipt_does_not_turn_chain_count_into_all_attempt_total(self):
        real_commit = recovery.Session.commit_stage
        def crash_after_worker(session, index, attempt, execution):
            if index == 1:
                raise InjectedStop()
            return real_commit(session, index, attempt, execution)
        with mock.patch.object(recovery.Session, "commit_stage", new=crash_after_worker):
            with self.assertRaises(InjectedStop):
                self.fixture.run()
        self.unchanged()
        self.assertEqual(len(self.fixture.session.stages()), 1)
        orphan = recovery.load(self.fixture.directory / "attempts/000002/result.json")
        self.assertEqual(orphan["original_verify_runtime_passes"], 1)
        result, launcher = self.fixture.run()
        self.assertEqual(launcher.calls, ["verify-one", "manifest", "verify-two"])
        self.assertEqual(result["committed_original_verify_runtime_passes"], 2)
        self.assertIsNone(result["all_attempt_verify_passes_exact"])

    def test_missing_prior_receipt_refuses_publication(self):
        self.fixture.run(publish=False)
        self.fixture.session.stage_path(1).unlink()
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.publish()
        self.unchanged()

    def test_changed_candidate_after_second_receipt_refuses_publication(self):
        self.fixture.run(publish=False)
        path = self.fixture.directory / "report-candidate.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.publish()
        self.unchanged()

    def test_same_process_receipts_cannot_count_as_two_verifiers(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, repeated_verify_pid=True))
        self.unchanged()

    def test_driver_source_tool_object_link_copy_report_and_journal_drift(self):
        self.fixture.initialize()
        paths = [self.fixture.driver, self.fixture.root / recovery.BUILDER, self.fixture.tool, self.fixture.object,
                 self.fixture.output / "guest.elf", self.fixture.output / "inputs" / recovery.BUILDER,
                 self.fixture.directory / "snapshots/report.json", self.fixture.output / "report.json",
                 self.fixture.output.parent / "execution.json", self.fixture.closure]
        for path in paths:
            with self.subTest(path=path.relative_to(self.fixture.base)):
                original = path.read_bytes()
                path.write_bytes(original + b"drift")
                try:
                    with self.assertRaises((recovery.RecoveryError, json.JSONDecodeError)):
                        self.fixture.session.validate()
                finally:
                    path.write_bytes(original)
        self.fixture.session.validate()

    def test_checkpoint_gap_or_changed_success_rejects_resume(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, stop_after_expression=2))
        path = self.fixture.directory / "steps/reconstruct/000.json"
        original = path.read_bytes()
        path.unlink()
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.validate()
        path.write_bytes(original)
        row = recovery.load(path)
        row["value"] = {"changed": True}
        path.write_bytes(recovery.encoded(row))
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.validate()
        self.unchanged()

    def test_last_uncommitted_checkpoint_value_change_refuses_before_launch(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, stop_after_expression=2))
        path = self.fixture.directory / "steps/reconstruct/001.json"
        row = recovery.load(path)
        row["value"][0] = "changed-tail-value"
        write_json(path, row)
        launcher = FakeLauncher(self.fixture)
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(launcher)
        self.assertEqual(launcher.calls, [])
        self.unchanged()

    def test_completed_expression_chain_cannot_omit_its_last_checkpoint(self):
        def truncate(stage, attempt):
            if stage == "reconstruct":
                sorted((self.fixture.directory / "steps/reconstruct").iterdir())[-1].unlink()
        with self.assertRaises((recovery.RecoveryError, FileNotFoundError)):
            self.fixture.run(FakeLauncher(self.fixture, after=truncate))
        self.unchanged()
        self.assertFalse((self.fixture.output / "artifact-manifest.json").exists())

    def test_completed_attempt_log_drift_refuses_reuse(self):
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.run(FakeLauncher(self.fixture, fail_stage="verify-one"))
        write(self.fixture.directory / "attempts/000001/stdout", b"changed completed log")
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.validate()

    def test_default_refuses_overwrite_and_foreign_recovery_output(self):
        self.fixture.initialize()
        before = recovery.tree_binding(self.fixture.directory)
        with self.assertRaises(recovery.RecoveryError):
            recovery.initialize(self.fixture.root, self.fixture.output, self.fixture.directory)
        self.assertEqual(before, recovery.tree_binding(self.fixture.directory))
        write(self.fixture.directory / "foreign.json", b"{}")
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.validate()

    def test_original_report_mode_drift_refuses_publication(self):
        self.fixture.run(publish=False)
        (self.fixture.output / "report.json").chmod(0o600)
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.publish()
        self.unchanged()

    def test_pending_requires_its_unchanged_owner_record(self):
        self.fixture.initialize()
        path = self.fixture.session.pending / "owner.json"
        row = recovery.load(path)
        row["directory"] = str(self.fixture.output)
        write_json(path, row)
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.session.validate()

    def test_alias_overlap_and_foreign_build_path_refused(self):
        alias = self.fixture.base / "alias"
        alias.symlink_to(self.fixture.output, target_is_directory=True)
        with self.assertRaises(recovery.RecoveryError):
            recovery.initialize(self.fixture.root, alias, self.fixture.directory)
        with self.assertRaises(recovery.RecoveryError):
            recovery.initialize(self.fixture.root, self.fixture.output, self.fixture.output / "nested")
        self.fixture.initialize()
        other = self.fixture.base / "other-build"
        other.mkdir()
        with self.assertRaises(recovery.RecoveryError):
            recovery.main(["--baseline-repository", str(self.fixture.root), "--build-output", str(other),
                           "--recovery-output", str(self.fixture.directory), "--resume"])

    def test_original_interpreter_alias_preserves_failed_argv(self):
        alias = self.fixture.base / "python-original-invocation"
        alias.symlink_to(Path(sys.executable).resolve())
        path = self.fixture.output.parent / "execution.json"
        execution = recovery.load(path)
        execution["command"][0] = str(alias)
        write_json(path, execution)
        self.fixture.initialize()
        self.assertEqual(recovery.load(self.fixture.directory / "snapshots/execution.json")["command"][0], str(alias))

    def test_incomplete_native_graph_refused_before_new_recovery_directory(self):
        path = self.fixture.output / "native/report.json"
        report = recovery.load(path)
        report["object_paths"].pop()
        write_json(path, report)
        with self.assertRaises(recovery.RecoveryError):
            self.fixture.initialize()
        self.assertFalse(self.fixture.directory.exists())

    def test_only_pinned_recipe_and_no_cli_bypass(self):
        plan = recovery.recipe(SYNTHETIC_BUILDER)
        self.assertEqual([p["name"] for p in plan["manifest"]], ["status", "all_sources_and_tools_reread", "artifact_manifest"])
        with self.assertRaises(recovery.RecoveryError):
            recovery.recipe(SYNTHETIC_BUILDER + b"# changed\n")
        completed = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(self.fixture.driver),
                                    "--allow-foreign-builder"], capture_output=True)
        self.assertNotEqual(completed.returncode, 0)

    def test_optimized_interpreter_refuses_before_touching_output(self):
        completed = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B", "-O",
                                    str(self.fixture.driver), "--help"], capture_output=True)
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b"requires Python assertions", completed.stderr)
        self.assertFalse(self.fixture.directory.exists())

    def test_directory_lock_refuses_second_controller(self):
        with recovery.locked(self.fixture.output):
            with self.assertRaises(recovery.RecoveryError):
                with recovery.locked(self.fixture.output):
                    self.fail("second controller acquired lock")

    def test_executable_resolution_uses_child_cwd_path_and_canonical_target(self):
        first = write(self.fixture.base / "bin-a/observer", b"first")
        second = write(self.fixture.base / "bin-b/observer", b"second")
        first.chmod(0o755)
        second.chmod(0o755)
        alias = self.fixture.base / "bin-a/alias"
        alias.symlink_to(first)
        env = {"PATH": "bin-b:bin-a"}
        self.assertEqual(recovery.subprocess_executable("observer", self.fixture.base, env), second)
        self.assertEqual(recovery.subprocess_executable("bin-a/alias", self.fixture.base, env), first)
        self.assertEqual(recovery.subprocess_executable(str(alias), None, env), first)
        with self.assertRaises(recovery.RecoveryError):
            recovery.subprocess_executable("absent", self.fixture.base, env)

    def test_monitor_retains_failed_non_kernel_process_samples(self):
        attempt = self.fixture.base / "monitor-fixture"
        attempt.mkdir()
        argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", "-c", "raise SystemExit(7)", "--attempt", str(attempt)]
        with (attempt / "stdout").open("wb") as stdout, (attempt / "stderr").open("wb") as stderr:
            result = recovery.launch_worker(argv, stdout=stdout, stderr=stderr)
        self.assertEqual(result.returncode, 7)
        self.assertGreaterEqual(result.diagnostics["memory_samples"], 1)
        self.assertIs(result.diagnostics["sampled_peak_is_lower_bound"], True)
        self.assertIs(result.diagnostics["signal_9_proves_oom"], False)
        self.assertIs(result.diagnostics["shared_oom_counter_is_not_worker_attribution"], True)
        recovery.check_file(result.diagnostics["memory_samples_file"])

if __name__ == "__main__":
    unittest.main()
