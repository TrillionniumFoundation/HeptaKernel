#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data refusal tests for retained runtime109 transport and consumer scope."""
from __future__ import annotations
import copy
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime109_guest_resume_v1 as restore
import run_hia_runtime109_guest_resume_v1 as run

def forbid_execution(event, args):
    if event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "os.system",
                 "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty"):
        raise AssertionError("metadata tests must not execute a compiler, native library or guest: " + event)

sys.addaudithook(forbid_execution)

def file_row(raw, mode=0o644):
    return dict(kind="file", mode=mode, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def tar_bytes(members):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as writer:
        for name, kind, mode, data in members:
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = data.decode()
            elif kind == tarfile.REGTYPE:
                member.size = len(data)
            writer.addfile(member, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return raw.getvalue()

def fixture_source_plan():
    common = file_row(b"retained source fixture\n")
    outer, nested, original_sources, build_sources, catalog = {}, {}, {}, {}, {}
    for n in range(617):
        name = list(restore.PROOF_SUPPLEMENT_PINS)[n] if n < 2 else "arch/original-%03d.py" % n
        pin = restore.PROOF_SUPPLEMENT_PINS.get(name, (common["bytes"], common["sha256"]))
        row = dict(path=str(restore.SOURCE105 / name), bytes=pin[0], sha256=pin[1])
        original_sources[name] = row
        build_sources[row["path"]] = row
        nested["entry/runtime105/inputs/" + name] = dict(kind="file", mode=0o644, bytes=pin[0], sha256=pin[1])
    candidates = ["arch/candidate-%03d.py" % n for n in range(33)]
    candidates += ["docs/native-fs-umask-owner-v1.md"]
    candidates += ["tools/build-%03d.py" % n for n in range(320)]
    for name in candidates:
        row = dict(path=str(restore.SOURCE109 / name), bytes=common["bytes"], sha256=common["sha256"])
        build_sources[row["path"]] = row
        if name.startswith("docs/"):
            continue
        catalog[name] = dict(row, mode=0o644, git_mode="100644", git_blob_sha1="a" * 40)
        outer["ci-sources/" + name] = copy.deepcopy(common)
    for name in (restore.PROVIDER109, restore.PROVIDER105, restore.RUNNER):
        pin = restore.PROVIDER105_PIN if name == restore.PROVIDER105 else (common["bytes"], common["sha256"])
        row = dict(path=str(restore.SOURCE109 / name), bytes=pin[0], sha256=pin[1],
                   mode=0o644, git_mode="100644", git_blob_sha1="a" * 40)
        catalog[name] = row
        outer["ci-sources/" + name] = dict(kind="file", mode=0o644, bytes=pin[0], sha256=pin[1])
    for n in range(7913 - len(catalog)):
        name = "tests/extra-%04d.py" % n
        catalog[name] = dict(path=str(restore.SOURCE109 / name), bytes=common["bytes"],
            sha256=common["sha256"], mode=0o644, git_mode="100644", git_blob_sha1="a" * 40)
        outer["ci-sources/" + name] = copy.deepcopy(common)
    proof_rows = [dict(path=str(restore.SOURCE109 / name), bytes=pin[0], sha256=pin[1])
                  for name, pin in restore.PROOF_SUPPLEMENT_PINS.items()]
    proof_rows += [{key: row[key] for key in ("path", "bytes", "sha256")}
                   for name, row in sorted(catalog.items()) if name.startswith("arch/") or name.startswith("tools/build-")][:213]
    proofs = {}
    for name, count in restore.PROOF_SOURCE_COUNTS.items():
        rows = proof_rows[:count]
        proofs[name] = dict(source_inputs={
            restore.original_relative(row["path"], restore.SOURCE109) if name == "fault_stack_proof" else row["path"]: row
            for row in rows})
    report = dict(source_inputs=build_sources, proofs=proofs)
    for n, (_, row) in enumerate(sorted(build_sources.items())):
        outer["runtime109-campaign/build/inputs/%d.source" % n] = dict(kind="file", mode=0o644,
            bytes=row["bytes"], sha256=row["sha256"])
    return report, dict(source_inputs=original_sources), dict(source_inputs=catalog, source_files=7913), outer, nested

def rename_build_source(values, old, new):
    report, original, context, outer, nested = values
    row = report["source_inputs"].pop(old)
    row = dict(row, path=new)
    report["source_inputs"][new] = row
    for name in list(outer):
        if name.startswith("runtime109-campaign/build/inputs/"):
            del outer[name]
    for n, (_, item) in enumerate(sorted(report["source_inputs"].items())):
        outer["runtime109-campaign/build/inputs/%d.source" % n] = dict(kind="file", mode=0o644,
            bytes=item["bytes"], sha256=item["sha256"])

class PathsAndJson(unittest.TestCase):
    def test_noncanonical_paths_refused(self):
        for value in ("/etc/passwd", "../escape", "a/../escape", "a//b", "a/./b",
                      "./a", "a/", "a\\b", "a\0b", "", "a" * 256):
            with self.subTest(path=value), self.assertRaises((AssertionError, ValueError)):
                restore.strict.safe(value)

    def test_duplicate_and_nonfinite_json_refused(self):
        for raw in ('{"name":1,"name":2}', '{"value":NaN}', '{"value":Infinity}', '{"value":1e1000}'):
            with self.subTest(raw=raw), self.assertRaises((AssertionError, ValueError)):
                restore.strict.parse(raw)

    def test_regular_rejects_symlink_and_multiple_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "source"; target.write_bytes(b"source")
            alias = root / "alias"; alias.symlink_to(target)
            with self.assertRaises(AssertionError):
                restore.identity(alias)
            alias.unlink(); os.link(target, alias)
            with self.assertRaises(AssertionError):
                restore.identity(target)

    def test_existing_destination_is_never_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(restore, "ORIGINAL_ROOTS", (root,)):
                with self.assertRaises(AssertionError):
                    restore.originals_absent()

    def test_row_types_modes_parent_closure_and_digest(self):
        good = {"dir":dict(kind="directory", mode=0o755), "dir/file":file_row(b"x")}
        self.assertEqual(restore.validate_rows(good), 1)
        for label, mutation in (
            ("boolean-mode", lambda d: d["dir/file"].update(mode=True)),
            ("setuid", lambda d: d["dir/file"].update(mode=0o4755)),
            ("boolean-size", lambda d: d["dir/file"].update(bytes=True)),
            ("negative-size", lambda d: d["dir/file"].update(bytes=-1)),
            ("bad-sha", lambda d: d["dir/file"].update(sha256="g"*64)),
            ("extra-field", lambda d: d["dir/file"].update(target="elsewhere")),
            ("missing-parent", lambda d: d.pop("dir")),
            ("file-parent", lambda d: d.update(dir=file_row(b"")))):
            value = copy.deepcopy(good); mutation(value)
            with self.subTest(label=label), self.assertRaises((AssertionError, KeyError)):
                restore.validate_rows(value)

class ArchiveCustody(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.rows = {"dir":dict(kind="directory", mode=0o750),
            "dir/tool":file_row(b"executable payload\n", 0o755),
            "empty":file_row(b"", 0o444)}
        self.members = [("dir", tarfile.DIRTYPE, 0o750, b""),
            ("dir/tool", tarfile.REGTYPE, 0o755, b"executable payload\n"),
            ("empty", tarfile.REGTYPE, 0o444, b"")]
    def tearDown(self):
        self.temporary.cleanup()
    def packed(self, members=None, raw=None):
        path = self.root / "input.tar.xz"
        path.write_bytes(lzma.compress(tar_bytes(self.members if members is None else members) if raw is None else raw))
        return path

    def test_complete_extract_preserves_executable_and_readonly_modes(self):
        packed = self.packed()
        before = restore.identity(packed)
        payload = restore.strict.visit_archive(packed, self.rows)
        self.assertEqual(payload, dict(members=3, bytes=19))
        destination = self.root / "restored"
        self.assertEqual(restore.materialize_archive(packed, self.rows, destination), payload)
        self.assertEqual(stat.S_IMODE((destination / "dir/tool").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((destination / "empty").stat().st_mode), 0o444)
        self.assertEqual(restore.identity(packed), before)

    def test_all_unselected_payloads_are_hashed_before_publication(self):
        packed = self.packed([self.members[0], ("dir/tool", tarfile.REGTYPE, 0o755, b"corrupted payload!!"), self.members[2]])
        with self.assertRaises(AssertionError):
            restore.verify_archive(packed, self.rows, ("empty",), self.root / "selected")

    def test_duplicate_and_unindexed_members_refused(self):
        for label, rows in (("duplicate", self.members + [self.members[-1]]),
                            ("unindexed", self.members + [("extra", tarfile.REGTYPE, 0o644, b"x")])):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                restore.strict.visit_archive(self.packed(rows), self.rows)

    def test_links_and_special_files_refused(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            rows = [self.members[0], ("dir/tool", kind, 0o755, b"../../outside"), self.members[2]]
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                restore.strict.visit_archive(self.packed(rows), self.rows)

    def test_exact_mode_size_and_sha_refused(self):
        alternatives = (
            ("mode", ("dir/tool", tarfile.REGTYPE, 0o644, b"executable payload\n")),
            ("size", ("dir/tool", tarfile.REGTYPE, 0o755, b"short")),
            ("sha", ("dir/tool", tarfile.REGTYPE, 0o755, b"Executable payload\n")))
        for label, member in alternatives:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                restore.strict.visit_archive(self.packed([self.members[0], member, self.members[2]]), self.rows)

    def test_unsafe_archive_name_refused(self):
        for name in ("../tool", "/tool", "dir/../tool"):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                restore.strict.visit_archive(self.packed([self.members[0],
                    (name, tarfile.REGTYPE, 0o755, b"executable payload\n"), self.members[2]]), self.rows)

    def test_full_xz_tail_and_tar_end_are_required(self):
        normal = lzma.compress(tar_bytes(self.members))
        for label, raw in (("second-xz", normal + lzma.compress(b"extra")),
                           ("trailing-byte", normal + b"X"), ("truncated-xz", normal[:-8])):
            path = self.root / "input.tar.xz"; path.write_bytes(raw)
            with self.subTest(label=label), self.assertRaises((AssertionError, EOFError, lzma.LZMAError)):
                restore.strict.visit_archive(path, self.rows)
        raw = tar_bytes(self.members)
        nonzero_tail = raw[:-512] + b"x" + bytes(511)
        with self.assertRaises(AssertionError):
            restore.strict.visit_archive(self.packed(raw=nonzero_tail), self.rows)

    def test_mode_preserving_result_archive_has_full_readback(self):
        output = self.root / "evidence"; output.mkdir(mode=0o700)
        (output / "tool").write_bytes(b"tool"); (output / "tool").chmod(0o755)
        (output / "data").write_bytes(b"retained bytes")
        result = run.archive(output)
        self.assertEqual(result["status"], "ARCHIVE_READBACK_PASS")
        self.assertEqual(result["members"], 2)
        index = restore.strict.read_json(self.root / "evidence.tar.xz.index.json")[0]
        self.assertEqual(index["files"]["tool"]["mode"], 0o755)
        (output / "data").write_bytes(b"changed bytes!")
        with self.assertRaises(AssertionError):
            restore.strict.tree_snapshot(output, index["files"])

class OriginalSourceBoundary(unittest.TestCase):
    def test_nested_proof_documents_use_identical_original_archive_payloads(self):
        plan = restore.source_plan(*fixture_source_plan())
        self.assertEqual(set(plan["proof_dependency_supplements"]), set(restore.PROOF_SUPPLEMENT_PINS))
        self.assertEqual(plan["proof_source_counts"], restore.PROOF_SOURCE_COUNTS)
        for name, pin in restore.PROOF_SUPPLEMENT_PINS.items():
            row = plan["source109"][name]
            self.assertEqual(restore.content(row["row"]), pin)
            self.assertEqual(row["origin"], str(restore.ORIGINAL105 / "entry/runtime105/inputs" / name))
            self.assertEqual(row["row"]["mode"], 0o644)
            self.assertNotIn(str(restore.SOURCE109 / name), plan["build_sources"])

    def test_missing_proof_document_never_falls_back_to_current_checkout(self):
        for name in restore.PROOF_SUPPLEMENT_PINS:
            values = fixture_source_plan()
            del values[4]["entry/runtime105/inputs/" + name]
            with self.subTest(name=name), self.assertRaises(KeyError):
                restore.source_plan(*values)

    def test_proof_document_payload_and_mode_are_bound(self):
        for name in restore.PROOF_SUPPLEMENT_PINS:
            for key, wrong in (("sha256", "0" * 64), ("bytes", 1), ("mode", 0o755)):
                values = fixture_source_plan()
                values[4]["entry/runtime105/inputs/" + name][key] = wrong
                with self.subTest(name=name, key=key), self.assertRaises(AssertionError):
                    restore.source_plan(*values)

    def test_all_nested_proof_dependencies_are_complete_and_consistent(self):
        for name in restore.PROOF_SOURCE_COUNTS:
            values = fixture_source_plan()
            values[0]["proofs"][name]["source_inputs"].popitem()
            with self.subTest(name=name), self.assertRaises(AssertionError):
                restore.source_plan(*values)
        for key, wrong in (("sha256", "0" * 64), ("bytes", True), ("path", "/tmp/current/docs/fault.md")):
            values = fixture_source_plan()
            section = values[0]["proofs"]["fault_stack_proof"]["source_inputs"]
            first = next(iter(section))
            section[first] = dict(section[first], **{key: wrong})
            with self.subTest(key=key), self.assertRaises(AssertionError):
                restore.source_plan(*values)

    def test_existing_proof_input_cannot_drift_outside_top_level_build_inputs(self):
        values = fixture_source_plan()
        rows = values[0]["proofs"]["callback_stack_proof"]["source_inputs"]
        old = next(k for k in rows if k.endswith("tools/build-000.py"))
        rows[old] = dict(rows[old], sha256="0" * 64)
        with self.assertRaises(AssertionError):
            restore.source_plan(*values)

    def test_unarchived_extra_proof_dependency_is_refused(self):
        values = fixture_source_plan()
        rows = values[0]["proofs"]["callback_stack_proof"]["source_inputs"]
        _, row = rows.popitem()
        path = str(restore.SOURCE109 / "docs/unrecorded.md")
        rows[path] = dict(row, path=path)
        with self.assertRaises(AssertionError):
            restore.source_plan(*values)

    def test_971_paths_are_original_and_only_two_consumers_change(self):
        values = fixture_source_plan()
        plan = restore.source_plan(*values)
        self.assertEqual(plan["build_source_counts"], [617, 354])
        self.assertEqual(len(plan["build_sources"]), 971)
        for name in restore.FIX_PINS:
            self.assertNotIn(str(restore.SOURCE109 / name), plan["build_sources"])
        fallback = plan["build_sources"][str(restore.SOURCE109 / "docs/native-fs-umask-owner-v1.md")]
        self.assertEqual(fallback["frozen_member"], "runtime109-campaign/build/inputs/650.source")
        self.assertEqual(fallback["mode_source"]["mode_provenance"], "numbered-build-source-snapshot")
        self.assertEqual(plan["source109"][restore.RUNNER]["origin"],
                         str(restore.ORIGINAL109 / "ci-sources" / restore.RUNNER))

    def test_current_checkout_cannot_replace_recorded_root(self):
        values = fixture_source_plan()
        old = str(restore.SOURCE109 / "tools/build-319.py")
        rename_build_source(values, old, "/tmp/current-checkout/tools/build-319.py")
        with self.assertRaises(AssertionError):
            restore.source_plan(*values)

    def test_consumer_cannot_overwrite_any_build_source(self):
        values = fixture_source_plan()
        old = str(restore.SOURCE109 / "tools/build-319.py")
        rename_build_source(values, old, str(restore.SOURCE109 / restore.PROVIDER109))
        with self.assertRaises(AssertionError):
            restore.source_plan(*values)

    def test_missing_original105_member_is_not_filled_from_current_source(self):
        values = fixture_source_plan()
        del values[4]["entry/runtime105/inputs/arch/original-004.py"]
        with self.assertRaises(KeyError):
            restore.source_plan(*values)

    def test_numbered_snapshot_content_drift_is_refused(self):
        values = fixture_source_plan()
        values[3]["runtime109-campaign/build/inputs/650.source"]["sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            restore.source_plan(*values)

    def test_ci_source_mode_and_membership_are_bound(self):
        for kind in ("mode", "membership"):
            values = fixture_source_plan()
            if kind == "mode":
                values[3]["ci-sources/tools/build-100.py"]["mode"] = 0o755
            else:
                values[2]["source_inputs"].pop("tools/build-100.py")
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                restore.source_plan(*values)

class CompleteGuestScope(unittest.TestCase):
    def values(self):
        build, baseline, execution_identity = (dict(path="/" + n, bytes=1, sha256=n * 64) for n in ("a", "b", "c"))
        common = dict(status="PASS", full_linux_acceptance="HOLD", build_report=build,
            unconnected_report=baseline, default_runtime_installed=False)
        execution = dict(common, schema="heptakernel.disk-init-umask-runtime109-qualification.v1",
            native_linked_object_count=109, new_guest_executions=45, retained_case_count=24,
            umask_results=[{} for _ in range(19)], unconnected_controls=[{}, {}],
            umask_totals=dict(actual_syscalls=184, completed_returns=184, umask_calls=104),
            prefix_transition_observation=dict(observed_prefixes=16), bounded_singleton_umask_qualified=True,
            runtime_qualified=True, complete_production_matrix_qualified=True,
            all_captured_cases_semantically_replayed=True, current_execution_clock_bound=True,
            historical_timestamps_compared_across_clock_domains=False)
        replay = dict(common, schema=execution["schema"] + ".aggregate", execution=execution_identity,
            new_guest_executions=0, recorded_guest_executions=45, retained_cases=24,
            umask_cases=19, negative_controls=2, positive_and_retained_boots=43,
            runtime_qualified=True, complete_production_matrix_qualified=True,
            bounded_singleton_umask_qualified=True, every_captured_case_semantically_replayed=True,
            original_observer_functions_unchanged=True)
        return execution, replay, build, baseline, execution_identity

    def test_outer_stages_and_unmeasured_inner_calls_are_separate(self):
        claims = run.execution_accounting()
        run.check_execution_accounting(claims)
        self.assertEqual(claims["scheduled_kernel_build_or_relink_stages"], 0)
        self.assertIsNone(claims["inner_hia_compiler_invocations"])
        self.assertIsNone(claims["inner_native_admission_calls"])
        self.assertIs(claims["inner_reader_invocations_counted"], False)

    def test_unmeasured_inner_calls_cannot_be_reported_as_zero(self):
        for field in ("inner_hia_compiler_invocations", "inner_native_admission_calls"):
            for wrong in (0, False, 1, "unknown"):
                claims = run.execution_accounting(); claims[field] = wrong
                with self.subTest(field=field, wrong=wrong), self.assertRaises(AssertionError):
                    run.check_execution_accounting(claims)
        for field in ("new_hia_compiler_invocations", "new_native_subject_builds"):
            claims = run.execution_accounting(); claims[field] = 0
            with self.subTest(unscoped_field=field), self.assertRaises(AssertionError):
                run.check_execution_accounting(claims)
        claims = run.execution_accounting(); claims["scheduled_kernel_build_or_relink_stages"] = False
        with self.assertRaises(AssertionError):
            run.check_execution_accounting(claims)

    def test_original_full45_and_saved0_are_distinct(self):
        result = run.qualification(*self.values())
        self.assertEqual(result["new_guest_executions"], 45)
        self.assertEqual(result["saved_replay_guest_executions"], 0)
        self.assertEqual(result["observed_syscall_returns"], 184)

    def test_partial_matrix_reexecution_and_wrong_clock_are_refused(self):
        for key, value, target in (
            ("new_guest_executions", 44, 0), ("retained_case_count", 23, 0),
            ("umask_results", [{}] * 18, 0), ("unconnected_controls", [{}], 0),
            ("new_guest_executions", 1, 1), ("recorded_guest_executions", 44, 1),
            ("historical_timestamps_compared_across_clock_domains", True, 0),
            ("current_execution_clock_bound", False, 0),
            ("default_runtime_installed", True, 0)):
            values = self.values(); values[target][key] = value
            with self.subTest(field=key, target=target), self.assertRaises(AssertionError):
                run.qualification(*values)

    def test_saved_semantic_scope_flags_must_be_true_booleans(self):
        fields = ("runtime_qualified", "complete_production_matrix_qualified",
                  "bounded_singleton_umask_qualified", "every_captured_case_semantically_replayed",
                  "original_observer_functions_unchanged")
        for name in fields:
            for wrong in (False, 1, None):
                values = self.values(); values[1][name] = wrong
                with self.subTest(field=name, wrong=wrong), self.assertRaises(AssertionError):
                    run.qualification(*values)
            values = self.values(); del values[1][name]
            with self.subTest(field=name, wrong="missing"), self.assertRaises(KeyError):
                run.qualification(*values)

    def test_saved_report_is_bound_to_the_exact_execution(self):
        values = self.values(); values[1]["execution"] = dict(values[-1], sha256="0" * 64)
        with self.assertRaises(AssertionError):
            run.qualification(*values)

    def test_only_unchanged_full_runner_and_saved_entry_are_scheduled(self):
        specs = run.specifications(Path("/tmp/fresh-campaign"))
        self.assertEqual([row["label"] for row in specs], ["source-check", "guest109", "guest109-replay"])
        for row in specs:
            self.assertEqual(row["argv"][1:4], ["-I", "-S", "-B"])
            self.assertEqual(row["argv"][4], str(restore.SOURCE109 / restore.RUNNER))
            self.assertNotIn("--smoke", row["argv"])
            self.assertFalse(any("build_disk_init" in item for item in row["argv"]))
        self.assertIn("--replay", specs[-1]["argv"])

if __name__ == "__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    unittest.main()
