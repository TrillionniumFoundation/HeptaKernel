#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged 45-case runtime109 campaign over restored retained inputs.

The archived build, baseline, source roots and clocks are immutable. A separate
consumer manifest binds the fixed original-root provider boundary. This entry
does not build or relink HIA objects, and never installs a default runtime.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Retained runtime109 resume requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime109_guest_resume_v1 as restore
import run_disk_init_uname_runtime107_ci_v1 as process_runner

SCHEMA = "heptakernel.retained-runtime109-guest-resume.v1"
strict = restore.strict
identity = lambda path: restore.bare(restore.identity(Path(path)))
read = lambda path: strict.read_json(Path(path))[0]

def save(path, value):
    with Path(path).open("w") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")

def baseline_gate():
    root = restore.ORIGINAL109
    path = restore.ORIGINAL105 / "entry/runtime105/report.json"
    baseline, build = identity(path), read(path)
    restore.require_pin(baseline, restore.BUILD105_PIN)
    assert build["status"] == "BUILT" and build["native_linked_object_count"] == 105
    paths = {name: root / "evidence" / name / "report.json"
             for name in ("execution", "aggregate", "restoration")}
    execution, aggregate, restoration = (read(paths[name]) for name in ("execution", "aggregate", "restoration"))
    schema = "heptakernel.disk-init-user-entry-restored-runtime-qualification.v1"
    for value, expected in ((execution, schema), (aggregate, schema + ".aggregate")):
        assert value["schema"] == expected and value["status"] == "PASS"
        assert value["runtime_qualified"] is True and value["complete_production_matrix_qualified"] is True
        assert value["all_captured_cases_semantically_replayed"] is True and value["original_functions_unchanged"] is True
        assert value["build_report"] == baseline and value["restoration_receipt"] == identity(paths["restoration"])
        assert value["counts"]["boots"] == 24 and value["counts"]["complete_24_case_matrix"] is True
        assert {name: row["boots"] for name, row in value["counts"]["suites"].items()} == dict(runtime=12, anon=4, mprotect=4, usercopy=4)
        assert value["counts"]["successful_user_entry_observations"] == 16 and value["counts"]["early_user_entry_refusals"] == 8
        assert value["default_runtime_installed"] is False and value["full_linux_acceptance"] == "HOLD"
    assert execution["new_guest_executions"] == 24 and aggregate["new_guest_executions"] == 0
    assert aggregate["qualified_observed_guest_boots"] == 24 and execution["counts"] == aggregate["counts"]
    assert restoration["status"] == "DIAGNOSTIC_INPUTS_RESTORED"
    assert restoration["source_run_id"] == 52919358826 and restoration["source_artifact_id"] == 18319201391
    assert restoration["source_run_conclusion"] == "failure" and restoration["successful_checkpoint_selected"] is False
    assert restoration["original_reports_rewritten"] is False
    completion = read(root / "evidence/completion.json")
    assert completion["status"] == "COMPLETE_24_CASE_GUEST_AND_REPLAY_PASS"
    assert completion["new_guest_executions"] == 24 and completion["counts"] == aggregate["counts"]
    return dict(build_report=baseline, **{name: identity(path) for name, path in paths.items()},
        completion=identity(root / "evidence/completion.json"), recorded_guest_executions=24,
        new_baseline105_guest_executions=0, original_workflow_conclusion="failure")

def qualification(execution, replay, build_identity, baseline_identity, execution_identity):
    schema = "heptakernel.disk-init-umask-runtime109-qualification.v1"
    assert execution["schema"] == schema and replay["schema"] == schema + ".aggregate"
    for value in (execution, replay):
        assert value["status"] == "PASS" and value["full_linux_acceptance"] == "HOLD"
        assert value["build_report"] == build_identity and value["unconnected_report"] == baseline_identity
        assert value["default_runtime_installed"] is False
    assert replay["execution"] == execution_identity
    for field in ("runtime_qualified", "complete_production_matrix_qualified",
                  "bounded_singleton_umask_qualified", "every_captured_case_semantically_replayed",
                  "original_observer_functions_unchanged"):
        assert replay[field] is True, ("saved replay semantic claim missing", field)
    assert execution["native_linked_object_count"] == 109 and execution["new_guest_executions"] == 45
    assert execution["retained_case_count"] == 24 and len(execution["umask_results"]) == 19
    assert len(execution["unconnected_controls"]) == 2
    assert execution["umask_totals"]["actual_syscalls"] == execution["umask_totals"]["completed_returns"] == 184
    assert execution["umask_totals"]["umask_calls"] == 104
    assert execution["prefix_transition_observation"]["observed_prefixes"] == 16
    assert execution["bounded_singleton_umask_qualified"] is True
    assert execution["runtime_qualified"] is True and execution["complete_production_matrix_qualified"] is True
    assert execution["all_captured_cases_semantically_replayed"] is True
    assert execution["current_execution_clock_bound"] is True
    assert execution["historical_timestamps_compared_across_clock_domains"] is False
    assert replay["new_guest_executions"] == 0 and replay["recorded_guest_executions"] == 45
    assert replay["retained_cases"] == 24 and replay["umask_cases"] == 19 and replay["negative_controls"] == 2
    assert replay["positive_and_retained_boots"] == 43
    return dict(new_guest_executions=45, saved_replay_guest_executions=0,
        retained_cases=24, umask_cases=19, unconnected_controls=2,
        observed_umask_calls=104, observed_syscall_returns=184, observed_prefixes=16,
        positive_and_retained_boots=43, all_45_cases_replayed=True)

def qualification_gate(output):
    execution_path, replay_path = output / "guest/report.json", output / "guest-replay/report.json"
    return qualification(read(execution_path), read(replay_path),
        identity(restore.ORIGINAL109 / restore.BUILD_REL),
        identity(restore.ORIGINAL105 / "entry/runtime105/report.json"), identity(execution_path))

def specifications(output):
    interpreter = str(Path(sys.executable).resolve())
    script = str(restore.SOURCE109 / restore.RUNNER)
    build = str(restore.ORIGINAL109 / restore.BUILD_REL)
    qemu = restore.ORIGINAL109 / "runtime109-campaign/qemu"
    commands = (
        ("source-check", [script, "--check-sources"], 600),
        ("guest109", [script, "--build-report", build,
            "--qemu", str(qemu / "runtime/run-qemu"),
            "--qemu-binary", str(qemu / "runtime/usr/bin/qemu-system-x86_64"),
            "--qemu-restoration", str(qemu), "--output", str(output / "guest")], 14400),
        ("guest109-replay", [script, "--build-report", build,
            "--replay", str(output / "guest/report.json"),
            "--output", str(output / "guest-replay")], 14400),
    )
    return [dict(label=label, argv=[interpreter, "-I", "-S", "-B", *argv],
                 timeout_seconds=timeout) for label, argv, timeout in commands]

def environment(output, label):
    return dict(PATH=os.defpath + ":/usr/sbin:/sbin", LANG="C", LC_ALL="C",
                TMPDIR=str(output / "temporary" / label))

def output_rows(root, excluded=()):
    rows = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        strict.safe(name)
        if name in excluded:
            continue
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            assert path == path.resolve(strict=True)
            rows[name] = dict(kind="directory", mode=mode)
        else:
            row = restore.identity(path)
            rows[name] = dict(kind="file", mode=mode, bytes=row["bytes"], sha256=row["sha256"])
    restore.validate_rows(rows)
    return rows

def verify_journal(output, rows):
    specs = specifications(output)
    assert len(rows) == len(specs) == 3
    for row, spec in zip(rows, specs, strict=True):
        for key, value in spec.items():
            assert row[key] == value
        assert row["cwd"] == str(restore.SOURCE109)
        assert row["environment"] == environment(output, row["label"])
        assert row["status"] == "PASS" and row["exit_code"] == 0 and row["timed_out"] is False
        assert row["executable"] == identity(Path(sys.executable).resolve())
        process_runner.check_process_cleanup(row, successful=True)
        assert type(row["started_monotonic_ns"]) is int and row["started_monotonic_ns"] > 0
        assert type(row["finished_monotonic_ns"]) is int and row["finished_monotonic_ns"] > row["started_monotonic_ns"]
        for kind in ("stdout", "stderr"):
            path = output / "stages" / (row["label"] + "." + kind)
            assert row[kind] == identity(path)
        assert read(output / "stages" / (row["label"] + ".result.json")) == row
    assert read(output / "commands.json") == rows

def execution_accounting():
    """Count this scheduler's stages without inventing inner-reader totals."""
    return dict(scheduled_kernel_build_or_relink_stages=0,
        inner_hia_compiler_invocations=None, inner_native_admission_calls=None,
        inner_reader_invocations_counted=False)

def check_execution_accounting(report):
    assert type(report["scheduled_kernel_build_or_relink_stages"]) is int
    assert report["scheduled_kernel_build_or_relink_stages"] == 0
    assert report["inner_reader_invocations_counted"] is False
    assert report["inner_hia_compiler_invocations"] is None
    assert report["inner_native_admission_calls"] is None
    assert "new_hia_compiler_invocations" not in report
    assert "new_native_subject_builds" not in report

def execute(restoration_path, output):
    restoration_path, output = Path(restoration_path), Path(output)
    receipt = restore.verify_restoration(restoration_path)
    restore.disjoint_output(output)
    assert not output.is_relative_to(Path(receipt["output"]))
    assert not Path(receipt["output"]).is_relative_to(output)
    baseline = baseline_gate()
    output.mkdir(mode=0o700)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output),
        restoration_receipt=identity(restoration_path),
        retained_run_id=restore.RUN_ID, retained_artifact_id=restore.ARTIFACT_ID,
        original_build_commit=restore.SOURCE_COMMIT, provider_fix_commit=restore.FIX_COMMIT,
        build_report=identity(restore.ORIGINAL109 / restore.BUILD_REL), baseline=baseline,
        commands=[], **execution_accounting(),
        new_guest_executions=0, new_baseline105_guest_executions=0,
        original_reports_rewritten=False, original_build_sources_replaced=False,
        historical_clocks_rewritten=False, runtime_qualified=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    def persist():
        save(output / "commands.json", report["commands"])
        save(output / "report.json", report)
    persist()
    try:
        for spec in specifications(output):
            process_runner.run_stage(output, spec, environment(output, spec["label"]),
                report["commands"], persist, cwd=restore.SOURCE109)
        qualification_result = qualification_gate(output)
        assert restore.verify_restoration(restoration_path) == receipt
        assert baseline_gate() == baseline
        verify_journal(output, report["commands"])
        strict.save(output / "artifact-manifest.json",
            output_rows(output, ("report.json", "artifact-manifest.json")))
        report.update(status="PASS", qualification=qualification_result,
            new_guest_executions=45, saved_replay_guest_executions=0,
            runtime_qualified=True, retained_build_not_recompiled_or_relinked=True,
            execution_report=identity(output / "guest/report.json"),
            saved_replay_report=identity(output / "guest-replay/report.json"),
            artifact_manifest=identity(output / "artifact-manifest.json"),
            qualified_scope="retained runtime109: 24 retained workloads, 19 umask cases, 2 runtime105 controls")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), runtime_qualified=False)
        guest_report = output / "guest/report.json"
        if guest_report.is_file():
            recorded = read(guest_report).get("new_guest_executions", 0)
            assert type(recorded) is int and 0 <= recorded <= 45
            report["new_guest_executions"] = recorded
        raise
    finally:
        persist()
    return report

def verify(path):
    report, report_identity = strict.read_json(Path(path))
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    assert Path(path) == output / "report.json" and output == output.resolve(strict=True)
    assert report["retained_run_id"] == restore.RUN_ID and report["retained_artifact_id"] == restore.ARTIFACT_ID
    assert report["original_build_commit"] == restore.SOURCE_COMMIT and report["provider_fix_commit"] == restore.FIX_COMMIT
    check_execution_accounting(report)
    assert report["new_guest_executions"] == 45 and report["saved_replay_guest_executions"] == 0
    assert report["new_baseline105_guest_executions"] == 0
    assert report["runtime_qualified"] is True and report["retained_build_not_recompiled_or_relinked"] is True
    for field in ("default_runtime_installed", "original_reports_rewritten",
                  "original_build_sources_replaced", "historical_clocks_rewritten"):
        assert report[field] is False
    assert report["full_linux_acceptance"] == "HOLD"
    restoration_path = Path(report["restoration_receipt"]["path"])
    assert identity(restoration_path) == report["restoration_receipt"]
    restore.verify_restoration(restoration_path)
    assert report["build_report"] == identity(restore.ORIGINAL109 / restore.BUILD_REL)
    assert report["baseline"] == baseline_gate()
    verify_journal(output, report["commands"])
    for key, relative in (("execution_report", "guest/report.json"),
                          ("saved_replay_report", "guest-replay/report.json"),
                          ("artifact_manifest", "artifact-manifest.json")):
        assert report[key] == identity(output / relative)
    assert read(output / "artifact-manifest.json") == output_rows(
        output, ("report.json", "artifact-manifest.json"))
    assert report["qualification"] == qualification_gate(output)
    assert restore.identity(path) == report_identity
    return report

def archive(root):
    """Preserve modes and reread every payload, including the complete XZ end."""
    root = Path(root)
    assert root.is_absolute() and root == root.resolve(strict=True) and root.is_dir()
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    packed = root.with_name(root.name + ".tar.xz")
    index_path = packed.with_name(packed.name + ".index.json")
    assert not os.path.lexists(packed) and not os.path.lexists(index_path)
    rows = output_rows(root)
    total = restore.validate_rows(rows)
    with packed.open("xb") as sink, tarfile.open(fileobj=sink, mode="w:xz", format=tarfile.PAX_FORMAT) as writer:
        for name, row in rows.items():
            member = tarfile.TarInfo(name)
            member.mode, member.mtime = row["mode"], 0
            if row["kind"] == "directory":
                member.type = tarfile.DIRTYPE
                writer.addfile(member)
            else:
                member.type, member.size = tarfile.REGTYPE, row["bytes"]
                before = restore.identity(root / name)
                assert restore.content(before) == restore.content(row) and before["mode"] == row["mode"]
                with (root / name).open("rb") as source:
                    writer.addfile(member, source)
                assert restore.identity(root / name) == before
    payload = strict.visit_archive(packed, rows)
    assert payload == dict(members=len(rows), bytes=total)
    strict.tree_snapshot(root, rows)
    row = restore.identity(packed)
    result = dict(schema="heptakernel.production-entry-ci-archive.v3", status="ARCHIVE_READBACK_PASS",
        archive=packed.name, bytes=row["bytes"], sha256=row["sha256"], members=len(rows),
        archive_phase="final", root_mode=0o700, files=rows,
        complete_xz_stream_and_tar_end_reverified=True, all_bytes_sizes_modes_reverified=True,
        note="Transport readback preserves both successes and failures; it does not qualify a guest.")
    strict.save(index_path, result)
    saved, _ = strict.read_json(index_path)
    assert saved == result and restore.identity(packed) == row
    return {key: value for key, value in result.items() if key != "files"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("restoration", "output", "verify-only", "archive"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    if args.archive:
        assert not any((args.restoration, args.output, args.verify_only))
        result = archive(args.archive)
    elif args.verify_only:
        assert not any((args.restoration, args.output))
        report = verify(args.verify_only)
        result = dict(schema=SCHEMA, status="RESUME_DATA_READBACK_PASS",
            report=identity(args.verify_only), recorded_guest_executions=report["new_guest_executions"],
            new_guest_executions=0, new_hia_compiler_invocations=0,
            operation_counts_scope="this pure-data wrapper readback", full_linux_acceptance="HOLD")
    else:
        assert args.restoration and args.output
        report = execute(args.restoration, args.output)
        result = {key: report[key] for key in ("schema", "status", "output", "new_guest_executions",
            "new_baseline105_guest_executions", "scheduled_kernel_build_or_relink_stages",
            "inner_hia_compiler_invocations", "inner_native_admission_calls",
            "runtime_qualified", "default_runtime_installed", "full_linux_acceptance")}
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
