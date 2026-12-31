#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resume original runtime101 tail gates into a new, independently recorded output."""
from __future__ import annotations
import argparse
import gc
import json
import os
from pathlib import Path
import resource
import stat
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime recovery requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import disk_init_runtime_recovery_worker_v1 as worker
import qualify_hia_cold_memory_runtime_v1 as pipeline

SCHEMA = "heptakernel.runtime101-frozen-native-recovery.v1"
OWN = ("tools/recover_disk_init_runtime_v1.py", "tools/disk_init_runtime_recovery_worker_v1.py",
       "tests/test_disk_init_runtime_recovery_v1.py", "docs/native-disk-init-runtime-recovery-v1.md",
       "tools/qualify_hia_cold_memory_runtime_v1.py", "tools/runtime_build_processes.py")
identity, checked, load, save, sha = worker.identity, worker.checked, pipeline.read, pipeline.save, worker.sha


def tree_rows(root):
    root = Path(root).resolve(); rows = {}
    for path in sorted(root.rglob("*")):
        metadata = path.lstat(); mode = metadata.st_mode
        assert stat.S_ISREG(mode) or stat.S_ISDIR(mode), ("nonregular interrupted output", str(path))
        name = path.relative_to(root).as_posix()
        if path.is_dir(): rows[name] = dict(kind="directory", mode=stat.S_IMODE(mode))
        else:
            raw = path.read_bytes()
            rows[name] = dict(kind="file", bytes=len(raw), sha256=sha(raw),
                              mode=stat.S_IMODE(mode), mtime_ns=metadata.st_mtime_ns)
    return rows


def source_binding():
    return dict(sources={name: identity(ROOT / name) for name in OWN},
                original_builder=identity(ROOT / worker.BUILDER),
                recipe=worker.recipe((ROOT / worker.BUILDER).read_bytes())["receipt"])


def admit(path, output):
    path, output = Path(path).resolve(), Path(output).resolve()
    partial = load(path); original = Path(partial["output"])
    assert original.is_absolute() and original.resolve() == original and path == original / "report.json"
    assert not output.exists() and not os.path.lexists(output)
    for left, right in ((output, ROOT), (output, original)):
        assert not left.is_relative_to(right) and not right.is_relative_to(left)
    assert partial["schema"] == "heptakernel.disk-init-runtime-build.v1" and partial["status"] == "BUILDING"
    assert partial["native_linked_object_count"] == 101 and partial["runtime_qualified"] is False
    assert partial["full_linux_acceptance"] == "HOLD" and "native" not in partial and "executable" not in partial
    assert partial["source_inputs"][worker.BUILDER] == identity(ROOT / worker.BUILDER)
    assert partial["source_inputs"][worker.BUILDER]["sha256"] == worker.BUILDER_SHA256
    assert set(partial["tools"]) == {"cc", "ld", "nm", "objcopy", "objdump", "python"}
    for name, row in partial["source_inputs"].items():
        assert not Path(name).is_absolute() and ".." not in Path(name).parts
        assert checked(row) == ROOT / name
        assert (original / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for row in partial["tools"].values(): checked(row)
    assert identity(sys.executable) == partial["tools"]["python"]
    native_path = original / "native/report.json"; native = load(native_path)
    assert native["schema"] == "heptakernel.disk-init-callback-dispatch-runtime-native-build.v1"
    assert native["status"] == "COMPILED" and Path(native["output"]) == original / "native"
    assert native["linked_object_count"] == len(native["object_paths"]) == len(native["object_sha256"]) == 101
    assert len(set(native["object_paths"])) == 101
    for filename, digest in zip(native["object_paths"], native["object_sha256"], strict=True):
        selected = Path(filename).resolve(); assert selected.is_relative_to(original / "native")
        assert identity(selected)["sha256"] == digest
    old_link = load(original / "link-report.json")
    for key in ("linked", "image", "observer", "linker"): checked(old_link[key])
    assert old_link["observer"] == identity(original / "runtime.o")
    assert old_link["sealed_inputs"]["objects"] == 101
    assert old_link["sealed_inputs"]["object_sha256"] == native["object_sha256"]
    assert load(original / "callback_finish_stack_proof.json")["status"] == "PASS"
    return partial, identity(native_path)


def preserve_sources(control):
    for name, row in control["recovery_sources"].items():
        assert identity(ROOT / name) == row
        assert (Path(control["recovery_output"]) / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    assert identity(control["worker_copy"]["path"]) == control["worker_copy"]
    assert identity(control["worker_source"]["path"]) == control["worker_source"]


def manifest_readback(runtime, selected=None):
    selected = runtime / "report.json" if selected is None else Path(selected)
    assert selected in (runtime / "report.json", runtime / "candidate-report.json")
    report = load(selected); manifest = report["artifact_manifest"]
    assert Path(manifest["path"]) == runtime / "artifact-manifest.json"
    raw = Path(manifest["path"]).read_bytes(); assert sha(raw) == manifest["sha256"]
    rows = json.loads(raw); actual = {}
    excluded = {runtime / "report.json", runtime / "artifact-manifest.json"}
    if selected == runtime / "candidate-report.json": excluded.add(selected)
    else: assert not (runtime / "candidate-report.json").exists()
    for path in sorted(runtime.rglob("*")):
        assert stat.S_ISDIR(path.lstat().st_mode) or stat.S_ISREG(path.lstat().st_mode)
        if path.is_file() and path not in excluded:
            raw = path.read_bytes(); actual[path.relative_to(runtime).as_posix()] = dict(bytes=len(raw), sha256=sha(raw))
    assert rows == actual and len(rows) == manifest["files"]
    return identity(selected)


def initialize(interrupted_report, output):
    output = Path(output).resolve(); interrupted_report = Path(interrupted_report).resolve()
    binding = source_binding()
    original_report_identity = identity(interrupted_report)
    partial, native_report = admit(interrupted_report, output)
    old = Path(partial["output"])
    custody = tree_rows(old)
    assert identity(interrupted_report) == original_report_identity
    output.mkdir(parents=True, mode=0o700)
    runtime = output / "runtime101"; runtime.mkdir(mode=0o700)
    recovery = pipeline.fresh(output / "recovery")
    (recovery / "stages").mkdir()
    (recovery / "snapshots").mkdir()
    for name in ("report.json", "native/report.json", "link-report.json", "commands.json", "callback_finish_stack_proof.json"):
        target = recovery / "snapshots" / name; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((old / name).read_bytes())
    for name, row in binding["sources"].items():
        target = recovery / "inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes()); assert sha(target.read_bytes()) == row["sha256"]
    for name, row in partial["source_inputs"].items():
        target = runtime / "inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((old / "inputs" / name).read_bytes())
        target.chmod((ROOT / name).stat().st_mode & 0o777)
        assert sha(target.read_bytes()) == row["sha256"]
    worker_source = identity(worker.__file__)
    worker_copy = recovery / "worker.py"; worker_copy.write_bytes(Path(worker.__file__).read_bytes())
    save(recovery / "original-tree.json", custody)
    control = dict(schema=SCHEMA + ".control", repository=str(ROOT), output=str(output),
        runtime_output=str(runtime), recovery_output=str(recovery), interrupted_report=original_report_identity,
        native_report=native_report, original_tree=identity(recovery / "original-tree.json"),
        recovery_sources=binding["sources"], worker_source=worker_source, worker_copy=identity(worker_copy),
        original_builder=binding["original_builder"], recipe=binding["recipe"], tools=partial["tools"])
    save(recovery / "control.json", control)
    partial["output"] = str(runtime)
    partial["recovery_origin"] = dict(schema=SCHEMA, control=identity(recovery / "control.json"),
        original_partial_report=original_report_identity, original_native_report=native_report,
        original_reports_rewritten=False, new_hia_compiler_invocations=0)
    save(runtime / "report.json", partial)
    assert tree_rows(old) == custody
    return control


def stage_specification(control, stage):
    recovery, runtime = Path(control["recovery_output"]), Path(control["runtime_output"])
    target = runtime / ("candidate-report.json" if stage == "verify-two" else "report.json")
    arguments = ["--control", recovery / "control.json", "--control-sha256", identity(recovery / "control.json")["sha256"],
        "--stage", stage, "--input-report-sha256", identity(target)["sha256"],
        "--result", recovery / "stages" / (stage + ".result.json")]
    return pipeline.specification(stage, control["worker_copy"]["path"], arguments, 7380)


def recover(interrupted_report, output):
    started = time.monotonic_ns(); control = initialize(interrupted_report, output)
    output, recovery, runtime = (Path(control[key]) for key in ("output", "recovery_output", "runtime_output"))
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), commands=[], stages=[],
        control=identity(recovery / "control.json"), interrupted_report=control["interrupted_report"],
        original_native_report=control["native_report"], started_monotonic_ns=started,
        new_hia_compiler_invocations=0, new_guest_executions=0, runtime_qualified=False,
        default_runtime_installed=False, original_reports_rewritten=False,
        full_linux_acceptance="HOLD", original_verify_runtime_passes=0)
    save(output / "report.json", report); save(recovery / "report.json", report)
    try:
        gc.collect()
        for stage in worker.STAGES:
            preserve_sources(control)
            spec = stage_specification(control, stage)
            pipeline.execute(recovery, report, spec)
            result_path = recovery / "stages" / (stage + ".result.json")
            result = load(result_path)
            assert result["status"] == "PASS" and result["stage"] == stage
            assert result["control"] == report["control"]
            assert result["new_hia_compiler_invocations"] == result["new_guest_executions"] == 0
            assert result["original_validators_replaced"] is False
            if stage in ("verify-one", "verify-two"):
                assert result["original_verify_runtime_passes"] == 1
                report["original_verify_runtime_passes"] += 1
                for name in ("stdout", "stderr"): checked(result["original_cli"][name])
                assert result["original_cli"]["exit"] == 0
            report["stages"].append(dict(stage=stage, result=identity(result_path),
                peak_self_rss_kib=result["peak_self_rss_kib"], peak_child_rss_kib=result["peak_child_rss_kib"]))
            save(output / "report.json", report)
        assert tuple(row["stage"] for row in report["stages"]) == worker.STAGES
        assert report["original_verify_runtime_passes"] == 2
        candidate = load(recovery / "stages/manifest.result.json")["unpublished_candidate"]
        assert checked(candidate) == runtime / "candidate-report.json"
        first = load(recovery / "stages/verify-one.result.json")["original_cli"]
        second = load(recovery / "stages/verify-two.result.json")["original_cli"]
        assert first["input_report"] == identity(runtime / "report.json")
        assert second["input_report"] == candidate
        assert first["argv"][-2:] == ["--verify-only", str(runtime / "report.json")]
        assert second["argv"][-2:] == ["--verify-only", str(runtime / "candidate-report.json")]
        preserve_sources(control)
        old = Path(load(checked(control["interrupted_report"]))["output"])
        assert tree_rows(old) == load(checked(control["original_tree"]))
        assert manifest_readback(runtime, checked(candidate)) == candidate
        raw = checked(candidate).read_bytes()
        assert load(runtime / "report.json")["status"] == "BUILDING"
        os.replace(runtime / "candidate-report.json", runtime / "report.json")
        assert (runtime / "report.json").read_bytes() == raw
        final = manifest_readback(runtime)
        assert (final["bytes"], final["sha256"]) == (candidate["bytes"], candidate["sha256"])
        report.update(status="RECOVERED_BUILT", runtime_report=final,
            all_original_files_and_mtimes_unchanged=True, complete_runtime_manifest_checked=True,
            native_objects_recompiled=0, new_assembly_compiler_invocations=1,
            new_native_linker_invocations=1, new_objcopy_invocations=1)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        report.update(finished_monotonic_ns=time.monotonic_ns(),
            peak_controller_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            peak_any_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        save(output / "report.json", report); save(recovery / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interrupted-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-sources", action="store_true")
    args = parser.parse_args()
    if args.check_sources:
        assert args.interrupted_report is None and args.output is None
        print(json.dumps(source_binding(), sort_keys=True)); return
    assert args.interrupted_report and args.output
    result = recover(args.interrupted_report, args.output)
    print(json.dumps({key: result[key] for key in ("schema", "status", "runtime_report",
        "original_verify_runtime_passes", "new_hia_compiler_invocations", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__": main()
