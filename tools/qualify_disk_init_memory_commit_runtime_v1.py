#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the five original qualification commands for an existing runtime104.

This entry never rebuilds a kernel. The original build verifier, final-image
controls, data controls, full guest runner and saved aggregator retain their
own acceptance rules and receipts.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime104 qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_hia_cold_memory_runtime_v1 as pipeline

SCHEMA = "heptakernel.existing-memory-commit-runtime-campaign.v1"
BUILD_SCHEMA = "heptakernel.disk-init-memory-commit-runtime-build.v1"
QUALIFICATION_SCHEMA = "heptakernel.disk-init-memory-commit-runtime-qualification.v1"
BUILDER = "tools/build_disk_init_memory_commit_runtime_v1.py"
BINDINGS = "tests/test_disk_init_memory_commit_runtime_binding_v1.py"
DATA = "tests/test_disk_init_memory_commit_runtime_data_v1.py"
RUNNER = "tools/run_disk_init_memory_commit_runtime_v1.py"
OWN = ("tools/qualify_disk_init_memory_commit_runtime_v1.py",
       "tests/test_disk_init_memory_commit_runtime_campaign_v1.py",
       "docs/native-disk-init-memory-commit-runtime-campaign-v1.md",
       "tools/qualify_hia_cold_memory_runtime_v1.py",
       "tools/runtime_build_processes.py", BUILDER, BINDINGS, DATA, RUNNER)


def sources():
    return {name: pipeline.identity(ROOT / name) for name in OWN}


def selection(path):
    receipt = pipeline.identity(path)
    built = pipeline.read(path)
    assert built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 104
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0
    images = {key: built["executable"][key] for key in ("linked", "image")}
    for row in images.values():
        pipeline.checked(row)
    assert pipeline.identity(path) == receipt
    return dict(build_report=receipt, images=images)


def input_tools(options):
    paths = {key: options[key] for key in ("qemu", "qemu_binary")}
    for name in ("mke2fs", "debugfs", "e2fsck"):
        candidate = os.environ.get(name.upper(), name)
        paths[name] = shutil.which(candidate) or candidate
    return {name: pipeline.identity(path) for name, path in paths.items()}


def plans(output, options, selected):
    output = Path(output)
    build = selected["build_report"]["path"]
    images = selected["images"]
    make = pipeline.specification
    deep = pipeline.DEEP_VERIFICATION_TIMEOUT
    return [
        make("verify-runtime104", BUILDER, ["--verify-only", build], deep),
        make("binding-controls104", BINDINGS,
             ["--linked", images["linked"]["path"], "--image", images["image"]["path"],
              "--output", output / "binding-controls.json"]),
        make("data-controls104", DATA, ["--output", output / "data-controls.json"]),
        make("execution104", RUNNER,
             ["--build-report", build, "--qemu", options["qemu"],
              "--qemu-binary", options["qemu_binary"], "--suite", "all",
              "--output", output / "execution104"], deep),
        make("replay104", RUNNER,
             ["--aggregate", "--build-report", build, "--execution",
              output / "execution104/report.json", "--output", output / "replay104"], deep),
    ]


def check_commands(output, report):
    wanted = plans(output, report["options"], report["selection"])
    assert len(wanted) == len(report["commands"]) == 5
    for spec, row in zip(wanted, report["commands"], strict=True):
        assert all(row[key] == value for key, value in spec.items())
        assert row["cwd"] == str(ROOT) and row["environment"] == pipeline.stage_environment(output)
        assert row["exit"] == 0 and row["process_group_stopped"] is True
        assert row["start_new_session"] is True and type(row["pid"]) is int and row["pid"] > 0
        assert row["error"] is None and row["cleanup_error"] is None and row["timed_out"] is False
        for stream in ("stdout", "stderr"):
            assert pipeline.checked(row[stream]) == output / (spec["stage"] + "." + stream)


def original_results(output, selected):
    """Bind the original receipts; the original programs perform qualification."""
    binding_path, data_path = output / "binding-controls.json", output / "data-controls.json"
    binding, data = map(pipeline.read, (binding_path, data_path))
    assert binding["schema"] == "heptakernel.production-memory-commit-runtime-binding-controls.v1"
    assert data["schema"] == "heptakernel.production-memory-commit-runtime-data-controls.v1"
    assert binding["status"] == data["status"] == "PASS"
    assert binding["original_images"] == [selected["images"][key] for key in ("linked", "image")]
    execution_path, replay_path = output / "execution104/report.json", output / "replay104/report.json"
    execution, replay = map(pipeline.read, (execution_path, replay_path))
    for report, schema in ((execution, QUALIFICATION_SCHEMA), (replay, QUALIFICATION_SCHEMA + ".aggregate")):
        assert report["schema"] == schema and report["status"] == "PASS"
        assert report["build_report"] == selected["build_report"]
        assert report["runtime_image"] == selected["images"]["image"]
        assert report["native_linked_object_count"] == 104
        assert report["runtime_qualified"] is True and report["complete_production_matrix_qualified"] is True
        assert report["counts"]["boots"] == 24 and report["counts"]["complete_24_case_matrix"] is True
        assert report["all_captured_cases_semantically_replayed"] is True
        assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert execution["development_filtered"] is False
    assert execution["selected_suites"] == ["runtime", "anon", "mprotect", "usercopy"]
    assert execution["new_guest_executions"] == 24 and replay["new_guest_executions"] == 0
    assert replay["qualified_observed_guest_boots"] == 24
    assert replay["execution_reports"] == [pipeline.identity(execution_path)]
    assert execution["counts"] == replay["counts"]
    return dict(binding_controls=pipeline.identity(binding_path), data_controls=pipeline.identity(data_path),
                execution=pipeline.identity(execution_path), replay=pipeline.identity(replay_path),
                counts=replay["counts"])


def run(args):
    options = {key: str(Path(getattr(args, key)).resolve(strict=True))
               for key in ("build_report", "qemu", "qemu_binary")}
    selected, tools = selection(options["build_report"]), input_tools(options)
    output = pipeline.fresh(args.output.resolve())
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), options=options,
                  selection=selected, tools=tools, python=pipeline.identity(pipeline.PYTHON),
                  source_inputs=sources(), commands=[], runtime_qualified=False,
                  kernel_rebuilt=False, default_runtime_installed=False, full_linux_acceptance="HOLD")
    for name, row in report["source_inputs"].items():
        destination = output / "inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(pipeline.checked(row).read_bytes())
        assert pipeline.identity(destination)["sha256"] == row["sha256"]
    pipeline.save(output / "report.json", report)
    try:
        for spec in plans(output, options, selected):
            pipeline.execute(output, report, spec)
            assert selection(options["build_report"]) == selected
            assert input_tools(options) == tools and sources() == report["source_inputs"]
        check_commands(output, report)
        result = original_results(output, selected)
        report.update(status="PASS", original_reports=result, runtime_qualified=True,
                      new_guest_executions=24, saved_replay_new_guest_executions=0,
                      qualified_scope="original complete 24-case runtime104 production matrix")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        pipeline.save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--qemu-binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    print(pipeline.json.dumps({key: result[key] for key in
          ("schema", "status", "runtime_qualified", "new_guest_executions", "original_reports")}, sort_keys=True))


if __name__ == "__main__":
    main()
