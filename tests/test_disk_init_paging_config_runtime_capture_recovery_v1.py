#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only refusal checks for the pinned production103 capture recovery."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import subprocess
import os
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import replay_disk_init_paging_config_runtime_capture_v1 as reader

READER_SHA = "7b02acb10443806650a320215ed4532baa2523682391890e85457d0d1a019f7f"


def run(args):
    capture_path = args.capture_report.resolve()
    controller_path = args.controller_report.resolve()
    output = args.output.resolve()
    assert reader.identity(reader.__file__)["sha256"] == READER_SHA
    assert reader.identity(capture_path)["sha256"] == reader.CAPTURE_SHA
    assert reader.identity(controller_path)["sha256"] == reader.CONTROLLER_SHA
    assert not output.exists()
    assert not output.is_relative_to(capture_path.parent)
    assert not output.is_relative_to(controller_path.parent)
    capture = reader.loads(capture_path.read_bytes())
    controller = reader.loads(controller_path.read_bytes())
    assert reader.identity(capture["provider_view"]["path"]) == capture["provider_view"]
    view = reader.loads(Path(capture["provider_view"]["path"]).read_bytes())
    before = {str(path): reader.identity(path) for path in (capture_path, controller_path)}
    output.mkdir(parents=True)
    sources = {}
    for path in (Path(__file__).resolve(), Path(reader.__file__).resolve()):
        relative = str(path.relative_to(ROOT))
        sources[relative] = reader.identity(path)
        target = output / "input-sources" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        assert reader.identity(target)["sha256"] == sources[relative]["sha256"]
    build_path = Path(capture["build_report"]["path"])
    assert reader.identity(build_path) == capture["build_report"]
    build = reader.loads(build_path.read_bytes())
    events, historical, audit_state = reader.install_execution_guard(build, capture["tools"])
    audit_controls = []
    (output / "decoder-input.bin").write_bytes(bytes.fromhex("90c3"))
    for label, executable in (("canonical", capture["tools"]["objdump"]["path"]),
                              ("ordinary-alias", "/usr/bin/objdump")):
        assert Path(executable).resolve() == Path(capture["tools"]["objdump"]["path"]).resolve()
        with tempfile.TemporaryDirectory(prefix="capture-decoder-positive-", dir=os.environ["TMPDIR"]) as directory:
            text = Path(directory) / "text.bin"; text.write_bytes(bytes.fromhex("90c3"))
            argv = [executable, "-D", "-z", "-w", "-b", "binary",
                    "-m", "i386:x86-64", "-M", "intel", "--insn-width=16", "--adjust-vma=0", str(text)]
            decoded = subprocess.run(argv, capture_output=True, check=True)
            assert b"nop" in decoded.stdout and b"ret" in decoded.stdout and not decoded.stderr
            (output / ("decoder-positive-" + label + ".stdout")).write_bytes(decoded.stdout)
            (output / ("decoder-positive-" + label + ".stderr")).write_bytes(decoded.stderr)
    old102 = reader.loads(Path(build["baseline_report"]["path"]).read_bytes())
    for label, filename, component in (
        ("anon", "test_disk_init_anon_config_v1.py", old102),
        ("paging", "test_disk_init_paging_config_v1.py", build)):
        expected = component["component_saved_replay"]
        assert reader.identity(expected["path"]) == expected
        with tempfile.TemporaryDirectory(prefix="capture-reader-positive-", dir=os.environ["TMPDIR"]) as directory:
            destination = Path(directory) / "replay.json"
            argv = [sys.executable, "-I", "-S", "-B", str(ROOT / "tests" / filename),
                    "--replay", component["component_report"]["path"], "--output", str(destination)]
            replay = subprocess.run(argv, cwd=ROOT, capture_output=True, check=False)
            (output / ("component-positive-" + label + ".stdout")).write_bytes(replay.stdout)
            (output / ("component-positive-" + label + ".stderr")).write_bytes(replay.stderr)
            assert replay.returncode == 0, (label, replay.returncode, replay.stderr.decode(errors="replace"))
            assert not replay.stderr
            observed = destination.read_bytes()
            assert reader.canonical(reader.loads(observed)) == reader.canonical(reader.loads(Path(expected["path"]).read_bytes()))
            (output / ("component-positive-" + label + ".json")).write_bytes(observed)
            (output / ("component-positive-" + label + ".stdout")).write_bytes(replay.stdout)
            (output / ("component-positive-" + label + ".stderr")).write_bytes(replay.stderr)
    assert len(events) == 4
    assert sum(row["kind"] == "pinned-object-disassembly" for row in events) == 2
    assert sum(row["kind"] == "frozen-component-replay" for row in events) == 2
    admitted_before_negatives = copy_events = list(events)
    rejected_argv = [
        ("objdump-non-disassembly-mode", [capture["tools"]["objdump"]["path"], "--version"]),
        ("python-arbitrary-code", [sys.executable, "-c", "raise SystemExit(0)"]),
        ("python-unadmitted-reader", [sys.executable, "-I", "-S", "-B", str(Path(reader.__file__).resolve()),
          "--replay", str(capture_path), "--output", str(output / "unadmitted.json")]),
    ]
    for name, argv in rejected_argv:
        audit_controls.append(reader.refused(name, lambda argv=argv: subprocess.run(argv, capture_output=True)))
    audit_controls.append(reader.refused("direct-unvalidated-posix-spawn",
        lambda: os.posix_spawn("/bin/true", ["/bin/true"], dict(os.environ))))
    assert events == admitted_before_negatives, "Negative controls must not launch a subprocess"
    audit_state["collect"] = False
    reader.retained.deny_subject_execution()
    reader.validate_metadata(capture, controller, view)
    metadata = reader.metadata_controls(capture, controller, view)
    actual = reader.actual_raw_controls(capture, view, output / "actual-raw-controls")
    assert len(metadata) == 22 and actual["refusal_count"] == 11
    assert {path: reader.identity(path) for path in before} == before
    result = dict(schema=reader.SCHEMA + ".data-tests", status="PASS",
                  source_binding=reader.source_binding(), source_inputs=sources,
                  metadata_refusal_count=len(metadata), metadata_refusals=metadata,
                  execution_guard_refusal_count=len(audit_controls), execution_guard_refusals=audit_controls,
                  actual_subprocesses_launched_by_negative_controls=0,
                  ordinary_static_decoder_positive_controls=2, frozen_component_replay_positive_controls=2,
                  verification_positive_audit=copy_events,
                  actual_raw_controls=actual, full_build_verifications_performed=0,
                  saved_provider_view_only=True, production_qualification_granted=False,
                  new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
                  original_capture_unchanged=True, original_controller_unchanged=True,
                  original_capture=before[str(capture_path)],
                  original_controller=before[str(controller_path)])
    reader.save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-report", type=Path, required=True)
    parser.add_argument("--controller-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    print(json.dumps(dict(status=result["status"],
        metadata_refusals=result["metadata_refusal_count"],
        actual_raw_refusals=result["actual_raw_controls"]["refusal_count"],
        execution_guard_refusals=result["execution_guard_refusal_count"],
        production_qualification_granted=False,
        new_guest_executions=0, report=reader.identity(args.output.resolve() / "report.json")),
        sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
