#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the separately locked QEMU P-bit repair against unchanged native HIA.

The original pinned emulator and its architectural failures are retained. A
same-build unpatched counterpart must reproduce error 12, while the separately
locked fixed runtime must deliver the original architectural oracle, error 13.
No capture, guard, callback, return, or guest error expectation is weakened.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import test_x86_pf_user as pf
from tools import bootstrap_qemu_pf_rsvd as runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--original-qemu-binary", type=Path, required=True)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--kernel-compiler-dir", type=Path, required=True)
    parser.add_argument("--user-frame-compiler-dir", type=Path, required=True)
    parser.add_argument("--upstream-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reserved-only", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    paths = pf.dependencies() | {runtime.LOCK, runtime.PATCH, Path(runtime.__file__).resolve(),
                                 Path(__file__).resolve()}
    for relative in ("docs/native-pf-rsvd-runtime.md", "tools/pf_rsvd_runtime.mk",
                     "tools/qemu_pf_rsvd_present.patch.LICENSE",
                     ".github/workflows/native-pf-rsvd-runtime.yml"):
        path = ROOT / relative
        if path.is_file(): paths.add(path)
    frozen = {str(path.relative_to(ROOT)): pf.sha(path.read_bytes()) for path in sorted(paths)}
    for path in paths:
        target = out / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
    report = {"schema": "heptakernel.native-pf-rsvd-runtime.v1", "status": "FAIL",
              "full_linux_acceptance": "HOLD", "source_inputs": frozen,
              "development_filtered": args.reserved_only, "cases": [], "controls": [],
              "unpatched_counterpart_controls": [], "reserved_pte_architecture_status": "NOT_RUN"}

    def save():
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    try:
        report["runtime"] = runtime.validate_runtime(args.runtime_dir)
        original_hash = pf.sha(args.original_qemu_binary.read_bytes())
        if original_hash != pf.QEMU_SHA256:
            raise RuntimeError("Original qualified emulator changed")
        report["original_pinned_runtime_sha256"] = original_hash
        report["compiler"] = pf.pf_bootstrap.validate_compiler(args.compiler_dir)
        report["kernel_compiler"] = pf.kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
        report["user_compiler"] = pf.user_bootstrap.validate_compiler(args.user_frame_compiler_dir)
        report["inheritance"] = pf.inherit()
        qemu = args.runtime_dir.resolve() / "fixed/qemu-launcher"
        qemu_binary = args.runtime_dir.resolve() / "fixed/qemu-system-x86_64"
        report["tools"] = pf.previous.tools_identity(qemu, qemu_binary)
        compiler = args.compiler_dir / "compiler-rebuilt-2"
        kernel = args.kernel_compiler_dir / "compiler-rebuilt-2"
        user = args.user_frame_compiler_dir / "compiler-rebuilt-2"
        executables = {str(path.resolve()): pf.sha(path.read_bytes()) for path in (compiler, kernel, user)}
        report["executables"] = executables
        qualification = json.loads((args.compiler_dir / "report.json").read_text())["pf_user"]
        subjects = pf.modules(out / "native-objects", compiler, kernel, user)
        entry_shape = pf.shape(subjects["capture"], qualification)
        report["entry_shape"] = entry_shape

        def execute(name, case, active, shape, bucket, launcher=qemu, control=None, counterpart=False):
            directory = out / name
            binding = pf.build(directory, case, active)
            for board in ("pc", "q35"):
                row = {"name": name, "board": board, "status": "FAIL", "case": case, "binding": binding}
                bucket.append(row); save()
                try:
                    actual = pf.observe(launcher, directory, board, binding)
                    if control or counterpart:
                        normal = pf.cases()[pf.CONTROLS[control]["case"]] if control else pf.exploratory_cases()["reserved-page-table-bit"]
                        try:
                            pf.verify(actual, normal, binding, shape)
                        except AssertionError as error:
                            row["unchanged_observer_rejection"] = repr(error)
                        else:
                            raise AssertionError("Original observer accepted the deliberately incorrect counterpart")
                    pf.verify(actual, case, binding, shape)
                    row.update({key: value for key, value in actual.items() if key != "data"})
                    row["raw_artifact_hashes"] = {key: pf.sha(value) for key, value in actual["data"].items()}
                    row["status"] = "DETECTED" if control or counterpart else "PASS"
                    if counterpart:
                        row.update(architectural_status="FAIL", qualified_credit=False,
                                   architectural_expected_error=13, observed_error=12)
                except Exception as error:
                    row["error"] = repr(error)
                save()
                print(json.dumps({key: row.get(key) for key in ("name", "board", "status", "error")}), flush=True)

        reserved = pf.exploratory_cases()["reserved-page-table-bit"]
        execute("unpatched-reserved-counterpart", {**reserved, "error": 12}, subjects,
                entry_shape, report["unpatched_counterpart_controls"],
                launcher=args.runtime_dir.resolve() / "unpatched/qemu-launcher", counterpart=True)
        if not all(row["status"] == "DETECTED" for row in report["unpatched_counterpart_controls"]):
            raise RuntimeError("Same-build unpatched counterpart did not reproduce the pinned discrepancy")
        execute("reserved-page-table-bit", reserved, subjects, entry_shape, report["cases"])
        if not all(row["status"] == "PASS" for row in report["cases"]):
            raise RuntimeError("Fixed runtime did not satisfy the unchanged error-13 oracle")
        report["reserved_pte_architecture_status"] = "PASS"
        if not args.reserved_only:
            for name, case in pf.cases().items():
                active = subjects
                if case.get("callback_change"):
                    replacement = pf.compile_object(kernel, pf.changed_callback(case["callback_change"]),
                        out / ("callback-" + name), alias="native_pf_callback")
                    active = {**subjects, "callback": replacement}
                execute(name, case, active, entry_shape, report["cases"])
            for name in pf.CONTROLS:
                control_dir = out / ("compiler-" + name)
                command = [sys.executable, "-B", str(ROOT / "tests/build_pf_user_compiler_control.py"),
                           "--root", str(args.upstream_root), "--compiler-dir", str(args.compiler_dir),
                           "--output", str(control_dir), "--control", name]
                result = subprocess.run(command, capture_output=True, timeout=180)
                (out / (name + ".build.stdout")).write_bytes(result.stdout)
                (out / (name + ".build.stderr")).write_bytes(result.stderr)
                if result.returncode:
                    raise RuntimeError("Compiled control did not build: " + name)
                replacement = pf.compile_object(control_dir / "compiler-control", pf.ENTRY.read_bytes(),
                                               out / ("entry-" + name), alias="native_pf_user")
                execute("control-" + name, pf.control_case(name), {**subjects, "capture": replacement},
                        pf.shape(replacement, qualification), report["controls"], control=name)
        if {str(path.relative_to(ROOT)): pf.sha(path.read_bytes()) for path in paths} != frozen:
            raise RuntimeError("Source inputs changed during qualification")
        if not all(pf.sha(Path(path).read_bytes()) == digest for path, digest in executables.items()):
            raise RuntimeError("Native compiler changed during qualification")
        if original_hash != pf.sha(args.original_qemu_binary.read_bytes()):
            raise RuntimeError("Original emulator changed during qualification")
        if report["runtime"] != runtime.validate_runtime(args.runtime_dir):
            raise RuntimeError("Separate runtime changed during qualification")
        if report["tools"] != pf.previous.tools_identity(qemu, qemu_binary):
            raise RuntimeError("Execution tools changed during qualification")
        if not all(row["status"] == "PASS" for row in report["cases"]):
            raise RuntimeError("A normal or refusal case failed")
        if not all(row["status"] == "DETECTED" for row in report["controls"]):
            raise RuntimeError("A compiler control was not detected")
        report["inputs_reread_unchanged"] = True
        report["complete_component_campaign"] = not args.reserved_only
        report["qualified_reserved_pte_runs"] = 2
        report["status"] = "PASS"
    except Exception as error:
        report["error"] = repr(error)
    finally:
        save()
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
