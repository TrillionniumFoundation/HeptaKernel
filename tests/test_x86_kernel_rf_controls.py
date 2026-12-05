#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Detect explicit incorrect native IRQ compilers with independent CPU receipts."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
from pathlib import Path
import struct
import subprocess
import sys

import test_x86_kernel_rf_irq as contract
from build_kernel_rf_compiler_control import CONTROLS
from test_guest_native_syscall_setup import ROOT, compile_object, sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--upstream-root", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    identity = contract.validate_compiler(args.compiler_dir)
    qualification = json.loads((args.compiler_dir / "report.json").read_text())["kernel_rf"]
    paths = {Path(__file__).resolve(), ROOT / "tests/build_kernel_rf_compiler_control.py",
             ROOT / contract.FIXTURE, ROOT / contract.LINKER, ROOT / contract.SOURCE,
             ROOT / "tools/hia_kernel_rf_overlay.py",
             ROOT / "compatibility/hia-kernel-rf-toolchain-lock.json",
             ROOT / "compatibility/hia-kernel-toolchain-lock.json"}
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
                 if getattr(m, "__file__", None) and Path(m.__file__).resolve().is_relative_to(ROOT)
                 and Path(m.__file__).suffix == ".py")
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    report = {"schema": "heptakernel.kernel-rf-source-controls.v1", "status": "FAIL",
              "qualified_producer": identity, "compiler_or_subject_binary_patched": False,
              "cases": [], "inputs": inputs, "synthetic_initial_frames": True,
              "full_linux_acceptance": "HOLD"}

    def build_compiler(name):
        command = [sys.executable, "-B", str(ROOT / "tests/build_kernel_rf_compiler_control.py"),
                   "--root", str(args.upstream_root), "--compiler-dir", str(args.compiler_dir),
                   "--output", str(out / (name + "-compiler")), "--control", name]
        result = subprocess.run(command, capture_output=True, timeout=240)
        (out / (name + ".stdout")).write_bytes(result.stdout)
        (out / (name + ".stderr")).write_bytes(result.stderr)
        if result.returncode:
            raise AssertionError((name, "compiler source control build failed", result.stderr[-2000:]))
        return json.loads((out / (name + "-compiler/report.json")).read_text())

    try:
        # Compilers build in isolated subprocesses with immutable producer input.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            producers = dict(zip(CONTROLS, pool.map(build_compiler, CONTROLS)))
        definitions = contract.cases()
        for name, control in CONTROLS.items():
            producer = producers[name]
            subject = compile_object(Path(producer["compiler"]), (ROOT / contract.SOURCE).read_bytes(),
                                     out / (name + "-native"), alias="native_kernel_rf_irq")
            assert subject["native_text_sha256"] != qualification["text_sha256"]
            case = definitions[control["case"]]
            image = contract.build(out, name, case, subject)
            for board in ("pc", "q35"):
                try:
                    contract.observe(args.qemu, out, name, board, case, image, qualification)
                except AssertionError as exc:
                    detection = str(exc)
                else:
                    raise AssertionError((name, board, "incorrect native compiler escaped the production oracle"))
                directory = out / name
                process = json.loads((directory / (board + ".process.json")).read_text())
                raw = (directory / (board + ".frames")).read_bytes()
                assert process["returncode"] == 33 and len(raw) == 1030 and raw[:5] == b"KR01T" and raw[-1:] == b"T"
                words = struct.unpack("<128Q", raw[5:-1])
                meta, original, shadow, captured = words[:8], words[8:28], words[28:48], words[88:108]
                events = contract.hardware_events((directory / (board + ".trace")).read_text())
                assert len(events) == 1 and events[0]["cpl"] == 0
                event = events[0]
                assert (meta[0], meta[1], captured[15]) == (event["vector"], event["error"], event["rip"])
                assert captured[:15] == tuple(event["registers"][r] for r in contract.REGISTERS)
                swapped = contract.CANARIES[:13] + (contract.CANARIES[14], contract.CANARIES[13])
                expected_ip = image["symbols"]["completed"]
                if name == "deleted-iret":
                    expected_ip = image["symbols"]["native_kernel_rf_irq"] + qualification["sentinel_offset"] - subject["entry_offset"]
                    # Without IRET the trap lands while RSP still addresses
                    # the input frame. The CPU and observer then overwrite
                    # that consumed stack; the independent saved GPRs and
                    # exact sentinel/RSP identify this particular failure.
                    assert meta[3] == 1 and captured[:15] == contract.CANARIES
                    assert captured[18] == image["symbols"]["live_frame"] + 120
                elif name == "swapped-capture-gprs":
                    assert original[:15] == swapped and captured[:15] == swapped and shadow[:15] == contract.CANARIES
                elif name == "swapped-restore-gprs":
                    assert original == shadow and captured[:15] == swapped
                elif name == "refused-real-rf":
                    expected_ip = image["symbols"]["native_kernel_rf_irq"] + qualification["guard_offsets"]["pre-flags-allowed"] - subject["entry_offset"]
                    assert meta[3] == 0 and original == shadow and original[17] == 0x10202
                elif name == "cleared-rf-before-iret":
                    expected_ip = image["symbols"]["resumed"]
                    assert event["vector"] == 1 and original[17] == 0x202 and shadow[17] == 0x10202
                    assert meta[3] == 1 and original[:17] == shadow[:17] and original[18:] == shadow[18:]
                elif name == "permitted-iopl-bit":
                    assert captured[17] & 0x3000 == 0x1000 and meta[3] == 1 and original == shadow
                elif name in ("omitted-caller-if", "widened-caller-selector"):
                    assert meta[3] == 1 and original == shadow and captured[:15] == contract.CANARIES
                else:
                    raise AssertionError("Unspecified source control")
                assert event["rip"] == expected_ip
                if name != "cleared-rf-before-iret":
                    assert event["vector"] == 6
                report["cases"].append({"control": name, "board": board, "status": "PASS",
                    "production_oracle_refusal": detection, "actual_event": event, "metadata": meta,
                    "original": original, "shadow": shadow, "captured": captured,
                    "image": image, "producer": producer, "receipt_sha256": sha(raw)})
                print(name, board, "DETECTED", flush=True)
        assert contract.validate_compiler(args.compiler_dir) == identity
        report.update(status="PASS", source_controls=len(CONTROLS), board_runs=len(report["cases"]))
        assert inputs == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}, \
            "Source-control qualification input changed during execution"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
