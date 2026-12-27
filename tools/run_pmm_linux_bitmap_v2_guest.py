#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the fixed Linux-bitmap PMM images and retain complete QEMU streams."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pmm_linux_bitmap_v2_trace as trace


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def check_file(root, name, expected):
    relative = Path(name)
    trace.require(not relative.is_absolute() and ".." not in relative.parts, "Invalid payload path")
    path = root / relative
    actual = identity(path)
    trace.require(actual["bytes"] == expected["bytes"] and actual["sha256"] == expected["sha256"],
                  "Payload identity differs: " + name)
    return path


def execute(bundle, output, qemu):
    bundle, output = Path(bundle).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    manifest_path = bundle / "guest-manifest.json"
    manifest = trace.read_json(manifest_path.read_bytes())
    trace.require(manifest["schema"] == "heptakernel.pmm-linux-bitmap-v2-guest-payload.v1",
                  "Unknown payload schema")
    trace.require([r["variant"] for r in manifest["images"]] == list(trace.VARIANTS),
                  "Guest image catalog differs")
    trace.require(manifest["machines"] == [list(x) for x in trace.MACHINES], "Machine catalog differs")
    required_sources = {"tools/run_pmm_linux_bitmap_v2_guest.py", "tests/pmm_linux_bitmap_v2_trace.py",
                        "tests/test_pmm_contiguous_qemu.py", "tests/test_pmm_contiguous.py"}
    required_images = {"images/" + name + "/guest32.elf" for name in trace.VARIANTS}
    trace.require(set(manifest["files"]) == required_sources | required_images, "Payload file catalog differs")
    trace.require(manifest["images"] == [dict(variant=name, image="images/" + name + "/guest32.elf")
                                         for name in trace.VARIANTS], "Payload image path differs")
    for name, row in manifest["files"].items():
        check_file(bundle, name, row)
    trace.require(identity(__file__)["sha256"] == manifest["files"]["tools/run_pmm_linux_bitmap_v2_guest.py"]["sha256"],
                  "Executed launcher differs from qualified payload")
    binary = shutil.which(str(qemu))
    trace.require(binary is not None, "QEMU executable is unavailable")
    binary = str(Path(binary).resolve())
    report = dict(schema="heptakernel.pmm-linux-bitmap-v2-qemu-execution.v1", status="FAIL",
                  output=str(output), manifest=identity(manifest_path), launcher=identity(__file__),
                  qemu=identity(binary), guest_boots=0, runs=[],
                  default_kernel_installed=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        version = subprocess.run([binary, "--version"], capture_output=True, timeout=15, check=False)
        (output / "qemu-version.stdout").write_bytes(version.stdout)
        (output / "qemu-version.stderr").write_bytes(version.stderr)
        trace.require(version.returncode == 0 and not version.stderr, "QEMU version query failed")
        report["qemu_version"] = version.stdout.decode()
        for item in manifest["images"]:
            variant = item["variant"]
            image = check_file(bundle, item["image"], manifest["files"][item["image"]])
            expected_exit = 33 if variant in ("native", "invalid-state-refused") else 35
            for machine, memory in trace.MACHINES:
                label = variant + "-" + machine
                command = [binary, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
                           "-m", memory, "-accel", "tcg", "-display", "none", "-serial", "none",
                           "-monitor", "none", "-no-reboot",
                           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                           "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
                           "-kernel", str(image)]
                row = dict(variant=variant, machine=machine, memory=memory, command=command,
                           image=identity(image), qemu=report["qemu"], expected_exit=expected_exit, status="FAIL")
                report["runs"].append(row)
                save(output / (label + ".command.json"), row)
                result = subprocess.run(command, capture_output=True, timeout=30, check=False)
                stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
                stdout.write_bytes(result.stdout)
                stderr.write_bytes(result.stderr)
                row.update(returncode=result.returncode, stdout=identity(stdout), stderr=identity(stderr))
                report["guest_boots"] += 1
                trace.require(result.returncode == expected_exit and not result.stderr,
                              "Unexpected QEMU exit or diagnostics: " + label)
                row["observation"] = trace.verify(result.stdout, variant)
                trace.require(identity(image) == row["image"], "Guest image changed during execution")
                row["status"] = "PASS"
                save(output / "report.json", report)
        trace.require(identity(binary) == report["qemu"], "QEMU executable changed")
        trace.require(identity(manifest_path) == report["manifest"], "Payload manifest changed")
        for name, value in manifest["files"].items():
            check_file(bundle, name, value)
        positive = [r for r in report["runs"] if r["variant"] in ("native", "invalid-state-refused")]
        for key, observed_key in (("positive_allocator_calls", "actual_allocator_calls"),
                                  ("positive_page_writes", "written_pages"),
                                  ("positive_page_verifications", "verified_pages"),
                                  ("positive_reused_pages", "reused_pages")):
            report[key] = sum(r["observation"][observed_key] for r in positive)
        report["negative_control_boots"] = len(report["runs"]) - len(positive)
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    args = parser.parse_args()
    report = execute(args.bundle, args.output, args.qemu)
    print(json.dumps({k: report[k] for k in ("status", "guest_boots", "positive_allocator_calls",
          "positive_page_writes", "positive_page_verifications", "positive_reused_pages", "negative_control_boots")}))


if __name__ == "__main__":
    main()
