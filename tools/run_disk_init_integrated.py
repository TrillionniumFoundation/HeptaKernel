#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and exercise a pinned HIA disk profile from a fresh directory."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def invoke(script, *arguments):
    print("Running", script, flush=True)
    subprocess.run([sys.executable, "-I", "-S", "-B", ROOT / script, *arguments],
                   cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path, help="pinned upstream Hepta sources")
    parser.add_argument("--output", required=True, type=Path, help="new directory on an executable volume")
    parser.add_argument("--replay-only", action="store_true", help="rebuild and check committed observations only")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--compat", action="store_true", help="check the 104-object native phase and directory profile")
    mode.add_argument("--snapshot", action="store_true", help="check the 107-object disk import and poll image")
    parser.add_argument("--linux-volume", type=Path, help="directory on a ZERO_RANGE-capable Linux filesystem")
    args = parser.parse_args()
    extended = args.compat or args.snapshot
    volume = (args.linux_volume or Path.cwd()).resolve(strict=True)
    oracle = ["--linux-volume", volume] if args.snapshot else []
    hepta = args.hepta.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    tools = out / "qualified"
    profiles = out / "profiles"
    image = out / "build"
    kernel = tools / "qualified-tools/kernel/compiler-rebuilt-2"
    qemu = tools / "qualified-qemu/runtime/run-qemu"
    invoke("tools/restore_disk_init_toolchain.py", "--output", tools)
    invoke("tools/restore_disk_init_toolchain.py", "--output", tools, "--verify")
    inputs = ["--root", hepta, "--kernel-compiler", kernel, "--output", profiles]
    if args.snapshot:
        inputs.append("--with-timer")
    invoke("tools/rebuild_disk_init_compilers.py", *inputs)
    invoke("tools/rebuild_disk_init_compilers.py", *inputs, "--verify")
    common = ["--output", image, "--kernel-compiler", kernel,
              "--core-compiler", tools / "qualified-tools/core/native-compiler-rebuilt-2",
              "--disjoint-compiler", tools / "qualified-tools/disjoint/compiler-rebuilt-2",
              "--task-compiler", profiles / "userviews/compiler-rebuilt-2"]
    bootcall = profiles / "bootcall/compiler-rebuilt-2"
    if extended:
        opts = ["--resource-compiler", bootcall, "--extended"]
        if args.snapshot:
            opts.extend(["--timer-compiler", profiles / "timercall/compiler-rebuilt-2",
                         "--descriptor-compiler", bootcall, "--usercopy", "access", "--poll", "--snapshot"])
        invoke("tools/build_disk_init_compat.py", *common, *opts)
        invoke("tests/replay_disk_init_compat.py", "--build", image, "--qemu", qemu,
               "--profile", "snapshot" if args.snapshot else "compat", *oracle)
        query_test = "tests/test_disk_init_compat_matrix.py"
        nboot, nqueries, ncalls, nsys = (14, 30, 202, 718) if args.snapshot else (12, 20, 84, 462)
    else:
        invoke("tools/build_disk_init_integrated_queries.py", *common, "--activation-compiler", bootcall)
        invoke("tests/replay_disk_init_integrated.py", "--build", image, "--qemu", qemu)
        query_test = "tests/test_disk_init_integrated_queries.py"
        nboot, nqueries, ncalls, nsys = 8, 12, 80, 272
    link = json.loads((image / "image/report.json").read_bytes())
    status = dict(image_sha256=link["image_sha256"], native_objects=link["native_objects"],
                  full_linux_acceptance="HOLD", committed_boots_replayed=nboot + nqueries + (10 if extended else 0), fresh_boots=0)
    if not args.replay_only:
        boot, queries = out / "boot", out / "queries"
        for script, build, output in (("tests/test_guest_disk_init_boot_observe.py", image / "image", boot),
                                      (query_test, image, queries)):
            suite = ["--build", build, "--output", output, "--qemu", qemu]
            if extended and output == boot:
                suite.append("--resource-refusals")
            if output == queries:
                suite.extend(oracle)
            invoke(script, *suite)
            invoke(script, *suite, "--replay")
        invoke("tests/test_disk_init_boot_observe_controls.py", "--build", image / "image", "--output", boot)
        invoke("tests/test_rebuild_disk_init_compilers.py", *inputs)
        traces = json.loads((boot / "report.json").read_bytes())
        frames = json.loads((queries / "report.json").read_bytes())
        if not (traces["image_sha256"] == link["image_sha256"] == frames["image_sha256"]
                and traces["boots"] == nboot and frames["guest"]["boots"] == nqueries
                and traces["native_calls"] == ncalls and frames["guest"]["syscalls"] == nsys):
            raise ValueError("fresh campaign differs from selected contract")
        status.update(fresh_boots=traces["boots"] + frames["guest"]["boots"],
                      traced_boot_calls=traces["native_calls"], user_program_syscalls=frames["guest"]["syscalls"],
                      host=frames["host"])
        if extended:
            selected = out / "selected"
            runner = "tests/test_disk_init_nolibc_cases.py"
            subset = ["--build", image / "image", "--qemu", qemu, "--output", selected]
            invoke(runner, *subset)
            invoke(runner, *subset, "--replay")
            cases = json.loads((selected / "report.json").read_bytes())
            if cases["kernel_sha256"] != link["image_sha256"] or len(cases["cases"]) != 20:
                raise ValueError("incomplete selected workload")
            status["fresh_boots"] += 2 * len(cases["elf_sha256"])
            status["selected_nolibc_expressions"] = len(cases["cases"])
    if not args.replay_only and status["fresh_boots"] != status["committed_boots_replayed"]:
        raise ValueError("fresh coverage differs from the archived profile")
    (out / "result.json").write_text(json.dumps(status, indent=2, sort_keys=True) + "\n")
    print(json.dumps(status, sort_keys=True))


if __name__ == "__main__":
    main()
