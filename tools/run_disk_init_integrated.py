#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and exercise the pinned 105-object HIA disk profile from a fresh directory."""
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
    args = parser.parse_args()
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
    invoke("tools/rebuild_disk_init_compilers.py", *inputs)
    invoke("tools/rebuild_disk_init_compilers.py", *inputs, "--verify")
    invoke("tools/build_disk_init_integrated_queries.py", "--output", image, "--kernel-compiler", kernel,
           "--core-compiler", tools / "qualified-tools/core/native-compiler-rebuilt-2",
           "--disjoint-compiler", tools / "qualified-tools/disjoint/compiler-rebuilt-2",
           "--activation-compiler", profiles / "bootcall/compiler-rebuilt-2",
           "--task-compiler", profiles / "userviews/compiler-rebuilt-2")
    invoke("tests/replay_disk_init_integrated.py", "--build", image, "--qemu", qemu)
    link = json.loads((image / "image/report.json").read_bytes())
    status = dict(image_sha256=link["image_sha256"], native_objects=link["native_objects"],
                  full_linux_acceptance="HOLD", committed_boots_replayed=20, fresh_boots=0)
    if not args.replay_only:
        boot, queries = out / "boot", out / "queries"
        for script, build, output in (("tests/test_guest_disk_init_boot_observe.py", image / "image", boot),
                                      ("tests/test_disk_init_integrated_queries.py", image, queries)):
            suite = ["--build", build, "--output", output, "--qemu", qemu]
            invoke(script, *suite)
            invoke(script, *suite, "--replay")
        invoke("tests/test_disk_init_boot_observe_controls.py", "--build", image / "image", "--output", boot)
        invoke("tests/test_rebuild_disk_init_compilers.py", *inputs)
        traces = json.loads((boot / "report.json").read_bytes())
        frames = json.loads((queries / "report.json").read_bytes())
        if not (traces["image_sha256"] == link["image_sha256"] == frames["image_sha256"]
                and traces["boots"] == 8 and frames["guest"]["boots"] == 12
                and traces["native_calls"] == 80 and frames["guest"]["syscalls"] == 272):
            raise ValueError("fresh campaign differs from 105-object contract")
        status.update(fresh_boots=traces["boots"] + frames["guest"]["boots"],
                      traced_boot_calls=traces["native_calls"], user_program_syscalls=frames["guest"]["syscalls"],
                      host=frames["host"])
    (out / "result.json").write_text(json.dumps(status, indent=2, sort_keys=True) + "\n")
    print(json.dumps(status, sort_keys=True))


if __name__ == "__main__":
    main()
