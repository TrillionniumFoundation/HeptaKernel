#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and exercise a pinned HIA disk profile from a fresh directory."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


# The launch family shares the same boot prerequisites. The final four
# columns bind observed boot and query counts independently of the replay.
# (file profile, boot traces, query boots, traced native calls, guest syscalls)
LAUNCH = {
    "launch": ("xattrat", 18, 66, 416, 1912),
    "fault": ("xattrat", 18, 66, 424, 1912),
    "ofd": ("ofd_locks", 18, 68, 424, 1978),
    "callback": ("posix_locks", 20, 70, 514, 2042),
    "frame": ("fcntl_owner", 20, 72, 526, 2114),
    "observe": ("file_status", 20, 74, 532, 2186),
    "prepare": ("nonblock_open", 20, 76, 538, 2254),
    "fdquery": ("fd_queries", 20, 78, 538, 2340),
    "ram": ("ram_advice", 20, 80, 538, 2418),
    "admit": ("ram_advice", 20, 80, 558, 2418),
    "route": ("metadata_route", 20, 80, 558, 2418),
    "shrink": ("memfd_shrink", 20, 82, 558, 2500),
    "entry": ("memfd_shrink", 20, 82, 570, 2500),
    "write": ("memfd_write", 20, 84, 570, 2574),
    "fetch": ("memfd_write", 20, 84, 592, 2574),
    "grow": ("memfd_grow", 20, 86, 592, 2656),
    "image": ("memfd_grow", 20, 86, 606, 2656),
    "execseal": ("memfd_exec", 20, 88, 606, 2736),
    "memory": ("memfd_exec", 20, 88, 642, 2736),
    "status": ("open_status", 20, 90, 642, 2808),
    "early": ("open_status", 20, 90, 676, 2808),
    "priority": ("priorities", 20, 92, 676, 2876),
    "policy": ("scheduler_policy", 20, 94, 676, 2946),
    "attributes": ("scheduler_attr", 20, 96, 676, 3002),
    "claim": ("scheduler_attr", 20, 96, 708, 3002),
    "affinity": ("scheduler_cpu", 20, 98, 708, 3052),
    "threads": ("thread_addresses", 20, 100, 708, 3096),
    "pipeline": ("thread_addresses", 20, 100, 748, 3096),
    "parser": ("thread_addresses", 20, 100, 782, 3096),
    "futex": ("futex_words", 20, 102, 782, 3154),
    "vector": ("futex_vector", 20, 104, 782, 3206),
    "caps": ("capabilities", 20, 106, 782, 3248),
    "identity": ("identity_controls", 20, 108, 782, 3318),
    "chown": ("chown", 20, 110, 782, 3378),
    "children": ("child_processes", 20, 112, 782, 3426),
    "flow": ("child_processes", 20, 112, 804, 3426),
    "selfio": ("process_vm", 20, 114, 804, 3458),
    "faultstop": ("process_vm", 20, 114, 804, 3458),
    "ingress": ("process_vm", 20, 114, 804, 3458),
    "tables": ("process_vm", 20, 114, 804, 3458),
    "records": ("process_vm", 20, 114, 804, 3458),
    "initialized": ("process_vm", 20, 114, 904, 3458),
    "process": ("process_ops", 20, 116, 904, 3502),
    "rseq": ("rseq", 20, 118, 904, 3540),
    "altstack": ("sigaltstack", 20, 120, 904, 3570),
    "spans": ("sigaltstack", 20, 120, 940, 3570),
    "resident": ("resident_pages", 20, 122, 940, 3606),
    "pmm": ("resident_pages", 20, 122, 1322, 3606),
    "advice": ("madvise", 20, 124, 1322, 3640),
    "locks": ("page_locks", 20, 126, 1322, 3682),
    "arguments": ("page_locks", 20, 126, 1322, 3682),
    "mempolicy": ("mempolicy", 20, 128, 1322, 3762),
    "mbind": ("mbind", 20, 130, 1322, 3828),
}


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
    mode.add_argument("--exec-profile", action="store_true", help="check the 110-object exec and select image")
    mode.add_argument("--loader-profile", action="store_true", help="check the 84-boot loader and signal suite")
    mode.add_argument("--pages-profile", action="store_true", help="check 86 boots with HIA page installation and split files")
    mode.add_argument("--snapcall-profile", action="store_true", help="check 90 boots with HIA resource to snapshot handoff")
    mode.add_argument("--request-profile", action="store_true", help="check 96 boots with compact import and inode aliases")
    mode.add_argument("--utimes-profile", action="store_true", help="check 98 boots with explicit file timestamps")
    mode.add_argument("--xattr-profile", action="store_true", help="check 100 boots with user extended attributes")
    for name, (files, nboot, nqueries, _, _) in LAUNCH.items():
        mode.add_argument("--" + name + "-profile", action="store_const", const=name, dest="launch",
                          help=f"check {nboot + nqueries + 18} boots with HIA {name} and {files}")
    parser.add_argument("--linux-volume", type=Path, help="directory on a ZERO_RANGE-capable Linux filesystem")
    args = parser.parse_args()
    uses_block_size = args.utimes_profile or args.xattr_profile or bool(args.launch)
    uses_request = args.request_profile or uses_block_size
    uses_snapshot_call = args.snapcall_profile or uses_request
    uses_pages = args.pages_profile or uses_snapshot_call
    uses_loader = args.loader_profile or uses_pages
    uses_anon = args.exec_profile or uses_loader
    uses_timer = args.snapshot or uses_anon
    extended = args.compat or uses_timer
    volume = (args.linux_volume or Path.cwd()).resolve(strict=True)
    oracle = ["--linux-volume", volume] if uses_timer else []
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
    if uses_timer:
        inputs.append("--with-timer")
    if uses_anon:
        inputs.append("--with-anon")
    if uses_pages:
        inputs.append("--with-loader")
    if uses_snapshot_call:
        inputs.append("--with-snapcall")
    def uses(first):
        return args.launch is not None and tuple(LAUNCH).index(args.launch) >= tuple(LAUNCH).index(first)

    if args.launch:
        inputs.append("--with-launchcall")
    if uses("frame"):
        inputs.append("--with-framecall")
    if uses("prepare"):
        inputs.append("--with-readycall")
    if uses("admit"):
        inputs.append("--with-admitcall")
    if uses("entry"):
        inputs.append("--with-entrycall")
    if uses("image"):
        inputs.append("--with-imagecall")
    if uses("early"):
        inputs.append("--with-earlycall")
    if uses("flow"):
        inputs.append("--with-bootflow")
    elif uses("pipeline"):
        inputs.append("--with-pipeline")
    if uses("faultstop"):
        inputs.append("--with-faultcall")
    if uses("ingress"):
        inputs.append("--with-ingresscall")
    invoke("tools/rebuild_disk_init_compilers.py", *inputs)
    invoke("tools/rebuild_disk_init_compilers.py", *inputs, "--verify")
    common = ["--output", image, "--kernel-compiler", kernel,
              "--core-compiler", tools / "qualified-tools/core/native-compiler-rebuilt-2",
              "--disjoint-compiler", tools / "qualified-tools/disjoint/compiler-rebuilt-2",
              "--task-compiler", profiles / "userviews/compiler-rebuilt-2"]
    bootcall = profiles / "bootcall/compiler-rebuilt-2"
    if extended:
        opts = ["--resource-compiler", bootcall, "--extended"]
        profile = "compat"
        nboot, nqueries, ncalls, nsys = 12, 20, 84, 462
        if uses_timer:
            opts.extend(["--timer-compiler", profiles / "timercall/compiler-rebuilt-2",
                         "--descriptor-compiler", bootcall, "--snapshot"])
        if args.snapshot:
            opts.extend(["--usercopy", "access", "--poll"])
            profile = "snapshot"
            nboot, nqueries, ncalls, nsys = 14, 30, 202, 718
        if uses_anon:
            opts.extend(["--select", "--capture", "--exec-result",
                         "--anon-compiler", profiles / "anoncall/compiler-rebuilt-2"])
        if args.exec_profile:
            opts.extend(["--usercopy", "openat2"])
            profile = "exec"
            nboot, nqueries, ncalls, nsys = 16, 36, 274, 916
        if uses_loader:
            opts.extend(["--usercopy", "signal-wait", "--anon-context", "--loader-context", "--stop"])
            profile = "loader"
            nboot, nqueries, ncalls, nsys = 16, 50, 318, 1346
        if uses_pages:
            opts.extend(["--timer-roots", "--file-ops", "--pages-compiler", profiles / "loadcall/compiler-rebuilt-2"])
            profile = "pages"
            nboot, nqueries, ncalls, nsys = 16, 52, 326, 1426
        if uses_snapshot_call:
            file_profile = (LAUNCH[args.launch][0] if args.launch else "xattr" if args.xattr_profile else
                            "utimes" if args.utimes_profile else "hardlinks" if args.request_profile else "tmpfile")
            opts.extend(["--snapcall-compiler", profiles / "snapcall/compiler-rebuilt-2",
                         "--file-profile", file_profile])
            profile = "snapcall"
            nboot, nqueries, ncalls, nsys = 16, 56, 326, 1588
        if uses_request:
            directory = out / "compact"
            compact = ["--root", hepta, "--output", directory, "--disjoint-compiler",
                       tools / "qualified-tools/disjoint/compiler-rebuilt-2"]
            invoke("tools/rebuild_disk_init_compact.py", *compact)
            invoke("tools/rebuild_disk_init_compact.py", *compact, "--verify")
            opts.extend(["--import-compiler", directory / "compiler-rebuilt-2", "--import-request"])
            profile = "request"
            nboot, nqueries, ncalls, nsys = 18, 60, 412, 1734
        if uses_block_size:
            opts.append("--import-block-size")
            profile = "utimes"
            nboot, nqueries, ncalls, nsys = 18, 62, 412, 1788
        if args.xattr_profile:
            profile = "xattr"
            nboot, nqueries, ncalls, nsys = 18, 64, 412, 1862
        if args.launch:
            profile = args.launch
            _, nboot, nqueries, ncalls, nsys = LAUNCH[profile]
            opts.extend(["--launch-compiler", profiles / "launchcall/compiler-rebuilt-2"])
            if profile != "launch":
                opts.extend(["--fault-compiler", kernel])
            if uses("callback"):
                opts.append("--callback-exit")
            if uses("frame"):
                opts.extend(["--framecall-compiler", profiles / "framecall/compiler-rebuilt-2"])
            if uses("observe"):
                opts.append("--frame-observe")
            if uses("prepare"):
                opts.extend(["--ready-compiler", profiles / "readycall/compiler-rebuilt-2"])
            if uses("admit"):
                opts.extend(["--admit-compiler", profiles / "admitcall/compiler-rebuilt-2"])
            if uses("entry"):
                opts.extend(["--entry-compiler", profiles / "entrycall/compiler-rebuilt-2"])
            if uses("fetch"):
                opts.append("--compact-fetch")
            if uses("image"):
                opts.extend(["--image-compiler", profiles / "imagecall/compiler-rebuilt-2"])
            if uses("memory"):
                opts.extend(["--compact-memory-compiler", directory / "compiler-rebuilt-2"])
            if uses("early"):
                opts.extend(["--early-compiler", profiles / "earlycall/compiler-rebuilt-2"])
            for first, layout in (("claim", "compact12"), ("parser", "compact14")):
                if uses(first):
                    target = out / layout
                    args_wide = ["--root", hepta, "--output", target, "--disjoint-compiler",
                                 tools / "qualified-tools/disjoint/compiler-rebuilt-2", "--" + layout]
                    invoke("tools/rebuild_disk_init_compact.py", *args_wide)
                    invoke("tools/rebuild_disk_init_compact.py", *args_wide, "--verify")
                    opts.extend(["--" + layout + "-compiler", target / "compiler-rebuilt-2"])
            if uses("flow"):
                opts.extend(["--bootflow-compiler", profiles / "bootflow/compiler-rebuilt-2"])
            elif uses("pipeline"):
                opts.extend(["--pipeline-compiler", profiles / "pipeline/compiler-rebuilt-2"])
            if uses("faultstop"):
                opts.extend(["--faultcall-compiler", profiles / "faultcall/compiler-rebuilt-2"])
            if uses("ingress"):
                opts.extend(["--ingress-compiler", profiles / "ingresscall/compiler-rebuilt-2"])
            if uses("tables"):
                opts.extend(["--bootstrap-compiler", tools / "qualified-tools/disjoint/compiler-rebuilt-2"])
            if uses("records"):
                opts.append("--boot-records")
            for first, option in (("initialized", "--early-records"), ("spans", "--ownership-spans"),
                                  ("pmm", "--compact-pmm"), ("arguments", "--boot-arguments")):
                if uses(first):
                    opts.append(option)
        invoke("tools/build_disk_init_compat.py", *common, *opts)
        invoke("tests/replay_disk_init_compat.py", "--build", image, "--qemu", qemu,
               "--profile", profile, *oracle)
        query_test = "tests/test_disk_init_compat_matrix.py"
    else:
        invoke("tools/build_disk_init_integrated_queries.py", *common, "--activation-compiler", bootcall)
        invoke("tests/replay_disk_init_integrated.py", "--build", image, "--qemu", qemu)
        query_test = "tests/test_disk_init_integrated_queries.py"
        nboot, nqueries, ncalls, nsys = 8, 12, 80, 272
    link = json.loads((image / "image/report.json").read_bytes())
    extra_boots = 18 if uses_loader else 10 if extended else 0
    status = dict(image_sha256=link["image_sha256"], native_objects=link["native_objects"],
                  full_linux_acceptance="HOLD", committed_boots_replayed=nboot + nqueries + extra_boots, fresh_boots=0)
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
            if uses_loader:
                io = out / "io"
                args_io = ["--build", image / "image", "--qemu", qemu, "--output", io, "--io"]
                invoke(runner, *args_io)
                invoke(runner, *args_io, "--replay")
                extra = json.loads((io / "report.json").read_bytes())
                if extra["kernel_sha256"] != link["image_sha256"] or len(extra["cases"]) != 16:
                    raise ValueError("incomplete additional IO workload")
                status["fresh_boots"] += 2 * len(extra["elf_sha256"])
                status["selected_nolibc_expressions"] += len(extra["cases"])
    if not args.replay_only and status["fresh_boots"] != status["committed_boots_replayed"]:
        raise ValueError("fresh coverage differs from the archived profile")
    (out / "result.json").write_text(json.dumps(status, indent=2, sort_keys=True) + "\n")
    print(json.dumps(status, sort_keys=True))


if __name__ == "__main__":
    main()
