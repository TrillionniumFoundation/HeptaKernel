#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the saved desktop campaign. Does not compile, load or execute targets."""
from pathlib import Path, PurePosixPath
import hashlib
import itertools
import json
import tarfile

ROOT = Path(__file__).resolve().parent
COMMIT = "f566310237b33cd01d6ddc125eb9d18bac403430"
CORE = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
QEMU = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_json(name):
    return json.loads((ROOT / name).read_text())

def main():
    summary = read_json("summary.json")
    prior = read_json("archive-readback.json")
    manifest = read_json("manifest.json")["files"]
    expected = {row["path"]: row for row in manifest}
    require(len(expected) == len(manifest), "duplicate manifest path")
    archive = ROOT / "raw-evidence.tar.xz"
    require(archive.stat().st_size == prior["archive_bytes"], "archive size")
    require(digest(archive.read_bytes()) == prior["archive_sha256"], "archive digest")
    saved, seen = {}, set()
    with tarfile.open(archive, "r:xz") as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            require(member.isfile() and not path.is_absolute()
                    and ".." not in path.parts, "non-regular or unsafe archive member")
            require(member.name in expected and member.name not in seen, "archive membership")
            row = expected[member.name]
            data = stream.extractfile(member).read()
            require(len(data) == row["bytes"]
                    and digest(data) == row["sha256"]
                    and member.mode == row["mode"], "archive bytes/mode: " + member.name)
            if member.name.startswith("campaign/") or (
                member.name.startswith("build/") and member.name.count("/") == 1
                and member.name.endswith(".json")
            ):
                saved[member.name] = data
            seen.add(member.name)
    require(seen == set(expected) and len(seen) == prior["files"], "incomplete archive")
    require(sum(row["bytes"] for row in manifest) == prior["uncompressed_file_bytes"],
            "uncompressed byte total")
    def captured(name):
        return json.loads(saved[name])
    require(captured("campaign/summary.json") == summary, "external summary differs")
    receipt = captured("campaign/process-receipt.json")
    require(receipt["state"] == "succeeded" and receipt["exit_code"] == 0
            and receipt["output_complete"] and receipt["output_durable"]
            and receipt["terminal_publication_confirmed"] and not receipt["timed_out"],
            "campaign terminal receipt")
    complete = captured("campaign/completion.json")
    require(complete["status"] == "PASS" and complete["commit"] == COMMIT
            and complete["git_status"] == "", "completion identity")
    commands = captured("campaign/command-results.json")
    require(len(commands) == 2 and all(row["returncode"] == 0 for row in commands),
            "original Make return codes")
    require(commands[0]["command"][-2:] ==
            ["test-vfs-exec-image-native", "test-guest-file-exec-paging-mode"]
            and commands[1]["command"][-1] == "test-guest-open-otrunc-native-entry",
            "original Make targets")
    preflight = captured("campaign/preflight.json")
    require(preflight["commit"] == COMMIT and preflight["clean"], "source preflight")
    require(expected["toolchains/core/native-compiler-rebuilt-2"]["sha256"] == CORE
            == preflight["core"]["sha256"], "core compiler pin")
    identity = preflight["kernel_validation"]
    for name, value in identity["artifacts"].items():
        require(expected["toolchains/kernel/" + name]["sha256"] == value,
                "kernel artifact pin: " + name)
    require(expected["toolchains/kernel/report.json"]["sha256"] ==
            identity["qualification_report_sha256"], "kernel qualification report")
    require(expected["source-inputs/compatibility/hia-kernel-toolchain-lock.json"]["sha256"]
            == identity["lock_sha256"], "kernel lock")
    require(expected["qemu-inputs/isolated-run-qemu"]["sha256"]
            == preflight["qemu_launcher"]["sha256"], "QEMU launcher")
    require(preflight["qemu_binary"]["sha256"] == QEMU, "underlying QEMU pin")
    reports = {}
    for name, value in summary["reports"].items():
        raw = saved["build/" + name]
        require(digest(raw) == value, "report binding: " + name)
        require((ROOT / "reports" / name).read_bytes() == raw, "review report copy: " + name)
        reports[name] = json.loads(raw)
        require(reports[name]["status"] == "PASS"
                and reports[name]["full_linux_acceptance"] == "HOLD", "report status/scope")
    native = reports["vfs-exec-image-native.json"]
    ordinary = reports["guest-file-exec-validation.json"]
    paging = reports["file-exec-paging-mode-report.json"]
    otrunc = reports["guest-open-otrunc-report.json"]
    require(native["native_checks"] == 1685 and native["kernel_compiler"] == identity,
            "native checks and compiler")
    require(ordinary["runs"] == len(ordinary["observations"]) == 18,
            "ordinary guest matrix")
    require(paging["runs"] == len(paging["cases"]) == 16 and paging["compiler"] == identity,
            "paging matrix")
    rows = paging["cases"]
    actual = {(row["case"], row["subject"], row["machine"]) for row in rows}
    wanted = set(itertools.product(
        ("four-level", "write-protection-off", "pcid-zero", "global-pages-enabled"),
        ("current", "historical"), ("pc", "q35")))
    require(actual == wanted and all(row["status"] == "PASS" for row in rows),
            "paging subject/machine coverage")
    require(sum(row["historical_counterexample"] for row in rows) ==
            paging["historical_wrong_mode_publications"] == 4, "historical controls")
    require(sum(row["subject"] == "current"
                and row["case"] in ("write-protection-off", "pcid-zero") for row in rows) ==
            paging["refused_then_successful_retries"] == 4, "current refusal/retry coverage")
    for path, value in paging["source_inputs"].items():
        name = path if path.startswith("build/") else "source-inputs/" + path
        require(name in expected and expected[name]["sha256"] == value,
                "paging input binding: " + path)
    require(paging["qemu_identity"][preflight["qemu_launcher"]["path"]] ==
            preflight["qemu_launcher"]["sha256"]
            and paging["qemu_identity"][preflight["qemu_binary"]["path"]] == QEMU,
            "paging execution QEMU identities")
    runs = otrunc["qemu_runs"]
    require(len(runs) == len({(row["case"], row["machine"]) for row in runs}) == 22,
            "O_TRUNC guest matrix")
    require(sum(row["case"] != "ok" for row in runs) == 20
            and all(row["exit_code"] == (45 if row["case"] == "ok" else 35) for row in runs),
            "O_TRUNC expected controls and exits")
    require(otrunc["guest_syscall_sites"] == 89
            and otrunc["native_objects_bound_per_image"] == 35, "O_TRUNC object/syscall scope")
    linux_exec = reports["guest-file-exec-linux-oracle.json"]
    linux_open = reports["guest-open-otrunc-linux-oracle.json"]
    require(linux_exec["actual_execve_entered_identical_elf"]
            and linux_exec["matching_raw_prefix_calls"] == len(linux_exec["prefix"]) == 23
            and linux_exec["file_bytes"] == 3089 and linux_exec["program_exit_status"] == 0,
            "Linux actual execve oracle")
    require(linux_open["raw_syscall_calls"] == linux_open["matching_raw_syscall_calls"] ==
            len(linux_open["history"]) == 89, "Linux O_TRUNC oracle")
    require(summary["source_commit"] == COMMIT and summary["total_qemu_runs"] == 56
            and summary["full_linux_acceptance"] == "HOLD"
            and not summary["all_target_code_hia"]
            and summary["hosted_file_exec_campaign"] == "NOT_EXECUTED_BY_THIS_DESKTOP_CAMPAIGN",
            "desktop-only campaign scope")
    print(json.dumps({
        "status": "PASS", "archive_members": len(seen),
        "archive_sha256": prior["archive_sha256"], "native_checks_reconciled": 1685,
        "saved_guest_runs_reconciled": 56, "linux_execve_prefix_calls": 23,
        "linux_otrunc_calls": 89, "compiler_invocations": 0, "qemu_invocations": 0,
        "target_calls": 0, "verification": "saved bytes, modes, report bindings and recorded matrix"
    }, sort_keys=True))

if __name__ == "__main__":
    main()
