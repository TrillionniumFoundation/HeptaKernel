#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native restore-frame terminal handoff and the complete frozen v4 lifecycle."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_owner_terminal_restore_build_v5 as builder

SCHEMA = "heptakernel.owner-terminal-native-restore.v5"
CLOCK = {"kind": "tcg-instruction-count", "shift": 3, "align": False, "sleep": False}
require, identity, read, write = builder.require, builder.identity, builder.read, builder.write


def command(machine, image, qemu, folder, points, fd):
    evidence = builder.MODULES["x86_owner_terminal_restore_evidence_v5"]
    return [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "64M", "-accel", "tcg",
        "-icount", "shift=3,align=off,sleep=off",
        "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-nodefaults", "-no-user-config",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(folder / "debug.log"),
        "-global", "isa-debugcon.iobase=0xe9", "-kernel", image,
        "-chardev", "socket,id=qmp,fd=" + str(fd), "-mon", "chardev=qmp,mode=control", "-S",
        "-d", "int,exec,cpu,nochain", "-dfilter", evidence.filter_spec(points), "-D", str(folder / "hardware.log")]


def run_machine(machine, built, tools, folder, timeout):
    original = builder.MODULES["test_x86_owner_current_frame_qemu"]
    trace = builder.MODULES["x86_owner_current_frame_guest_evidence"]
    folder.mkdir()
    symbols, points = built["binding"]["symbols"], built["binding"]["points"]
    parent, child = socket.socketpair()
    process = monitor = None
    stdout, stderr = (folder / "qemu.stdout").open("wb"), (folder / "qemu.stderr").open("wb")
    fd = child.fileno()
    argv = command(machine, built["image"]["path"], tools["qemu"]["path"], folder, points, fd)
    launch = dict(machine=machine, command=argv, qmp_fd=fd, started_monotonic_ns=time.monotonic_ns(),
                  timeout_seconds=timeout, image=built["image"], points=points)
    write(folder / "launch.json", launch)
    result = dict(launch=identity(folder / "launch.json"), snapshots=[], poll_commands=[],
                  **{k: launch[k] for k in ("machine", "command", "started_monotonic_ns", "timeout_seconds")})
    try:
        process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, pass_fds=(fd,))
        child.close()
        monitor = original.QMP(parent, folder / "qmp.jsonl", folder / "qmp-wire.jsonl")
        monitor.command("stop")
        monitor.command("cont")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            require(process.poll() is None, "Terminal guest exited unexpectedly")
            debug = (folder / "debug.log").read_bytes() if (folder / "debug.log").exists() else b""
            require(debug in (b"", b"T"), "Terminal guest reported a failure: " + repr(debug))
            if debug == b"T":
                break
            time.sleep(0.01)
        else:
            raise ValueError("Terminal guest did not reach its completion before the deadline")
        # The completion byte precedes HLT by one instruction. Give that genuine
        # instruction an ordinary execution slice before stopping for observation.
        time.sleep(0.01)
        monitor.command("stop")
        cpu = monitor.human("info registers")
        status = monitor.command("query-status")
        pic = monitor.human("info pic")
        require(status["running"] is False and status["status"] == "paused", "Terminal VM did not stop")
        snapshot = dict(cpu_text=cpu, cpu=trace.cpu_state(cpu), pic_text=pic,
                        stopped_monotonic_ns=time.monotonic_ns(), dumps=[])
        for name, address, size in (("image", symbols["__kernel_start"], symbols["__bss_start"] - symbols["__kernel_start"]),
                                    ("bss", symbols["__bss_start"], symbols["__bss_end"] - symbols["__bss_start"])):
            snapshot["dumps"].append(monitor.dump(address, size, folder / (name + ".bin"), name))
        result["snapshots"].append(snapshot)
        monitor.command("quit")
        result["returncode"] = process.wait(timeout=10)
        require(result["returncode"] == 0, "Terminal QEMU quit failed")
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        result["process_returncode"] = process.returncode if process else None
        if monitor:
            monitor.close()
        else:
            parent.close()
        child.close()
        stdout.close()
        stderr.close()
        result["finished_monotonic_ns"] = time.monotonic_ns()
        for key, name in (("qmp_journal", "qmp.jsonl"), ("qmp_wire", "qmp-wire.jsonl"), ("hardware_log", "hardware.log"),
                          ("stdout", "qemu.stdout"), ("stderr", "qemu.stderr"), ("debug", "debug.log")):
            if (folder / name).is_file():
                result[key] = identity(folder / name)
        write(folder / "machine.json", result)
    return result


def verify_machine(machine, built, tools):
    protocol = builder.MODULES["runtime103_qmp_binding"]
    trace = builder.MODULES["x86_owner_current_frame_guest_evidence"]
    evidence = builder.MODULES["x86_owner_terminal_restore_evidence_v5"]
    required = {"launch", "snapshots", "poll_commands", "machine", "command", "started_monotonic_ns", "timeout_seconds",
        "returncode", "process_returncode", "finished_monotonic_ns", "qmp_journal", "qmp_wire", "hardware_log",
        "stdout", "stderr", "debug"}
    require(type(machine) is dict and set(machine) == required, "Terminal machine record inventory differs")
    launch = protocol.strict_json(read(machine["launch"]))
    require(set(launch) == {"machine", "command", "qmp_fd", "started_monotonic_ns", "timeout_seconds", "image", "points"},
            "Terminal launch inventory differs")
    folder = Path(machine["launch"]["path"]).parent
    require(protocol.strict_json((folder / "machine.json").read_bytes()) == machine, "Terminal saved machine differs")
    require(type(launch["qmp_fd"]) is int and launch["qmp_fd"] >= 3 and
        launch["image"] == built["image"] and launch["points"] == built["binding"]["points"] and
        machine["machine"] in ("pc", "q35") and machine["returncode"] == machine["process_returncode"] == 0 and
        0 < machine["timeout_seconds"] <= 180 and machine["poll_commands"] == [] and
        all(machine[k] == launch[k] for k in ("machine", "command", "started_monotonic_ns", "timeout_seconds")),
        "Terminal command inputs or process completion differs")
    require(machine["command"] == command(machine["machine"], built["image"]["path"], tools["qemu"]["path"], folder,
                                         built["binding"]["points"], launch["qmp_fd"]), "Terminal actual QEMU command differs")
    require(not read(machine["stdout"]) and not read(machine["stderr"]) and read(machine["debug"]) == b"T",
            "Terminal process diagnostics differ")
    require(len(machine["snapshots"]) == 1, "Terminal final snapshot count differs")
    snapshot = machine["snapshots"][0]
    qmp = trace.qmp_binding(machine)
    cpu = trace.cpu_state(snapshot["cpu_text"])
    executed = evidence.execution(read(machine["hardware_log"]), built["binding"]["points"], built["binding"]["symbols"], cpu, built["binding"]["internal_calls"])
    physical = evidence.physical(snapshot, built["binding"], executed["irq"]["hardware"], executed["native_restore_handoff"])
    require(executed["quiesce_expected_count"] == physical["source_quiesce_contexts"][0]["initial_count"],
            "Actual native quiesce count differs from physical timer observation")
    return dict(status="PASS", machine=machine["machine"], qmp=qmp, execution=executed, physical=physical,
                actual_guest_executions=1, actual_terminal_releases=1, actual_dirty_admission_refusals=1,
                actual_stale_release_refusals=1, actual_native_source_quiesces=1, actual_source_quiesce_refusals=1,
                actual_native_route_detachments=1, actual_route_detach_refusals=1,
                actual_native_sidt_stores=4, actual_scratch_alias_refusals=1, actual_idtr_mismatch_refusals=1,
                actual_terminal_native_restore_handoffs=1, permanent_old_call_return_records=2,
                physical_reclamation_claimed=False)


def census(output):
    result = {}
    for path in sorted(output.rglob("*")):
        if path == output / "report.json" or path.is_dir():
            continue
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "Terminal evidence is not a unique regular file")
        result[str(path.relative_to(output))] = identity(path)
    return result


def source_inputs(repository):
    result = builder.sources(repository)
    result[str(Path(__file__).resolve())] = identity(__file__)
    return result


def qualified_qemu(path):
    path = Path(path).resolve()
    roles = builder.MODULES["verify_owner_qemu_runtime_roles"].verify(path, expected_root=path.parent)
    qualified = builder.MODULES["runtime103_qmp_binding"].strict_json(read(roles["report"]))
    return qualified, roles


def verify(report, repository):
    protocol = builder.MODULES["runtime103_qmp_binding"]
    if isinstance(report, (str, Path)):
        report = protocol.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and
        report["virtual_clock"] == CLOCK and
        report["full_linux_acceptance"] == "HOLD" and report["production_default_changed"] is False and
        report["physical_reclamation_claimed"] is False and report["complete_runtime_stack_qualified"] is False and
        report["interrupt_scope"] == "fixed one BSP; two permanent integer contexts; nonreturning terminal", "Terminal report scope differs")
    require(report["source_inputs"] == source_inputs(repository), "Terminal source inventory changed")
    for row in report["source_inputs"].values():
        read(row)
    require(set(report["frozen_source_copies"]) == set(report["source_inputs"]), "Terminal frozen source universe differs")
    for path, row in report["frozen_source_copies"].items():
        require(read(row) == read(report["source_inputs"][path]), "Terminal frozen source bytes differ")
    require(set(report["tools"]) == {"cc", "ld", "objcopy", "objdump", "python", "qemu", "qemu_binary"},
            "Terminal tool inventory differs")
    for row in report["tools"].values():
        read(row)
    read(report["qemu_qualification"])
    qualified, roles = qualified_qemu(report["qemu_qualification"]["path"])
    require(report["qemu_role_readback"] == roles, "Terminal QEMU role qualification readback differs")
    require(report["tools"]["qemu"] == qualified["wrapper"] and report["tools"]["qemu_binary"] == qualified["binary"],
            "Terminal QEMU qualification binding differs")
    builder.verify_build(report["build"], repository, report["tools"])
    require(report["artifact_files"] == census(Path(report["output"])), "Terminal complete artifact inventory differs")
    require([row["machine"] for row in report["machines"]] == ["pc", "q35"], "Complete terminal PC/Q35 matrix differs")
    observed = [verify_machine(row, report["build"], report["tools"]) for row in report["machines"]]
    require(observed == report["observations"], "Terminal saved observations differ")
    return dict(status="PASS", original_guest_boots=2, original_hardware_irqs=16,
        original_terminal_native_releases=2, original_stale_release_refusals=2,
        original_integrated_export_calls=6, original_dirty_admission_refusals=2,
        original_retained_release_quiet_body_calls=10, original_detach_quiet_body_calls=8,
        original_native_quiet_body_calls=18,
        original_native_source_quiesces=2, original_source_quiesce_refusals=2,
        original_native_route_detachments=2, original_route_detach_refusals=2,
        original_native_sidt_stores=8, original_native_idtr_admission_calls=10,
        original_scratch_alias_refusals=2, original_idtr_mismatch_refusals=2,
        original_terminal_native_restore_handoffs=2, original_permanent_old_call_return_records=4,
        guest_executions_added=0, native_target_executions_added=0,
        physical_reclamation_claimed=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--support-root", type=Path)
    parser.add_argument("--owner-report", type=Path)
    parser.add_argument("--rf-compiler-dir", type=Path)
    parser.add_argument("--idtr-report", type=Path)
    parser.add_argument("--qemu-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args()
    repository = args.repository.resolve()
    builder.configure(repository, args.support_root)
    if args.verify_report:
        require(not any((args.owner_report, args.rf_compiler_dir, args.idtr_report, args.qemu_report, args.output)),
                "Saved terminal replay conflicts with producer inputs")
        print(json.dumps(verify(args.verify_report, repository), sort_keys=True))
        return
    require(all((args.owner_report, args.rf_compiler_dir, args.idtr_report, args.qemu_report, args.output)) and
            0 < args.timeout <= 180, "Complete owner/RF/native-IDTR/QEMU qualifications and a fresh output are required")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(out), repository=str(repository),
        virtual_clock=CLOCK,
        full_linux_acceptance="HOLD", production_default_changed=False, physical_reclamation_claimed=False,
        complete_runtime_stack_qualified=False,
        interrupt_scope="fixed one BSP; two permanent integer contexts; nonreturning terminal")
    try:
        qualified, roles = qualified_qemu(args.qemu_report)
        tools = {n: identity(shutil.which(n)) for n in ("cc", "ld", "objcopy", "objdump")}
        tools.update(python=identity(sys.executable), qemu=qualified["wrapper"], qemu_binary=qualified["binary"])
        result.update(tools=tools, qemu_qualification=identity(args.qemu_report), qemu_role_readback=roles,
                      source_inputs=source_inputs(repository))
        copies = out / "inputs"
        copies.mkdir()
        result["frozen_source_copies"] = {}
        for index, (path, row) in enumerate(sorted(result["source_inputs"].items())):
            saved = copies / ("%03d-" % index + Path(path).name)
            saved.write_bytes(read(row))
            result["frozen_source_copies"][path] = identity(saved)
        result["build"] = builder.build(repository, args.owner_report.resolve(), args.rf_compiler_dir.resolve(),
                                         args.idtr_report.resolve(), out, tools)
        write(out / "build.json", result["build"])
        builder.verify_build(result["build"], repository, tools)
        result["machines"], result["observations"] = [], []
        for machine in ("pc", "q35"):
            try:
                row = run_machine(machine, result["build"], tools, out / machine, args.timeout)
            except BaseException:
                retained = out / machine / "machine.json"
                if retained.is_file():
                    result["machines"].append(builder.MODULES["runtime103_qmp_binding"].strict_json(retained.read_bytes()))
                    result["failed_machine_artifact"] = identity(retained)
                raise
            result["machines"].append(row)
            result["observations"].append(verify_machine(row, result["build"], tools))
            print(machine + " terminal release PASS", flush=True)
        result["artifact_files"] = census(out)
        result["status"] = "PASS"
        result["saved_replay"] = verify(result, repository)
        print(json.dumps(result["saved_replay"], sort_keys=True))
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        if result["status"] != "PASS":
            try:
                result["artifact_files"] = census(out)
            except BaseException as error:
                result["artifact_census_error"] = repr(error)
        write(out / "report.json", result)


if __name__ == "__main__":
    main()
