#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run composed boot-owned identity, retained CHILDREN, terminal exit, and protection guests."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import sys
import time
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Guest qualification requires Python assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

import disk_init_initial_task_identity_runtime_provider_v1 as provider
import disk_init_initial_task_identity_v1_guest_sources as source
import disk_init_initial_task_identity_v1_guest_oracle as oracle
import disk_init_runtime_support as support
import test_disk_init_runtime as ordinary
from test_x86_virtio_blk_legacy import QEMU_SHA256, command, executable

SCHEMA = "heptakernel.disk-init-initial-task-identity-guest-qualification.v1"
identity, sha = provider.identity, support.sha


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result


def finite(raw):
    value = float(raw)
    assert math.isfinite(value)
    return value


def bad_constant(raw):
    raise ValueError("Non-finite JSON value: " + raw)


def load(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs,
                      parse_float=finite, parse_constant=bad_constant)


def normalized(value):
    return json.loads(json.dumps(value, sort_keys=True, allow_nan=False))


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def source_paths():
    selected = set(ordinary.source_paths())
    selected.update((Path(__file__).resolve(), Path(source.__file__).resolve(),
                     Path(oracle.__file__).resolve(), Path(provider.__file__).resolve()))
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_file() and path.is_relative_to(ROOT):
                selected.add(path)
    return sorted(selected)


def snapshot_sources(output):
    sources = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        row = identity(path)
        raw = path.read_bytes()
        assert sha(raw) == row["sha256"]
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(stat.S_IMODE(path.stat().st_mode))
        sources[name] = dict(original=row, saved=identity(target),
                             mode=stat.S_IMODE(path.stat().st_mode))
    return sources


def check_sources(sources):
    assert set(sources) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in sources.items():
        assert identity(ROOT / name) == row["original"]
        assert identity(row["saved"]["path"]) == row["saved"]
        assert stat.S_IMODE((ROOT / name).stat().st_mode) == row["mode"]
        assert stat.S_IMODE(Path(row["saved"]["path"]).stat().st_mode) == row["mode"]
        assert row["original"]["sha256"] == row["saved"]["sha256"]


def snapshots(output):
    result = []
    for path in sorted(output.rglob("*")):
        assert not path.is_symlink()
        if path.is_file() and path.name != "report.json":
            result.append(dict(identity(path), relative=str(path.relative_to(output)),
                               mode=stat.S_IMODE(path.stat().st_mode)))
    return result


def check_artifacts(output, rows):
    for row in rows:
        path = output / row["relative"]
        assert path.resolve() == Path(row["path"]).resolve()
        assert identity(path) == {k: row[k] for k in ("path", "bytes", "sha256")}
        assert stat.S_IMODE(path.stat().st_mode) == row["mode"]


def verify_machine(case, result, view, qemu):
    root = Path(result["output"])
    machine = result["machine"]
    assert result["program"] == result["fixture"]["program"]
    assert load(root / "machine.json") == machine
    launch = load(root / "launch.json")
    assert launch["dumps"] == {}
    assert all(machine[key] == value for key, value in launch.items() if key != "dumps")
    assert machine["returncode"] == 0 and not machine.get("error")
    assert machine["readonly_media"] is False and machine["image"] == view["executable"]["image"]
    assert result["frozen_monotonic_ns"] < result["program"]["created_monotonic_ns"] < machine["started_monotonic_ns"]
    assert machine["started_monotonic_ns"] < machine["stopped_monotonic_ns"] < machine["finished_monotonic_ns"]
    assert machine["timeout_seconds"] == 180
    assert identity(machine["cpu_registers_snapshot"]["path"]) == machine["cpu_registers_snapshot"]
    assert support.cpu_registers(Path(machine["cpu_registers_snapshot"]["path"]).read_bytes().decode()) == machine["cpu"]
    assert identity(qemu["path"]) == qemu
    sockets = [x for x in machine["command"] if x.startswith("socket,id=qmp,fd=")]
    assert len(sockets) == 1 and sockets[0].removeprefix("socket,id=qmp,fd=").isdigit()
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [qemu["path"], "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64",
        "-smp", "1", "-m", str(case["ram_mib"]) + "M", "-nodefaults", "-no-user-config",
        "-display", "none", "-serial", "none", "-no-reboot", "-kernel", view["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=result["fixture"]["image"],
            **{"node-name": "ext2-file", "read-only": False, "auto-read-only": False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
            **{"node-name": "ext2", "read-only": False, "auto-read-only": False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(root / "debug.log"),
        "-device", "isa-debugcon,iobase=0xe9,chardev=debug",
        "-chardev", sockets[0], "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(root / "hardware.log")]
    assert machine["command"] == expected, "exact observed QEMU command"
    for row in machine["dumps"].values():
        assert identity(row["file"]["path"]) == row["file"]



def cases(view, suite):
    page = view["identity_state"]["owner_address"]
    rows = []
    if suite in ("normal", "all"):
        rows += [
            dict(name="pc-identity-exit", kind="identity-and-children-exit", board="pc",
                 ram_mib=64, block_size=1024, variant="a"),
            dict(name="q35-identity-exit-group", kind="identity-and-children-exit", board="q35",
                 ram_mib=96, block_size=4096, variant="b"),
        ]
    if suite in ("protection", "all"):
        rows += [
            dict(name="pc-identity-page", kind="identity-page-protection", board="pc",
                 ram_mib=64, block_size=1024, variant="a", probe_address=page),
            dict(name="q35-identity-page", kind="identity-page-protection", board="q35",
                 ram_mib=96, block_size=4096, variant="b", probe_address=page),
        ]
    return rows


def run_case(output, case, qemu, view, frozen):
    assert type(frozen) is int and 0 < frozen < time.monotonic_ns()
    assert (view["schema"], view["provider"], view["status"], view["native_linked_object_count"]) == (
        provider.SCHEMA, provider.PROVIDER, "BUILT", 109)
    assert identity(view["executable"]["image"]["path"]) == view["executable"]["image"]
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA + ".case", status="FAIL", output=str(output),
        supplied_view_schema=view["schema"], supplied_provider=view["provider"],
        case=case, runtime_image=view["executable"]["image"],
        frozen_monotonic_ns=frozen, new_guest_executions=0)
    save(output / "report.json", result)
    try:
        program = source.user_program(output / "program", frozen, case["variant"],
                                      probe_address=case.get("probe_address"))
        oracle.validate_program(program)
        result["program"] = program
        fixture = support.make_disk(output / "fixture", program, case["block_size"], frozen)
        result["fixture"] = fixture
        save(output / "report.json", result)
        machine = support.run_machine(output, case["board"], case["ram_mib"], qemu, view, fixture)
        result.update(machine=machine, new_guest_executions=1)
        save(output / "report.json", result)
        observation = oracle.observe(view, fixture, machine)
        assert observation["kind"] == case["kind"]
        result["observations"] = normalized(observation)
        save(output / "observations.json", observation)
        verify_machine(case, normalized(result), view, identity(qemu))
        result.update(status="PASS")
        save(output / "report.json", result)
        return normalized(result)
    except BaseException as error:
        result["error"] = repr(error)
        save(output / "report.json", result)
        raise


def deny_execution():
    def audit(event, args):
        if event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "os.system",
                     "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty"):
            raise AssertionError("Saved identity guest replay forbids new execution: " + event)
    sys.addaudithook(audit)


def replay_cases(report, view):
    results = []
    for entry in report["results"]:
        assert identity(entry["report"]["path"]) == entry["report"]
        result = load(entry["report"]["path"])
        assert result["schema"] == SCHEMA + ".case" and result["status"] == "PASS"
        assert result["case"] == entry["case"] and result["runtime_image"] == view["executable"]["image"]
        assert result["supplied_view_schema"] == provider.SCHEMA and result["supplied_provider"] == provider.PROVIDER
        assert result["new_guest_executions"] == 1
        verify_machine(entry["case"], result, view, report["tools"]["qemu"])
        observation = normalized(oracle.observe(view, result["fixture"], result["machine"]))
        assert observation["kind"] == entry["case"]["kind"]
        assert observation == result["observations"] == load(Path(result["output"]) / "observations.json")
        results.append(dict(case=entry["case"], observation=observation))
    return results


def totals(rows):
    observations = [row["observation"] for row in rows]
    return dict(actual_guest_executions=len(rows),
        normal_guest_executions=sum(row["kind"] == "identity-and-children-exit" for row in observations),
        protection_fault_guest_executions=sum(row["kind"] == "identity-page-protection" for row in observations),
        actual_syscalls=sum(row["actual_syscalls"] for row in observations),
        completed_returns=sum(row["completed_returns"] for row in observations),
        actual_identity_syscalls=sum(row["actual_identity_syscalls"] for row in observations),
        actual_getrusage_syscalls=sum(row["actual_getrusage_syscalls"] for row in observations),
        actual_exit_syscalls=sum(row["actual_exit_syscalls"] for row in observations),
        actual_user_protection_faults=sum(row["protection_fault"] is not None for row in observations),
        full_user_code_stack_data_bytes_compared=sum(row["full_user_code_stack_data_bytes_compared"] for row in observations),
        complete_identity_page_bytes_compared=sum(row["complete_identity_page_bytes_compared"] for row in observations),
        full_intermediate_output_guard_bytes_compared=sum(row["full_intermediate_output_guard_bytes_compared"] for row in observations))


def negative_replay_controls(report, view):
    """Reject altered independent declarations and copied actual dump bytes."""
    normal = next((entry for entry in report["results"] if entry["case"]["kind"] == "identity-and-children-exit"), None)
    if normal is None:
        return dict(status="NOT_APPLICABLE", controls=0, new_execution=0)
    original = load(normal["report"]["path"])
    controls = []
    for name, mutate in [
        ("wrong-identity-user-argument", lambda row: row["fixture"]["program"]["plan"][0].update(rdi=1)),
        ("wrong-user-nonce", lambda row: row["fixture"]["program"].update(nonce=row["fixture"]["program"]["nonce"] ^ 1)),
        ("truncated-syscall-goal", lambda row: row["fixture"]["program"].update(actual_syscall_goal=16)),
        ("false-cr3", lambda row: row["machine"]["cpu"].update(cr3=row["machine"]["cpu"]["cr3"] + 4096)),
        ("false-identity-return", lambda row: row["observations"]["independent_records"][0].update(result=2)),
        ("false-exit-status", lambda row: row["observations"]["terminal_exit"].update(published_status=0)),
        ("unexpected-user-return-from-exit", lambda row: row["machine"].update(stopped_reason="user-owned-pause-loop")),
    ]:
        altered = normalized(original)
        mutate(altered)
        rejected = False
        try:
            actual = normalized(oracle.observe(view, altered["fixture"], altered["machine"]))
            assert actual == altered["observations"]
        except (AssertionError, KeyError, ValueError):
            rejected = True
        assert rejected, ("semantic corruption accepted", name)
        controls.append(dict(name=name, rejected=True))
    output = Path(report["output"]) / "semantic-replay-controls"
    symbols = view["physical_binding"]["symbols"]
    start, owner = symbols["__kernel_start"], view["identity_state"]["owner_address"]
    pde_offset = symbols["kernel_pd"] + 8 * (owner >> 21) - start
    byte_controls = [
        ("persistent-identity-magic", "kernel-memory", owner - start),
        ("persistent-current-tid", "kernel-memory", owner + 16 - start),
        ("identity-reserved-byte", "kernel-memory", owner + 208 - start),
        ("identity-page-padding", "kernel-memory", owner + 256 - start),
        ("actual-identity-return-register", "allocated-user-data0", 512 + 112),
        ("retained-child-output-byte", "allocated-user-data2", 9008 + 6 * 336 + 32 - 8192),
        ("retained-child-output-guard", "allocated-user-data2", 9008 + 6 * 336 - 8192),
        ("terminal-raw-frame-number", "kernel-memory", symbols["syscall_top"] - 160 + 112 - start),
        ("terminal-process-status", "kernel-memory", symbols["process_state"] + 8 - start),
        ("identity-page-user-leaf-bit", "kernel-memory", pde_offset),
    ]
    for name, dump_name, offset in byte_controls:
        altered = normalized(original)
        row = altered["machine"]["dumps"][dump_name]
        data = bytearray(Path(row["file"]["path"]).read_bytes())
        assert 0 <= offset < len(data)
        data[offset] ^= 4 if name == "identity-page-user-leaf-bit" else 1
        path = output / (name + ".bin")
        if path.exists():
            assert path.read_bytes() == data
        else:
            output.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        row["file"] = identity(path)
        rejected = False
        try:
            oracle.observe(view, altered["fixture"], altered["machine"])
        except (AssertionError, KeyError, ValueError):
            rejected = True
        assert rejected, ("actual byte corruption accepted", name)
        controls.append(dict(name=name, rejected=True, independently_mutated_copy=identity(path),
                             original_dump=original["machine"]["dumps"][dump_name]["file"], byte_offset=offset))
    assert len(controls) == 17
    return dict(status="PASS", controls=len(controls), results=controls, new_execution=0,
                original_raw_files_modified=False)


def validate_saved_views(report):
    assert identity(report["provider_view"]["path"]) == report["provider_view"]
    assert identity(report["retained_provider_view"]["path"]) == report["retained_provider_view"]
    view, baseline = load(report["provider_view"]["path"]), load(report["retained_provider_view"]["path"])
    assert (view["schema"], view["provider"], view["native_linked_object_count"]) == (provider.SCHEMA, provider.PROVIDER, 109)
    assert baseline["schema"] == provider.predecessor.SCHEMA and baseline["native_linked_object_count"] == 108
    for subject in (view, baseline):
        for receipt in (subject["source_report"], subject["executable"]["image"], subject["executable"]["linked"]):
            assert identity(receipt["path"]) == receipt
    assert view["source_report"] == report["build_report"]
    assert view["executable"]["image"] == report["runtime_image"]
    assert view["execution_clock"] == baseline["execution_clock"]
    bare = [{k: v for k, v in subject.items() if k != "execution_clock"} for subject in (view, baseline)]
    clock, receipt = provider.read_execution_clock(report["execution_clock"]["path"], *bare, live=False)
    assert receipt == report["execution_clock"]
    assert view["execution_clock"] == dict(receipt=receipt, record=clock)
    assert provider.execution_freeze(view) == provider.execution_freeze(baseline)
    return view, baseline


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), results=[],
        selected_suite=args.suite, newly_executed_hia_compilers=0,
        original24_repeated_here=False, retained108_guest_credit_transferred=False,
        full_linux_acceptance="HOLD", no_default_runtime_switch=True,
        self_thread_accounting_produced=False, timer_used_as_cpu_accounting=False,
        build_report=identity(args.build_report), execution_clock=identity(args.execution_clock))
    save(output / "report.json", report)
    try:
        view, baseline = provider.execution_views(args.build_report, args.execution_clock, live=True)
        assert view["native_linked_object_count"] == 109 and baseline["native_linked_object_count"] == 108
        provider.require_live_execution(view)
        report["provider"] = provider.PROVIDER
        save(output / "provider-view.json", view)
        save(output / "retained108-provider-view.json", baseline)
        report["provider_view"] = identity(output / "provider-view.json")
        report["retained_provider_view"] = identity(output / "retained108-provider-view.json")
        report["runtime_image"] = view["executable"]["image"]
        report["sources"] = snapshot_sources(output)
        tools = {name: identity(executable(name)) for name in ("as", "ld", "objdump")}
        tools.update(python=identity(Path(sys.executable).resolve()),
                     qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        for name in ("mke2fs", "debugfs", "e2fsck"):
            tools[name] = identity(support.fixtures.executable(name))
        assert tools["qemu_binary"]["sha256"] == QEMU_SHA256
        commands = []
        assert "10.0.13" in command(output, "qemu-version", [args.qemu, "--version"], commands).decode()
        report.update(tools=tools, commands=commands, preflight_verified_monotonic_ns=time.monotonic_ns())
        frozen = time.monotonic_ns()
        assert frozen > provider.execution_freeze(view)
        report["all_inputs_frozen_monotonic_ns"] = frozen
        report["planned_cases"] = cases(view, args.suite)
        save(output / "report.json", report)
        for case in report["planned_cases"]:
            result = run_case(output / case["name"], case, args.qemu, view, frozen)
            report["results"].append(dict(case=case, report=identity(Path(result["output"]) / "report.json")))
            save(output / "report.json", report)
        check_sources(report["sources"])
        assert identity(args.build_report) == report["build_report"]
        assert identity(args.execution_clock) == report["execution_clock"]
        for row in tools.values():
            assert identity(row["path"]) == row
        checked_view, checked_baseline = validate_saved_views(report)
        assert checked_view == view and checked_baseline == baseline
        deny_execution()
        replayed = replay_cases(report, view)
        counts = totals(replayed)
        if args.suite == "all":
            assert counts["actual_guest_executions"] == 4
            assert counts["actual_syscalls"] == 34 and counts["completed_returns"] == 32
            assert counts["actual_identity_syscalls"] == 22 and counts["actual_getrusage_syscalls"] == 10
            assert counts["actual_exit_syscalls"] == 2 and counts["actual_user_protection_faults"] == 2
            assert counts["complete_identity_page_bytes_compared"] == 16384
        controls = negative_replay_controls(report, view)
        save(output / "semantic-replay.json", dict(status="PASS", counts=counts,
            new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
            all_subprocess_creation_forbidden=True, results=replayed, negative_controls=controls))
        report.update(status="PASS", counts=counts, new_guest_executions=len(report["results"]),
            semantic_replay=identity(output / "semantic-replay.json"),
            saved_byte_oracle_replayed=True, semantic_negative_controls=controls["controls"],
            initial_task_identity_and_retained_children_qualified=args.suite in ("normal", "all"),
            identity_page_actual_user_protection_qualified=args.suite in ("protection", "all"))
        report["artifacts"] = snapshots(output)
        save(output / "report.json", report)
        return report
    except BaseException as error:
        report["error"] = repr(error)
        save(output / "report.json", report)
        raise


def replay(path):
    report = load(path)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    assert output / "report.json" == Path(path).resolve()
    check_sources(report["sources"])
    check_artifacts(output, report["artifacts"])
    for row in report["tools"].values():
        assert identity(row["path"]) == row
    assert identity(report["build_report"]["path"]) == report["build_report"]
    assert identity(report["execution_clock"]["path"]) == report["execution_clock"]
    view, baseline = validate_saved_views(report)
    assert provider.execution_freeze(view) < report["preflight_verified_monotonic_ns"] < report["all_inputs_frozen_monotonic_ns"]
    assert report["planned_cases"] == cases(view, report["selected_suite"])
    assert [entry["case"] for entry in report["results"]] == report["planned_cases"]
    assert report["new_guest_executions"] == len(report["results"])
    assert report["newly_executed_hia_compilers"] == 0
    assert report["provider"] == provider.PROVIDER and report["full_linux_acceptance"] == "HOLD"
    for flag in ("original24_repeated_here", "retained108_guest_credit_transferred",
                 "self_thread_accounting_produced", "timer_used_as_cpu_accounting"):
        assert report[flag] is False
    assert report["no_default_runtime_switch"] is True
    deny_execution()
    rows = replay_cases(report, view)
    assert totals(rows) == report["counts"]
    controls = negative_replay_controls(report, view)
    assert controls["controls"] == report["semantic_negative_controls"]
    recorded_replay = load(report["semantic_replay"]["path"])
    assert identity(report["semantic_replay"]["path"]) == report["semantic_replay"]
    assert recorded_replay == dict(status="PASS", counts=report["counts"],
        new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
        all_subprocess_creation_forbidden=True, results=rows, negative_controls=controls)
    return dict(schema=SCHEMA + ".saved-replay", status="PASS", counts=report["counts"],
        new_guest_executions=0, new_compiler_invocations=0, new_native_subject_calls=0,
        all_subprocess_creation_forbidden=True, semantic_negative_controls=controls,
        strict_native_graph_rebuilt=False, saved_production_provider_binding_retained=True,
        both_original_provider_views_and_execution_clock_rebound=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--execution-clock", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--suite", choices=("normal", "protection", "all"), default="all")
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        assert not any((args.build_report, args.execution_clock, args.qemu, args.qemu_binary, args.output))
        result = replay(args.replay.resolve())
    else:
        assert all((args.build_report, args.execution_clock, args.qemu, args.qemu_binary, args.output))
        for name in ("build_report", "execution_clock", "qemu", "qemu_binary"):
            setattr(args, name, getattr(args, name).resolve())
        result = run(args)
    print(json.dumps({key: result[key] for key in ("schema", "status", "counts")}, sort_keys=True))


if __name__ == "__main__":
    main()
