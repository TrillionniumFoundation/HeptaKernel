#!/usr/bin/env python3
"""Run new no-child syscall98 and CPL3 workspace protections on runtime108.

The production CLI accepts only the strict production provider. Controlled
full-width failure images use run_case only after their separate validator;
they cannot pass this CLI's production qualification.
"""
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

import disk_init_getrusage_nochild_runtime_provider_v1 as provider
import disk_init_getrusage_nochild_v1_guest_sources as source
import disk_init_getrusage_nochild_v1_guest_oracle as oracle
import disk_init_runtime_support as support
import test_disk_init_runtime as ordinary
from test_x86_virtio_blk_legacy import QEMU_SHA256, command, executable

SCHEMA = "heptakernel.disk-init-getrusage-nochild-guest-qualification.v1"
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
    first = view["separate_workspace_binding"]["old_kernel_end"]
    rows = []
    if suite in ("normal", "all"):
        rows += [
            dict(name="pc-nochild", kind="normal", board="pc", ram_mib=64, block_size=1024, variant="a"),
            dict(name="q35-nochild", kind="normal", board="q35", ram_mib=96, block_size=4096, variant="b"),
        ]
    if suite in ("protection", "all"):
        rows += [
            dict(name="pc-workspace-page0", kind="workspace-protection", board="pc", ram_mib=64,
                 block_size=1024, variant="a", probe_address=first),
            dict(name="q35-workspace-page1", kind="workspace-protection", board="q35", ram_mib=96,
                 block_size=4096, variant="b", probe_address=first + 4096),
        ]
    return rows


def run_case(output, case, qemu, view, frozen):
    """Shared transport; a control caller must independently validate its view."""
    assert type(frozen) is int and 0 < frozen < time.monotonic_ns()
    controlled = case.get("fatal_status") is not None
    assert view["native_linked_object_count"] == 108
    if controlled:
        assert (view["schema"], view["provider"], view["status"]) == (
            "heptakernel.disk-init-getrusage-nochild-runtime-control.v1",
            "getrusage-nochild-runtime108-control", "CONTROL_BUILT")
        assert (case["fatal_role"], case["fatal_status"]) in (
            ("selector", (1 << 32) + 1), ("handler", 1 << 32), ("handler", (1 << 32) + 16))
    else:
        assert (view["schema"], view["provider"], view["status"]) == (
            "heptakernel.disk-init-getrusage-nochild-runtime-provider.v1",
            "getrusage-nochild-runtime108", "BUILT")
    assert identity(view["executable"]["image"]["path"]) == view["executable"]["image"]
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA + ".case", status="FAIL", output=str(output),
        controlled_nonproduction_image=controlled,
        supplied_view_schema=view["schema"], supplied_provider=view["provider"],
        case=case, runtime_image=view["executable"]["image"],
        frozen_monotonic_ns=frozen, new_guest_executions=0,
        fatal_status=case.get("fatal_status"), fatal_role=case.get("fatal_role"))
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
        observation = oracle.observe(view, fixture, machine,
            fatal_status=case.get("fatal_status"), fatal_role=case.get("fatal_role"))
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
            raise AssertionError("Saved guest replay forbids new execution: " + event)
    sys.addaudithook(audit)


def replay_cases(report, view):
    results = []
    for entry in report["results"]:
        assert identity(entry["report"]["path"]) == entry["report"]
        result = load(entry["report"]["path"])
        assert result["status"] == "PASS" and result["case"] == entry["case"]
        assert result["runtime_image"] == view["executable"]["image"]
        assert result["new_guest_executions"] == 1
        verify_machine(entry["case"], result, view, report["tools"]["qemu"])
        observation = normalized(oracle.observe(view, result["fixture"], result["machine"],
            fatal_status=result["fatal_status"], fatal_role=result["fatal_role"]))
        assert observation == result["observations"] == load(Path(result["output"]) / "observations.json")
        results.append(dict(case=entry["case"], observation=observation))
    return results


def totals(rows):
    observations = [row["observation"] for row in rows]
    return dict(actual_guest_executions=len(rows),
        normal_guest_executions=sum(row["kind"] == "normal" for row in observations),
        protection_fault_guest_executions=sum(row["kind"] == "workspace-protection" for row in observations),
        actual_syscalls=sum(row["actual_syscalls"] for row in observations),
        completed_returns=sum(row["completed_returns"] for row in observations),
        creation_refusals=sum(row["actual_creation_refusals"] for row in observations),
        actual_user_protection_faults=sum(row["protection_fault"] is not None for row in observations),
        full_user_code_stack_data_bytes_compared=sum(row["full_user_code_stack_data_bytes_compared"] for row in observations),
        full_intermediate_output_guard_bytes_compared=sum(row["full_intermediate_output_guard_bytes_compared"] for row in observations))


def negative_replay_controls(report, view):
    """Reject wrong declarations/byte semantics without changing raw evidence."""
    normal = next((entry for entry in report["results"] if entry["case"]["kind"] == "normal"), None)
    if normal is None:
        return dict(status="NOT_APPLICABLE", controls=0, new_execution=0)
    original = load(normal["report"]["path"])
    controls = []
    for name, mutate in [
        ("wrong-child-selector", lambda row: row["fixture"]["program"]["plan"][4].update(rdi=0)),
        ("wrong-user-nonce", lambda row: row["fixture"]["program"].update(nonce=row["fixture"]["program"]["nonce"] ^ 1)),
        ("truncated-syscall-goal", lambda row: row["fixture"]["program"].update(actual_syscall_goal=16)),
        ("false-cr3", lambda row: row["machine"]["cpu"].update(cr3=row["machine"]["cpu"]["cr3"] + 4096)),
        ("wrong-kernel-supervisor-page", lambda row: row["machine"]["cpu"].update(cr2=1)),
        ("false-last-user-return", lambda row: row["observations"]["independent_records"][-1].update(result=1)),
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
    workspace = view["separate_workspace_binding"]["old_kernel_end"]
    pde_offset = symbols["kernel_pd"] + 8 * (workspace >> 21) - symbols["__kernel_start"]
    byte_controls = [
        ("child-output-byte", "allocated-user-data2", 64),
        ("child-output-guard", "allocated-user-data2", 32),
        ("actual-return-register", "allocated-user-data0", 512 + 4 * 160 + 112),
        ("accepted-partial-prefix", "allocated-user-data3", 9008 + 13 * 336 + 208 + 64 - 12288),
        ("workspace-user-leaf-bit", "kernel-memory", pde_offset),
    ]
    for name, dump_name, offset in byte_controls:
        altered = normalized(original)
        row = altered["machine"]["dumps"][dump_name]
        data = bytearray(Path(row["file"]["path"]).read_bytes())
        assert 0 <= offset < len(data)
        data[offset] ^= 4 if name == "workspace-user-leaf-bit" else 1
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
                             original_dump=original["machine"]["dumps"][dump_name]["file"],
                             byte_offset=offset))
    return dict(status="PASS", controls=len(controls), results=controls, new_execution=0,
                original_raw_files_modified=False)


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), results=[],
        selected_suite=args.suite, newly_executed_hia_compilers=0,
        original24_repeated_here=False, full_linux_acceptance="HOLD",
        no_default_runtime_switch=True, self_thread_accounting_produced=False,
        build_report=identity(args.build_report), execution_clock=identity(args.execution_clock))
    save(output / "report.json", report)
    try:
        view, baseline = provider.execution_views(args.build_report, args.execution_clock, live=True)
        assert view["native_linked_object_count"] == 108 and baseline["native_linked_object_count"] == 105
        provider.require_live_execution(view)
        report["provider"] = "strict-production-runtime108"
        save(output / "provider-view.json", view)
        report["provider_view"] = identity(output / "provider-view.json")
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
        assert identity(view["executable"]["image"]["path"]) == view["executable"]["image"]
        assert identity(output / "provider-view.json") == report["provider_view"]
        deny_execution()
        replayed = replay_cases(report, view)
        counts = totals(replayed)
        if args.suite == "all":
            assert counts["actual_guest_executions"] == 4 and counts["actual_syscalls"] == counts["completed_returns"] == 34
            assert counts["actual_user_protection_faults"] == 2 and counts["creation_refusals"] == 8
        controls = negative_replay_controls(report, view)
        save(output / "semantic-replay.json", dict(status="PASS", counts=counts,
            new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
            all_subprocess_creation_forbidden=True, results=replayed, negative_controls=controls))
        report.update(status="PASS", counts=counts, new_guest_executions=len(report["results"]),
            semantic_replay=identity(output / "semantic-replay.json"),
            saved_byte_oracle_replayed=True, semantic_negative_controls=controls["controls"],
            new_child_syscall_slice_qualified=args.suite in ("normal", "all"),
            both_workspace_pages_actual_user_protection_qualified=args.suite in ("protection", "all"))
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
    assert identity(report["provider_view"]["path"]) == report["provider_view"]
    view = load(report["provider_view"]["path"])
    assert view["source_report"] == report["build_report"]
    assert view["executable"]["image"] == report["runtime_image"]
    assert identity(view["executable"]["image"]["path"]) == report["runtime_image"]
    assert provider.execution_freeze(view) < report["preflight_verified_monotonic_ns"] < report["all_inputs_frozen_monotonic_ns"]
    assert report["planned_cases"] == cases(view, report["selected_suite"])
    assert [entry["case"] for entry in report["results"]] == report["planned_cases"]
    deny_execution()
    rows = replay_cases(report, view)
    assert totals(rows) == report["counts"]
    controls = negative_replay_controls(report, view)
    assert controls["controls"] == report["semantic_negative_controls"]
    return dict(schema=SCHEMA + ".saved-replay", status="PASS", counts=report["counts"],
        new_guest_executions=0, new_compiler_invocations=0, new_native_subject_calls=0,
        all_subprocess_creation_forbidden=True, semantic_negative_controls=controls,
        strict_native_graph_rebuilt=False, saved_production_provider_binding_retained=True)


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
