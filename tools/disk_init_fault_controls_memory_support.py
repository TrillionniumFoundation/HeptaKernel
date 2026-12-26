#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind unchanged stop and memory consumers to the actual fault-controls runtime102."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import struct
import sys

import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-memory-selection.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
GROUPS = ("stop", "anon", "mprotect", "permission-fault")
CONSUMERS = {
    "stop": ("test-disk-init-stop-paths", "test_disk_init_stop_paths"),
    "anon": ("test-disk-init-anon-runtime", "test_disk_init_anon_runtime"),
    "mprotect": ("test-disk-init-mprotect-runtime", "test_disk_init_mprotect_runtime"),
    "permission-fault": ("test-disk-init-mprotect-faults", "test_disk_init_mprotect_faults"),
}
STOP_CASES = (
    dict(name="ud2", instruction="ud2", opcode="0f0b", vector=6, error=0,
         software_attempt=None, hardware_error_code=False),
    dict(name="int3-dpl0", instruction="int3", opcode="cc", vector=13, error=26,
         software_attempt=3, hardware_error_code=True),
)
PERMISSION_CASES = (
    dict(name="write-ro", protection=1, write=True, error=7, seed=0x61,
         instruction="movq %rax,(%rdi)", opcode="488907"),
    dict(name="read-none", protection=0, write=False, error=4, seed=0x72,
         instruction="movq (%rdi),%rax", opcode="488b07"),
)
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    """Read the current canonical target list and its actual consumer recipes."""
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Missing or ambiguous current runtime target inventory")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(n) is str for n in targets) and
            len(targets) == len(set(targets)), "Current workflow target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    for target, module in CONSUMERS.values():
        require(target in targets, "Selected consumer is absent from current workflow: " + target)
        blocks = re.findall(r"^" + re.escape(target) + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
        require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" +
                re.escape(module) + r"\.py(?:\s|$)", blocks[0]) is not None,
                "Current runtime recipe uses another consumer: " + target)
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_targets=[CONSUMERS[n][0] for n in GROUPS])


def cases(selected=None):
    result = []
    for group in GROUPS:
        for board in ("pc", "q35"):
            specifications = STOP_CASES if group == "stop" else PERMISSION_CASES if group == "permission-fault" else ("a", "b")
            for specification in specifications:
                fault = group in ("stop", "permission-fault")
                variant = specification["name"] if fault else specification
                result.append(dict(name=group + "-" + board + "-" + variant, group=group,
                    board=board, variant=variant, kind=group if fault else "positive",
                    ram_mib=64 if fault or variant == "a" else 32,
                    block_size=(1024 if board == "pc" else 4096) if fault else (1024 if variant == "a" else 4096),
                    module_bytes=0 if fault or variant == "a" else 1024,
                    readonly=fault, ordinal=sum(row["group"] == group for row in result),
                    fault=dict(specification) if fault else None))
    if selected is None:
        return result
    require(type(selected) is list and bool(selected) and len(selected) == len(set(selected)) and
            set(selected) <= {row["name"] for row in result}, "Unknown, empty or repeated memory case")
    return [row for row in result if row["name"] in selected]


def selected_cases(*, names=None, groups=None, smoke=False):
    require(sum(value is not None if name != "smoke" else bool(value)
                for name, value in (("names", names), ("groups", groups), ("smoke", smoke))) <= 1,
            "Choose smoke, case names or groups")
    selected = ["stop-pc-ud2"] if smoke else names
    if groups is not None:
        require(type(groups) is list and bool(groups) and len(groups) == len(set(groups)) and
                set(groups) <= set(GROUPS), "Unknown, empty or repeated memory group")
        selected = [row["name"] for row in cases() if row["group"] in groups]
    return selected, cases(selected)


def expected_calls(case):
    group = case["group"]
    if group == "stop":
        return 0
    if group == "permission-fault":
        return 2
    return {"anon": {"a": 34, "b": 32}, "mprotect": {"a": 34, "b": 36}}[group][case["variant"]]


def native_contract(built):
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    native = base["native"]
    require(native["linked_object_count"] == 101 and
            native["preserved_vm_runtime_native"]["linked_object_count"] == 64 and
            native["vm_frame"]["binding"]["contract"]["vm_numbers"] == [9, 10, 11] and
            "native_disk_init_vm_frame" in native["vm_frame"]["exports"] and
            base["anonymous_virtual_window"] == [0x40200000, 0x40240000] and
            bool(base["native_anonymous_binding"]), "Original memory provider contract differs")
    transport = built["physical_transport"]
    require(transport["all_actual_direct_calls"]["stop_report"]["target"] == "native_disk_init_stop_start" and
            built["stack_proofs"]["fault"]["fatal_path_kind"] == "hia-stop-start-v1" and
            built["stack_proofs"]["fault"]["capture_path_kind"] == "hia-fault-controls-v1" and
            transport["initial_writable_storage_unchanged"] is True and
            built["executable"]["executable_binding"]["original_whole_objects_retained"] == 101,
            "Candidate changed the original memory or stop provider role")
    return dict(original_vm_numbers=[9, 10, 11], anonymous_virtual_window=[0x40200000, 0x40240000],
                original_whole_objects_retained=101, selected_native_objects=102,
                unchanged_original_memory_providers=True, stop_target="native_disk_init_stop_start",
                capture_path_kind="hia-fault-controls-v1")


def bind_module(name, original_root):
    path = Path(original_root) / "tests" / (name + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(),
            "Retained memory observer differs from reviewed source: " + name)
    module = roles.load_module(name, path)
    require(Path(module.__file__).resolve() == path.resolve(), "Memory observer source role changed")
    return module


def select(report_path):
    candidate, matrix, built, baseline_selection = roles.select(report_path)
    original_root = candidate.BASELINE_ROOT
    observers = {group: bind_module(name, original_root) for group, (_, name) in CONSUMERS.items()}
    require(all(module.support is matrix.support for module in observers.values()),
            "Memory observers use different original guest support")
    require(tuple(observers["stop"].CASES) == STOP_CASES and
            tuple(observers["permission-fault"].CASES) == PERMISSION_CASES and
            observers["permission-fault"].lifecycle is observers["mprotect"],
            "Original exception or permission oracle roles differ")
    for group in ("anon", "mprotect"):
        require(observers[group].ordinary is matrix.legacy, "Original ordinary observer role changed")
        for variant in ("a", "b"):
            require(len(observers[group].plan(variant)) == expected_calls(dict(group=group, variant=variant)),
                    "Original memory syscall plan count changed")
    module_roles = {group: identity(module.__file__) for group, module in observers.items()}
    for name in ("disk_init_pmm_observer", "disk_init_anon_observer", "test_pmm_multi_arena"):
        module = sys.modules[name]
        require(Path(module.__file__).resolve() == (original_root / "tests" / (name + ".py")).resolve(),
                "Memory reference source role changed: " + name)
        module_roles[name] = identity(module.__file__)
    selection = dict(schema=SCHEMA, baseline34_selection=baseline_selection,
        runtime_report=baseline_selection["runtime_report"], runtime_image=built["executable"]["image"],
        consumer_roles=module_roles, adapter=identity(__file__), workflow=workflow_inventory(),
        native_contract=native_contract(built), original_observer_bodies_reused=True,
        original_consumer_main_executed=False, validator_functions_replaced=False,
        candidate_native_objects=102, original_baseline_objects=101)
    return candidate, matrix, built, observers, selection


def source_inputs(candidate, matrix, built, runner, observers):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), WORKFLOW, MAKEFILE, *(Path(m.__file__) for m in observers.values())):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def execution_counts(case, result):
    observed = result["observations"]
    total = expected_calls(case)
    require(all(type(observed[key]) is int and observed[key] == total
                for key in ("actual_syscalls", "completed_returns")), "Original memory execution count differs")
    exceptions = int(case["group"] in ("stop", "permission-fault"))
    require(type(observed["native_stop_report"]["native_calls"]) is int and
            observed["native_stop_report"]["native_calls"] == exceptions,
            "Observed native stop call differs")
    if case["group"] == "stop":
        require(observed["hardware_exception"]["delivered_exception_count"] == 1 and
                observed["delivered_vector"] == case["fault"]["vector"] and
                observed["hardware_error"] == case["fault"]["error"], "Original stop exception differs")
    elif case["group"] == "permission-fault":
        require(observed["delivered_page_faults"] == 1 and observed["fault_vector"] == 14 and
                observed["fault_error"] == case["fault"]["error"] and observed["total_retained_owners"] == 9 and
                observed["forbidden_memory_instruction_completed"] is False,
                "Original permission fault differs")
    return dict(actual_syscalls=total, completed_returns=total, delivered_exceptions=exceptions,
                native_stop_report_calls=exceptions)


def scope(report, built):
    roles.built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and
            report["full_linux_acceptance"] == "HOLD" and
            type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
            type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 102 and
            report["original_observer_bodies_reused"] is True and report["original_consumer_main_executed"] is False and
            all(report[key] is False for key in ("default_profile_changed", "runtime_qualified",
                "full_runtime_consumer_matrix_qualified", "prior_guest_credit_transferred",
                "validator_functions_replaced", "historical_reports_rewritten", "general_fault_recovery_qualified",
                "initial_six_frame_release_qualified", "scheduler_or_smp_qualified",
                "internal_native_calls_directly_traced")), "Memory campaign scope differs")
    selected = cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == selected, "Memory case inventory differs")
    counts = [execution_counts(row["case"], row["result"]) for row in report["results"]]
    totals = dict(boots=len(selected), **{key: sum(row[key] for row in counts)
        for key in ("actual_syscalls", "completed_returns", "delivered_exceptions", "native_stop_report_calls")})
    require(all(type(report[key]) is int and report[key] == value for key, value in totals.items()),
            "Memory campaign totals differ")
    groups = {group: sum(row["group"] == group for row in selected) for group in GROUPS}
    require(report["case_groups"] == groups and
            report["full_memory16_matrix_qualified"] is (selected == cases()), "Filtered memory selection was promoted")
    if report["full_memory16_matrix_qualified"]:
        require(totals == dict(boots=16, actual_syscalls=280, completed_returns=280,
                delivered_exceptions=8, native_stop_report_calls=8) and all(n == 4 for n in groups.values()),
                "Complete memory16 matrix differs")
    return selected


def stimulus_binding(directory, case, fixture, module, observers, matrix):
    program = fixture["program"]
    observer = observers[case["group"]]
    require(fixture["block_size"] == case["block_size"] and fixture["missing_second"] is False and
            program["actual_syscall_goal"] == expected_calls(case), "Selected memory disk stimulus differs")
    require((module is not None) == bool(case["module_bytes"]), "Memory module presence differs")
    if module is not None:
        require(module["path"] == str(directory / "module.bin") and
                len(read_receipt(module)) == case["module_bytes"], "Memory module bytes differ")
    for key in ("source", "object", "linked"):
        read_receipt(program[key])
    parsed = matrix.support.elf(read_receipt(program["linked"]))
    section = parsed["sections"][".text"]
    code, symbols = section["data"], program["symbols"]
    require(all(parsed["symbols"][name]["value"] == value for name, value in symbols.items()),
            "Original user symbol receipt changed")
    image = read_receipt({key: program[key] for key in ("path", "bytes", "sha256")})
    require(len(image) == 4352 and image[:7] == b"\x7fELF\x02\x01\x01" and
            int.from_bytes(image[16:18], "little") == 2 and
            program["entry"] == matrix.support.CODE + program["entry_offset"] == section["address"] and
            program["code_bytes"] == len(code) and program["code_file_bytes"] == program["entry_offset"] + len(code) and
            program["code_file_bytes"] <= 4096 and image[program["entry_offset"]:program["code_file_bytes"]] == code and
            matrix.candidate.sha(code) == program["code_sha256"] and
            matrix.candidate.sha(image[4096:]) == program["data_sha256"], "Loaded memory user ELF differs")
    group = case["group"]
    if group in ("anon", "mprotect"):
        plan = observer.plan(case["variant"])
        packed = b"".join(struct.pack("<8Q", *(row[name] for name in
            ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9", "action"))) for row in plan)
        at = parsed["symbols"]["user_plan"]["value"] - section["address"]
        require(program["variant"] == case["variant"] and program["plan"] == plan and
                program["entry_offset"] == (0x100 if case["variant"] == "a" else 0x180) and
                read_receipt(program["syscall_plan"]) == packed and
                (directory / "program/syscall-plan.bin").read_bytes() == packed and
                0 <= at <= len(code) - len(packed) and code[at:at + len(packed)] == packed,
                "Original complete memory syscall table differs")
    else:
        require(program["case"] == case["fault"] and
                program["entry_offset"] == 0x100 + case["ordinal"] * (0x20 if group == "stop" else 0x40),
                "Original fault case or ordinal changed")
        require(code[symbols["fault_site"] - program["entry"]:symbols["fault_after"] - program["entry"]] ==
                bytes.fromhex(case["fault"]["opcode"]), "Loaded fault instruction differs")
        if group == "permission-fault":
            require(program["plan"] == observer.requests(case["fault"]) and
                    program["fault_registers"] == observer.fault_registers(case["fault"]) and
                    program["expected_fault_address"] == observer.TARGET and
                    program["expected_fault_error"] == case["fault"]["error"], "Permission fault plan differs")
            for prefix in ("map", "protect"):
                require(code[symbols[prefix + "_syscall"] - program["entry"]:
                             symbols[prefix + "_return"] - program["entry"]] == b"\x0f\x05",
                        "Permission workload lost a syscall boundary")
    return dict(selected_original_stimulus_bound=True, syscall_goal=expected_calls(case),
                complete_loaded_user_text_bound=True, module_bytes=case["module_bytes"])


def machine_binding(directory, case, result, built, qemu, observers, matrix):
    machine, fixture, module = result["machine"], result["fixture"], result.get("module")
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and
            machine["returncode"] == 0 and machine["image"] == built["executable"]["image"] and
            machine["readonly_media"] is case["readonly"], "Saved memory machine differs")
    stimulus = stimulus_binding(directory, case, fixture, module, observers, matrix)
    argv = machine["command"]
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]) is not None,
            "Memory QMP transport changed")
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [qemu, "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
        "-m", str(case["ram_mib"]) + "M", "-nodefaults", "-no-user-config", "-display", "none",
        "-serial", "none", "-no-reboot", "-kernel", built["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=fixture["image"],
            **{"node-name": "ext2-file", "read-only": case["readonly"], "auto-read-only": False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
            **{"node-name": "ext2", "read-only": case["readonly"], "auto-read-only": False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(directory / "debug.log"),
        "-device", "isa-debugcon,iobase=0xe9,chardev=debug", "-chardev", chars[1],
        "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(directory / "hardware.log")]
    if module is not None:
        expected += ["-initrd", module["path"]]
    require(argv == expected, "Memory guest command has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[key] == machine[key] for key in
                ("command", "image", "started_monotonic_ns", "timeout_seconds", "termination_method")) and
            launch["readonly_media"] is case["readonly"] and launch["dumps"] == {}, "Memory launch receipt changed")
    timeout = 300 if case["group"] in ("anon", "mprotect") else 180
    require(machine["timeout_seconds"] == timeout and machine["started_monotonic_ns"] <
            machine["stopped_monotonic_ns"] < machine["finished_monotonic_ns"], "Memory timing scope differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(),
        machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    cpu = read_receipt(machine["cpu_registers_snapshot"]).decode()
    pic = read_receipt(machine["pic_registers_snapshot"]).decode()
    require(matrix.support.cpu_registers(cpu) == machine["cpu"], "Memory CPU snapshot parse differs")
    for row in machine["dumps"].values():
        require(len(read_receipt(row["file"])) == row["bytes"], "Memory physical dump extent differs")
    observations = [dict(stopped_monotonic_ns=machine["stopped_monotonic_ns"], cpu_text=cpu,
                         pic_text=pic, dumps=list(machine["dumps"].values()))]
    strict = matrix.qmp_observation_binding(directory, case, built, journal, [machine], observations)
    return dict(exact_guest_command_bound=True, complete_cpu_and_pic_bound=True,
                original_stopped_snapshot_bound=True, **strict, **stimulus)


def run_stop(directory, case, args, built, frozen, observer, matrix):
    """Keep the original stop main's live body with the explicit selected report."""
    directory.mkdir()
    result = dict(status="FAIL", board=case["board"], case=case["fault"], runtime_image=built["executable"]["image"])
    def save():
        matrix.support.write_json(directory / "report.json", result)
    try:
        program = observer.user_program(directory / "program", frozen, case["fault"], case["ordinal"])
        fixture = matrix.support.make_disk(directory / "disk", program, case["block_size"], frozen)
        before = Path(fixture["image"]).read_bytes()
        result.update(program=program, fixture=fixture, disk_before_sha256=matrix.candidate.sha(before))
        save()
        machine = matrix.support.run_machine(directory, case["board"], 64, args.qemu, built, fixture, readonly=True)
        result["machine"] = machine
        save()
        observed = observer.observe(directory, built, fixture, machine)
        require(Path(fixture["image"]).read_bytes() == before, "Original stop case changed its disk")
        result.update(status="PASS", observations=observed, disk_unchanged=True,
                      backing_disk_bytes_compared=len(before), disk_after_sha256=matrix.candidate.sha(before))
        matrix.support.write_json(directory / "observations.json", observed)
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        save()
    return result
