#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit runtime102 selection for unchanged owned-buffer consumer bodies."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import re
import struct

import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-owned-selection.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
GROUPS = ("fstat", "pio", "stat", "path", "open")
CONSUMERS = {
    "fstat": ("test-disk-init-owned-fstat-runtime", "test_disk_init_owned_fstat_runtime"),
    "pio": ("test-disk-init-owned-pio-runtime", "test_disk_init_owned_pio_runtime"),
    "stat": ("test-disk-init-owned-stat-runtime", "test_disk_init_owned_stat_runtime"),
    "path": ("test-disk-init-owned-path-runtime", "test_disk_init_owned_stat_runtime"),
    "open": ("test-disk-init-owned-open-runtime", "test_disk_init_owned_open_runtime"),
}
CALLS = {"fstat": {"a": 36, "b": 34}, "pio": {"a": 38, "b": 37},
         "stat": {"a": 36, "b": 37}, "path": {"c": 33, "d": 28}, "open": {"a": 29, "b": 27}}
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Owned consumer workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(n) is str for n in targets) and
            len(targets) == len(set(targets)), "Owned consumer target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    for group, (target, module) in CONSUMERS.items():
        require(target in targets, "Owned consumer absent from current workflow: " + target)
        blocks = re.findall(r"^" + re.escape(target) + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
        require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" +
                module + r"\.py(?:\s|$)", blocks[0]) is not None and
                ("--owned-paths" in blocks[0]) is (group == "path"), "Owned consumer recipe differs: " + target)
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_targets=[CONSUMERS[group][0] for group in GROUPS])


def cases(selected=None):
    result = []
    for group in GROUPS:
        for board in ("pc", "q35"):
            for variant in CALLS[group]:
                first = variant in ("a", "c")
                result.append(dict(name="owned-" + group + "-" + board + "-" + variant, group=group,
                    board=board, variant=variant, kind="positive", ram_mib=64 if first else 32,
                    block_size=1024 if first else 4096, module_bytes=0 if first else 1024, readonly=False))
    if selected is None:
        return result
    require(type(selected) is list and bool(selected) and len(selected) == len(set(selected)) and
            set(selected) <= {row["name"] for row in result}, "Unknown, empty or repeated owned case")
    return [row for row in result if row["name"] in selected]


def selected_cases(*, names=None, groups=None, smoke=False):
    require(sum((names is not None, groups is not None, bool(smoke))) <= 1,
            "Choose exact owned groups, case names or smoke")
    selected = ["owned-fstat-pc-a"] if smoke else names
    if groups is not None:
        require(type(groups) is list and bool(groups) and len(groups) == len(set(groups)) and
                set(groups) <= set(GROUPS), "Unknown, empty or repeated owned group")
        selected = [row["name"] for row in cases() if row["group"] in groups]
    return selected, cases(selected)


def bind_module(name, root):
    path = Path(root) / "tests" / (name + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(),
            "Retained owned observer differs from reviewed source: " + name)
    return roles.load_module(name, path)


def native_contract(built):
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    native = base["native"]
    require(native["linked_object_count"] == 101 and native["preserved_vm_runtime_native"]["linked_object_count"] == 64 and
            base["owned_usercopy_open_syscalls"] == [2, 257], "Original owned native graph differs")
    records = native["usercopy_frame"]["native"]["contract"]["records"]
    selected = {}
    for name, parameters, result, register_words in (
            ("native_vfs_fstat", [6, 7, 6], 1, 6), ("native_vfs_open_packet", [6, 6, 7], 3, 6),
            ("native_vfs_newfstatat", [6, 7, 6], 1, 6), ("vfs_open_syscalls", [6, 7, 7], 3, None),
            ("native_vfs_legacy_open", [7, 7, 7], 3, None)):
        matches = [row for row in records if row["kind"] == 1 and row["name"] == name]
        require(len(matches) == 1 and matches[0]["parameters"] == parameters and
                matches[0]["result"] == result and matches[0]["effects"] == 14 and
                (register_words is None or matches[0]["register_words"] == register_words),
                "Original owned caller import differs: " + name)
        selected[name] = matches[0]
    symbols = built["physical_binding"]["symbols"]
    required = ("native_disk_init_usercopy_frame", "native_disk_init_usercopy", "native_vfs_fstat",
                "native_vfs_open_packet", "native_vfs_newfstatat", "vfs_pread_stage", "vfs_pio_commit", "vfs_pio_preflight")
    require(all(name in symbols for name in required) and
            built["executable"]["executable_binding"]["original_whole_objects_retained"] == 101 and
            built["physical_transport"]["initial_writable_storage_unchanged"] is True,
            "Candidate owned providers or original writable state differ")
    return dict(original_native_objects=101, original_vm_objects=64, candidate_native_objects=102,
                owned_open_numbers=[2, 257], exact_imports=selected,
                retained_symbols={name: symbols[name] for name in required}, original_writable_storage_unchanged=True)


def open_profile(observer):
    require(observer.oracle.selected() is False, "Owned campaign selected another open candidate")
    value = observer.oracle.binding()
    require(value["profile"] == "frozen-open" and value["retained_plans_unchanged"] is True and
            value["retained_module_globals_unchanged"] is True and
            value["original_native_open_owner_objects_reused"] is True and value["guest_execution_credit_transferred"] is False,
            "Original frozen open model role differs")
    return value


def select(report_path):
    candidate, matrix, built, previous = roles.select(report_path)
    root = candidate.BASELINE_ROOT
    observers = {group: bind_module(module, root) for group, (_, module) in CONSUMERS.items()}
    require(observers["path"] is observers["stat"] and observers["open"].common is observers["stat"] and
            all(observer.support is matrix.support and observer.ordinary is matrix.legacy for observer in observers.values()),
            "Owned consumer support roles differ")
    bound = {}
    for group, observer in observers.items():
        for suffix, module in (("observer", observer), ("oracle", observer.oracle), ("pmm", observer.pmm_observer)):
            path = Path(module.__file__).resolve()
            require(path.parent == (root / "tests").resolve() and
                    path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained owned source role differs")
            bound[group + "_" + suffix] = identity(path)
    profile = open_profile(observers["open"])
    for suffix, module in (("retained_open_oracle", observers["open"].oracle.retained),
                           ("open_selection", observers["open"].oracle.selection)):
        path = Path(module.__file__).resolve()
        require(path.parent == (root / "tests").resolve() and
                path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained open source role differs")
        bound[suffix] = identity(path)
    selection = dict(schema=SCHEMA, baseline34_selection=previous, runtime_report=previous["runtime_report"],
        runtime_image=built["executable"]["image"], source_roles=bound, selection_adapter=identity(__file__),
        workflow=workflow_inventory(), native_contract=native_contract(built), open_model=profile,
        original_observer_bodies_reused=True, original_consumer_main_executed=False,
        validator_functions_replaced=False, candidate_native_objects=102)
    return candidate, matrix, built, observers, selection


def source_inputs(candidate, matrix, built, runner, observers):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), WORKFLOW, MAKEFILE, *(Path(module.__file__) for module in observers.values())):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def execution_counts(case, result):
    count = CALLS[case["group"]][case["variant"]]
    observed = result["observations"]
    require(result["status"] == observed["status"] == "PASS" and
            all(type(observed[key]) is int and observed[key] == count for key in ("actual_syscalls", "completed_returns")),
            "Original owned syscall totals differ")
    require(result["disk_unchanged"] is True and result["external_qmp_quit"] is True and
            result["guest_memory_or_register_mutation"] is False and
            all(observed[key] is True for key in ("all_anonymous_pages_released", "initial_six_frames_retained",
                "all_transferred_physical_pages_observed_in_full", "original_integer_registers_preserved",
                "expected_physical_addresses_from_loader_and_requests")) and
            observed["native_allocation_results_or_pte_bytes_used_as_expected"] is False and
            observed["fault_recovery_qualified"] is False and
            observed["general_usercopy_or_linux_compatibility_qualified"] is False and
            type(observed["actual_supervisor_page_faults"]) is int and observed["actual_supervisor_page_faults"] == 0 and
            observed["full_linux_acceptance"] == "HOLD", "Owned observation scope differs")
    names = ("native_copied_bytes", "errno_returns", "complete_return_register_bytes_compared",
             "complete_initial_user_frame_bytes_compared", "complete_anonymous_physical_bytes_compared")
    require(all(type(observed[key]) is int and observed[key] >= 0 for key in names) and
            observed["complete_return_register_bytes_compared"] == 160 * count and
            observed["complete_initial_user_frame_bytes_compared"] == 24576 and
            observed["complete_anonymous_physical_bytes_compared"] % 4096 == 0, "Owned complete byte inventory differs")
    return dict(actual_syscalls=count, completed_returns=count, **{key: observed[key] for key in names})


def totals(results):
    rows = [execution_counts(row["case"], row["result"]) for row in results]
    require(bool(rows), "Empty owned consumer inventory")
    return dict(boots=len(rows), **{key: sum(row[key] for row in rows) for key in rows[0]})


def group_contracts(results):
    """Retain every original main's complete-campaign acceptance condition."""
    summaries = {}
    for group in GROUPS:
        selected = [row for row in results if row["case"]["group"] == group]
        if not selected:
            continue
        observed = [row["result"]["observations"] for row in selected]
        complete = [row["case"] for row in selected] == [row for row in cases() if row["group"] == group]
        integer_fields = set.intersection(*(set(key for key, value in row.items() if type(value) is int) for row in observed))
        total = {key: sum(row[key] for row in observed) for key in sorted(integer_fields)}
        if complete:
            require(total["actual_syscalls"] == total["completed_returns"] == 2 * sum(CALLS[group].values()),
                    "Original owned complete-group syscall totals differ")
            if group == "fstat":
                expected = dict(fstat_calls=70, owned_fstat_calls=66, successful_fstat_calls=26,
                    native_copied_bytes=3324, partial_fstat_transfers=8, zero_prefix_refusals=14,
                    metadata_refusals=14, planner_refusals=8, noncontiguous_two_segment_transfers=4)
                require(all(total[key] == value for key, value in expected.items()), "Original owned fstat campaign differs")
            elif group == "pio":
                require(total["full_page_transfers"] == 6 and total["noncontiguous_two_segment_transfers"] > 0,
                        "Original owned positional-I/O campaign differs")
            else:
                required = (("open_syscall_calls", "openat_syscall_calls", "owned_read_calls", "owned_write_calls",
                    "successful_owned_opens", "owned_open_refusals", "pathname_noncontiguous_transfers", "pathname_short_captures")
                    if group == "open" else ("stat_calls", "lstat_calls", "newfstatat_calls", "partial_metadata_transfers",
                    "zero_prefix_refusals", "metadata_refusals", "planner_refusals", "noncontiguous_two_segment_transfers"))
                if group == "path":
                    required += ("owned_pathname_calls", "pathname_copied_bytes", "pathname_two_segment_transfers",
                        "pathname_noncontiguous_transfers", "pathname_short_captures", "owned_pathname_successes",
                        "owned_pathname_legacy_outputs")
                require(all(total[key] > 0 for key in required), "Original owned pathname/metadata coverage differs")
        summaries[group] = dict(boots=len(selected), complete_original_group=complete, totals=total)
    return summaries


def scope(report, built):
    roles.built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 102 and
            type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
            report["original_observer_bodies_reused"] is True and
            all(report[key] is False for key in ("runtime_qualified", "default_profile_changed", "prior_guest_credit_transferred",
                "historical_reports_rewritten", "validator_functions_replaced", "original_consumer_main_executed",
                "full_runtime_consumer_matrix_qualified", "general_usercopy_or_linux_compatibility_qualified",
                "supervisor_fault_recovery_qualified", "initial_six_frame_release_qualified", "scheduler_or_smp_qualified")),
            "Owned candidate scope differs")
    selected = cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == selected, "Owned case inventory differs")
    expected = totals(report["results"])
    require(all(type(report[key]) is int and report[key] == value for key, value in expected.items()) and
            report["group_results"] == group_contracts(report["results"]), "Owned aggregate totals differ")
    full = selected == cases()
    require(report["full_owned20_matrix_qualified"] is full, "Filtered owned selection was promoted")
    if full:
        require((report["boots"], report["actual_syscalls"], report["completed_returns"]) == (20, 670, 670),
                "Complete owned20 campaign differs")
    return selected


def encoded_stimulus(case, observer):
    """Derive the original request table and pathname slots independently."""
    rows = [dict(row) for row in observer.oracle.plan(case["variant"])]
    names = []
    if case["group"] in ("stat", "path", "open"):
        require(observer.oracle.PATH_BYTES == 64, "Original owned pathname capture bound differs")
        for row in rows:
            value = bytes.fromhex(row.get("path_hex", ""))
            if value:
                require(len(value) <= 64, "Owned pathname input exceeds original bound")
                if value not in names:
                    names.append(value)
                row["action"] |= (len(value) << 40) | (names.index(value) << 48)
    packed = b"".join(struct.pack("<8Q", *(row[key] for key in
        ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9", "action"))) for row in rows)
    return rows, packed, b"".join(name.ljust(64, b"\0") for name in names)


def stimulus_binding(directory, case, fixture, module, observer, matrix):
    program = fixture["program"]
    plan, packed, names = encoded_stimulus(case, observer)
    require(program["variant"] == case["variant"] and program["plan"] == plan and
            type(program["actual_syscall_goal"]) is int and
            program["actual_syscall_goal"] == len(plan) == CALLS[case["group"]][case["variant"]] and
            fixture["block_size"] == case["block_size"] and fixture["missing_second"] is False and
            program["bad_magic"] is False and program["elf_kind"] == 2 and
            program["snapshot_record_bytes"] == observer.oracle.SNAPSHOT_BYTES,
            "Original owned disk workload differs")
    require((module is not None) == bool(case["module_bytes"]), "Owned module presence differs")
    if module is not None:
        require(module["path"] == str(directory / "module.bin") and
                len(read_receipt(module)) == case["module_bytes"], "Owned module extent differs")
    for name in ("source", "object", "linked", "syscall_plan"):
        read_receipt(program[name])
    require(program["syscall_plan"]["path"] == str(directory / "program/syscall-plan.bin") and
            read_receipt(program["syscall_plan"]) == packed and
            roles.strict_json((directory / "program/program.json").read_bytes()) == program,
            "Original owned program record or plan differs")
    parsed = matrix.support.elf(read_receipt(program["linked"]))
    section = parsed["sections"][".text"]
    code, symbols = section["data"], program["symbols"]
    require(set(symbols) == {"_start", "user_page", "user_syscall", "user_return", "user_pause", "user_pause_end"} and
            all(parsed["symbols"][name]["value"] == value for name, value in symbols.items()),
            "Original owned user symbol inventory differs")
    at = parsed["symbols"]["user_plan"]["value"] - section["address"]
    require(0 <= at <= len(code) - len(packed) and code[at:at + len(packed)] == packed and
            parsed["symbols"]["user_plan_end"]["value"] == section["address"] + at + len(packed),
            "Actual linked owned syscall table differs")
    pathname = case["group"] in ("stat", "path", "open")
    require(("pathname_inputs" in program) is pathname, "Original pathname input role differs")
    if pathname:
        require(program["pathname_inputs"]["path"] == str(directory / "program/path-inputs.bin") and
                read_receipt(program["pathname_inputs"]) == names and
                parsed["symbols"]["path_inputs"]["value"] == section["address"] + at + len(packed) and
                code[at + len(packed):] == names, "Actual loaded pathname slots differ")
    else:
        require(at + len(packed) == len(code), "Original owned syscall table acquired an extra suffix")
    image = read_receipt({key: program[key] for key in ("path", "bytes", "sha256")})
    entry_offset = 0x100 if case["variant"] in ("a", "c") else 0x180
    require(len(image) == 4352 and image[:7] == b"\x7fELF\x02\x01\x01" and
            int.from_bytes(image[16:18], "little") == 2 and program["entry_offset"] == entry_offset and
            program["entry"] == matrix.support.CODE + entry_offset == section["address"] == symbols["_start"] == symbols["user_page"] and
            len(code) == program["code_bytes"] and program["code_file_bytes"] == entry_offset + len(code) <= 4096 and
            image[entry_offset:program["code_file_bytes"]] == code and
            matrix.candidate.sha(code) == program["code_sha256"] and
            matrix.candidate.sha(image[4096:]) == program["data_sha256"] and
            code[symbols["user_syscall"] - program["entry"]:symbols["user_return"] - program["entry"]] == b"\x0f\x05" and
            matrix.support.disk.elf_oracle.reference(image) == 0, "Complete loaded owned ELF text or layout differs")
    return dict(original_owned_stimulus_bound=True, complete_loaded_user_text_bound=True,
                linked_syscall_table_bytes=len(packed), linked_pathname_input_bytes=len(names),
                syscall_goal=len(plan), module_bytes=case["module_bytes"])


def machine_binding(directory, case, result, built, qemu, observers, matrix):
    machine, fixture, module = result["machine"], result["fixture"], result["module"]
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and
            machine["returncode"] == 0 and machine["image"] == built["executable"]["image"] and
            machine["readonly_media"] is False, "Saved owned machine differs")
    stimulus = stimulus_binding(directory, case, fixture, module, observers[case["group"]], matrix)
    argv = machine["command"]
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]) is not None,
            "Owned QMP transport differs")
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [qemu, "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
        "-m", str(case["ram_mib"]) + "M", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "none",
        "-no-reboot", "-kernel", built["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=fixture["image"],
            **{"node-name": "ext2-file", "read-only": False, "auto-read-only": False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
            **{"node-name": "ext2", "read-only": False, "auto-read-only": False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(directory / "debug.log"), "-device", "isa-debugcon,iobase=0xe9,chardev=debug",
        "-chardev", chars[1], "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(directory / "hardware.log")]
    if module is not None:
        expected += ["-initrd", module["path"]]
    require(argv == expected, "Owned QEMU command has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[key] == machine[key] for key in
                ("command", "image", "started_monotonic_ns", "timeout_seconds", "termination_method")) and
            launch["readonly_media"] is False and launch["dumps"] == {}, "Original owned launch receipt differs")
    require(machine["timeout_seconds"] == 300 and machine["started_monotonic_ns"] <
            machine["stopped_monotonic_ns"] < machine["finished_monotonic_ns"], "Owned observation timing differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(),
        machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    cpu = read_receipt(machine["cpu_registers_snapshot"]).decode()
    pic = read_receipt(machine["pic_registers_snapshot"]).decode()
    require(matrix.support.cpu_registers(cpu) == machine["cpu"], "Owned CPU observation parse differs")
    for row in machine["dumps"].values():
        require(len(read_receipt(row["file"])) == row["bytes"], "Owned physical dump extent differs")
    observations = [dict(stopped_monotonic_ns=machine["stopped_monotonic_ns"], cpu_text=cpu,
        pic_text=pic, dumps=list(machine["dumps"].values()))]
    require((directory / "user-memory-prediction/prediction.json").is_file(), "Owned loader prediction is absent")
    strict = matrix.qmp_observation_binding(directory, case, built, journal, [machine], observations)
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True,
        complete_cpu_and_pic_bound=True, original_stopped_snapshot_bound=True, **strict, **stimulus)


def prediction_binding(case, result, built, observer, matrix):
    machine, fixture = result["machine"], result["fixture"]
    symbols = built["physical_binding"]["symbols"]
    if case["group"] == "open":
        loader, initial, claimed, expected = observer.common.predictions(machine, symbols, fixture, memory_oracle=observer.oracle)
    else:
        loader, initial, claimed, expected = observer.predictions(machine, symbols, fixture)
    prefix = "owned_" + (case["group"] if case["group"] in ("fstat", "pio") else "stat")
    pages = sorted(expected["vm"].contents)
    wanted = dict(initial_frames=claimed["physical_pages"], anonymous_frames=pages,
        actual_loader_rows=loader["rows"], actual_loader_modules=loader["modules"],
        original_metadata_sha256=matrix.candidate.sha(initial["metadata"]),
        from_requests_and_independent_allocator=True, from_native_reply_or_page_tables=False,
        includes_freed_pages_with_retained_contents=True)
    require(machine[prefix + "_page_prediction"] == matrix.json_value(wanted) and
            machine["user_memory_dump_prediction"] == matrix.json_value(dict(physical_pages=claimed["physical_pages"],
                bytes=24576, from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False)),
            "Complete original owned physical prediction differs")
    labels = {prefix.replace("_", "-") + "-anonymous-" + format(page, "08x") for page in pages}
    require({key for key in machine["dumps"] if key.startswith("owned-")} == labels,
            "Owned anonymous physical dump inventory differs")
    return dict(independent_loader_and_request_prediction_bound=True, complete_anonymous_frames=len(pages),
                initial_six_frames_retained=True, native_results_used_as_expected=False)


def readback(directory, replay, case, result, built, observers, matrix):
    observer = observers[case["group"]]
    prediction = prediction_binding(case, result, built, observer, matrix)
    replay.mkdir()
    for name in ("debug.log", "hardware.log"):
        (replay / name).write_bytes((directory / name).read_bytes())
    module = Path(result["module"]["path"]) if result["module"] else None
    observed = observer.observe(replay, built, result["fixture"], result["machine"], module)
    require(matrix.json_value(observed) == result["observations"], "Complete original owned observer result differs")
    files = {"debug.log", "hardware.log", "expected-calls.json", "expected-memory.json", "observations.json"}
    if case["group"] == "open":
        files.add("expected-open-calls.json")
    require({path.name for path in replay.iterdir()} == files and
            all((replay / name).read_bytes() == (directory / name).read_bytes() for name in files),
            "Complete original owned observer artifacts differ")
    if case["group"] == "open":
        require(observed["open_model_selection"] == open_profile(observer) and
                observed["original_native_open_owner_objects_reused"] is True, "Saved owned open profile differs")
    return dict(status="PASS", complete_original_owned_observer_rechecked=True,
        complete_expected_call_and_memory_records_rechecked=True, **prediction,
        new_guest_executions=0, new_native_host_calls=0)
