#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Candidate-aware original vector and ioctl campaigns with complete saved replay."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import re
import struct

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_owned_support as owned

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-vector-selection.v1"
WORKFLOW, MAKEFILE = owned.WORKFLOW, owned.MAKEFILE
GROUPS = ("iovec", "piov", "piov2", "fionread", "cloexec")
CONSUMERS = {group: ("test-disk-init-owned-" + group + "-runtime", "test_disk_init_owned_" + group + "_runtime")
             for group in GROUPS[:-1]}
CONSUMERS["cloexec"] = ("test-disk-init-ioctl-cloexec-runtime", "test_disk_init_ioctl_cloexec_runtime")
CALLS = {"iovec": dict(zip("abcd", (32, 26, 23, 31))), "piov": dict(zip("abcd", (28, 29, 25, 30))),
         "piov2": dict(zip("abcd", (33, 31, 25, 34))), "fionread": dict(zip("abcd", (35, 35, 40, 27))),
         "cloexec": dict.fromkeys("abcd", 43)}
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Vector/ioctl workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(n) is str for n in targets) and len(targets) == len(set(targets)),
            "Vector/ioctl target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    for group, (target, module) in CONSUMERS.items():
        blocks = re.findall(r"^" + re.escape(target) + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
        require(target in targets and len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" +
                module + r"\.py(?:\s|$)", blocks[0]) is not None and
                ("--linux-reference-report" in blocks[0]) is (group == "cloexec"), "Vector/ioctl consumer recipe differs")
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_targets=[CONSUMERS[group][0] for group in GROUPS])


def cases(selected=None):
    result = []
    for group in GROUPS:
        for board in ("pc", "q35"):
            for variant in "abcd":
                first = variant in ("a", "c") if group in ("fionread", "cloexec") else variant == "a"
                result.append(dict(name=group + "-" + board + "-" + variant, group=group, board=board,
                    variant=variant, kind="positive", ram_mib=64 if first else 32,
                    block_size=1024 if first else 4096, module_bytes=0 if first else 1024, readonly=False))
    if selected is None:
        return result
    require(type(selected) is list and bool(selected) and len(selected) == len(set(selected)) and
            set(selected) <= {row["name"] for row in result}, "Unknown, empty or repeated vector/ioctl case")
    return [row for row in result if row["name"] in selected]


def selected_cases(*, names=None, groups=None, smoke=False):
    require(sum((names is not None, groups is not None, bool(smoke))) <= 1, "Choose vector/ioctl groups, cases or smoke")
    selected = ["iovec-pc-a"] if smoke else names
    if groups is not None:
        require(type(groups) is list and bool(groups) and len(groups) == len(set(groups)) and
                set(groups) <= set(GROUPS), "Unknown, empty or repeated vector/ioctl group")
        selected = [row["name"] for row in cases() if row["group"] in groups]
    return selected, cases(selected)


def native_contract(built):
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    native = base["native"]
    contract = native["usercopy_frame"]["binding"]["contract"]
    require(native["linked_object_count"] == 101 and contract["vectored_syscalls"] == [19, 20, 295, 296, 327, 328] and
            base["owned_usercopy_sequential_vectored_syscalls"] == [19, 20] and
            base["owned_usercopy_positional_vectored_syscalls"] == [295, 296] and
            base["owned_usercopy_rwf_vectored_syscalls"] == [327, 328] and
            base["owned_usercopy_outer_context_bytes"] == 122880 and base["owned_ioctl_syscalls"] == [16] and
            base["owned_fionread_contract"]["complete_admission_before_any_user_write"] is True and
            base["owned_fionread_contract"]["provider_unsupported_command_errno"] == -95 and
            base["owned_fionread_contract"]["unsupported_command_errno"] == -25 and
            contract["owned_ioctl_commands"] == [0x541b, 0x5450, 0x5451] and
            contract["descriptor_cloexec"]["provider"] == "vfs_dupfd_syscalls" and
            contract["descriptor_cloexec"]["argument_pointer_ignored"] is True,
            "Original vector or ioctl native contract differs")
    records = native["usercopy_frame"]["native"]["contract"]["records"]
    imports = {}
    for name, parameters, result in (("vfs_read_stage", [6, 7, 7], 1), ("native_vfs_write_commit", [7, 7, 7], 1),
            ("vfs_fionread_syscalls", [6, 7, 7], 3), ("vfs_dupfd_syscalls", [6, 7, 7], 3)):
        rows = [row for row in records if row["kind"] == 1 and row["name"] == name]
        require(len(rows) == 1 and rows[0]["parameters"] == parameters and rows[0]["result"] == result and
                rows[0]["effects"] == 14, "Original vector/ioctl import differs: " + name)
        imports[name] = rows[0]
    return dict(vectored_syscalls=contract["vectored_syscalls"], outer_context_bytes=122880,
        ioctl_commands=contract["owned_ioctl_commands"], descriptor_cloexec=contract["descriptor_cloexec"],
        fionread_contract=base["owned_fionread_contract"], exact_imports=imports,
        original_native_objects=101, candidate_native_objects=102)


def read_reference(path, observer):
    receipt = identity(path)
    value = roles.strict_json(read_receipt(receipt))
    require(value["schema"] == "heptakernel.linux-owned-cloexec-reference.v1" and value["status"] == "PASS" and
            set(value["campaigns"]) == {"host", "pc", "q35"} and value["development_host_only"] is False and
            value["native_hia_calls"] == value["heptakernel_guest_executions"] == 0,
            "Expected complete original Linux host/PC/Q35 cloexec reference")
    verified = observer.linux_reference.verify_saved(value)
    require(verified["status"] == "PASS" and verified["new_native_hia_calls"] == verified["new_linux_executions"] == 0,
            "Original Linux reference readback differs")
    for source in (Path(observer.linux_reference.__file__), observer.linux_reference.SOURCE):
        suffix = "/tests/" + ("linux_reference/" if source.suffix == ".c" else "") + source.name
        matching = [row for row in value["source_inputs"].values() if row["path"].endswith(suffix)]
        require(len(matching) == 1 and read_receipt({key: matching[0][key] for key in ("path", "bytes", "sha256")}) ==
                source.read_bytes(), "Retained Linux reference reader or C stimulus source differs")
    require(identity(path) == receipt, "Linux reference report changed during verification")
    return value, dict(report=receipt, reader=identity(observer.linux_reference.__file__),
        source=identity(observer.linux_reference.SOURCE), readback=verified,
        original_host_pc_q35_artifacts_verified=True, new_linux_executions=0, prior_hia_guest_credit_transferred=False)


def select(report_path, reference_path):
    candidate, matrix, built, prior_observers, previous = owned.select(report_path)
    root = candidate.BASELINE_ROOT
    observers = {group: owned.bind_module(module, root) for group, (_, module) in CONSUMERS.items()}
    bound = {}
    for group, observer in observers.items():
        require(observer.support is matrix.support and observer.ordinary is matrix.legacy and
                observer.common is prior_observers["stat"], "Original vector/ioctl observer roles differ")
        for suffix, module in (("observer", observer), ("oracle", observer.oracle)):
            path = Path(module.__file__).resolve()
            require(path.parent == (root / "tests").resolve() and
                    path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Vector/ioctl source differs from reviewed source")
            bound[group + "_" + suffix] = identity(path)
    reference_module = observers["cloexec"].linux_reference
    for path in (Path(reference_module.__file__), reference_module.SOURCE):
        path = path.resolve()
        relative = path.relative_to(root)
        require(path.read_bytes() == (ROOT / relative).read_bytes(), "Original Linux reference reader/source differs")
        bound[str(relative)] = identity(path)
    reference, reference_binding = read_reference(reference_path, observers["cloexec"])
    selection = dict(schema=SCHEMA, owned20_selection=previous, runtime_report=previous["runtime_report"],
        runtime_image=built["executable"]["image"], source_roles=bound, selection_adapter=identity(__file__),
        workflow=workflow_inventory(), native_contract=native_contract(built), linux_reference=reference_binding,
        original_observer_bodies_reused=True, original_consumer_main_executed=False,
        validator_functions_replaced=False, candidate_native_objects=102)
    return candidate, matrix, built, observers, reference, selection


def source_inputs(candidate, matrix, built, runner, observers):
    result = owned.source_inputs(candidate, matrix, built, runner, observers)
    for path in (Path(__file__), observers["cloexec"].linux_reference.SOURCE):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def execution_counts(case, result):
    count = CALLS[case["group"]][case["variant"]]
    observed = result["observations"]
    require(result["status"] == observed["status"] == "PASS" and
            all(type(observed[key]) is int and observed[key] == count for key in ("actual_syscalls", "completed_returns")) and
            result["disk_unchanged"] is True and result["external_qmp_quit"] is True and
            result["guest_memory_or_register_mutation"] is False and
            all(observed[key] is True for key in ("all_anonymous_pages_released", "initial_six_frames_retained",
                "all_transferred_physical_pages_observed_in_full", "original_integer_registers_preserved",
                "expected_physical_addresses_from_loader_and_requests")) and
            all(observed[key] is False for key in ("native_allocation_results_or_pte_bytes_used_as_expected",
                "fault_recovery_qualified", "general_usercopy_or_linux_compatibility_qualified")) and
            type(observed["actual_supervisor_page_faults"]) is int and observed["actual_supervisor_page_faults"] == 0 and
            observed["full_linux_acceptance"] == "HOLD", "Original vector/ioctl observation scope differs")
    if case["group"] in ("iovec", "piov", "piov2"):
        require(observed["complete_vector_scratch_bytes_compared"] == 40960 and
                observed["complete_outer_context_suffix_compared"] is True and
                observed["independent_word_import_oracle_agrees_with_byte_scratch_oracle"] is True and
                observed["original_native_scalar_provider_objects_reused"] is True, "Vector scratch or scalar provider scope differs")
    else:
        require(observed["outer_context_bytes_observed"] == 122880 and
                observed["additional_vector_scratch_bytes_compared"] == 40960, "IOCTL complete scratch scope differs")
    keys = ("native_copied_bytes", "errno_returns", "complete_return_register_bytes_compared",
            "complete_initial_user_frame_bytes_compared", "complete_anonymous_physical_bytes_compared")
    require(all(type(observed[key]) is int and observed[key] >= 0 for key in keys) and
            observed["complete_return_register_bytes_compared"] == 160 * count and
            observed["complete_initial_user_frame_bytes_compared"] == 24576 and
            observed["complete_anonymous_physical_bytes_compared"] % 4096 == 0, "Vector/ioctl complete byte inventory differs")
    return dict(actual_syscalls=count, completed_returns=count, **{key: observed[key] for key in keys})


def totals(results):
    rows = [execution_counts(row["case"], row["result"]) for row in results]
    require(bool(rows), "Empty vector/ioctl inventory")
    return dict(boots=len(rows), **{key: sum(row[key] for row in rows) for key in rows[0]})


def group_contracts(results):
    summaries = {}
    for group in GROUPS:
        selected = [row for row in results if row["case"]["group"] == group]
        if not selected:
            continue
        observations = [row["result"]["observations"] for row in selected]
        complete = [row["case"] for row in selected] == [row for row in cases() if row["group"] == group]
        fields = set.intersection(*(set(key for key, value in row.items() if type(value) is int) for row in observations))
        total = {key: sum(row[key] for row in observations) for key in sorted(fields)}
        if complete:
            require(total["actual_syscalls"] == total["completed_returns"] == 2 * sum(CALLS[group].values()),
                    "Original complete vector/ioctl call totals differ")
            if group in ("iovec", "piov", "piov2"):
                pair = {"iovec": ("readv_calls", "writev_calls"), "piov": ("preadv_calls", "pwritev_calls"),
                        "piov2": ("preadv2_calls", "pwritev2_calls")}[group]
                positive = pair + ("vector_import_noncontiguous_transfers", "vector_payload_noncontiguous_transfers",
                    "complete_1024_vector_imports", "vector_partial_results", "sparse_zero_prefix_effects")
                if group == "piov2":
                    positive += ("current_offset_vector_calls", "actual_status_flag_observation_calls")
                require(all(total[key] > 0 for key in positive), "Original vector transfer coverage differs")
            elif group == "fionread":
                positive = ("legacy_fionread_calls", "successful_fionread_calls", "fionread_faults", "faulting_partial_plans",
                    "zero_prefix_plans", "owner_refusals", "noncontiguous_two_segment_transfers", "cursor_queries", "flag_queries")
                require(all(total[key] > 0 for key in positive) and
                        total["full_width_enotty_returns"] == total["unsupported_owner_sentinels"] == 52,
                        "Original FIONREAD coverage differs")
            else:
                exact = dict(ioctl_calls=96, cloexec_calls=64, successful_cloexec_calls=48,
                    ebadf_returns=24, enotty_returns=24, independent_reference_effect_matches=48, reference_observation_comparisons=144)
                require(all(total[key] == value for key, value in exact.items()), "Original Linux/cloexec effects coverage differs")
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
                "general_ioctl_or_execve_qualified", "supervisor_fault_recovery_qualified",
                "initial_six_frame_release_qualified", "scheduler_or_smp_qualified")), "Vector/ioctl candidate scope differs")
    selected = cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == selected, "Vector/ioctl case inventory differs")
    expected = totals(report["results"])
    require(all(type(report[key]) is int and report[key] == value for key, value in expected.items()) and
            report["group_results"] == group_contracts(report["results"]), "Vector/ioctl aggregate totals differ")
    full = selected == cases()
    require(report["full_vector40_matrix_qualified"] is full, "Filtered vector/ioctl selection was promoted")
    if full:
        require((report["boots"], report["actual_syscalls"], report["completed_returns"]) == (40, 1312, 1312),
                "Complete vector/ioctl40 campaign differs")
    return selected


def encoded_stimulus(case, observer):
    rows = [dict(row) for row in observer.oracle.plan(case["variant"])]
    seeds, names = [], []
    if case["group"] in ("piov", "piov2"):
        for row in rows:
            if row.get("seed_fill"):
                row["action"] |= 65535 << 32
            elif "seed_record" in row:
                require(len(row["seed_record"]) == 5, "Original positional-vector seed record differs")
                seeds.append(row["seed_record"])
                row["action"] |= len(seeds) << 32
    for row in rows:
        value = bytes.fromhex(row.get("path_hex", ""))
        if value:
            require(len(value) <= 64, "Vector/ioctl pathname exceeds original bound")
            if value not in names:
                names.append(value)
            row["action"] |= (len(value) << 40) | (names.index(value) << 48)
    packed = b"".join(struct.pack("<8Q", *(row[key] for key in
        ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9", "action"))) for row in rows)
    seed_bytes = b"".join(struct.pack("<5Q", *(value & ((1 << 64) - 1) for value in row)) for row in seeds)
    return rows, packed, b"".join(value.ljust(64, b"\0") for value in names), seed_bytes


def bind_seed_table(code, plan_offset, seed_bytes):
    """Resolve the actual RIP-relative seed pointer, then compare every literal."""
    require(bool(seed_bytes) and len(seed_bytes) % 40 == 0, "Empty positional-vector seed table")
    found = []
    for hit in re.finditer(b"\x48\x8d\x35", code[:plan_offset]):
        at = hit.start()
        if at + 7 > plan_offset:
            continue
        target = at + 7 + int.from_bytes(code[at + 3:at + 7], "little", signed=True)
        if at + 7 <= target <= plan_offset - len(seed_bytes) and code[target:target + len(seed_bytes)] == seed_bytes:
            found.append((at, target))
    require(len(found) == 1, "Actual positional-vector seed pointer or complete literal table differs")
    return dict(seed_records=len(seed_bytes) // 40, linked_seed_bytes=len(seed_bytes),
                actual_rip_relative_seed_pointer_bound=True)


def stimulus_binding(directory, case, fixture, module, observer, matrix):
    program = fixture["program"]
    plan, packed, names, seeds = encoded_stimulus(case, observer)
    require(program["variant"] == case["variant"] and program["plan"] == plan and
            type(program["actual_syscall_goal"]) is int and
            program["actual_syscall_goal"] == len(plan) == CALLS[case["group"]][case["variant"]] and
            fixture["block_size"] == case["block_size"] and fixture["missing_second"] is False and
            program["bad_magic"] is False and program["elf_kind"] == 2 and program["snapshot_record_bytes"] == 192,
            "Original vector/ioctl disk workload differs")
    require((module is not None) == bool(case["module_bytes"]), "Vector/ioctl module presence differs")
    if module is not None:
        require(module["path"] == str(directory / "module.bin") and
                len(read_receipt(module)) == case["module_bytes"], "Vector/ioctl module extent differs")
    for name in ("source", "object", "linked", "syscall_plan", "pathname_inputs"):
        read_receipt(program[name])
    require(program["syscall_plan"]["path"] == str(directory / "program/syscall-plan.bin") and
            program["pathname_inputs"]["path"] == str(directory / "program/path-inputs.bin") and
            read_receipt(program["syscall_plan"]) == packed and read_receipt(program["pathname_inputs"]) == names and
            roles.strict_json((directory / "program/program.json").read_bytes()) == program,
            "Original vector/ioctl program record or binary inputs differ")
    parsed = matrix.support.elf(read_receipt(program["linked"]))
    section = parsed["sections"][".text"]
    code, symbols = section["data"], program["symbols"]
    require(set(symbols) == {"_start", "user_page", "user_syscall", "user_return", "user_pause", "user_pause_end"} and
            all(parsed["symbols"][name]["value"] == value for name, value in symbols.items()),
            "Original vector/ioctl user symbol inventory differs")
    at = parsed["symbols"]["user_plan"]["value"] - section["address"]
    require(0 <= at <= len(code) - len(packed) and code[at:at + len(packed)] == packed and
            parsed["symbols"]["user_plan_end"]["value"] == section["address"] + at + len(packed) and
            parsed["symbols"]["path_inputs"]["value"] == section["address"] + at + len(packed) and
            code[at + len(packed):] == names, "Actual linked vector/ioctl table or pathname inputs differ")
    seed_binding = bind_seed_table(code, at, seeds) if case["group"] in ("piov", "piov2") else None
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
            matrix.support.disk.elf_oracle.reference(image) == 0, "Complete loaded vector/ioctl ELF differs")
    return dict(original_vector_ioctl_stimulus_bound=True, complete_loaded_user_text_bound=True,
        linked_syscall_table_bytes=len(packed), linked_pathname_input_bytes=len(names),
        seed_table=seed_binding, syscall_goal=len(plan), module_bytes=case["module_bytes"])


def machine_binding(directory, case, result, built, qemu, observers, matrix):
    machine, fixture, module = result["machine"], result["fixture"], result["module"]
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and
            machine["returncode"] == 0 and machine["image"] == built["executable"]["image"] and
            machine["readonly_media"] is False, "Saved vector/ioctl machine differs")
    stimulus = stimulus_binding(directory, case, fixture, module, observers[case["group"]], matrix)
    argv = machine["command"]
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]) is not None, "Vector/ioctl QMP transport differs")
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
    require(argv == expected, "Vector/ioctl QEMU command has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[key] == machine[key] for key in
                ("command", "image", "started_monotonic_ns", "timeout_seconds", "termination_method")) and
            launch["readonly_media"] is False and launch["dumps"] == {}, "Original vector/ioctl launch receipt differs")
    require(machine["timeout_seconds"] == 300 and machine["started_monotonic_ns"] <
            machine["stopped_monotonic_ns"] < machine["finished_monotonic_ns"], "Vector/ioctl observation timing differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(),
        machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    cpu = read_receipt(machine["cpu_registers_snapshot"]).decode()
    pic = read_receipt(machine["pic_registers_snapshot"]).decode()
    require(matrix.support.cpu_registers(cpu) == machine["cpu"], "Vector/ioctl CPU parse differs")
    for row in machine["dumps"].values():
        require(len(read_receipt(row["file"])) == row["bytes"], "Vector/ioctl physical dump extent differs")
    observations = [dict(stopped_monotonic_ns=machine["stopped_monotonic_ns"], cpu_text=cpu,
        pic_text=pic, dumps=list(machine["dumps"].values()))]
    require((directory / "user-memory-prediction/prediction.json").is_file(), "Vector/ioctl loader prediction absent")
    strict = matrix.qmp_observation_binding(directory, case, built, journal, [machine], observations)
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True,
        complete_cpu_and_pic_bound=True, original_stopped_snapshot_bound=True, **strict, **stimulus)


def prediction_binding(result, built, observer, matrix):
    machine = result["machine"]
    loader, initial, claimed, expected = observer.common.predictions(machine,
        built["physical_binding"]["symbols"], result["fixture"], memory_oracle=observer.oracle)
    pages = sorted(expected["vm"].contents)
    wanted = dict(initial_frames=claimed["physical_pages"], anonymous_frames=pages,
        actual_loader_rows=loader["rows"], actual_loader_modules=loader["modules"],
        original_metadata_sha256=matrix.candidate.sha(initial["metadata"]), from_requests_and_independent_allocator=True,
        from_native_reply_or_page_tables=False, includes_freed_pages_with_retained_contents=True)
    require(machine["owned_stat_page_prediction"] == matrix.json_value(wanted) and
            machine["user_memory_dump_prediction"] == matrix.json_value(dict(physical_pages=claimed["physical_pages"],
                bytes=24576, from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False)) and
            {key for key in machine["dumps"] if key.startswith("owned-")} ==
                {"owned-stat-anonymous-%08x" % page for page in pages}, "Complete original vector/ioctl physical prediction differs")
    return dict(independent_loader_and_request_prediction_bound=True, complete_anonymous_frames=len(pages),
                initial_six_frames_retained=True, native_results_used_as_expected=False)


def compare_observations(directory, replay, group, saved, actual):
    """Check both authentic scratch pathname roles without rewriting a receipt."""
    require(set(actual) == set(saved), "Vector/ioctl complete observation fields differ")
    scratch = group in ("iovec", "piov", "piov2")
    for name in saved:
        if scratch and name == "expected_vector_scratch":
            filename = "expected-" + group + "-scratch.bin"
            require(saved[name]["path"] == str(directory / filename) and actual[name]["path"] == str(replay / filename) and
                    actual[name]["path"] != saved[name]["path"] and
                    read_receipt(actual[name]) == read_receipt(saved[name]) and
                    actual[name]["bytes"] == saved[name]["bytes"] == 40960 and
                    actual[name]["sha256"] == saved[name]["sha256"], "Original and replay vector scratch receipt roles differ")
        else:
            require(actual[name] == saved[name], "Complete original vector/ioctl observation differs: " + name)
    require(("expected_vector_scratch" in saved) is scratch, "Vector scratch observation role differs")


def readback(directory, replay, case, result, built, observers, reference, matrix):
    observer = observers[case["group"]]
    prediction = prediction_binding(result, built, observer, matrix)
    replay.mkdir()
    for name in ("debug.log", "hardware.log"):
        (replay / name).write_bytes((directory / name).read_bytes())
    module = Path(result["module"]["path"]) if result["module"] else None
    args = (replay, built, result["fixture"], result["machine"], module)
    observed = observer.observe(*args, reference) if case["group"] == "cloexec" else observer.observe(*args)
    actual = matrix.json_value(observed)
    compare_observations(directory, replay, case["group"], result["observations"], actual)
    require(roles.strict_json((replay / "observations.json").read_bytes()) == actual,
            "Actual vector/ioctl replay record differs from returned observations")
    files = {"debug.log", "hardware.log", "expected-calls.json", "expected-memory.json"}
    if case["group"] in ("iovec", "piov", "piov2"):
        files.update(("expected-" + case["group"] + "-calls.json", "expected-" + case["group"] + "-scratch.bin"))
    elif case["group"] == "fionread":
        files.add("expected-fionread-calls.json")
    else:
        files.update(("cloexec-calls.json", "linux-effect-comparisons.json"))
    require({path.name for path in replay.iterdir()} == files | {"observations.json"} and
            all((replay / name).read_bytes() == (directory / name).read_bytes() for name in files),
            "Complete original vector/ioctl replay artifacts differ")
    return dict(status="PASS", complete_original_observer_fields_rechecked=True,
        complete_expected_calls_memory_and_scratch_rechecked=True, distinct_scratch_receipt_roles_checked=case["group"] in ("iovec", "piov", "piov2"),
        **prediction, new_guest_executions=0, new_native_host_calls=0)
