#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit runtime102 roles for four original VFS consumer campaigns."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import re
import struct
import sys
import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-vfs-selection.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
CONSUMERS = {
    "large-directory": ("test-disk-init-large-directories", "test_disk_init_large_directories"),
    "path-stat": ("test-disk-init-path-stat-runtime", "test_disk_init_path_stat_runtime"),
    "newfstatat": ("test-disk-init-newfstatat-runtime", "test_disk_init_newfstatat_runtime"),
    "usercopy": ("test-disk-init-usercopy-runtime", "test_disk_init_usercopy_runtime"),
}
GROUPS = tuple(CONSUMERS)
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Ambiguous runtime workflow target inventory")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(n) is str for n in targets) and
            len(targets) == len(set(targets)), "Malformed runtime target inventory")
    recipes = Path(makefile).read_text().replace("\\\n", " ")
    for target, module in CONSUMERS.values():
        blocks = re.findall(r"^" + re.escape(target) + r":[^\n]*\n((?:\t[^\n]*\n)+)", recipes, re.M)
        require(target in targets and len(blocks) == 1 and re.search(
            r"\$\(disk_init_runtime_consumer\)\s+tests/" + re.escape(module) + r"\.py(?:\s|$)", blocks[0]),
            "Selected VFS consumer recipe changed: " + target)
        require("--root-paths" not in blocks[0] and "--fixture-only" not in blocks[0], "Different VFS profile")
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_targets=[v[0] for v in CONSUMERS.values()])


def cases(selected=None):
    rows = []
    for group in GROUPS:
        for board in ("pc", "q35"):
            for variant in (("a",) if group == "large-directory" else ("a", "b")):
                copied = group == "usercopy"
                rows.append(dict(name=group + "-" + board + "-" + variant, group=group, board=board,
                    variant=variant, kind="positive", ram_mib=32 if copied and variant == "b" else 64,
                    block_size=1024 if variant == "a" else 4096, module_bytes=1024 if copied and variant == "b" else 0,
                    readonly=False, timeout_seconds=300 if copied else 180))
    if selected is None:
        return rows
    require(type(selected) is list and bool(selected) and len(selected) == len(set(selected)) and
            set(selected) <= {r["name"] for r in rows}, "Unknown, empty or repeated VFS selection")
    return [r for r in rows if r["name"] in selected]


def selected_cases(names=None, groups=None):
    require(names is None or groups is None, "Choose exact VFS cases or groups")
    if groups is not None:
        require(type(groups) is list and bool(groups) and len(groups) == len(set(groups)) and
                set(groups) <= set(GROUPS), "Unknown, empty or repeated VFS group")
        names = [r["name"] for r in cases() if r["group"] in groups]
    return names, cases(names)


def expected_counts(case):
    count = {"large-directory": {"a": 66}, "path-stat": {"a": 30, "b": 29},
             "newfstatat": {"a": 47, "b": 47}, "usercopy": {"a": 29, "b": 29}}[case["group"]][case["variant"]]
    exits = int(case["group"] in ("path-stat", "newfstatat") and case["variant"] == "b")
    return dict(actual_syscalls=count, completed_returns=count - exits, terminal_calls=exits)


def bind_module(name, root):
    path = Path(root) / "tests" / (name + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained VFS observer changed: " + name)
    module = roles.load_module(name, path)
    require(Path(module.__file__).resolve() == path.resolve(), "VFS observer import role changed")
    return module


def select(report_path):
    candidate, matrix, built, baseline = roles.select(report_path)
    original_root = candidate.BASELINE_ROOT
    names = [CONSUMERS[g][1] for g in ("path-stat", "newfstatat", "usercopy", "large-directory")]
    loaded = {name: bind_module(name, original_root) for name in names}
    observers = {g: loaded[name] for g, (_, name) in CONSUMERS.items()}
    require(all(m.support is matrix.support for m in observers.values()), "VFS guest support role changed")
    require(observers["newfstatat"].prior_runtime is observers["path-stat"] and
            all(observers[g].original is matrix.legacy for g in ("path-stat", "newfstatat", "large-directory")) and
            observers["usercopy"].ordinary is matrix.legacy, "VFS original observer graph changed")
    references = ("disk_init_pmm_observer", "disk_init_path_stat_support", "disk_init_newfstatat_support",
                  "disk_init_fstat_support", "disk_init_usercopy_runtime_support", "test_ext2_large_directories_e2fsprogs")
    for name in references:
        path = original_root / "tests" / (name + ".py")
        require(Path(sys.modules[name].__file__).resolve() == path.resolve() and
                path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "VFS reference role changed: " + name)
    require(built["executable"]["executable_binding"]["original_whole_objects_retained"] == 101 and
            built["physical_transport"]["initial_writable_storage_unchanged"] is True and
            {"native_disk_init_usercopy_frame", "native_disk_init_usercopy"} <=
            set(built["physical_binding"]["symbols"]), "Candidate VFS ancestry differs")
    for group in ("path-stat", "newfstatat", "usercopy"):
        provider = observers[group].oracle if group == "usercopy" else observers[group]
        for variant in ("a", "b"):
            require(len(provider.plan(variant)) == expected_counts(dict(group=group, variant=variant))["actual_syscalls"],
                    "Original VFS plan count changed")
    selection = dict(schema=SCHEMA, baseline_selection=baseline, runtime_report=baseline["runtime_report"],
        runtime_image=built["executable"]["image"], consumer_roles={g: identity(m.__file__) for g, m in observers.items()},
        reference_roles={n: identity(sys.modules[n].__file__) for n in references}, adapter=identity(__file__),
        workflow=workflow_inventory(), candidate_native_objects=102, original_baseline_objects=101,
        original_observer_bodies_reused=True, original_consumer_main_executed=False,
        validator_functions_replaced=False, root_paths=False, fixture_only=False)
    return candidate, matrix, built, observers, selection


def source_inputs(candidate, matrix, built, observers, runner):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), WORKFLOW, MAKEFILE, *(Path(m.__file__) for m in observers.values())):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def scope(report, built):
    roles.built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 102 and
            type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
            report["original_observer_bodies_reused"] is True and
            all(report[k] is False for k in ("default_profile_changed", "runtime_qualified",
                "full_runtime_consumer_matrix_qualified", "original_consumer_main_executed",
                "validator_functions_replaced", "prior_guest_credit_transferred", "historical_reports_rewritten",
                "root_paths", "fixture_only", "general_usercopy_qualified", "scheduler_or_smp_qualified")),
            "VFS campaign scope differs")
    selected = cases(report["selected_cases"])
    require([r["case"] for r in report["results"]] == selected, "VFS case inventory differs")
    for row in report["results"]:
        expected = expected_counts(row["case"])
        observed = row["result"]["observations"]
        require(observed["status"] == "PASS" and all(type(observed[k]) is int and observed[k] == expected[k]
                for k in ("actual_syscalls", "completed_returns")), "Observed VFS execution totals differ")
        if row["case"]["group"] in ("path-stat", "newfstatat"):
            require(observed["terminal_calls"] == expected["terminal_calls"] and observed["terminal_returns"] == 0,
                    "VFS terminal semantics differ")
        if row["case"]["group"] == "newfstatat":
            require(observed["absolute_root_path_calls"] == 0 and observed["fixed_resident_cwd_calls"] == 1,
                    "newfstatat workload scope differs")
        if row["case"]["group"] == "usercopy":
            require(observed["actual_supervisor_page_faults"] == 0 and observed["all_anonymous_pages_released"] is True and
                    observed["initial_six_frames_retained"] is True, "Usercopy ownership or fault scope differs")
    totals = {key: sum(expected_counts(c)[key] for c in selected)
              for key in ("actual_syscalls", "completed_returns", "terminal_calls")}
    totals["boots"] = len(selected)
    require(all(type(report[k]) is int and report[k] == v for k, v in totals.items()), "VFS aggregate totals differ")
    groups = {g: sum(c["group"] == g for c in selected) for g in GROUPS}
    require(report["case_groups"] == groups and report["full_vfs14_matrix_qualified"] is (selected == cases()),
            "Filtered VFS campaign was promoted")
    if report["full_vfs14_matrix_qualified"]:
        require(totals == dict(boots=14, actual_syscalls=554, completed_returns=550, terminal_calls=4),
                "Complete VFS14 campaign differs")
    return selected


def large_directory_binding(fixture, observer):
    proof = fixture["large_directory"]
    raw = Path(fixture["image"]).read_bytes()
    original = Path(proof["original_image"]).read_bytes()
    require(observer.sha(raw) == fixture["image_sha256"] == proof["image_sha256"] and
            observer.sha(original) == proof["original_image_sha256"] and
            proof["schema"] == "heptakernel.disk-init-large-directory-fixture.v1" and
            proof["directory_logical_blocks"] == 270 and proof["double_start_block"] == 268 and
            proof["fsck_exit_code"] == 0 and proof["fsck_clean"] is True, "Large directory fixture differs")
    def root_inode(image):
        first, ipg = struct.unpack_from("<I", image, 1044)[0], struct.unpack_from("<I", image, 1064)[0]
        size = struct.unpack_from("<H", image, 1112)[0]
        require(ipg > 1 and 128 <= size <= 1024 and size % 128 == 0, "Root inode geometry differs")
        table = struct.unpack_from("<I", image, (first + 1) * 1024 + 8)[0]
        return table * 1024 + size
    inode, old_inode = root_inode(raw), root_inode(original)
    require(inode == proof["root_inode_offset"] and struct.unpack_from("<I", raw, inode + 4)[0] == 270 * 1024,
            "Large directory root size differs")
    blocks = observer.directory_fixture.directory_blocks(raw, 1024, inode, 270)
    old_size = struct.unpack_from("<I", original, old_inode + 4)[0]
    require(old_size % 1024 == 0 and 0 < old_size < 268 * 1024, "Original directory extent differs")
    # The retained large-directory parser deliberately requires double-indirect
    # geometry. The original small root uses direct/single-indirect blocks.
    old_count = old_size // 1024
    old_blocks = [struct.unpack_from("<I", original, old_inode + 40 + 4 * i)[0]
                  for i in range(min(old_count, 12))]
    if old_count > 12:
        indirect = struct.unpack_from("<I", original, old_inode + 88)[0]
        require(0 < indirect < len(original) // 1024, "Original root indirect block is invalid")
        old_blocks += [struct.unpack_from("<I", original, indirect * 1024 + 4 * i)[0]
                       for i in range(old_count - 12)]
    require(len(old_blocks) == len(set(old_blocks)) == old_count and
            all(0 < block < len(original) // 1024 for block in old_blocks),
            "Original root block inventory differs")
    records = observer.directory_records(raw, blocks)
    before = observer.directory_records(original, old_blocks)
    require(observer.active_entries(records) == observer.active_entries(before), "Active root entries changed")
    moves = proof["moved_entries"]
    require([m["name"] for m in moves] == ["bin", "vfs"], "Large directory target inventory differs")
    for logical, name, move in zip((268, 269), (b"bin", b"vfs"), moves, strict=True):
        entries = [r for r in records if r["inode"] and r["name"] == name]
        old = [r for r in before if r["inode"] and r["name"] == name]
        require(len(entries) == len(old) == 1 and entries[0]["logical"] == logical and
                entries[0]["inode"] == old[0]["inode"] == move["inode"] and entries[0]["kind"] == 2 and
                move["target_logical_block"] == logical and move["target_physical_block"] == blocks[logical],
                "Required directory is absent from its distinct double-indirect block")
    return dict(complete_root_entries_preserved=True, root_logical_blocks=270,
                required_directory_blocks=[268, 269], independent_raw_directory_rechecked=True)


def stimulus_binding(directory, case, fixture, module, observers, matrix):
    group, program = case["group"], fixture["program"]
    observer = observers[group]
    require(fixture["block_size"] == case["block_size"] and fixture["missing_second"] is False and
            program["variant"] == case["variant"] and program["actual_syscall_goal"] == expected_counts(case)["actual_syscalls"] and
            program["bad_magic"] is False and program["elf_kind"] == 2, "Selected VFS stimulus differs")
    require((module is not None) == bool(case["module_bytes"]), "VFS module presence differs")
    if module is not None:
        require(module["path"] == str(directory / "module.bin") and len(read_receipt(module)) == case["module_bytes"],
                "VFS module extent differs")
    if group == "large-directory":
        plan = matrix.support.stimulus("a")
    elif group == "usercopy":
        plan = observer.oracle.plan(case["variant"])
    else:
        plan = observer.plan(case["variant"])
    packed = (b"".join(matrix.support.words(*(row[n] for n in ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9", "action"))) for row in plan)
              if group == "usercopy" else matrix.support.syscall_plan_bytes(plan))
    require(program["plan"] == plan and (directory / "program/syscall-plan.bin").read_bytes() == packed,
            "Original VFS syscall plan differs")
    for key in ("source", "object", "linked"):
        read_receipt(program[key])
    parsed = matrix.support.elf(read_receipt(program["linked"]))
    code = parsed["sections"][".text"]
    table = parsed["symbols"]["user_plan"]["value"] - code["address"]
    require(0 <= table <= len(code["data"]) - len(packed) and code["data"][table:table + len(packed)] == packed and
            all(parsed["symbols"][n]["value"] == v for n, v in program["symbols"].items()), "Linked VFS stimulus differs")
    image = read_receipt({key: program[key] for key in ("path", "bytes", "sha256")})
    require(len(image) == 4352 and image[:7] == b"\x7fELF\x02\x01\x01" and int.from_bytes(image[16:18], "little") == 2 and
            program["entry_offset"] == (0x100 if case["variant"] == "a" else 0x180) and
            program["entry"] == matrix.support.CODE + program["entry_offset"] == code["address"] and
            len(code["data"]) == program["code_bytes"] and program["code_file_bytes"] == program["entry_offset"] + len(code["data"]) <= 4096 and
            matrix.candidate.sha(code["data"]) == program["code_sha256"] and
            image[program["entry_offset"]:program["code_file_bytes"]] == code["data"] and
            matrix.candidate.sha(image[4096:]) == program["data_sha256"], "Loaded VFS program differs from linked bytes")
    if group in ("path-stat", "newfstatat"):
        numbers = [4, 5, 6] + ([262] if group == "newfstatat" else [])
        require(program["stat_observation_numbers"] == numbers and program["full_stat_records_observed"] is True and
                program["stat_record_bytes"] == 144 and program["stat_records_offset"] == 8192,
                "Complete VFS stat observation profile differs")
        if group == "newfstatat":
            require(program["all_slash_root_path_scope"] is False, "Root-path profile was substituted")
    elif group == "usercopy":
        require(read_receipt(program["syscall_plan"]) == packed and
                program["snapshot_record_bytes"] == observer.oracle.SNAPSHOT_BYTES, "Usercopy snapshot profile differs")
    else:
        require(program["full_stat_records_observed"] is False, "Large-directory stimulus was replaced")
    result = dict(complete_loaded_user_text_bound=True, original_syscall_plan_bound=True,
                  syscall_goal=expected_counts(case)["actual_syscalls"], module_bytes=case["module_bytes"])
    if group == "large-directory":
        result["large_directory"] = large_directory_binding(fixture, observer)
    return result


def machine_binding(directory, case, result, built, qemu, observers, matrix):
    machine, fixture, module = result["machine"], result["fixture"], result.get("module")
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and machine["returncode"] == 0 and
            machine["image"] == built["executable"]["image"] and machine["readonly_media"] is False,
            "Saved VFS machine differs")
    stimulus = stimulus_binding(directory, case, fixture, module, observers, matrix)
    argv = machine["command"]
    chars = [argv[i + 1] for i, v in enumerate(argv) if v == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]), "VFS QMP transport differs")
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [qemu, "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64", "-smp", "1", "-m", str(case["ram_mib"]) + "M",
        "-nodefaults", "-no-user-config", "-display", "none", "-serial", "none", "-no-reboot", "-kernel", built["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=fixture["image"], **{"node-name": "ext2-file", "read-only": False, "auto-read-only": False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file", **{"node-name": "ext2", "read-only": False, "auto-read-only": False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(directory / "debug.log"), "-device", "isa-debugcon,iobase=0xe9,chardev=debug",
        "-chardev", chars[1], "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(directory / "hardware.log")]
    if module is not None:
        expected += ["-initrd", module["path"]]
    require(argv == expected, "VFS launch has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[k] == machine[k] for k in ("command", "image", "started_monotonic_ns", "timeout_seconds", "termination_method")) and
            launch["readonly_media"] is False and launch["dumps"] == {} and machine["timeout_seconds"] == case["timeout_seconds"] and
            machine["started_monotonic_ns"] < machine["stopped_monotonic_ns"] < machine["finished_monotonic_ns"], "VFS launch scope differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(), machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    cpu, pic = (read_receipt(machine[n + "_registers_snapshot"]).decode() for n in ("cpu", "pic"))
    require(matrix.support.cpu_registers(cpu) == machine["cpu"], "VFS CPU snapshot differs")
    for row in machine["dumps"].values():
        require(len(read_receipt(row["file"])) == row["bytes"], "VFS dump extent differs")
    observations = [dict(stopped_monotonic_ns=machine["stopped_monotonic_ns"], cpu_text=cpu, pic_text=pic, dumps=list(machine["dumps"].values()))]
    qmp = matrix.qmp_observation_binding(directory, case, built, journal, [machine], observations)
    return dict(exact_command_bound=True, complete_stopped_observation_bound=True, **stimulus, **qmp)
