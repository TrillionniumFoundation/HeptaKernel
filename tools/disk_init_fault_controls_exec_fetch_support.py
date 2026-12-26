#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original init-file refusal cases with explicit runtime102 and fixture roles."""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import re
import struct
import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
TARGET = "test-disk-init-exec-fetch-runtime"
OBSERVER = "test_disk_init_exec_fetch_runtime"
KINDS = ("missing-init", "directory-init", "oversize-init", "empty-init", "bad-read-block")
PHASES = dict(zip(KINDS, (5, 6, 5, 7, 6), strict=True))
STATUSES = dict(zip(KINDS, (-2, -21, -27, 1, -5), strict=True))
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Exec-fetch workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(t) is str for t in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, "Exec-fetch target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    blocks = re.findall(r"^" + TARGET + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
    require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" + OBSERVER +
            r"\.py(?:\s|$)", blocks[0]), "Exec-fetch consumer recipe differs")
    return dict(workflow=identity(workflow), makefile=identity(makefile), target_count=len(targets),
                targets=targets, selected_targets=[TARGET])


def cases():
    return [dict(name="exec-fetch-" + board + "-" + kind, group="exec-fetch-refusal", board=board,
        kind=kind, variant="a", block_size=4096 if kind in ("oversize-init", "bad-read-block") else 1024,
        ram_mib=64, readonly=True, module_bytes=0) for board in ("pc", "q35") for kind in KINDS]


def select(report_path):
    candidate, matrix, built, baseline = roles.select(report_path)
    path = candidate.BASELINE_ROOT / "tests" / (OBSERVER + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained exec-fetch observer changed")
    observer = roles.load_module(OBSERVER, path)
    require(observer.support is matrix.support and observer.baseline is matrix.legacy and observer.KINDS == KINDS,
            "Original exec-fetch observer or case roles differ")
    selection = dict(schema="heptakernel.disk-init-fault-controls-exec-fetch-selection.v1",
        runtime_report=baseline["runtime_report"], baseline_selection=baseline,
        observer=identity(path), adapter=identity(__file__), workflow=workflow_inventory(),
        original_cases=list(KINDS), candidate_native_objects=102,
        original_mutation_body_reused=True, original_observer_body_reused=True,
        original_consumer_main_executed=False, validator_functions_replaced=False,
        one_unchanged_runtime_image=True)
    return candidate, matrix, built, observer, selection


def source_inputs(candidate, matrix, built, observer, runner):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), Path(observer.__file__), WORKFLOW, MAKEFILE):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def init_inode(disk, block_size):
    """Read this fixture's two direct-block directory levels without HIA code."""
    require(len(disk) == 4194304 and block_size in (1024, 4096), "Exec-fetch disk geometry differs")
    u16 = lambda offset: struct.unpack_from("<H", disk, offset)[0]
    u32 = lambda offset: struct.unpack_from("<I", disk, offset)[0]
    log_block = u32(1024 + 24)
    require(u16(1024 + 56) == 0xef53 and u32(1024 + 76) == 1 and log_block in (0, 2) and
            1024 << log_block == block_size and u32(1024 + 4) * block_size == len(disk),
            "Exec-fetch ext2 superblock differs")
    inode_count, per_group, stride = u32(1024), u32(1024 + 40), u16(1024 + 88)
    first_data = u32(1024 + 20)
    require(inode_count > 0 and per_group > 0 and stride in (128, 256) and
            first_data == int(block_size == 1024), "Exec-fetch inode geometry differs")

    def inode(number):
        require(type(number) is int and 1 <= number <= inode_count, "Exec-fetch inode number outside image")
        group, index = divmod(number - 1, per_group)
        descriptor = (first_data + 1) * block_size + group * 32
        require(descriptor + 32 <= len(disk), "Exec-fetch inode group descriptor outside image")
        offset = u32(descriptor + 8) * block_size + index * stride
        require(block_size <= offset and offset + stride <= len(disk), "Exec-fetch inode table outside image")
        mode, size = u16(offset), u32(offset + 4)
        if mode & 0xf000 == 0x8000:
            size |= u32(offset + 108) << 32
        return dict(number=number, offset=offset, mode=mode, size=size, links=u16(offset + 26),
            sectors=u32(offset + 28), blocks=list(struct.unpack_from("<15I", disk, offset + 40)))

    def entry(directory, name):
        require(directory["mode"] & 0xf000 == 0x4000 and 0 < directory["size"] <= 12 * block_size,
                "Exec-fetch directory exceeds bounded fixture layout")
        found = []
        for index in range((directory["size"] + block_size - 1) // block_size):
            block = directory["blocks"][index]
            require(0 < block < len(disk) // block_size, "Exec-fetch directory block outside image")
            at, end = block * block_size, (block + 1) * block_size
            while at < end:
                require(at + 8 <= end, "Exec-fetch truncated directory entry")
                number, length = u32(at), u16(at + 4)
                name_length = disk[at + 6]
                require(length >= 8 and length % 4 == 0 and at + length <= end and name_length <= length - 8,
                        "Exec-fetch directory record geometry differs")
                if number and disk[at + 8:at + 8 + name_length] == name:
                    found.append(number)
                at += length
        require(len(found) <= 1, "Exec-fetch duplicate directory entry")
        return found[0] if found else None

    bin_number = entry(inode(2), b"bin")
    require(bin_number is not None, "Exec-fetch fixture lost /bin")
    number = entry(inode(bin_number), b"init")
    return None if number is None else inode(number)


def bind_disk_condition(disk, fixture, kind):
    require(kind in KINDS, "Unknown exec-fetch refusal")
    row = init_inode(disk, fixture["block_size"])
    if kind == "missing-init":
        require(row is None and "/bin/init" not in fixture["metadata"] and "/bin/init" not in fixture["files"],
                "Missing-init fixture still resolves /bin/init")
    else:
        require(row is not None and [row["number"], row["mode"], row["size"], fixture["block_size"], row["sectors"],
            row["links"]] == fixture["metadata"]["/bin/init"], "Independent inode metadata differs")
        if kind == "directory-init":
            require(row["mode"] & 0xf000 == 0x4000, "Directory-init fixture is not a directory")
        else:
            require(row["mode"] & 0xf000 == 0x8000, "Exec-fetch fixture is not a regular file")
        if kind in ("oversize-init", "empty-init"):
            require(row["size"] == (65537 if kind == "oversize-init" else 0), "Exec-fetch replacement file size differs")
        if kind == "bad-read-block":
            require(row["size"] == 4352 and row["blocks"][0] == len(disk) // fixture["block_size"] + 7 ==
                fixture["invalid_first_data_block"], "Exec-fetch first block is not the exact invalid block")
    return dict(path="/bin/init", selected_condition=kind, complete_disk_bytes=len(disk), inode=row,
        bounded_direct_directory_reader=True, expected_metadata_from_actual_disk=True,
        native_parser_results_used_as_expected=False)


def mutation_commands(directory, fixture, kind, observer, tools):
    image, quote = fixture["image"], observer.fixtures._quote
    debugfs, fsck = tools["debugfs"]["path"], tools["e2fsck"]["path"]
    expected = []
    def change(label, operation):
        expected.append((label, [debugfs, "-w", "-R", operation, image]))
    def read(label, operation):
        expected.append((label, [debugfs, "-R", operation, image]))
    if kind != "bad-read-block":
        change("remove-init", "rm /bin/init")
    if kind == "directory-init":
        change("directory-init", "mkdir /bin/init")
    elif kind in ("oversize-init", "empty-init"):
        change("write-replacement", "write " + quote(directory / "replacement-init.bin") + " /bin/init")
    elif kind == "bad-read-block":
        change("invalid-first-data-block", "set_inode_field /bin/init block[0] " + str(4194304 // fixture["block_size"] + 7))
        read("independent-blocks", "blocks /bin/init")
    read("independent-missing-stat" if kind == "missing-init" else "independent-init-stat", "stat /bin/init")
    if kind in ("oversize-init", "empty-init"):
        read("independent-init-dump", "dump /bin/init " + quote(directory / "replacement-dump.bin"))
    if kind != "bad-read-block":
        expected.append(("fsck-final", [fsck, "-fn", image]))
    journal = fixture["fetch_mutation_commands"]
    require(len(journal) == len(expected) and roles.strict_json((directory / "commands.json").read_bytes()) == journal,
            "Exec-fetch mutation command inventory differs")
    outputs = {}
    for row, (label, argv) in zip(journal, expected, strict=True):
        require(set(row) == {"argv", "exit", "stdout", "stdout_sha256", "stderr", "stderr_sha256"} and
                row["argv"] == argv and type(row["exit"]) is int and row["exit"] == 0,
                "Exec-fetch original mutation command differs")
        for stream in ("stdout", "stderr"):
            path = directory / (label + "." + stream)
            raw = path.read_bytes()
            require(row[stream] == str(path) and observer.sha(raw) == row[stream + "_sha256"],
                    "Exec-fetch mutation output differs")
            if stream == "stdout":
                outputs[label] = raw
    if kind == "missing-init":
        require(b"Inode:" not in outputs["independent-missing-stat"], "Exec-fetch missing stat contains an inode")
    else:
        require(observer.fixtures.debugfs_metadata(outputs["independent-init-stat"].decode(), fixture["block_size"]) ==
                fixture["metadata"]["/bin/init"], "Exec-fetch independent stat capture differs")
    if kind == "bad-read-block":
        require(outputs["independent-blocks"].split() and int(outputs["independent-blocks"].split()[0]) ==
                fixture["invalid_first_data_block"], "Exec-fetch independent invalid-block capture differs")
    return dict(exact_original_mutation_commands=len(expected), complete_stdout_stderr_captures_bound=True)


def stimulus_binding(directory, case, result, frozen, observer, matrix, tools):
    fixture, original_program = result["fixture"], result["original_program"]
    original = roles.strict_json(read_receipt(result["original_fixture"]))
    require(result["original_fixture"]["path"] == str(directory / "disk/runtime-fixture.json") and
            original["program"] == original_program == roles.strict_json((directory / "program/program.json").read_bytes()) and
            original_program["frozen_monotonic_ns"] == original["frozen_monotonic_ns"] == frozen and
            frozen < original_program["created_monotonic_ns"] < original["created_monotonic_ns"] <
            result["fixture_frozen_monotonic_ns"] < result["machine"]["started_monotonic_ns"],
            "Exec-fetch original stimulus roles or chronology differ")
    # This is the real preserved positive fixture before the original mutation.
    # Its image hash remains historical; the final image is checked separately.
    base_case = dict(name=case["name"] + "-original-stimulus", group="exec-fetch-base-stimulus", board=case["board"],
        variant="a", kind="positive", block_size=case["block_size"], ram_mib=64, readonly=True, module_bytes=0)
    base_binding = matrix.stimulus_binding(directory, base_case, original, None)
    for key in ("source", "object", "linked"):
        read_receipt(original_program[key])
    require(roles.strict_json((directory / "exec-fetch-fixture.json").read_bytes()) == fixture,
            "Exec-fetch final fixture manifest differs")
    disk = Path(fixture["image"]).read_bytes()
    require(fixture["image"] == str(directory / "disk/ext2.img") and len(disk) == 4194304 and
            observer.sha(disk) == fixture["image_sha256"], "Exec-fetch final disk receipt differs")
    condition = bind_disk_condition(disk, fixture, case["kind"])
    command_binding = mutation_commands(directory, fixture, case["kind"], observer, tools)
    expected = copy.deepcopy(original)
    kind = case["kind"]
    if kind == "missing-init":
        expected["metadata"].pop("/bin/init")
        expected["files"].pop("/bin/init")
    else:
        expected["metadata"]["/bin/init"] = fixture["metadata"]["/bin/init"]
    if kind in ("oversize-init", "empty-init"):
        payload = directory / "replacement-init.bin"
        data = payload.read_bytes()
        require(len(data) == (65537 if kind == "oversize-init" else 0) and
                (directory / "replacement-dump.bin").read_bytes() == data,
                "Exec-fetch replacement authoring and independent dump differ")
        expected["program"] = dict(original_program, path=str(payload), bytes=len(data),
            sha256=observer.sha(data), controlled_non_elf_init_payload=True)
        expected["files"]["/bin/init"].update(payload_path=str(payload), size=len(data), sha256=observer.sha(data))
    if kind == "bad-read-block":
        expected["invalid_first_data_block"] = 4194304 // case["block_size"] + 7
    expected.update(image_sha256=observer.sha(disk), fetch_refusal_kind=kind,
        fetch_mutation_commands=fixture["fetch_mutation_commands"],
        final_manifest_authority="exec-fetch-fixture.json; earlier manifests retain pre-mutation identities")
    require(expected == fixture, "Exec-fetch fixture changed beyond original selected mutation")
    return dict(original_program_binding=base_binding, original_fixture=result["original_fixture"],
        original_fixture_disk_hash_is_historical=True, final_disk_condition=condition,
        actual_user_execution_credited=0, **command_binding)


def machine_binding(directory, case, result, built, frozen, observer, matrix, tools):
    machine, fixture = result["machine"], result["fixture"]
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and
            machine["returncode"] == 0 and machine["image"] == built["executable"]["image"] and
            machine["readonly_media"] is True, "Exec-fetch saved machine or image differs")
    stimulus = stimulus_binding(directory, case, result, frozen, observer, matrix, tools)
    argv = machine["command"]
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]) is not None,
            "Exec-fetch QMP transport changed")
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [tools["qemu"]["path"], "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
        "-m", "64M", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "none", "-no-reboot",
        "-kernel", built["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=fixture["image"],
            **{"node-name": "ext2-file", "read-only": True, "auto-read-only": False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
            **{"node-name": "ext2", "read-only": True, "auto-read-only": False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(directory / "debug.log"),
        "-device", "isa-debugcon,iobase=0xe9,chardev=debug", "-chardev", chars[1],
        "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(directory / "hardware.log")]
    require(argv == expected, "Exec-fetch guest command has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[key] == machine[key] for key in
            ("command", "image", "started_monotonic_ns", "timeout_seconds", "termination_method")) and
            launch["readonly_media"] is True and launch["dumps"] == {}, "Exec-fetch launch receipt changed")
    require(machine["timeout_seconds"] == 180 and machine["started_monotonic_ns"] < machine["stopped_monotonic_ns"] <
            machine["finished_monotonic_ns"], "Exec-fetch stopped snapshot chronology differs")
    debug = (f"disk-init stop phase=0x{PHASES[case['kind']]:016x} "
             f"status=0x{STATUSES[case['kind']] & ((1 << 64) - 1):016x}\n").encode()
    require(machine["stopped_reason"] == "runtime-fail-stop" and (directory / "debug.log").read_bytes() == debug,
            "Exec-fetch exact original refusal phase or full-width status differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(),
        machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    cpu = read_receipt(machine["cpu_registers_snapshot"]).decode()
    pic = read_receipt(machine["pic_registers_snapshot"]).decode()
    require(matrix.support.cpu_registers(cpu) == machine["cpu"], "Exec-fetch CPU snapshot parse differs")
    for row in machine["dumps"].values():
        require(len(read_receipt(row["file"])) == row["bytes"], "Exec-fetch saved dump extent differs")
    observations = [dict(stopped_monotonic_ns=machine["stopped_monotonic_ns"], cpu_text=cpu,
                         pic_text=pic, dumps=list(machine["dumps"].values()))]
    strict = matrix.qmp_observation_binding(directory, case, built, journal, [machine], observations)
    return dict(exact_guest_command_bound=True, complete_cpu_and_pic_bound=True,
        original_stopped_snapshot_bound=True, all_saved_dumps_bound=True, **strict, **stimulus)


def scope(report, built):
    roles.built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            all(report[key] is True for key in ("original_mutation_body_reused", "original_observer_body_reused",
                "one_runtime_image_for_all_cases", "original_parser_object_preserved")) and
            all(report[key] is False for key in ("default_profile_changed", "runtime_qualified",
                "full_runtime_consumer_matrix_qualified", "prior_guest_credit_transferred", "historical_reports_rewritten",
                "validator_functions_replaced", "original_consumer_main_executed", "execve_qualified",
                "initial_frame_release_qualified", "general_recovery_or_smp_claimed")), "Exec-fetch campaign scope differs")
    require([row["case"] for row in report["results"]] == cases(), "Exec-fetch campaign inventory differs")
    for row in report["results"]:
        case, result = row["case"], row["result"]
        observed = result["observations"]
        fetch, prepare = observed["native_exec_fetch"], observed["native_import_prepare"]
        calls = 1 if case["kind"] in ("missing-init", "oversize-init") else 2
        require(result["status"] == observed["status"] == "PASS" and observed["kind"] == case["kind"] and
                result["runtime_image"] == built["executable"]["image"] and result["disk_unchanged"] is True and
                fetch["attempted"] is True and fetch["original_parser_object_preserved"] is True and
                all(type(fetch[key]) is int and fetch[key] == value for key, value in
                    dict(parser_calls=calls, private_bytes_compared=256, complete_stat_reply_bytes_compared=48,
                         last_parser_phase=5 if calls == 1 else 6, assembly_parser_adapter_calls=0).items()) and
                prepare["final_phase"] == PHASES[case["kind"]] and prepare["final_import_count"] == 1 and
                prepare["complete_runtime_bytes_compared"] == 512 and
                all(type(observed[key]) is int and observed[key] == value for key, value in
                    dict(actual_syscalls=0, completed_returns=0, complete_native_elf_envelope_bytes_compared=65576,
                         full_device_snapshot_bytes_compared=4194304, snapshot_calls=1, sector_reads=8192).items()) and
                observed["actual_native_entry_from_disk"] is False and observed["execve_qualified"] is False,
                "Exec-fetch original refusal observations differ")
    totals = dict(boots=10, real_stat_calls=10, real_read_calls=6, actual_syscalls=0, completed_returns=0,
        private_work_bytes_compared=2560, full_file_stat_bytes_compared=480, full_elf_envelope_bytes_compared=655760,
        complete_readonly_disk_bytes_compared=41943040, candidate_native_objects=102,
        privileged_host_calls=0, new_native_compiler_executions=0, new_boot_assembler_executions=0,
        user_program_assembler_executions=10)
    require(report["full_exec_fetch10_matrix_qualified"] is True and
            all(type(report[key]) is int and report[key] == value for key, value in totals.items()),
            "Exec-fetch aggregate totals differ")
