#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Candidate-aware roles and complete stopped observations for original PMM10."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import re
import sys

import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-pmm-selection.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
TARGET = "test-disk-init-pmm-runtime"
OBSERVER = "test_disk_init_pmm_runtime"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
STABLE_ROOTS = (
    ("boot_work", 16384), ("pmm_work", 12288), ("pmm_metadata", 4096), ("pmm_init_state", 16),
    ("user_memory_work", 12288), ("user_memory_claim_state", 16),
    ("loader_alias_retire_state", 16), ("loader_alias_retire_receipt", 64),
    ("paging_request", 320), ("paging_receipt", 32), ("runtime_state", 256),
    ("frame_bridge_context", 13712), ("user_first", 8192), ("gs_descriptor", 32), ("process_state", 32),
)


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Current PMM workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(n) is str for n in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, "Current PMM target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    blocks = re.findall(r"^" + TARGET + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
    require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" + OBSERVER +
            r"\.py(?:\s|$)", blocks[0]), "Current PMM consumer recipe differs")
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_targets=[TARGET])


def cases(selected=None):
    result = []
    for board in ("pc", "q35"):
        for ram, variant, block, module in ((16, "a", 1024, 0), (32, "b", 4096, 1024),
                                          (64, "a", 1024, 4096), (96, "b", 4096, 0)):
            result.append(dict(name="pmm-" + board + "-" + str(ram) + "m", group="pmm", board=board,
                ram_mib=ram, variant=variant, block_size=block, module_bytes=module, kind="positive", readonly=False))
        result.append(dict(name="pmm-" + board + "-8m-refused", group="pmm", board=board,
            ram_mib=8, variant="a", block_size=1024, module_bytes=0, kind="low-ram", readonly=False))
    if selected is None:
        return result
    require(type(selected) is list and bool(selected) and len(selected) == len(set(selected)) and
            set(selected) <= {row["name"] for row in result}, "Unknown, empty or repeated PMM case")
    return [row for row in result if row["name"] in selected]


def select(report_path):
    candidate, matrix, built, previous = roles.select(report_path)
    original_root = candidate.BASELINE_ROOT
    path = original_root / "tests" / (OBSERVER + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained PMM observer differs from reviewed source")
    observer = roles.load_module(OBSERVER, path)
    require(observer.support is matrix.support and observer.ordinary is matrix.legacy and
            observer.timer is matrix.timer_observer, "PMM support, ordinary or timer role changed")
    modules = {"pmm_observer": observer, "pmm_reference": observer.pmm,
               "allocator_reference": observer.pmm.reference, "claim_reference": observer.pmm.claim_reference,
               "hardware_events": sys.modules[observer.hardware_events.__module__]}
    bound = {}
    for name, module in modules.items():
        source = Path(module.__file__).resolve()
        require(source.parent == (original_root / "tests").resolve() and
                source.read_bytes() == (ROOT / "tests" / source.name).read_bytes(), "Retained PMM source role differs: " + name)
        bound[name] = identity(source)
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    require(base["native_linked_object_count"] == base["native"]["linked_object_count"] == 101 and
            bool(base["native_pmm_binding"]), "Original complete PMM graph differs")
    coordinator = built["physical_transport"]["complete_physical_and_transport_bindings"]["memory_start"]
    require(coordinator["native_export"] == "native_disk_init_memory_start" and
            coordinator["root_bytes"] == [16384, 61504, 32] and coordinator["status_bits"] == 64 and
            coordinator["native_closed_graph_objects"] == 5 and coordinator["assembly_pmm_claim_calls"] == 0 and
            built["executable"]["executable_binding"]["original_whole_objects_retained"] == 101,
            "Candidate PMM coordinator or retained native graph differs")
    selection = dict(schema=SCHEMA, baseline34_selection=previous, runtime_report=previous["runtime_report"],
        runtime_image=built["executable"]["image"], source_roles=bound, selection_adapter=identity(__file__),
        workflow=workflow_inventory(), native_memory_start_binding=coordinator,
        original_pmm_body_unchanged=True, original_consumer_main_executed=False,
        validator_functions_replaced=False, candidate_native_objects=102, original_baseline_objects=101)
    return candidate, matrix, built, observer, selection


def source_inputs(candidate, matrix, built, runner, observer):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), WORKFLOW, MAKEFILE, Path(observer.__file__)):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def execution_counts(case, result):
    positive = case["kind"] == "positive"
    calls = (66 if case["variant"] == "a" else 88) if positive else 0
    snapshots = 2 if positive else 1
    controls = (53 + bool(case["module_bytes"])) if positive else 0
    wanted = dict(actual_syscalls=calls, completed_returns=calls, pmminit_calls=int(positive),
        user_memory_claim_calls=int(positive), kernel_user_page_allocations_executed=6 * int(positive),
        kernel_stack_page_allocations_executed=int(positive), kernel_page_frees_executed=0)
    require(all(type(result[key]) is int and result[key] == value for key, value in wanted.items()),
            "PMM execution totals differ from original case")
    require(len(result["machine"]["snapshots"]) == snapshots and len(result["observations"]) == snapshots and
            len(result["observer_controls"]) == controls and
            all(row["rejected"] is True and row["live_guest_modified"] is False for row in result["observer_controls"]) and
            len(result["actual_modules"]) == int(bool(case["module_bytes"])), "PMM snapshot, control or module inventory differs")
    require(result["disk_unchanged"] is True and result["live_guest_memory_modified"] is False and
            result["full_linux_acceptance"] == "HOLD" and
            result["post_claim_pmm_unchanged_across_resumed_irqs"] is positive and
            result["loader_alias_retirement_retained_across_resumed_irqs"] is positive,
            "PMM live-state or retained ownership scope differs")
    for key in ("actual_cpl3_irqs", "additional_idle_irqs", "modules_intersecting_allocator_window"):
        require(type(result[key]) is int and result[key] >= 0, "Noninteger PMM observation count")
    require((result["actual_cpl3_irqs"] >= 10 and result["additional_idle_irqs"] >= 8) if positive else
            result["actual_cpl3_irqs"] == result["additional_idle_irqs"] == 0, "PMM resumed IRQ scope differs")
    return dict(actual_syscalls=calls, completed_returns=calls, saved_snapshots=snapshots,
        native_pmm_initializations=int(positive), native_user_memory_claims=int(positive),
        actual_user_page_allocations=6 * int(positive), actual_stack_page_allocations=int(positive),
        actual_page_frees=0, early_memory_refusals=int(not positive), observer_controls=controls,
        actual_modules=int(bool(case["module_bytes"])), actual_cpl3_irqs=result["actual_cpl3_irqs"],
        additional_idle_irqs=result["additional_idle_irqs"],
        actual_modules_intersecting_allocator_window=result["modules_intersecting_allocator_window"])


def totals(results):
    rows = [execution_counts(row["case"], row["result"]) for row in results]
    require(bool(rows), "Empty PMM result inventory")
    return dict(boots=len(rows), **{name: sum(row[name] for row in rows) for name in rows[0]})


def scope(report, built):
    roles.built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 102 and
            type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
            report["original_pmm_body_unchanged"] is True and
            all(report[k] is False for k in ("runtime_qualified", "default_profile_changed", "prior_guest_credit_transferred",
                "historical_reports_rewritten", "validator_functions_replaced", "original_consumer_main_executed",
                "full_runtime_consumer_matrix_qualified", "physical_reclamation_qualified",
                "general_memory_management_qualified", "smp_or_concurrent_allocation_qualified", "scheduler_qualified")),
            "PMM candidate scope differs")
    selected = cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == selected, "PMM case inventory differs")
    wanted = totals(report["results"])
    require(all(type(report[name]) is int and report[name] == value for name, value in wanted.items()),
            "PMM aggregate totals differ")
    full = selected == cases()
    require(report["full_pmm10_matrix_qualified"] is full, "Filtered PMM selection was promoted")
    if full:
        closed = dict(boots=10, saved_snapshots=18, actual_syscalls=616, completed_returns=616,
            native_pmm_initializations=8, native_user_memory_claims=8, actual_user_page_allocations=48,
            actual_stack_page_allocations=8, actual_page_frees=0, early_memory_refusals=2,
            observer_controls=428, actual_modules=4)
        require(all(wanted[name] == value for name, value in closed.items()), "Complete PMM10 matrix differs")
        for board in ("pc", "q35"):
            rows = [row["result"] for row in report["results"] if row["case"]["board"] == board and
                    row["case"]["kind"] == "positive"]
            require(all(left["initial_free_pages"] < right["initial_free_pages"] for left, right in zip(rows, rows[1:])),
                    "Original PMM free sets did not increase across RAM configurations")
    return selected


def tick_chronology(journal, machine, symbols, qmp, positive):
    """Bind the original post-dump tick read to each exact paused epoch."""
    transactions = journal["transactions"]
    command = "xp /1gx 0x%x" % (symbols["irq_state"] + 8)
    for snapshot in machine["snapshots"]:
        commands = {qmp.dump_command(row) for row in snapshot["dumps"].values()}
        dumps = [row for row in transactions if row["request"].get("arguments", {}).get("command-line") in commands]
        require(len(dumps) == len(commands) and bool(dumps), "PMM tick snapshot lacks exact physical dumps")
        epoch = dumps[0]["paused_epoch"]
        require(epoch is not None and all(row["paused_epoch"] == epoch for row in dumps), "PMM tick snapshot crosses epochs")
        reads = [row for row in transactions if row["paused_epoch"] == epoch and
                 row["request"].get("arguments", {}).get("command-line") == command]
        require(len(reads) == 1 and reads[0]["request_ns"] >= max(row["response_ns"] for row in dumps) and
                type(snapshot["ticks"]) is int and snapshot["ticks"] >= 0 and
                qmp.physical_words(command, reads[0]["response"]) == [snapshot["ticks"]],
                "PMM stopped tick read differs from its snapshot")
    running = [row for row in transactions if row["paused_epoch"] is None and
               row["request"].get("arguments", {}).get("command-line") == command]
    if positive:
        require(bool(running) and type(machine["idle_detection_ticks"]) is int and
                qmp.physical_words(command, running[0]["response"]) == [machine["idle_detection_ticks"]] and
                machine["snapshots"][0]["ticks"] >= machine["idle_detection_ticks"] + 3 and
                machine["snapshots"][1]["ticks"] >= machine["snapshots"][0]["ticks"] + 8,
                "PMM idle detection or resumed interval differs")
    else:
        require(not running and "idle_detection_ticks" not in machine and machine["snapshots"][0]["ticks"] == 0,
                "Low-memory PMM refusal acquired timer credit")
    return dict(stopped_tick_reads_bound=len(machine["snapshots"]), idle_detection_bound=positive)


def machine_binding(directory, case, result, built, qemu, matrix):
    machine, fixture, module = result["machine"], result["fixture"], result["module"]
    require(roles.strict_json((directory / "machine.json").read_bytes()) == machine and
            machine["returncode"] == 0 and machine["image"] == built["executable"]["image"],
            "Saved PMM machine differs")
    # PMM uses the original ordinary syscall table plus the original timer
    # program's independent delay and idle registers. Its group remains PMM.
    stimulus = matrix.stimulus_binding(directory, case, fixture, module)
    program = result["program"]
    require(program["timer_idle_registers"] == dict(zip(matrix.timer_observer.ORDER,
                matrix.timer_observer.CANARIES + (program["token"],))) and
            program["timer_idle_flags"] == 0x202 and program["user_delay_iterations"] == 262144,
            "Original PMM timer stimulus differs")
    require(roles.strict_json((directory / "program/timer-program.json").read_bytes()) == program,
            "Original PMM timer program record differs")
    base = roles.strict_json(read_receipt(program["base_program_record"]))
    require(base["variant"] == program["variant"] and base["plan"] == program["plan"] and
            base["token"] == program["token"] and base["actual_syscall_goal"] == program["actual_syscall_goal"],
            "Original PMM base program role differs")
    positive = case["kind"] == "positive"
    snapshots = machine["snapshots"]
    require(len(snapshots) == (2 if positive else 1) and all(s["readonly_media"] is False for s in snapshots),
            "PMM stopped snapshot inventory differs")
    argv = machine["command"]
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == "-chardev"]
    require(len(chars) == 2 and re.fullmatch(r"socket,id=qmp,fd=\d+", chars[1]), "PMM QMP transport differs")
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
    require(argv == expected, "PMM guest command has unaccounted arguments")
    launch = roles.strict_json((directory / "launch.json").read_bytes())
    require(all(launch[k] == machine[k] for k in ("command", "image", "started_monotonic_ns",
                "timeout_seconds", "termination_method")) and launch["snapshots"] == [], "PMM launch receipt changed")
    require(machine["timeout_seconds"] == 180 and machine["started_monotonic_ns"] < snapshots[0]["stopped_monotonic_ns"] <=
            snapshots[-1]["stopped_monotonic_ns"] < machine["finished_monotonic_ns"], "PMM timing scope differs")
    journal = matrix.qmp_binding.read_journal((directory / "qmp.jsonl").read_bytes(),
        machine["started_monotonic_ns"], machine["finished_monotonic_ns"])
    observation_rows = []
    for index, snapshot in enumerate(snapshots):
        saved = roles.strict_json((directory / ("snapshot-" + str(index)) / "machine.json").read_bytes())
        require(saved == snapshot and snapshot["command"] == argv, "Original PMM stopped snapshot changed")
        cpu = read_receipt(snapshot["cpu_registers_snapshot"]).decode()
        pic = read_receipt(snapshot["pic_registers_snapshot"]).decode()
        require(matrix.support.cpu_registers(cpu) == snapshot["cpu"], "Original PMM CPU parse changed")
        for row in snapshot["dumps"].values():
            require(len(read_receipt(row["file"])) == row["bytes"], "PMM physical dump extent differs")
        observation_rows.append(dict(stopped_monotonic_ns=snapshot["stopped_monotonic_ns"],
            cpu_text=cpu, pic_text=pic, dumps=list(snapshot["dumps"].values())))
    symbols = built["physical_binding"]["symbols"]
    allowed = {"xp /32gx 0x%x" % symbols["runtime_state"], "xp /1gx 0x%x" % (symbols["irq_state"] + 8)}
    prediction_dumps = []
    path = directory / "user-memory-prediction/prediction.json"
    require(path.is_file() is positive, "PMM loader prediction presence differs")
    if positive:
        prediction = roles.strict_json(path.read_bytes())
        require(prediction["from_actual_loader_records_and_independent_allocator"] is True and
                prediction["from_native_claim_receipt"] is False and
                prediction["physical_frame_contents_used_for_prediction"] is False, "PMM loader prediction provenance differs")
        ranges = {"low-memory": (0, 1048576), "extra-metadata": (symbols["__kernel_end"], 0x5df000 - symbols["__kernel_end"]),
                  "boot-request": (symbols["boot_request"], 32), "boot-work": (symbols["boot_work"], 16384)}
        require(set(prediction["inputs"]) == set(ranges), "PMM loader prediction read inventory differs")
        for name, (address, size) in ranges.items():
            row = prediction["inputs"][name]
            require(row["address"] == address and row["bytes"] == size and
                    row["file"]["path"] == str(path.parent / (name + ".bin")) and
                    len(read_receipt(row["file"])) == size, "PMM loader prediction dump differs")
            prediction_dumps.append(row)
        pages = prediction["physical_pages"]
        require(type(pages) is list and len(pages) == len(set(pages)) == 6 and
                all(type(p) is int and 0 < p < case["ram_mib"] * 1048576 and p % 4096 == 0 for p in pages) and
                all(row["user_memory_dump_prediction"]["physical_pages"] == pages for row in snapshots),
                "PMM polling and stopped physical frame predictions differ")
        for offset in (matrix.support.DONE_OFFSET, matrix.support.COUNTER_OFFSET):
            allowed.add("xp /1gx 0x%x" % matrix.support.data_word_address(pages, offset))
    strict = matrix.qmp_binding.bind_observations(journal, observation_rows,
        prediction_dumps=prediction_dumps, allowed_physical_reads=allowed)
    ticks = tick_chronology(journal, machine, symbols, matrix.qmp_binding, positive)
    require(read_receipt(machine["trace"]) == (directory / "hardware.log").read_bytes() and
            read_receipt(machine["debug"]) == (directory / "debug.log").read_bytes(), "PMM hardware/debug logs changed")
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True, complete_cpu_and_pic_bound=True,
                original_timer_stimulus_bound=True, saved_snapshots=len(snapshots), **strict, **ticks, **stimulus)


def readback(directory, replay, case, result, built, observer, matrix):
    """Re-run every original PMM observation and retained-copy corruption control."""
    support, timer = matrix.support, observer.timer
    machine, fixture, user = result["machine"], result["fixture"], result["program"]
    module = Path(result["module"]["path"]) if result["module"] else None
    text = (directory / "hardware.log").read_text()
    all_events = observer.hardware_events(text)
    events = [row for row in all_events if row["vector"] == 32]
    headers = re.findall(r"^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)", text, re.M)
    require(len(re.findall(r"^Servicing hardware INT=0x20$", text, re.M)) == len(headers) == len(events) and
            all(error == "0000" and origin == "0" and cpl == "3" for error, origin, cpl in headers) and
            all(row["vector"] == 32 for row in all_events if row["cpl"] == 3), "Original PMM hardware events differ")
    wanted = support.expected_calls(fixture) if case["kind"] == "positive" else []
    observations = []
    replay.mkdir()
    for index, snapshot in enumerate(machine["snapshots"]):
        path = replay / ("snapshot-" + str(index))
        path.mkdir()
        original = directory / path.name
        require((original / "debug.log").read_bytes() == (directory / "debug.log").read_bytes(),
                "PMM snapshot retained another debug stream")
        (path / "debug.log").write_bytes((original / "debug.log").read_bytes())
        standard = support.observe(path, built, fixture, snapshot, case["kind"], module)
        irq = timer.check_timer(snapshot, built, fixture, events, wanted) if wanted else None
        observations.append(dict(runtime=standard, pmm=standard["native_pmm"], timer=irq))
        require((path / "expected-calls.json").read_bytes() == (original / "expected-calls.json").read_bytes(),
                "Complete original PMM expected-call record differs")
    controls, additional, work_irqs = [], 0, 0
    if wanted:
        first, second = machine["snapshots"]
        require(second["ticks"] >= first["ticks"] + 8 and len(events) == second["ticks"],
                "Original PMM two-boundary IRQ inventory differs")
        work_irqs = sum(not user["symbols"]["user_pause"] <= event["rip"] < user["symbols"]["user_pause_end"] for event in events)
        require(work_irqs >= 2, "PMM timer did not interleave with the workload")
        symbols = built["physical_binding"]["symbols"]
        _, at0, get0 = timer.kernel_memory(first, symbols)
        _, at1, get1 = timer.kernel_memory(second, symbols)
        for name, size in STABLE_ROOTS:
            support.compare(get1(name, size), get0(name, size), "Continued PMM IRQ service preserves " + name)
        for name in support.USER_FRAME_NAMES:
            label = "allocated-user-" + name
            support.compare(read_receipt(second["dumps"][label]["file"]), read_receipt(first["dumps"][label]["file"]),
                            "Continued PMM IRQ service preserves whole " + name)
        support.compare(at1(symbols["syscall_top"] - 160, 160), at0(symbols["syscall_top"] - 160, 160),
                        "PMM last complete syscall frame changed after resume")
        controls = observer.corruption_controls(second, built, observations[-1]["pmm"])
        additional = second["ticks"] - first["ticks"]
        if case["ram_mib"] > 64:
            require(max(row["end"] for row in observations[-1]["pmm"]["arenas"]) == observer.pmm.HIGH,
                    "Original PMM upper physical bound differs")
    else:
        require(not events and observations[0]["pmm"]["native_calls"] == 0 and
                observations[0]["runtime"]["snapshot_calls"] == 0, "Low-memory PMM refusal performed admitted work")
    last = observations[-1]["pmm"]
    checked = dict(status="PASS", observations=matrix.json_value(observations), actual_syscalls=len(wanted),
        completed_returns=len(wanted), actual_cpl3_irqs=len(events), workload_irq_events=work_irqs,
        additional_idle_irqs=additional, pmminit_calls=last["native_calls"], initial_free_pages=last["initial_free_pages"],
        current_free_pages=last["current_free_pages"], physical_pages=last["physical_pages"],
        user_memory_claim_calls=last["user_memory_claim"]["native_calls"], used_metadata_bytes=last["used_metadata_bytes"],
        actual_modules=matrix.json_value(last["actual_modules"]),
        modules_intersecting_allocator_window=last["modules_intersecting_allocator_window"],
        observer_controls=controls, disk_unchanged=True, live_guest_memory_modified=False,
        post_claim_pmm_unchanged_across_resumed_irqs=bool(wanted),
        loader_alias_retirement=observations[-1]["runtime"]["native_loader_alias_retire"],
        loader_alias_retirement_retained_across_resumed_irqs=bool(wanted),
        kernel_user_page_allocations_executed=last["user_memory_claim"]["allocations"],
        kernel_stack_page_allocations_executed=int(bool(wanted)), kernel_page_frees_executed=0,
        full_linux_acceptance="HOLD")
    require(set(result) == set(checked) | {"case", "runtime_image", "program", "fixture", "module", "machine"} and
            all(result[key] == matrix.json_value(value) for key, value in checked.items()),
            "Complete original PMM case observations differ")
    return dict(status="PASS", saved_snapshots=len(observations), hardware_irqs=len(events),
        observer_controls=len(controls), complete_cross_snapshot_state_rechecked=True,
        new_guest_executions=0, new_native_host_calls=0)
