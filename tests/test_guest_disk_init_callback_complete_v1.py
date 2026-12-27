#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PC/Q35 callback completion with full saved state and external tracing."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
from pathlib import Path
import re
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Callback complete guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_callback_complete_v1 as candidate
import disk_init_fault_controls_guest_evidence as evidence
import runtime103_qmp_binding as qmp

SCHEMA = "heptakernel.callback-complete-v1-guest.v1"
require, identity, read_receipt = candidate.require, candidate.identity, candidate.read_receipt
write_json = candidate.write_json
STOPPED_TB = re.compile(
    r"^Stopped execution of TB chain before (0x[0-9a-f]+) \[([0-9a-f]+)\]"
    r"(?: ([A-Za-z_][A-Za-z0-9_]*))? ?$", re.M | re.I)
LAZY_FLAGS = re.compile(r"^CCS=[0-9a-f]{16} CCD=[0-9a-f]{16} CCO=[A-Z0-9]+$", re.M | re.I)


def configure(built):
    global support, legacy, process_observer, fixture_tools
    prior = json.loads(read_receipt(built["baseline"]["report"]))
    candidate.predecessor.configure(prior["baseline"]["report"]["path"])
    support = importlib.import_module("disk_init_runtime_support")
    legacy = importlib.import_module("test_disk_init_runtime")
    process_observer = importlib.import_module("test_disk_init_process")
    fixture_tools = importlib.import_module("ext2_fixture_support")
    require(support.runtime is candidate.runtime and support.ROOT == candidate.runtime.ROOT,
            "Original observers must retain their original runtime root")


def cases():
    return [dict(name="pc-normal", board="pc", kind="normal", variant="a", block_size=1024),
            dict(name="q35-normal", board="q35", kind="normal", variant="b", block_size=4096),
            dict(name="pc-exit60", board="pc", kind="terminal", variant="a", block_size=1024,
                 number=60, exit_status=257),
            dict(name="q35-exit231", board="q35", kind="terminal", variant="b", block_size=4096,
                 number=231, exit_status=-1)]


def source_inputs(built):
    paths = set(legacy.source_paths()) | {Path(__file__).resolve(), Path(process_observer.__file__),
        Path(evidence.__file__), Path(qmp.__file__), Path(candidate.__file__)}
    rows = dict(built["source_inputs"])
    rows.update({str(p.resolve()): identity(p) for p in paths})
    return dict(sorted(rows.items()))


def trace_points(built):
    s = built["physical_binding"]["symbols"]
    points = dict(enter=s[candidate.EXPORT], returned=s["callback_complete_call_return"],
        old_dispatch=s["native_disk_init_callback_dispatch"], old_exit=s["native_disk_init_exit_publish"])
    require(len(set(points.values())) == len(points), "Trace point addresses collide")
    return points


def filter_spec(points):
    require(set(points) == {"enter", "returned", "old_dispatch", "old_exit"}, "Trace point inventory changed")
    require(len(set(points.values())) == 4 and all(type(x) is int and x > 0 for x in points.values()),
            "Invalid trace point geometry")
    return ",".join("0x%x+1" % points[name] for name in ("enter", "returned", "old_dispatch", "old_exit"))


def wrapper_source(config):
    require(config["filter"] == filter_spec(config["points"]), "Trace filter differs")
    return '''#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
import hashlib, json, os, sys, time
from pathlib import Path
CONFIG = json.loads(''' + repr(json.dumps(config, sort_keys=True)) + ''')
def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
for key in ('qemu', 'qemu_binary', 'image'):
    if identity(CONFIG[key]['path']) != CONFIG[key]:
        raise SystemExit('Frozen trace launcher input changed: ' + key)
args = sys.argv[1:]
for flag in ('-d', '-D', '-kernel'):
    if args.count(flag) != 1:
        raise SystemExit('Trace launch argument inventory differs')
if args[args.index('-d') + 1] != 'int' or '-dfilter' in args:
    raise SystemExit('Original observation flags changed')
if args[args.index('-kernel') + 1] != CONFIG['image']['path']:
    raise SystemExit('Trace launch image differs')
executed = [CONFIG['qemu']['path'], *args]
executed[executed.index('-d') + 1] = 'int,exec,cpu,nochain'
executed += ['-dfilter', CONFIG['filter']]
receipt = dict(input_command=[str(Path(__file__).resolve()), *args], executed_command=executed,
    config=CONFIG, wrapper=identity(__file__), monotonic_ns=time.monotonic_ns(),
    changes=['-d int,exec,cpu,nochain', '-dfilter ' + CONFIG['filter']])
destination = Path(args[args.index('-D') + 1]).parent / 'trace-exec.json'
with destination.open('x') as stream:
    json.dump(receipt, stream, indent=2, sort_keys=True, allow_nan=False); stream.write('\\n')
os.execv(executed[0], executed)
'''


def execution_binding(machine, receipt, wrapper, config):
    require(receipt["input_command"] == machine["command"] and receipt["wrapper"] == wrapper and
            receipt["config"] == config and machine["command"][0] == wrapper["path"],
            "Actual trace launcher receipt differs")
    expected = [config["qemu"]["path"], *machine["command"][1:]]
    require(expected.count("-d") == 1 and expected[expected.index("-d") + 1] == "int" and
            "-dfilter" not in expected, "Original QEMU observation options differ")
    expected[expected.index("-d") + 1] = "int,exec,cpu,nochain"
    expected += ["-dfilter", filter_spec(config["points"])]
    require(receipt["executed_command"] == expected and receipt["changes"] ==
            ["-d int,exec,cpu,nochain", "-dfilter " + config["filter"]],
            "Trace wrapper changed unaccounted QEMU arguments")
    require(machine["started_monotonic_ns"] < receipt["monotonic_ns"] < machine["finished_monotonic_ns"],
            "Trace launch timestamp differs")
    return dict(actual_qemu_arguments_bound=True, trace_filter=config["filter"],
                observer_only_changes=True, production_image_unchanged=True)


def trace_records(raw, points):
    """Bind explicit stopped-before-execution notices without execution credit.

    The qualified QEMU emits a trace before entering a translation block. Its
    explicit stopped notice can precede an identical retry. Require the exact
    same CPU/TB header and the entire architectural dump; only QEMU's internal
    CCS/CCD/CCO representation may change while the actual RFLAGS stays equal.
    An adjacent duplicate without that exact notification is never discarded.
    """
    filter_spec(points)
    text = raw.decode()
    matches = list(evidence.TRACE.finditer(text))
    require(len(matches) == len(re.findall(r"^[ \t]*Trace\b", text, re.M | re.I)), "Malformed TB trace")
    by_address = {points[kind]: kind for kind in ("enter", "returned")}
    records, observed, unexecuted = [], [], []
    for index, match in enumerate(matches):
        address = int(match[3], 16)
        require(int(match[1]) == 0 and address in by_address,
                "Unexpected CPU, legacy provider, or native boundary")
        kind = by_address[address]
        require((match[6] or "") == (candidate.EXPORT if kind == "enter" else ""),
                "Trace ELF symbol annotation differs")
        following = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        tail = text[match.end():following]
        end = re.search(r"^EFER=[0-9a-f]+\s*$", tail, re.M | re.I)
        require(end is not None, "Trace CPU block is incomplete")
        block = tail[:end.end()]
        require(re.match(r"\s*RAX=", block), "CPU state does not immediately follow TB entry")
        lazy = list(LAZY_FLAGS.finditer(block))
        require(len(lazy) == 1, "QEMU lazy-flags field is missing or repeated")
        architectural = (block[:lazy[0].start()] + block[lazy[0].end():]).strip()
        cpu = {}
        for register in evidence.REGISTERS:
            values = re.findall(r"\b" + register + r"\s*=([0-9a-f]+)", block, re.I)
            require(len(values) == 1, "Trace CPU register missing or repeated: " + register)
            cpu[register] = int(values[0], 16)
        require(re.findall(r"\bCPL=([0-3])\b", block) == ["0"] and cpu["rip"] == points[kind],
                "Trace boundary is not the selected kernel owner")
        records.append(dict(match=match, boundary=kind, cpu=cpu, architectural=architectural,
                            lazy=lazy[0][0], remainder=tail[end.end():]))
    for index, row in enumerate(records):
        match, tail = row["match"], row["remainder"]
        stopped = list(STOPPED_TB.finditer(tail))
        if stopped:
            notice = stopped[0]
            require(len(stopped) == 1 and not tail[:notice.start()].strip() and
                    not tail[notice.end():].strip() and notice[1] == match[0].split()[2] and
                    int(notice[2], 16) == int(match[3], 16) and
                    (notice[3] or "") == (match[6] or "") and index + 1 < len(records),
                    "Unbound stopped-before-execution notification")
            following = records[index + 1]
            require(match[0].rstrip() == following["match"][0].rstrip() and
                    row["architectural"] == following["architectural"] and row["cpu"] == following["cpu"],
                    "Stopped TB retry changed its complete header or architectural state")
            unexecuted.append(dict(boundary=row["boundary"], log_offset=match.start(),
                retry_offset=following["match"].start(), header=match[0], marker=notice[0],
                cpu=row["cpu"], architectural_dump_sha256=hashlib.sha256(row["architectural"].encode()).hexdigest(),
                lazy_flags_before=row["lazy"], lazy_flags_after=following["lazy"], execution_credit=0))
        else:
            observed.append(dict(boundary=row["boundary"], cpu=row["cpu"], log_offset=match.start()))
    require(len(unexecuted) == len(re.findall(r"^Stopped execution of TB chain", text, re.M)),
            "Malformed or unattributed stopped-before-execution notification")
    return observed, unexecuted, len(matches)


def native_trace(raw, points, built, observations, terminal):
    """Consume every actual boundary and account for every unexecuted notice."""
    records, unexecuted, raw_count = trace_records(raw, points)
    count = observations["actual_syscalls"]
    require(len(records) == 2 * count, "Complete native entry/return trace count differs")
    s = built["physical_binding"]["symbols"]
    rows = []
    for index, record in enumerate(records):
        kind = "enter" if index % 2 == 0 else "returned"
        ordinal = index // 2
        require(record["boundary"] == kind, "Complete native boundary order differs")
        cpu = record["cpu"]
        status = 16 if terminal and ordinal == count - 1 else 0
        wanted = dict(rsp=s["syscall_top"] - (232 if kind == "enter" else 224), cr3=s["pml4"])
        if kind == "enter":
            wanted.update(rdi=s["syscall_top"] - 160, rsi=s["exec_fetch_context"],
                rdx=s["process_state"], rcx=status, r8=s["__kernel_start"], r9=s["__kernel_end"])
        else:
            wanted["rax"] = status
        require(all(cpu[key] == value for key, value in wanted.items()),
                "Actual native argument, result, or stack differs at call " + str(ordinal))
        require(not cpu["rfl"] & 0x600, "Owner entry/return lost interrupt or direction exclusion")
        rows.append(dict(boundary=kind, ordinal=ordinal, cpu=cpu, log_offset=record["log_offset"]))
    return dict(status="PASS", boundaries=rows, actual_native_calls=count,
        raw_trace_records=raw_count, unexecuted_stopped_notifications=unexecuted,
        complete_entry_return_pairs=count, normal_results=count - int(terminal), terminal_results=int(terminal),
        six_actual_machine_arguments_observed=True, old_dispatch_entries=0, old_exit_entries=0,
        callback_stack_and_interrupt_exclusion_observed=True, guest_text_patched=False)


def artifacts(output):
    return {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p != output / "report.json"}


def observe(directory, case, built, fixture, machine, points):
    result = (support.observe(directory, built, fixture, machine, "positive") if case["kind"] == "normal"
              else process_observer.observe(directory, built, fixture, machine))
    trace = native_trace((directory / "hardware.log").read_bytes(), points, built, result,
                         case["kind"] == "terminal")
    # Original paging observations index actual table words by integer
    # addresses. JSON stores those keys as strings. Canonicalize the complete
    # result before either the producer or an independent saved reader uses it.
    return json.loads(json.dumps(dict(original_whole_state_observer=result,
        native_execution=trace), sort_keys=True, allow_nan=False))


def verify(report, *, verify_image=True):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected complete-v1 guest PASS")
    built = (candidate.verify(report["runtime_report"]["path"]) if verify_image else
             json.loads(read_receipt(report["runtime_report"])))
    configure(built)
    require(report["runtime_image"] == built["executable"]["image"] and report["cases"] == cases(),
            "Guest image or case inventory changed")
    require(report["runtime_qualified"] is report["guest_text_patched"] is report["default_profile_changed"] is False and
            report["general_process_lifecycle_qualified"] is False and report["privileged_host_calls"] == 0 and
            report["full_linux_acceptance"] == "HOLD" and report["candidate_native_objects"] == 103,
            "Guest scope changed")
    require(source_inputs(built) == report["source_inputs"], "Guest source inventory changed")
    for name, row in report["source_inputs"].items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "Guest source snapshot differs")
    evidence.tool_inventory(report["tools"])
    require(report["tools"]["qemu_binary"]["sha256"] == legacy.QEMU_SHA256, "Qualified QEMU binary differs")
    for row in report["tools"].values():
        read_receipt(row)
    points, config = trace_points(built), report["trace_config"]
    require(config == dict(qemu=report["tools"]["qemu"], qemu_binary=report["tools"]["qemu_binary"],
        image=built["executable"]["image"], points=points, filter=filter_spec(points)), "Trace configuration changed")
    require(read_receipt(report["trace_wrapper"]).decode() == wrapper_source(config), "Trace launcher changed")
    require(len(report["results"]) == len(cases()) == report["boots"] == 4, "Guest boot count differs")
    output = Path(report["output"])
    calls = returns = terminals = 0
    for case, row in zip(cases(), report["results"], strict=True):
        require(row["case"] == case and row["status"] == "PASS", "Guest result ordering changed")
        directory = output / case["name"]
        require(machine_binding(directory, case, row["machine"], built, row["fixture"],
            report["trace_wrapper"], config) == row["machine_binding"], "Saved machine binding differs")
        require(observe(directory, case, built, row["fixture"], row["machine"], points) == row["observations"],
                "Complete saved-state or native-trace replay differs")
        require(row["disk_before"] == row["disk_after"] == identity(row["fixture"]["image"]), "Disk bytes changed")
        original = row["observations"]["original_whole_state_observer"]
        calls += original["actual_syscalls"]
        returns += original["completed_returns"]
        terminals += row["observations"]["native_execution"]["terminal_results"]
    require((calls, returns, terminals) == (report["actual_syscalls"], report["completed_returns"],
        report["terminal_publications"]) and report["traced_native_calls"] == calls,
        "Guest total counters changed")
    require(artifacts(output) == report["artifact_files"], "Saved artifact inventory or bytes changed")
    return dict(status="PASS", saved_boots=4, observed_native_calls=calls, terminal_publications=terminals,
        new_guest_executions=0, full_saved_observers_replayed=True, all_native_trace_pairs_replayed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "qemu", "qemu-binary", "output", "verify-report"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Readback arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing guest argument")
    built = candidate.verify(args.runtime_report)
    configure(built)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=identity(args.runtime_report),
        runtime_image=built["executable"]["image"], cases=cases(), results=[], candidate_native_objects=103,
        runtime_qualified=False, full_linux_acceptance="HOLD", default_profile_changed=False,
        guest_text_patched=False, privileged_host_calls=0, general_process_lifecycle_qualified=False)
    try:
        sources = source_inputs(built)
        tools = {name: identity(legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        evidence.tool_inventory(tools)
        require(tools["qemu_binary"]["sha256"] == legacy.QEMU_SHA256, "Qualified QEMU binary differs")
        points = trace_points(built)
        config = dict(qemu=tools["qemu"], qemu_binary=tools["qemu_binary"], image=built["executable"]["image"],
                      points=points, filter=filter_spec(points))
        wrapper = output / "trace-qemu.py"
        wrapper.write_text(wrapper_source(config))
        wrapper.chmod(0o700)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "Guest freeze predates linked image")
        report.update(source_inputs=sources, input_snapshots=candidate.common.save_inputs(output, sources),
            tools=tools, trace_config=config, trace_wrapper=identity(wrapper), all_inputs_frozen_monotonic_ns=frozen)
        write_json(output / "report.json", report)
        for case in cases():
            directory = output / case["name"]
            directory.mkdir()
            kwargs = (dict(plan=process_observer.process_plan(case["number"], case["exit_status"]), observe_fstat=True)
                      if case["kind"] == "terminal" else {})
            program = support.user_program(directory / "program", frozen, case["variant"], **kwargs)
            fixture = support.make_disk(directory / "disk", program, case["block_size"], frozen)
            before = identity(fixture["image"])
            machine = support.run_machine(directory, case["board"], 64, wrapper, built, fixture, readonly=True)
            bound = machine_binding(directory, case, machine, built, fixture, report["trace_wrapper"], config)
            observations = observe(directory, case, built, fixture, machine, points)
            require(identity(fixture["image"]) == before, "Guest changed backing disk")
            row = dict(case=case, status="PASS", program=program, fixture=fixture, machine=machine,
                machine_binding=bound, observations=observations, disk_before=before, disk_after=before)
            write_json(directory / "case-report.json", row)
            report["results"].append(row)
            write_json(output / "report.json", report)
            print(case["name"] + " PASS", flush=True)
        totals = [row["observations"]["original_whole_state_observer"] for row in report["results"]]
        calls = sum(row["actual_syscalls"] for row in totals)
        report.update(status="PASS", boots=4, actual_syscalls=calls,
            completed_returns=sum(row["completed_returns"] for row in totals), terminal_publications=2,
            traced_native_calls=calls, artifact_files=artifacts(output))
        report["saved_replay"] = verify(report, verify_image=False)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({name: report[name] for name in ("status", "boots", "actual_syscalls",
        "completed_returns", "terminal_publications", "traced_native_calls")}, sort_keys=True))


# The exact original live-driver QMP binding is retained below; only its
# external execution-receipt helper targets this candidate's trace points.


def machine_binding(case_dir, case, machine, built, fixture, wrapper, config):
    require(json.loads((case_dir / 'machine.json').read_bytes()) == machine and
            machine['returncode'] == 0 and machine['image'] == built['executable']['image'] and
            machine['readonly_media'] is True, 'Saved machine scope differs')
    argv = machine['command']
    chars = [argv[index + 1] for index, item in enumerate(argv) if item == '-chardev']
    require(len(chars) == 2 and re.fullmatch(r'socket,id=qmp,fd=\d+', chars[1]), 'QMP transport differs')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [wrapper['path'], '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
        '-m', '64M', '-nodefaults', '-no-user-config', '-display', 'none', '-serial', 'none', '-no-reboot',
        '-kernel', built['executable']['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': True, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': True, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(case_dir / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', chars[1],
        '-mon', 'chardev=qmp,mode=control', '-d', 'int', '-D', str(case_dir / 'hardware.log')]
    require(argv == expected, 'Guest command has unaccounted arguments')
    launch = json.loads((case_dir / 'launch.json').read_bytes())
    evidence.launch_binding(launch, machine)
    require(machine['termination_method'] == 'external QMP stop, memory observation, then QMP quit' and
            machine['timeout_seconds'] == 180 and
            machine['started_monotonic_ns'] < machine['stopped_monotonic_ns'] < machine['finished_monotonic_ns'],
            'Guest launch receipt or lifetime differs')
    executed = execution_binding(machine, json.loads((case_dir / 'trace-exec.json').read_bytes()),
                                          wrapper, config)
    require(machine['cpu_registers_snapshot']['path'] == str(case_dir / 'cpu-registers.txt') and
            machine['pic_registers_snapshot']['path'] == str(case_dir / 'pic-registers.txt'),
            'CPU or PIC snapshot pathname differs')
    expected_dumps = {'low-memory', 'kernel-memory', 'extra-metadata', 'dma-reservation',
                      'context-reservation', 'snapshot-reservation'} | {
                          'allocated-user-' + name for name in support.USER_FRAME_NAMES}
    require(set(machine['dumps']) == expected_dumps and all(row['file']['path'] == str(case_dir / (name + '.bin'))
            for name, row in machine['dumps'].items()), 'Complete physical snapshot inventory differs')
    cpu = read_receipt(machine['cpu_registers_snapshot']).decode()
    pic = read_receipt(machine['pic_registers_snapshot']).decode()
    require(support.cpu_registers(cpu) == machine['cpu'], 'CPU register parse differs')
    for row in machine['dumps'].values():
        require(len(read_receipt(row['file'])) == row['bytes'], 'Saved physical dump extent differs')
    journal = qmp.read_journal((case_dir / 'qmp.jsonl').read_bytes(),
                              machine['started_monotonic_ns'], machine['finished_monotonic_ns'])
    symbols = built['physical_binding']['symbols']
    allowed = {'xp /32gx 0x%x' % symbols['runtime_state']}
    predictions = []
    path = case_dir / 'user-memory-prediction/prediction.json'
    if path.is_file():
        prediction = qmp.strict_json(path.read_bytes())
        require(prediction['from_actual_loader_records_and_independent_allocator'] is True and
                prediction['from_native_claim_receipt'] is False and
                prediction['physical_frame_contents_used_for_prediction'] is False, 'Prediction provenance differs')
        ranges = {'low-memory': (0, 1048576),
            'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
            'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
        require(set(prediction['inputs']) == set(ranges), 'Prediction dump inventory differs')
        for name, (address, size) in ranges.items():
            row = prediction['inputs'][name]
            require(row['address'] == address and row['bytes'] == size and
                    row['file']['path'] == str(path.parent / (name + '.bin')) and
                    len(read_receipt(row['file'])) == size, 'Prediction dump differs')
            predictions.append(row)
        pages = prediction['physical_pages']
        require(pages == machine['user_memory_dump_prediction']['physical_pages'] and
                type(pages) is list and len(pages) == len(set(pages)) == 6 and
                all(type(page) is int and 0 < page < 64 * 1048576 and page % 4096 == 0 for page in pages),
                'Predicted user frame inventory differs')
        for offset in (support.DONE_OFFSET, support.COUNTER_OFFSET):
            allowed.add('xp /1gx 0x%x' % support.data_word_address(pages, offset))
    strict = qmp.bind_observations(journal, [dict(stopped_monotonic_ns=machine['stopped_monotonic_ns'],
        cpu_text=cpu, pic_text=pic, dumps=list(machine['dumps'].values()))],
        prediction_dumps=predictions, allowed_physical_reads=allowed)
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True, **executed, **strict)


if __name__ == "__main__":
    main()
