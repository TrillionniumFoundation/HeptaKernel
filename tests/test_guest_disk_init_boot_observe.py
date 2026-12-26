#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the five-site boot migration with real user entry and exec refusal."""
import argparse
from hashlib import sha256
import concurrent.futures
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import SOURCE, SYMBOL, digest, require
from disk_init_boot_observe_fixture import ENTRY, disk, init_elf, qemu_args
from disk_init_fault_controls_guest_evidence import TRACE
from disk_init_strict_qmp_transport import QMP, bound_journal, physical_words, strict_json
from virtio_blk_legacy_support import elf

MEMORY = "native_disk_init_memory_paging"
ALLOCATE = "native_disk_init_memory_start"
PUBLISH = "native_disk_init_paging_start"
ACTIVATE = "native_disk_init_device_activate"
RELOAD = "native_disk_init_cr3_reload"
PIC = "native_disk_init_pic_mask_all"
PREPARE = "native_disk_init_device_prepare"
EVENTS = ("capture", "admitted", "handoff", "returned", "refusal")
EXPECTED = {"exit": (16, 0), "ud2": (15, 6 << 32), "bad-magic": (7, 2), "dynamic": (7, 2**64 - 8)}


def stimulus(case):
    # exit(42), followed by UD2 if the guest ever returns.
    code = bytes.fromhex("0f0b" if case == "ud2" else "bf 2a000000 b8 3c000000 0f05 0f0b")
    program = bytearray(init_elf(code))
    if case == "bad-magic":
        program[0] = 0
    elif case == "dynamic":
        struct.pack_into("<H", program, 16, 3)
    return disk(program)


def trace_points(symbols):
    points = [symbols[SYMBOL], *(symbols["boot_observe_" + event + "_return"] for event in EVENTS)]
    if MEMORY in symbols:
        points.extend(symbols[name] for name in (MEMORY, ALLOCATE, "allocate_return",
                                                  PUBLISH, "publish_return", "memory_paging_call_return"))
    if ACTIVATE in symbols:
        points.extend(symbols[name] for name in (ACTIVATE, RELOAD, "reload_return", PIC, "pic_return",
                                                PREPARE, "prepare_return", "device_activate_call_return"))
    require(len(points) == len(set(points)), "trace points overlap")
    return points


def check_trace(text, symbols, case):
    matches = list(TRACE.finditer(text))
    events = (0, 1, 2 if case in ("exit", "ud2") else 4)
    points = trace_points(symbols)
    top = symbols["boot_top"]
    boundaries = []
    for event in events:
        boundaries.append((SYMBOL, dict(RIP=points[0], RSP=top - 8, RDI=symbols["runtime_state"],
                                        RSI=512, RDX=event, RCX=top if event == 0 else 0)))
        boundaries.append(("", dict(RIP=points[event + 1], RSP=top,
                                    RAX=EXPECTED[case][1] if event == 4 else 0)))
        if event == 1 and MEMORY in symbols:
            # Two native prologues and returns consume 8 + 120 + 8 + 1096
            # bytes before the inner call pushes its own return address.
            pre_call = top - 1232
            boundaries.extend([
                (MEMORY, dict(RIP=points[6], RSP=top - 8, RDI=symbols["boot_request"], RSI=184240,
                              RDX=symbols["pmm_init_state"], RCX=32, R8=symbols["paging_receipt"], R9=32)),
                (ALLOCATE, dict(RIP=points[7], RSP=pre_call - 8, RDI=symbols["boot_work"], RSI=16384,
                                RDX=symbols["pmm_metadata"], RCX=61504, R8=symbols["pmm_init_state"], R9=32)),
                ("", dict(RIP=points[8], RSP=pre_call, RAX=0)),
                (PUBLISH, dict(RIP=points[9], RSP=pre_call - 8, RDI=symbols["boot_request"], RSI=184240,
                               RDX=symbols["paging_receipt"], RCX=32)),
                ("", dict(RIP=points[10], RSP=pre_call, RAX=0)),
                ("", dict(RIP=points[11], RSP=top, RAX=0)),
            ])
        if event == 1 and ACTIVATE in symbols:
            root = symbols["pml4"]
            # Export and owner frames consume 128 + 1040 bytes. The private
            # activation body uses 1120 more before CR3 and PIC calls.
            outer = top - 1168
            inner = outer - 1120
            boundaries.extend([
                (ACTIVATE, dict(RIP=symbols[ACTIVATE], RSP=top - 8, RDI=symbols["paging_reload_state"],
                                RSI=32, RDX=symbols["exec_fetch_context"], RCX=512, R8=0x5F0000, R9=256)),
                (RELOAD, dict(RIP=symbols[RELOAD], RSP=inner - 8, RDI=root, RSI=root, RDX=32, CR3=root)),
                ("", dict(RIP=symbols["reload_return"], RSP=inner, RAX=0, CR3=root)),
                (PIC, dict(RIP=symbols[PIC], RSP=inner - 8, CR3=root)),
                ("", dict(RIP=symbols["pic_return"], RSP=inner, RAX=0, CR3=root)),
                (PREPARE, dict(RIP=symbols[PREPARE], RSP=outer - 8, RDI=symbols["exec_fetch_context"],
                               RSI=512, RDX=0x5F0000, RCX=256, CR3=root)),
                ("", dict(RIP=symbols["prepare_return"], RSP=outer, RAX=0)),
                ("", dict(RIP=symbols["device_activate_call_return"], RSP=top, RAX=0)),
            ])
    require(len(matches) == len(boundaries) == len(re.findall(r"^\s*Trace\b", text, re.M | re.I)),
            "trace count")
    observed = []
    for i, (label, expected) in enumerate(boundaries):
        match = matches[i]
        require(match[1] == "0" and int(match[3], 16) == expected["RIP"], "trace point differs")
        require((match[6] or "") == label, "trace label differs")
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        block = text[match.end():end]
        expected["CPL"] = 0
        for register, wanted in expected.items():
            actual = re.findall(r"\b" + register + r"\s*=([0-9a-f]+)", block, re.I)
            require(len(actual) == 1 and int(actual[0], 16) == wanted,
                    f"boundary {i} {register} differs: {actual!r} expected {wanted:#x}")
        observed.append(dict(expected))
    return observed


def check_snapshot(case, state, cpu, symbols, record):
    phase, diagnostic = EXPECTED[case]
    entered = case in ("exit", "ud2")
    require(state[:4] == [int.from_bytes(b"HDKINIT1", "little"), 1, phase, diagnostic],
            f"wrong terminal state {state[:4]}")
    require(state[13] == int(entered) and state[29] == symbols["boot_top"] and
            state[15] == int(case != "exit"), "entry count, caller stack or stop differs")
    require(state[16:19] == [1, 0, 1], "memory admission failed")
    require(state[27:29] == ([42, 60] if case == "exit" else [0, 0]), "exit record differs")
    if case == "ud2":
        require(record[15:19] == [6, 0, ENTRY, 0x43], "guest fault was not a CPL3 UD2")
    else:
        require(record == [0] * 32, "unexpected fault record")
    halt = symbols["process_halt"] + 1 if case == "exit" else symbols["halt_forever"] + 2
    require("HLT=1" in cpu and "CPL=0" in cpu and "SMM=0" in cpu and
            re.findall(r"\bRIP=([0-9a-f]+)", cpu, re.I) == [f"{halt:016x}"], "unexpected halt")


def command(qemu, board, kernel, folder, symbols, fd):
    args = qemu_args(qemu, board, kernel, folder / "ext2.img")
    args += ["-chardev", "socket,id=qmp,fd=" + str(fd), "-mon", "chardev=qmp,mode=control",
             "-d", "exec,cpu,nochain", "-dfilter", ",".join(f"0x{x:x}+1" for x in trace_points(symbols)),
             "-D", str(folder / "trace.log")]
    return args


def replay(row, qemu, kernel, symbols, output, board, case):
    folder = output / (board + "-" + case)
    args = strict_json((folder / "command.json").read_bytes())
    fd = re.fullmatch(r"socket,id=qmp,fd=(\d+)", args[args.index("-chardev") + 1])
    require(fd and args == command(qemu, board, kernel, folder, symbols, int(fd[1])), "command differs")
    image = folder / "ext2.img"
    require(image.read_bytes() == stimulus(case), "case disk differs")
    require(not (folder / "qemu.log").read_bytes(), "unexpected emulator diagnostics")
    journal = bound_journal((folder / "qmp.jsonl").read_bytes(), (folder / "qmp-wire.jsonl").read_bytes(),
                            row["started_ns"], row["finished_ns"])
    tx = journal["transactions"]
    terminal_commands = 6 + (ACTIVATE in symbols)
    require(len(tx) >= terminal_commands + 2 and tx[0]["request"]["execute"] == "qmp_capabilities", "QMP startup differs")
    poll = f"xp /32gx 0x{symbols['runtime_state']:x}"

    def monitor(item, expected):
        require(item["request"]["execute"] == "human-monitor-command" and
                item["request"]["arguments"]["command-line"] == expected, "unexpected monitor command")
        return item["response"]

    # An early poll may observe publication just before HLT. In that case the
    # CPU must be observed stopped, then resumed before any further poll.
    i = 1
    while i < len(tx) - terminal_commands:
        require(tx[i]["paused_epoch"] is None, "poll while stopped")
        values = physical_words(poll, monitor(tx[i], poll))
        terminal = values[2] == 16 or values[15] != 0
        i += 1
        if i == len(tx) - terminal_commands:
            require(terminal, "missing terminal poll")
            break
        if terminal:
            stop, cpu, cont = tx[i:i + 3]
            registers = monitor(cpu, "info registers")
            require(stop["request"]["execute"] == "stop" and cpu["paused_epoch"] is not None and
                    ("HLT=1" not in registers or "SMM=0" not in registers) and
                    cont["request"]["execute"] == "cont", "unexpected observation retry")
            i += 3
            require(i < len(tx) - terminal_commands, "missing retry poll")
    stop, cpu, status, runtime, fault, *activation, quit_command = tx[-terminal_commands:]
    require(stop["request"]["execute"] == "stop" and status["request"]["execute"] == "query-status"
            and status["response"]["status"] == "paused" and quit_command["request"]["execute"] == "quit"
            and cpu["paused_epoch"] is not None and
            all(t["paused_epoch"] == cpu["paused_epoch"] for t in (status, runtime, fault, *activation, quit_command)),
            "unbound terminal snapshot")
    fault_read = f"xp /32gx 0x{symbols['fault_record']:x}"
    state = physical_words(poll, monitor(runtime, poll))
    record = physical_words(fault_read, monitor(fault, fault_read))
    if activation:
        reads = f"xp /4gx 0x{symbols['paging_reload_state']:x}"
        require(physical_words(reads, monitor(activation[0], reads)) == [1, 0, 1, 0] and
                state[6] == state[18] == 1, "activation status or device count differs")
    check_snapshot(case, state, monitor(cpu, "info registers"), symbols, record)
    trace = folder / "trace.log"
    expected = dict(board=board, case=case, started_ns=row["started_ns"], finished_ns=row["finished_ns"],
                    phase=state[2], diagnostic=state[3], entry_count=state[13], stack_pointer=state[29],
                    disk_sha256=digest(image), trace_sha256=digest(trace),
                    boundaries=check_trace(trace.read_text(), symbols, case), requests=len(tx), status="PASS")
    require(row == expected == strict_json((folder / "result.json").read_bytes()), "saved case differs")
    return expected


def guest(qemu, kernel, symbols, output, board, case):
    folder = output / (board + "-" + case)
    folder.mkdir()
    image, trace = folder / "ext2.img", folder / "trace.log"
    image.write_bytes(stimulus(case))
    initial = digest(image)
    parent, child = socket.socketpair()
    args = command(qemu, board, kernel, folder, symbols, child.fileno())
    (folder / "command.json").write_text(json.dumps(args, indent=2) + "\n")
    started = time.monotonic_ns()
    proc = monitor = None
    try:
        with (folder / "qemu.log").open("wb") as log:
            proc = subprocess.Popen(args, stdout=log, stderr=log, pass_fds=(child.fileno(),))
        child.close()
        monitor = QMP(parent, folder / "qmp.jsonl")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            time.sleep(0.1)
            state = monitor.physical(symbols["runtime_state"], 32)
            if state[2] != 16 and not state[15]:
                continue
            monitor.command("stop")
            cpu = monitor.human("info registers")
            if "HLT=1" in cpu and "SMM=0" in cpu:
                break
            monitor.command("cont")
        else:
            raise TimeoutError("no terminal halt")
        require(monitor.command("query-status")["running"] is False, "guest resumed")
        state = monitor.physical(symbols["runtime_state"], 32)
        record = monitor.physical(symbols["fault_record"], 32)
        if ACTIVATE in symbols:
            monitor.physical(symbols["paging_reload_state"], 4)
        monitor.command("quit")
        require(proc.wait(timeout=10) == 0, "QEMU quit failed")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if monitor:
            monitor.close()
        child.close()
        parent.close()
    finished = time.monotonic_ns()
    session = bound_journal((folder / "qmp.jsonl").read_bytes(), (folder / "qmp-wire.jsonl").read_bytes(),
                            started, finished)
    require(digest(image) == initial, "read-only disk changed")
    check_snapshot(case, state, cpu, symbols, record)
    boundaries = check_trace(trace.read_text(), symbols, case)
    row = dict(board=board, case=case, started_ns=started, finished_ns=finished, phase=state[2],
               diagnostic=state[3], entry_count=state[13], stack_pointer=state[29],
               disk_sha256=initial, trace_sha256=digest(trace), boundaries=boundaries,
               requests=len(session["transactions"]), status="PASS")
    (folder / "result.json").write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
    return replay(row, qemu, kernel, symbols, output, board, case)


def checked_symbols(build):
    kernel = build / "guest32.elf"
    report = strict_json((build / "report.json").read_bytes())
    coordinated = "memory_paging" in report
    activated = "device_activation" in report
    require(report["status"] == "PASS" and report["native_objects"] == 103 + coordinated + activated and
            report["helper_sha256"] == digest(build / "boot-observe.o") and
            report["source_sha256"] == digest(SOURCE) and report["image_sha256"] == digest(kernel),
            "expected an unchanged observer build")
    symbols = {k: r["value"] for k, r in elf(kernel.read_bytes())["symbols"].items()}
    require((MEMORY in symbols) == coordinated, "memory profile mismatch")
    if coordinated:
        from disk_init_memory_paging import SOURCE as coordinator
        obj = build / "memory-paging.o"
        component = report["memory_paging"]
        require(component["source_sha256"] == digest(coordinator) and
                component["object_sha256"] == digest(obj), "coordinator changed")
        raw = elf(obj.read_bytes())
        origin = symbols[MEMORY] - raw["symbols"][MEMORY]["value"]
        calls = list(struct.iter_unpack("<QQq", raw["sections"][".rela.text"]["data"]))
        require(len(calls) == 2, "expected two provider calls")
        symbols["allocate_return"], symbols["publish_return"] = [origin + row[0] + 4 for row in calls]
    require((ACTIVATE in symbols) == activated, "activation profile mismatch")
    if activated:
        import disk_init_device_activate as activation
        obj = build / "device-activate.o"
        component = report["device_activation"]
        require(component["source_sha256"] == sha256(activation.source()).hexdigest() and
                component["object_sha256"] == digest(obj), "activation changed")
        raw = obj.read_bytes()
        origin = symbols[ACTIVATE] - elf(raw)["symbols"][ACTIVATE]["value"]
        observed = activation.contract.inspect_object(raw, imports=activation.IMPORTS, exports=activation.EXPORTS)
        returns = {RELOAD: "reload_return", PIC: "pic_return", PREPARE: "prepare_return"}
        for call in observed["relocations"]:
            symbols[returns[call["target"]]] = origin + call["offset"] + 4
    return kernel, report, symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--replay", action="store_true", help="check saved files without launching guests")
    args = parser.parse_args()
    output = args.output.resolve()
    build = args.build.resolve()
    qemu = args.qemu.resolve(strict=True)
    kernel, report, symbols = checked_symbols(build)
    cases = [(board, case) for case in EXPECTED for board in ("pc", "q35")]
    if args.replay:
        saved = strict_json((output / "report.json").read_bytes())
        rows = [replay(row, qemu, kernel, symbols, output, board, case)
                for row, (board, case) in zip(saved["cases"], cases, strict=True)]
    else:
        output.mkdir(parents=True, exist_ok=False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(guest, qemu, kernel, symbols, output, board, case)
                       for board, case in cases]
            rows = [future.result() for future in futures]
    require(digest(kernel) == report["image_sha256"], "guest changed during tests")
    result = dict(status="PASS", image_sha256=digest(kernel), qemu_sha256=digest(qemu),
                  boots=len(rows), native_calls=sum(len(row["boundaries"]) // 2 for row in rows),
                  cases=rows, full_linux_acceptance="HOLD")
    if args.replay:
        require(result == saved, "campaign report differs")
    else:
        (output / "report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "cases"} |
                     {"fresh_boots": 0 if args.replay else len(rows)}, sort_keys=True))


if __name__ == "__main__":
    main()
