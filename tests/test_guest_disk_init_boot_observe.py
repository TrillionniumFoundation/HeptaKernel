#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the five-site boot migration with real user entry and exec refusal."""
import argparse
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
    return [symbols[SYMBOL], *(symbols["boot_observe_" + event + "_return"] for event in EVENTS)]


def check_trace(text, symbols, case):
    matches = list(TRACE.finditer(text))
    require(len(matches) == 6 == len(re.findall(r"^\s*Trace\b", text, re.M | re.I)), "trace count")
    events = (0, 1, 2 if case in ("exit", "ud2") else 4)
    points = trace_points(symbols)
    top = symbols["boot_top"]
    observed = []
    for i, match in enumerate(matches):
        event = events[i // 2]
        entry = i % 2 == 0
        expected_pc = points[0 if entry else event + 1]
        require(match[1] == "0" and int(match[3], 16) == expected_pc, "trace point differs")
        require((match[6] or "") == (SYMBOL if entry else ""), "trace label differs")
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        block = text[match.end():end]
        expected = dict(RIP=expected_pc, CPL=0)
        if entry:
            expected.update(RSP=top - 8, RDI=symbols["runtime_state"], RSI=512,
                            RDX=event, RCX=top if event == 0 else 0)
        else:
            expected.update(RSP=top, RAX=EXPECTED[case][1] if event == 4 else 0)
        for register, wanted in expected.items():
            actual = re.findall(r"\b" + register + r"\s*=([0-9a-f]+)", block, re.I)
            require(len(actual) == 1 and int(actual[0], 16) == wanted,
                    f"event {event} {register} differs: {actual!r} expected {wanted:#x}")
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
    require(len(tx) >= 8 and tx[0]["request"]["execute"] == "qmp_capabilities", "QMP startup differs")
    poll = f"xp /32gx 0x{symbols['runtime_state']:x}"

    def monitor(item, expected):
        require(item["request"]["execute"] == "human-monitor-command" and
                item["request"]["arguments"]["command-line"] == expected, "unexpected monitor command")
        return item["response"]

    # An early poll may observe publication just before HLT. In that case the
    # CPU must be observed stopped, then resumed before any further poll.
    i = 1
    while i < len(tx) - 6:
        require(tx[i]["paused_epoch"] is None, "poll while stopped")
        values = physical_words(poll, monitor(tx[i], poll))
        terminal = values[2] == 16 or values[15] != 0
        i += 1
        if i == len(tx) - 6:
            require(terminal, "missing terminal poll")
            break
        if terminal:
            stop, cpu, cont = tx[i:i + 3]
            registers = monitor(cpu, "info registers")
            require(stop["request"]["execute"] == "stop" and cpu["paused_epoch"] is not None and
                    ("HLT=1" not in registers or "SMM=0" not in registers) and
                    cont["request"]["execute"] == "cont", "unexpected observation retry")
            i += 3
            require(i < len(tx) - 6, "missing retry poll")
    stop, cpu, status, runtime, fault, quit_command = tx[-6:]
    require(stop["request"]["execute"] == "stop" and status["request"]["execute"] == "query-status"
            and status["response"]["status"] == "paused" and quit_command["request"]["execute"] == "quit"
            and cpu["paused_epoch"] is not None and
            all(t["paused_epoch"] == cpu["paused_epoch"] for t in (status, runtime, fault, quit_command)),
            "unbound terminal snapshot")
    fault_read = f"xp /32gx 0x{symbols['fault_record']:x}"
    state = physical_words(poll, monitor(runtime, poll))
    record = physical_words(fault_read, monitor(fault, fault_read))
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
    kernel = build / "guest32.elf"
    report = strict_json((build / "report.json").read_bytes())
    require(report["status"] == "PASS" and report["native_objects"] == 103 and
            report["helper_sha256"] == digest(build / "boot-observe.o") and
            report["source_sha256"] == digest(SOURCE) and report["image_sha256"] == digest(kernel),
            "expected an unchanged 103-object observer build")
    symbols = {k: r["value"] for k, r in elf(kernel.read_bytes())["symbols"].items()}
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
