# SPDX-License-Identifier: GPL-2.0-only
"""Boot an isolated single-process disk and read its terminal page over QMP."""
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_boot_observe_fixture as fixture
import runtime103_qmp_binding as protocol
from build_disk_init_credential_queries import digest, require, run

import disk_init_strict_qmp_transport as monitor


def symbols(elf):
    return {name: int(address, 16) for address, _, name in
            (row.split() for row in run("nm", "--defined-only", elf).decode().splitlines())}


def assemble(folder, asm):
    source = folder / "init.S"
    source.write_text(".text\n.code64\n" + asm)
    run("cc", "-c", "-m64", "-o", folder / "init.o", source)
    run("ld", "-Ttext=0x40000100", "--oformat=binary", "-e", "0x40000100",
        "-o", folder / "init.bin", folder / "init.o")
    return fixture.disk(fixture.init_elf((folder / "init.bin").read_bytes()))


def xp(address, count):
    return f"xp /{count}gx 0x{address:x}"


def boot(build, board, wrapper, program):
    folder = build / board
    folder.mkdir()
    disk = folder / "disk.img"
    disk.write_bytes(assemble(folder, program))
    image = build / "guest32.elf"
    names = symbols(build / "guest.elf")
    argv = fixture.qemu_args(wrapper, board, image, disk)
    start = time.monotonic_ns()
    with open(folder / "qemu.stderr", "wb") as err:
        parent, child = socket.socketpair()
        with parent, child:
            fd = child.fileno()
            argv.extend(["-chardev", f"socket,id=qmp,fd={fd}", "-mon",
                         "chardev=qmp,mode=control", "-S"])
            process = subprocess.Popen(argv, pass_fds=(fd,), stderr=err, stdout=subprocess.DEVNULL)
            child.close()
            q = None
            try:
                q = monitor.QMP(parent, folder / "journal.jsonl", folder / "wire.jsonl")
                q.command("stop")
                q.command("cont")
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    time.sleep(0.25)
                    phase = q.physical(names["runtime_state"] + 16, 1)[0]
                    if phase == 16:
                        break
                else:
                    raise RuntimeError(f"{board} did not exit: phase {phase}, {q.human('info registers')}")
                q.command("stop")
                require(q.command("query-status")["status"] == "paused", "VM running")
                q.human("info registers")
                q.physical(names["runtime_state"], 32)
                q.physical(names["fault_record"], 32)
                q.physical(names["process_state"], 4)
                pte = q.physical(names["copy_pt"], 1)[0]
                q.physical(pte & 0x000ffffffffff000, 512)
                q.command("quit")
                require(process.wait(timeout=10) == 0, "emulator failed")
            finally:
                if q is not None:
                    q.close()
                if process.poll() is None:
                    process.kill()
                    process.wait()
    end = time.monotonic_ns()
    metadata = dict(board=board, argv=argv, start=start, end=end,
                    disk=digest(disk.read_bytes()), image=digest(image.read_bytes()))
    (folder / "run.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return observe(build, board, wrapper)


def observe(build, board, wrapper):
    folder = build / board
    image, disk = build / "guest32.elf", folder / "disk.img"
    meta = protocol.strict_json((folder / "run.json").read_bytes())
    require(meta["board"] == board and meta["image"] == digest(image.read_bytes())
            and meta["disk"] == digest(disk.read_bytes()), "run inputs changed")
    require(meta["argv"][:-5] == fixture.qemu_args(wrapper, board, image, disk)
            and meta["argv"][-5::2] == ["-chardev", "-mon", "-S"]
            and re.fullmatch("socket,id=qmp,fd=[0-9]+", meta["argv"][-4])
            and meta["argv"][-2] == "chardev=qmp,mode=control", "emulator command changed")
    require(not (folder / "qemu.stderr").read_bytes(), "emulator diagnostics")
    raw = (folder / "journal.jsonl").read_bytes()
    rows = monitor.bound_journal(raw, (folder / "wire.jsonl").read_bytes(),
                                 meta["start"], meta["end"])["transactions"]
    names = symbols(build / "guest.elf")
    require([r["request"]["execute"] for r in rows[:3]] == ["qmp_capabilities", "stop", "cont"]
            and rows[-1]["request"]["execute"] == "quit", "bad startup or shutdown")
    polls = rows[3:-9]
    require(polls and polls[-1]["paused_epoch"] is None, "missing terminal poll")
    for row in polls:
        require(row["request"]["arguments"]["command-line"] == xp(names["runtime_state"] + 16, 1),
                "wrong poll address")
    require(protocol.physical_words(xp(names["runtime_state"] + 16, 1),
                                    polls[-1]["response"]) == [16], "wrong phase")
    stop, status, cpu, *data = rows[-9:-1]
    require(stop["request"]["execute"] == "stop" and status["request"]["execute"] == "query-status"
            and status["response"]["status"] == "paused" and
            all(r["paused_epoch"] == 2 for r in [status, cpu, *data]), "not stopped")
    if ("callback_halt_site" in names or "callback_transfer_site" in names
            or ("trap_direct_end" in names and "native_disk_init_callback_frame" in names
                and "syscall_callback" not in names)):
        import framecall_contract as contract
        require("process_halt" not in names, "ambiguous terminal path")
        # The HIA terminal starts with CLI followed by HLT.
        halted_rip = contract.halt_site(names) + 2
    else:
        halted_rip = names["process_halt"] + 1
    require(cpu["request"]["arguments"]["command-line"] == "info registers"
            and "HLT=1" in cpu["response"] and "CPL=0" in cpu["response"]
            and int(re.search(r"RIP=([0-9a-fA-F]+)", cpu["response"])[1], 16)
            == halted_rip, "unexpected terminal CPU")

    def words(index, address, count):
        item = data[index]
        require(item["request"]["arguments"]["command-line"] == xp(address, count), "wrong memory")
        return protocol.physical_words(xp(address, count), item["response"])

    state = words(0, names["runtime_state"], 32)
    require(words(1, names["fault_record"], 32) == [0] * 32, "fault record")
    task = words(2, names["process_state"], 4)
    pte = words(3, names["copy_pt"], 1)[0]
    require(pte & 7 == 7 and pte >> 63 == 1, "copy page permissions")
    physical = pte & 0x000ffffffffff000
    page = struct.pack("<512Q", *words(4, physical, 512))
    return state, task, page, len(rows)
