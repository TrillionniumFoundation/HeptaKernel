#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay HIA task deadlines driven by the IRQ0 through an HIA interrupt gate."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_task_timeout import program
from test_x86_smp_exchange import FIXTURE, QEMU, ROOT, COMPILER, controls, digest, require

PIT = ROOT / "src/x86_irq_timeout_v1.inc.hepta"
OBJECT = "2122e5a23fa968d42d8443fd6f0a8d1af7c4dceb8c954121490080337e064cfc"
IMAGES = {
    "wait": ([], "707eccf33794785d31eeeabbc93962895f20d3236fe3d40e4249be6041fbf609"),
    "short": (["--defsym", "extent=4095"], "8a84ec99845f77f37196f8e1e036aac792a2023b20918296cfbd2628d2157606"),
    "role": (["--defsym", "wrong_role=1"], "39b6b2c35c5decf0140f7bdc17bf4fc3dbd355823adbd11df48dbe6bd559a6b7"),
}


def source():
    return program().replace(b'f5,f6)', b'f5,f6,f9,f10)') + PIT.read_bytes()


def build(folder, compiler, gate):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, capture_output=True, timeout=90, check=True, **kwargs).stdout

    data = source()
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=data, env={"PATH": ""})
    require(digest(raw) == OBJECT and raw == run(compiler, input=data, env={"PATH": ""}) and
            digest(compiler.read_bytes()) == COMPILER and data == source(), "native PIT compilation")
    (folder / "smp.o").write_bytes(raw)
    text = run("objdump", "-d", "smp.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == 30, "atomic lowering")
    entry = gate.read_bytes()
    require(digest(entry) == "8f4f2df9e83a47f5d5dd3e072baeb5853b0c9445bb3a337637e3b5a7d38dc082", "IRQ ABI")
    (folder / "gate.o").write_bytes(entry)
    run("objcopy", "--redefine-sym", "f0=irq_enter", "gate.o", "vector.o")
    require(digest((folder / "vector.o").read_bytes()) ==
            "ab70d50cb450915468d1395f074f7fa860caca9d51a6b754224c357f0a907c49", "IRQ entry")
    for name in ("start.S", "start.ld"):
        (folder / name).write_bytes((FIXTURE / name).read_bytes())
    for name, (args, identity) in IMAGES.items():
        run("as", "--64", "--defsym", "deadline_irq=1", *args, "start.S", "-o", "start.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "start.o", "smp.o", "vector.o")
        run("objcopy", "-O", "elf32-i386", "smp64", name)
        require(digest((folder / name).read_bytes()) == identity, "different " + name + " image")
    return digest(data)


def boot(wrapper, image, board, target, shift=3):
    args = [wrapper, "-machine", board, "-accel", "tcg,thread=single", "-icount", f"shift={shift},sleep=off",
            "-cpu", "qemu64", "-smp", "1", "-m", "64M", "-nodefaults", "-no-reboot", "-display", "none",
            "-serial", "none", "-monitor", "none", "-kernel", image,
            "-d", "int", "-D", target.name + ".interrupts",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-debugcon", "file:" + target.name]
    result = subprocess.run(args, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr,
            "PIT guest exit or diagnostic: " + repr(result.stderr[:180]))

SHIFTS = (1, 2, 3)
SIZE = 4120


def verify(raw, key):
    case, shift = key
    words = [0] * (SIZE // 8)
    if case == "wait":
        words[0] = 0x3010100
        words[64] = 0x2010180
        words[65] = words[192] = words[512] = 32
        words[193] = 0x105507
        words[194] = 0x400800020F
        words[320] = 0x108E0000185558
    else:
        words[512] = (1 << 64) - 19
    require(raw == struct.pack("<515Q", *words), f"IRQ state {case} shift {shift}")


def check_interrupts(log, case):
    entries = log.split(b"Servicing hardware INT=0x20\n")
    wanted = 32 if case == "wait" else 0
    require(len(entries) == wanted + 1 and log.count(b"v=") == wanted and
            not any(x in log for x in (b"Triple fault", b"check_exception")), "delivery count")
    for i, line in enumerate(entries[1:]):
        event = re.match(rb" *([0-9]+): v=20 e=0000 i=0 cpl=0 IP=0018:([0-9a-f]{16}) "
                         rb"pc=([0-9a-f]{16}) SP=0010:0000000000415560 ", line)
        require(event and int(event[1]) == i and event[2] == event[3] and
                0x104931 < int(event[2], 16) <= 0x104B71, "interrupt source")
        status = re.findall(rb"\bRIP=([0-9a-f]+) RFL=([0-9a-f]+)", line)
        require(len(status) == 1 and status[0][0] == event[2] and int(status[0][1], 16) & 512 and
                b"IDT=     0000000000400800 0000020f" in line and
                b"GS =0010 0000000000400608" in line, "IRQ CPU state")


def campaign(compiler, wrapper, gate, output, replay):
    require(digest(wrapper.read_bytes()) == QEMU, "QEMU identity")
    archive, summary = output / "irq.bin.xz", output / "summary.json"
    if replay:
        require(all(p.is_file() and not p.is_symlink() for p in (archive, summary)), "archive links")
        saved = lzma.decompress(archive.read_bytes())
    else:
        output.mkdir(parents=True, exist_ok=False)
        saved = bytearray()
    rows, mutations, expiries, begin = [], 0, 0, 0
    with TemporaryDirectory() as directory:
        work = Path(directory)
        program_sha = build(work, compiler, gate)
        for case in IMAGES:
            for board in ("pc", "q35"):
                for shift in (SHIFTS if case == "wait" else (3,)):
                    for repeat in range(4 if case == "wait" else 1):
                        if replay:
                            length, = struct.unpack_from("<I", saved, begin)
                            raw = saved[begin + 4:begin + 4 + SIZE]
                            log = saved[begin + 4 + SIZE:begin + 4 + SIZE + length]
                            require(len(log) == length, "short interrupt log")
                        else:
                            dest = work / f"guest-{len(rows)}.raw"
                            boot(wrapper, work / case, board, dest, shift)
                            raw = dest.read_bytes()
                            log = Path(str(dest) + ".interrupts").read_bytes()
                            saved.extend(struct.pack("<I", len(log)) + raw + log)
                        begin += 4 + SIZE + len(log)
                        check_interrupts(log, case)
                        verify(raw, (case, shift))
                        if repeat == 0:
                            controls(raw, (case, shift), verify)
                            mutations += SIZE // 8
                        if case == "wait":
                            expiries += 1
                        rows.append(dict(board=board, case=case, shift=shift,
                                         repeat=repeat, sha256=digest(raw), trace_sha256=digest(log)))
    require(len(saved) == begin and digest(wrapper.read_bytes()) == QEMU, "capture length or wrapper")
    report = dict(schema="heptakernel.x86-irq-timeout.v1", status="PASS", full_linux_acceptance="HOLD",
                  compiler_sha256=COMPILER, qemu_sha256=QEMU, program_sha256=program_sha,
                  object_sha256=OBJECT, image_sha256={k: v[1] for k, v in IMAGES.items()},
                  observations=rows, boots=len(rows), expiries=expiries, early_refusals=31*expiries,
                  divisor=1193, channel=0, mutated_words_rejected=mutations, interrupts=32*expiries,
                  gate_sha256=digest(gate.read_bytes()),
                  scope="one CPU, hardware IRQ0 in deterministic TCG, CPL0 same-frame return")
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    if replay:
        require(summary.read_bytes() == encoded, "summary drift")
    else:
        archive.write_bytes(lzma.compress(saved))
        summary.write_bytes(encoded)
    require(set(output.iterdir()) == {summary, archive}, "inventory")
    print(json.dumps(dict(fresh_boots=0 if replay else len(rows), checked=len(rows),
                          expiries=expiries, mutated_words_rejected=mutations, full_linux_acceptance="HOLD")))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("--compiler", "--qemu", "--gate", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.gate.resolve(strict=True), args.output.resolve(), args.replay)
