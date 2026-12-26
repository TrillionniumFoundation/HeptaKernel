#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preempt two non-yielding HIA tasks through a CPL0 timer gate."""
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
from test_x86_ready_set import SOURCE
from test_x86_smp_exchange import FIXTURE, QEMU, ROOT, COMPILER, controls, digest, require

PREEMPT = ROOT / "src/x86_irq_preempt_v1.inc.hepta"
OBJECT = "c6da33e9e725c2aa771c9dd023867bb471bf949724818da5867ccdd3126bfc0b"
IMAGES = {
    "wait": ([], "bdc5589f6de7b616988f25cd66869499ea976d846904e6a67c18ba5159423f99"),
    "short": (["--defsym", "extent=4095"], "2c2ce4e5c2c078c33e2f8207a2c2682df7febc072d3223840f978147fd038403"),
    "role": (["--defsym", "wrong_role=1"], "697b3685833c79f226fcf841afa8c592ff29bd95e9ca03c7c2482d8ebdfbcb32"),
}


def source():
    return SOURCE.read_bytes().replace(b'f2,f3)', b'f2,f3,f9,f10,f11)') + PREEMPT.read_bytes()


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
        run("as", "--64", "--defsym", "preempt_irq=1", *args, "start.S", "-o", "start.o")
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


COUNTERS = {1: (0x2F3E4, 0x50AEE), 2: (0x176D7, 0x27FFD), 3: (0xB851, 0x13A84)}
GPRS = "R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX".split()


def verify(raw, key):
    case, shift, frames = key
    words = [0] * (SIZE // 8)
    if case == "wait":
        words[0:2] = [0x22010100, 0x21000200]
        words[64:84], words[84:104] = frames
        words[192] = words[512] = 64
        words[193] = 0x10483F
        words[194] = 0x400800020F
        words[196:198] = COUNTERS[shift]
        words[320] = 0x108E00001848B8
        for i in range(64):
            task, generation = (1, 3 + i//2) if i % 2 else (2, 2 + i//2)
            words[384 + i] = generation << 24 | 1 << 16 | task << 8
    else:
        words[512] = (1 << 64) - 19
    require(raw == struct.pack("<515Q", *words), f"preemption state {case} shift {shift}")


def check_interrupts(log, case):
    entries = log.split(b"Servicing hardware INT=0x20\n")
    wanted = 64 if case == "wait" else 0
    require(len(entries) == wanted + 1 and log.count(b"v=") == wanted and
            not any(x in log for x in (b"Triple fault", b"check_exception")), "delivery count")
    frames = [None, None]
    for i, line in enumerate(entries[1:]):
        event = re.match(rb" *([0-9]+): v=20 e=0000 i=0 cpl=0 IP=0018:([0-9a-f]{16}) "
                         rb"pc=([0-9a-f]{16}) SP=0010:([0-9a-f]{16}) ", line)
        which = i % 2
        lo, hi, sp = (0x103F00, 0x104200, 0x425C70) if which else (0x102FCD, 0x1032DB, 0x415390)
        require(event and int(event[1]) == i and event[2] == event[3] and
                lo <= int(event[2], 16) < hi and int(event[4], 16) == sp, "interrupted task")
        values = {}
        for field in GPRS + ["RSP", "RIP", "RFL"]:
            nums = re.findall(rb"\b" + field.encode() + rb"\s*=([0-9a-f]+)\b", line)
            require(len(nums) == 1, field)
            values[field] = int(nums[0], 16)
        require(values["RIP"] == int(event[2], 16) and values["RSP"] == sp and
                values["RFL"] & 0x202 == 0x202 and not values["RFL"] & ~0x10AD7 and
                b"IDT=     0000000000400800 0000020f" in line and
                b"GS =0010 0000000000400608" in line, "IRQ CPU state")
        # The pinned TCG records pre-delivery flags, then stacks RF.
        frames[which] = [values[n] for n in GPRS] + [values["RIP"], 24, values["RFL"] | 0x10000, sp, 16]
    return frames


def campaign(compiler, wrapper, gate, output, replay):
    require(digest(wrapper.read_bytes()) == QEMU, "QEMU identity")
    archive, summary = output / "preempt.bin.xz", output / "summary.json"
    if replay:
        require(all(p.is_file() and not p.is_symlink() for p in (archive, summary)), "archive links")
        saved = lzma.decompress(archive.read_bytes())
    else:
        output.mkdir(parents=True, exist_ok=False)
        saved = bytearray()
    rows, mutations, positive, begin = [], 0, 0, 0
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
                        frames = check_interrupts(log, case)
                        verify(raw, (case, shift, frames))
                        if repeat == 0:
                            controls(raw, (case, shift, frames), verify)
                            mutations += SIZE // 8
                        if case == "wait":
                            positive += 1
                        rows.append(dict(board=board, case=case, shift=shift,
                                         repeat=repeat, sha256=digest(raw), trace_sha256=digest(log)))
    require(len(saved) == begin and digest(wrapper.read_bytes()) == QEMU, "capture length or wrapper")
    report = dict(schema="heptakernel.x86-irq-preempt.v1", status="PASS", full_linux_acceptance="HOLD",
                  compiler_sha256=COMPILER, qemu_sha256=QEMU, program_sha256=program_sha,
                  object_sha256=OBJECT, image_sha256={k: v[1] for k, v in IMAGES.items()},
                  observations=rows, boots=len(rows), switches=64*positive, second_entries=positive,
                  divisor=1193, channel=0, mutated_words_rejected=mutations, interrupts=64*positive,
                  gate_sha256=digest(gate.read_bytes()),
                  scope="one CPU, hardware IRQ0 in deterministic TCG, CPL0 return on alternating stacks")
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    if replay:
        require(summary.read_bytes() == encoded, "summary drift")
    else:
        archive.write_bytes(lzma.compress(saved))
        summary.write_bytes(encoded)
    require(set(output.iterdir()) == {summary, archive}, "inventory")
    print(json.dumps(dict(fresh_boots=0 if replay else len(rows), checked=len(rows),
                          switches=64*positive, mutated_words_rejected=mutations, full_linux_acceptance="HOLD")))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("--compiler", "--qemu", "--gate", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.gate.resolve(strict=True), args.output.resolve(), args.replay)
