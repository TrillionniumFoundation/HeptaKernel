#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preempt two CPL3 loops at identical virtual addresses across distinct CR3 roots."""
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
from test_x86_smp_exchange import QEMU, ROOT, COMPILER, controls, digest, require

PREEMPT = ROOT / "src/x86_irq_preempt_user_v1.inc.hepta"
OBJECT = "1a6b13e9ab73e9c1fe84528124ac5e906e88c340a9a68bedce743ddf3bb5b9c1"
IMAGES = {
    "wait": ([], "45c23f398e26e8167dd96e038e4a92e6092b8c9e3173d72fe49afe272bf77ca1"),
    "short": (["--defsym", "extent=4095"], "1a9939cdc164d4714034e8c52fca392183cf4a278935cfd82ca7fa7773de5761"),
    "alias": (["--defsym", "same_root=1"], "ccbd5f32f6908c29b7babc60d49365ea385ef02acee6a7f2a7aaf7ce0653d1a4"),
}


def source():
    return SOURCE.read_bytes().replace(b'f2,f3)', b'f2,f3,f9,f10)') + PREEMPT.read_bytes()


def build(folder, compiler, gate, entry):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, capture_output=True, timeout=90, check=True, **kwargs).stdout

    data = source()
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=data, env={"PATH": ""})
    require(digest(raw) == OBJECT and raw == run(compiler, input=data, env={"PATH": ""}) and
            digest(compiler.read_bytes()) == COMPILER and data == source(), "native PIT compilation")
    (folder / "user.o").write_bytes(raw)
    text = run("objdump", "-d", "user.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == 26, "atomic lowering")
    require(text.count(b"%cr3") == 4 and b"iret" not in text, "root transition")
    for name, path, expected in (
        ("native_irq_user", gate, "56b1b68745063c18a0c4821fb85ee148bfdd2d14bce9374c4812842db6b68edb"),
        ("native_enter_user", entry, "11aed7a569b7c554423b578c904e501f39e0f24382141154fe951a07b413a9f6"),
    ):
        binary = path.read_bytes()
        require(digest(binary) == expected, name)
        (folder / "input.o").write_bytes(binary)
        run("objcopy", "--redefine-sym", "f0=" + name, "input.o", name + ".o")
    for ext in ("S", "ld"):
        (folder / ("start." + ext)).write_bytes((HERE / "fixtures" / ("x86_irq_preempt_user." + ext)).read_bytes())
    for name, (args, identity) in IMAGES.items():
        run("as", "--64", *args, "start.S", "-o", "dstart.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "dstart.o", "user.o",
            "native_irq_user.o", "native_enter_user.o")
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
    require(result.returncode == (33 if image.name == 'wait' else 35) and not result.stdout and not result.stderr,
            "PIT guest exit or diagnostic: " + repr(result.stderr[:180]))

SHIFTS = (1, 2, 3)
COUNTERS = {1: (2269779, 2269229, 2269779), 2: (1127066, 1126546, 1127067),
            3: (555710, 555205, 555710)}
GPRS = "R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX".split()


def verify(raw, key):
    case, shift, frames = key
    if case != "wait":
        require(raw == bytes(4096), "refusal changed arena")
        return
    words = [0] * 547
    words[0:2] = [0x22010100, 0x21000200]
    a, b, final = frames
    require((a[1], b[1], final[1]) == COUNTERS[shift], "unexpected progress")
    require(final[1] == a[1] + (a[15] - 0x40000000 in (0, 8, 38)), "A resume point")
    words[64:84], words[84:104] = a, b
    words[192] = 64
    words[258:260] = [0x10446A, 0x400000]
    for i in range(64):
        task, generation = (1, 3 + i//2) if i % 2 else (2, 2 + i//2)
        words[384 + i] = generation << 24 | 1 << 16 | task << 8
    # B's final interrupt can precede a data or stack store. Model both.
    at = b[15] - 0x40000000
    words[512:520] = [1, final[1], 1, 0, 2, b[1] - (at == 11), 0, 0]
    words[520:524] = [1, final[1], 2, b[1] - (at in (11, 19, 24))]
    words[524:526] = [0xFEEDCAFE11223344] * 2
    words[526:546] = final
    words[546] = 0x401000
    require(raw == struct.pack("<547Q", *words), f"preemption state {case} shift {shift}")


def check_interrupts(log, case):
    marker = b"Servicing hardware INT=0x20\n"
    fault = b"check_exception old: 0xffffffff new 0x6\n"
    require(b"Triple fault" not in log, "triple fault")
    if case != "wait":
        require(b"v=" not in log and marker not in log and b"check_exception" not in log, "IRQ after refusal")
        return []
    require(log.count(marker) == 64 and log.count(b"v=") == 65 and
            log.count(b"check_exception") == log.count(fault) == 1, "delivery count")
    user, terminal = log.split(fault)
    events = user.split(marker)[1:] + [terminal]
    require(len(events) == 65, "exception order")
    frames = [None, None, None]
    counters = [0, 0]
    for i, line in enumerate(events):
        which = i % 2
        root = 0x401000 + 4096 * which
        event = re.match(rb" *([0-9]+): v=(20|06) e=0000 i=0 cpl=3 IP=0043:([0-9a-f]{16}) "
                         rb"pc=([0-9a-f]{16}) SP=003b:0000000040003000 ", line)
        require(event and int(event[1]) == i and event[2] == (b"06" if i == 64 else b"20") and
                event[3] == event[4], "interrupted task")
        values = {}
        for field in GPRS + ["RSP", "RIP", "RFL", "CR3", "CR4"]:
            nums = re.findall(rb"\b" + field.encode() + rb"\s*=([0-9a-f]+)\b", line)
            require(len(nums) == 1, field)
            values[field] = int(nums[0], 16)
        ip, flags = values["RIP"], values["RFL"]
        offsets = (40,) if i == 64 else (0, 8, 11, 19, 24, 29, 38)
        require(ip == int(event[3], 16) and ip - 0x40000000 in offsets and
                values["RSP"] == 0x40003000 and flags & 0x202 == 0x202 and not flags & ~0x10AD7 and
                values["CR3"] == root and values["CR4"] == 0x20 and
                b"IDT=     000000000010e000 00000fff" in line and
                b"GS =0000 0000000000000000" in line, "IRQ CPU state")
        require(values["R15"] == which + 1 and not any(values[n] for n in GPRS[2:]), "foreign registers")
        require(i == 64 or values["R14"] > counters[which], "no forward progress")
        counters[which] = values["R14"]
        frames[2 if i == 64 else which] = [values[n] for n in GPRS] + [ip, 67, flags | 0x10000, 0x40003000, 59]
    return frames


def campaign(compiler, wrapper, gate, entry, output, replay):
    require(digest(wrapper.read_bytes()) == QEMU, "QEMU identity")
    archive, summary = output / "captures.bin.xz", output / "summary.json"
    if replay:
        require(all(p.is_file() and not p.is_symlink() for p in (archive, summary)), "archive links")
        saved = lzma.decompress(archive.read_bytes())
    else:
        output.mkdir(parents=True, exist_ok=False)
        saved = bytearray()
    rows, mutations, positive, begin = [], 0, 0, 0
    with TemporaryDirectory() as directory:
        work = Path(directory)
        program_sha = build(work, compiler, gate, entry)
        for case in IMAGES:
            size = 4376 if case == "wait" else 4096
            for board in ("pc", "q35"):
                for shift in (SHIFTS if case == "wait" else (3,)):
                    for repeat in range(4 if case == "wait" else 1):
                        if replay:
                            length, = struct.unpack_from("<I", saved, begin)
                            raw = saved[begin + 4:begin + 4 + size]
                            log = saved[begin + 4 + size:begin + 4 + size + length]
                            require(len(log) == length, "short interrupt log")
                        else:
                            dest = work / f"guest-{len(rows)}.raw"
                            boot(wrapper, work / case, board, dest, shift)
                            raw = dest.read_bytes()
                            log = Path(str(dest) + ".interrupts").read_bytes()
                            saved.extend(struct.pack("<I", len(log)) + raw + log)
                        begin += 4 + size + len(log)
                        frames = check_interrupts(log, case)
                        verify(raw, (case, shift, frames))
                        if repeat == 0:
                            controls(raw, (case, shift, frames), verify)
                            mutations += size // 8
                        if case == "wait":
                            positive += 1
                            for before, after in ((b"cpl=3", b"cpl=0"), (b"v=20", b"v=21"),
                                                  (b"CR3=0000000000402000", b"CR3=0000000000401000"),
                                                  (b"R15=0000000000000001", b"R15=0000000000000002"),
                                                  (b"v=06", b"v=20"), (b"SP=003b", b"SP=0010")):
                                try:
                                    check_interrupts(log.replace(before, after, 1), case)
                                except ValueError:
                                    continue
                                raise ValueError("unchecked interrupt field " + str(before))
                        rows.append(dict(board=board, case=case, shift=shift,
                                         repeat=repeat, sha256=digest(raw), trace_sha256=digest(log)))
    require(len(saved) == begin and digest(wrapper.read_bytes()) == QEMU, "capture length or wrapper")
    report = dict(schema="heptakernel.x86-irq-preempt-user.v1", status="PASS", full_linux_acceptance="HOLD",
                  compiler_sha256=COMPILER, qemu_sha256=QEMU, program_sha256=program_sha,
                  object_sha256=OBJECT, image_sha256={k: v[1] for k, v in IMAGES.items()},
                  observations=rows, boots=len(rows), switches=64*positive, cr3_changes=64*positive, altered_logs_rejected=6*positive,
                  divisor=1193, channel=0, mutated_words_rejected=mutations, interrupts=64*positive,
                  gate_sha256=digest(gate.read_bytes()), entry_sha256=digest(entry.read_bytes()),
                  scope="one CPU, hardware IRQ0 in deterministic TCG, CPL3 loops, private stack and data pages, identical user VAs")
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
    for flag in ("--compiler", "--qemu", "--gate", "--entry", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.gate.resolve(strict=True), args.entry.resolve(strict=True), args.output.resolve(), args.replay)
