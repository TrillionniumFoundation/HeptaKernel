#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay HIA task deadlines driven by the PC PIT channel 2 terminal count."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_task_timeout import program
from test_x86_smp_exchange import FIXTURE, QEMU, ROOT, COMPILER, controls, digest, require

PIT = ROOT / "src/x86_pit_timeout_v1.inc.hepta"
OBJECT = "57655cf6d10474ddba3aced3f7abef229993115a94c7283c314578eb1c65e666"
IMAGES = {
    "wait": ([], "f08e4c8a0b176e460d5d4b2bc301c2a679a885da6c3838be02d2fe534c19e6ce"),
    "short": (["--defsym", "extent=4095"], "94106138ac04385984daae03b7cfd8649c2021315f5d8f179ece1efb93dc885b"),
    "role": (["--defsym", "wrong_role=1"], "f291b0afab6a18fa652db414f06bb6839a7a69956434aa171ccf668e247ead74"),
}


def source():
    return program().replace(b'f5,f6)', b'f5,f6,f9)') + PIT.read_bytes()


def build(folder, compiler):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, capture_output=True, timeout=90, check=True, **kwargs).stdout

    data = source()
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=data, env={"PATH": ""})
    require(digest(raw) == OBJECT and raw == run(compiler, input=data, env={"PATH": ""}) and
            digest(compiler.read_bytes()) == COMPILER and data == source(), "native PIT compilation")
    (folder / "smp.o").write_bytes(raw)
    text = run("objdump", "-d", "smp.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == 25, "atomic lowering")
    for name in ("start.S", "start.ld"):
        (folder / name).write_bytes((FIXTURE / name).read_bytes())
    for name, (args, identity) in IMAGES.items():
        run("as", "--64", "--defsym", "pit_timeout=1", *args, "start.S", "-o", "start.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "start.o", "smp.o")
        run("objcopy", "-O", "elf32-i386", "smp64", name)
        require(digest((folder / name).read_bytes()) == identity, "different " + name + " image")
    return digest(data)


def boot(wrapper, image, board, target, shift=3):
    args = [wrapper, "-machine", board, "-accel", "tcg,thread=single", "-icount", f"shift={shift},sleep=off",
            "-cpu", "qemu64", "-smp", "1", "-m", "64M", "-nodefaults", "-no-reboot", "-display", "none",
            "-serial", "none", "-monitor", "none", "-kernel", image,
            "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-debugcon", "file:" + target.name]
    result = subprocess.run(args, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr,
            "PIT guest exit or diagnostic: " + repr(result.stderr[:180]))

POLL_COUNTS = {2: 2717, 3: 1359, 4: 679}
SIZE = 4120


def verify(raw, key):
    case, shift = key
    words = [0] * (SIZE // 8)
    if case == "wait":
        words[0] = (33 << 24) | 256
        words[64] = words[0] | (1 << 16) | 128
        words[65] = 31
        words[192:224] = [POLL_COUNTS[shift]] * 32
        words[512] = 32
    else:
        words[512] = (1 << 64) - 19
    require(raw == struct.pack("<515Q", *words), f"PIT state {case} shift {shift}")


def campaign(compiler, wrapper, output, replay):
    require(digest(wrapper.read_bytes()) == QEMU, "QEMU identity")
    archive, summary = output / "pit.bin.xz", output / "summary.json"
    if replay:
        require(all(p.is_file() and not p.is_symlink() for p in (archive, summary)), "archive links")
        saved = lzma.decompress(archive.read_bytes())
    else:
        output.mkdir(parents=True, exist_ok=False)
        saved = bytearray()
    rows, mutations, expiries = [], 0, 0
    with TemporaryDirectory() as directory:
        work = Path(directory)
        program_sha = build(work, compiler)
        for case in IMAGES:
            for board in ("pc", "q35"):
                for shift in (POLL_COUNTS if case == "wait" else (3,)):
                    for repeat in range(4 if case == "wait" else 1):
                        begin = SIZE * len(rows)
                        if replay:
                            raw = saved[begin:begin + SIZE]
                        else:
                            dest = work / f"guest-{len(rows)}.raw"
                            boot(wrapper, work / case, board, dest, shift)
                            raw = dest.read_bytes()
                            saved.extend(raw)
                        verify(raw, (case, shift))
                        if repeat == 0:
                            controls(raw, (case, shift), verify)
                            mutations += SIZE // 8
                        if case == "wait":
                            expiries += 32
                        rows.append(dict(board=board, case=case, shift=shift,
                                         repeat=repeat, sha256=digest(raw)))
    require(len(saved) == len(rows) * SIZE and digest(wrapper.read_bytes()) == QEMU, "capture length or wrapper")
    report = dict(schema="heptakernel.x86-pit-timeout.v1", status="PASS", full_linux_acceptance="HOLD",
                  compiler_sha256=COMPILER, qemu_sha256=QEMU, program_sha256=program_sha,
                  object_sha256=OBJECT, image_sha256={k: v[1] for k, v in IMAGES.items()},
                  observations=rows, boots=len(rows), expiries=expiries, early_refusals=expiries,
                  divisor=1193, channel=2, mutated_words_rejected=mutations, polls=POLL_COUNTS,
                  scope="one CPU, IF clear, virtual PIT terminal count polled in HIA, deterministic TCG")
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
    for flag in ("--compiler", "--qemu", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.output.resolve(), args.replay)
