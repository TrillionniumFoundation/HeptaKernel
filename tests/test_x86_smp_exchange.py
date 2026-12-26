#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two fixed xAPIC CPUs exchange sequence-tagged work through HIA queues."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_x86_run_queue import SOURCE, COMPILER, require

EXTENSION = ROOT / "src/x86_smp_exchange_v1.inc.hepta"
FIXTURE = ROOT / "tests/fixtures/x86_smp_exchange"
QEMU = "ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
OBJECT = "a7783a4ba5673781f5afe9af0b2595093d6b32a05fce01eec823addcfe6e95a3"
IMAGES = {
    "exchange": ([], "37e8d7682a9ff8994681c384c4e141c29d31f078f50e01b4eb8f6f89a16b8a62"),
    "short": (["--defsym", "extent=4095"], "e246d2b0e9260196f69713de57b0d6c19c0bfc478170e95b65be7298462adf9e"),
    "role": (["--defsym", "wrong_role=1"], "4e70f81d9b1a77ff42e44f51cd8dfe5c9dfd638895b13c6fc6f813e025298703"),
}
ROUNDS = 4096


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source():
    base = SOURCE.read_bytes()
    require(base.count(b"exports(f0,f1)") == 1, "queue entry points")
    return base.replace(b"exports(f0,f1)", b"exports(f0,f1,f3)") + EXTENSION.read_bytes()


def build(folder, compiler):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, check=True, stdout=subprocess.PIPE, timeout=90, **kwargs).stdout

    program = source()
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=program, env={"PATH": ""})
    require(digest(raw) == OBJECT and raw == run(compiler, input=program, env={"PATH": ""})
            and digest(compiler.read_bytes()) == COMPILER and program == source(), "native compilation")
    (folder / "smp.o").write_bytes(raw)
    text = run("objdump", "-d", "smp.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == 7 and text.count(b"rdmsr") == 1,
            "native queue and CPU admission")
    for name in ("start.S", "start.ld"):
        (folder / name).write_bytes((FIXTURE / name).read_bytes())
    for name, (args, identity) in IMAGES.items():
        run("as", "--64", *args, "start.S", "-o", "start.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "start.o", "smp.o")
        run("objcopy", "-O", "elf32-i386", "smp64", name)
        require(digest((folder / name).read_bytes()) == identity, "different " + name + " image")
    return digest(program)


def verify(raw, name):
    require(len(raw) == 4120, "incomplete arena or registers")
    words = struct.unpack("<515Q", raw)
    if name != "exchange":
        require(not any(words[:512]) and words[512:] == ((1 << 64) - 19, 0, 0),
                "refused geometry or CPU role changed guest state")
        return 0
    require(words[512:] == (ROUNDS, ROUNDS, 1), "CPU completion")
    require(not any(words[130:136] + words[266:512]), "arena padding changed")
    for index in (0, 136):
        require(words[index:index+2] == (ROUNDS, ROUNDS), "producer/consumer positions")
        for slot in range(64):
            offset = index + 2 + slot * 2
            uses = (ROUNDS + 63 - slot) // 64
            require(words[offset:offset+2] == (2 * uses, 0), "unreleased slot")
    return ROUNDS


def controls(raw, name):
    for offset in range(0, len(raw), 8):
        changed = bytearray(raw)
        changed[offset] ^= 1
        try:
            verify(changed, name)
        except ValueError:
            continue
        raise ValueError("unchecked word " + str(offset))


def boot(wrapper, image, board, target):
    cmd = [wrapper, "-machine", board, "-accel", "tcg,thread=multi", "-cpu", "qemu64",
           "-smp", "2", "-m", "64M", "-nodefaults", "-no-reboot", "-display", "none",
           "-serial", "none", "-monitor", "none", "-kernel", image,
           "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-debugcon", "file:" + target.name]
    result = subprocess.run(cmd, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr, "guest exit or diagnostic")


def campaign(compiler, wrapper, output, replay, repeats, pack):
    require(digest(wrapper.read_bytes()) == QEMU and 1 <= repeats <= 100, "QEMU identity or repetitions")
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    rows, total, files = [], 0, {"summary.json"}
    archive = output / "arena.bin.xz"
    if pack:
        require(replay and not pack.exists(), "packing needs a verified run and new directory")
    retained = bytearray()
    packed = replay and archive.is_file()
    if packed:
        require(not archive.is_symlink() and not pack, "invalid archive path")
        data_set = lzma.decompress(archive.read_bytes())
        require(len(data_set) == 4120 * (2 * repeats + 4), "arena count")
        files.add(archive.name)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        program = build(work, compiler)
        for name in IMAGES:
            for board in ("pc", "q35"):
                for i in range(repeats if name == "exchange" else 1):
                    path = output / f"{name}-{board}-{i:02}.bin"
                    if not packed:
                        files.add(path.name)
                    if not replay:
                        boot(wrapper, work / name, board, path)
                    if packed:
                        begin = len(rows) * 4120
                        data = data_set[begin:begin+4120]
                    else:
                        require(not path.is_symlink() and path.is_file(), "missing observation")
                        data = path.read_bytes()
                    if pack:
                        retained.extend(data)
                    count = verify(data, name)
                    total += count
                    if not i:
                        controls(data, name)
                    rows.append(dict(board=board, case=name, rounds=count, file=path.name, sha256=digest(data)))
    require(digest(wrapper.read_bytes()) == QEMU, "wrapper changed")
    report = dict(schema="heptakernel.x86-smp-exchange.v1", status="PASS", full_linux_acceptance="HOLD",
                  scope="two fixed xAPIC CPUs, QEMU multi-threaded TCG, IF clear", compiler_sha256=COMPILER,
                  qemu_sha256=QEMU, program_sha256=program, object_sha256=OBJECT, boots=len(rows),
                  image_sha256={name: item[1] for name, item in IMAGES.items()}, observations=rows,
                  mutated_words_rejected=515*len(IMAGES)*2, round_trips=total, transfers=2*total)
    p = output / "summary.json"
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    if replay:
        require(not p.is_symlink() and p.read_bytes() == encoded, "summary drift")
    else:
        p.write_bytes(encoded)
    require({x.name for x in output.iterdir()} == files, "different observation inventory")
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack / archive.name).write_bytes(lzma.compress(retained))
        (pack / p.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(rows), checked=len(rows), round_trips=total,
                          transfers=total*2, full_linux_acceptance="HOLD")))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--repeats", type=int, default=20)
    p.add_argument("--pack", type=Path, help="pack verified raw observations into a new directory")
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.output.resolve(), args.replay, args.repeats, args.pack)
