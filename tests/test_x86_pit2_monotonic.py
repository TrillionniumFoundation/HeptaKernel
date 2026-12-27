#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe hardware-backed monotonic results in a dedicated PC/Q35 fixture."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_monotonic_query_v1 import require, OBJECT, COMPILER, SOURCE, NS, PIT

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"
KERNEL = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
ARM = "1a7bd2a3720e61817f6a7326b53e4d19a2d909e819d2e85eaf838d3089a42f41"
LATCH = "d407920af5372166ca54e75320ab692cf4ed65e43ac689b1617523a724a42e18"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def compile_image(out, kernel, disjoint):
    require(digest(kernel) == KERNEL and digest(disjoint) == COMPILER, "compiler identity")
    objects = []
    for name, path, compiler, expected in (
        ("timer", ROOT / "src/x86_pit_channel2.hepta", kernel, ARM),
        ("sample", ROOT / "src/x86_pit2_elapsed_v1.hepta", kernel, LATCH),
        ("clock", SOURCE, disjoint, OBJECT),
    ):
        raw = [subprocess.run([compiler], input=path.read_bytes(), capture_output=True,
                              env={"PATH": ""}, timeout=90, check=True).stdout for _ in range(2)]
        require(raw[0] == raw[1] and sha256(raw[0]).hexdigest() == expected, name)
        obj = out / (name + ".o")
        obj.write_bytes(raw[0])
        objects.append(obj)
    template = FIX / "x86_pit_channel2.S"
    script = FIX / "x86_pit_channel2.ld"
    require(digest(template) == "3f0dc4842702b3a08e39d743e6c3376c7f83eb23ecbf21b441d926a39625299f"
            and digest(script) == "97c607d81c42b711acde017b35c15609502ce3b7bb823b802110fb03361a12cb",
            "observer base")
    text = template.read_text()
    start = text[:text.index("    movl $27,%ecx")]
    latch = text[text.index("latch_count:\n"):text.index("print_hex:\n")]
    probe = (FIX / "x86_pit2_monotonic.inc.S").read_text()
    asm, observer = out / "observer.S", out / "observer.o"
    asm.write_text(start + probe + latch + text[text.index("abort:\n"):])
    guest, image = out / "guest.elf", out / "guest32.elf"
    subprocess.run(["as", "--64", asm, "-o", observer], check=True)
    subprocess.run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                    "-T", script, "-o", guest, observer, *objects], check=True)
    subprocess.run(["objcopy", "-O", "elf32-i386", guest, image], check=True)
    def code(path):
        dest = path.with_suffix(".bin")
        subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", path, dest], check=True)
        return dest.read_bytes()
    linked = code(guest)
    require(linked == code(image) and all(linked.count(code(obj)) == 1 for obj in objects),
            "linked HIA code differs")
    return image


def verify(data):
    require(len(data) == 657 and data[-1:] == b"M", ("observer", len(data), data[-1:]))
    last = -1
    for i in range(16):
        first, ticks, final, sec, nsec = struct.unpack_from("<5Q", data, 40 * i)
        require(60000 >= first >= 60000 - ticks >= final > 0, ("latch order", i))
        require(ticks > last and (sec, nsec) == divmod(ticks * NS // PIT, NS), ("time", i))
        last = ticks
    require(struct.unpack_from("<qq", data, 640) == (0, (NS + PIT - 1) // PIT), "PIT resolution")
    return last


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "disjoint", "qemu", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    if not args.replay:
        args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        image = compile_image(Path(tmp), args.kernel.resolve(), args.disjoint.resolve())
        cases = []
        for board in ("pc", "q35"):
            for shift in (2, 3, 4):
                path = args.output / f"{board}-{shift}.bin"
                if not args.replay:
                    run = subprocess.run([args.qemu.resolve(), "-machine", board, "-cpu", "qemu64",
                                          "-m", "64M", "-accel", "tcg", "-display", "none", "-serial", "none",
                                          "-monitor", "none", "-no-reboot", "-icount", f"shift={shift},align=off,sleep=on",
                                          "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                                          "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
                                          "-kernel", image], capture_output=True, timeout=60)
                    path.write_bytes(run.stdout)
                    require(run.returncode == 33, (board, shift, run.returncode, run.stderr[-220:], run.stdout[-10:]))
                data = path.read_bytes()
                ticks = verify(data)
                changes = [0, 8, 16, 24, 32, 640, 648, 656]
                for off in changes:
                    altered = bytearray(data)
                    altered[off + (7 if off < 656 else 0)] ^= 128
                    try:
                        verify(altered)
                    except ValueError:
                        continue
                    raise ValueError(("undetected change", off))
                cases.append(dict(board=board, shift=shift, last_ticks=ticks, sha256=digest(path)))
        summary = dict(cases=cases, samples=96, invalid_observations_rejected=48,
                       query=OBJECT, latch=LATCH, setup=ARM, guest=digest(image), wrapper=digest(args.qemu),
                       full_linux_acceptance="HOLD", status="PASS")
        dest = args.output / "summary.json"
        if args.replay:
            require(json.loads(dest.read_bytes()) == summary, "replay identity")
        else:
            dest.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
        print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
