#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise HPET time, a 32-bit rollover and native user returns."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_x86_pit2_syscall_v1 as pit
from test_x86_pit2_syscall_v1 import sc, KERNEL, U, STIMULI, digest, require

OBJECT = "354de7942a5fc9530e58995553e20e6fdc5736f85f0f577d1ed86a2be405826d"
SEED = (5 << 32) | 0xffd00000
ROLLOVER = 6 << 32


def observer(out, missing):
    path = pit.observer(out)
    s = path.read_text()
    # Keep a non-word-aligned destination once tv_sec becomes nonzero.
    s = s.replace(".quad 228, 0x1, 0x40001708", ".quad 228, 0x1, 0x4000170b")
    require(".quad 228, 0x1, 0x4000170b" in s, "late unaligned request")
    page = """    movl $hpet_pd,%eax
    orl $3,%eax
    movl %eax,pdpt+24
    movl $hpet_pt,%eax
    orl $3,%eax
    movl %eax,hpet_pd+502*8
    movl $0xfed0001b,hpet_pt+256*8
    movl $0x80000000,hpet_pt+256*8+4
"""
    s = s.replace("    movl $pd,%edi", page + "    movl $pd,%edi", 1)
    s += "\n.balign 4096\nhpet_pd: .skip 4096\nhpet_pt: .skip 4096\n"
    # Only the observer selects a counter starting point. The HIA
    # owner must reject an active device and then accept an idle one.
    start = """    movl $0xfed00000,%ebx
    movl $1,16(%rbx)
    leaq gs_descriptor(%rip),%rdi
    call f6
    cmpq $-16,%rax
    jne handler_bad
    movl $0,16(%rbx)
    movl $0xffd00000,240(%rbx)
    movl $5,244(%rbx)
    leaq gs_descriptor(%rip),%rdi
    call f6
    testq %rax,%rax
    jnz handler_bad
"""
    if missing:
        start = """    leaq gs_descriptor(%rip),%rdi
    call f6
    cmpq $-19,%rax
    jne handler_bad
    cmpq $0,gs_descriptor+32(%rip)
    jne handler_bad
    movb $78,%al
    outb %al,$0xe9
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
"""
    s = s[:s.index("    inb $0x61,%al")] + start + s[s.index("    leaq initial_frame(%rip),%rdi"):]
    delay = """    movl $110000,%ebx
1:  subl $1,%ebx
    jnz 1b
"""
    s = s.replace("    addq $24,%r12", delay + "    addq $24,%r12")
    final = """    movl $0xfed00000,%ebx
    movl 244(%rbx),%ecx
    movl 240(%rbx),%eax
    cmpl 244(%rbx),%ecx
    jne handler_bad
    movl %eax,gs_descriptor+40(%rip)
    movl %ecx,gs_descriptor+44(%rip)
"""
    s = s.replace("    leaq record_magic(%rip),%rsi", final + "    leaq record_magic(%rip),%rsi")
    require("hpet_pd+502" in s and "call f6" in s and "110000" in s and "gs_descriptor+44" in s, "fixture")
    path.write_text(s)
    return path


def build(out, args, missing=False):
    out.mkdir()
    kernel = args.kernel.resolve()
    require(digest(kernel) == KERNEL, "kernel compiler")
    for directory, bootstrap in ((args.capture, sc.capture_bootstrap), (args.user, sc.user_bootstrap)):
        bootstrap.validate_compiler(directory.resolve())
    modules = {}
    for name, compiler, data, symbol in (
        ("capture", args.capture / "compiler-rebuilt-2", (ROOT / sc.TERMINAL).read_bytes(), "native_syscall_capture"),
        ("callback", kernel, (ROOT / "src/x86_hpet_syscall_v1.hepta").read_bytes(), "native_syscall_callback"),
        ("setup", kernel, (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter", args.user / "compiler-rebuilt-2", sc.user_bootstrap.load_overlay().program(), "native_enter_user"),
    ):
        modules[name] = sc.compile_object(compiler.resolve(), data, out / name, alias=symbol)
    require(modules["callback"]["raw_object_sha256"] == OBJECT, "HPET callback")
    saved = sc.FIXTURE
    sc.FIXTURE = observer(out, missing)
    try:
        return sc.build(out, "boot", {"defines": {}}, modules)
    finally:
        sc.FIXTURE = saved


def verify(data, image, shift):
    record = sc.decode(data)
    state, meta, end = (record[k] for k in ("state", "metadata", "observed"))
    require(meta[0] == 6 and meta[1] == 0 and meta[19] == 2, ("termination", meta))
    require(end[15] == meta[17] and end[16] == 67 and end[19] == 59 and
            end[1] == 0x3a5a99aa55cc0077 and end[2] == len(STIMULI), ("CPL3", end))
    require(meta[10] == meta[15] == image["symbols"]["native_syscall_capture"] + sc.HIGH_ALIAS,
            "native LSTAR")
    require(record["guards"] == (sc.GUARD_CANARY,) * 3 and state[2:4] == (len(STIMULI), U),
            ("descriptor state", state[:6], record["guards"]))
    origin, final = state[4:6]
    require(SEED <= origin < ROLLOVER < final, ("counter origin", origin, final))
    expected = bytearray([0xa5] * 4096)
    previous = 0
    for i, (nr, clock, ptr, result) in enumerate(STIMULI):
        if ptr == U + 0x708:
            ptr += 3
        ticks = state[32 + i]
        if result == 0 and nr == 228:
            require(previous < ticks < final - origin, ("elapsed", i, ticks, previous))
            previous = ticks
            sec, ns = divmod(ticks * 10, 1000000000)
        else:
            require(ticks == 0, ("unexpected sample", i))
            sec, ns = 0, 10
        if result == 0 and ptr:
            struct.pack_into("<qq", expected, ptr - U, sec, ns)
        struct.pack_into("<q", expected, i * 8, result)
        struct.pack_into("<Q", expected, 256 + 8*i, 0x3a5a99aa55cc0077)
    require(struct.pack("<512Q", *record["user"]) == expected, "timespec or guard")
    require(origin + state[32] < ROLLOVER < origin + previous, "rollover not exercised")
    require(previous * 10 > (1000000000 if shift >= 8 else 50000000), ("short run", previous))
    return previous

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "capture", "user", "qemu", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    if not args.replay:
        args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        image = build(Path(tmp) / "present", args)
        absent = build(Path(tmp) / "absent", args, missing=True)
        cases = []
        log = args.output / "captures.bin.xz"
        payload = lzma.decompress(log.read_bytes()) if args.replay else b""
        if args.replay:
            require(len(payload) == 6 * 12797 + 2, "capture length")
        for board in ("pc", "q35"):
            for shift in (5, 7, 8):
                at = len(cases) * 12797
                if not args.replay:
                    run = subprocess.run([args.qemu.resolve(), "-machine", board, "-cpu", "qemu64",
                                          "-m", "64M", "-accel", "tcg", "-display", "none", "-serial", "none",
                                          "-monitor", "none", "-no-reboot", "-icount", f"shift={shift},align=off,sleep=on",
                                          "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                                          "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
                                          "-kernel", image["image"]], capture_output=True, timeout=60)
                    payload += run.stdout
                    require(run.returncode == 33, (board, shift, run.returncode, run.stderr[-220:], run.stdout[-10:]))
                data = payload[at:at + 12797]
                last = verify(data, image, shift)
                user_at = 5 + 320 + 8192
                offsets = ([5, 5 + 80, 5 + 320 + 16, 5 + 320 + 256, len(data) - 1] +
                           [user_at + v for v in (1024, 1032, 1048, 1077, 1200, 4088, 4095)] +
                           [user_at + 8 * i for i in range(len(STIMULI))])
                for off in offsets:
                    altered = bytearray(data)
                    altered[off] ^= 64
                    try:
                        verify(altered, image, shift)
                    except ValueError:
                        continue
                    raise ValueError(("missed altered receipt", off))
                cases.append(dict(board=board, shift=shift, last_ticks=last, sha256=sc.sha(data)))
        for i, board in enumerate(("pc", "q35")):
            if not args.replay:
                run = subprocess.run([args.qemu.resolve(), "-machine", board + ",hpet=off",
                                      "-cpu", "qemu64", "-m", "64M", "-accel", "tcg", "-display", "none",
                                      "-serial", "none", "-monitor", "none", "-no-reboot",
                                      "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                                      "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
                                      "-kernel", absent["image"]], capture_output=True, timeout=60)
                require(run.returncode == 33 and run.stdout == b"N",
                        ("absent timer", board, run.returncode, run.stdout[:8], run.stderr[-240:]))
                payload += run.stdout
            require(payload[6 * 12797 + i] == ord("N"), "missing ENODEV observation")
        if not args.replay:
            log.write_bytes(lzma.compress(payload))
        results = dict(linux_checks=pit.linux_reference(), low_word_rollovers=6,
                       missing_timer_boots=2, missing_timer_image=absent["image_sha256"], captures_sha256=digest(log), status="PASS", full_linux_acceptance="HOLD", boots=len(cases), cases=cases,
                       calls=len(cases)*len(STIMULI), invalid_observations_rejected=len(cases)*len(offsets),
                       image=image["image_sha256"], objects={k:v["raw_object_sha256"] for k,v in image["modules"].items()},
                       qemu=digest(args.qemu))
        path = args.output / "summary.json"
        if args.replay:
            require(json.loads(path.read_bytes()) == results, "replay mismatch")
        else:
            path.write_text(json.dumps(results, sort_keys=True, indent=2) + "\n")
        print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
