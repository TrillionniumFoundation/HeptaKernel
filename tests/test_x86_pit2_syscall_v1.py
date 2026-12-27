#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot the PIT-backed HIA callback behind a native x86-64 SYSCALL."""
import argparse
import ctypes
import lzma
import platform
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_x86_syscall_capture as sc
from test_x86_pit2_monotonic import ARM, KERNEL, PIT, NS, digest, require

U = 0x40001000
MASK = (1 << 64) - 1
CALLBACK = "b17b7953624a5e94423dbfc2a810dc3b8e33bf02937b9446f9b2c413b7d58fef"
STIMULI = (
    (228, 1, U + 1024, 0),
    (229, 1, U + 1040, 0),
    (229, 1, 0, 0),
    (228, 1, 0, -14),
    (228, 1, U - 1, -14),
    (228, 1, U + 4081, -14),
    (229, 1, U + 4096, -14),
    (228, 1, MASK - 7, -14),
    (229, 1, U + 4080, 0),
    (228, 1, U + 1077, 0),
    (229, 1, U + 1146, 0),
    (228, 1, U + 4055, 0),
    (228, 0x100000001, U + 1120, 0),
    (228, 0x7fffffff, U + 1200, -22),
    (229, 0x7fffffff, 0, -22),
    (228, 0x7fffffff, 0, -22),
    (65535, 1, U + 1400, -38),
) + tuple((228, 1, U + 1536 + i * 24, 0) for i in range(12))


def observer(out):
    template = ROOT / sc.FIXTURE
    require(digest(template) == "7eb5505a22d6362a8b6bf20951db02d144e9644cc3e89df11718bb012e392cf3"
            and digest(ROOT / sc.LINKER) == "60070874da1ef8a2442acde2fb55402d5462bd80b91c3c123d311dee2633f509",
            "platform fixture changed")
    src = template.read_text()
    table = "".join(f"    .quad {nr}, {clock:#x}, {ptr:#x}\n" for nr, clock, ptr, _ in STIMULI)
    user = f"""user_page:
    movw $0x4b,%ax
    movw %ax,%gs
    movabsq $0x3a5a99aa55cc0077,%r14
    leaq arguments(%rip),%r12
    xorl %r13d,%r13d
user_again:
    movq (%r12),%rax
    movq 8(%r12),%rdi
    movq 16(%r12),%rsi
    syscall
user_after:
    movq %rax,USER_DATA(,%r13,8)
    movq %r14,USER_DATA+256(,%r13,8)
    addq $24,%r12
    incq %r13
    cmpq ${len(STIMULI)},%r13
    jb user_again
user_done:
    ud2
.balign 8
arguments:
{table}"""
    src = src[:src.index("user_page:\n")] + user + src[src.index("    .fill 4096-(.-user_page)"):]
    prepare = """    movq $USER_DATA,gs_descriptor+24(%rip)
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    leaq user_data(%rip),%rdi
    movl $512,%ecx
    rep stosq
    inb $0x61,%al
    andb $0xfc,%al
    outb %al,$0x61
    movl $60000,%edi
    call f0
    testq %rax,%rax
    jnz handler_bad
    call f1
    testq %rax,%rax
    jnz handler_bad
"""
    site = "    leaq initial_frame(%rip),%rdi"
    require(src.count(site) == 1, "missing user transition")
    path = out / "stimulus.S"
    path.write_text(src.replace(site, prepare + site))
    return path


def build(out, args):
    kernel = args.kernel.resolve()
    require(digest(kernel) == KERNEL, "kernel compiler")
    for directory, bootstrap in ((args.capture, sc.capture_bootstrap), (args.user, sc.user_bootstrap)):
        bootstrap.validate_compiler(directory.resolve())
    modules = {}
    for name, compiler, data, symbol in (
        ("capture", args.capture / "compiler-rebuilt-2", (ROOT / sc.TERMINAL).read_bytes(), "native_syscall_capture"),
        ("callback", kernel, (ROOT / "src/x86_pit2_syscall_v1.hepta").read_bytes(), "native_syscall_callback"),
        ("setup", kernel, (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter", args.user / "compiler-rebuilt-2", sc.user_bootstrap.load_overlay().program(), "native_enter_user"),
        ("timer", kernel, (ROOT / "src/x86_pit_channel2.hepta").read_bytes(), None),
    ):
        modules[name] = sc.compile_object(compiler.resolve(), data, out / name, alias=symbol)
    require(modules["timer"]["raw_object_sha256"] == ARM and
            modules["callback"]["raw_object_sha256"] == CALLBACK, "native object mismatch")
    saved = sc.FIXTURE
    sc.FIXTURE = observer(out)
    try:
        return sc.build(out, "boot", {"defines": {}}, modules)
    finally:
        sc.FIXTURE = saved


def verify(data, image):
    record = sc.decode(data)
    state, meta, end = (record[k] for k in ("state", "metadata", "observed"))
    require(meta[0] == 6 and meta[1] == 0 and meta[19] == 2, ("termination", meta))
    require(end[15] == meta[17] and end[16] == 67 and end[19] == 59
            and end[1] == 0x3a5a99aa55cc0077 and end[2] == len(STIMULI), ("CPL3", end))
    require(meta[10] == meta[15] == image["symbols"]["native_syscall_capture"] + sc.HIGH_ALIAS,
            "native LSTAR")
    require(record["guards"] == (sc.GUARD_CANARY,) * 3 and state[2:4] == (len(STIMULI), U),
            ("descriptor state", state[:4], record["guards"]))
    expected = bytearray([0xa5] * 4096)
    previous = 0
    for i, (nr, clock, ptr, result) in enumerate(STIMULI):
        ticks = state[32 + i]
        if result == 0 and nr == 228:
            require(previous < ticks < 60000, ("elapsed ticks", i, ticks, previous))
            previous = ticks
            ns = ticks * NS // PIT
        else:
            require(ticks == 0, ("unexpected time sample", i))
            ns = (NS + PIT - 1) // PIT
        if result == 0 and ptr:
            struct.pack_into("<qq", expected, ptr - U, 0, ns)
        struct.pack_into("<q", expected, 8*i, result)
        struct.pack_into("<Q", expected, 256 + 8*i, 0x3a5a99aa55cc0077)
    page = struct.pack("<512Q", *record["user"])
    if page != expected:
        pos = next(i for i in range(4096) if page[i] != expected[i])
        raise ValueError(("CPL3 page differs", pos, page[pos:pos+8].hex(), expected[pos:pos+8].hex()))
    return previous


def linux_reference():
    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 reference")
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    previous = -1
    checks = 0
    for nr, clock, ptr, result in STIMULI:
        if ptr and not U <= ptr <= U + 4080:
            # This guest authorizes only one page. The next Linux mapping
            # could be writable. Do not issue calls to unknown host memory.
            continue
        data = (ctypes.c_ubyte * 4096)(*([0xa5] * 4096))
        base = ctypes.addressof(data)
        pos = ptr - U if ptr else 0
        target = ctypes.c_void_p(base + pos if ptr else None)
        ctypes.set_errno(0)
        rc = syscall(ctypes.c_long(nr), ctypes.c_long(clock), target)
        rc = -ctypes.get_errno() if rc == -1 else rc
        require(rc == result, ("Linux return", nr, clock, ptr, result, rc))
        expected = bytearray([0xa5] * 4096)
        if not result and ptr:
            sec, ns = struct.unpack_from("<qq", data, pos)
            require(sec >= 0 and 0 <= ns < NS, "Linux timespec")
            if nr == 228:
                require(sec * NS + ns >= previous, "Linux monotonic order")
                previous = sec * NS + ns
            else:
                require(sec * NS + ns > 0, "Linux resolution")
            struct.pack_into("<qq", expected, pos, sec, ns)
        require(bytes(data) == expected, ("Linux guard", nr, clock, ptr))
        checks += 1
    return checks


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "capture", "user", "qemu", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    if not args.replay:
        args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        image = build(Path(tmp), args)
        cases = []
        log = args.output / "captures.bin.xz"
        payload = lzma.decompress(log.read_bytes()) if args.replay else b""
        if args.replay:
            require(len(payload) == 6 * 12797, "capture length")
        for board in ("pc", "q35"):
            for shift in (2, 3, 4):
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
                last = verify(data, image)
                user_at = 5 + 320 + 8192
                offsets = ([5, 5 + 80, 5 + 320 + 16, 5 + 320 + 256, len(data) - 1] +
                           [user_at + v for v in (1024, 1032, 1048, 1077, 1200, 4088, 4095)] +
                           [user_at + 8 * i for i in range(len(STIMULI))])
                for off in offsets:
                    altered = bytearray(data)
                    altered[off] ^= 64
                    try:
                        verify(altered, image)
                    except ValueError:
                        continue
                    raise ValueError(("missed altered receipt", off))
                cases.append(dict(board=board, shift=shift, last_ticks=last, sha256=sc.sha(data)))
        if not args.replay:
            log.write_bytes(lzma.compress(payload))
        results = dict(linux_checks=linux_reference(), captures_sha256=digest(log), status="PASS", full_linux_acceptance="HOLD", boots=len(cases), cases=cases,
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
