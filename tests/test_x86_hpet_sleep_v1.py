#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test CPL3 clock_nanosleep and nanosleep with IRQ0 wakeups and HPET deadlines."""
import time
import ctypes
import platform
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
sys.path.insert(0, str(ROOT / "tools"))
import bootstrap_hia_irq_wait as wait
import rebuild_hia_irq_sleep as gate
import test_x86_hpet_syscall_v1 as hpet
from test_x86_pit2_syscall_v1 import sc, KERNEL, U, digest, require

OBJECT = "43b5c1ce760053992bbc96ec2be535815cc7944d2685ab8e9c3d7400d47e1156"
REQUESTS = {1105: (0, 32000003), 1152: (0, 0), 1202: (0, 90000001),
            1251: (0, 1000000000), 1300: (-1, 0), 1353: (0, -1),
            1400: (0, 1), 4080: (0, 13254678)}
# Number, first three arguments, expected raw Linux return.
CALLS = (
    (228, 1, U+1800, 0, 0),
    (35, U+1105, U+1024, 0, 0),
    (228, 1, U+1824, 0, 0),
    (230, 1, 1, U+1202, 0),
    (228, 1, U+1848, 0, 0),
    (230, 1, 1, U+1152, 0),
    (35, U+1152, U+1024, 0, 0),
    (230, 1, 0, U+4080, 0),
    (35, U+1400, 0, 0, 0),
    (35, U+1251, 0, 0, -22),
    (35, U+1300, 0, 0, -22),
    (230, 1, 0, U+1353, -22),
    (230, 0x7fffffff, 0, U+1152, -22),
    (230, 1, 0, 0, -14),
    (35, 0, 0, 0, -14),
    (35, U+4081, 0, 0, -14),
    (230, 1, 1, U-1, -14),
    (35, (1<<64)-9, 0, 0, -14),
    (228, 1, U+1873, 0, 0),
)


def source():
    data = (ROOT / "src/x86_hpet_syscall_v1.hepta").read_bytes()
    src = data.replace(b"exports(f0,f6)", b"exports(f0,f6,f10)")
    old = b'call(number,raw_id,ptr,page,header) {"function":"f5"}'
    new = b'call(number,raw_id,ptr,page,header,saved) {"function":"f7"}'
    require(src != data and src.count(old) == 1, "HPET dispatch changed")
    raw = src.replace(old, new)
    route = (b"branch current context(state,frame) irq(state,frame,top)\n"
             b"block irq(interrupted:u64,record:u64,stack_top:u64)\n"
             b'  response:u64 = call(interrupted,record,stack_top) {"function":"f11"}\n'
             b"  ret(response)")
    return raw.replace(b"branch current context(state,frame) refuse()", route) + (ROOT / "src/x86_hpet_sleep_v1.inc.hepta").read_bytes()


def observer(out):
    path = hpet.observer(out, False)
    src = path.read_text()
    setup = """    leaq handler_irq0(%rip),%rax
    leaq idt+32*16(%rip),%rdi
    call write_gate
    movb $0,idt+32*16+4(%rip)
    lidt idt_ptr(%rip)"""
    src = src.replace("    lidt idt_ptr(%rip)", setup)
    fields = "    call f10\n"
    for offset, pair in REQUESTS.items():
        for i, item in enumerate(pair):
            fields += "    movq $" + str(item) + f",user_data+{offset+i*8}(%rip)\n"
    step = "    leaq initial_frame(%rip),%rdi"
    src = src.replace(step, fields + step)
    table = "".join(f"    .quad {n}, {a:#x}, {b:#x}, {c:#x}\n" for n, a, b, c, _ in CALLS)
    loop = f"""user_again:
    movq (%r12),%rax
    movq 8(%r12),%rdi
    movq 16(%r12),%rsi
    movq 24(%r12),%rdx
    movq $USER_DATA+1024,%r10
    syscall
user_after:
    movq %rax,USER_DATA(,%r13,8)
    movq %r14,USER_DATA+256(,%r13,8)
    addq $32,%r12
    incq %r13
    cmpq $COUNT,%r13
    jb user_again
user_done:
    ud2
.balign 8
arguments:
{table}""".replace("COUNT", str(len(CALLS)))
    src = src[:src.index("user_again:\n")] + loop + src[src.index("    .fill 4096-(.-user_page)"):]
    require(src.count("leaq handler_irq0") == src.count("call f10") == src.count("    syscall\n") == 1,
            "IRQ stimulus")
    path.write_text(src)
    return path


def build(out, args):
    out.mkdir()
    kernel = args.kernel.resolve()
    require(digest(kernel) == KERNEL, "kernel compiler")
    for directory, bootstrap in ((args.capture, sc.capture_bootstrap), (args.user, sc.user_bootstrap)):
        bootstrap.validate_compiler(directory.resolve())
    wait.validate_compiler(args.wait)
    gate.validate(args.gate)
    modules = {}
    for name, compiler, data, symbol in (
        ("capture", args.capture / "compiler-rebuilt-2", (ROOT / sc.TERMINAL).read_bytes(), "native_syscall_capture"),
        ("irq", args.gate / "compiler-rebuilt-2", gate.source(), "handler_irq0"),
        ("callback", args.wait / "compiler-rebuilt-2", source(), "native_syscall_callback"),
        ("setup", kernel, (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter", args.user / "compiler-rebuilt-2", sc.user_bootstrap.load_overlay().program(), "native_enter_user"),
    ):
        modules[name] = sc.compile_object(compiler.resolve(), data, out / name, alias=symbol)
    require(modules["irq"]["raw_object_sha256"] == gate.OBJECT, "IRQ0 entry")
    require(modules["callback"]["raw_object_sha256"] == OBJECT, "HPET callback")
    saved = sc.FIXTURE
    sc.FIXTURE = observer(out)
    try:
        return sc.build(out, "boot", {"defines": {}}, modules)
    finally:
        sc.FIXTURE = saved


def linux_reference():
    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    page = (ctypes.c_ubyte * 4096)(*([165] * 4096))
    view = ctypes.addressof(page)
    for offset, pair in REQUESTS.items():
        struct.pack_into("<qq", page, offset, *pair)
    count = 0
    for nr, a, b, c, result in CALLS:
        ptr = a if nr == 35 else b if nr == 228 else c
        if ptr and not U <= ptr <= U+4080:
            continue
        def arg(v):
            return ctypes.c_ulonglong(v - U + view if U <= v < U+4096 else v)
        before = bytes(page)
        now = time.monotonic_ns()
        ctypes.set_errno(0)
        rc = libc.syscall(nr, arg(a), arg(b), arg(c), arg(U+1024))
        err = ctypes.get_errno()
        after = time.monotonic_ns()
        require((-err if rc == -1 else rc) == result, ("Linux return", count, rc, err, result))
        if nr == 228:
            sec, ns = struct.unpack_from("<qq", page, b-U)
            require(0 <= ns < 10**9 and now <= sec * 10**9 + ns <= after, "Linux timestamp")
        else:
            require(bytes(page) == before, "Linux changed request or remainder")
            if result == 0:
                sec, ns = REQUESTS[ptr-U]
                amount = sec*10**9 + ns
                due = amount if nr == 230 and b & 1 else now + amount
                require(after >= due, "Linux returned early")
        count += 1
    return count


def verify(data, image):
    record = sc.decode(data)
    state, meta, end = (record[k] for k in ("state", "metadata", "observed"))
    require(meta[0] == 6 and meta[1] == 0 and meta[19] == 2, ("termination", meta))
    require(end[15] == meta[17] and end[16] == 67 and end[19] == 59 and
            end[1] == 0x3a5a99aa55cc0077 and end[2] == len(CALLS), ("CPL3", end))
    require(meta[10] == meta[15] == image["symbols"]["native_syscall_capture"] + sc.HIGH_ALIAS,
            "native LSTAR")
    require(record["guards"] == (sc.GUARD_CANARY,) * 3 and state[2:4] == (len(CALLS), U),
            ("descriptor state", state[:6], record["guards"]))
    origin, final = state[4:6]
    require(hpet.SEED <= origin < hpet.ROLLOVER < final, ("counter origin", origin, final))
    require(state[8] == 0 and state[0] == image["symbols"]["native_syscall_callback"], "IRQ arm")
    expected = bytearray([0xa5] * 4096)
    for offset, pair in REQUESTS.items():
        struct.pack_into("<qq", expected, offset, *pair)
    previous = total = 0
    for i, (nr, a, b, c, result) in enumerate(CALLS):
        ticks, begin, finish, wakes = (state[base+i] for base in (32, 64, 96, 128))
        if nr == 228:
            require(not (begin or finish or wakes) and previous < ticks, ("time sample", i))
            sec, ns = divmod(ticks * 10, 1000000000)
            struct.pack_into("<qq", expected, b - U, sec, ns)
            previous = ticks
        elif result == 0:
            ptr = a if nr == 35 else c
            sec, ns = REQUESTS[ptr-U]
            delta = sec*100000000 + (ns+9)//10
            end = delta if nr == 230 and b & 1 else begin + delta
            require(ticks == 0 and previous < begin <= finish and finish >= end, ("early wake", i))
            require((finish > begin and 1 <= wakes <= 16) if end > begin else
                    (finish == begin and wakes == 0), ("wait path", i))
            if i == 3:
                require(begin < end, "absolute deadline already elapsed")
            previous = finish
            total += wakes
        else:
            require(not (ticks or begin or finish or wakes), ("sample on error", i))
        struct.pack_into("<q", expected, i * 8, result)
        struct.pack_into("<Q", expected, 256+8*i, 0x3a5a99aa55cc0077)
    require(0 < total == state[6] and previous < final - origin, ("interrupt count", total, state[6]))
    require(struct.pack("<512Q", *record["user"]) == expected, "caller data or guard")
    return total


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "capture", "user", "wait", "gate", "qemu", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    if not args.replay:
        args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        image = build(Path(tmp) / "present", args)
        cases = []
        log = args.output / "captures.bin.xz"
        payload = lzma.decompress(log.read_bytes()) if args.replay else b""
        if args.replay:
            require(len(payload) == 6 * 12797, "capture length")
        for board in ("pc", "q35"):
            for shift in (4, 5, 6):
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
                events = verify(data, image)
                user_at = 5 + 320 + 8192
                offsets = ([5, 5 + 80, 5 + 320 + 16, 5 + 320 + 256, 5 + 320 + 48, 5 + 320 + 64, 5 + 320 + 1024 + 8, len(data) - 1] +
                           [user_at + v for v in (1024, 1105, 1202, 1800, 1873, 4088, 4095)] +
                           [user_at + 8 * i for i in range(len(CALLS))])
                for off in offsets:
                    altered = bytearray(data)
                    altered[off] ^= 64
                    try:
                        verify(altered, image)
                    except ValueError:
                        continue
                    raise ValueError(("missed altered receipt", off))
                cases.append(dict(board=board, shift=shift, interrupts=events, sha256=sc.sha(data)))
        if not args.replay:
            log.write_bytes(lzma.compress(payload))
        results = dict(linux_checks=linux_reference(), low_word_rollovers=6,
                       interrupts=sum(row["interrupts"] for row in cases),
                       captures_sha256=digest(log), status="PASS", full_linux_acceptance="HOLD", boots=len(cases), cases=cases,
                       calls=len(cases)*len(CALLS), invalid_observations_rejected=len(cases)*len(offsets),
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
