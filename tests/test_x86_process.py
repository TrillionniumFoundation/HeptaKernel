#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay parent and child execution through SYSCALL and IRQ0 on separate roots."""
import argparse
import ctypes
import errno
import os
import platform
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

SCHEMA = "heptakernel.x86-process.v1"
LOCKS, SPIN, END, IDT, RETURN = 48, 0x96, 0x114, 0x111000, 0x4000010C
SIZE, SYSCALLS, TICKS = 4520, 15, 63
PREEMPT = ROOT / "src/x86_irq_preempt_user_v1.inc.hepta"
OBJECT = "a6151b204fe10b27c5b461c11c51e09b26e75f8139785b541cefb23a67799571"
IMAGES = {
    "wait": ([], "1906f05c311343bb579175a58fb9f3d1f1b984dbe40d9970124c3c8447f80a5e"),
    "short": (["--defsym", "extent=4095"], "e20673302e723283af47b4ad81f5554bd3f3ed6c56e03b5618dede20b1269bfe"),
    "alias": (["--defsym", "same_root=1"], "a90f16fbf6ba68a8e1840f5d72292b9d84393aca44f36fd72afc3560df92be6c"),
}


def source():
    base = SOURCE.read_bytes().replace(b'f2,f3)', b'f2,f3,f9,f10,f13,f14)')
    irq = PREEMPT.read_bytes()
    # Return to child B on the last timer interrupt. Its exit resumes A.
    old = b'deadline:u64 = const() {"value":64}'
    require(irq.count(old) == 1, "unexpected timer stop condition")
    return base + irq.replace(old, old.replace(b"64}", b"63}")) + (ROOT / "src/x86_process_v1.inc.hepta").read_bytes()


def fixture():
    data = (HERE / "fixtures/x86_irq_preempt_user.S").read_text()
    boot, tail = data.split("    movq %rax,%rdi\n    call native_enter_user\n")
    boot += """    leaq native_syscall(%rip),%rdi
    leaq f14(%rip),%rsi
    leaq syscall_top(%rip),%rdx
    movabsq $0xfeedcafe11223344,%rax
    movq %rax,syscall_stack-8(%rip)
    movq %rax,syscall_top(%rip)
    call f13
    cmpq $arena+512,%rax
    jne handler_bad
    movq %rax,%rdi
    call native_enter_user
"""
    header, body = tail.split("user_page:\n")
    _, bss = body.split("    .fill 4096-(.-user_page),1,0xcc\n")
    header = header.replace("user_data,32", "user_data,96").replace("user_data_b,32", "user_data_b,96")
    header = header.replace("    emit irq_top,8", """    emit irq_top,8
    emit syscall_stack-8,8
    emit syscall_top,8""")
    user = (HERE / "fixtures/x86_process_user.S").read_text()
    return (boot + header + "user_page:\n" + user + "    .fill 4096-(.-user_page),1,0xcc\n" + bss
            + ".balign 4096\nsyscall_stack: .skip 65536\nsyscall_top: .skip 16\n")


def build(folder, compiler, gate, entry, syscall, profile=None):
    impl = profile or sys.modules[__name__]

    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, capture_output=True, timeout=90, check=True, **kwargs).stdout

    data = impl.source()
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=data, env={"PATH": ""})
    require(digest(raw) == impl.OBJECT and raw == run(compiler, input=data, env={"PATH": ""}) and
            digest(compiler.read_bytes()) == COMPILER and data == impl.source(), "native PIT compilation")
    (folder / "user.o").write_bytes(raw)
    text = run("objdump", "-d", "user.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == impl.LOCKS, "atomic lowering")
    require(text.count(b"%cr3") == getattr(impl, "CR3_OPS", 7) and b"iret" not in text, "root transition")
    for name, path, expected in (
        ("native_syscall", syscall, "5f4f0a6d6288bcc2d52f10235d6c90bf8948a5ae9f137efa91ceb5b3f100d5b9"),
        ("native_irq_user", gate, "56b1b68745063c18a0c4821fb85ee148bfdd2d14bce9374c4812842db6b68edb"),
        ("native_enter_user", entry, "11aed7a569b7c554423b578c904e501f39e0f24382141154fe951a07b413a9f6"),
    ):
        binary = path.read_bytes()
        require(digest(binary) == expected, name)
        (folder / "input.o").write_bytes(binary)
        run("objcopy", "--redefine-sym", "f0=" + name, "input.o", name + ".o")
    (folder / "start.S").write_text(impl.fixture())
    (folder / "start.ld").write_bytes((HERE / "fixtures/x86_irq_preempt_user.ld").read_bytes())
    for name, (args, identity) in impl.IMAGES.items():
        run("as", "--64", *args, "start.S", "-o", "dstart.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "dstart.o", "user.o",
            "native_irq_user.o", "native_enter_user.o", "native_syscall.o")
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
COUNTERS = {1: (2267598, 2198314), 2: (1124885, 1091340), 3: (553529, 537853)}
GPRS = "R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX".split()


def linux_reference(blocking=False):
    """Hold a real child alive across the WNOHANG probe and reap precisely once."""
    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 oracle")
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long

    def raw(n, *args):
        ctypes.set_errno(0)
        result = syscall(n, *args)
        return -ctypes.get_errno() if result == -1 else result

    init = os.getpid()
    require(raw(39) == raw(186) == init and raw(24) == 0 and raw(0x7fffffff) == -errno.ENOSYS,
            "parent identity or yield")
    readfd, writefd = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(writefd)
        try:
            child = os.getpid()
            ok = (raw(39) == raw(186) == child and raw(110) == init and raw(24) == 0 and
                  raw(0x7fffffff) == -errno.ENOSYS and raw(61, child, 0, os.WNOHANG, 0) == -errno.ECHILD)
            if ok and os.read(readfd, 1) == b"":
                syscall(231, 0x125)
        finally:
            os._exit(127)
    os.close(readfd)
    status = ctypes.c_uint64(0xCAFEABCD33332222)
    try:
        try:
            pending = raw(61, pid, ctypes.byref(status), os.WNOHANG, 0)
            require(pending == 0 and status.value == 0xCAFEABCD33332222, "WNOHANG on live child")
        finally:
            os.close(writefd)
        if not blocking:
            info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
            require(info.si_code == os.CLD_EXITED and info.si_status == 0x25, "masked exit status")
        collected = raw(61, pid, ctypes.byref(status), 0 if blocking else os.WNOHANG, 0)
        require(collected == pid and status.value == 0xCAFEABCD00002500, "wait4 status width")
        again = raw(61, pid, ctypes.byref(status), os.WNOHANG, 0)
        require(again == -errno.ECHILD and status.value == 0xCAFEABCD00002500, "wait4 after reap")
    finally:
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
    return dict(live=pending, collected_child=collected == pid, status=status.value, after_reap=again)


def verify(raw, key):
    case, shift, frames = key
    if case != "wait":
        require(raw == bytes(4096), "refusal changed arena")
        return
    neg = lambda n: (1 << 64) - n
    words = [0] * 565
    words[0:2] = [0x23010100, 0x22000280]
    a, b, final = frames
    require((a[1], b[1]) == COUNTERS[shift], "timed progress")
    def resumed(frame):
        return frame[1] + (frame[15] - 0x40000096 in (0, 8, 38))
    require(final[1] == resumed(a), "parent resume point")
    words[64:84], words[84:104] = a, b
    words[192], words[195], words[196] = 63, neg(1), 15
    words[256:260] = [0x10707B, 0x425000, 0x106FFB, 0x400000]
    calls = []
    for pid in (1, 2):
        seq = [(39, pid), (186, pid), (110, pid - 1), (0x7FFFFFFF, neg(38)),
               (61, 0 if pid == 1 else neg(10)), (24, 0)]
        for number, rc in seq:
            calls += [0x400000 + pid * 4096, number, rc, 0x2010000 + pid * 256]
    calls += [0x402000, 231, 0, 0x22010200, 0x401000, 61, 2, 0x23010100,
              0x401000, 61, neg(10), 0x23010100]
    words[288:348] = calls
    for i in range(63):
        task, generation = (1, 4 + i//2) if i % 2 else (2, 3 + i//2)
        words[384 + i] = generation << 24 | 1 << 16 | task << 8
    words[512:524] = [1, resumed(a), 1, 1, 1, 0, neg(38), 0, 0, 2, 0xCAFEABCD00002500, neg(10)]
    words[524:536] = [2, resumed(b), 1, 2, 2, 1, neg(38), neg(10), 0, 0, 0xCAFEABCD33332222, 0]
    words[536:540] = [1, resumed(a), 2, resumed(b)]
    words[540:544] = [0xFEEDCAFE11223344] * 4
    words[544:564] = final
    words[564] = 0x401000
    require(raw == struct.pack("<565Q", *words), f"process state {case} shift {shift}")


FIRST_RETURN = {}


def check_interrupts(log, case, profile=None, shift=None):
    impl = profile or sys.modules[__name__]
    marker = b"Servicing hardware INT=0x20\n"
    fault = b"check_exception old: 0xffffffff new 0x6\n"
    require(b"Triple fault" not in log, "triple fault")
    if case != "wait":
        require(b"v=" not in log and marker not in log and b"check_exception" not in log, "IRQ after refusal")
        return []
    require(log.count(marker) == impl.TICKS and log.count(b"v=") == impl.TICKS + 1 and
            log.count(b"check_exception") == log.count(fault) == 1, "delivery count")
    user, terminal = log.split(fault)
    events = user.split(marker)[1:] + [terminal]
    require(len(events) == impl.TICKS + 1, "exception order")
    frames = [None, None, None]
    counters = [0, 0]
    for i, line in enumerate(events):
        which = 0 if i == impl.TICKS else i % 2
        root = 0x401000 + 4096 * which
        event = re.match(rb" *([0-9]+): v=(20|06) e=0000 i=0 cpl=3 IP=0043:([0-9a-f]{16}) "
                         rb"pc=([0-9a-f]{16}) SP=003b:0000000040003000 ", line)
        require(event and int(event[1]) == i and event[2] == (b"06" if i == impl.TICKS else b"20") and
                event[3] == event[4], "interrupted task")
        values = {}
        for field in GPRS + ["RSP", "RIP", "RFL", "CR3", "CR4"]:
            nums = re.findall(rb"\b" + field.encode() + rb"\s*=([0-9a-f]+)\b", line)
            require(len(nums) == 1, field)
            values[field] = int(nums[0], 16)
        ip, flags = values["RIP"], values["RFL"]
        offsets = (impl.END,) if i == impl.TICKS else tuple(impl.SPIN + n for n in (0, 8, 11, 19, 24, 29, 38))
        resume = impl.FIRST_RETURN.get(shift) if i == 0 else None
        if resume is not None:
            offsets = (resume - 0x40000000,)
        require(ip == int(event[3], 16) and ip - 0x40000000 in offsets and
                values["RSP"] == 0x40003000 and flags & 0x202 == 0x202 and not flags & ~0x10AD7 and
                values["CR3"] == root and values["CR4"] == 0x20 and
                f"IDT=     {impl.IDT:016x} 00000fff".encode() in line and
                b"GS =0000 0000000000000000" in line, "IRQ CPU state")
        expected = [0] * 13
        if resume is not None:
            expected = [0, 0, 0x246, 0, 0, 0, 0, 2, 0x40001050, 1, resume, 0, 0]
            require(flags == 0x246 and values["R14"] == 0, "yield return frame")
        if i == impl.TICKS:
            expected = [0, 0, 0x246, 0, 0, 0, 0, 2, 0x40001050, 1, impl.RETURN, 0, (1 << 64) - 10]
            require(flags == 0x246, "final flags")
        require(values["R15"] == which + 1 and [values[n] for n in GPRS[2:]] == expected and
                b"EFER=0000000000000d01" in line, "foreign registers or syscall configuration")
        require(i == impl.TICKS or resume is not None or values["R14"] > counters[which], "no forward progress")
        counters[which] = values["R14"]
        frames[2 if i == impl.TICKS else which] = [values[n] for n in GPRS] + [ip, 67, flags | 0x10000, 0x40003000, 59]
    return frames


def campaign(compiler, wrapper, gate, entry, syscall, output, replay, profile=None):
    impl = profile or sys.modules[__name__]
    blocking = getattr(impl, "BLOCKING", False)
    reference = linux_reference(blocking)
    if blocking:
        reference["collect_options"] = 0
    switches = getattr(impl, "SWITCHES", 66)
    reaps = getattr(impl, "REAPS", 1)
    if hasattr(impl, "reuse_reference"):
        reference["successive_wait_status"] = impl.reuse_reference()
    if hasattr(impl, "pipe_reference"):
        reference["pipe"] = impl.pipe_reference()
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
        program_sha = build(work, compiler, gate, entry, syscall, impl)
        if hasattr(impl, "image_reference"):
            reference["image"] = impl.image_reference(work)
        for case in impl.IMAGES:
            size = impl.SIZE if case == "wait" else 4096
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
                        frames = check_interrupts(log, case, impl, shift)
                        impl.verify(raw, (case, shift, frames))
                        if repeat == 0:
                            controls(raw, (case, shift, frames), impl.verify)
                            mutations += size // 8
                        if case == "wait":
                            positive += 1
                            for before, after in ((b"cpl=3", b"cpl=0"), (b"v=20", b"v=21"),
                                                  (b"CR3=0000000000402000", b"CR3=0000000000401000"),
                                                  (b"R15=0000000000000001", b"R15=0000000000000002"),
                                                  (b"v=06", b"v=20"), (b"SP=003b", b"SP=0010")):
                                try:
                                    check_interrupts(log.replace(before, after, 1), case, impl, shift)
                                except ValueError:
                                    continue
                                raise ValueError("unchecked interrupt field " + str(before))
                        rows.append(dict(board=board, case=case, shift=shift,
                                         repeat=repeat, sha256=digest(raw), trace_sha256=digest(log)))
    require(len(saved) == begin and digest(wrapper.read_bytes()) == QEMU, "capture length or wrapper")
    report = dict(schema=impl.SCHEMA, status="PASS", full_linux_acceptance="HOLD",
                  compiler_sha256=COMPILER, qemu_sha256=QEMU, program_sha256=program_sha,
                  object_sha256=impl.OBJECT, image_sha256={k: v[1] for k, v in impl.IMAGES.items()},
                  observations=rows, boots=len(rows), switches=switches*positive, cr3_changes=switches*positive, altered_logs_rejected=6*positive,
                  divisor=1193, channel=0, mutated_words_rejected=mutations, interrupts=impl.TICKS*positive,
                  linux_reference=reference, syscalls=impl.SYSCALLS*positive, reaped=reaps*positive, yields=2*positive,
                  syscall_sha256=digest(syscall.read_bytes()),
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
                          switches=switches*positive, mutated_words_rejected=mutations, full_linux_acceptance="HOLD")))


def main(profile=None):
    p = argparse.ArgumentParser(description=profile.__doc__ if profile else __doc__)
    for flag in ("--compiler", "--qemu", "--gate", "--entry", "--syscall", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.gate.resolve(strict=True), args.entry.resolve(strict=True),
             args.syscall.resolve(strict=True), args.output.resolve(), args.replay, profile)


if __name__ == "__main__":
    main()
