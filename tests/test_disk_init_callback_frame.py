#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test real dispatch, finish and publication with an instrumented user-copy provider."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_callback_frame as delivery
import disk_init_callback_exit as completion
from hia_link_views_support import GuardedView
from test_disk_init_callback_exit import function, reference

STUB = ROOT / "tests/fixtures/disk_init_callback_frame_host.c"
MASK = (1 << 64) - 1
LENGTHS = (160, 4096, 126864)
ROOTS = (0x480F20, 0x480F60)


class Pair(C.Structure):
    _fields_ = [("value", C.c_uint64), ("action", C.c_uint64)]


def invoke(fn, views, lengths, scalars, *, guard_end):
    table = (lengths[0], views[1].address, lengths[1], views[2].address, lengths[2])
    if len(fn.argtypes) != 4:
        return fn(views[0].address, *table, *scalars)
    raw = struct.pack("<5Q", *table)
    packed = GuardedView(raw, readonly=True, guard_end=guard_end)
    try:
        action = fn(views[0].address, packed.address, *scalars)
        packed.check(raw)
        if isinstance(action, Pair):
            require(action.value == (action.action if action.action else ROOTS[1]),
                    "paired resume frame or full-width diagnostic changed")
            return action.action
        return action
    finally:
        packed.close()


def check(module, dispatch, publish, count, value, status, lengths=LENGTHS, roots=None, *, observe=False, ingress=False):
    roots = ROOTS if roots is None else roots
    fn = getattr(module, delivery.contract.SYMBOL)
    trace = (C.c_uint64 * 7).in_dll(module, "frame_trace")
    trace[:] = [0] * 7
    values = (C.c_uint64 * 3).in_dll(module, "frame_values")
    values[:] = [value, value ^ MASK, count]
    C.c_uint32.in_dll(module, "frame_status").value = status
    packet, user, work = [bytearray(bytes([i + 1]) * n) for i, n in enumerate(LENGTHS)]
    struct.pack_into("<Q", work, 40, count)
    if observe:
        struct.pack_into("<Q", work, 32, count)
        # Supply stale values to distinguish live scalars from storage.
        a, b = (roots[1] ^ MASK, roots[0] ^ MASK) if ingress else (roots[1], roots[0])
        struct.pack_into("<QQQ", work, 720, a, b, value)
    else:
        struct.pack_into("<QQ", work, 184, *roots)
    views = [GuardedView(bytes(data), guard_end=True) for data in (packet, user, work)]
    try:
        if lengths != LENGTHS or roots != ROOTS:
            kind, expected, arguments = "invalid", -22 & MASK, [0] * 7
        else:
            arguments = [1, views[0].address, 160, views[1].address, 4096, views[2].address + 3984, 122880]
            if observe:
                struct.pack_into("<Q", work, 16, 12)
                struct.pack_into("<Q", work, 32, (count + 1) & MASK)
                struct.pack_into("<QQ", work, 184, *roots)
                struct.pack_into("<QQQ", work, 720, roots[1], roots[0], roots[1])
            struct.pack_into("<Q", packet, 112, value)
            struct.pack_into("<QQ", work, 83264 + 8, value ^ MASK, count)
            packet[-1] ^= 1
            user[0] ^= 2
            user[-1] ^= 4
            work[3984] ^= 8
            work[-1] ^= 16
            kind, expected, after = reference(dispatch, publish, bytes(packet), bytes(work[:83296]), roots[1], status)
            work[:83296] = after
            require(kind == ("resume" if not status else "exit" if status == 16 else "refused"),
                    "bridge status incorrectly classified")
        scalars = (roots[1], roots[0]) if ingress else ()
        actual = invoke(fn, views, lengths, scalars, guard_end=bool(count & 1))
        require(list(trace) == arguments and actual == expected, "frame subviews or status changed")
        for view, data in zip(views, (packet, user, work), strict=True):
            view.check(bytes(data))
        return kind
    finally:
        for view in views:
            view.close()


def halt_controls(compiler, directory):
    # Check the terminator without executing privileged code on the host.
    data = b"""hia-asm.v1 hepta.hia.program.haltframe.v1 selfhost_elf
exports(check)
fn check(a:mutbuf,b:mutbuf,c:mutbuf,d:u64,e:u64) -> (u64,u64) effects(privilege,trap) entry(start)
block start(a:mutbuf,b:mutbuf,c:mutbuf,d:u64,e:u64)
  trap halt
end
"""
    raw = run(compiler.resolve(), input=data, cwd=directory, env={"PATH": ""})
    text = delivery.contract.elf(raw)["sections"][".text"]["data"]
    require(text.count(bytes.fromhex("fa f4 eb fd")) == 1, "halt terminator did not lower")
    # Five arguments and 27 bindings fit. The next binding would overwrite a live slot.
    values = [f'  word{i}:u64 = const() {{"value":{i}}}\n'.encode() for i in range(28)]
    within = data.replace(b"  trap halt", b"".join(values[:27]) + b"  ret(word0,word26)")
    run(compiler.resolve(), input=within, cwd=directory, env={"PATH": ""})
    failures = (data.replace(b"privilege,trap", b"trap"), data.replace(b"privilege,trap", b"privilege"),
                data.replace(b"trap halt", b"trap halt2"),
                within.replace(b"  ret(", values[-1] + b"  ret("),
                data + b"fn private(x:u64) -> (u64) effects(privilege,trap) entry(start)\nblock start(x:u64)\n  trap halt\nend\n")
    for candidate in failures:
        result = subprocess.run([compiler.resolve()], input=candidate, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, "invalid terminal program accepted")
    return len(failures)


def compiler_controls(compiler, directory, observe, ingress, vector, pair, direct, halt):
    data = delivery.owner_source(observe, ingress and not vector, vector=vector, pair=pair, direct=direct, halt=halt)
    changes = [(b"native_disk_init_usercopy_frame", b"native_disk_init_foreign_frame"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
               (b"effects(privilege,read,write,trap)", b"effects(read,write,trap)"),
               (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf"),
               (b"-> (u32)", b"-> (u64)")]
    if ingress:
        name = b"native_disk_init_usercopy_frame"
        changes += [(name, name[:i] + b"x" + name[i+1:]) for i in range(len(name))]
        changes += [(b"frame_input:u64", b"frame_input:usize"), (b"stack_input:u64", b"stack_input:u32"),
                    (b"frame_input:u64,stack_input:u64", b"frame_input:u64,stack_input:u64,extra:u64")]
    if pair:
        changes += [(b"hepta.hia.program.framepair.v1", b"hepta.hia.program.framevector.v1"),
                    (b"-> (u64,u64)", b"-> (u64)"), (b"-> (u64,u64)", b"-> (u64,u32)"),
                    (b"-> (u64,u64)", b"-> (u32,u64)"), (b"-> (u64,u64)", b"-> (u64,u64,u64)"),
                    (b"ret(recovery,action)", b"ret(recovery)"), (b"ret(einval,einval)", b"ret(einval)"),
                    (b"ret(recovery,action)", b"ret(recovery,resume_ok)"),
                    (b"-> (u32) effects(write,trap)", b"-> (u32,u32) effects(write,trap)")]
    elif vector:
        changes.append((b"hepta.hia.program.framevector.v1", b"hepta.hia.program.ingresscall.v1"))
    if halt:
        changes = [(old.replace(b"framepair.v1", b"haltframe.v1").replace(b"recovery,action", b"recovery,code"), new)
                   for old, new in changes]
    for old, new in changes:
        require(old in data, "missing compiler control")
        changed = data.replace(old, new, -1 if old.startswith(b"native_") else 1)
        result = subprocess.run([compiler.resolve()], input=changed, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode != 0 and not result.stdout, "unrecognized frame signature accepted")
    return len(changes)


def observed_refusals(output, obj, previous, objects, ingress, vector, pair):
    library = output / "observer-refusal.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-DCALLBACK_OBSERVE_STUB", "-o", library, STUB, obj, previous, *(objects[i] for i in completion.INDEX))
    module = C.CDLL(str(library))
    fn = getattr(module, delivery.contract.SYMBOL)
    fn.argtypes = ([C.c_void_p] * 2 if vector else [C.c_void_p, C.c_size_t] * 3) + ([C.c_uint64] * 2 if ingress else [])
    fn.restype = Pair if pair else C.c_uint64
    trace = (C.c_uint64 * 7).in_dll(module, "frame_trace")
    call = (C.c_uint64 * 7).in_dll(module, "observer_call")
    status = C.c_uint64.in_dll(module, "observer_status")
    failures = (1, 16, (1 << 32) + 16, 1 << 63, MASK)
    if pair:
        failures += (*ROOTS, (1 << 32) + ROOTS[1])
    data = [bytearray(n) for n in LENGTHS]
    struct.pack_into("<QQ", data[2], 720, ROOTS[1], ROOTS[0])
    views = [GuardedView(bytes(buf), guard_end=True) for buf in data]
    try:
        for refusal in failures:
            status.value = refusal
            call[:] = [0] * 7
            work = views[2].address
            scalars = (ROOTS[1], ROOTS[0]) if ingress else ()
            action = invoke(fn, views, LENGTHS, scalars, guard_end=True)
            require(action == (-71 & MASK if refusal == 16 else refusal) and
                    list(call) == [1, work, 512, work + 736, 8, ROOTS[1], ROOTS[0]] and not any(trace),
                    "observer refusal or arguments differ")
            for view, buf in zip(views, data, strict=True):
                view.check(bytes(buf))
    finally:
        for view in views:
            view.close()
    return len(failures)


def suite(output, args):
    _, objects, _ = inputs(output)
    previous, graph = completion.compile_owner(output, args.callback_compiler, args.core_compiler, objects)
    observe = args.frame_observe
    halt = args.haltframe_compiler is not None
    pair = halt or args.framepair_compiler is not None
    vector = pair or args.framevector_compiler is not None
    ingress = vector or args.ingress_compiler is not None
    obj = delivery.compile_owner(output, args.framecall_compiler, previous, observe=observe,
                                 ingress_compiler=args.ingress_compiler, framevector_compiler=args.framevector_compiler,
                                 framepair_compiler=args.framepair_compiler, direct=args.direct_frame,
                                 haltframe_compiler=args.haltframe_compiler)
    delivery.contract.providers(objects[75].read_bytes(), previous.read_bytes(),
                                observer=objects[89].read_bytes() if observe else None)
    observers = [objects[89]] if observe else []
    library = output / "frame.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, previous, *observers, *(objects[i] for i in completion.INDEX))
    module = C.CDLL(str(library))
    fn = getattr(module, delivery.contract.SYMBOL)
    fn.argtypes = ([C.c_void_p] * 2 if vector else [C.c_void_p, C.c_size_t] * 3) + ([C.c_uint64] * 2 if ingress else [])
    fn.restype = Pair if pair else C.c_uint64
    original = C.CDLL(str(graph["linked"]["path"]))
    dispatch, publish = [function(original, name) for name in (completion.DISPATCH, completion.PUBLISH)]
    cases = dict(resume=0, exit=0, refused=0, invalid=0)
    words = (0, 1, (1 << 32) - 1, 1 << 63, MASK)
    # Status 16 has no return in this profile. Exercise it only under QEMU.
    statuses = (0, 1, 17, 1 << 31, 0xFFFFFFFF) + (() if halt else (16,))
    for count, value, status in product(words, words, statuses):
        cases[check(module, dispatch, publish, count, value, status, observe=observe, ingress=ingress)] += 1
    for template, name in ((LENGTHS, "lengths"), (ROOTS, "roots")):
        for i, field in enumerate(template):
            for bit in range(64):
                fields = list(template)
                fields[i] = field ^ (1 << bit)
                cases[check(module, dispatch, publish, MASK, MASK, 0 if halt else 16, observe=observe,
                            ingress=ingress, **{name: tuple(fields)})] += 1
    if args.direct_frame:
        cases["previous_stack_refused"] = int(check(module, dispatch, publish, 1, 1, 0, roots=(0x480F20, 0x480F60),
                                                   observe=observe, ingress=ingress) == "invalid")
        require(cases["previous_stack_refused"] == 1, "old frame debt accepted")
    compiler = args.haltframe_compiler or args.framepair_compiler or args.framevector_compiler or args.ingress_compiler or args.framecall_compiler
    cases["compiler_refusals"] = compiler_controls(compiler, output, observe, ingress, vector, pair, args.direct_frame, halt)
    if halt:
        cases["halt_refusals"] = halt_controls(compiler, output)
    if observe:
        cases["observer_refusals"] = observed_refusals(output, obj, previous, objects, ingress, vector, pair)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    choices = parser.add_mutually_exclusive_group()
    choices.add_argument("--ingress-compiler", type=Path)
    choices.add_argument("--framevector-compiler", type=Path)
    choices.add_argument("--framepair-compiler", type=Path)
    choices.add_argument("--haltframe-compiler", type=Path)
    parser.add_argument("--frame-observe", action="store_true")
    parser.add_argument("--framecall-compiler", type=Path, required=True)
    parser.add_argument("--callback-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--direct-frame", action="store_true")
    args = parser.parse_args()
    if args.direct_frame:
        ROOTS = (0x480F50, 0x480F60)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args), sort_keys=True))
