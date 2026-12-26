#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check admission and the entire exported inactive_task_frame switch."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_hia_task_switch import LOCK, LOCK_SHA, SOURCE, checked, require


def controls(raw):
    text = raw.decode()
    call = "  _ = x86.task.switch(previous,next)\n"
    for old, new in (("taskctx", "kernel-tlb"), ("taskctx", "v8"), (" selfhost_elf", " selfhost_exec"),
                     (" selfhost_elf", " flat"), ("exports(f0)\n", ""), ("exports(f0)", "exports(f0,f0)"),
                     ("privilege,", ""), ("read,", ""), ("write,", ""), (",trap", ""), (",trap", ",atomic,trap"),
                     ("previous:u64", "previous:u32"), ("next:u64", "next:u32"),
                     ("x86.task.switch", "x86.fence.mfence"), ("(previous,next)", "()"),
                     ("(previous,next)", "(next,previous)"), ("(previous,next)", "(previous,previous)"),
                     ("(previous,next)", "(next,next)"), ("(previous,next)", "(previous)"),
                     ("(previous,next)", "(previous,next,previous)"), (call, ""), (call, call * 2),
                     ("_ =", "result:u64 ="), ("ret()", "trap user"), ("ret()", "ret(previous)"),
                     ("-> ()", "-> (u64)"), ("  ret()", "  jump finish()\nblock finish()\n  ret()"),
                     (call, '  z:u64 = const() {"value":0}\n' + call),
                     ("  ret()", '  z:u64 = const() {"value":0}\n  ret()')):
        require(old in text, "invalid mutation")
        yield text.replace(old, new).encode()
    yield raw + b"fn f1() -> () effects() entry(start)\nblock start()\n  ret()\nend\n"


def native(tool, data, work, valid):
    p = subprocess.run([tool], input=data, capture_output=True, cwd=work, env={"PATH": ""}, timeout=30)
    require(not p.stderr and (p.returncode == 0 if valid else p.returncode != 0 and not p.stdout),
            "unexpected compiler result for " + data.decode()[:380])
    return p.stdout


def decode(obj):
    data = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", obj],
                                   text=True, timeout=15)
    require(data.count("<f0>:\n") == 1, "expected a single switch export")
    lines = data.split("<f0>:\n")[1].strip().splitlines()
    sequence = [" ".join(line.split(":", 1)[1].split()) for line in lines]
    saved = ("%rbp", "%rbx", "%r12", "%r13", "%r14", "%r15")
    expected = (["push " + reg for reg in saved] + ["mov %rsp,0x0(%rdi)", "mov %rsi,%rsp"]
                + ["pop " + reg for reg in reversed(saved)] + ["ret"])
    require(sequence == expected, "unexpected native switch")
    return sequence


def suite(profile, kernel, work):
    lock = json.loads(checked(LOCK, LOCK_SHA))
    checked(kernel, lock["base_sha256"])
    raw = checked(SOURCE, lock["source_sha256"])
    obj = profile / "switch-task.o"
    data = checked(obj, lock["object_sha256"])
    steps = decode(obj)
    variants = list(controls(raw))
    require(len(set(variants)) == len(variants) == 30, "incomplete controls")
    ready = (ROOT / "src/x86_ready_set_v1.hepta").read_bytes()
    baseline = native(kernel, ready, work, True)
    native(kernel, raw, work, False)
    for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        compiler = profile / name
        checked(compiler, lock["candidate"]["compiler_sha256"])
        require(native(compiler, raw, work, True) == data, "native generations differ")
        require(native(compiler, ready, work, True) == baseline, "kernel-tlb ready set changed")
        for bad in variants:
            native(compiler, bad, work, False)
    for name in ("bridge-compiler", "bridge-rebuilt"):
        checked(profile / name, lock["bridge"]["compiler_sha256"])
        native(profile / name, raw, work, False)
    return dict(status="PASS", full_linux_acceptance="HOLD", native_instructions=len(steps),
                rejected_variants=len(variants), profile_generations=3, frame_bytes=56,
                object_sha256=lock["object_sha256"], original_ready_set_preserved=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--profile", type=Path, required=True)
    cli.add_argument("--kernel-compiler", type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.profile.resolve(strict=True), args.kernel_compiler.resolve(strict=True),
                               Path(temp)), sort_keys=True))
