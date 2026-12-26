#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the same-frame interrupt gate with an independent mnemonic oracle."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_hia_irqclock as rebuild
from rebuild_hia_irqclock import require


def qualify(root, compiler, kernel, obj):
    lock = json.loads(rebuild.checked(rebuild.LOCK, rebuild.LOCK_SHA))
    original = rebuild.checked(obj, lock["object_sha256"])
    source = rebuild.checked(rebuild.SOURCE, lock["source_sha256"])
    rebuild.checked(compiler, lock["candidate"]["compiler_sha256"])
    rebuild.checked(kernel, lock["base_sha256"])
    with TemporaryDirectory() as temp:
        p = Path(temp)
        rebuild.author(root, p, lock)
        from tools import hia_kernel_selfhost_kernel_irq as gate

        def run(*cmd):
            subprocess.run(cmd, cwd=p, timeout=60, check=True)

        # Use only the assembly notation from the pinned original gate.
        body = gate.ORACLE_PREFIX + " testq %rax,%rax" + gate.frame.ORACLE.split(" testq %rax,%rax", 1)[1]
        require(body.count("testq $-2776,%rdx") == 2 and body.count("call *%rax") == 1, "oracle layout")
        body = body.replace("testq $-2776,%rdx\n guard jz", "testq $-68312,%rdx\n guard jz\n testq $512,%rdx\n guard jnz")
        body = body.replace("call *%rax", "movq %rdi,%r12\ncall *%rax\ncmpq %r12,%rax\nguard je")
        (p / "oracle.S").write_text(body)
        (p / "gate.o").write_bytes(original)
        run("as", "--64", "-o", "oracle.o", "oracle.S")
        for name in ("oracle", "gate"):
            run("objcopy", "-O", "binary", "-j", ".text", name + ".o", name + ".bin")
        result = subprocess.check_output(["nm", "-g", "--defined-only", "gate.o"], cwd=p).split()
        require(result[1:] == [b"T", b"f0"] and int(result[0], 16) == 24, "raw interrupt entry")
        native = (p / "gate.bin").read_bytes()[24:]
        require(native == (p / "oracle.bin").read_bytes(), "gate differs from mnemonic oracle")

        def compile_elf(tool, text):
            return subprocess.run([tool], cwd=p, env={"PATH": ""}, input=text,
                                  timeout=60, capture_output=True)

        for rel in ("x86_native_irq_entry.hepta", "x86_ready_set_v1.hepta"):
            data = (ROOT / "src" / rel).read_bytes()
            before = compile_elf(kernel, data)
            after = compile_elf(compiler, data)
            require(before.returncode == after.returncode == 0 and before.stdout == after.stdout, "base drift")
        old = b"hepta.hia.program.kernel-tlb.v1"
        tests = [source.replace(lock["profile"].encode(), old),
                 source.replace(b"trap user", b"trap bounds"),
                 source.replace(b"trap user", b"ret()"),
                 source.replace(b"timer_frame()", b"timer_frame(a)"),
                 source.replace(b"timer_frame()", b"dispatch_kernel_frame()"),
                 source.replace(b"  _ =", b"  a:u64 = const() {\"value\":0}\n  _ =")]
        for effect in (b"privilege,", b"read,", b"write,", b",trap"):
            tests.append(source.replace(effect, b""))
        for malformed in tests:
            r = compile_elf(compiler, malformed)
            require(malformed != source and r.returncode and not r.stdout, "unexpected gate acceptance")
        print(json.dumps(dict(machine_bytes=len(native), rejected=len(tests), legacy_objects=2,
                              full_linux_acceptance="HOLD")))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("--root", "--compiler", "--kernel-compiler", "--gate"):
        cli.add_argument(key, required=True, type=Path)
    args = cli.parse_args()
    qualify(*(v.resolve(strict=True) for v in (args.root, args.compiler, args.kernel_compiler, args.gate)))
