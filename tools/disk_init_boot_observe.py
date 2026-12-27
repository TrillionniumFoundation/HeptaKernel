# SPDX-License-Identifier: GPL-2.0-only
"""Compile the boot observation entry with the pinned kernel-tlb compiler."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_boot_observe.hepta"
SYMBOL = "native_disk_init_boot_observe"
COMPILER = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, check=True, timeout=90, **kwargs)
    require(not result.stderr, f"unexpected stderr from {args[0]}: {result.stderr!r}")
    return result.stdout


def compile_observer(compiler, directory, *, writer=None):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-kernel-toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong kernel compiler")
    source = SOURCE.read_bytes()
    raw = directory / "boot-observe.raw.o"
    obj = directory / "boot-observe.o"
    first = run(compiler, input=source, env={"PATH": ""}, cwd=directory)
    second = run(compiler, input=source, env={"PATH": ""}, cwd=directory)
    require(first and first == second, "different compiler outputs")
    require(SOURCE.read_bytes() == source and digest(compiler) == COMPILER, "inputs changed")
    raw.write_bytes(first)
    if writer is None:
        run("objcopy", "--redefine-sym", "f0=" + SYMBOL, raw, obj)
    else:
        import disk_init_elf_export as exports
        exports.rename(writer, raw, obj, SYMBOL)
    require(not run("nm", "-u", obj).strip(), "unresolved helper imports")
    require(run("nm", "-g", "--defined-only", obj).split()[1:] ==
            [b"T", SYMBOL.encode()], "unexpected observer export")
    for path in (raw, obj):
        if writer is None:
            run("objcopy", "-O", "binary", "-j", ".text", path, path.with_suffix(".text"))
        else:
            sections = exports.host.elf(path.read_bytes())["sections"]
            path.with_suffix(".text").write_bytes(sections[".text"]["data"])
    require(raw.with_suffix(".text").read_bytes() == obj.with_suffix(".text").read_bytes(),
            "alias changed machine code")
    return obj
