#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build fixed CPL3 close/lease qualification with pinned native HIA subjects."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_pwrite import LOCK, OBJECTS, run


SUBJECTS = (
    ("src/vfs_fd_route.hepta", "f0", "gclose_route_f0"),
    ("src/vfs_fd_final_close.hepta", "f0", "gclose_close_f0"),
    ("src/vfs_ram_file.hepta", "f0", "gclose_io_f0"),
    ("src/vfs_fd_two_borrow.hepta", "f0", "gclose_borrow_f0"),
    ("src/vfs_fd_bound_borrow.hepta", "f0", "gclose_bound_f0"),
)
REISSUE = ("src/vfs_fixed_backing_reissue.hepta", "f0", "gclose_recycle_f0")
REISSUE_CONTROLS = {
    "omit-scrub": (
        "gclose_recycle_f0",
        b'  zero_entire_payload_write:u32 = call(istate,zero_entire_payload_offset,zero_entire_payload_value) {"function":"write_u64"}\n',
        b"",
    ),
}
CONTROLS = {
    "omit-bound-token": (
        "gclose_bound_f0",
        b'  wr2:u32 = call(kt,koff,issued) {"function":"write_u64"}\n', b"",
    ),
    "ignore-borrow-on-close": (
        "gclose_borrow_f0",
        b"bool.and(no_alias,no_borrow)", b"bool.and(no_alias,no_alias)",
    ),
    "omit-release-clear": (
        "gclose_borrow_f0",
        b'  clear:u32 = call(ul,uoffset,u0) {"function":"write_u64"}\n', b"",
    ),
}


def compile_object(compiler, name, data, original, alias):
    raw = Path("build", f"guest-close-{name}-raw.o")
    raw.write_bytes(subprocess.check_output(
        [compiler], input=data, env={"PATH": ""}, timeout=10,
    ))
    if not raw.stat().st_size or subprocess.check_output(["nm", "-u", raw]).strip():
        raise SystemExit(f"empty or undefined native object: {name}")
    if not alias:
        return raw
    renamed = Path("build", f"guest-close-{name}.o")
    run("objcopy", "--redefine-sym", f"{original}={alias}", raw, renamed)
    for obj in (raw, renamed):
        run("objcopy", "-O", "binary", "-j", ".text", obj, str(obj) + ".text")
    if native_text(raw) != native_text(renamed):
        raise SystemExit(f"objcopy changed native text: {name}")
    return renamed


def native_text(obj):
    return Path(str(obj) + ".text").read_bytes()


def main(compiler):
    compiler = Path(compiler).resolve()
    os.chdir(Path(__file__).resolve().parents[1])
    if hashlib.sha256(compiler.read_bytes()).hexdigest() != LOCK:
        raise SystemExit("wrong HIA compiler identity")
    Path("build").mkdir(exist_ok=True)
    run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
    objects = {}
    sources = {}
    for src, original, alias in (*OBJECTS[:-2], *SUBJECTS, REISSUE):
        name = alias or Path(src).stem
        data = Path(src).read_bytes()
        objects[name] = compile_object(compiler, name, data, original, alias)
        sources[name] = data
    controls = {}
    for case, (name, old, new) in {**CONTROLS, **REISSUE_CONTROLS}.items():
        data = sources[name]
        if data.count(old) != 1:
            raise SystemExit(f"lost unique mutation anchor: {case}")
        changed = data.replace(old, new)
        control = compile_object(compiler, case, changed, "f0", name)
        if native_text(control) == native_text(objects[name]):
            raise SystemExit(f"control did not change native text: {case}")
        controls[case] = (name, control)
        print(f"{case} source={hashlib.sha256(changed).hexdigest()}"
              f" text={hashlib.sha256(native_text(control)).hexdigest()}")

    variants = (
        ("", (), ("ok", *CONTROLS)),
        ("irq-", ("-DHEPTAKERNEL_TEST_GCLOSE_IRQ=1",), ("ok", "omit-release-clear")),
        ("irq-drop-", ("-DHEPTAKERNEL_TEST_GCLOSE_IRQ=1", "-DHEPTAKERNEL_TEST_GCLOSE_IRQ_DROP=1"), ("ok",)),
        ("reissue-", ("-DHEPTAKERNEL_TEST_GCLOSE_IRQ=1", "-DHEPTAKERNEL_TEST_GCLOSE_RECYCLE=1"),
         ("ok", *REISSUE_CONTROLS)),
    )
    for prefix, flags, cases in variants:
        boot = Path("build", f"guest-close-{prefix}boot.o")
        run("cc", "-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1", "-DHEPTAKERNEL_TEST_SYSCALL_GUEST_CLOSE=1",
            *flags, "-c", "-m64", "-nostdlib", "-fno-pie", "-o", boot, "arch/x86_64/boot.S")
        for case in cases:
            linked = dict(objects)
            if prefix != "reissue-":
                linked.pop(REISSUE[2])
            if case in controls:
                alias, mutant = controls[case]
                linked[alias] = mutant
            elf = Path("build", f"guest-close-{prefix}{case}.elf")
            shim = Path("build", f"guest-close-{prefix}{case}-multiboot.elf")
            run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                "-T", "arch/x86_64/linker.ld", "-o", elf, boot, *linked.values())
            if subprocess.check_output(["nm", "-u", elf]).strip():
                raise SystemExit(f"unresolved guest symbols: {prefix}{case}")
            run("objcopy", "-O", "elf32-i386", elf, shim)
            print(f"{hashlib.sha256(shim.read_bytes()).hexdigest()}  {shim}")


if __name__ == "__main__":
    main(sys.argv[1])
