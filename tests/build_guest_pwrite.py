#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the isolated guest fixture with the exact compiler, not host stubs."""
import hashlib
from pathlib import Path
import subprocess
import sys

OBJECTS = (
    ("src/kernel.hepta", "", ""),
    ("src/e820_region.hepta", "f0", "e820_f0"),
    ("src/arena_router.hepta", "f0", "arena_f0"),
    ("src/owner_binding.hepta", "f0", "owner_f0"),
    ("src/reservation_gate.hepta", "f0", "reservation_f0"),
    ("src/x86_pte_leaf.hepta", "f0", "pte_f0"),
    ("src/x86_pt_commit.hepta", "f0", "pt_commit_f0"),
    ("src/x86_pf_gate.hepta", "f0", "pf_gate_f0"),
    ("src/x86_idt_gate.hepta", "f0", "idt_gate_f0"),
    ("src/x86_user_gdt.hepta", "f0", "user_gdt_f0"),
    ("src/x86_tss_gdt.hepta", "f0", "tss_gdt_f0"),
    ("src/x86_tss_state.hepta", "f0", "tss_state_f0"),
    ("src/x86_pde_2m.hepta", "f0", "pde_2m_f0"),
    ("src/x86_upper_user_gate.hepta", "f0", "upper_user_f0"),
    ("src/x86_sysret_gdt.hepta", "f0", "sysret_gdt_f0"),
    ("src/x86_sysret_admit.hepta", "sysret_admit", "sysret_admit_f0"),
    ("src/x86_syscall_msr_admit.hepta", "syscall_msr_admit", "syscall_msr_admit_f0"),
    ("src/x86_syscall_stack_admit.hepta", "syscall_stack_admit", "syscall_stack_admit_f0"),
    ("src/x86_syscall_return_frame.hepta", "syscall_return_frame_admit", "syscall_return_frame_admit_f0"),
    ("src/vfs_fd_route.hepta", "f0", "guest_fd_route_f0"),
    ("src/vfs_ram_file_copy.hepta", "f0", "guest_fd_data_f0"),
)
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
FLAGS = ["-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1", "-DHEPTAKERNEL_TEST_SYSCALL_PWRITE=1"]


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=30)


def main(compiler):
    root = Path(__file__).resolve().parents[1]
    import os
    os.chdir(root)
    compiler = Path(compiler).resolve()
    if hashlib.sha256(compiler.read_bytes()).hexdigest() != LOCK:
        raise SystemExit("wrong HIA compiler identity")
    build = Path("build")
    build.mkdir(exist_ok=True)
    run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
    linked = []
    for src, orig, alias in OBJECTS:
        output = build / ("pwr-" + Path(src).stem + ".o")
        with open(src,"rb") as inp, output.open("wb") as dst:
            subprocess.run([compiler],stdin=inp,stdout=dst,env={"PATH":""},check=True,timeout=10)
        if not output.stat().st_size or subprocess.check_output(["nm","-u",output]).strip():
            raise SystemExit(f"empty or undefined: {src}")
        if alias:
            renamed = build / f"pwr-{alias}.o"
            run("objcopy","--redefine-sym",f"{orig}={alias}",output,renamed)
            for source in (output,renamed):
                run("objcopy","-O","binary","-j",".text",source,str(source)+".text")
            if Path(str(output)+".text").read_bytes() != Path(str(renamed)+".text").read_bytes():
                raise SystemExit(f"native .text changed on aliasing: {src}")
            output = renamed
        linked.append(output)
    # Compile each semantic mutation in isolation; do not modify the subject.
    controls = {
        "wrong-offset": ("src/vfs_ram_file_copy.hepta", "guest_fd_data_f0",
                         b"int.add.wrap(pk_off,pk_i)", b"int.add.wrap(pk_pos,pk_i)"),
        "skip-gap": ("src/vfs_ram_file_copy.hepta", "guest_fd_data_f0",
                     b"compare.lt(pg_i,pg_off)", b"compare.lt(pg_off,pg_off)"),
        "wrong-mode": ("src/vfs_fd_route.hepta", "guest_fd_route_f0",
                       b"select(read,pone,ptwo)", b"select(read,pone,pone)"),
    }
    variants = {}
    for case, (src, alias, old, new) in controls.items():
        data = Path(src).read_bytes()
        assert data.count(old) == 1
        changed = data.replace(old, new)
        raw = build / f"pwr-{case}.o"
        renamed = build / f"pwr-{case}-alias.o"
        (build / f"pwr-{case}.hepta").write_bytes(changed)
        raw.write_bytes(subprocess.check_output([compiler], input=changed, env={"PATH":""}, timeout=10))
        run("objcopy", "--redefine-sym", f"f0={alias}", raw, renamed)
        assert not subprocess.check_output(["nm", "-u", renamed]).strip()
        for obj in (raw, renamed):
            run("objcopy", "-O", "binary", "-j", ".text", obj, str(obj)+".text")
        assert Path(str(raw)+".text").read_bytes() == Path(str(renamed)+".text").read_bytes()
        original = build / f"pwr-{alias}.o"
        assert original in linked
        assert Path(str(original)+".text").read_bytes() != Path(str(renamed)+".text").read_bytes()
        variants[case] = [renamed if x == original else x for x in linked]
        print(f"{case} source={hashlib.sha256(changed).hexdigest()} object={hashlib.sha256(raw.read_bytes()).hexdigest()}")
    for case in ("ok","denied",*controls):
        flag = ["-DHEPTAKERNEL_TEST_SYSCALL_PWRITE_DENIED=1"] if case in ("denied","wrong-mode") else []
        obj = build / f"guest-pwrite-{case}-boot.o"
        elf = build / f"guest-pwrite-{case}.elf"
        shim = build / f"guest-pwrite-{case}-multiboot.elf"
        run("cc",*FLAGS,*flag,"-c","-m64","-nostdlib","-fno-pie","-o",obj,"arch/x86_64/boot.S")
        run("ld","-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T","arch/x86_64/linker.ld",
            "-o",elf,obj,*variants.get(case, linked))
        if subprocess.check_output(["nm","-u",elf]).strip():
            raise SystemExit(f"unresolved guest symbol: {case}")
        run("objcopy","-O","elf32-i386",elf,shim)
        print(f"{hashlib.sha256(shim.read_bytes()).hexdigest()}  {shim}")


if __name__ == "__main__":
    main(sys.argv[1])
