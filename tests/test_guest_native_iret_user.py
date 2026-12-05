#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the typed initial-user IRET in the existing real ELF/RSP0 guests."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from build_guest_pwrite import OBJECTS, LOCK
from test_guest_native_syscall_setup import (
    ROOT, bind, compile_object, run, sha, text_section,
)
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

SOURCE = "src/x86_iret_user.hepta"
ENTRY = "HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY"
RSP0_PASS = "HEPTAKERNEL HIA TSS RSP0 CPL3 HARDWARE SWITCH VERIFIED"
ELF_PASS = "HEPTAKERNEL HIA ELF64 STACK CPL3 AUXV READ VERIFIED"
FAIL = "HEPTAKERNEL BOOT FAIL"
ELF_FLAGS = ["HEPTAKERNEL_TEST_ELF_STACK_HW", "HEPTAKERNEL_TEST_ELF_STACK_RING3"]
BAD_INPUTS = {
    "noncanonical-rip": ("BAD_RIP", "address", 0, -2),
    "zero-rsp": ("BAD_RSP", "address", 1, 5),
    "supervisor-cs": ("BAD_CS", "selector", 0, -2),
    "null-ss": ("BAD_SS", "selector", 1, 6),
    "reserved-flags": ("BAD_FLAGS", "flags", 0, 8),
    "missing-bit1": ("MISSING_BIT", "flags", 0, -2),
}


def offsets(data, needle):
    return [match.start() for match in re.finditer(re.escape(needle), data)]


def mutations(subject, out, entry):
    original = Path(subject["raw_object"]).read_bytes()
    machine = text_section(Path(subject["raw_object"]))[1]
    values = {}
    for label, before, after in (
        ("deleted-iret", bytes.fromhex(entry["return_hex"]), b"\x90\x90\x0f\x0b"),
        ("deleted-bit1-guard", bytes.fromhex(entry["flags_guard_hex"])[-6:], b"\x90" * 6),
    ):
        assert machine.count(before) == 1 and len(before) == len(after)
        directory = out / label
        directory.mkdir()
        changed = machine.replace(before, after)
        raw, obj, text = directory / "subject.o", directory / "linked.o", directory / "changed.text"
        text.write_bytes(changed)
        run("objcopy", "--update-section", ".text=" + str(text), subject["raw_object"], raw)
        run("objcopy", "--redefine-sym", "f0=native_iret_user", raw, obj)
        assert text_section(obj)[1] == changed and not run("nm", "-u", obj).strip()
        assert Path(subject["raw_object"]).read_bytes() == original
        values[label] = {**subject, "object": str(obj), "raw_object": str(raw),
                         "object_sha256": sha(obj.read_bytes()), "raw_object_sha256": sha(raw.read_bytes()),
                         "native_text_sha256": sha(changed), "empty_path_identical_compiles": 0,
                         "artifact_producer": "controlled-machine-code-mutation",
                         "mutation": {"offset": machine.index(before), "before": before.hex(), "after": after.hex()}}
    return values


def build_image(out, name, flags, records):
    boot, elf, image = (out / (name + suffix) for suffix in ("-boot.o", ".elf", "-multiboot.elf"))
    flags = ["HEPTAKERNEL_TEST_RSP0_RING3", "HEPTAKERNEL_NATIVE_IRET_USER", *flags]
    run("cc", *("-D" + flag + "=1" for flag in flags), "-c", "-m64", "-nostdlib", "-fno-pie",
        "-o", boot, ROOT / "arch/x86_64/boot.S")
    # Count disassembled opcodes, never byte patterns that could be immediates.
    asm = run("objdump", "-d", boot).decode()
    assert not re.search(r"\b(?:iretq|iretl|iret)\s*$", asm, re.M), "assembly IRET fallback remains"
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / "arch/x86_64/linker.ld", "-o", elf, boot,
        *(record["object"] for record in records.values()))
    assert not run("nm", "-u", elf).strip()
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, records)
    return {"image": str(image), "image_sha256": sha(image.read_bytes()), "elf": str(elf),
            "elf_sha256": sha(elf.read_bytes()), "objects": records, "flags": flags,
            "boot_object_sha256": sha(boot.read_bytes()), "assembly_iret_sites": 0,
            "iret_entry": table["native_iret_user"], "symbols": table}


def observe(qemu, out, name, machine, record, expected_exit, marker, *, user_rip=None, trap_rip=None):
    image, elf = Path(record["image"]), Path(record["elf"])
    assert sha(image.read_bytes()) == record["image_sha256"]
    assert sha(elf.read_bytes()) == record["elf_sha256"]
    bind(elf, image, record["objects"])
    trace = out / (name + "-" + machine + ".trace")
    command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
               "-kernel", str(image), "-d", "int", "-D", str(trace)]
    result = subprocess.run(command, capture_output=True, timeout=25)
    (out / (name + "-" + machine + ".stdout")).write_bytes(result.stdout)
    (out / (name + "-" + machine + ".stderr")).write_bytes(result.stderr)
    text = result.stdout.decode()
    trace_text = trace.read_text(errors="strict")
    events = [{"vector": int(m[1], 16), "cpl": int(m[2]), "cs": int(m[3], 16), "rip": int(m[4], 16)}
              for m in re.finditer(r"^\s*\d+: v=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)",
                                   trace_text, re.M | re.I)]
    marker_count = (sum(bool(re.fullmatch(re.escape(FAIL) + r" case=0x[0-9a-f]{16}", line))
                        for line in text.splitlines()) if marker == FAIL else text.splitlines().count(marker))
    assert result.returncode == expected_exit and marker_count == 1, (name, machine, result.returncode, text)
    assert text.splitlines().count(ENTRY) == 1, text
    invalid_op = [e for e in events if e["vector"] == 6]
    assert len(invalid_op) == 1, (name, events)
    event = invalid_op[0]
    if user_rip is not None:
        assert event == {"vector": 6, "cpl": 3, "cs": 0x33, "rip": user_rip}, event
        assert (FAIL in text) == (expected_exit == 35), text
    else:
        assert trap_rip is not None
        assert event == {"vector": 6, "cpl": 0, "cs": 8, "rip": trap_rip}, event
        assert not any(e["cpl"] == 3 for e in events), events
        assert ELF_PASS not in text and RSP0_PASS not in text, text
    return {"case": name, "machine": machine, "status": "PASS", "command": command,
            "exit_code": result.returncode, "stdout": text, "stderr": result.stderr.decode(),
            "image_sha256": record["image_sha256"], "stdout_sha256": sha(result.stdout),
            "trace_sha256": sha(trace.read_bytes()), "invalid_opcode_event": event,
            "no_user_entry_before_guard_refusal": trap_rip is not None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--legacy-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler_dir = args.compiler_dir.resolve()
    kernel, core = compiler_dir / "compiler-rebuilt-2", args.legacy_compiler.resolve()
    source = (ROOT / SOURCE).read_bytes()
    assert sha(core.read_bytes()) == LOCK
    qualification = json.loads((compiler_dir / "report.json").read_text())["iretq"]
    definitions = (*OBJECTS[:14], ("src/elf64_start_stack.hepta", "f0", "elf_stack_f0"),
                   ("src/x86_iret_user_admit.hepta", "iret_user_admit", "iret_user_admit"))
    inputs = {Path(path) for path, _, _ in definitions}
    inputs.update(map(Path, (SOURCE, "arch/x86_64/boot.S", "arch/x86_64/linker.ld", "tests/boot-cases.json",
                            "compatibility/hia-toolchain-lock.json", "compatibility/hia-kernel-toolchain-lock.json")))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename and (path := Path(filename).resolve()).is_relative_to(ROOT):
            inputs.add(path.relative_to(ROOT))
    before = {str(path): sha(path.read_bytes()) for path in sorted(inputs)}
    report = {"schema": "heptakernel.native-initial-user-iret.v1", "status": "FAIL",
              "source_commit": run("git", "rev-parse", "HEAD").decode().strip(), "inputs": before,
              "worktree_status": run("git", "status", "--porcelain").decode(),
              "kernel_compiler": validate_compiler(compiler_dir), "core_compiler_sha256": LOCK,
              "qemu": run(args.qemu, "--version").decode().splitlines()[0],
              "subjects": {}, "images": {}, "cases": [], "full_linux_acceptance": "HOLD",
              "scope": "initial CPL3 entry and real HIA ELF initial-stack readback",
              "general_context_restore": False, "assembly_bootstrap_removed": False}
    try:
        native = compile_object(kernel, source, out / "native", alias="native_iret_user")
        machine = text_section(Path(native["raw_object"]))[1]
        assert native["native_text_sha256"] == qualification["text_sha256"]
        report["subjects"]["native"] = native
        guards = {key: bytes.fromhex(qualification[key + "_guard_hex"]) for key in ("address", "selector", "flags")}
        positions = {key: offsets(machine, value) for key, value in guards.items()}
        assert {key: len(value) for key, value in positions.items()} == {"address": 2, "selector": 2, "flags": 1}
        terminal = bytes.fromhex(qualification["return_hex"])
        assert machine.count(terminal) == 1
        refusals = {
            "ordinary-compiler": (core, source),
            "ordinary-profile": (kernel, source.replace(b"kernel-tlb.v1", b"v8")),
            "missing-privilege": (kernel, source.replace(b"effects(privilege,trap)", b"effects(trap)")),
            "wrong-selector-width": (kernel, source.replace(b"cs:u16", b"cs:u64")),
            "permuted-frame": (kernel, source.replace(b"iretq_user(rip,cs,flags,rsp,ss)", b"iretq_user(rsp,cs,flags,rip,ss)")),
            "ordinary-return": (kernel, source.replace(b"trap user", b"ret()")),
        }
        for name, (compiler, malformed) in refusals.items():
            result = subprocess.run([compiler], input=malformed, capture_output=True, env={"PATH": ""}, timeout=40)
            assert result.returncode == 2 and not result.stdout and not result.stderr, name
        report["profile_refusals"] = sorted(refusals)
        run(sys.executable, "-B", "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        core_objects = {}
        for path, original, alias in definitions:
            name = alias or Path(path).stem
            core_objects[name] = compile_object(core, Path(path).read_bytes(), out / ("core-" + name), original, alias)
        baseline = {alias or Path(path).stem: core_objects[alias or Path(path).stem] for path, _, alias in OBJECTS[:14]}
        baseline["native_iret_user"] = native
        elf_objects = {**baseline, "elf_stack_f0": core_objects["elf_stack_f0"], "iret_user_admit": core_objects["iret_user_admit"]}
        mutants = mutations(native, out, qualification)
        report["subjects"].update(mutants)

        def check(name, flags, records, code, marker, *, user_rip=None, delta=None):
            image = build_image(out, name, flags, records)
            report["images"][name] = image
            if user_rip == "elf":
                user_rip = 0x401000 + image["symbols"]["elf_stack_ring3_user_trap"] - image["symbols"]["elf_stack_ring3_user_bytes"]
            for platform in ("pc", "q35"):
                row = observe(args.qemu, out, name, platform, image, code, marker, user_rip=user_rip,
                              trap_rip=None if delta is None else image["iret_entry"] + delta)
                report["cases"].append(row)
                print(platform + "/" + name + ": PASS", flush=True)

        check("rsp0", [], baseline, 45, RSP0_PASS, user_rip=0x400000)
        check("elf-stack", ELF_FLAGS, elf_objects, 45, ELF_PASS, user_rip="elf")
        check("elf-stack-decoy", ELF_FLAGS + ["HEPTAKERNEL_TEST_ELF_STACK_RING3_DECOY"], elf_objects, 35,
              "HEPTAKERNEL HIA ELF64 STACK CPL3 POSTWRITE DECOY OBSERVED", user_rip="elf")
        for name, (flag, kind, ordinal, within) in BAD_INPUTS.items():
            delta = positions[kind][ordinal] + (within if within >= 0 else len(guards[kind]) + within) - native["entry_offset"]
            check(name, ["HEPTAKERNEL_TEST_NATIVE_IRET_" + flag], baseline, 35, FAIL, delta=delta)
        delta = machine.index(terminal) + 2 - native["entry_offset"]
        check("deleted-iret", [], {**baseline, "native_iret_user": mutants["deleted-iret"]}, 35, FAIL, delta=delta)
        # Deleting the mandatory-bit guard must permit the deliberately invalid
        # frame to reach CPL3. The unchanged refusal oracle must reject it.
        mutant = build_image(out, "deleted-bit1-guard", ["HEPTAKERNEL_TEST_NATIVE_IRET_MISSING_BIT"],
                             {**baseline, "native_iret_user": mutants["deleted-bit1-guard"]})
        report["images"]["deleted-bit1-guard"] = mutant
        bit1_delta = positions["flags"][0] + len(guards["flags"]) - 2 - native["entry_offset"]
        for platform in ("pc", "q35"):
            try:
                observe(args.qemu, out, "deleted-bit1-guard", platform, mutant, 35, FAIL,
                        trap_rip=mutant["iret_entry"] + bit1_delta)
            except AssertionError:
                row = observe(args.qemu, out, "deleted-bit1-guard-observed", platform, mutant, 45, RSP0_PASS, user_rip=0x400000)
                row["guard_refusal_oracle_rejected_mutant"] = True
                report["cases"].append(row)
            else:
                raise AssertionError("mandatory-bit guard deletion escaped the independent oracle")
        assert {str(path): sha(path.read_bytes()) for path in sorted(inputs)} == before
        assert validate_compiler(compiler_dir) == report["kernel_compiler"]
        assert sha(core.read_bytes()) == LOCK
        assert len(report["cases"]) == 22
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("PASS: 22 PC/Q35 observations, exact guard faults, ELF stack and two native mutations", flush=True)


if __name__ == "__main__":
    main()
