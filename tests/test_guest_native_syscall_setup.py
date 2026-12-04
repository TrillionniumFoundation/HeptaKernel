#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind typed HIA MSR setup to actual CPL3 SYSCALL and independent observers."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler
from build_guest_pwrite import OBJECTS, LOCK
from build_guest_io import SUBJECTS as IO_SUBJECTS, verify_linked as verify_io
from build_guest_pio import SUBJECTS as PIO_SUBJECTS, verify_linked as verify_pio
from test_guest_fcntl import verify_trace
import test_boot
import test_guest_io
import test_guest_pio

SOURCE = "src/x86_syscall_setup.hepta"
NATIVE_PASS = "HIA NATIVE SYSCALL MSR SETUP READBACK PASS"
NATIVE_REFUSAL = "HIA NATIVE SYSCALL MSR INPUT REFUSAL PASS"
NATIVE_BAD = "HIA NATIVE SYSCALL MSR OBSERVER REJECTED"
ROUNDTRIP = "HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP"
BASE_FLAGS = ["HEPTAKERNEL_NATIVE_SYSCALL_SETUP"]
PRIMITIVE_INPUTS = {
    "if-enabled": ("IF", 16),
    "gdt-null": ("GDT_NULL", 6),
    "gdt-unaligned": ("GDT_ALIGN", 6),
    "gdt-overrun": ("GDT_END", 6),
    "target-null": ("TARGET_NULL", 6),
    "target-low": ("TARGET_LOW", 6),
    "target-noncanonical": ("TARGET_NONCANONICAL", 6),
    "target-end": ("TARGET_END", 6),
    "gdt-kernel-code": ("GDT_KERNEL_CODE", 6),
    "gdt-kernel-data": ("GDT_KERNEL_DATA", 6),
    "gdt-user-data": ("GDT_USER_DATA", 6),
    "gdt-user-code": ("GDT_USER_CODE", 6),
    "stale-star": ("STALE_STAR", 9),
    "stale-fmask": ("STALE_FMASK", 9),
    "stale-lstar": ("STALE_LSTAR", 9),
    "stale-efer": ("STALE_EFER", 9),
}
INHERITED = {
    "roundtrip": ([ROUNDTRIP], "syscall_roundtrip_hardware"),
    "getpid": ([ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_ONE_TASK"], "syscall_one_task_getpid_hardware"),
    "enosys": ([ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_ONE_TASK", "HEPTAKERNEL_TEST_SYSCALL_NR_UNKNOWN"], "syscall_one_task_enosys_hardware"),
    "legacy-msr-stale": (["HEPTAKERNEL_TEST_SYSCALL_MSR_STALE"], "syscall_msr_stale_rejected"),
    "legacy-stack-stale": ([ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_STACK_STALE"], "syscall_stack_stale_rejected"),
    "legacy-stack-bypass": ([ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_STACK_BYPASS"], "syscall_stack_corrupt_rejected"),
    **{"legacy-frame-" + reg: ([ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_FRAME_" + reg.upper() + "_STALE"],
                             "syscall_frame_" + reg + "_stale_rejected") for reg in ("rcx", "r11", "rsp")},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True,
                          timeout=40, **kwargs).stdout


def symbols(path):
    return {parts[2].decode(): int(parts[0], 16)
            for row in run("nm", "--defined-only", path).splitlines()
            if len(parts := row.split()) == 3}


def text_section(path):
    for row in run("objdump", "-h", path).splitlines():
        fields = row.split()
        if len(fields) >= 6 and fields[1] == b".text":
            length, vma, offset = (int(fields[i], 16) for i in (2, 3, 5))
            data = path.read_bytes()[offset:offset + length]
            assert len(data) == length
            return vma, data
    raise AssertionError(f"missing .text: {path}")


def compile_object(compiler, source, directory, original="f0", alias="native_syscall_setup"):
    directory.mkdir()
    (directory / "source.hepta").write_bytes(source)
    first = run(compiler, input=source, env={"PATH": ""})
    assert first and first == run(compiler, input=source, env={"PATH": ""})
    raw, obj = directory / "subject.o", directory / "linked.o"
    raw.write_bytes(first)
    assert not run("nm", "-u", raw).strip()
    entry = original or "f0"
    if alias:
        run("objcopy", "--redefine-sym", entry + "=" + alias, raw, obj)
    else:
        obj.write_bytes(first)
    vma, native = text_section(raw)
    assert text_section(obj)[1] == native and raw.read_bytes() == first
    return {"object": str(obj), "object_sha256": sha(obj.read_bytes()),
            "raw_object": str(raw), "raw_object_sha256": sha(first),
            "source_sha256": sha(source), "native_text_sha256": sha(native),
            "native_text_size": len(native), "symbol": alias or entry,
            "entry_offset": symbols(raw)[entry] - vma, "empty_path_identical_compiles": 2}


def write_sites(path):
    disassembly = run("objdump", "-d", path).decode()
    return [int(match[1], 16) for match in re.finditer(
        r"^\s*([0-9a-f]+):\s+0f 30\s+wrmsr\s*$", disassembly, re.M)]


def delete_write(subject, directory, ordinal):
    """Change only one actual WRMSR instruction in a copy of the native ELF."""
    directory.mkdir()
    original = Path(subject["raw_object"]).read_bytes()
    vma, native = text_section(Path(subject["raw_object"]))
    sites = [match.start() for match in re.finditer(b"\x0f\x30", native)]
    assert sites == [address - vma for address in write_sites(Path(subject["raw_object"]))]
    assert len(sites) == 4 and original.count(native) == 1
    site = sites[ordinal]
    changed = native[:site] + b"\x90\x90" + native[site + 2:]
    at = original.index(native)
    mutation = original[:at] + changed + original[at + len(native):]
    raw, obj = directory / "subject.o", directory / "linked.o"
    raw.write_bytes(mutation)
    run("objcopy", "--redefine-sym", "f0=native_syscall_setup", raw, obj)
    assert text_section(obj)[1] == changed and len(write_sites(obj)) == 3
    assert Path(subject["raw_object"]).read_bytes() == original
    assert not run("nm", "-u", obj).strip()
    return {**subject, "object": str(obj), "object_sha256": sha(obj.read_bytes()),
            "raw_object": str(raw), "raw_object_sha256": sha(mutation),
            "native_text_sha256": sha(changed), "empty_path_identical_compiles": 0,
            "artifact_producer": "controlled-machine-code-mutation",
            "mutation": {"text_offset": site, "before_hex": "0f30", "after_hex": "9090",
                         "original_object_sha256": sha(original)}}


def bind(elf, image, records):
    vma, native = text_section(elf)
    assert text_section(image) == (vma, native), "ELF32 conversion changed executable bytes"
    table = symbols(elf)
    for meta in records.values():
        obj = Path(meta["object"])
        assert sha(obj.read_bytes()) == meta["object_sha256"]
        subject = text_section(obj)[1]
        start = table[meta["symbol"]] - meta["entry_offset"] - vma
        assert start >= 0 and native[start:start + len(subject)] == subject, meta["symbol"]
    return table


def build_image(out, name, flags, records, io_kind=None):
    boot, elf, image = (out / (name + suffix) for suffix in ("-boot.o", ".elf", "-multiboot.elf"))
    run("cc", *("-D" + flag + ("" if "=" in flag else "=1") for flag in BASE_FLAGS + flags),
        "-c", "-m64", "-nostdlib", "-fno-pie", "-o", boot, ROOT / "arch/x86_64/boot.S")
    # Only the early 32-bit long-mode bootstrap EFER write remains in assembly.
    assert len(write_sites(boot)) == 1, "unexpected assembly WRMSR fallback"
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / "arch/x86_64/linker.ld", "-o", elf, boot,
        *(record["object"] for record in records.values()))
    assert not run("nm", "-u", elf).strip()
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, records)
    observed = (verify_io if io_kind == "io" else verify_pio)(elf, image, records) if io_kind else {}
    return {"image": str(image), "image_sha256": sha(image.read_bytes()),
            "elf": str(elf), "elf_sha256": sha(elf.read_bytes()),
            "boot_object_sha256": sha(boot.read_bytes()), "flags": flags,
            "objects": records, "assembly_wrmsr_sites": 1,
            "expected_lstar": table["syscall_kernel_entry64"] + 0xffff800000000000,
            **observed}


def msr_snapshot(record, text, unchanged=False):
    snapshots = []
    for kind in ("OLD", "NEW"):
        rows = re.findall(r"^HIA NATIVE SYSCALL MSR " + kind + r" ((?:[0-9a-f]{16} ){4})\r?$",
                          text, flags=re.M)
        assert len(rows) == 1, (kind, text)
        snapshots.append([int(word, 16) for word in rows[0].split()])
    old, new = snapshots
    if unchanged:
        assert old == new
    else:
        assert old == [0, 0, 0, 0xd00], old
        assert new == [0x0030000800000000, 0x47700, record["expected_lstar"], old[3] | 1], new
    return {"order": ["STAR", "FMASK", "LSTAR", "EFER"], "old": old, "new": new,
            "all_four_unchanged": old == new}


def observed_run(qemu, out, name, machine, record, expected_exit, marker, *, preentry=False,
                 unchanged=False, user_rip=None, frames=None, unchanged_io=False):
    image, elf = Path(record["image"]), Path(record["elf"])
    assert sha(image.read_bytes()) == record["image_sha256"]
    assert sha(elf.read_bytes()) == record["elf_sha256"]
    bind(elf, image, record["objects"])
    trace = out / (name + "-" + machine + ".trace")
    command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
               "-kernel", str(image), "-d", "int", "-D", str(trace)]
    result = subprocess.run(command, capture_output=True, timeout=20)
    log = out / (name + "-" + machine + ".log")
    log.write_bytes(result.stdout)
    text = result.stdout.decode()
    lines = text.splitlines()
    assert result.returncode == expected_exit and lines.count(marker) == 1, (name, machine, result.returncode, text)
    assert "HEPTAKERNEL EXCEPTION" not in text, (name, text)
    if preentry:
        assert not re.search(r"\bcpl=3\b", trace.read_text(errors="replace")), name
        assert test_boot.SYSCALL_MSR_PASS_MARKER not in text
        assert lines.count(NATIVE_PASS) == 0
    else:
        assert lines.count(NATIVE_PASS) == 1
        assert lines.count(test_boot.SYSCALL_MSR_PASS_MARKER) == 1
    snapshots = None
    if marker != NATIVE_BAD:
        snapshots = msr_snapshot(record, text, unchanged)
        assert NATIVE_BAD not in text
    assert lines.count(NATIVE_REFUSAL) == int(marker == NATIVE_REFUSAL)
    if frames is not None:
        assert lines.count("HIA GUEST IO FRAME ADMITTED") == frames
        assert lines.count("HIA GUEST IO REJECTED UNCHANGED") == int(unchanged_io)
        all_markers = [line for line in lines if line.startswith(("HIA CPL3 VARIABLE IO ", "HIA CPL3 POSITIONAL IO ", "HIA GUEST IO "))
                       and line not in ("HIA GUEST IO FRAME ADMITTED", "HIA GUEST IO REJECTED UNCHANGED")]
        assert all_markers == [marker]
    events = verify_trace(trace, user_rip) if user_rip is not None else None
    return {"case": name, "machine": machine, "status": "PASS", "command": command,
            "exit_code": result.returncode, "image_sha256": record["image_sha256"],
            "stdout": text, "stderr": result.stderr.decode(), "raw_log_sha256": sha(result.stdout),
            "trace_sha256": sha(trace.read_bytes()), "msr_snapshot": snapshots,
            "no_cpl3_before_refusal": preentry, "cpl3_events": events,
            "admitted_io_frames": frames}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--legacy-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True)
    compiler_dir = args.compiler_dir.resolve()
    kernel = compiler_dir / "compiler-rebuilt-2"
    core = args.legacy_compiler.resolve()
    source = (ROOT / SOURCE).read_bytes()
    assert sha(core.read_bytes()) == LOCK
    definitions = {alias or Path(path).stem: (path, original, alias)
                   for path, original, alias in (*OBJECTS[:-2], *PIO_SUBJECTS,
                       ("src/x86_syscall_one_task.hepta", "syscall_one_task", "syscall_one_task_f0"))}
    inputs = {Path(path) for path, _, _ in definitions.values()}
    inputs.update(Path(path) for path in (
        SOURCE, "arch/x86_64/boot.S", "arch/x86_64/linker.ld",
        "arch/x86_64/native_syscall_setup.inc", "arch/x86_64/vfs_guest_io.inc.S",
        "arch/x86_64/vfs_guest_io_user.inc.S", "arch/x86_64/vfs_guest_pio.inc.S",
        "arch/x86_64/vfs_guest_pio_user.inc.S", "tests/boot-cases.json",
        "tools/pack_boot_cases.py", "compatibility/hia-toolchain-lock.json",
        "compatibility/hia-kernel-toolchain-lock.json",
        "tests/negative/x86_syscall_one_task_always_pid.hepta"))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename and (path := Path(filename).resolve()).is_relative_to(ROOT):
            inputs.add(path.relative_to(ROOT))
    before = {str(path): sha(path.read_bytes()) for path in sorted(inputs)}
    report = {"schema": "heptakernel.native-syscall-setup.v1", "status": "FAIL",
              "source_commit": run("git", "rev-parse", "HEAD").decode().strip(),
              "source_tree": run("git", "rev-parse", "HEAD^{tree}").decode().strip(),
              "kernel_compiler": validate_compiler(compiler_dir), "core_compiler_sha256": LOCK,
              "qemu": run(args.qemu, "--version").decode().splitlines()[0],
              "inputs": before, "subjects": {}, "images": {}, "cases": [],
              "full_linux_acceptance": "HOLD", "all_privileged_bridges_removed": False,
              "physical_hardware_qualified": False,
              "scope": "single-BSP startup MSRs for the existing owned GDT/high-alias SYSCALL fixture"}
    all_objects = []

    def retain(meta):
        all_objects.append(meta)
        return meta

    def save_image(name, flags, records, io_kind=None):
        meta = build_image(out, name, flags, records, io_kind)
        report["images"][name] = meta
        return meta

    def record_run(result):
        report["cases"].append(result)
        print(result["machine"] + "/" + result["case"] + ": " + result["status"], flush=True)
        assert result["status"] == "PASS", result

    def input_flags(name):
        if name == "repeat":
            return [ROUNDTRIP, "HEPTAKERNEL_TEST_NATIVE_MSR_REPEAT"]
        flag, status = PRIMITIVE_INPUTS[name]
        return [ROUNDTRIP, "HEPTAKERNEL_TEST_NATIVE_MSR_" + flag,
                "HEPTAKERNEL_TEST_NATIVE_MSR_REFUSAL=" + str(status)]

    try:
        native = retain(compile_object(kernel, source, out / "native"))
        # This exact native object also passed the recorded initial local PC smoke.
        assert native["raw_object_sha256"] == "8eab4776679a6bbb4c658311708946d4774b88bcecee312abc06602931af933e"
        assert len(write_sites(Path(native["object"]))) == 4
        report["subjects"]["native"] = native
        refused = {
            "ordinary-core-compiler": (core, source),
            "ordinary-core-profile": (kernel, source.replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8")),
            "wrong-module": (kernel, source.replace(b" selfhost_elf\n", b" selfhost\n")),
            "missing-privilege": (kernel, source.replace(b"effects(privilege,read,trap)", b"effects(read,trap)")),
            "missing-read": (kernel, source.replace(b"effects(privilege,read,trap)", b"effects(privilege,trap)")),
            "missing-trap": (kernel, source.replace(b"effects(privilege,read,trap)", b"effects(privilege,read)")),
            "wrong-index-width": (kernel, source.replace(b"star_index:u32", b"star_index:u64")),
            "wrong-result-width": (kernel, source.replace(b"star:u64 = x86.msr.read(star_index)", b"star:u32 = x86.msr.read(star_index)")),
            "wrong-write-value-width": (kernel, source.replace(b"x86.msr.write(write_star,selectors)", b"x86.msr.write(write_star,write_star)")),
        }
        for name, (producer, malformed) in refused.items():
            assert producer == core or malformed != source
            result = subprocess.run([str(producer)], input=malformed, capture_output=True,
                                    env={"PATH": ""}, timeout=40)
            assert result.returncode == 2 and not result.stdout and not result.stderr, name
        report["profile_refusals"] = sorted(refused)
        run(sys.executable, "-B", "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        report["boot_cases_sha256"] = sha(Path("build/boot-cases.bin").read_bytes())
        core_objects = {}
        for name, (path, original, alias) in definitions.items():
            meta = retain(compile_object(core, Path(path).read_bytes(), out / ("core-" + name), original, alias))
            meta["source"] = path
            core_objects[name] = meta
        baseline = {alias or Path(path).stem: core_objects[alias or Path(path).stem]
                    for path, original, alias in OBJECTS[:-2]}
        baseline["native_syscall_setup"] = native
        for name, (flags, mode) in INHERITED.items():
            objects = dict(baseline)
            if name in ("getpid", "enosys"):
                objects["syscall_one_task_f0"] = core_objects["syscall_one_task_f0"]
            image = save_image(name, flags, objects)
            for machine, memory in (("pc", "32"), ("q35", "64")):
                result = test_boot.run(args.qemu, Path(image["image"]), machine, memory, mode)
                result["case"] = name
                report["cases"].append(result)
                assert result["status"] == "PASS", result
                text = result["stdout"]
                assert text.splitlines().count(NATIVE_PASS) == 1
                assert NATIVE_REFUSAL not in text and NATIVE_BAD not in text
                result["msr_snapshot"] = msr_snapshot(image, text)
                result["stdout_normalized_by_legacy_text_observer"] = True
                print(machine + "/" + name + ": PASS (unchanged legacy observer)", flush=True)
        liar_path = "tests/negative/x86_syscall_one_task_always_pid.hepta"
        liar = retain(compile_object(core, Path(liar_path).read_bytes(), out / "wrong-result",
                                     "syscall_one_task", "syscall_one_task_f0"))
        report["subjects"]["wrong-user-result"] = liar
        objects = {**baseline, "syscall_one_task_f0": liar}
        image = save_image("wrong-user-result", INHERITED["enosys"][0], objects)
        for machine in ("pc", "q35"):
            result = observed_run(args.qemu, out, "wrong-user-result", machine, image,
                                  35, NATIVE_PASS, user_rip=0x400002)
            assert test_boot.FAIL_MARKER in result["stdout"]
            assert test_boot.SYSCALL_ENOSYS_MARKER not in result["stdout"]
            assert result["stdout"].splitlines().count(test_boot.SYSCALL_FRAME_PASS_MARKER) == 1
            record_run(result)
        for name in (*PRIMITIVE_INPUTS, "repeat"):
            image = save_image(name, input_flags(name), baseline)
            for machine in ("pc", "q35"):
                record_run(observed_run(args.qemu, out, name, machine, image, 69, NATIVE_REFUSAL,
                                        preentry=True, unchanged=True))
        for ordinal, register in enumerate(("star", "fmask", "lstar", "efer")):
            name = "omit-wrmsr-" + register
            subject = retain(delete_write(native, out / name, ordinal))
            report["subjects"][name] = subject
            image = save_image(name, [ROUNDTRIP], {**baseline, "native_syscall_setup": subject})
            for machine in ("pc", "q35"):
                record_run(observed_run(args.qemu, out, name, machine, image, 67, NATIVE_BAD, preentry=True))
        mutants = {
            "bypass-if": (b"compare.eq(enabled,zero)", b"compare.eq(enabled,enabled)", "if-enabled"),
            **{"bypass-" + reg: (("compare.eq(" + reg + "," + arg + ")").encode(),
                                 ("compare.eq(" + reg + "," + reg + ")").encode(), "stale-" + reg)
               for reg, arg in (("star", "cs"), ("fmask", "cf"), ("lstar", "cl"), ("efer", "ce"))},
            "bypass-gdt": (b"bool.and(kernel_ok,user_ok)", b"compare.eq(kernel_code,kernel_code)", "gdt-user-code"),
            "bypass-active-mode": (b"compare.eq(actual_mode,required_mode)", b"compare.eq(actual_mode,actual_mode)", "repeat"),
        }
        for name, (old, new, case) in mutants.items():
            assert source.count(old) == 1
            subject = retain(compile_object(kernel, source.replace(old, new), out / name))
            assert subject["native_text_sha256"] != native["native_text_sha256"]
            report["subjects"][name] = subject
            image = save_image(name, input_flags(case), {**baseline, "native_syscall_setup": subject})
            for machine in ("pc", "q35"):
                record_run(observed_run(args.qemu, out, name, machine, image, 67, NATIVE_BAD, preentry=True))
        from build_guest_io import BRIDGE_CONTROLS as IO_BRIDGE
        from build_guest_pio import BRIDGE_CONTROLS as PIO_BRIDGE, CONTROLS as PIO_CONTROLS
        from test_guest_io import FRAMES as IO_FRAMES, UNCHANGED as IO_UNCHANGED
        from test_guest_pio import FRAMES as PIO_FRAMES, UNCHANGED as PIO_UNCHANGED
        for kind, case in (("io", "ok"), ("io", "reply-payload"), ("io", "omit-r12-restore"),
                           ("pio", "ok"), ("pio", "corrupt-r10"), ("pio", "pread-offset")):
            name = kind + "-" + case
            subjects = IO_SUBJECTS if kind == "io" else PIO_SUBJECTS
            objects = {**baseline, **{alias: core_objects[alias] for _, _, alias in subjects}}
            flags = [ROUNDTRIP, "HEPTAKERNEL_TEST_SYSCALL_GUEST_IO"]
            if kind == "pio":
                flags.append("HEPTAKERNEL_TEST_GIO_POSITIONAL")
            if case in (bridge := IO_BRIDGE if kind == "io" else PIO_BRIDGE):
                flags.append(bridge[case])
            elif case != "ok":
                alias, old, new = PIO_CONTROLS[case]
                path, original, _ = definitions[alias]
                data = Path(path).read_bytes()
                assert data.count(old) == 1
                subject = retain(compile_object(core, data.replace(old, new), out / name, original, alias))
                assert subject["native_text_sha256"] != objects[alias]["native_text_sha256"]
                report["subjects"][name] = subject
                objects[alias] = subject
            image = save_image(name, flags, objects, kind)
            marker = ("HIA CPL3 VARIABLE IO ALIASES BOUNDS PASS" if kind == "io"
                      else "HIA CPL3 POSITIONAL IO CURSOR PASS") if case == "ok" else "HIA GUEST IO USER MISMATCH"
            frames = (IO_FRAMES if kind == "io" else PIO_FRAMES)[case]
            unchanged_io = case in (IO_UNCHANGED if kind == "io" else PIO_UNCHANGED)
            for machine in ("pc", "q35"):
                record_run(observed_run(args.qemu, out, name, machine, image, 45 if case == "ok" else 35,
                                        marker, user_rip=image["user_ok_rip" if case == "ok" else "user_bad_rip"],
                                        frames=frames, unchanged_io=unchanged_io))
        assert len(report["cases"]) == 88
        assert sha(core.read_bytes()) == LOCK
        assert validate_compiler(compiler_dir) == report["kernel_compiler"]
        assert {str(path): sha(path.read_bytes()) for path in sorted(inputs)} == before
        assert sha(Path("build/boot-cases.bin").read_bytes()) == report["boot_cases_sha256"]
        for meta in all_objects:
            assert sha(Path(meta["object"]).read_bytes()) == meta["object_sha256"]
            assert sha(Path(meta["raw_object"]).read_bytes()) == meta["raw_object_sha256"]
        report["compilers_sources_and_objects_revalidated_at_end"] = True
        report["status"] = "PASS"
        print("PASS: 88 PC/Q35 observations; 9 typed-profile refusals; four actual WRMSR deletions detected", flush=True)
    except BaseException as exc:
        report["error"] = str(exc)
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
