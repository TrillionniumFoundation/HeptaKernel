#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run unchanged VFS/Linux oracles through native MSR setup and initial IRET."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_guest_entry import ROOT, FLAGS, check_boot
from build_guest_open import sha, symbols, text_section
from test_guest_native_syscall_setup import bind, msr_snapshot
from test_guest_native_iret_user import ENTRY, FAIL
from tools.bootstrap_hia_kernel import validate_compiler

PREFIXES = ("guest-open", "guest-open-pio", "guest-open-seek")
FLAGS_SEEK = ["HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN",
              "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK", *FLAGS]


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, timeout=180, **kwargs).stdout


def retained_command(command, out, label):
    result = subprocess.run([str(x) for x in command], capture_output=True, timeout=300)
    (out / (label + ".stdout")).write_bytes(result.stdout)
    (out / (label + ".stderr")).write_bytes(result.stderr)
    assert result.returncode == 0, (label, result.returncode, result.stdout.decode(errors="replace")[-3000:], result.stderr.decode(errors="replace")[-3000:])
    return {"command": [str(x) for x in command], "returncode": result.returncode,
            "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr)}


def verify_component(prefix, out):
    manifest = json.loads(Path("build", prefix + "-build-report.json").read_text())
    report = json.loads(Path("build", prefix + "-report.json").read_text())
    assert report["status"] == "PASS" and manifest["native_entry"]["flags"] == FLAGS
    for path, expected in manifest["inputs"].items():
        assert sha(Path(path).read_bytes()) == expected, path
    for name, expected in manifest["fixture_state"].items():
        assert sha(Path("build", name).read_bytes()) == expected, name
    snapshots = []
    directory = out / prefix
    directory.mkdir()
    for case, record in manifest["cases"].items():
        elf, image = Path(record["elf"]), Path(record["image"])
        assert sha(elf.read_bytes()) == record["elf_sha256"] and sha(image.read_bytes()) == record["image_sha256"]
        bind(elf, image, record["objects"])
        counts = check_boot(Path("build", prefix + "-" + case + "-boot.o"))
        for meta in record["objects"].values():
            assert sha(Path(meta["source"]).read_bytes()) == meta["source_sha256"]
        expected_lstar = symbols(elf)["syscall_kernel_entry64"] + 0xffff800000000000
        for machine in ("pc", "q35"):
            log = Path("build", prefix + "-" + machine + "-" + case + ".log")
            trace = log.with_suffix(".trace")
            text = log.read_text()
            assert text.splitlines().count(ENTRY) == 1, (prefix, case, machine)
            assert text.splitlines().count("HIA NATIVE SYSCALL MSR SETUP READBACK PASS") == 1
            msrs = msr_snapshot({"expected_lstar": expected_lstar}, text)
            for file in (log, trace): shutil.copyfile(file, directory / file.name)
            snapshots.append({"case": case, "machine": machine, "msr_snapshot": msrs,
                              "initial_entry_marker_count": 1, "assembly_sites": counts,
                              "log_sha256": sha(log.read_bytes()), "trace_sha256": sha(trace.read_bytes())})
    for suffix in ("build-report.json", "report.json", "linux-oracle.json"):
        shutil.copyfile(Path("build", prefix + "-" + suffix), directory / suffix)
    assert len(snapshots) == len(report["qemu_runs"])
    return {"status": "PASS", "cases": len(snapshots),
            "guest_syscall_sites": manifest["cases"]["ok"]["syscall_sites"],
            "linux_matching_raw_syscall_calls": report["linux_matching_raw_syscall_calls"],
            "source_inputs": manifest["inputs"], "compiler": manifest["native_entry"]["compiler"],
            "observations": snapshots}


def native_controls(qemu, compiler_dir, out):
    from build_guest_open_seek import verify_linked
    from test_guest_open_seek import FRAMES
    from test_guest_fcntl import verify_trace
    manifest = json.loads(Path("build/guest-open-seek-build-report.json").read_text())
    baseline = manifest["cases"]["ok"]
    original = baseline["objects"]["native_iret_user"]
    obj = Path(original["object"])
    native = text_section(obj)[1]
    entry = json.loads((compiler_dir / "report.json").read_text())["iretq"]
    terminal, guard = bytes.fromhex(entry["return_hex"]), bytes.fromhex(entry["flags_guard_hex"])
    assert native.count(terminal) == native.count(guard) == 1
    relative_guard = native.index(guard) + len(guard) - 2 - original["entry_offset"]
    relative_terminal = native.index(terminal) + 2 - original["entry_offset"]
    definitions = (
        ("bad-mandatory-bit", None, None, ["HEPTAKERNEL_TEST_NATIVE_IRET_MISSING_BIT"], relative_guard),
        ("deleted-iret", terminal, b"\x90\x90\x0f\x0b", [], relative_terminal),
        ("deleted-bit-guard", guard[-6:], b"\x90" * 6, ["HEPTAKERNEL_TEST_NATIVE_IRET_MISSING_BIT"], None),
    )
    observations, images = [], {}
    for name, before, after, extra, trap_delta in definitions:
        records = dict(baseline["objects"])
        if before is not None:
            assert native.count(before) == 1 and len(before) == len(after)
            changed = native.replace(before, after)
            text, mutant = out / (name + ".text"), out / (name + ".o")
            text.write_bytes(changed)
            run("objcopy", "--update-section", ".text=" + str(text), obj, mutant)
            assert text_section(mutant)[1] == changed and not run("nm", "-u", mutant).strip()
            records["native_iret_user"] = {**original, "object": str(mutant), "object_sha256": sha(mutant.read_bytes()),
                                           "native_text_sha256": sha(changed), "artifact_producer": "controlled-machine-code-mutation",
                                           "mutation": {"offset": native.index(before), "before": before.hex(), "after": after.hex()}}
        boot, elf, image = (out / (name + suffix) for suffix in ("-boot.o", ".elf", "-multiboot.elf"))
        run("cc", *("-D" + flag + "=1" for flag in FLAGS_SEEK + extra), "-c", "-m64", "-nostdlib", "-fno-pie",
            "-o", boot, ROOT / "arch/x86_64/boot.S")
        check_boot(boot)
        run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", ROOT / "arch/x86_64/linker.ld",
            "-o", elf, boot, *(meta["object"] for meta in records.values()))
        run("objcopy", "-O", "elf32-i386", elf, image)
        binding = verify_linked(elf, image, records)
        table = bind(elf, image, records)
        images[name] = {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                        "objects": records, **binding}
        for machine in ("pc", "q35"):
            trace, log = out / (name + "-" + machine + ".trace"), out / (name + "-" + machine + ".log")
            command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image), "-d", "int", "-D", str(trace)]
            result = subprocess.run(command, capture_output=True, timeout=25)
            log.write_bytes(result.stdout)
            text = result.stdout.decode()
            lines = text.splitlines()
            assert lines.count(ENTRY) == lines.count("HIA NATIVE SYSCALL MSR SETUP READBACK PASS") == 1, text
            raw_trace = trace.read_text()
            events = [{"vector": int(m[1], 16), "cpl": int(m[2]), "cs": int(m[3], 16), "rip": int(m[4], 16)}
                      for m in re.finditer(r"^\s*\d+: v=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)", raw_trace, re.M | re.I)]
            if trap_delta is not None:
                expected = {"vector": 6, "cpl": 0, "cs": 8, "rip": table["native_iret_user"] + trap_delta}
                assert events == [expected], events
                assert result.returncode == 35 and text.count(FAIL) == 1, (result.returncode, text)
                assert "HIA GUEST OPEN FRAME ADMITTED" not in text and "HIA CPL3 OPEN " not in text
                authority = "exact native CPL0 guard/terminal fault before any user syscall"
            else:
                # This deliberately corrupted native object defeats the unchanged
                # mandatory-bit refusal oracle: it reaches the whole user program.
                assert result.returncode == 45 and FAIL not in text, (result.returncode, text)
                assert lines.count("HIA CPL3 OPEN LSEEK SHARED OFD CURSORS PASS") == 1
                assert lines.count("HIA GUEST OPEN FRAME ADMITTED") == FRAMES["ok"]
                verify_trace(trace, binding["user_ok_rip"])
                assert any(event["cpl"] == 3 for event in events)
                authority = "guard-deletion rejected: invalid frame executes all 53 actual user syscalls"
            observations.append({"case": name, "machine": machine, "status": "PASS", "command": command,
                                 "exit_code": result.returncode, "stdout": text, "stderr": result.stderr.decode(),
                                 "events": events, "observation": authority, "image_sha256": sha(image.read_bytes()),
                                 "trace_sha256": sha(trace.read_bytes()), "log_sha256": sha(log.read_bytes())})
            print(machine + "/" + name + ": PASS", flush=True)
    return {"images": images, "observations": observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--legacy-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.chdir(ROOT)
    out, directory = args.output.resolve(), args.compiler_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    core = args.legacy_compiler.resolve()
    inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in ROOT.rglob("*")
              if path.is_file() and path.suffix in (".py", ".hepta", ".S", ".inc")
              and not any(part.startswith(".") for part in path.relative_to(ROOT).parts)
              and path.relative_to(ROOT).parts[0] in ("src", "arch", "tests", "tools")}
    report = {"schema": "heptakernel.native-vfs-initial-entry.v1", "status": "FAIL",
              "source_commit": run("git", "rev-parse", "HEAD").decode().strip(), "inputs": inputs,
              "kernel_compiler": validate_compiler(directory), "core_compiler_sha256": sha(core.read_bytes()),
              "qemu": run(args.qemu, "--version").decode().splitlines()[0],
              "commands": [], "components": {}, "full_linux_acceptance": "HOLD",
              "remaining_assembly": ["32-bit mode bootstrap", "SYSCALL entry and return transport", "independent test observers"]}
    try:
        for prefix in PREFIXES:
            suffix = prefix.replace("-", "_")
            report["commands"].append(retained_command([sys.executable, "-I", "-S", "-B", "tests/build_" + suffix + ".py",
                core, "--native-entry-compiler-dir", directory], out, prefix + "-build"))
            report["commands"].append(retained_command([sys.executable, "-I", "-S", "-B", "tests/test_" + suffix + ".py", args.qemu],
                                                       out, prefix + "-test"))
            report["components"][prefix] = verify_component(prefix, out)
            print(prefix + ": unchanged Linux and guest oracles PASS", flush=True)
        report["controls"] = native_controls(args.qemu, directory, out)
        assert all(sha((ROOT / path).read_bytes()) == expected for path, expected in inputs.items())
        assert validate_compiler(directory) == report["kernel_compiler"]
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("PASS: 70 unchanged VFS guest observations plus 6 native-entry dependency controls", flush=True)


if __name__ == "__main__":
    main()
