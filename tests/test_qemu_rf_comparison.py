#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare real CPU frames and the unchanged native two-CPU admission gate."""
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


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, **kw):
    return subprocess.run([str(x) for x in command], check=True,
                          capture_output=True, timeout=60, **kw)


def image(out):
    source = ROOT / "tests/fixtures/qemu_rf_events.S"
    linker = ROOT / "tests/fixtures/qemu_rf_events.ld"
    obj, elf, guest = (out / n for n in ("events.o", "events.elf", "events32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", linker, "-o", elf, obj])
    run(["objcopy", "-O", "elf32-i386", elf, guest])
    return guest


def events(exe, firmware, guest, out, name, machine, cases):
    cmd = [str(exe)] + (["-L", str(firmware)] if firmware else [])
    cmd += ["-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "32M",
            "-accel", "tcg", "-nodefaults", "-display", "none", "-serial", "none",
            "-monitor", "none", "-no-reboot", "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
            "-global", "isa-debugcon.iobase=0xe9", "-kernel", str(guest)]
    row = {"mode": name, "machine": machine, "command": cmd, "status": "FAIL"}
    cases.append(row)
    p = subprocess.run(cmd, capture_output=True, timeout=15)
    prefix = out / (name + "-" + machine)
    prefix.with_suffix(".stdout.log").write_bytes(p.stdout)
    prefix.with_suffix(".stderr.log").write_bytes(p.stderr)
    row.update(exit=p.returncode, serial=p.stdout.decode(errors="replace"),
               stderr=p.stderr.decode(errors="replace"))
    assert p.returncode == 33, row
    m = re.fullmatch(rb"I([0-9a-f]{16})B([0-9a-f]{16})U([0-9a-f]{16})F([0-9a-f]{16})P", p.stdout)
    assert m, row
    flags = [int(x, 16) for x in m.groups()]
    architectural = [0x246, 0x46, 0x10046, 0x10046]
    expected = {"stock": [0x10246, 0x46, 0x10046, 0x10046],
                "fixed": architectural,
                "no-fault-rf": [0x246, 0x46, 0x46, 0x46]}[name]
    row.update(observed_rflags=flags, architectural_rflags=architectural,
               architectural_match=flags == architectural)
    assert flags == expected, row
    assert (flags == architectural) == (name == "fixed"), row
    row["status"] = "EXPECTED_OBSERVATION"
    return row


def native_gate(exe, firmware, compiler, out, name):
    shimdir = out / ("bin-" + name)
    shimdir.mkdir()
    shim = shimdir / "qemu-system-x86_64"
    extra = ["-L", str(firmware)] if firmware else []
    shim.write_text("#!" + sys.executable + "\nimport os,sys\n"
                   + "exe=" + repr(str(exe)) + "\n"
                   + "os.execv(exe,[exe]+" + repr(extra) + "+sys.argv[1:])\n")
    shim.chmod(0o755)
    dest = out / ("native-" + name)
    cmd = [sys.executable, "-B", str(ROOT / "tests/test_x86_native_if_admission.py"),
           "--compiler-dir", str(compiler), "--output", str(dest)]
    env = {**os.environ, "PATH": str(shimdir) + os.pathsep + os.environ["PATH"]}
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=900)
    (out / ("native-" + name + ".stdout.log")).write_bytes(p.stdout)
    (out / ("native-" + name + ".stderr.log")).write_bytes(p.stderr)
    report = json.loads((dest / "report.json").read_text())
    if name == "stock":
        assert p.returncode != 0 and report["status"] == "FAIL"
        assert len(report["cases"]) == 1
        c = report["cases"][0]
        assert (c["case"], c["machine"], c["returncode"]) == ("native", "pc", 37), c
        # Both CPUs can print the same refusal before debug-exit terminates QEMU.
        assert c["serial"] in ("A", "AA"), c
    else:
        assert p.returncode == 0 and report["status"] == "PASS"
        assert len(report["cases"]) == 22 and all(c["status"] == "PASS" for c in report["cases"])
    return {"command": cmd, "process_exit": p.returncode,
            "report_sha256": sha(dest / "report.json"), "report": report}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    select = ap.add_mutually_exclusive_group(required=True)
    select.add_argument("--build", type=Path)
    select.add_argument("--stock-qemu", type=Path,
                        help="characterize stock only; does not qualify a correction")
    ap.add_argument("--compiler-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler = a.compiler_dir.resolve()
    compiler_identity = validate_compiler(compiler)
    paths = {ROOT / "tests/fixtures/qemu_rf_events.S",
             ROOT / "tests/fixtures/qemu_rf_events.ld", Path(__file__).resolve(),
             ROOT / "tools/build_qemu_rf_comparison.py"}
    for pattern in ("src/x86_native_*.hepta", "tests/test_x86_native_*.py",
                    "tests/fixtures/x86_native_*.S", "tests/fixtures/x86_native_*.ld"):
        paths.update(ROOT.glob(pattern))
    sources = {str(p.relative_to(ROOT)): sha(p) for p in sorted(paths)}
    rec = {"schema": "heptakernel.qemu-rf-comparison.v1", "status": "FAIL",
           "comparison_complete": False, "compiler": compiler_identity,
           "source_sha256": sources, "events": [],
           "kernel_flags_contract_changed": False, "compiler_pins_changed": False,
           "full_linux_acceptance": "HOLD", "physical_hardware_qualified": False,
           "protected_mode_delivery_qualified": False,
           "rep_interrupt_semantics_qualified": False}
    try:
        if a.build:
            build = a.build.resolve()
            manifest = json.loads((build / "build-report.json").read_text())
            assert manifest["status"] == "PASS"
            assert manifest["builder_sha256"] == sources["tools/build_qemu_rf_comparison.py"]
            assert manifest["release_sha256"] == "4a59b74dac7ead8b162a7c4595dcbbeebe989b90c89cfe6bb4dec5447342f6fa"
            executables = {k: Path(v["path"]) for k, v in manifest["emulators"].items()}
            assert set(executables) == {"stock", "fixed", "no-fault-rf"}
            for name, exe in executables.items():
                assert sha(exe) == manifest["emulators"][name]["sha256"]
            firmware = Path(manifest["firmware"])
            rec["build_report_sha256"] = sha(build / "build-report.json")
            rec["emulators"] = manifest["emulators"]
        else:
            executables = {"stock": a.stock_qemu.resolve()}
            firmware = None
            rec["emulators"] = {"stock": {"path": str(executables["stock"]),
                    "entrypoint_sha256": sha(executables["stock"]),
                    "version": run([executables["stock"], "--version"]).stdout.decode().splitlines()[0]}}
        guest = image(out)
        rec["event_image_sha256"] = sha(guest)
        for name in ("stock", "fixed", "no-fault-rf"):
            if name not in executables:
                continue
            for machine in ("pc", "q35"):
                row = events(executables[name], firmware, guest, out, name, machine, rec["events"])
                print(name, machine, row["observed_rflags"], flush=True)
        stock = native_gate(executables["stock"], firmware, compiler, out, "stock")
        rec["native_stock"] = stock
        if a.build:
            fixed = native_gate(executables["fixed"], firmware, compiler, out, "fixed")
            rec["native_fixed"] = fixed
            first_stock = stock["report"]["cases"][0]
            first_fixed = fixed["report"]["cases"][0]
            assert first_stock["image_sha256"] == first_fixed["image_sha256"]
            assert stock["report"]["objects"]["native"] == fixed["report"]["objects"]["native"]
            for name, exe in executables.items():
                assert sha(exe) == manifest["emulators"][name]["sha256"]
            rec.update(
                       same_native_image_for_original_and_corrected_model=True,
                       no_fault_rf_mutant_rejected=True)
        for name, digest in sources.items():
            assert sha(ROOT / name) == digest, "source changed during comparison: " + name
        assert validate_compiler(compiler) == compiler_identity
        rec.update(status="PASS" if a.build else "STOCK_RF_DISCREPANCY_REPRODUCED",
                   comparison_complete=bool(a.build))
    finally:
        (out / "report.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": rec["status"], "comparison_complete": rec["comparison_complete"],
          "event_cases": len(rec["events"]),
          "native_corrected_cases": len(rec.get("native_fixed", {}).get("report", {}).get("cases", [])),
          "report_sha256": sha(out / "report.json")}))


if __name__ == "__main__":
    main()
