#!/usr/bin/env python3
"""Exact-image checks and serial oracle for the opt-in PC/Q35 PMM fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

BUILD = Path("build")
SOURCE = Path("src/kernel.hepta")
ANCHOR = b'    leaq message_reservation_pass(%rip), %rsi\n    call puts64\n'
GOOD = "HEPTAKERNEL HIA CAPPED FALLBACK TWO PHYSICAL FRAMES VERIFIED"
BAD = "HEPTAKERNEL HIA CAPPED FALLBACK MISSING COMMIT DETECTED"
PRE = ("HEPTAKERNEL HIA E820 VERIFIED", "HEPTAKERNEL HIA RESERVATIONS VERIFIED")
FAIL = "HEPTAKERNEL BOOT FAIL"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_bridge():
    original = Path("arch/x86_64/boot.S").read_bytes()
    if original.count(ANCHOR) != 1:
        raise ValueError("unique native-admission boot anchor required")
    bridge = original.replace(ANCHOR, ANCHOR + b'#include "../tests/pmm_fallback_guest.S"\n')
    (BUILD / "pmm-fallback-observer.S").write_bytes(bridge)


def prepare_negative():
    original = SOURCE.read_bytes()
    anchor = b'fk_mode:u64 = const() {"value":0}'
    if original.count(anchor) != 1:
        raise ValueError("unique native transaction mode marker required")
    (BUILD / "pmm-fallback-no-commit.hepta").write_bytes(
        original.replace(anchor, b'fk_mode:u64 = const() {"value":1}'))


def text(path):
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "section.bin"
        subprocess.run(["objcopy", "-O", "binary", "--only-section=.text",
                        str(path), str(out)], check=True, timeout=10)
        result = out.read_bytes()
        if not result:
            raise ValueError("empty native text")
        return result


def inspect():
    rows = {}
    for name, object_file in (("positive", BUILD / "kernel.o"),
                              ("negative", BUILD / "pmm-fallback-no-commit.o")):
        image = BUILD / f"pmm-fallback-{name}-multiboot.elf"
        source = SOURCE if name == "positive" else BUILD / "pmm-fallback-no-commit.hepta"
        machine = text(object_file)
        if text(image).count(machine) != 1:
            raise ValueError(f"{name}: exact native HIA text not loaded exactly once")
        rows[name] = {"source_sha256": sha(source), "object_sha256": sha(object_file),
                      "native_text_sha256": hashlib.sha256(machine).hexdigest(),
                      "image_sha256": sha(image)}
    if rows["positive"]["native_text_sha256"] == rows["negative"]["native_text_sha256"]:
        raise ValueError("native negative control has identical machine code")
    return rows


def run(qemu, rows):
    tests = []
    for machine, mib in (("pc", 32), ("q35", 64)):
        for case, expected, exit_code in (("positive", GOOD, 33), ("negative", BAD, 117)):
            cmd = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "qemu64",
                   "-m", str(mib), "-nodefaults", "-display", "none",
                   "-serial", "stdio", "-monitor", "none", "-no-reboot",
                   "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                   "-kernel", str(BUILD / f"pmm-fallback-{case}-multiboot.elf")]
            row = {"machine": machine, "memory_mib": mib, "case": case,
                   "command": cmd, **rows[case]}
            try:
                p = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
                lines = p.stdout.splitlines()
                others = BAD if case == "positive" else GOOD
                good = (p.returncode == exit_code and lines.count(expected) == 1
                        and all(lines.count(x) == 1 for x in PRE)
                        and lines.index(PRE[0]) < lines.index(PRE[1]) < lines.index(expected)
                        and not any(FAIL in line or others in line for line in lines))
                row.update(returncode=p.returncode, stdout=p.stdout, stderr=p.stderr,
                           status="PASS" if good else "FAIL")
            except subprocess.TimeoutExpired as exc:
                row.update(status="TIMEOUT", stdout=repr(exc.stdout), stderr=repr(exc.stderr))
            tests.append(row)
    report = {"scope": "single-owner HIA capped fallback, non-HIA RAM observer",
              "status": "PASS" if all(t["status"] == "PASS" for t in tests) else "FAIL",
              "linux_acceptance": "HOLD", "guest_runs": tests}
    (BUILD / "pmm-fallback-guest-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(report["status"] != "PASS")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("prepare-bridge", "prepare-negative", "inspect", "run"))
    p.add_argument("--qemu", default="qemu-system-x86_64")
    a = p.parse_args()
    if a.action == "prepare-bridge":
        prepare_bridge()
    elif a.action == "prepare-negative":
        prepare_negative()
    elif a.action == "inspect":
        print(json.dumps(inspect(), sort_keys=True))
    else:
        run(a.qemu, inspect())


if __name__ == "__main__":
    main()
