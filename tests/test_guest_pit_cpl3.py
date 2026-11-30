#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require real CPL3 IRQ0 handoff and exact resume on PC/Q35."""
from pathlib import Path
import subprocess
import sys

CASES = (
    ("ok", 53, b"HIA PIT CPL3 A B A RESUME PASS"),
    ("wrong-order", 55, b"HIA PIT CPL3 WRONG ORDER REFUSED"),
    ("lost-gpr", 55, b"HIA PIT CPL3 SAVED CONTEXT REFUSED"),
    ("restart-a", 55, b"HIA PIT CPL3 FRESH START REFUSED"),
    ("bad-frame", 55, b"HIA PIT CPL3 RETURN POLICY REFUSED"),
)


def main(qemu):
    for machine in ("pc", "q35"):
        for case, expected, marker in CASES:
            image = Path("build") / f"guest-pit-cpl3-{case}-multiboot.elf"
            log = Path("build") / f"guest-pit-cpl3-{machine}-{case}.log"
            if not image.is_file():
                raise SystemExit(f"missing exact guest image: {image}")
            cmd = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max",
                   "-smp", "1", "-m", "128M", "-icount", "shift=3,align=off,sleep=off",
                   "-display", "none", "-monitor", "none", "-serial", f"file:{log}",
                   "-no-reboot",
                   "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
            log.unlink(missing_ok=True)
            try:
                result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, timeout=15, check=False)
            except subprocess.TimeoutExpired as exc:
                raise SystemExit(f"{machine}/{case}: timed out; see {log}; QEMU: {exc.output!r}") from exc
            serial = log.read_bytes() if log.is_file() else b""
            markers = [line for line in serial.splitlines() if b"HIA PIT CPL3 " in line]
            if result.returncode != expected or markers != [marker]:
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; "
                                 f"serial: {serial!r}; QEMU: {result.stdout!r}")
            print(f"{machine}/{case}: exit {expected}; {marker.decode('ascii')}")


if __name__ == "__main__":
    main(sys.argv[1])
