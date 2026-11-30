#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require actual bounded guest PIT IRQ0, IRET and HLT wake on PC and Q35."""
from pathlib import Path
import subprocess
import sys

CASES = (
    ("ok", 53, b"HIA IDT PIT IRQ0 TWO HLT WAKES PASS"),
    ("no-eoi", 55, b"HIA IDT PIT IRQ0 MISSING EOI REFUSED"),
    ("no-wake", 55, b"HIA IDT PIT IRQ0 MISSING WAKE REFUSED"),
)


def main(qemu):
    for machine in ("pc", "q35"):
        for case, expected, marker in CASES:
            image = Path("build") / f"guest-pit-{case}-multiboot.elf"
            log = Path("build") / f"guest-pit-{machine}-{case}.log"
            if not image.is_file():
                raise SystemExit(f"missing exact guest image: {image}")
            cmd = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max",
                   "-smp", "1", "-m", "128M", "-icount", "shift=0,align=off,sleep=off",
                   "-display", "none", "-monitor", "none", "-serial", "stdio",
                   "-no-reboot",
                   "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
            try:
                result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, timeout=15, check=False)
            except subprocess.TimeoutExpired as exc:
                log.write_bytes(exc.output or b"")
                raise SystemExit(f"{machine}/{case}: timed out; see {log}") from exc
            log.write_bytes(result.stdout)
            markers = [line for line in result.stdout.splitlines() if b"HIA IDT PIT IRQ0" in line]
            if result.returncode != expected or markers != [marker]:
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; serial: {result.stdout!r}")
            print(f"{machine}/{case}: exit {expected}; {marker.decode('ascii')}")


if __name__ == "__main__":
    main(sys.argv[1])
