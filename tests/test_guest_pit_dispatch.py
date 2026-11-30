#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require actual guest PIT IRQ0 to dispatch each dedicated task on PC/Q35."""
from pathlib import Path
import subprocess
import sys

CASES = (
    ("ok", 53, b"HIA PIT TASK DISPATCH B THEN A PASS"),
    ("wrong-order", 55, b"HIA PIT TASK DISPATCH WRONG ORDER REFUSED"),
    ("no-handoff", 55, b"HIA PIT TASK DISPATCH HANDOFF REFUSED"),
    ("wrong-stack", 55, b"HIA PIT TASK DISPATCH WRONG STACK REFUSED"),
)


def main(qemu):
    for machine in ("pc", "q35"):
        for case, expected, marker in CASES:
            image = Path("build") / f"guest-pit-task-{case}-multiboot.elf"
            log = Path("build") / f"guest-pit-task-{machine}-{case}.log"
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
            markers = [line for line in result.stdout.splitlines() if b"HIA PIT TASK DISPATCH" in line]
            if result.returncode != expected or markers != [marker]:
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; serial: {result.stdout!r}")
            print(f"{machine}/{case}: exit {expected}; {marker.decode('ascii')}")


if __name__ == "__main__":
    main(sys.argv[1])
