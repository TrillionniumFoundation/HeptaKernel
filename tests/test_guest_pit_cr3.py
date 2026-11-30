#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require two real CPL3 IRQ0 handoffs over different live roots on PC/Q35."""
from pathlib import Path
import re
import subprocess
import sys

CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE LEAF PASS"),
    ("skip-root", 55, b"HIA PIT CR3 WRONG LIVE ROOT REFUSED"),
    ("shared-leaf", 55, b"HIA PIT CR3 SHARED LEAF REFUSED"),
    ("bad-root", 55, b"HIA PIT CR3 ROOT POLICY REFUSED"),
)


def verify_trace(path):
    """Parse only CPL3 entries; firmware exceptions do not count."""
    events = []
    event = None
    for line in path.read_bytes().splitlines():
        head = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=(\d) ", line)
        if head:
            event = head[1] if head[2] == b"3" else None
        root = re.search(rb"\bCR3=([0-9a-f]+)\b", line)
        if event is not None and root:
            events.append((event, int(root[1], 16)))
            event = None
    if [vector for vector, _ in events] != [b"20", b"20", b"06"]:
        raise SystemExit(f"{path}: unexpected CPL3 interrupt/exception sequence: {events!r}")
    a, b, restored = (root for _, root in events)
    if not (a and b and a != b and a == restored and (a | b) & 0xfff == 0):
        raise SystemExit(f"{path}: live roots do not switch A -> B -> A: {events!r}")
    return f"CR3 {a:#x} -> {b:#x} -> {restored:#x}"


def main(qemu):
    for machine in ("pc", "q35"):
        for case, expected, marker in CASES:
            image = Path("build") / f"guest-pit-cr3-{case}-multiboot.elf"
            log = Path("build") / f"guest-pit-cr3-{machine}-{case}.log"
            if not image.is_file():
                raise SystemExit(f"missing exact guest image: {image}")
            cmd = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max",
                   "-smp", "1", "-m", "128M", "-icount", "shift=3,align=off,sleep=off",
                   "-display", "none", "-monitor", "none", "-serial", f"file:{log}",
                   "-no-reboot",
                   "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
            trace = Path("build") / f"guest-pit-cr3-{machine}-ok.trace"
            if case == "ok":
                trace.unlink(missing_ok=True)
                cmd.extend(["-d", "int", "-D", str(trace)])
            log.unlink(missing_ok=True)
            try:
                result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, timeout=15, check=False)
            except subprocess.TimeoutExpired as exc:
                raise SystemExit(f"{machine}/{case}: timed out; see {log}; QEMU: {exc.output!r}") from exc
            serial = log.read_bytes() if log.is_file() else b""
            markers = [line for line in serial.splitlines() if b"HIA PIT CR3 " in line]
            if result.returncode != expected or markers != [marker]:
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; "
                                 f"serial: {serial!r}; QEMU: {result.stdout!r}")
            proof = f"; {verify_trace(trace)}" if case == "ok" else ""
            print(f"{machine}/{case}: exit {expected}; {marker.decode('ascii')}{proof}")


if __name__ == "__main__":
    main(sys.argv[1])
