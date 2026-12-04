#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual CPL3 close plus a retained, kernel-owned description."""
import errno
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def linux_reference(out):
    if sys.platform != "linux":
        raise SystemExit("needs the Linux host descriptor oracle")
    with tempfile.TemporaryFile() as source:
        source.write(b"abc")
        source.seek(0)
        # The private duplicate models continued ownership of the same
        # description, not the guest's specific lease or completion mechanism.
        a, b, held = (os.dup(source.fileno()) for _ in range(3))
        source.close()
        alive = {a, b, held}
        try:
            first = os.read(a, 1)
            os.close(a)
            alive.remove(a)
            second = os.read(b, 1)
            os.close(b)
            alive.remove(b)
            failures = []
            for call in (lambda: os.read(b, 1), lambda: os.close(b)):
                try:
                    call()
                except OSError as exc:
                    if exc.errno != errno.EBADF:
                        raise
                    failures.append(exc.errno)
                else:
                    raise SystemExit("invalid descriptor unexpectedly accepted")
            deferred = os.read(held, 1)
            cursor = os.lseek(held, 0, os.SEEK_CUR)
            if (first, second, deferred, cursor) != (b"a", b"b", b"c", 3):
                raise SystemExit("Linux descriptor ownership or cursor disagrees")
            os.close(held)
            alive.remove(held)
            out.write_text(json.dumps({
                "reads_hex": [v.hex() for v in (first, second, deferred)],
                "stale_errno": failures, "final_cursor": cursor,
                "private_duplicate_is_ownership_oracle_only": True,
            }, sort_keys=True) + "\n")
        finally:
            for fd in alive:
                os.close(fd)


def verify_irq_trace(trace, elf):
    symbols = subprocess.check_output(["nm", elf]).splitlines()
    resume = [int(row.split()[0], 16) for row in symbols
              if row.split()[-1] == b"gclose_irq_resume"]
    if len(resume) != 1:
        raise SystemExit(f"missing unique IRQ resume symbol: {elf}")
    lines = trace.read_bytes().splitlines()
    user_ud = re.compile(rb"\s*\d+: v=06 .*cpl=3 ")
    irq = re.compile(rb"\s*\d+: v=20 e=0000 i=0 cpl=0 IP=0008:([0-9a-f]+) ")
    exits = [i for i, line in enumerate(lines) if user_ud.match(line)]
    if len(exits) != 1:
        raise SystemExit(f"missing unique CPL3 observer entry: {trace}")
    observed = []
    for i in range(exits[0] + 1, len(lines) - 1):
        if lines[i] == b"Servicing hardware INT=0x20":
            match = irq.match(lines[i + 1])
            if not match:
                raise SystemExit(f"unexpected IRQ0 execution context: {trace}")
            observed.append(int(match.group(1), 16))
    if observed != resume:
        raise SystemExit(f"expected one hardware IRQ0 at the linked wait boundary: {trace}")


def main(qemu):
    build = Path("build")
    linux_reference(build / "guest-close-linux-oracle.json")
    cases = {
        "omit-bound-token": (35, b"HIA GUEST CLOSE STATE MISMATCH", 1),
        "ok": (45, b"HIA CPL3 CLOSE LEASE DRAIN PASS", 6),
        "ignore-borrow-on-close": (35, b"HIA GUEST CLOSE STATE MISMATCH", 4),
        "omit-release-clear": (35, b"HIA GUEST CLOSE STATE MISMATCH", 6),
    }
    waiting = b"HIA IRQ0 CLOSE DRAIN WAITING"
    entered = b"HIA IRQ0 CLOSE DRAIN ENTERED"
    released = b"HIA IRQ0 CLOSE DRAIN RELEASED"
    resumed = b"HIA IRQ0 CLOSE DRAIN RESUMED"
    incomplete = b"HIA IRQ0 CLOSE DRAIN INCOMPLETE"
    irq_cases = {
        "irq-ok": (45, cases["ok"][1], 6, [waiting, entered, released, resumed]),
        "irq-omit-release-clear": (35, cases["omit-release-clear"][1], 6, [waiting, entered]),
        "irq-drop-ok": (35, cases["omit-release-clear"][1], 6, [waiting, entered, incomplete]),
    }
    cases = {**{case: (*expect, []) for case, expect in cases.items()}, **irq_cases}
    cases["reissue-ok"] = irq_cases["irq-ok"]
    cases["reissue-omit-scrub"] = (35, cases["omit-release-clear"][1], 6, [waiting, entered, released, resumed])
    held = b"HIA FIXED BACKING REISSUE HELD REFUSED"
    reissued = b"HIA FIXED BACKING REISSUE PASS"
    for machine in ("pc", "q35"):
        for case, (status, marker, frames, irq_expected) in cases.items():
            image = build / f"guest-close-{case}-multiboot.elf"
            command = [qemu, "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio",
                       "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                       "-kernel", str(image)]
            trace = build / f"guest-close-{machine}-{case}.trace"
            if irq_expected:
                command.extend(["-d", "int", "-D", str(trace)])
            result = subprocess.run(command, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=15, check=False)
            (build / f"guest-close-{machine}-{case}.log").write_bytes(result.stdout)
            lines = result.stdout.splitlines()
            markers = [line for line in lines
                       if line.startswith((b"HIA CPL3 CLOSE ", b"HIA GUEST CLOSE "))]
            admit = b"HEPTAKERNEL HIA SYSCALL RETURN FRAME ADMITTED"
            refused = b"HIA CPL3 CLOSED ALIAS BORROW REFUSED"
            # Admission failure occurs in the first admitted syscall. The other
            # controls still exercise the closed-alias check exactly once.
            if (result.returncode != status or markers != [marker]
                    or lines.count(admit) != frames
                    or lines.count(refused) != int(case != "omit-bound-token")):
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; serial {result.stdout!r}")
            if refused in lines and lines[:lines.index(refused)].count(admit) != 2:
                raise SystemExit(f"{machine}/{case}: closed alias observed outside first close")
            irq_actual = [line for line in lines if line.startswith(b"HIA IRQ0 CLOSE DRAIN ")]
            if irq_actual != irq_expected:
                raise SystemExit(f"{machine}/{case}: interrupt completion order {irq_actual!r}")
            if irq_expected:
                start = lines.index(waiting)
                if lines[:start].count(admit) != 6 or lines.index(marker) <= lines.index(irq_actual[-1]):
                    raise SystemExit(f"{machine}/{case}: IRQ work outside post-close observer")
                verify_irq_trace(trace, build / f"guest-close-{case}.elf")
            reuse_seen = [line for line in lines if line.startswith(b"HIA FIXED BACKING REISSUE ")]
            reuse_expected = {
                "reissue-ok": [held, reissued],
                "reissue-omit-scrub": [held],
            }.get(case, [])
            if reuse_seen != reuse_expected:
                raise SystemExit(f"{machine}/{case}: reissue ordering {reuse_seen!r}")
            if held in lines and not lines.index(waiting) < lines.index(held) < lines.index(entered):
                raise SystemExit(f"{machine}/{case}: held refusal was not before IRQ0")
            if reissued in lines and not lines.index(resumed) < lines.index(reissued) < lines.index(marker):
                raise SystemExit(f"{machine}/{case}: reissue was not after IRQ return")
            print(f"{machine}/{case}: exit {status}, frames {frames}; {marker.decode()}")


if __name__ == "__main__":
    main(sys.argv[1])
