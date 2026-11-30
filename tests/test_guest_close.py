#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual CPL3 close plus a retained, kernel-owned description."""
import errno
import json
import os
from pathlib import Path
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


def main(qemu):
    build = Path("build")
    linux_reference(build / "guest-close-linux-oracle.json")
    cases = {
        "omit-bound-token": (35, b"HIA GUEST CLOSE STATE MISMATCH", 1),
        "ok": (45, b"HIA CPL3 CLOSE LEASE DRAIN PASS", 6),
        "ignore-borrow-on-close": (35, b"HIA GUEST CLOSE STATE MISMATCH", 4),
        "omit-release-clear": (35, b"HIA GUEST CLOSE STATE MISMATCH", 6),
    }
    for machine in ("pc", "q35"):
        for case, (status, marker, frames) in cases.items():
            image = build / f"guest-close-{case}-multiboot.elf"
            command = [qemu, "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio",
                       "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                       "-kernel", str(image)]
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
            print(f"{machine}/{case}: exit {status}, frames {frames}; {marker.decode()}")


if __name__ == "__main__":
    main(sys.argv[1])
