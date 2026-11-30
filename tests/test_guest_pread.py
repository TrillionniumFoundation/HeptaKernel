#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify a bounded CPL3 syscall and post-SYSRET readback under PC and Q35."""
from pathlib import Path
import subprocess
import sys


def main(qemu):
    built = Path("build")
    for model in ("pc", "q35"):
        for case, token in (("ok", b"HIA CPL3 PREAD DATA PASS"),
                            ("denied", b"HIA CPL3 PREAD DENIED PASS")):
            command = [qemu, "-machine", model, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio",
                       "-no-reboot", "-no-shutdown",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                       "-kernel", str(built / f"guest-pread-{case}-multiboot.elf")]
            out = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=15, check=False)
            (built / f"guest-pread-{model}-{case}.log").write_bytes(out.stdout)
            markers = [line for line in out.stdout.splitlines() if b"HIA CPL3 PREAD" in line]
            if out.returncode != 45 or markers != [token]:
                raise SystemExit(f"{model}/{case}: exit {out.returncode}; serial: {out.stdout!r}")
            print(f"{model}/{case}: exit 45; {token.decode()}")


if __name__ == "__main__":
    main(sys.argv[1])
