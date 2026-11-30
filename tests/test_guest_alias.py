#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot the descriptor/ordinary-read guest fixture on PC and Q35."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def linux_reference(built):
    if sys.platform != "linux":
        raise SystemExit("needs the Linux host descriptor oracle")
    with tempfile.TemporaryFile() as a, tempfile.TemporaryFile() as b:
        a.write(b"abc")
        b.write(b"UV")
        a.seek(0)
        b.seek(0)
        a_fd, b_fd = a.fileno(), b.fileno()
        b_alias = os.dup(b_fd)
        try:
            before = [os.read(a_fd, 1), os.read(b_fd, 1)]
            result = os.dup2(a_fd, b_fd)
            after = [os.read(fd, 1) for fd in (b_fd, b_alias, a_fd, b_fd, b_alias)]
            observed = [*before, *after]
            positions = [os.lseek(fd, 0, os.SEEK_CUR) for fd in (a_fd, b_fd, b_alias)]
            if observed != [b"a", b"U", b"b", b"V", b"c", b"", b""]:
                raise SystemExit(f"unexpected Linux reads: {observed!r}")
            if result != b_fd or positions != [3, 3, 2]:
                raise SystemExit(f"unexpected Linux result: {result}, {positions!r}")
            report = {"reads_hex": [x.hex() for x in observed], "dup2_return_is_target": True,
                      "positions": positions}
            (built / "guest-alias-linux-oracle.json").write_text(json.dumps(report) + "\n")
        finally:
            os.close(b_alias)


def main(qemu):
    built = Path("build")
    linux_reference(built)
    cases = {
        "ok": (45, b"HIA CPL3 ALIAS CURSORS PASS"),
        "cursor-not-advanced": (35, b"HIA GUEST ALIAS USER MISMATCH"),
        "replacement-keeps-object": (35, b"HIA GUEST ALIAS USER MISMATCH"),
    }
    for model in ("pc", "q35"):
        for case, (exit_code, marker) in cases.items():
            command = [
                qemu, "-machine", model, "-cpu", "max", "-m", "128M",
                "-display", "none", "-monitor", "none", "-serial", "stdio",
                "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-kernel", str(built / f"guest-alias-{case}-multiboot.elf"),
            ]
            output = subprocess.run(command, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=15, check=False)
            (built / f"guest-alias-{model}-{case}.log").write_bytes(output.stdout)
            markers = [line for line in output.stdout.splitlines()
                       if b"HIA CPL3 ALIAS" in line or b"HIA GUEST ALIAS" in line]
            if output.returncode != exit_code or markers != [marker]:
                raise SystemExit(f"{model}/{case}: exit {output.returncode}; serial {output.stdout!r}")
            print(f"{model}/{case}: exit {exit_code}; {marker.decode()}")


if __name__ == "__main__":
    main(sys.argv[1])
