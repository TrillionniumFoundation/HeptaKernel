#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the HIA unsigned division sequence and its incoming edges."""
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_disk_init_boot_stack as stack

BASE = 0x100000
GOOD = "48 85 c9 75 02 0f 0b 31 d2 48 f7 f1"


def run(body):
    raw = bytes.fromhex("55 48 89 e5 " + body + " c9 c3")
    ops = stack.decode(raw, BASE, shutil.which("objdump"))
    check = stack.Analyzer(ops, [(BASE, BASE + len(raw))], {}, None, 8)
    result = check.function(BASE)
    stack.require(result["bytes"] == 8 and result["return_sites"] == 1, "unexpected frame")
    return set(check.trap_sites)


def main():
    stack.require(run(GOOD) == {BASE + 9}, "zero divisor path")
    stack.require(run(GOOD + " 48 89 d0 " + GOOD) == {BASE + 9, BASE + 24}, "second guard")
    variants = [GOOD.replace(a, b) for a, b in (
        ("48 85 c9", "48 85 c0"), ("75 02", "74 02"), ("0f 0b", "90 90"),
        ("31 d2", "31 c0"), ("48 f7 f1", "48 f7 f3"), ("48 f7 f1", "48 f7 f9"),
        ("48 f7 f1", "f7 f1"), ("48 f7 f1", "48 f7 31"))]
    variants.extend(["48 f7 f1", "31 d2 48 f7 f1", "75 03 " + GOOD,
                     "75 07 " + GOOD, "75 09 " + GOOD, GOOD + " 75 fb"])
    for body in variants:
        try:
            run(body)
        except stack.ProofError:
            continue
        raise ValueError("unsupported division accepted " + body)
    print("Guarded division cases passed, rejected", len(variants))


if __name__ == "__main__":
    main()
