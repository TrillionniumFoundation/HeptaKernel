#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""GNU Make differential for whitespace, empty and reversed CONFIG operands."""
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "activation", ROOT / "tools/linux_kbuild_object_activation.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Spaces adjacent to a comma are clipped, but opening/closing-edge spaces
# that reach a nonempty operand can change GNU Make's equality result.
CASES = (
    b"ifeq ($(CONFIG_X),y)",
    b"ifeq ( $(CONFIG_X),y)",
    b"ifeq ($(CONFIG_X),y )",
    b"ifeq ($(CONFIG_X) , y)",
    b"ifeq (y , $(CONFIG_X))",
    b"ifeq ( y,$(CONFIG_X))",
    b"ifeq (y,$(CONFIG_X) )",
    b"ifeq ($(CONFIG_X),)",
    b"ifneq ($(CONFIG_X), \t )",
    b"ifeq ( ,$(CONFIG_X))",
    b"ifneq (,$(CONFIG_X))",
    b"ifeq (\t$(CONFIG_X),m)",
    b"ifeq ($(CONFIG_X),n\t)",
)
SOURCE = b""
for index, clause in enumerate(CASES):
    SOURCE += (clause + b"\nobj-y += hit%d.o\nelse\nobj-y += miss%d.o\nendif\n"
               % (index, index))
SOURCE += (b"ifeq ($(CONFIG_X),)\nobj-y += first.o\n"
           b"else ifeq (y,$(CONFIG_X))\nobj-y += second.o\n"
           b"else\nobj-y += last.o\nendif\n")
FOOTER = b"\n.PHONY: check\ncheck:;@printf '%s\\n' '$(obj-y)'\n"


def run_make(source, args):
    return subprocess.run(
        ["make", "-rR", "--no-print-directory", "-f", "-", "check", *args],
        input=source + FOOTER, capture_output=True, check=False, timeout=10,
        env={**{k: os.environ[k] for k in ("PATH",) if k in os.environ}, "LC_ALL": "C"},
    )


def scan(source, profile):
    rows, counts = mod.analyze(source, b"Makefile", b"a" * 40, profile)
    result = {}
    for row in rows:
        name = base64.b64decode(row["token_b64"])
        assert name not in result
        assert hashlib.sha256(source[row["start_byte"]:row["end_byte"]]).hexdigest() == row["raw_sha256"]
        result[name] = row["status"]
    return result, counts


def main():
    for value in (b"y", b"m", b"n"):
        rows, counts = scan(SOURCE, {b"CONFIG_X": value})
        result = run_make(SOURCE, ["CONFIG_X=" + value.decode("ascii")])
        assert result.returncode == 0, result.stderr
        assert {key for key, status in rows.items() if status == "ACTIVE_LEXICAL_LITERAL"} == set(result.stdout.split())
        assert not counts["unsupported_conditional_syntax"]
        assert not counts["unsupported_elseif_syntax"]

    rows, _ = scan(SOURCE, {})
    assert all(status == "UNRESOLVED_SCOPE_OR_CONFIG" for status in rows.values())
    # An absent *profile* is not an undefined GNU Make variable.
    unset = run_make(SOURCE, [])
    assert unset.returncode == 0 and b"first.o" in unset.stdout.split()

    invalid = b"ifeq($(CONFIG_X),y)\nobj-y += invalid.o\nendif\n"
    rows, counts = scan(invalid, {b"CONFIG_X": b"y"})
    assert run_make(invalid, ["CONFIG_X=y"]).returncode != 0
    assert rows[b"invalid.o"] == "UNRESOLVED_SCOPE_OR_CONFIG"
    assert counts["unsupported_conditional_syntax"] == 1

    dynamic = b"ifeq ($(CONFIG_X)$(CONFIG_Y),yy)\nobj-y += unsupported.o\nendif\n"
    rows, _ = scan(dynamic, {b"CONFIG_X": b"y", b"CONFIG_Y": b"y"})
    assert rows[b"unsupported.o"] == "UNRESOLVED_SCOPE_OR_CONFIG"
    print("KBUILD_COMPARISON_GNU_MAKE: PASS; 42 conditional/profile cases, missing/malformed/dynamic controls; FULL_LINUX_REWRITE: HOLD")


if __name__ == "__main__":
    main()
