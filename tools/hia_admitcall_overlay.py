#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restrict privileged startup imports to descriptor activation."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.admitcall.v1"
COMPILER_PROFILE = "hepta.hia.admitcall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAADW01", ".hia.dabi", 16
DESCRIPTORS = "native_disk_init_descriptor_activate"


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS={}, PRIVILEGED_RESULTS={}, PRIVILEGED_EFFECTS={}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        # The core matcher accepts up to 32 bytes. Require the exact total
        # length before checking both non-overlapping pieces of this symbol.
        raw = DESCRIPTORS.encode()
        assert len(raw) == 36
        prefix = ", ".join(str(int.from_bytes(raw[i:i + 8], "little")) for i in range(0, 32, 8))
        suffix = int.from_bytes(raw[32:], "little")
        marker = "            known_terminal = 0\n"
        check = (
            "            if get(w, record + 8) == 36:\n"
            f"                if match(s, get(w, record), 32, 32, {prefix}) == 1:\n"
            f"                    if match(s, get(w, record) + 32, 4, 4, {suffix}, 0, 0, 0) == 1:\n"
            "                        known_terminal = 1\n"
            "                        if arity != 3 or results != 1 or typ != 1 or effect != 30:\n"
            "                            return fail(w, 85)\n"
            "                        if get(w, record + 64) != 6 or get(w, record + 72) != 7 or get(w, record + 80) != 7:\n"
            "                            return fail(w, 85)\n")
        text = boot.base.once(text, marker, marker + check)
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 16)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
