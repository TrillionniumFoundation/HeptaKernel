#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add an explicit privileged halt terminator to the paired callback profile."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_framepair_overlay as pair
from hia_paired_export import entry_slots
from hia_halt_export import halt_export

PROFILE = "hepta.hia.program.haltframe.v1"
COMPILER_PROFILE = "hepta.hia.haltframe-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = pair.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = pair.vector.ingress.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 27)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 29)\n")
        text = entry_slots(text, once, 32)
        text = halt_export(text, once, words)
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(pair.vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAHFW01", SECTION=".hia.4abi", CONTRACT=29, source=source):
        pair.vector.ingress.main()
