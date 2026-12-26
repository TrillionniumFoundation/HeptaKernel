#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower a two-word boot result and reuse disjoint block storage in the entry."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootvector_overlay as vector
from hia_paired_export import paired_export

PROFILE = "hepta.hia.program.bootpair.v1"
COMPILER_PROFILE = "hepta.hia.bootpair-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = vector.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = vector.flow.pipeline.boot.base.once
        text = paired_export(text, once)
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 24)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 28)\n")
        # The language limits a value's scope to its defining block.
        # Branches copy every source into the argument area before any
        # destination is stored. Reuse slots only across those boundaries.
        # Reject any two definitions mapping to the same slot in a block.
        marker = "    put(w, VBASE + v * 16, t)"
        text = once(text, marker, """    if get(w, 200) == 9 and get(w, 72) == 0:
        other = v & 15
        while other < 2048:
            if get(w, VBASE + other * 16) != 0 and get(w, VBASE + other * 16 + 8) == get(w, 88) + 1:
                return fail(w, 38)
            other = other + 16
""" + marker)
        marker = "        if v > get(w, fb + 40):"
        text = once(text, marker, """        if get(w, 200) == 9 and get(w, 72) == 0:
            v = v & 15
""" + marker)
        for op in ("139, reg", "137, 0"):
            marker = f"    return mem(o, w, {op}, 5, 0 - 32 - v * 16 + word * 8)"
            text = once(text, marker, """    if get(w, 200) == 9 and get(w, 72) == 0:
        v = v & 15
""" + marker)
    return text, words, mapping, rows


if __name__ == "__main__":
    flow = vector.flow
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABPW01", SECTION=".hia.3abi", CONTRACT=28,
                        IMPORTS=flow.IMPORTS, EFFECTS=flow.EFFECTS, source=source):
        flow.pipeline.main()
