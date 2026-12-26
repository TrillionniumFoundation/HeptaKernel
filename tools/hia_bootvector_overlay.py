#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower the eight-view boot export directly from a pinned, read-only view vector."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootflow_overlay as flow

PROFILE = "hepta.hia.program.bootvector.v1"
COMPILER_PROFILE = "hepta.hia.vector-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = flow.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = flow.pipeline.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 21)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 24)\n")
        # The export signature is still exactly two immutable and six
        # mutable views. The single entry register points at all 16 lanes.
        # Private calls and the three imports keep their original convention.
        marker = "def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:\n"
        text = once(text, marker, marker + """    if get(w, 200) == 9:
        if lane >= 16:
            return fail(w, 83)
        mem(o, w, 139, 0, 7, lane * 8)
        return 0
""")
        for n in range(6, 16):
            text = once(text, f"    if get(w, 200) == 9 and lane == {n}:\n"
                              f"        mem(o, w, 139, 0, 5, {16 + 8 * (n - 6)})\n", "")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABVW01", SECTION=".hia.oabi", CONTRACT=24,
                        IMPORTS=flow.IMPORTS, EFFECTS=flow.EFFECTS, source=source):
        flow.pipeline.main()
