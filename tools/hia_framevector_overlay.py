#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower a callback with a live frame, a fixed view table and two scalar observations."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_ingresscall_overlay as ingress

PROFILE = "hepta.hia.program.framevector.v1"
COMPILER_PROFILE = "hepta.hia.framevec-compiler.v1"
base_source = ingress.source


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = base_source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = ingress.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 23)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 25)\n")
        # The first pointer arrives in RDI and the next five words are
        # packed at RSI. RDX and RCX carry the two explicit scalar values.
        # Neither observation is derived by converting a view to an integer.
        marker = "def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:\n"
        text = once(text, marker, marker + """    if get(w, 200) == 9 and lane != 0:
        if lane < 6:
            mem(o, w, 139, 0, 6, (lane - 1) * 8)
            return 0
        if lane == 6:
            emit_bytes(o, w, 13666632, 3)
            return 0
        if lane == 7:
            emit_bytes(o, w, 13142344, 3)
            return 0
        return fail(w, 83)
""")
        for n in (6, 7):
            text = once(text, f"    if get(w, 200) == 9 and lane == {n}:\n"
                              f"        mem(o, w, 139, 0, 5, {16 + 8 * (n - 6)})\n", "")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAFVW01", SECTION=".hia.cabi", CONTRACT=25, source=source):
        ingress.main()
